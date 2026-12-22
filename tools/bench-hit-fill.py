#!/usr/bin/env python3
"""Hits while fills write (docs/benchmarks.md, "Hits while filling"): how
much a fill, written to the stores, slows the hits served from them.

  tools/bench-hit-fill.py --burrow BIN --devices "DEV1 DEV2 DEV3"
                          [--secs 15] [--rounds 3] [--fill-rate 400M]
                          [--fill-size 256M] [--fill-clients 4]
                          [--arms none,nostore,whole,slice] [--cores 4]
                          [--work DIR] [--h2load-secs 8] [--fill-burst S]
                          [--queue-wait-ms N]

Each arm formats the devices as one set, preloads the hit objects, drops
the devices' page cache, and then, while a fill runs (or none), sends
hits of four kinds, each on a schedule of its own whatever the answers
take (an open loop: a request's time counts from when it was due, so a
stall shows in every request due in it):

  memory   4 KiB, always the same 20 objects: in burrow's memory, of
           4 MiB, which the others pass through (each is kept there,
           and written through to the stores, as production's small
           objects are, then pushed out by the next)
  cached   32 KiB disk hits the page cache has (read once before)
  drive    32 KiB disk hits read from the drive (each asked once, spread
           over a preload four times their number)
  drive1m  1 MiB disk hits read from the drive, the same way

then h2load (16 connections, closed loop) reads the cached objects again
for --h2load-secs: hits a second, and their p50 and p99; "disk" is the
share of them that were disk hits, the rest in memory. "frag" is the
share of disk hits read in fragments (stored as a stream, as the fill
is): 0 when the hit objects are whole records.

The arms:
  none     no fill: the control.
  nostore  the fill's traffic, Cache-Control: no-store: burrow's and the
           origin's work for it, the bytes through, nothing written.
  whole    the fill cacheable, each object streamed whole to one store.
  slice    the fill cacheable, sliced in 4 MiB blocks over the stores.
whole and slice less nostore is what writing costs the hits.

The fill is --fill-clients clients, each reading objects of --fill-size
one after another, at --fill-rate / --fill-clients: steadily, or with
--fill-burst S in bursts, S s of bytes read at once and then a pause
(as curl --limit-rate reads, and a parent's bytes arrive). The
arms run in turn, round after round; each figure is the median of the
rounds.

An arm counts only if: no hit failed and none reached the origin (the
origin answered exactly the fill's requests); the drive kinds were read
from the drive (burrow's read_bytes at least 90% of their bytes); with
nostore, nothing written; with whole and slice, every fill object
written or abandoned, no write failed. "lost" is each round's streams
abandoned, blocks lost and objects dropped (.queue_wait_ms ran out),
"waits" the writes that waited for room in the queue, "wait s" how long
in all. --queue-wait-ms sets burrow's .disk.queue_wait_ms (else its
default). raw-ARM-ROUND.json in the work
directory has each hit's due and end times. A failed gate ends the run.
Whole objects go to one store each, not evenly, so the bench refuses a
fill of which half, with a store's share of the preload, would not fit
in 9/10 of the smallest device: past that, a store's log comes round onto
the hit objects, which then miss (the origin gate).

Writes go through the devices' page cache, and a machine with memory
to spare would hold a short fill there: --writeback S (default 1)
starts the writeback of the devices' dirty pages every S s, as the
kernel does once a sustained fill reaches its dirty limits (0: leave it
to the kernel). "dev MB/s" is what reached the devices, "under MB/s" what reached the drive under a loop device's
backing file (what is still dirty at the end is not counted). Every
figure is of this machine: loop devices on one NVMe, everything on one
box. burrow must be a ReleaseFast build. CPUs as tools/bench.sh: the
proxy N (default 4: 2 cores), the origin the next two, the clients the
8 after, the fill's clients the 4 after those, a physical core at a time.
"fill MB/s" is the fill's rate while the hits were timed.
"""
import argparse
import ctypes
import json
import multiprocessing
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

mp = multiprocessing.get_context("fork")
here = os.path.dirname(os.path.abspath(__file__))
SMALL, LARGE, TINY = 32768, 1048576, 4096
kinds = {"memory": (200, TINY), "cached": (200, SMALL), "drive": (200, SMALL), "drive1m": (25, LARGE)}


def size_arg(s):
    m = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}
    return int(s[:-1]) * m[s[-1].upper()] if s[-1].upper() in m else int(s)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def cpu_order():
    rows = [l.split(",") for l in subprocess.run(["lscpu", "-p=CPU,CORE"], capture_output=True, text=True, check=True).stdout.splitlines() if not l.startswith("#")]
    return [int(c) for c, _ in sorted(rows, key=lambda r: (int(r[1]), int(r[0])))]


class Client:
    """One kept-alive connection; request() returns the status."""

    def __init__(self, port):
        self.port, self.s = port, None

    def request(self, path):
        try:
            if self.s is None:
                self.s = socket.create_connection(("127.0.0.1", self.port), timeout=60)
                self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.s.sendall(("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (path, self.port)).encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = self.s.recv(65536)
                if not d:
                    raise OSError("closed")
                buf += d
            head, _, body = buf.partition(b"\r\n\r\n")
            status, length = int(head[9:12]), 0
            for line in head.split(b"\r\n")[1:]:
                k, _, v = line.partition(b":")
                if k.lower() == b"content-length":
                    length = int(v)
            parts, have = [body], len(body)
            while have < length:
                d = self.s.recv(262144)
                if not d:
                    raise OSError("closed")
                parts.append(d)
                have += len(d)
            self.body = b"".join(parts)
            return status
        except (OSError, ValueError):
            if self.s is not None:
                self.s.close()
            self.s = None
            return 0


def probe(port, kind, rate, paths, begin, out):
    """paths[i] at begin + i / rate, from 32 threads; (due, end, status)."""
    nextup, lock, rows = [0], threading.Lock(), []

    def run():
        c = Client(port)
        while True:
            with lock:
                i = nextup[0]
                nextup[0] += 1
            if len(paths) <= i:
                return
            due = begin + i / rate
            wait = due - time.monotonic()
            if 0 < wait:
                time.sleep(wait)
            status = c.request(paths[i])
            rows.append((due, time.monotonic(), status))

    ts = [threading.Thread(target=run) for _ in range(32)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    out.put((kind, rows))


def pct(v, p):
    return v[min(len(v) - 1, int(len(v) * p))]


def dev_stat(path):
    """sectors read, sectors written of a block device, or of the device a
    file is on."""
    st = os.stat(path)
    d = st.st_rdev if st.st_rdev else st.st_dev
    f = open("/sys/dev/block/%d:%d/stat" % (os.major(d), os.minor(d))).read().split()
    return int(f[2]), int(f[6])


libc = ctypes.CDLL(None, use_errno=True)
libc.sync_file_range.argtypes = [ctypes.c_int, ctypes.c_int64, ctypes.c_int64, ctypes.c_uint]


def writeback(devs, every, stop):
    """Starts the writeback of the devices' dirty pages every EVERY s
    (sync_file_range SYNC_FILE_RANGE_WRITE: no wait, no flush)."""
    fds = [os.open(d, os.O_RDONLY) for d in devs]
    try:
        while not stop.wait(every):
            for fd in fds:
                libc.sync_file_range(fd, 0, 0, 2)
    finally:
        for fd in fds:
            os.close(fd)


def filler(port, kind, size, rate, burst, name, cpus, stop, nbytes, started, errors):
    """One fill client: GETs /KIND/SIZE/NAME-J, J = 0, 1, ..., one after
    another, until STOP (the object it is reading finished first), each
    read at RATE bytes a second (as tools/paced-get.py), steadily or, with
    BURST, BURST s of bytes at once and then a pause, adding what it reads
    to NBYTES as it goes."""
    chunk = max(1, int(rate * burst))
    os.sched_setaffinity(0, cpus)
    buf = bytearray(262144)
    view = memoryview(buf)
    j = 0
    while not stop.is_set():
        with started.get_lock():
            started.value += 1
        s = socket.create_connection(("127.0.0.1", port), timeout=60)
        s.sendall(("GET /%s/%d/%s-%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n" % (kind, size, name, j, port)).encode())
        j += 1
        head = b""
        while b"\r\n\r\n" not in head:
            n = s.recv_into(buf)
            if n == 0:
                break
            head += bytes(view[:n])
        head, _, first = head.partition(b"\r\n\r\n")
        ok = head[9:12] == b"200"
        got, t0 = len(first), time.monotonic()
        with nbytes.get_lock():
            nbytes.value += got
        while ok and got < size:
            due = t0 + (got // chunk * chunk if burst else got) / rate
            now = time.monotonic()
            if now < due:
                time.sleep(due - now)
            n = s.recv_into(view[: min(len(buf), size - got)])
            if n == 0:
                break
            got += n
            with nbytes.get_lock():
                nbytes.value += n
        s.close()
        if not ok or got != size:
            with errors.get_lock():
                errors.value += 1
            return


def backing(dev):
    try:
        return open("/sys/block/%s/loop/backing_file" % os.path.basename(dev)).read().strip()
    except OSError:
        return None


class Run:
    def __init__(self, a):
        self.a = a
        order = cpu_order()
        cpus = lambda first, n: ",".join(str(c) for c in order[first:first + n])
        self.proxy_cpus, self.origin_cpus, self.client_cpus = cpus(0, a.cores), cpus(a.cores, 2), cpus(a.cores + 2, 8)
        self.fill_cpus = cpus(a.cores + 10, 4)
        self.devs = a.devices.split()
        self.under = [b for b in (backing(d) for d in self.devs) if b]
        self.oport, self.port = free_port(), free_port()
        self.origin = subprocess.Popen(["taskset", "-c", self.origin_cpus, sys.executable, "-I", here + "/bench-origin.py", str(self.oport)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while self.get_origin_count(quiet=True) is None:
            time.sleep(0.1)
        self.b = None

    def get_origin_count(self, quiet=False):
        c = Client(self.oport)
        if c.request("/count") != 200:
            if quiet:
                return None
            raise RuntimeError("no origin")
        return int(c.body)

    def configure(self, arm):
        W, a = self.a.work, self.a
        with open(W + "/remap.zon", "w") as f:
            f.write('.{ .retry_num = 0, .retry_codes = .{}, .timeout_ms = 60000, .parent_selection = .round_robin,\n'
                    '   .stats = .{ .allow = .{"127.0.0.1/32"} },\n'
                    '   .rules = .{ .{ .name = "b", .from = "http://127.0.0.1:%d", .slice = %s, .to = .{.{ .url = "http://127.0.0.1:%d" }} } } }\n'
                    % (self.port, "true" if arm == "slice" else "false", self.oport))
        devs = " ".join('"%s",' % d for d in self.devs)
        with open(W + "/burrow.zon", "w") as f:
            f.write('.{ .port = %d, .https_port = 0, .management_port = 0, .stats_path = "/_stats",\n'
                    '   .cache_size_bytes = 4194304,\n'
                    '   .remap_rules_file = "%s/remap.zon",\n'
                    '   .disk = .{ .paths = .{ %s }, .state = "%s/disk.state", .max_streamed_bytes = %d,\n'
                    '              .rewrite_window_pct = 0, .checkpoint_interval_s = 3600%s } }\n'
                    % (self.port, W, devs, W, a.fill_size, "" if a.queue_wait_ms is None else ", .queue_wait_ms = %d" % a.queue_wait_ms))
        try:
            os.unlink(W + "/disk.state")
        except FileNotFoundError:
            pass
        set_id = None
        for d in self.devs:
            cmd = [a.burrow, "-format-disk", d, "-force"] + (["-set", set_id] if set_id else [])
            out = subprocess.run(cmd, capture_output=True, text=True)
            if out.returncode != 0:
                raise RuntimeError(out.stdout + out.stderr)
            if set_id is None:
                m = re.search(r"set ([0-9a-f]{32})", out.stdout + out.stderr)
                if not m:
                    raise RuntimeError("no set id: " + out.stdout + out.stderr)
                set_id = m.group(1)

    def start(self):
        W = self.a.work
        self.log = open(W + "/burrow.log", "w")
        self.b = subprocess.Popen(["taskset", "-c", self.proxy_cpus, self.a.burrow, "-cfg", W + "/burrow.zon"], stdout=self.log, stderr=self.log)
        for _ in range(400):
            if self.b.poll() is not None:
                break
            try:
                if self.stats()["disk"]:
                    return
            except Exception:
                pass
            time.sleep(0.05)
        raise RuntimeError("burrow did not open: " + open(W + "/burrow.log").read()[-2000:])

    def stop(self):
        if self.b:
            self.b.terminate()
            self.b.wait()
            self.b = None

    def stats(self):
        c = Client(self.port)
        if c.request("/_stats") != 200:
            raise RuntimeError("no /_stats")
        return json.loads(c.body)["caches"][0]

    def disk(self):
        return self.stats()["disk"]

    def io(self):
        f = open("/proc/%d/io" % self.b.pid).read()
        return int(f.split("read_bytes: ")[1].split()[0])

    def ticks(self):
        f = open("/proc/%d/stat" % self.b.pid).read().rsplit(")", 1)[1].split()
        return int(f[11]) + int(f[12])

    def h2load(self, name, paths, extra):
        W = self.a.work
        with open("%s/uris.%s" % (W, name), "w") as f:
            f.writelines("http://127.0.0.1:%d%s\n" % (self.port, p) for p in paths)
        cmd = ["taskset", "-c", self.client_cpus, "h2load", "--h1", "-i", f.name] + extra
        return subprocess.run(cmd, capture_output=True, text=True)

    def each(self, name, paths, rps=0):
        """Each of paths once: eight h2loads of one connection (h2load -i
        starts every connection at the top of the list)."""
        W, hs = self.a.work, []
        for k in range(8):
            mine = paths[k::8]
            with open("%s/uris.%s.%d" % (W, name, k), "w") as f:
                f.writelines("http://127.0.0.1:%d%s\n" % (self.port, p) for p in mine)
            hs.append(subprocess.Popen(["taskset", "-c", self.client_cpus, "h2load", "--h1", "-c", "1", "-t", "1", "-n", str(len(mine)), "-i", f.name] + (["--rps=%d" % rps] if rps else []),
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True))
        for h in hs:
            out = h.communicate()[0]
            if " 0 failed" not in out or " 0 errored" not in out:
                raise RuntimeError(name + ": " + out[-1500:])

    def closed(self, paths, rng):
        """Hits for --h2load-secs, closed loop: eight h2loads of two
        connections, each its own order of paths (more than memory holds,
        so most are disk hits). Returns what failed, or ""."""
        W, hs = self.a.work, []
        for k in range(8):
            try:
                os.unlink("%s/h2load.%d.log" % (W, k))  # h2load appends to it
            except FileNotFoundError:
                pass
            mine = paths[:]
            rng.shuffle(mine)
            with open("%s/uris.closed.%d" % (W, k), "w") as f:
                f.writelines("http://127.0.0.1:%d%s\n" % (self.port, p) for p in mine)
            hs.append(subprocess.Popen(["taskset", "-c", self.client_cpus, "h2load", "--h1", "-c", "2", "-t", "1", "-D", str(self.a.h2load_secs),
                                        "-i", f.name, "--log-file", "%s/h2load.%d.log" % (W, k)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True))
        bad = ""
        for h in hs:
            out = h.communicate()[0]
            if " 0 failed" not in out or " 0 errored" not in out:
                bad += out[-600:]
        return bad

    def drained(self, want_written):
        for _ in range(1200):
            d = self.disk()
            if d["queued_bytes"] == 0 and want_written <= d["written"]:
                return d
            time.sleep(0.05)
        raise RuntimeError("the store queue did not drain: %r" % self.disk())

    def drop(self):
        subprocess.run(["taskset", "-c", self.client_cpus, sys.executable, "-I", here + "/drop-cache.py"] + self.devs, check=True, stdout=subprocess.DEVNULL)

    def arm(self, arm, rnd):
        a = self.a
        self.configure(arm)
        stop = threading.Event()
        wb = threading.Thread(target=writeback, args=(self.devs, a.writeback, stop), daemon=True)
        if 0 < a.writeback:
            wb.start()
        self.start()
        try:
            return self.measure(arm, rnd)
        finally:
            self.stop()
            stop.set()
            if 0 < a.writeback:
                wb.join()

    def measure(self, arm, rnd):
        a, secs = self.a, self.a.secs
        rng = random.Random(rnd)
        # The preload: four times the cached and drive objects asked for,
        # spread at random, so a read brings few others into the cache.
        need = {k: kinds[k][0] * secs for k in ("cached", "drive", "drive1m")}
        small = ["/obj/%d/r%d-s%d" % (SMALL, rnd, i) for i in range(4 * (need["cached"] + need["drive"]))]
        large = ["/obj/%d/r%d-l%d" % (LARGE, rnd, i) for i in range(4 * need["drive1m"])]
        # Paced (eight h2loads at RPS each: 256 and 400 MB/s): unpaced, at
        # several GB/s, the preload would wait on the writer.
        self.each("pre", small, 1000)
        self.each("pre", large, 50)
        self.drained(len(small) + len(large))
        ids = rng.sample(range(len(small)), need["cached"] + need["drive"])
        paths = {"cached": [small[i] for i in ids[:need["cached"]]], "drive": [small[i] for i in ids[need["cached"]:]],
                 "drive1m": rng.sample(large, need["drive1m"]),
                 "memory": ["/obj/%d/r%d-hot%d" % (TINY, rnd, i % 20) for i in range(kinds["memory"][0] * secs)]}
        self.drop()
        self.each("warm", paths["cached"])
        c = Client(self.port)
        for p in paths["memory"][:20] * 3:
            c.request(p)

        d0, o0, io0, t0 = self.disk(), self.get_origin_count(), self.io(), self.ticks()
        stop = mp.Event()
        fbytes, fstarted, ferrors = mp.Value("q", 0), mp.Value("q", 0), mp.Value("q", 0)
        fill_kind = {"nostore": "nostore", "whole": "obj", "slice": "obj"}.get(arm)

        fts = []
        if fill_kind:
            fcpus = {int(c) for c in self.fill_cpus.split(",")}
            for k in range(a.fill_clients):
                fts.append(mp.Process(target=filler, args=(self.port, fill_kind, a.fill_size, a.fill_rate / a.fill_clients, a.fill_burst, "r%d-f%d" % (rnd, k),
                                                           fcpus, stop, fbytes, fstarted, ferrors)))
            for p in fts:
                p.start()
        begin = time.monotonic() + (3 if fts else 1)
        out = mp.Queue()
        ps = [mp.Process(target=probe, args=(self.port, k, kinds[k][0], paths[k], begin, out)) for k in kinds]
        for p in ps:
            p.start()
        while time.monotonic() < begin:
            time.sleep(0.001)
        w0 = (time.monotonic(), fbytes.value)
        dv0 = [dev_stat(d) for d in self.devs]
        un0 = [dev_stat(u) for u in self.under[:1]]
        got = dict(out.get() for _ in ps)
        w1 = (time.monotonic(), fbytes.value)
        dv1 = [dev_stat(d) for d in self.devs]
        un1 = [dev_stat(u) for u in self.under[:1]]
        for p in ps:
            p.join()
        h0, s0 = self.ticks(), self.disk()["hits"]
        hl = self.closed(paths["cached"], rng)
        h1, s1 = self.ticks(), self.disk()["hits"]
        stop.set()
        for p in fts:
            p.join()
        started = [fstarted.value]
        if ferrors.value:
            raise RuntimeError("GATE %s round %d: %d fill responses failed or were cut" % (arm, rnd, ferrors.value))
        io1, t1, o1 = self.io(), self.ticks(), self.get_origin_count()
        dw = self.disk()
        d1 = self.drained(0) if fill_kind else self.disk()

        # Gates.
        fail = lambda why: (_ for _ in ()).throw(RuntimeError("GATE %s round %d: %s" % (arm, rnd, why)))
        bad = sum(1 for k in got for r in got[k] if r[2] != 200)
        if bad:
            fail("%d hits failed" % bad)
        if o1 - o0 != started[0]:
            per = [(s["path"], s["stats"]["written"], s["stats"]["objects"]) for s in self.stats()["disk_stores"]]
            fail("the origin answered %d, the fill asked %d; each store's path, written, objects: %r" % (o1 - o0, started[0], per))
        if hl:
            fail("h2load: " + hl)
        want_read = (need["drive"] * SMALL + need["drive1m"] * LARGE) * 0.9
        if io1 - io0 < want_read:
            fail("burrow read %d bytes, the drive kinds %d" % (io1 - io0, want_read / 0.9))
        dd = lambda k: d1[k] - d0[k]
        if arm == "nostore" and dd("written") != 0:
            fail("%d written with no-store" % dd("written"))
        if arm in ("whole", "slice"):
            lost = dd("streams_abandoned") + dd("blocks_lost") + dd("dropped")
            done = dd("streams_written") if arm == "whole" else dd("heads_written")
            if done + dd("streams_abandoned") != started[0] or dd("write_errors"):
                fail("%d of %d fill objects written, %d abandoned, %d write errors" % (done, started[0], dd("streams_abandoned"), dd("write_errors")))
        with open("%s/raw-%s-%d.json" % (a.work, arm, rnd), "w") as f:
            json.dump({"begin": begin, "got": got}, f)
        lat = {}
        for k in kinds:
            v = sorted((e - due) * 1000 for due, e, s in got[k])
            lat[k] = (pct(v, 0.5), pct(v, 0.99), pct(v, 0.999), v[-1])
        hreq = []
        for k in range(8):
            for line in open("%s/h2load.%d.log" % (a.work, k)):
                hreq.append(int(line.split()[2]) / 1000)
        hreq.sort()
        el = w1[0] - w0[0]
        return {
            "lat": lat,
            "hits_s": len(hreq) / a.h2load_secs, "disk_share": (s1 - s0) / max(1, len(hreq)), "h_p50": pct(hreq, 0.5), "h_p99": pct(hreq, 0.99),
            "cpu_10k": (h1 - h0) / os.sysconf("SC_CLK_TCK") / max(1, len(hreq)) * 10000,
            "fill_MBs": (w1[1] - w0[1]) / (w1[0] - w0[0]) / 1e6,
            "dev_MBs": sum(b[1] - a_[1] for a_, b in zip(dv0, dv1)) * 512 / el / 1e6,
            "under_MBs": sum(b[1] - a_[1] for a_, b in zip(un0, un1)) * 512 / el / 1e6,
            "waits": dd("queue_waits"), "wait_s": dd("queue_wait_ms") / 1000, "fragmented": (dw["fragmented_hits"] - d0["fragmented_hits"]) / max(1, dw["hits"] - d0["hits"]), "lost": dd("streams_abandoned") + dd("blocks_lost") + dd("dropped"),
        }


def med(v):
    v = sorted(v)
    return v[len(v) // 2]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--burrow", required=True)
    p.add_argument("--devices", required=True)
    p.add_argument("--secs", type=int, default=15)
    p.add_argument("--h2load-secs", type=int, default=8)
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--fill-rate", type=size_arg, default=size_arg("400M"))
    p.add_argument("--fill-size", type=size_arg, default=size_arg("256M"))
    p.add_argument("--fill-clients", type=int, default=4)
    p.add_argument("--arms", default="none,nostore,whole,slice")
    p.add_argument("--cores", type=int, default=4)
    p.add_argument("--work")
    p.add_argument("--writeback", type=float, default=1.0)
    p.add_argument("--fill-burst", type=float, default=0.0)
    p.add_argument("--queue-wait-ms", type=int)
    a = p.parse_args()
    a.work = a.work or tempfile.mkdtemp(prefix="bench-hit-fill.")
    os.makedirs(a.work, exist_ok=True)
    arms = a.arms.split(",")
    sizes = []
    for d in a.devices.split():
        fd = os.open(d, os.O_RDONLY)
        sizes.append(os.lseek(fd, 0, os.SEEK_END))
        os.close(fd)
    # Whole objects go to one store each, not evenly: a store may get half
    # the fill. Beside its share of the preload, that must fit in 9/10 of
    # the smallest, or the fill comes round onto the hit objects.
    fill_max = a.fill_rate * (a.secs + a.h2load_secs + 5) + a.fill_size * a.fill_clients
    preload = 4 * a.secs * (kinds["cached"][0] * SMALL + kinds["drive"][0] * SMALL + kinds["drive1m"][0] * LARGE)
    if min(sizes) * 9 // 10 < fill_max // 2 + preload // len(sizes):
        sys.exit("half the fill (up to %d MiB) and a store's share of the preload are more than 9/10 of the smallest device (%d MiB): fewer --secs or a lower --fill-rate"
                 % (fill_max // 2 // 1048576, min(sizes) // 1048576))
    r = Run(a)
    res = {arm: [] for arm in arms}
    try:
        for rnd in range(a.rounds):
            for arm in arms:
                x = r.arm(arm, rnd)
                res[arm].append(x)
                print("round %d %-8s %s" % (rnd, arm, json.dumps(x)), file=sys.stderr, flush=True)
    finally:
        r.stop()
        r.origin.terminate()
        r.origin.wait()
    with open(a.work + "/results.json", "w") as f:
        json.dump(res, f)
    print("medians of %d rounds; hit times in ms, from when each was due" % a.rounds)
    print("%-8s %-8s %8s %8s %8s %8s" % ("arm", "kind", "p50", "p99", "p99.9", "max"))
    for arm in arms:
        for k in kinds:
            print("%-8s %-8s %8.2f %8.2f %8.2f %8.1f" % ((arm, k) + tuple(med([x["lat"][k][i] for x in res[arm]]) for i in range(4))))
    print()
    print("%-8s %9s %8s %8s %10s %9s %9s %9s %6s %6s %6s %5s %5s" % ("arm", "hits/s", "p50", "p99", "cpu-s/10k", "fill MB/s", "dev MB/s", "under", "waits", "wait s", "lost", "frag", "disk"))
    for arm in arms:
        m = lambda k: med([x[k] for x in res[arm]])
        print("%-8s %9.0f %8.2f %8.2f %10.2f %9.0f %9.0f %9.0f %6d %6.1f %6s %5.2f %5.2f" % (arm, m("hits_s"), m("h_p50"), m("h_p99"), m("cpu_10k"), m("fill_MBs"), m("dev_MBs"), m("under_MBs"), m("waits"), m("wait_s"),
                                                                       ",".join(str(x["lost"]) for x in res[arm]), m("fragmented"), m("disk_share")))


if __name__ == "__main__":
    main()
