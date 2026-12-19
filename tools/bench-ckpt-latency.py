#!/usr/bin/env python3
"""Request latency while a checkpoint runs (docs/benchmarks.md, "Latency
during a checkpoint"). A store of SIZE is formatted for AVG and filled
with 4 KiB objects at each RATE a second (h2load, 8 clients), checkpoints
every INTERVAL s, while a probe sends requests of five kinds, each on a
schedule of its own whatever the answers take (an open loop: a request's
time counts from when it was due, so a stall shows in every request due
in it):

  memory  a hit in memory, always the same few objects
  cached  a disk hit the page cache has (read once before the probe, and
          out of burrow's memory by the fill)
  drive   a disk hit read from the drive (dropped from the page cache
          before the probe; each object asked for once)
  miss    a key of its own, from the origin
  post    an unsafe request for a stored object: answered once the
          store's record of the invalidation is written

/_stats and the drive's counters are read every 50 ms. Each request is
put in the phase it overlaps: "sync" (a checkpoint's two syncs), else
"write" (its blocks copied and written), else "between". The first
checkpoint after the probe starts is left out, with its requests: it
writes the area whole, or the preload's blocks; the second too if it is
the second since the open, which writes the other area whole (stores
dropped and the most queued, in the first line, do count them). An INTERVAL of 3600 is
the control: the same fill without a checkpoint.

usage: tools/bench-ckpt-latency.py WORKDIR SIZE AVG INTERVAL SECONDS RATE...
  (needs h2load; BURROW=path runs another burrow binary; RAW=dir keeps the
  samples.) The store is a file in WORKDIR, which must not exist, and is
  removed at the end.
"""
import json
import multiprocessing
import os
import random
import shutil
import socket
import subprocess
import sys
import threading
import time

mp = multiprocessing.get_context("fork")
here = os.path.dirname(os.path.abspath(__file__))
burrow = os.environ.get("BURROW", os.path.join(here, "../zig-out/bin/burrow"))
raw = os.environ.get("RAW")
kinds = {"memory": 200, "cached": 200, "drive": 200, "miss": 100, "post": 20}  # a second
OBJ, CLIENTS = 4096, 8
phases = ("between", "write", "sync")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Client:
    """One kept-alive connection; request() returns the status."""

    def __init__(self, port):
        self.port, self.s = port, None

    def request(self, method, path):
        try:
            if self.s is None:
                self.s = socket.create_connection(("127.0.0.1", self.port), timeout=60)
                self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            extra = "Content-Length: 0\r\n" if method == "POST" else ""
            self.s.sendall(("%s %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n%s\r\n" % (method, path, self.port, extra)).encode())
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
                d = self.s.recv(65536)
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
    """paths[i] at begin + i / rate, from 64 threads; (due, end, status)."""
    method = "POST" if kind == "post" else "GET"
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
            status = c.request(method, paths[i])
            rows.append((due, time.monotonic(), status))

    ts = [threading.Thread(target=run) for _ in range(64)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    out.put((kind, rows))


def disk_stats(c):
    if c.request("GET", "/_stats") != 200:
        raise RuntimeError("no /_stats")
    return [x for x in json.loads(c.body)["caches"] if x["name"] == ""][0]["disk"]


def drive_counters(dev):
    """reads, ms reading, sectors written of the block device."""
    try:
        f = open("/sys/dev/block/%d:%d/stat" % (os.major(dev), os.minor(dev))).read().split()
        return int(f[0]), int(f[3]), int(f[6])
    except OSError:
        return 0, 0, 0


def sample(port, dev, stop, out):
    c, rows = Client(port), []
    while not stop.is_set():
        d = disk_stats(c)
        rows.append((time.monotonic(), d, drive_counters(dev)))
        time.sleep(0.05)
    out.put(rows)


def fill(W, port, name, paths_of, per, rate):
    hs = []
    for k in range(CLIENTS):
        with open("%s/uris.%s.%d" % (W, name, k), "w") as f:
            f.writelines("http://127.0.0.1:%d%s\n" % (port, p) for p in paths_of(k))
        hs.append(["h2load", "--h1", "-c", "1", "-t", "1", "--rps=%d" % (rate // CLIENTS), "-n", str(per), "-i", f.name])
    return [subprocess.Popen(h, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for h in hs]


def pct(v, p):
    return v[min(len(v) - 1, int(len(v) * p))]


def run(W, size, avg, interval, secs, rate):
    procs = []
    store = W + "/store"
    try:
        origins = [free_port() for _ in range(5)]
        for p in origins:
            procs.append(subprocess.Popen([sys.executable, here + "/bench-origin.py", str(p)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        port = free_port()
        urls = " ".join('.{ .url = "http://127.0.0.1:%d" },' % p for p in origins)
        with open(W + "/remap.zon", "w") as f:
            f.write('.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 60000,\n'
                    '   .rules = .{ .{ .name = "o", .from = "http://127.0.0.1:%d", .to = .{ %s } } } }\n' % (port, urls))
        with open(W + "/burrow.zon", "w") as f:
            f.write('.{ .port = %d, .https_port = 0, .management_port = 0, .stats_path = "/_stats",\n'
                    '   .remap_rules_file = "%s/remap.zon", .cache_size_bytes = 67108864,\n'
                    '   .disk = .{ .path = "%s", .checkpoint_interval_s = %d } }\n' % (port, W, store, interval))
        subprocess.run([burrow, "-format-disk", store, size, "-avg-object", avg, "-force"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(W + "/b.out", "w") as f:
            b = subprocess.Popen([burrow, "-cfg", W + "/burrow.zon"], stdout=f, stderr=f)
        procs.append(b)
        while "open after" not in open(W + "/b.out").read():
            if b.poll() is not None:
                raise RuntimeError(open(W + "/b.out").read())
            time.sleep(0.01)

        # The preload: four times what is asked for, the asked spread
        # over it at random, so a read brings few others into the cache.
        need = {k: kinds[k] * secs for k in ("cached", "drive", "post")}
        per = 4 * sum(need.values()) // CLIENTS
        pre = lambda i: "/obj/%d/pre-%d" % (OBJ, i)
        for h in fill(W, port, "pre", lambda k: (pre(i) for i in range(k * per, (k + 1) * per)), per, 12000):
            h.wait()
        c = Client(port)
        while disk_stats(c)["queued_bytes"] != 0:
            time.sleep(0.1)
        ids = random.Random(1).sample(range(CLIENTS * per), sum(need.values()))
        paths = {}
        for k, n in need.items():
            paths[k], ids = [pre(i) for i in ids[:n]], ids[n:]
        fd = os.open(store, os.O_RDWR)
        os.fsync(fd)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        os.close(fd)
        # In the page cache again; from burrow's memory the fill, or
        # these, push them out (64 MiB; the last of these are asked last).
        warm = paths["cached"]
        for h in fill(W, port, "warm", lambda k: warm[k::CLIENTS], len(warm) // CLIENTS, 40000):
            h.wait()
        paths["memory"] = ["/obj/%d/hot-%d" % (OBJ, i % 20) for i in range(kinds["memory"] * secs)]
        paths["miss"] = ["/obj/%d/miss-%d" % (OBJ, i) for i in range(kinds["miss"] * secs)]
        for p in paths["memory"][:20] * 3:
            c.request("GET", p)

        dev = os.stat(store).st_dev
        out, sout, stop = mp.Queue(), mp.Queue(), mp.Event()
        io0 = open("/proc/%d/io" % b.pid).read()
        per = rate * secs // CLIENTS
        sp = mp.Process(target=sample, args=(port, dev, stop, sout))
        sp.start()
        hs = fill(W, port, "fill", lambda k: ("/obj/%d/f-%d" % (OBJ, i) for i in range(k * per, (k + 1) * per)), per, rate)
        begin = time.monotonic() + 1
        ps = [mp.Process(target=probe, args=(port, k, r, paths[k], begin, out)) for k, r in kinds.items()]
        for p in ps:
            p.start()
        got = dict(out.get() for _ in ps)
        for p in ps:
            p.join()
        ended = time.monotonic()
        stop.set()
        rows = sout.get()
        sp.join()
        for h in hs:
            h.terminate()
            h.wait()
        io1 = open("/proc/%d/io" % b.pid).read()
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in procs:
            p.wait()
        shutil.rmtree(W)
        os.mkdir(W)
    if raw:
        with open("%s/latency-%s-%d-%d.json" % (raw, size, interval, rate), "w") as f:
            json.dump({"got": got, "rows": rows, "begin": begin}, f)
    report(rate, interval, got, rows, begin, io0, io1)


def report(rate, interval, got, rows, begin, io0, io1):
    rb = lambda s: int(s.split("read_bytes: ")[1].split()[0])
    d = lambda k: rows[-1][1][k] - rows[0][1][k]
    print("\n== fill %d/s, checkpoints every %d s: %.0f writes/s, %d stores dropped, at most %.1f MiB queued, %d disk hits (%d from the queue), %.1f KiB read from the drive a drive request" % (
        rate, interval, (rows[-1][1]["written"] - rows[0][1]["written"]) / (rows[-1][0] - rows[0][0]), d("dropped"),
        max(r[1]["queued_bytes"] for r in rows) / 1048576, d("hits"), d("queued_hits"), (rb(io1) - rb(io0)) / 1024 / len(got["drive"])))
    # A checkpoint: its end is the sample its count rose in.
    cps = []
    for p, r in zip(rows, rows[1:]):
        if p[1]["checkpoints_written"] < r[1]["checkpoints_written"]:
            t = r[1]["checkpoint_last_us"] / 1e6
            cps.append((r[0] - t, r[0] - r[1]["checkpoint_last_sync_us"] / 1e6, r[0], r[1]["checkpoint_blocks"]))
    start = begin
    out = max(1, 2 - rows[0][1]["checkpoints_written"])
    for n, (a, s, e, blocks) in enumerate(cps):
        was = cps[n - 1][3] if 0 < n else rows[0][1]["checkpoint_blocks"]
        print("checkpoint at %.0f s: %d blocks, %.1f s, %.1f s of it in syncs%s" % (a - begin, blocks - was, e - a, e - s, " (left out)" if n < out else ""))
    if cps:
        start = cps[min(out, len(cps)) - 1][2]

    def phase(t0, t1):
        for a, s, e, _ in cps[out:]:
            if s < t1 and t0 < e:
                return "sync"
        for a, s, e, _ in cps[out:]:
            if a < t1 and t0 < s:
                return "write"
        return "between"

    print("%-7s %-8s %7s %8s %8s %8s %8s %8s %6s" % ("kind", "phase", "n", "p50 ms", "p99", "p99.9", "max", "over100", "failed"))
    for kind in kinds:
        by = {p: [] for p in phases}
        bad = dict.fromkeys(phases, 0)
        for due, end, status in got[kind]:
            if due < start:
                continue
            p = phase(due, end)
            if status not in (200, 204):
                bad[p] += 1
                continue
            by[p].append((end - due) * 1000)
        for p in phases:
            v = sorted(by[p])
            if v or bad[p]:
                v = v or [0.0]
                print("%-7s %-8s %7d %8.2f %8.2f %8.2f %8.1f %8d %6d" % (kind, p, len(v), pct(v, 0.5), pct(v, 0.99), pct(v, 0.999), v[-1], sum(1 for x in v if 100 < x), bad[p]))
    # The drive in each phase: reads, their mean time, MB written a second.
    tot = {p: [0.0, 0, 0, 0] for p in phases}
    for p, r in zip(rows, rows[1:]):
        if p[0] < start:
            continue
        t = tot[phase(p[0], r[0])]
        t[0] += r[0] - p[0]
        for i in range(3):
            t[i + 1] += r[2][i] - p[2][i]
    for p in phases:
        t = tot[p]
        if 0 < t[0]:
            print("drive   %-8s %.0f s, %.0f reads/s, %.2f ms a read, %.0f MB/s written" % (p, t[0], t[1] / t[0], t[2] / max(1, t[1]), t[3] * 512 / 1e6 / t[0]))
    sys.stdout.flush()


def main():
    W, size, avg, interval, secs = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
    os.mkdir(W)
    try:
        for rate in sys.argv[6:]:
            run(W, size, avg, interval, secs, int(rate))
    finally:
        shutil.rmtree(W, ignore_errors=True)


if __name__ == "__main__":
    main()
