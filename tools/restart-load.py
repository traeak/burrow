#!/usr/bin/env python3
"""Load for tools/bench-restart.sh: GETs of /obj/SIZE/N with N drawn from a
Zipf distribution over KEYS keys, from THREADS threads on kept-alive
connections, until the file STOP exists. Each second it prints one line:

    t req fail retried mem disk miss

t is seconds since start; req and fail are this client's answered and
failed requests (a refused or reset connection, any non-200) in that
second; retried, those sent again once on a new connection because a
kept-alive one closed before any of the response came (as clients do,
RFC 9112 9.6), and answered then; mem, disk and miss are burrow's own counts in that second (from
its /_stats; a restart starts them again from 0).

With MODE "fresh", each request is on a new connection (none is sent
again): what a closed port, or a connection accepted by no one, fails.
With "tls", the same over HTTPS, whatever the certificate.

usage: restart-load.py PORT SIZE KEYS ZIPF_S THREADS STOP [MODE]
"""
import bisect
import http.client
import json
import os
import random
import ssl
import sys
import threading
import time

port, size, keys, s, threads, stop = (int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]),
                                      float(sys.argv[4]), int(sys.argv[5]), sys.argv[6])
mode = sys.argv[7] if 7 < len(sys.argv) else ""
fresh = mode in ("fresh", "tls")
tls = ssl._create_unverified_context() if mode == "tls" else None


def connect(timeout):
    if tls:
        return http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=tls)
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)


# The Zipf CDF over 1..keys.
weights = [1.0 / (k ** s) for k in range(1, keys + 1)]
total = sum(weights)
cdf = []
acc = 0.0
for w in weights:
    acc += w / total
    cdf.append(acc)

lock = threading.Lock()
ok = 0
failed = 0
retried = 0


class Unanswered(Exception):
    """The connection closed before any of the response came."""


def get(conn, path):
    conn.request("GET", path)
    try:
        r = conn.getresponse()
    except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError) as e:
        raise Unanswered() from e
    r.read()
    return r


def worker(seed):
    global ok, failed, retried
    rnd = random.Random(seed)
    conn = None
    used = 0  # requests answered on conn
    while not os.path.exists(stop):
        n = bisect.bisect_left(cdf, rnd.random()) + 1
        path = "/obj/%d/%d" % (size, n)
        again = False
        try:
            if conn is None:
                conn = connect(10)
                used = 0
            try:
                r = get(conn, path)
            except (Unanswered, BrokenPipeError, ConnectionResetError):
                if used == 0:
                    raise
                # A kept-alive connection the server closed: once more,
                # on a new one.
                conn.close()
                conn = connect(10)
                used = 0
                again = True
                r = get(conn, path)
            used += 1
            good = r.status == 200
            if fresh or r.getheader("Connection", "").lower() == "close":
                conn.close()
                conn = None
        except Exception:
            good = False
            if conn is not None:
                conn.close()
            conn = None
            time.sleep(0.01)
        with lock:
            if good:
                ok += 1
                if again:
                    retried += 1
            else:
                failed += 1


def stats():
    try:
        c = connect(2)
        c.request("GET", "/_stats")
        s = json.loads(c.getresponse().read())
        c.close()
        r = s["requests"]
        return (r["mem_hit"] + r["mem_revalidated"] + r["mem_stale"],
                r["disk_hit"] + r["disk_revalidated"] + r["disk_stale"],
                r["miss"])
    except Exception:
        return None


for i in range(threads):
    threading.Thread(target=worker, args=(i,), daemon=True).start()

t0 = time.time()
last = stats() or (0, 0, 0)
last_ok = last_failed = last_retried = 0
tick = t0
while not os.path.exists(stop):
    tick += 1.0
    time.sleep(max(0.0, tick - time.time()))
    now = stats()
    with lock:
        o, f, rt = ok, failed, retried
    if now is None:
        d = ("-", "-", "-")
    else:
        # Counters started again (a restart): count from 0.
        d = tuple(n - l if l <= n else n for n, l in zip(now, last))
        last = now
    print("%d %d %d %d %s %s %s" % (round(tick - t0), o - last_ok, f - last_failed, rt - last_retried, *d), flush=True)
    last_ok, last_failed, last_retried = o, f, rt
