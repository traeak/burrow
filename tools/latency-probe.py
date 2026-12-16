#!/usr/bin/env python3
"""Latency of a burrow while something else happens in it (a store's
open): CONNS kept-alive connections each GET PATH in a loop until STOP
exists, then print, per connection, its requests, its slowest one and
how many took over 100 ms, and the slowest of all.

usage: latency-probe.py PORT CONNS PATH STOP
"""
import http.client
import os
import sys
import threading
import time

port, conns, path, stop = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
results = [None] * conns


def run(i):
    n = slow = fail = 0
    worst = 0.0
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    while not os.path.exists(stop):
        t = time.monotonic()
        try:
            c.request("GET", path)
            r = c.getresponse()
            r.read()
        except Exception:
            fail += 1
            c.close()
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            continue
        d = time.monotonic() - t
        n += 1
        worst = max(worst, d)
        if 0.1 < d:
            slow += 1
        time.sleep(0.002)
    results[i] = (n, worst, slow, fail)


ts = [threading.Thread(target=run, args=(i,)) for i in range(conns)]
for t in ts:
    t.start()
for t in ts:
    t.join()
for i, (n, worst, slow, fail) in enumerate(results):
    print("conn %d: %d requests, slowest %.0f ms, %d over 100 ms, %d failed" % (i, n, worst * 1000, slow, fail))
print("slowest of all: %.0f ms" % (max(r[1] for r in results) * 1000))
