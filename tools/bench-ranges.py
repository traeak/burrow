#!/usr/bin/env python3
"""Random Range requests for tools/bench-slice.sh: CONNS kept-alive
connections, COUNT requests in all, each for LEN bytes at an offset drawn
with SEED (the same offsets every run) from 0 to SIZE - LEN, of the paths
in turn. Prints: requests, bytes, p50, p99 and max latency in ms, and how
many answers were wrong (not a 206 of LEN bytes).

usage: bench-ranges.py PORT PATH[,PATH...] SIZE LEN COUNT CONNS SEED
"""
import http.client
import random
import sys
import threading
import time

port = int(sys.argv[1])
paths = sys.argv[2].split(",")
size, length, count, conns, seed = (int(a) for a in sys.argv[3:8])
rng = random.Random(seed)
jobs = [(paths[i % len(paths)], rng.randrange(0, size - length + 1)) for i in range(count)]
lat = []
bad = [0]
total = [0]
lock = threading.Lock()


def run(k):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    mine, wrong, got = [], 0, 0
    for path, at in jobs[k::conns]:
        t = time.monotonic()
        c.request("GET", path, headers={"Range": "bytes=%d-%d" % (at, at + length - 1)})
        r = c.getresponse()
        b = r.read()
        mine.append(time.monotonic() - t)
        got += len(b)
        if r.status != 206 or len(b) != length:
            wrong += 1
    with lock:
        lat.extend(mine)
        bad[0] += wrong
        total[0] += got


threads = [threading.Thread(target=run, args=(k,)) for k in range(conns)]
for t in threads:
    t.start()
for t in threads:
    t.join()
lat.sort()
n = len(lat)
print(n, total[0], "%.2f" % (lat[n // 2] * 1000), "%.2f" % (lat[min(n - 1, n * 99 // 100)] * 1000), "%.2f" % (lat[-1] * 1000), bad[0])
