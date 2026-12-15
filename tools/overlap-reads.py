#!/usr/bin/env python3
"""For tools/check-handover.sh: connections to the old burrow opened before
a hand-over; once GO-FILE appears (the successor has written over part of
the stores), each asks for /rnd/SIZE/N, N = 1..COUNT, and checks the body
byte for byte; the last asks for the old burrow's /_stats.

usage: overlap-reads.py PORT SIZE COUNT GO-FILE STATS-OUT
Prints one line an object: N ok|wrong|fail WHY; writes the stats JSON."""
import hashlib, os, socket, sys, time

port, size, count, go, stats_out = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5]

def rnd(size, n):
    out = bytearray()
    h = hashlib.sha256(str(n).encode()).digest()
    while len(out) < size:
        h = hashlib.sha256(h).digest()
        out += h
    return bytes(out[:size])

def get(s, path):
    s.sendall(("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (path, port)).encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        b = s.recv(65536)
        if not b:
            raise OSError("closed before the head")
        buf += b
    head, body = buf.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    status = int(lines[0].split(b" ")[1])
    length = None
    for l in lines[1:]:
        k, _, v = l.partition(b":")
        if k.strip().lower() == b"content-length":
            length = int(v.strip())
    if length is None:
        raise OSError("no Content-Length")
    while len(body) < length:
        b = s.recv(65536)
        if not b:
            raise OSError("closed after %d of %d bytes" % (len(body), length))
        body += b
    return status, body[:length]

conns = [socket.create_connection(("127.0.0.1", port), timeout=30) for _ in range(count + 1)]
print("connected", flush=True)
while not os.path.exists(go):
    time.sleep(0.01)
for n in range(1, count + 1):
    try:
        status, body = get(conns[n - 1], "/rnd/%d/%d" % (size, n))
        if status != 200:
            print(n, "fail", "status", status, flush=True)
        elif body == rnd(size, n):
            print(n, "ok", flush=True)
        else:
            print(n, "wrong", flush=True)
    except OSError as e:
        print(n, "fail", e, flush=True)
try:
    _, body = get(conns[count], "/_stats")
    open(stats_out, "wb").write(body)
except OSError as e:
    print("stats fail", e, flush=True)
