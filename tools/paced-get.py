#!/usr/bin/env python3
"""GETs a URL and reads its body at a steady rate, for tools/bench-slice.sh's
fill: curl's --limit-rate reads in bursts and sleeps between them, so the
socket buffers fill and burrow reads tens of MiB at once.

    paced-get.py PORT PATH RATE_BYTES_PER_S

Reads in 256 KiB pieces, never ahead of the rate. Prints the body's bytes
and the seconds taken; exits 1 unless the answer is a 200 with all of its
Content-Length.
"""
import socket, sys, time

port, path, rate = int(sys.argv[1]), sys.argv[2], float(sys.argv[3])
s = socket.create_connection(("127.0.0.1", port))
s.sendall(("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n" % (path, port)).encode())
t0 = time.monotonic()
buf = bytearray(256 * 1024)
view = memoryview(buf)
head = b""
while b"\r\n\r\n" not in head:
    n = s.recv_into(buf)
    if n == 0: sys.exit("closed in the head")
    head += bytes(view[:n])
head, _, first = head.partition(b"\r\n\r\n")
lines = head.split(b"\r\n")
if lines[0].split()[1] != b"200": sys.exit("status: %r" % lines[0])
length = None
for l in lines[1:]:
    k, _, v = l.partition(b":")
    if k.strip().lower() == b"content-length": length = int(v)
if length is None: sys.exit("no Content-Length")
got = len(first)
while got < length:
    due = t0 + got / rate
    now = time.monotonic()
    if now < due: time.sleep(due - now)
    n = s.recv_into(view[: min(len(buf), length - got)])
    if n == 0: break
    got += n
el = time.monotonic() - t0
print(got, "%.3f" % el)
sys.exit(0 if got == length else 1)
