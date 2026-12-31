#!/usr/bin/env python3
"""Prints TCP ports of 127.0.0.1 that nothing uses (one, or as many as its
argument says), for a check to listen on.

Not those the kernel picks (bind to port 0): they are of the range it also
gives outgoing connections (net.ipv4.ip_local_port_range, 32768 to 60999),
so one made while a check restarts burrow can take burrow's port, and burrow
fails to start: AddressInUse. The checks with ports of their own have them
below 20000.

Looked for from where the clock says, a port a millisecond: no two calls
within 11 s begin at the same one, though neither has bound its port yet.
"""
import socket, sys, time

low, high = 21000, 32000
want = int(sys.argv[1]) if 1 < len(sys.argv) else 1
start = time.monotonic_ns() // 1_000_000
found = []
for i in range(high - low):
    port = low + (start + i) % (high - low)
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            continue
    found.append(port)
    if len(found) == want:
        break
else:
    raise SystemExit("no free port")
print(*found)
