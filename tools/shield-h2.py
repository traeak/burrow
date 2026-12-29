#!/usr/bin/env python3
"""HTTP/2 client (cleartext, prior knowledge) for tools/check-shield.sh.

usage: shield-h2.py PORT FROM HOST WHAT N
  FROM     the loopback address to come from
  WHAT     reset: N requests, each reset at once (CANCEL)
           quiet: N requests for /slow, each reset at once with NO_ERROR
           bad: N requests without a path (malformed, RFC 9113 8.3.1)
           many: N requests at once, never read, past the streams allowed
           leaving: N requests after a GOAWAY of the client's own
           full: N requests, 8 at once, each sent as soon as another ends
           big: N requests whose header lists are too large (431)
           cut: N requests one after another for /cut, whose parent breaks
           off the body, so that burrow resets each stream
Prints "open" if the connection still answers a PING after them, else
"closed"; then how many resets burrow sent.
"""
import socket
import struct
import sys

import hpack

port, src, host, what, count = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
s = socket.create_connection(("127.0.0.1", port), timeout=10, source_address=(src, 0))
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
enc = hpack.Encoder()
resets = 0


def frame(kind, flags, stream, payload=b""):
    return struct.pack("!I", len(payload))[1:] + bytes([kind, flags]) + struct.pack("!I", stream) + payload


def headers(stream, path, more=()):
    fields = [(":method", "GET"), (":scheme", "http"), (":authority", "%s:%d" % (host, port))]
    if path:
        fields.append((":path", path))
    block = enc.encode(fields + list(more), huffman=False)
    parts = [block[i : i + 16000] for i in range(0, len(block), 16000)]
    out = frame(1, 1 | (4 if len(parts) == 1 else 0), stream, parts[0])
    for i, p in enumerate(parts[1:], 2):
        out += frame(9, 4 if i == len(parts) else 0, stream, p)
    return out


buf = b""


def read():
    """The next frame; None when the connection has ended."""
    global buf, resets
    while len(buf) < 9 or len(buf) < 9 + int.from_bytes(buf[:3], "big"):
        try:
            d = s.recv(65536)
        except ConnectionError:
            return None
        if not d:
            return None
        buf += d
    n = int.from_bytes(buf[:3], "big")
    f = (buf[3], buf[4], int.from_bytes(buf[5:9], "big"), buf[9 : 9 + n])
    buf = buf[9 + n :]
    if f[0] == 3:
        resets += 1
    return f


state = "open"
try:
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, struct.pack("!HI", 4, 2**31 - 1)) + frame(4, 1, 0))
    s.sendall(frame(8, 0, 0, struct.pack("!I", 2**31 - 1 - 65535)))
    if what == "leaving":
        s.sendall(frame(7, 0, 0, struct.pack("!II", 0, 0)))
    for i in range(count):
        n = 2 * i + 1
        if what == "reset":
            s.sendall(headers(n, "/ok") + frame(3, 0, n, struct.pack("!I", 8)))
        elif what == "quiet":
            s.sendall(headers(n, "/slow") + frame(3, 0, n, struct.pack("!I", 0)))
        elif what == "bad":
            s.sendall(headers(n, None))
        elif what == "many":
            s.sendall(headers(n, "/slow"))
        elif what == "leaving":
            s.sendall(headers(n, "/ok"))
        elif what == "full":
            s.sendall(headers(n, "/ok"))
            while 7 <= i:
                f = read()
                if f is None:
                    raise ConnectionError
                if f[0] == 3 or f[1] & 1 and f[0] in (0, 1):
                    break
        elif what == "big":
            s.sendall(headers(n, "/ok", [("x-%d" % k, "v" * 8000) for k in range(12)]))
        else:
            s.sendall(headers(n, "/cut"))
            while True:
                f = read()
                if f is None:
                    raise ConnectionError
                if f[2] == n and (f[0] == 3 or f[1] & 1 and f[0] in (0, 1)):
                    break
    s.sendall(frame(6, 0, 0, b"12345678"))
    while True:
        f = read()
        if f is None:
            state = "closed"
            break
        if f[0] == 6 and f[1] & 1:
            break
except ConnectionError:
    state = "closed"
print(state)
print(resets)
