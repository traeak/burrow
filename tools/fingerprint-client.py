#!/usr/bin/env python3
"""TLS client for tools/check-fingerprints.sh, and an implementation of JA3
and JA4 apart from burrow's (src/plugins/jax_fingerprint) to compare it with.

Makes an HTTPS request, and prints the JA3 and the JA4 of the ClientHello it
sent, worked out from its bytes, then the response's body.

usage: fingerprint-client.py CA PORT HOST PATH [split] [tls1.2] [noalpn]
  split    the hello in TLS records of 100 bytes
  tls1.2   nothing newer offered
  noalpn   no ALPN extension
"""
import hashlib
import socket
import ssl
import struct
import sys

ca, port, host, path = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
opts = sys.argv[5:]


def grease(v):
    return v in {0x0A0A + 0x1010 * i for i in range(16)}


def u16s(b):
    return [v for (v,) in struct.iter_unpack("!H", b) if not grease(v)]


def fingerprints(hello):
    """(JA3, JA4) of a ClientHello message, header included."""
    version = struct.unpack("!H", hello[4:6])[0]
    p = 38 + 1 + hello[38]
    n = struct.unpack("!H", hello[p : p + 2])[0]
    ciphers = u16s(hello[p + 2 : p + 2 + n])
    p += 2 + n
    p += 1 + hello[p]
    p += 2
    exts = []
    while p < len(hello):
        t, n = struct.unpack("!HH", hello[p : p + 4])
        exts.append((t, hello[p + 4 : p + 4 + n]))
        p += 4 + n
    exts = [(t, b) for t, b in exts if not grease(t)]
    by = dict(exts)
    dash = lambda vs: "-".join(str(v) for v in vs)
    ja3 = "%d,%s,%s,%s,%s" % (
        version, dash(ciphers), dash(t for t, _ in exts), dash(u16s(by.get(10, b"")[2:])), dash(by.get(11, b"")[1:]))
    top = max(u16s(by[43][1:])) if 43 in by else version
    alpn = by[16][3 : 3 + by[16][2]].decode() if 16 in by else ""
    a = "t%s%s%02d%02d%s" % (
        {0x0304: "13", 0x0303: "12"}[top], "d" if 0 in by else "i", len(ciphers), len(exts), alpn[0] + alpn[-1] if alpn else "00")
    h = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12]
    b = h(",".join(sorted("%04x" % c for c in ciphers)))
    c = h(",".join(sorted("%04x" % t for t, _ in exts if t not in (0, 16))) + "_" + ",".join("%04x" % s for s in u16s(by[13][2:])))
    return hashlib.md5(ja3.encode()).hexdigest(), "%s_%s_%s" % (a, b, c)


ctx = ssl.create_default_context(cafile=ca)
if "tls1.2" in opts:
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
if "noalpn" not in opts:
    ctx.set_alpn_protocols(["http/1.1"])
inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
tls = ctx.wrap_bio(inb, outb, server_hostname=host)
s = socket.create_connection(("127.0.0.1", port), timeout=10)


def step(f):
    while True:
        try:
            r = f()
            s.sendall(outb.read())
            return r
        except ssl.SSLWantReadError:
            s.sendall(outb.read())
            d = s.recv(65536)
            if d:
                inb.write(d)
            else:
                inb.write_eof()


try:
    tls.do_handshake()
except ssl.SSLWantReadError:
    pass
record = outb.read()
hello = record[5:]
assert record[0] == 22 and len(hello) == struct.unpack("!H", record[3:5])[0] and hello[0] == 1
if "split" in opts:
    parts = [hello[i : i + 100] for i in range(0, len(hello), 100)]
    record = b"".join(record[:3] + struct.pack("!H", len(x)) + x for x in parts)
s.sendall(record)
step(tls.do_handshake)
req = "GET %s HTTP/1.1\r\nHost: %s:%d\r\nX-Client-JA4: forged\r\nConnection: close\r\n\r\n" % (path, host, port)
step(lambda: tls.write(req.encode()))
got = b""
try:
    while True:
        d = step(lambda: tls.read(65536))
        if not d:
            break
        got += d
except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
    pass
print(*fingerprints(hello))
print(got.split(b"\r\n\r\n", 1)[1].decode())
