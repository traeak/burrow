#!/usr/bin/env python3
"""For tools/check-handover.sh and check-h2.sh: HTTP/2 connections, half over TLS and half
cleartext, each idle after one request. Once the old burrow drains, each
must be told GOAWAY, naming that request's stream the last, before it is
closed (RFC 9113, 6.8). Then a third of them close, a third send a request
as if it had crossed the GOAWAY, to be refused, and a third wait; with
"wait", all wait. Over TLS, close_notify must come before the end.

usage: idle-h2.py PORT TLS-PORT CONNECTIONS PATH [wait]
Prints "idle" once all are, then a line for each way they ended: COUNT HOW."""
import collections, socket, ssl, struct, sys, threading

port, sport, count, path = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
GOAWAY, RST_STREAM, REFUSED_STREAM = 7, 3, 7

def frame(t, flags, stream, payload):
    return struct.pack(">I", len(payload))[1:] + bytes([t, flags]) + struct.pack(">I", stream) + payload

def lit(index, value):  # HPACK: a literal without indexing, the name indexed
    v = value.encode()
    return bytes([index, len(v)]) + v

class Conn:
    def __init__(self, tls):
        self.buf, p = b"", sport if tls else port
        self.s = socket.create_connection(("127.0.0.1", p), timeout=15)
        if tls:
            c = ssl.create_default_context()
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            c.set_alpn_protocols(["h2"])
            self.s = c.wrap_socket(self.s, suppress_ragged_eofs=False)
        self.block = (b"\x82\x87" if tls else b"\x82\x86") + lit(4, path) + lit(1, "127.0.0.1:%d" % p)
        self.s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b""))
        self.get(1)
        while True:
            f = self.next()
            if f is None or f[0] == RST_STREAM:
                raise OSError("no answer")
            if f[2] == 1 and f[1] & 1:
                break

    def get(self, stream):
        self.s.sendall(frame(1, 0x5, stream, self.block))  # END_STREAM | END_HEADERS

    def next(self):  # (type, flags, stream, payload), or None at the end
        while len(self.buf) < 9 or len(self.buf) < 9 + int.from_bytes(self.buf[:3], "big"):
            b = self.s.recv(65536)
            if not b:
                return None
            self.buf += b
        n = int.from_bytes(self.buf[:3], "big")
        f = self.buf[3], self.buf[4], int.from_bytes(self.buf[5:9], "big"), self.buf[9:9 + n]
        self.buf = self.buf[9 + n:]
        if f[0] == 4 and not f[1] & 1:
            self.s.sendall(frame(4, 1, 0, b""))
        return f

    def end(self, way):
        while True:
            f = self.next()
            if f is None:
                return "closed without a GOAWAY"
            if f[0] == GOAWAY:
                break
        if f[3][:8] != struct.pack(">II", 1, 0):
            return "GOAWAY %s" % f[3][:8].hex()
        if way == 0:
            self.s.close()
            return "told"
        if way == 1:
            self.get(3)
            f = self.next()
            if f is None or f[0] != RST_STREAM or f[3] != struct.pack(">I", REFUSED_STREAM):
                return "a late request not refused: %s" % (f,)
        f = self.next()
        return "told" if f is None else "told, then %s" % (f,)

conns = [Conn(i % 2 == 0) for i in range(count)]
ends = collections.Counter()

def watch(i, c):
    try:
        how = c.end(2 if sys.argv[5:] == ["wait"] else i // 2 % 3)
    except (OSError, ssl.SSLError) as e:
        how = "failed: %s" % e
    ends[how] += 1

threads = [threading.Thread(target=watch, args=x) for x in enumerate(conns)]
for t in threads: t.start()
print("idle", flush=True)
for t in threads: t.join()
for how, n in ends.items(): print(n, how)
