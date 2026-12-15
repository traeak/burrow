#!/usr/bin/env python3
"""For tools/check-handover.sh: connections opened before a hand-over,
their first request sent once the old burrow drains (GO-FILE appears).
Each must be answered: the old burrow accepted it.

usage: preconnect.py PORT TLS-PORT GO-FILE PATH
Prints one line a connection: NAME STATUS (or NAME fail: WHY)."""
import os, socket, ssl, struct, sys, time

port, sport, go, path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]

def connect(p):
    return socket.create_connection(("127.0.0.1", p), timeout=10)

def http1(s, host):
    s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (path, host)).encode())
    head = b""
    while b"\r\n" not in head:
        b = s.recv(4096)
        if not b:
            raise OSError("closed before a status line")
        head += b
    return head.split(b"\r\n")[0].split(b" ")[1].decode()

def ctx(alpn):
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    c.set_alpn_protocols([alpn])
    return c

def frame(t, flags, stream, payload):
    return struct.pack(">I", len(payload))[1:] + bytes([t, flags]) + struct.pack(">I", stream) + payload

def lit(index, value):  # HPACK: a literal without indexing, the name indexed
    v = value.encode()
    return bytes([index]) + bytes([len(v)]) + v

def h2(s, host):
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b""))
    block = b"\x82\x87" + lit(4, path) + lit(1, host)  # GET, https
    s.sendall(frame(1, 0x5, 1, block))  # END_STREAM | END_HEADERS
    buf = b""
    while True:
        while len(buf) < 9 or len(buf) < 9 + int.from_bytes(buf[:3], "big"):
            b = s.recv(65536)
            if not b:
                raise OSError("closed before a response")
            buf += b
        n = int.from_bytes(buf[:3], "big")
        t, flags, stream = buf[3], buf[4], int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
        payload, buf = buf[9:9 + n], buf[9 + n:]
        if t == 4 and not flags & 1:
            s.sendall(frame(4, 1, 0, b""))
        if stream != 1:
            continue
        if t == 3:
            raise OSError("RST_STREAM %d" % int.from_bytes(payload[:4], "big"))
        if t == 1:
            if payload[:1] == b"\x88":
                return "200"
            return "headers %s" % payload[:4].hex()

conns = [("plain", connect(port)), ("https", connect(sport)), ("h2", connect(sport))]
print("connected", flush=True)
while not os.path.exists(go):
    time.sleep(0.01)
for name, s in conns:
    try:
        if name == "plain":
            st = http1(s, "127.0.0.1:%d" % port)
        elif name == "https":
            st = http1(ctx("http/1.1").wrap_socket(s), "127.0.0.1:%d" % sport)
        else:
            t = ctx("h2").wrap_socket(s)
            if t.selected_alpn_protocol() != "h2":
                raise OSError("no h2: %s" % t.selected_alpn_protocol())
            st = h2(t, "127.0.0.1:%d" % sport)
        print(name, st, flush=True)
    except (OSError, ssl.SSLError) as e:
        print(name, "fail:", e, flush=True)
