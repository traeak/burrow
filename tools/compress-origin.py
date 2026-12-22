#!/usr/bin/env python3
"""Origin for tools/check-compress.sh: plain bodies burrow may compress.

  /text/N/NAME   N bytes of text/plain, ETag "NAME-N", max-age=60
  /png/N/NAME    N bytes of image/png
  /stale/N/NAME  as /text, max-age=1, and a 304 to an If-None-Match of its
                 ETag (compared weakly, RFC 9110 §13.1.2)
  /new/N/NAME    as /stale, but its ETag is another at each request
  /gz/N/NAME     as /text, but gzip-encoded by the origin itself
  /chunked/N/NAME  as /text, chunked: no Content-Length
  /noise/N/NAME  as /chunked, hexadecimal noise: it halves at best
  /slow/N/NAME   as /text, half a second late

Each request is logged to stderr: "METHOD PATH ae=ACCEPT-ENCODING
inm=IF-NONE-MATCH", and each 304 as "304 PATH".

usage: compress-origin.py PORT
"""
import gzip
import http.server
import itertools
import random
import sys
import time


def body(n, name):
    words = [b"burrow ", b"cache ", b"hit ", b"miss ", name.encode() + b" ", b"\n"]
    out = bytearray()
    i = 0
    while len(out) < n:
        out += words[(i * 7 + len(out)) % len(words)]
        i += 1
    return bytes(out[:n])


serial = itertools.count()


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        ae = self.headers.get("Accept-Encoding", "-")
        inm = self.headers.get("If-None-Match", "-")
        sys.stderr.write("%s %s ae=%s inm=%s\n" % (self.command, self.path, ae, inm))
        sys.stderr.flush()
        try:
            _, kind, n, name = self.path.split("/", 3)
            n = int(n)
        except ValueError:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        etag = '"%s-%d"' % (name, n)
        if kind == "new":
            etag = '"%s-%d-%d"' % (name, n, next(serial))
        if kind == "slow":
            time.sleep(0.5)
        b = random.Random(name).randbytes(n // 2).hex().encode() if kind == "noise" else body(n, name)
        ct = "image/png" if kind == "png" else "text/plain; charset=utf-8"
        age = "max-age=1" if kind in ("stale", "new") else "max-age=60"
        if kind == "stale" and etag in [t.strip().removeprefix("W/") for t in inm.split(",")]:
            sys.stderr.write("304 %s\n" % self.path)
            sys.stderr.flush()
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", age)
            self.end_headers()
            return
        extra = []
        if kind == "gz":
            b = gzip.compress(b)
            extra.append(("Content-Encoding", "gzip"))
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", age)
        for k, v in extra:
            self.send_header(k, v)
        if kind in ("chunked", "noise"):
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(0, len(b), 50000):
                part = b[i : i + 50000]
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
            return
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    do_HEAD = do_GET


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
