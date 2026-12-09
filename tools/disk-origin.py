#!/usr/bin/env python3
"""A test origin for tools/check-disk.sh.

    disk-origin.py serve PORT LOG   serve /o/N, logging each request to LOG
    disk-origin.py body N           print /o/N's body

/o/N is a deterministic body of a length that depends on N, cacheable for
an hour. /s/N is fresh for two seconds, with an ETag: a request with it in
If-None-Match gets a 304 (logged as such). Any POST is answered 200 (so it
invalidates, RFC 9111 4.4).
"""
import hashlib
import http.server
import sys


def body(n):
    size = (n * 7919) % 300000 + 100
    out = bytearray()
    block = hashlib.sha256(b"object %d" % n).digest()
    while len(out) < size:
        out += block
        block = hashlib.sha256(block).digest()
    return bytes(out[:size])


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def record(self, extra=""):
        with open(self.server.log, "a") as f:
            f.write("%s %s%s\n" % (self.command, self.path, extra))

    def do_GET(self):
        if self.path.startswith("/s/"):
            n = int(self.path[3:])
            etag = '"v%d"' % n
            if self.headers.get("If-None-Match") == etag:
                self.record(" 304")
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "max-age=2")
                self.end_headers()
                return
            self.record()
            b = body(n + 1000)
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "max-age=2")
            self.end_headers()
            self.wfile.write(b)
            return
        self.record()
        if not self.path.startswith("/o/"):
            self.send_error(404)
            return
        b = body(int(self.path[3:]))
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "max-age=3600")
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        self.record()
        n = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(n)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


def main():
    if sys.argv[1] == "body":
        sys.stdout.buffer.write(body(int(sys.argv[2])))
        return
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Handler)
    srv.log = sys.argv[3]
    srv.serve_forever()


if __name__ == "__main__":
    main()
