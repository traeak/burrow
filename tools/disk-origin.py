#!/usr/bin/env python3
"""A test origin for tools/check-disk.sh.

    disk-origin.py serve PORT LOG   serve /o/N, logging each request to LOG
    disk-origin.py body N           print /o/N's body
    disk-origin.py large N          print /l/N's body
    disk-origin.py damage STORE N [AT]
                                    flip a byte of /l/N's body in STORE, at AT
                                    (1.5 MiB; a multiple of 2 KiB)

/o/N is a deterministic body of a length that depends on N, cacheable for
an hour; /w/N is it with Vary: Accept-Encoding. /s/N is fresh for two seconds, with an ETag: a request with it in
If-None-Match gets a 304 (logged as such). /l/N is a body of about 3 MiB,
larger than burrow's memory takes, with a strong ETag (so shared through
a window, and streamed to disk); /v/N is it with Vary: Accept-Encoding;
/x/N says it is that long and closes a third of the way. /g/N is small
and fresh for a second, with an ETag; asked again with it, it answers
/l/N's body, with another ETag (a revalidation that brings a large
response). /r/N is /l/N's body fresh for a second, with a strong ETag: asked
with it in If-None-Match, a 304 (logged as such). Any POST is answered 200
(so it invalidates, RFC 9111 4.4).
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


def large(n):
    size = 3 * 1024 * 1024 + n * 1013
    out = bytearray()
    block = hashlib.sha256(b"large %d" % n).digest()
    while len(out) < size:
        out += block * 64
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
        if self.path.startswith("/r/"):
            n = self.path[3:]
            etag = '"r%s"' % n
            if self.headers.get("If-None-Match") == etag:
                self.record(" 304")
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "max-age=1")
                self.end_headers()
                return
            self.record()
            b = large(int(n))
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "max-age=1")
            self.end_headers()
            self.wfile.write(b)
            return
        self.record()
        if self.path[:3] in ("/l/", "/v/", "/x/"):
            b = large(int(self.path[3:]))
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("ETag", '"l%s"' % self.path[3:])
            self.send_header("Cache-Control", "max-age=3600")
            if self.path.startswith("/v/"):
                self.send_header("Vary", "Accept-Encoding")
            self.end_headers()
            if self.path.startswith("/x/"):
                self.wfile.write(b[: len(b) // 3])
                self.wfile.flush()
                self.close_connection = True
                return
            self.wfile.write(b)
            return
        if self.path.startswith("/g/"):
            n = self.path[3:]
            if self.headers.get("If-None-Match") == '"g%s"' % n:
                b = large(int(n))
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.send_header("ETag", '"G%s"' % n)
                self.send_header("Cache-Control", "max-age=3600")
                self.end_headers()
                self.wfile.write(b)
                return
            b = b"small %s" % n.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("ETag", '"g%s"' % n)
            self.send_header("Cache-Control", "max-age=1")
            self.end_headers()
            self.wfile.write(b)
            return
        if self.path[:3] not in ("/o/", "/w/"):
            self.send_error(404)
            return
        b = body(int(self.path[3:]))
        self.send_response(200)
        if self.path.startswith("/w/"):
            self.send_header("Vary", "Accept-Encoding")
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
    if sys.argv[1] == "large":
        sys.stdout.buffer.write(large(int(sys.argv[2])))
        return
    if sys.argv[1] == "damage":
        # By default in the second fragment (pieces of 1 MiB): the first
        # is sent whole before the damage is found.
        at = int(sys.argv[4]) if 4 < len(sys.argv) else 1536 * 1024
        needle = large(int(sys.argv[3]))[at : at + 4096]
        with open(sys.argv[2], "r+b") as f:
            data = f.read()
            i = data.find(needle)
            if i < 0 or data.find(needle, i + 1) != -1:
                sys.exit("damage: /l/%s's bytes found %s in the store" % (sys.argv[3], "not" if i < 0 else "twice"))
            f.seek(i)
            f.write(bytes([data[i] ^ 0xFF]))
        return
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Handler)
    srv.log = sys.argv[3]
    srv.serve_forever()


if __name__ == "__main__":
    main()
