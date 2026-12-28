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
with it in If-None-Match, a 304 (logged as such). /p/N is /l/N's body
with a strong ETag that answers a single Range (bytes=A-B or bytes=A-)
with a 206 (logged as "GET /p/N 206 A-B"), unless If-Range names another
validator (then a 200); /c/N is it with an ETag that changes at every
request (a representation that changes under a client); both answer 503
while a file named LOG.fail exists. /d/N is /l/N's body sent slowly, 64
KiB every 20 ms (a fill that lasts). /e/N is fresh for a second, at the
version written in LOG.version (0 without it): a body of /l/N's length
whose bytes depend on it, with an ETag "eN-V"; it answers If-None-Match
(304), Range and If-Range as /p/N does. /h/N says it is N bytes long, any
number: a Range is answered with a 206 of that many "x"s (a whole GET with
a 200 that breaks off after 64 KiB). From /e/1000 on, fresh for an hour. While LOG.noinm exists, /e/N
ignores If-None-Match and is fresh for 3 s; /e/N answers 503 too while
LOG.fail does. Any POST is answered 200
(so it invalidates, RFC 9111 4.4).
"""
import functools
import hashlib
import http.server
import os
import sys
import time
import threading


def body(n):
    size = (n * 7919) % 300000 + 100
    out = bytearray()
    block = hashlib.sha256(b"object %d" % n).digest()
    while len(out) < size:
        out += block
        block = hashlib.sha256(block).digest()
    return bytes(out[:size])


@functools.lru_cache(maxsize=8)
def large_v(n, v):
    """/e/N's body at version V: /l/N's length, other bytes."""
    size = 3 * 1024 * 1024 + n * 1013
    out = bytearray()
    block = hashlib.sha256(b"large %d v%d" % (n, v)).digest()
    while len(out) < size:
        out += block * 64
        block = hashlib.sha256(block).digest()
    return bytes(out[:size])


@functools.lru_cache(maxsize=8)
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
        if self.path.startswith("/h/"):
            total = int(self.path[3:].partition("?")[0])
            rng = self.headers.get("Range")
            if rng:
                first, _, last = rng[6:].partition("-")
                start = int(first) if first else total - int(last)
                end = min(int(last), total - 1) if first and last else total - 1
                self.record(" 206 %d-%d" % (start, end))
                self.send_response(206)
                self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, total))
                n = end - start + 1
            else:
                self.record()
                self.send_response(200)
                n = total
            self.send_header("Content-Length", str(n))
            self.send_header("ETag", '"h"')
            self.send_header("Cache-Control", "max-age=3600")
            self.end_headers()
            self.wfile.write(b"x" * min(n, 65536 if not rng else 1048576))
            self.close_connection = not rng
            return
        if self.path[:3] in ("/p/", "/c/", "/e/") and os.path.exists(self.server.log + ".fail"):
            # Failing for now: the log's name with .fail beside it.
            self.record(" 503")
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/d/"):
            # A slow answer: /p/N's bytes, 64 KiB every 20 ms.
            n = int(self.path[3:])
            self.record()
            b = large(n)
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("ETag", '"d%d"' % n)
            self.send_header("Cache-Control", "max-age=3600")
            self.end_headers()
            for i in range(0, len(b), 65536):
                self.wfile.write(b[i : i + 65536])
                self.wfile.flush()
                time.sleep(0.02)
            return
        if self.path.startswith("/e/"):
            n = int(self.path[3:])
            max_age = 3600 if 1000 <= n else 1
            # LOG.noinm: If-None-Match ignored, fresh for 3 s.
            noinm = os.path.exists(self.server.log + ".noinm")
            if noinm:
                max_age = 3
            try:
                with open(self.server.log + ".version") as f:
                    v = int(f.read().strip() or "0")
            except FileNotFoundError:
                v = 0
            etag = '"e%d-%d"' % (n, v)
            if not noinm and self.headers.get("If-None-Match") == etag:
                self.record(" 304")
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "max-age=%d" % max_age)
                self.end_headers()
                return
            b = large_v(n, v)
            rng = self.headers.get("Range")
            if_range = self.headers.get("If-Range")
            if rng and rng.startswith("bytes=") and "," not in rng and (if_range is None or if_range == etag):
                first, _, last = rng[6:].partition("-")
                start = int(first)
                end = min(int(last), len(b) - 1) if last else len(b) - 1
                if start < len(b) and start <= end:
                    self.record(" 206 %d-%d" % (start, end))
                    self.send_response(206)
                    self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, len(b)))
                    self.send_header("Content-Length", str(end - start + 1))
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "max-age=%d" % max_age)
                    self.end_headers()
                    self.wfile.write(b[start : end + 1])
                    return
            self.record()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "max-age=%d" % max_age)
            self.end_headers()
            self.wfile.write(b)
            return
        if self.path[:3] in ("/p/", "/c/"):
            n = int(self.path[3:])
            if self.path.startswith("/c/"):
                with self.server.lock:
                    self.server.changes += 1
                    etag = '"c%d-%d"' % (n, self.server.changes)
            else:
                etag = '"p%d"' % n
            b = large(n)
            rng = self.headers.get("Range")
            if_range = self.headers.get("If-Range")
            if rng and rng.startswith("bytes=") and "," not in rng and (if_range is None or if_range == etag):
                first, _, last = rng[6:].partition("-")
                start = int(first)
                end = min(int(last), len(b) - 1) if last else len(b) - 1
                if start < len(b) and start <= end:
                    self.record(" 206 %d-%d" % (start, end))
                    self.send_response(206)
                    self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, len(b)))
                    self.send_header("Content-Length", str(end - start + 1))
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "max-age=3600")
                    self.end_headers()
                    self.wfile.write(b[start : end + 1])
                    return
            self.record()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "max-age=3600")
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
    if sys.argv[1] == "large_v":
        sys.stdout.buffer.write(large_v(int(sys.argv[2]), int(sys.argv[3])))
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
    srv.lock = threading.Lock()
    srv.changes = 0
    srv.serve_forever()


if __name__ == "__main__":
    main()
