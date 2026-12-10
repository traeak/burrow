"""The origin for tools/check-plugins.sh.

GET /obj/SIZE/N          SIZE bytes, cacheable for an hour, strong ETag "SIZE-N"
GET /notransform/SIZE/N  the same, marked Cache-Control: no-transform
GET /gzip/SIZE/N         the same, with Content-Encoding: gzip (not really)
GET /reval/SIZE/N        the same, max-age=0: revalidated every time; a
                         matching If-None-Match gets a 304
GET /varyae/SIZE/N       the same, with Vary: Accept-Encoding
GET /count               object requests answered with a body (text)
GET /seen                the last object request's Accept-Encoding, If-None-Match
                         and Range, as "ae|inm|range"
"""
import http.server
import sys
import threading

lock = threading.Lock()
count = 0
seen = "||"


def body(size):
    return (b"0123456789abcdef" * (size // 16 + 1))[:size]


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = 1 << 20
    disable_nagle_algorithm = True

    def small(self, text):
        b = text.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        global count, seen
        parts = self.path.split("?")[0].strip("/").split("/")
        if parts == ["count"]:
            return self.small(str(count))
        if parts == ["seen"]:
            return self.small(seen)
        kinds = ("obj", "notransform", "gzip", "reval", "varyae")
        if len(parts) != 3 or parts[0] not in kinds or not parts[1].isdigit():
            self.send_error(404)
            return
        h = self.headers
        etag = '"%s-%s"' % (parts[1], parts[2])
        with lock:
            seen = "%s|%s|%s" % (h.get("Accept-Encoding", ""), h.get("If-None-Match", ""), h.get("Range", ""))
        cc = {"notransform": "max-age=3600, no-transform", "reval": "max-age=0"}.get(parts[0], "max-age=3600")
        inm = h.get("If-None-Match")
        if inm and etag in inm:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", cc)
            self.end_headers()
            return
        with lock:
            count += 1
        b = body(int(parts[1]))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", cc)
        self.send_header("ETag", etag)
        if parts[0] == "gzip":
            self.send_header("Content-Encoding", "gzip")
        if parts[0] == "varyae":
            self.send_header("Vary", "Accept-Encoding")
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 1024


Server(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
