"""The origin for tools/bench.sh.

GET /obj/SIZE/N      SIZE bytes, cacheable for an hour, with a strong ETag
GET /nostore/SIZE/N  SIZE bytes, Cache-Control: no-store
GET /count           how many object requests it has answered (text)

Bodies are made once per size and reused. HTTP/1.1, kept alive.
"""
import http.server
import sys
import threading

bodies = {}
lock = threading.Lock()
count = 0


def body(size):
    b = bodies.get(size)
    if b is None:
        b = (b"0123456789abcdef" * (size // 16 + 1))[:size]
        bodies[size] = b
    return b


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # One write per response: headers and body sent apart meet Nagle and
    # delayed ACKs, which hold each response ~40 ms.
    wbufsize = 1 << 20
    disable_nagle_algorithm = True

    def do_GET(self):
        global count
        parts = self.path.split("?")[0].strip("/").split("/")
        if parts == ["count"]:
            b = str(count).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b)
            return
        if len(parts) != 3 or parts[0] not in ("obj", "nostore") or not parts[1].isdigit():
            self.send_error(404)
            return
        with lock:
            count += 1
        b = body(int(parts[1]))
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(b)))
        if parts[0] == "obj":
            self.send_header("Cache-Control", "max-age=3600")
            self.send_header("ETag", '"%s-%s"' % (parts[1], parts[2]))
        else:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 1024


Server(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
