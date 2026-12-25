"""An HTTP/2 origin (prior knowledge, no TLS) that misbehaves on purpose,
for tools/check-h2-origins.sh: what a burrow asking it over HTTP/2 does
with each kind of trouble. Frames are made with hyperframe and hpack, not
h2's state machine, so it can break the rules.

usage: h2-bad-origin.py PORT TIGHT_PORT STATS_PORT

PORT has the usual settings; TIGHT_PORT allows one stream at a time and
an initial window of 16 KiB, which it opens only after 0.2 s. STATS_PORT
answers GET /stats over HTTP/1.1 with JSON: connections accepted (each
port), requests (each method and path), the most streams open at once
(each port), RST_STREAMs received (and by error code), GOAWAYs by error
code, and frames sent past a window.

Paths (GET unless said; cacheable 200s carry max-age=60):
  /ok/N            200, N bytes
  /refuse...       the first request for it is refused (RST_STREAM
                   REFUSED_STREAM, before any response), then 200; any method
  /goaway...       the first: GOAWAY with a last stream id below it, then
                   the connection closes; then 200
  /rst-mid         200 promising 20000 bytes, 5000, then RST_STREAM
                   INTERNAL_ERROR
  /close-mid       the same, then the connection closes
  /cl-mismatch     content-length 100, 50 bytes, END_STREAM
  /no-status       a response with no :status
  /repeats         one 3000-byte field 20 times: all but the first are a
                   byte each, naming it in the HPACK table
  /over-window     DATA as the client's window allows until it stays shut
                   (a client reading slowly), then a frame past it
  /slow            2 MiB, 64 KiB every 100 ms, sent on after any RST_STREAM
                   (as far as the stream's window goes)
  /cont            headers in HEADERS and two CONTINUATIONs, padded DATA,
                   then trailers
  POST /post...    200, "LENGTH SHA256" of the body
"""
import hashlib, http.server, json, socket, sys, threading, time
from hyperframe.frame import (Frame, SettingsFrame, HeadersFrame, DataFrame, ContinuationFrame,
    WindowUpdateFrame, RstStreamFrame, PingFrame, GoAwayFrame)
import hpack

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
REFUSED_STREAM, INTERNAL_ERROR, NO_ERROR = 0x7, 0x2, 0x0

lock = threading.Lock()
stats = {"conns": {}, "requests": {}, "max_streams": {}, "rst_received": 0, "over_window_sent": 0,
         "rst_codes": {}, "goaway_codes": {}}
seen_once = set()

def count(kind, key, n=1):
    with lock:
        stats[kind][key] = stats[kind].get(key, 0) + n

def first_time(key):
    with lock:
        if key in seen_once: return False
        seen_once.add(key); return True

def body_of(n):
    return (b"0123456789abcdef" * (n // 16 + 1))[:n]

class Conn:
    def __init__(self, sock, port, tight):
        self.s, self.port, self.tight = sock, port, tight
        self.enc, self.dec = hpack.Encoder(), hpack.Decoder()
        self.wlock = threading.Lock()
        self.cond = threading.Condition()
        # What the client lets us send.
        self.peer_initial = 65535
        self.peer_frame = 16384
        self.conn_window = 65535
        self.windows = {}
        self.open = 0
        self.closed = False
        self.streams = {}  # id: {"headers": [...], "block": b"", "body": bytearray, "method", "path"}

    def write(self, *frames):
        with self.wlock:
            try: self.s.sendall(b"".join(f.serialize() for f in frames))
            except OSError: pass

    def headers(self, sid, hdrs, end=False):
        with self.wlock:
            block = self.enc.encode(hdrs)
            fl = ["END_HEADERS"] + (["END_STREAM"] if end else [])
            try: self.s.sendall(HeadersFrame(sid, block, flags=fl).serialize())
            except OSError: pass

    def take_window(self, sid, want, wait=True, wait_s=3):
        """Up to `want` bytes of window, waiting for some (`wait_s` at most)."""
        end = time.time() + wait_s
        with self.cond:
            while True:
                n = min(want, self.conn_window, self.windows.get(sid, 0), self.peer_frame)
                if n > 0 or not wait or self.closed or time.time() > end:
                    n = max(n, 0)
                    self.conn_window -= n
                    self.windows[sid] = self.windows.get(sid, 0) - n
                    return n
                self.cond.wait(0.1)

    def data(self, sid, payload, end=True):
        off = 0
        while off < len(payload):
            n = self.take_window(sid, len(payload) - off)
            if n == 0: return False
            last = off + n == len(payload)
            self.write(DataFrame(sid, payload[off:off + n], flags=["END_STREAM"] if end and last else []))
            off += n
        if end and not payload: self.write(DataFrame(sid, b"", flags=["END_STREAM"]))
        return True

    def ok(self, sid, payload, extra=()):
        self.headers(sid, [(":status", "200"), ("content-length", str(len(payload))),
                           ("cache-control", "max-age=60")] + list(extra))
        self.data(sid, payload)

    def close(self):
        with self.cond:
            self.closed = True; self.cond.notify_all()
        try: self.s.shutdown(socket.SHUT_RDWR)
        except OSError: pass

    # --- the requests ---

    def answer(self, sid, method, path, body):
        key = method + " " + path
        count("requests", key)
        try:
            self.route(sid, method, path, body)
        finally:
            with self.cond: self.open -= 1

    def route(self, sid, method, path, body):
        p = path.split("?")[0]
        if p.startswith("/refuse") and first_time(method + " " + path):
            self.write(RstStreamFrame(sid, error_code=REFUSED_STREAM)); return
        if p.startswith("/goaway") and first_time(method + " " + path):
            self.write(GoAwayFrame(0, last_stream_id=max(sid - 2, 0), error_code=NO_ERROR))
            time.sleep(0.1); self.close(); return
        if method == "POST":
            self.ok(sid, b"%d %s" % (len(body), hashlib.sha256(body).hexdigest().encode())); return
        if p.startswith("/ok/"):
            self.ok(sid, body_of(int(p[4:]))); return
        if p.startswith("/refuse") or p.startswith("/goaway"):
            self.ok(sid, b"after " + p[1:].encode()); return
        if p in ("/rst-mid", "/close-mid"):
            self.headers(sid, [(":status", "200"), ("content-length", "20000"), ("cache-control", "max-age=60")])
            self.data(sid, body_of(5000), end=False)
            time.sleep(0.05)
            if p == "/rst-mid": self.write(RstStreamFrame(sid, error_code=INTERNAL_ERROR))
            else: self.close()
            return
        if p == "/cl-mismatch":
            self.headers(sid, [(":status", "200"), ("content-length", "100"), ("cache-control", "max-age=60")])
            self.data(sid, body_of(50)); return
        if p == "/no-status":
            self.headers(sid, [("content-type", "text/plain"), ("cache-control", "max-age=60")], end=True); return
        if p == "/repeats":
            self.headers(sid, [(":status", "200"), ("content-length", "0"), ("cache-control", "max-age=60")]
                         + [("x-big", "v" * 3000)] * 20, end=True); return
        if p == "/over-window":
            self.headers(sid, [(":status", "200"), ("cache-control", "max-age=60")])
            chunk = body_of(self.peer_frame); sent = 0
            while sent < 64 << 20 and not self.closed:
                n = self.take_window(sid, len(chunk), wait_s=0.5)
                if n == 0:
                    # Shut for 0.5 s: one frame past it.
                    with lock: stats["over_window_sent"] += 1
                    self.write(DataFrame(sid, chunk))
                    return
                self.write(DataFrame(sid, chunk[:n])); sent += n
            self.write(DataFrame(sid, b"", flags=["END_STREAM"]))
            return
        if p == "/slow":
            self.headers(sid, [(":status", "200"), ("content-length", str(32 << 16)), ("cache-control", "no-store")])
            for i in range(32):
                # On regardless of a reset: the client must discard it.
                if self.closed or not self.data(sid, body_of(1 << 16), end=i == 31): return
                time.sleep(0.1)
            return
        if p == "/cont":
            with self.wlock:
                block = self.enc.encode([(":status", "200"), ("content-type", "text/plain"),
                                         ("cache-control", "max-age=60"), ("x-long", "y" * 300)])
                a, b = len(block) // 3, 2 * len(block) // 3
                try:
                    self.s.sendall(HeadersFrame(sid, block[:a]).serialize()
                                   + ContinuationFrame(sid, block[a:b]).serialize()
                                   + ContinuationFrame(sid, block[b:], flags=["END_HEADERS"]).serialize())
                except OSError: pass
            for part in (b"contin", b"ued"):
                self.take_window(sid, len(part))
                self.write(DataFrame(sid, part, flags=["PADDED"], pad_length=10))
            self.headers(sid, [("x-trailer", "yes")], end=True)
            return
        self.headers(sid, [(":status", "404"), ("content-length", "0")], end=True)

    # --- reading ---

    def recv(self, n):
        out = b""
        while len(out) < n:
            b = self.s.recv(n - len(out))
            if not b: raise EOFError
            out += b
        return out

    def run(self):
        try:
            if self.recv(len(PREFACE)) != PREFACE: return
            settings = {SettingsFrame.MAX_CONCURRENT_STREAMS: 1, SettingsFrame.INITIAL_WINDOW_SIZE: 16384} \
                if self.tight else {SettingsFrame.MAX_CONCURRENT_STREAMS: 100}
            self.write(SettingsFrame(0, settings=settings))
            while True:
                head = self.recv(9)
                f, length = Frame.parse_frame_header(memoryview(head))
                f.parse_body(memoryview(self.recv(length)))
                self.frame(f)
        except (EOFError, OSError, ValueError, Exception):
            pass
        finally:
            self.close()
            try: self.s.close()
            except OSError: pass

    def credit(self, sid, n):
        if n == 0: return
        def send():
            if self.tight: time.sleep(0.2)
            self.write(WindowUpdateFrame(0, window_increment=n), WindowUpdateFrame(sid, window_increment=n))
        if self.tight: threading.Thread(target=send, daemon=True).start()
        else: send()

    def frame(self, f):
        if isinstance(f, SettingsFrame):
            if "ACK" in f.flags: return
            with self.cond:
                if SettingsFrame.INITIAL_WINDOW_SIZE in f.settings:
                    new = f.settings[SettingsFrame.INITIAL_WINDOW_SIZE]
                    for k in self.windows: self.windows[k] += new - self.peer_initial
                    self.peer_initial = new
                if SettingsFrame.MAX_FRAME_SIZE in f.settings:
                    self.peer_frame = f.settings[SettingsFrame.MAX_FRAME_SIZE]
                self.cond.notify_all()
            self.write(SettingsFrame(0, flags=["ACK"]))
        elif isinstance(f, PingFrame):
            if "ACK" not in f.flags: self.write(PingFrame(0, f.opaque_data, flags=["ACK"]))
        elif isinstance(f, WindowUpdateFrame):
            with self.cond:
                if f.stream_id == 0: self.conn_window += f.window_increment
                else: self.windows[f.stream_id] = self.windows.get(f.stream_id, 0) + f.window_increment
                self.cond.notify_all()
        elif isinstance(f, RstStreamFrame):
            with lock: stats["rst_received"] += 1
            count("rst_codes", str(f.error_code))
        elif isinstance(f, GoAwayFrame):
            count("goaway_codes", str(f.error_code))
            raise EOFError
        elif isinstance(f, (HeadersFrame, ContinuationFrame)):
            st = self.streams.setdefault(f.stream_id, {"block": b"", "body": bytearray(), "end": False})
            st["block"] += f.data
            if isinstance(f, HeadersFrame):
                st["end"] = "END_STREAM" in f.flags
                with self.cond:
                    self.windows.setdefault(f.stream_id, self.peer_initial)
                    self.open += 1
                    with lock:
                        k = str(self.port)
                        stats["max_streams"][k] = max(stats["max_streams"].get(k, 0), self.open)
            if "END_HEADERS" in f.flags:
                h = dict(self.dec.decode(st["block"]))
                st["method"], st["path"] = h.get(":method", "?"), h.get(":path", "?")
                if st["end"]: self.start(f.stream_id)
        elif isinstance(f, DataFrame):
            st = self.streams.get(f.stream_id)
            self.credit(f.stream_id, f.flow_controlled_length)
            if st is None: return
            st["body"] += f.data
            if "END_STREAM" in f.flags: self.start(f.stream_id)

    def start(self, sid):
        st = self.streams.pop(sid)
        threading.Thread(target=self.answer, args=(sid, st["method"], st["path"], bytes(st["body"])), daemon=True).start()

def serve(port, tight):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port)); ls.listen(64)
    while True:
        s, _ = ls.accept()
        count("conns", str(port))
        threading.Thread(target=Conn(s, port, tight).run, daemon=True).start()

class Stats(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with lock: b = json.dumps(stats).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a): pass

if __name__ == "__main__":
    port, tight, sport = (int(a) for a in sys.argv[1:4])
    threading.Thread(target=serve, args=(port, False), daemon=True).start()
    threading.Thread(target=serve, args=(tight, True), daemon=True).start()
    http.server.ThreadingHTTPServer(("127.0.0.1", sport), Stats).serve_forever()
