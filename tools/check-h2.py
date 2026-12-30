"""HTTP/2 at burrow, frame by frame (tools/check-h2.sh runs it): what it
answers to frames and requests that break RFC 9113's rules (each case
names its rule's outcome), and to ones that keep them; its client
timeouts; a shutdown with a stream in progress. Over plain HTTP (prior
knowledge), against check-h2.sh's origin.

usage: check-h2.py cases PORT | repeats PORT | floods PORT | cancels PORT | timeouts PORT | drain PORT BURROW_PID |
    closes PORT [BURROW_PID]
(needs python3's hyperframe and hpack)"""
import os, signal, socket, sys, time
from hyperframe.frame import (Frame, SettingsFrame, HeadersFrame, DataFrame, ContinuationFrame,
    WindowUpdateFrame, RstStreamFrame, PingFrame, GoAwayFrame, PriorityFrame)
import hpack

PORT = int(sys.argv[2])
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

class C:
    def __init__(self, preface=PREFACE, settings=True):
        self.s = socket.create_connection(("127.0.0.1", PORT), timeout=3)
        self.enc = hpack.Encoder()
        self.dec = hpack.Decoder()
        self.buf = b""
        self.s.sendall(preface + (SettingsFrame(0).serialize() if settings else b""))
    def send(self, *frames):
        self.s.sendall(b"".join(f if isinstance(f, bytes) else f.serialize() for f in frames))
    def block(self, headers):
        return self.enc.encode(headers)
    def req(self, sid, path="/len/10", end=True, extra=(), method="GET", host="w.test"):
        h = [(":method", method), (":scheme", "http"), (":path", path), (":authority", host)] + list(extra)
        fl = ["END_HEADERS"] + (["END_STREAM"] if end else [])
        return HeadersFrame(sid, self.block(h), flags=fl)
    def frames(self, until=None, timeout=3):
        """Frames until `until(f)` is true, the socket closes, or timeout."""
        out = []; end = time.time() + timeout
        while time.time() < end:
            while len(self.buf) >= 9:
                f, n = Frame.parse_frame_header(memoryview(self.buf[:9]))
                if len(self.buf) < 9 + n: break
                f.parse_body(memoryview(self.buf[9:9+n])); self.buf = self.buf[9+n:]
                if isinstance(f, HeadersFrame): f.decoded = self.dec.decode(f.data)
                out.append(f)
                if until and until(f): return out, False
            try:
                self.s.settimeout(max(0.01, end - time.time()))
                b = self.s.recv(65536)
            except socket.timeout: break
            except ConnectionResetError: return out, True
            if not b: return out, True
            self.buf += b
        return out, False

def kinds(fs):
    r = []
    for f in fs:
        t = type(f).__name__.replace("Frame", "")
        if isinstance(f, GoAwayFrame): t += "(%d)" % f.error_code
        elif isinstance(f, RstStreamFrame): t += "(s%d,%d)" % (f.stream_id, f.error_code)
        elif isinstance(f, HeadersFrame): t += "(s%d,%s)" % (f.stream_id, dict(f.decoded).get(":status"))
        elif isinstance(f, DataFrame): t += "(s%d,%d%s)" % (f.stream_id, len(f.data), ",end" if "END_STREAM" in f.flags else "")
        elif isinstance(f, SettingsFrame) and "ACK" in f.flags: t += "Ack"
        elif isinstance(f, PingFrame) and "ACK" in f.flags: t += "Ack"
        r.append(t)
    return r

def goaway(f): return isinstance(f, GoAwayFrame)
def rst(sid): return lambda f: isinstance(f, RstStreamFrame) and f.stream_id == sid
def ended(sid): return lambda f: f.stream_id == sid and "END_STREAM" in f.flags or isinstance(f, (RstStreamFrame, GoAwayFrame)) and f.stream_id in (0, sid)

PROTOCOL, FLOW, STREAM_CLOSED, FRAME_SIZE, REFUSED, COMPRESSION, CALM = 1, 3, 5, 6, 7, 9, 11
results = []
def case(name, want, got):
    ok = want == got
    results.append(ok)
    print(("ok  " if ok else "FAIL") + " %s: want %s, got %s" % (name, want, got))

def last_goaway(fs):
    g = [f for f in fs if isinstance(f, GoAwayFrame)]
    return g[-1].error_code if g else None
def rst_code(fs, sid):
    r = [f for f in fs if isinstance(f, RstStreamFrame) and f.stream_id == sid]
    return r[-1].error_code if r else None
def status(fs, sid):
    for f in fs:
        if isinstance(f, HeadersFrame) and f.stream_id == sid: return dict(f.decoded).get(":status")

REPEATS = ["200", "431", "200"]
def repeats():
    """How requests of a few bytes are answered whose 3000-byte field is
    from the table: there once, twice, and once again, on one connection."""
    c = C(); big = ("x-big", "v" * 3000); got = []
    c.send(c.req(1, extra=[big])); c.frames(ended(1))
    for sid, times in ((3, 1), (5, 2), (7, 1)):
        h = c.req(sid, extra=[big] * times)
        if 20 < len(h.data): return "not from the table: %d bytes" % len(h.data)
        c.send(h); fs, _ = c.frames(ended(sid)); got.append(status(fs, sid))
    return got

def flood(what, n=20000):
    """How a client ends that sends `n` frames of a kind, reading what
    comes: "calm" (ENHANCE_YOUR_CALM, then closed), or "served" after them."""
    c = C(); c.send(c.req(1)); c.frames(ended(1)); sid = 3
    if what == "empty DATA": c.send(c.req(3, path="/post", method="POST", end=False)); sid = 5
    if what == "DATA after a reset": # malformed: reset at once
        c.send(c.req(3, path="/post", method="POST", end=False, extra=[("content-length", "-1")])); c.frames(rst(3)); sid = 5
    if what == "bytes of window":
        c.send(SettingsFrame(0, settings={4: 0}), c.req(3, path="/len/200000")); sid = 5
    f = {"PING": PingFrame(0, opaque_data=b"12345678"), "SETTINGS": SettingsFrame(0), "PRIORITY": PriorityFrame(9, depends_on=0, stream_weight=1),
         "empty DATA": DataFrame(3, b""), "bytes of window": WindowUpdateFrame(3, window_increment=1), "DATA after a reset": DataFrame(3, b"x"),
         "RST_STREAM on a closed stream": RstStreamFrame(1, error_code=0)}[what].serialize()
    fs = []
    try:
        for _ in range(n // 200):
            c.send(f * 200); got, closed = c.frames(timeout=0.001); fs += got
            if closed or last_goaway(got) is not None: break
        else:
            if what == "bytes of window": c.send(RstStreamFrame(3, error_code=0), SettingsFrame(0, settings={4: 65535}))
            c.send(c.req(sid))
        got, closed = c.frames(ended(sid), timeout=10); fs += got
        if last_goaway(fs) is not None: got, closed = c.frames(timeout=3)
    except (ConnectionResetError, BrokenPipeError): closed = True; fs += c.frames(timeout=1)[0]
    if last_goaway(fs) == CALM and closed: return "calm"
    return "served" if status(fs, sid) == "200" else str((last_goaway(fs), closed, status(fs, sid)))
FLOODS = ["PING", "SETTINGS", "PRIORITY", "empty DATA", "bytes of window", "RST_STREAM on a closed stream", "DATA after a reset"]

def cancels(how, n=1000):
    """How a client fares that gives up `n` requests in progress, one after
    another: "told" (GOAWAY NO_ERROR) or "served"; and that a download open
    all the while still finishes."""
    c = C(settings=False); sid = 1; fs = []
    # Else each request waits 40 ms for the ACK of the frame before it.
    c.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    c.send(SettingsFrame(0, settings={4: 0}), c.req(1, path="/len/60000"))
    for _ in range(n):
        sid += 2; c.send(c.req(sid, path="/len/200000"))
        # Its head is here, and no body can be: it is in progress.
        got, closed = c.frames(lambda f: f.stream_id == sid or isinstance(f, GoAwayFrame)); fs += got
        if closed or last_goaway(got) is not None: break
        c.send({"canceled": RstStreamFrame(sid, error_code=8), "canceled without an error": RstStreamFrame(sid, error_code=0),
                "reset for the client's fault": DataFrame(sid, b"x"), "canceled, as many finished": RstStreamFrame(sid, error_code=8)}[how])
        if how == "canceled, as many finished":
            sid += 2; c.send(c.req(sid, path="/len/200000", method="HEAD")); got, closed = c.frames(ended(sid)); fs += got # a hit
            if closed or last_goaway(got) is not None: break
    c.send(WindowUpdateFrame(1, window_increment=60000)); got, _ = c.frames(ended(1)); fs += got
    size = sum(len(f.data) for f in fs if isinstance(f, DataFrame) and f.stream_id == 1)
    if size != 60000: return "download cut: %d, %s" % (size, last_goaway(fs))
    return {0: "told", None: "served"}.get(last_goaway(fs), str(last_goaway(fs)))
CANCELS = ["canceled", "canceled without an error", "reset for the client's fault", "canceled, as many finished"]

def cases():
    c = None

    # §10.5: requests opened and given up.
    for how in CANCELS: case("requests %s without end" % how, "told", cancels(how))    # A page left with all it had open, twice.
    c = C(settings=False); c.send(SettingsFrame(0, settings={4: 0}))
    for first in (1, 201):
        sids = range(first, first + 200, 2)
        c.send(*[c.req(s, path="/len/200000") for s in sids]); c.frames(lambda f: f.stream_id == sids[-1])
        c.send(*[RstStreamFrame(s, error_code=8) for s in sids]); c.frames(timeout=0.5)
    c.send(c.req(401, path="/none", method="HEAD")); fs, _ = c.frames(ended(401))
    case("a hundred canceled at once, twice: still served", ("404", None), (status(fs, 401), last_goaway(fs)))

    # §10.5: frames without end that ask for nothing.
    for what in FLOODS: case("%s without end" % what, "calm", flood(what))
    # Not for a client that is sent much: 20 MB, both windows given back for
    # every 4 KiB, 10000 frames; nor 1000 requests with 3 PRIORITY each.
    c = C(); c.send(c.req(1, path="/len/20000000")); got = owed = 0; closed = False
    while got < 20000000 and not closed:
        fs, closed = c.frames(lambda f: isinstance(f, (DataFrame, GoAwayFrame)))
        if not fs or last_goaway(fs) is not None: break
        n = sum(len(f.data) for f in fs if isinstance(f, DataFrame)); got += n; owed += n
        if 4096 <= owed: c.send((WindowUpdateFrame(0, window_increment=4096).serialize() + WindowUpdateFrame(1, window_increment=4096).serialize()) * (owed // 4096)); owed %= 4096
    case("a large body, both windows given back every 4 KiB", 20000000, got)
    c = C(); got = 0
    for sid in range(1, 2001, 2):
        c.send(*[PriorityFrame(sid, depends_on=0, stream_weight=1)] * 3, c.req(sid)); fs, closed = c.frames(ended(sid))
        if status(fs, sid) != "200": break
        got += 1
    case("1000 requests, 3 PRIORITY with each", 1000, got)

    c = C(); c.send(c.req(1)); fs, _ = c.frames(ended(1))
    case("GET answered", "200", status(fs, 1))
    case("server preface is SETTINGS", "Settings", kinds(fs)[0])
    c.send(PingFrame(0, opaque_data=b"12345678")); fs, _ = c.frames(lambda f: isinstance(f, PingFrame))
    case("PING acked", ["PingAck"], [k for k in kinds(fs) if k.startswith("Ping")])

    # §3.4
    c = C(preface=b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"); fs, closed = c.frames(goaway)
    case("bad preface: GOAWAY PROTOCOL_ERROR", PROTOCOL, last_goaway(fs))
    c = C(settings=False); c.send(PingFrame(0, opaque_data=b"12345678")); fs, _ = c.frames(goaway)
    case("first frame not SETTINGS", PROTOCOL, last_goaway(fs))

    # §5.1.1
    c = C(); c.send(c.req(2)); fs, _ = c.frames(goaway)
    case("even stream id", PROTOCOL, last_goaway(fs))
    c = C(); c.send(c.req(5)); c.frames(ended(5)); c.send(c.req(3)); fs, _ = c.frames(goaway)
    case("stream id going down", STREAM_CLOSED, last_goaway(fs))
    c = C(); c.send(DataFrame(9, b"x")); fs, _ = c.frames(goaway)
    case("DATA on an idle stream", PROTOCOL, last_goaway(fs))
    c = C(); c.send(c.req(1)); c.frames(ended(1)); c.send(DataFrame(1, b"x")); fs, _ = c.frames(lambda f: isinstance(f, (RstStreamFrame, GoAwayFrame)))
    case("DATA on a closed stream", [STREAM_CLOSED], [f.error_code for f in fs if isinstance(f, (RstStreamFrame, GoAwayFrame))])
    c = C(); c.send(RstStreamFrame(7, error_code=8)); fs, _ = c.frames(goaway)
    case("RST_STREAM on an idle stream", PROTOCOL, last_goaway(fs))
    c = C(); c.send(WindowUpdateFrame(7, window_increment=1)); fs, _ = c.frames(goaway)
    case("WINDOW_UPDATE on an idle stream", PROTOCOL, last_goaway(fs))

    # §4.2, §6.x frame rules
    c = C(); c.send(b"\x00\x40\x01\x00\x00\x00\x00\x00\x01" + b"\x00" * 16385); fs, _ = c.frames(goaway)
    case("frame over max size", FRAME_SIZE, last_goaway(fs))
    c = C(); c.send(b"\x00\x00\x05\x04\x00\x00\x00\x00\x00" + b"\x00" * 5); fs, _ = c.frames(goaway)
    case("SETTINGS of 5 bytes", FRAME_SIZE, last_goaway(fs))
    c = C(); c.send(SettingsFrame(0, settings={4: 2**31})); fs, _ = c.frames(goaway)
    case("initial window over 2^31-1", FLOW, last_goaway(fs))
    c = C(); c.send(SettingsFrame(0, settings={5: 100})); fs, _ = c.frames(goaway)
    case("max frame size under 16384", PROTOCOL, last_goaway(fs))
    c = C(); c.send(WindowUpdateFrame(0, window_increment=2**31 - 1)); fs, _ = c.frames(goaway)
    case("connection window over 2^31-1", FLOW, last_goaway(fs))
    # §6.9.1: over the maximum only while the window has something left: a
    # request whose body is awaited, so that no response has used it.
    c = C(); c.send(c.req(1, path="/post", method="POST", end=False, extra=[("content-length", "5")]), WindowUpdateFrame(1, window_increment=2**31 - 1)); fs, _ = c.frames(rst(1))
    case("stream window over 2^31-1", FLOW, rst_code(fs, 1))
    # All 65535 used, the same increment makes it 2^31-1: allowed.
    c = C(); c.send(c.req(1, path="/len/100000")); got = 0
    def used(f):
        nonlocal got
        if isinstance(f, DataFrame): got += len(f.data)
        return got == 65535
    c.frames(used); first = got
    c.send(WindowUpdateFrame(1, window_increment=2**31 - 1), WindowUpdateFrame(0, window_increment=100000)); fs, _ = c.frames(ended(1))
    got = first + sum(len(f.data) for f in fs if isinstance(f, DataFrame))
    case("stream window to 2^31-1 exactly, once used up", (65535, 100000, None), (first, got, rst_code(fs, 1)))
    c = C(); c.send(b"\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x00\x00\x00"); fs, _ = c.frames(lambda f: isinstance(f, (RstStreamFrame, GoAwayFrame)))
    case("WINDOW_UPDATE of 0 (idle stream: connection error)", PROTOCOL, last_goaway(fs))
    c = C(); c.send(c.req(1, end=False), b"\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x00\x00\x00"); fs, _ = c.frames(rst(1))
    case("WINDOW_UPDATE of 0 on a stream", PROTOCOL, rst_code(fs, 1))
    c = C(); c.send(b"\x00\x00\x08\x07\x00\x00\x00\x00\x01" + b"\x00" * 8); fs, _ = c.frames(goaway)
    case("GOAWAY on a stream", PROTOCOL, last_goaway(fs))
    c = C(); c.send(b"\x00\x00\x07\x06\x00\x00\x00\x00\x00" + b"\x00" * 7); fs, _ = c.frames(goaway)
    case("PING of 7 bytes", FRAME_SIZE, last_goaway(fs))
    c = C(); c.send(c.req(3, path="/len/200000"), b"\x00\x00\x04\x02\x00\x00\x00\x00\x03" + b"\x00" * 4); fs, _ = c.frames(rst(3))
    case("PRIORITY of 4 bytes on a stream: stream error", FRAME_SIZE, rst_code(fs, 3))
    c = C(); c.send(b"\x00\x00\x04\x02\x00\x00\x00\x00\x03" + b"\x00" * 4); fs, _ = c.frames(goaway)
    case("PRIORITY of 4 bytes on an idle stream: connection error", FRAME_SIZE, last_goaway(fs))
    c = C(); c.send(b"\x00\x00\x05\x05\x04\x00\x00\x00\x01\x00\x00\x00\x02\x82"); fs, _ = c.frames(goaway)
    case("PUSH_PROMISE from a client", PROTOCOL, last_goaway(fs))
    c = C(); c.send(b"\x00\x00\x03\xfa\xff\x00\x00\x00\x01abc", c.req(1)); fs, _ = c.frames(ended(1))
    case("unknown frame type ignored", "200", status(fs, 1))

    # §4.3, §6.10
    c = C(); h = c.req(1); h.flags.discard("END_HEADERS"); c.send(h, PingFrame(0, opaque_data=b"12345678")); fs, _ = c.frames(goaway)
    case("another frame inside a field block", PROTOCOL, last_goaway(fs))
    c = C(); c.send(ContinuationFrame(1, b"\x82", flags=["END_HEADERS"])); fs, _ = c.frames(goaway)
    case("CONTINUATION with no block open", PROTOCOL, last_goaway(fs))
    c = C(); h = c.req(1); blk = h.data; h.data = blk[:2]; h.flags.discard("END_HEADERS")
    c.send(h, ContinuationFrame(1, blk[2:4]), ContinuationFrame(1, blk[4:], flags=["END_HEADERS"])); fs, _ = c.frames(ended(1))
    case("a block split over CONTINUATION", "200", status(fs, 1))
    c = C(); h = c.req(1); h.flags.discard("END_HEADERS"); c.send(h, *[ContinuationFrame(1, b"") for _ in range(200)]); fs, _ = c.frames(goaway)
    case("endless empty CONTINUATION", CALM, last_goaway(fs))
    c = C(); c.send(HeadersFrame(1, b"\xbe", flags=["END_HEADERS", "END_STREAM"])); fs, _ = c.frames(goaway)
    case("HPACK index past the tables", COMPRESSION, last_goaway(fs))

    # §8.1.1, §8.2, §8.3: malformed requests are stream errors
    mal = [
        ("upper-case name", [("X-Foo", "a")]),
        ("name that is no token", [("x(a", "b")]),
        ("connection field", [("connection", "keep-alive")]),
        ("te other than trailers", [("te", "gzip")]),
        ("value with CR LF", [("x-a", "b\r\nx-b: c")]),
        ("value with leading space", [("x-a", " b")]),
        ("pseudo after regular", [("x-a", "b"), (":method", "GET")]),
        ("unknown pseudo", [(":foo", "b")]),
        ("host differing from :authority", [("host", "other.test")]),
    ]
    for name, extra in mal:
        c = C(); c.send(c.req(1, extra=extra)); fs, _ = c.frames(lambda f: isinstance(f, (RstStreamFrame, GoAwayFrame)) or ended(1)(f))
        case("malformed: " + name, PROTOCOL, rst_code(fs, 1))
    for name, hs in [
        ("method with a space", [(":method", "GET /x HTTP/1.1"), (":scheme", "http"), (":path", "/len/1"), (":authority", "w.test")]),
        ("method with a control", [(":method", "GE\x01T"), (":scheme", "http"), (":path", "/len/1"), (":authority", "w.test")]),
        ("empty method", [(":method", ""), (":scheme", "http"), (":path", "/len/1"), (":authority", "w.test")]),
        ("path with a space", [(":method", "GET"), (":scheme", "http"), (":path", "/len/1 HTTP/1.1"), (":authority", "w.test")]),
        ("path with DEL", [(":method", "GET"), (":scheme", "http"), (":path", "/len/1\x7f"), (":authority", "w.test")]),
        ("authority with a space", [(":method", "GET"), (":scheme", "http"), (":path", "/len/1"), (":authority", "w.test x")]),
        ("empty path", [(":method", "GET"), (":scheme", "http"), (":path", ""), (":authority", "w.test")]),
    ]:
        c = C(); c.send(HeadersFrame(1, c.block(hs), flags=["END_HEADERS", "END_STREAM"])); fs, _ = c.frames(rst(1))
        case("malformed: " + name, PROTOCOL, rst_code(fs, 1))
    for v in ["1_0", "+5", "-0", "", " 5", "5 "]:
        c = C(); c.send(c.req(1, path="/post", method="POST", end=False, extra=[("content-length", v)]), DataFrame(1, b"x" * 5, flags=["END_STREAM"])); fs, _ = c.frames(rst(1))
        case("malformed: content-length %r" % v, PROTOCOL, rst_code(fs, 1))
    c = C(); c.send(HeadersFrame(1, c.block([(":method", "GET"), (":path", "/len/1"), (":authority", "w.test")]), flags=["END_HEADERS", "END_STREAM"])); fs, _ = c.frames(rst(1))
    case("malformed: no :scheme", PROTOCOL, rst_code(fs, 1))
    c = C(); c.send(HeadersFrame(1, c.block([(":method", "GET"), (":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "w.test")]), flags=["END_HEADERS", "END_STREAM"])); fs, _ = c.frames(rst(1))
    case("malformed: :method twice", PROTOCOL, rst_code(fs, 1))
    c = C(); c.send(c.req(1, path="/post", method="POST", end=False, extra=[("content-length", "10")]), DataFrame(1, b"12345", flags=["END_STREAM"])); fs, _ = c.frames(rst(1))
    case("body shorter than content-length", PROTOCOL, rst_code(fs, 1))
    c = C(); c.send(c.req(1, path="/post", method="POST", end=False, extra=[("content-length", "3")]), DataFrame(1, b"12345")); fs, _ = c.frames(rst(1))
    case("body longer than content-length", PROTOCOL, rst_code(fs, 1))
    c = C(); c.send(c.req(1, extra=[("content-length", "3")])); fs, _ = c.frames(rst(1))
    case("content-length with END_STREAM on HEADERS", PROTOCOL, rst_code(fs, 1))

    # Bodies, trailers, cookies, 431, refusal, flow control
    c = C(); c.send(c.req(1, path="/post", method="POST", end=False, extra=[("content-length", "5")]), DataFrame(1, b"hello", flags=["END_STREAM"])); fs, _ = c.frames(ended(1))
    body = b"".join(f.data for f in fs if isinstance(f, DataFrame) and f.stream_id == 1)
    case("POST body", (b"201", b"got 5: hello\n"), (status(fs, 1).encode(), body))
    c = C(); c.send(c.req(1, path="/post", method="POST", end=False), DataFrame(1, b"abc"), HeadersFrame(1, c.block([("x-trailer", "1")]), flags=["END_HEADERS", "END_STREAM"])); fs, _ = c.frames(ended(1))
    case("POST with trailers", "201", status(fs, 1))
    c = C(); c.send(c.req(1, path="/post", method="POST", end=False), DataFrame(1, b"abc"), HeadersFrame(1, c.block([("x-trailer", "1")]), flags=["END_HEADERS"])); fs, _ = c.frames(rst(1))
    case("trailers without END_STREAM", PROTOCOL, rst_code(fs, 1))
    c = C(); h = c.req(1, extra=[("x-big", "v" * 8000)] * 10); blk = h.data; h.data = blk[:16384]; h.flags.discard("END_HEADERS")
    parts = [blk[i:i+16384] for i in range(16384, len(blk), 16384)]
    c.send(h, *[ContinuationFrame(1, p, flags=["END_HEADERS"] if i == len(parts) - 1 else []) for i, p in enumerate(parts)]); fs, _ = c.frames(ended(1))
    case("header list over the limit: 431", "431", status(fs, 1))
    c = C(); c.send(c.req(1)); fs, _ = c.frames(ended(1))
    case("...and the connection goes on", "200", status(fs, 1))
    # As much as HTTP/1.1's 16 KiB of head, whatever its fields: 24 KiB
    # counting 32 bytes for each (§6.5.2). Here 1000 a field, counted so.
    for n, want in ((23, "200"), (25, "431")):
        c = C(); h = c.req(1, extra=[("x-%02d" % i, "0" * 964) for i in range(n)]); blk = h.data; h.data = blk[:16384]
        rest = [ContinuationFrame(1, blk[16384:], flags=["END_HEADERS"])] if 16384 < len(blk) else []
        if rest: h.flags.discard("END_HEADERS")
        c.send(h, *rest); fs, _ = c.frames(ended(1))
        case("a header list of %d KB" % n, want, status(fs, 1))
    # A few bytes naming one large table entry over and over (RFC 7541 §7.3).
    case("a large field named once, twice, once again", REPEATS, repeats())
    c = C(); c.send(c.req(1, path="/len/200000")); fs, _ = c.frames(timeout=0.5)
    got = sum(len(f.data) for f in fs if isinstance(f, DataFrame))
    case("a response stops at the stream's window", 65535, got)
    c.send(WindowUpdateFrame(0, window_increment=200000), WindowUpdateFrame(1, window_increment=200000)); fs, _ = c.frames(ended(1))
    got += sum(len(f.data) for f in fs if isinstance(f, DataFrame))
    case("...and goes on with WINDOW_UPDATE", 200000, got)
    c = C(); c.send(SettingsFrame(0, settings={4: 10})); c.frames(timeout=0.2); c.send(c.req(1, path="/len/100")); fs, _ = c.frames(timeout=0.5)
    case("SETTINGS_INITIAL_WINDOW_SIZE 10: 10 bytes", [10], [len(f.data) for f in fs if isinstance(f, DataFrame)])
    c.send(SettingsFrame(0, settings={4: 1000})); fs, _ = c.frames(ended(1))
    case("...the rest once the setting grows (§6.9.2)", 90, sum(len(f.data) for f in fs if isinstance(f, DataFrame)))
    c = C(); c.send(c.req(1, path="/len/200000")); c.frames(timeout=0.3); c.send(RstStreamFrame(1, error_code=8)); c.send(c.req(3)); fs, _ = c.frames(ended(3))
    case("client cancels a stream; the next is served", "200", status(fs, 3))

def timeouts():
    # With check-h2.sh's short limits: 1 s.
    # An idle connection is told (§6.8), then closed 1 s later.
    def told_then_closed(name, c, t0, last):
        fs, _ = c.frames(goaway, timeout=4)
        said = [(f.last_stream_id, f.error_code) for f in fs if isinstance(f, GoAwayFrame)]
        case(name + ": GOAWAY after ~1 s", ([(last, 0)], 1), (said, round(time.time() - t0)))
        fs, closed = c.frames(timeout=4)
        case(name + ": then closed after ~1 s more", (True, 2), (closed, round(time.time() - t0)))
    t0 = time.time(); told_then_closed("idle connection", C(), t0, 0)
    c = C(); c.send(c.req(1)); c.frames(ended(1)); told_then_closed("idle again after a stream", c, time.time(), 1)
    c = C(); c.send(c.req(1)); c.frames(ended(1)); c.frames(goaway); c.send(c.req(3)); fs, _ = c.frames(rst(3))
    case("a request after the GOAWAY is refused", REFUSED, rst_code(fs, 3))
    c.send(DataFrame(99, b"x")); fs, _ = c.frames(goaway)
    case("...and an error's GOAWAY names no higher stream", [(1, PROTOCOL)], [(f.last_stream_id, f.error_code) for f in fs if isinstance(f, GoAwayFrame)])
    # (check-h2.sh runs these with no limit on control frames, so that it is
    # the timeout that ends this one.)
    # PINGs without end, their answers read: still 1 s idle, 1 s to leave.
    # As many answers are read as PINGs sent: with more and more unread, both
    # ends would come to wait in a write. A wait that times out is no close.
    c = C(); c.send(c.req(1)); c.frames(ended(1)); t0 = time.time(); closed = False
    ping = PingFrame(0, opaque_data=b"12345678").serialize() * 50
    c.s.settimeout(5); owed = 0
    while not closed and time.time() - t0 < 10:
        try:
            c.s.sendall(ping); owed += len(ping)
            while 0 < owed and not closed: got = len(c.s.recv(65536)); owed -= got; closed = got == 0
        except TimeoutError: break
        except OSError: closed = True
    case("idle but for PINGs without end: closed after ~2 s", (True, 2), (closed, round(time.time() - t0)))
    c = C(); t0 = time.time(); c.send(c.req(1, path="/post", method="POST", end=False, extra=[("content-length", "10")]), DataFrame(1, b"12345")); fs, _ = c.frames(lambda f: isinstance(f, RstStreamFrame) or ended(1)(f), timeout=4)
    case("a stalled body: 408 after ~1 s", ("408", 1), (status(fs, 1), round(time.time() - t0)))
    c.send(c.req(3)); fs, _ = c.frames(ended(3))
    case("...the connection goes on", "200", status(fs, 3))
    c = C(); c.send(SettingsFrame(0, settings={4: 100})); c.frames(timeout=0.2); t0 = time.time(); c.send(c.req(1, path="/len/100000")); fs, _ = c.frames(rst(1), timeout=4)
    case("a response stalled on its window: reset after ~1 s", (8, 1), (rst_code(fs, 1), round(time.time() - t0)))
    c.send(c.req(3, path="/len/50")); fs, _ = c.frames(timeout=1)
    case("...another stream still gets its 50 bytes in 100-byte window", "200", status(fs, 3))

def closes(pid=None):
    """With `pid`, connection_close off: on by its rule alone for c.test, and
    for w.test once burrow is told to reload. Without: on for all."""
    ends_after_one("w.test" if pid is None else "c.test")
    if pid is None: return
    c = C(); c.send(c.req(1)); fs, _ = c.frames(ended(1))
    more, _ = c.frames(goaway, timeout=1.5)
    case("control: off, a request ends and the connection goes on", ("200", None), (status(fs, 1), last_goaway(fs + more)))
    os.kill(pid, signal.SIGHUP); end = time.time() + 10
    while time.time() < end: # until a new connection is told
        n = C(); n.send(n.req(1)); fs, _ = n.frames(goaway, timeout=1.5)
        if last_goaway(fs) is not None: break
    t0 = time.time(); c.send(c.req(3)); fs, _ = c.frames(goaway)
    case("reloaded on: a connection open before is told with its next response", ("200", [(LAST, 0)], 0), (status(fs, 3), told(fs), round(time.time() - t0)))

LAST = 2**31 - 1
def ends_after_one(host):
    """RFC 9113 §6.8: told twice. The first GOAWAY refuses nothing."""
    c = C(); t0 = time.time(); c.send(c.req(1, host=host)); fs, _ = c.frames(goaway)
    case(host + ": the response, then GOAWAY once open for ~1 s", ("200", [(LAST, 0)], 1), (status(fs, 1), told(fs), round(time.time() - t0)))
    c.send(c.req(3, host=host)); t0 = time.time(); fs, _ = c.frames(goaway)
    case(host + ": a request that crossed it is served, and named the last after ~1 s", ("200", [(3, 0)], 1), (status(fs, 3), told(fs), round(time.time() - t0)))
    _, closed = c.frames(timeout=4)
    case(host + ": then the connection closes, ~1 s later", (True, 2), (closed, round(time.time() - t0)))
    # One in progress, held by its window, as others end.
    c = C(); c.send(SettingsFrame(0, settings={4: 100})); c.frames(timeout=0.2)
    c.send(c.req(1, path="/len/1000", host=host)); c.frames(lambda f: isinstance(f, DataFrame)); time.sleep(1.1)
    c.send(c.req(3, host=host)); fs, _ = c.frames(goaway)
    case(host + ": told as another ends", ("200", [(LAST, 0)]), (status(fs, 3), told(fs)))
    time.sleep(1.1); c.send(c.req(5, host=host), c.req(7, host=host)); fs, _ = c.frames(rst(7)); more, _ = c.frames(ended(5), timeout=1) if status(fs, 5) is None else ([], False)
    case(host + ": the client goes on: the last is named, the next refused", ("200", [(5, 0)], REFUSED), (status(fs + more, 5), told(fs + more), rst_code(fs, 7)))
    c.send(WindowUpdateFrame(1, window_increment=2000)); fs, closed = c.frames(timeout=4)
    case(host + ": the one in progress finishes, then it closes", (900, True), (sum(len(f.data) for f in fs if isinstance(f, DataFrame) and f.stream_id == 1), closed))

def told(fs): return [(f.last_stream_id, f.error_code) for f in fs if isinstance(f, GoAwayFrame)]

def drain(pid):
    c = C(); c.send(SettingsFrame(0, settings={4: 100})); c.frames(timeout=0.2)
    c.send(c.req(1, path="/len/1000")); fs, _ = c.frames(timeout=0.3)
    os.kill(pid, signal.SIGTERM); time.sleep(0.3)
    c.send(WindowUpdateFrame(1, window_increment=2000), WindowUpdateFrame(0, window_increment=2000)); fs2, closed = c.frames(timeout=3)
    fs += fs2
    got = sum(len(f.data) for f in fs if isinstance(f, DataFrame))
    case("the stream in progress finishes", 1000, got)
    case("then GOAWAY NO_ERROR", 0, last_goaway(fs))
    case("then the connection closes", True, closed)

if sys.argv[1] == "repeats":
    r = repeats(); print(r if isinstance(r, str) else " ".join(map(str, r))); sys.exit(0)
if sys.argv[1] == "floods":
    print(" ".join(map(flood, FLOODS))); sys.exit(0)
if sys.argv[1] == "cancels":
    print(" ".join(map(cancels, CANCELS))); sys.exit(0)
{"cases": lambda: cases(), "timeouts": lambda: timeouts(), "drain": lambda: drain(int(sys.argv[3])),
 "closes": lambda: closes(*map(int, sys.argv[3:]))}[sys.argv[1]]()
print("%d/%d" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
