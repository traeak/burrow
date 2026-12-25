#!/bin/sh
# End-to-end check of downloads a parent breaks off (docs/connections.md,
# "Broken downloads"): the next parent is asked for the bytes still missing
# (Range, If-Range), and the client has the whole file, whichever way it
# passes through burrow: read whole, shared as it arrives, passed on, in
# blocks, compressed, or a range of it. The same for one that stops sending,
# for several clients at once, and with one request allowed at a time. What
# was stored is whole. Nothing is taken from a parent with another version
# (or none it can prove): the download is then cut short, and not stored.
# Controls: burrow without it (BURROW_TEST_NO_RESUME), and taking any
# version (BURROW_TEST_RESUME_ANY_VALIDATOR), which mixes two.
#
# usage: tools/check-resume.sh   (after zig build; needs python3, with hpack
# and hyperframe for the HTTP/2 parent.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=19031  # three burrows: with it, without it, and taking any version
first=19034 # the three parents, asked in order, and one over HTTP/2
pids=
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

cat > "$tmp/compress.zon" <<EOF
.{ .content_types = .{"text/*"} }
EOF
cat > "$tmp/key.zig" <<'RULES'
const burrow = @import("burrow");
pub fn send_request(sreq: burrow.ServerRequest) void {
    sreq.setHeader("X-Key", "secret");
}
RULES
to() { echo ".{ .to = .{.{ .url = \"http://127.0.0.1:$((first + $1))\" }} }"; }
groups=".groups = .{ $(to 0), $(to 1), $(to 2) }"
cat > "$tmp/remap.zon" <<EOF
.{ .retry_num = 2, .timeout_ms = 1000, .retry_codes = .{503}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .name = "plain", .from = "http://plain.test", $groups },
     .{ .name = "one", .from = "http://one.test", .concurrent_rule_requests = 1, $groups },
     .{ .name = "none", .from = "http://none.test", .retry_num = 0, .to = .{.{ .url = "http://127.0.0.1:$first" }} },
     .{ .name = "h2", .from = "http://h2.test", .groups = .{ .{ .to = .{.{ .url = "http://127.0.0.1:$((first + 3))", .protocol = .http2 }} }, $(to 1) } },
     .{ .name = "alone", .from = "http://alone.test", .to = .{.{ .url = "http://127.0.0.1:$first" }} },
     .{ .name = "patient", .from = "http://patient.test", .timeout_ms = 60000, $groups },
     .{ .name = "forward", .from = "http://forward.test", .range_miss = .forward, $groups },
     .{ .name = "slice", .from = "http://slice.test", .slice = true, .slice_bytes = 65536, $groups },
     .{ .name = "gz", .from = "http://gz.test", .compress = "$tmp/compress.zon", $groups },
     .{ .name = "key", .from = "http://key.test", .rules_file = "$tmp/key.zig", $groups },
   } }
EOF
start() { # N [ENV=VALUE]
  n=$1
  shift
  mkdir -p "$tmp/store$n"
  "$burrow" -format-disk "$tmp/store$n/s" 256M -avg-object 64K > "$tmp/format.log" 2>&1 || { cat "$tmp/format.log"; exit 1; }
  cat > "$tmp/$n.zon" <<EOF
.{ .port = $((port + n)), .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .cache_size_bytes = 67108864, .max_object_bytes = 1048576, .share_window_bytes = 1048576, .shutdown_timeout_ms = 1000,
   .disk = .{ .paths = .{"$tmp/store$n/s"}, .state = "$tmp/store$n/state" },
   .remap_rules_file = "$tmp/remap.zon" }
EOF
  env "$@" "$burrow" -cfg "$tmp/$n.zon" > "$tmp/$n.log" 2>&1 &
  pids="$pids $!"
}
start 0 BURROW_TEST_NONE=1
main=$!
start 1 BURROW_TEST_NO_RESUME=1
start 2 BURROW_TEST_RESUME_ANY_VALIDATOR=1

cat > "$tmp/check.py" <<'PY'
import collections, hashlib, http.client, http.server, json, os, random, signal, socket, struct, sys, threading, time, zlib
port, first, pid, log = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
ON, OFF, ANY = port, port + 1, port + 2
problems = 0
def expect(name, good, got=""):
    global problems
    if good: print("ok: " + name)
    else:
        problems += 1
        print("PROBLEM: %s: %s" % (name, got))

def body(path, version):
    """/NAME/SIZE: text or not by its name, another for each version."""
    size = int(path.split("/")[2])
    r = random.Random(path + version)
    if "text" in path:
        return (b"%016x\n" * (size // 17 + 1) % tuple(r.getrandbits(64) for _ in range(size // 17 + 1)))[:size]
    return r.randbytes(size)
bodies = {}
def content(path, version="1"):
    k = path, version
    if k not in bodies: bodies[k] = body(path, version)
    return bodies[k]

class Origin:
    """A parent. What it does is in its fields, for every request."""
    def __init__(self, i):
        self.reset()
        o = self
        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass
            def do_GET(self): o.answer(self)
        class S(http.server.ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 128
            def handle_error(self, *a): pass
        self.s = S(("127.0.0.1", first + i), H)
        threading.Thread(target=self.s.serve_forever, args=(0.02,), daemon=True).start()
    def reset(self):
        self.asked = []          # (Range, If-Range, X-Key, Accept-Encoding)
        self.cut = None          # bytes sent of each answer before it stops
        self.stall = False       # stops sending, the connection open
        self.slow = 0            # seconds before the answer
        self.version = "1"
        self.etag = '"%s"'       # of the version; "" for none
        self.ranges = True
        self.shift = 0           # added to the Content-Range it gives
        self.status = None
        self.chunked = False
        self.cc = "max-age=600"
    def answer(self, h):
        self.asked.append((h.headers.get("Range"), h.headers.get("If-Range"), h.headers.get("X-Key"), h.headers.get("Accept-Encoding")))
        if self.slow: time.sleep(self.slow)
        data = content(h.path, self.version)
        tag = self.etag % self.version if self.etag else ""
        a, z, status = 0, len(data), self.status or 200
        rng, cond = h.headers.get("Range"), h.headers.get("If-Range")
        if rng and self.ranges and status == 200 and (cond is None or cond == tag):
            lo, _, hi = rng[6:].partition("-")
            a, z, status = int(lo), min(int(hi) + 1 if hi else len(data), len(data)), 206
        out = data[a:z]
        h.send_response(status)
        h.send_header("Cache-Control", self.cc)
        h.send_header("Content-Type", "text/plain" if "text" in h.path else "video/mp4")
        if tag: h.send_header("ETag", tag)
        if status == 206: h.send_header("Content-Range", "bytes %d-%d/%d" % (a + self.shift, z - 1 + self.shift, len(data)))
        if self.chunked: h.send_header("Transfer-Encoding", "chunked")
        else: h.send_header("Content-Length", str(len(out)))
        h.end_headers()
        n = len(out) if self.cut is None else min(self.cut, len(out))
        try:
            if self.chunked: h.wfile.write(b"%x\r\n" % len(out))
            h.wfile.write(out[:n])
            if n < len(out):
                h.wfile.flush()
                if self.stall: time.sleep(4)
                h.close_connection = True
                h.connection.shutdown(socket.SHUT_RDWR)
            elif self.chunked: h.wfile.write(b"\r\n0\r\n\r\n")
        except OSError: h.close_connection = True

o = [Origin(i) for i in range(3)]
def reset(**first_one):
    for x in o: x.reset()
    for k, v in first_one.items(): setattr(o[0], k, v)
seq = 0
def fresh(size, kind="f"):
    global seq
    seq += 1
    return "/%s%d/%d" % (kind, seq, size)
def ask(p, host, path, headers={}, timeout=20):
    """(status, body, whole)."""
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=timeout)
    try:
        c.request("GET", path, headers=dict(headers, Host=host + ".test"))
        r = c.getresponse()
        try: return r.status, r.read(), True
        except http.client.IncompleteRead as e: return r.status, e.partial, False
    except (http.client.HTTPException, OSError) as e: return repr(e), b"", False
    finally: c.close()
def stats(p):
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=20)
    c.request("GET", "/_stats")
    s = json.loads(c.getresponse().read())
    c.close()
    return s
def resumed(p, rule): return [x["resumed"] for x in stats(p)["parents"] if x["rule"] == rule]
def show(got): return got[0], len(got[1]), got[2]
def good(got, path, version="1", a=0, z=None, status=200):
    return got[0] == status and got[2] and got[1] == content(path, version)[a:z]
def short(got, path):
    """Cut short, what came being right; or an error, nothing sent yet."""
    return (got[0] in (502, 504)) or (not got[2] and content(path).startswith(got[1]))

for p in ON, OFF, ANY:
    for _ in range(200):
        try:
            if [c for c in stats(p)["caches"] if c["name"] == ""][0]["disk"]: break
        except (OSError, http.client.HTTPException, ValueError, KeyError): pass
        time.sleep(0.05)
    else: sys.exit("FAIL: burrow did not start: " + open(log).read())

# Each way through burrow: (name, host, size, headers, cache-control, range).
CUT = 70000
ways = [
    ("read whole", "plain", 100000, "max-age=600", None),
    ("stored as it arrives", "plain", 600000, "max-age=600", None),
    ("shared, too large to store", "plain", 3000000, "max-age=600", None),
    ("passed on, no-store", "plain", 3000000, "no-store", None),
    ("in blocks", "slice", 3000000, "max-age=600", None),
    ("a range of one in blocks", "slice", 3000000, "max-age=600", (200000, 400000)),
    ("a range passed on", "forward", 3000000, "no-store", (200000, 400000)),
    ("one request at a time", "one", 600000, "max-age=600", None),
    ("one request at a time, passed on", "one", 3000000, "no-store", None),
]
def way(p, w, **first_one):
    name, host, size, cc, rng = w
    reset(**dict({"cut": CUT}, **first_one))
    for x in o: x.cc = cc
    path = fresh(size)
    got = ask(p, host, path, {"Range": "bytes=%d-%d" % (rng[0], rng[1] - 1)} if rng else {})
    a, z = rng or (0, size)
    return path, got, good(got, path, "1", a, z, 206 if rng else 200)
for w in ways:
    path, got, whole = way(ON, w)
    # The first byte asked of the second is the one after the break.
    asked_from = int((o[0].asked[0][0] or "bytes=0-")[6:].split("-")[0])
    second = o[1].asked
    expect("broken off, %s: whole, only the rest from the second" % w[0], whole and second and second[0][0].startswith("bytes=%d-" % (asked_from + CUT)), (show(got), o[0].asked, second))
    expect("  asked for with the file's ETag", bool(second) and second[0][1] == '"1"', second)
    path, got, whole = way(OFF, w)
    expect("  control: cut short without it", not whole and (got[0] in (502, 504) or not got[2]), show(got))
    path, got, whole = way(ON, w, stall=True)
    expect("  one that stops sending: the same", whole, show(got))

# What was stored is whole, from memory and from disk.
for w in ways[0], ways[1], ways[4]:
    path, got, whole = way(ON, w)
    time.sleep(0.5)
    before = [len(x.asked) for x in o]
    again = ask(ON, w[1], path)
    expect("%s, then asked for again: a whole hit" % w[0], whole and good(again, path) and [len(x.asked) for x in o] == before, (show(again), before, [len(x.asked) for x in o]))
    if w is ways[4]:
        again = ask(ON, w[1], path, {"Range": "bytes=60000-140000"})
        expect("  and the blocks around the break", good(again, path, "1", 60000, 140001, 206), show(again))

# Several clients of one download.
for w in ways[1], ways[2], ways[4]:
    reset(cut=CUT)
    o[0].slow = 0.3 # so that all of them wait for it
    path = fresh(w[2])
    got = []
    ts = [threading.Thread(target=lambda: got.append(ask(ON, w[1], path))) for _ in range(8)]
    for t in ts: t.start()
    for t in ts: t.join()
    expect("8 clients at once, %s: all whole" % w[0], len(got) == 8 and all(good(g, path) for g in got), [show(g) for g in got])
    expect("  one request to the first, one to the second", w is ways[2] or (len(o[0].asked), len(o[1].asked)) == (1, 1), (o[0].asked, o[1].asked))

# The second breaks off too; then every one.
reset(cut=CUT)
o[1].cut = 50000
path = fresh(600000)
was = resumed(ON, "plain")
got = ask(ON, "plain", path)
now = resumed(ON, "plain")
expect("the second breaks off too: the third ends it", good(got, path) and [r[0] for x in o for r in x.asked] == [None, "bytes=70000-599999", "bytes=120000-599999"], (show(got), [x.asked for x in o]))
expect("  and the stats count both", [b - a for a, b in zip(was, now)] == [0, 1, 1], (was, now))
for x in o: x.cut, x.asked = 50000, []
path = fresh(600000)
t = time.monotonic()
got = ask(ON, "plain", path)
expect("all three do: cut short after the third, at once", short(got, path) and not got[2] and [len(x.asked) for x in o] == [1, 1, 1] and time.monotonic() - t < 3, (show(got), [x.asked for x in o]))
for x in o: x.cut, x.asked = None, []
got = ask(ON, "plain", path)
expect("  and nothing of it was stored", good(got, path) and len(o[0].asked) == 1, (show(got), o[0].asked))

# A parent alone is asked again; retry_num = 0 allows none.
reset(cut=CUT, stall=True)
path = fresh(600000)
def heal():
    while not o[0].asked: time.sleep(0.001)
    time.sleep(0.1)
    o[0].cut = None
threading.Thread(target=heal, daemon=True).start()
got = ask(ON, "alone", path)
expect("the only parent is asked again", good(got, path) and [a[0] for a in o[0].asked] == [None, "bytes=70000-599999"], (show(got), o[0].asked))
reset(cut=CUT)
path = fresh(600000)
got = ask(ON, "none", path)
expect("with retry_num = 0, cut short", short(got, path) and len(o[0].asked) == 1, (show(got), o[0].asked))

# Refused: what can't be shown to be the same file.
def refused(what, p=ON, host="plain", size=600000, first_one={}, others={}):
    reset(cut=CUT, **first_one)
    for x in o[1:]:
        for k, v in others.items(): setattr(x, k, v)
    path = fresh(size)
    got = ask(p, host, path)
    if p == ON:
        expect("not resumed, %s: cut short" % what, short(got, path) and not (got[0] == 200 and got[2]), show(got))
        tries = [len(x.asked) for x in o]
        for x in o: x.reset()
        again = ask(p, host, path)
        expect("  and not stored", good(again, path) and o[0].asked, (show(again), o[0].asked))
        return tries
    return path, got
for size in 100000, 600000, 3000000:
    refused("another ETag, %d bytes" % size, size=size, others={"version": "2"})
tries = refused("a weak ETag", first_one={"etag": 'W/"%s"'}, others={"etag": 'W/"%s"'})
expect("  the others not asked", tries == [1, 0, 0], tries)
tries = refused("no ETag", first_one={"etag": ""}, others={"etag": ""})
expect("  the others not asked", tries == [1, 0, 0], tries)
refused("another range than asked for", others={"shift": -1})
refused("all of another version", others={"version": "2", "ranges": False})
refused("a 404", others={"status": 404})
tries = refused("a chunked body", first_one={"chunked": True})
expect("  the others not asked", tries == [1, 0, 0], tries)
refused("blocks, another ETag", host="slice", size=3000000, others={"version": "2"})
path, got = refused("", ANY, others={"version": "2", "ranges": False})
mixed = content(path)[:CUT] + content(path, "2")[CUT:]
expect("control: any version taken, the file is two mixed", got[1] == mixed, (show(got),))

# The first with another version is passed over for one with the same.
reset(cut=CUT)
o[1].version = "2"
path = fresh(600000)
got = ask(ON, "plain", path)
expect("the second has another version, the third the same: whole", good(got, path), (show(got), [x.asked for x in o]))
# One that ignores Range.
for size in 100000, 600000, 3000000:
    reset(cut=CUT)
    o[1].ranges = False
    path = fresh(size)
    got = ask(ON, "plain", path)
    expect("the second ignores Range, %d bytes: whole, past what was had" % size, good(got, path) and o[2].asked == [], (show(got), [x.asked for x in o]))

# The first over HTTP/2: its stream reset, or its connection lost.
try:
    import hpack
    from hyperframe.frame import DataFrame, Frame, HeadersFrame, RstStreamFrame, SettingsFrame
except ImportError: hpack = None
if hpack:
    lost = [False]
    def serve(s):
        enc, dec, f = hpack.Encoder(), hpack.Decoder(), s.makefile("rb")
        f.read(24)
        s.sendall(SettingsFrame(0).serialize())
        while True:
            head = f.read(9)
            if len(head) < 9: return
            fr, n = Frame.parse_frame_header(memoryview(head))
            fr.parse_body(memoryview(f.read(n)))
            if isinstance(fr, SettingsFrame) and "ACK" not in fr.flags: s.sendall(SettingsFrame(0, flags=["ACK"]).serialize())
            if not isinstance(fr, HeadersFrame): continue
            path = dict(dec.decode(fr.data))[":path"]
            data = content(path)
            block = enc.encode([(":status", "200"), ("content-length", str(len(data))), ("etag", '"1"'), ("cache-control", "max-age=600")])
            s.sendall(HeadersFrame(fr.stream_id, block, flags=["END_HEADERS"]).serialize())
            for i in range(5): s.sendall(DataFrame(fr.stream_id, data[i * 10000:(i + 1) * 10000]).serialize())
            time.sleep(0.1)
            if lost[0]: return s.shutdown(socket.SHUT_RDWR)
            s.sendall(RstStreamFrame(fr.stream_id, error_code=2).serialize())
    ls = socket.create_server(("127.0.0.1", first + 3))
    def accept():
        while True: threading.Thread(target=serve, args=(ls.accept()[0],), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    for what, lost[0] in ("stream reset", False), ("connection lost", True):
        for size in 100000, 600000:
            reset()
            path = fresh(size)
            got = ask(ON, "h2", path)
            expect("over HTTP/2, %s, %d bytes: whole" % (what, size), good(got, path) and [a[0] for a in o[1].asked] == ["bytes=50000-%d" % (size - 1)], (show(got), o[1].asked))
            got = ask(OFF, "h2", path)
            expect("  control: cut short without it", short(got, path), show(got))
else: print("skipped: a parent over HTTP/2 (python3 has no hpack and hyperframe)")

# The request is the first one's.
reset(cut=CUT)
path = fresh(600000, "text")
got = ask(ON, "gz", path, {"Accept-Encoding": "gzip"})
plain = b""
try: plain = zlib.decompress(got[1], 31)
except zlib.error as e: plain = repr(e).encode()
expect("compressed: whole", got[2] and plain == content(path), (show(got), plain[:60]))
expect("  the rest asked for uncompressed", [a[3] for a in o[0].asked + o[1].asked] == ["identity"] * 2, (o[0].asked, o[1].asked))
reset(cut=CUT)
for x in o: x.cc = "no-store"
path = fresh(3000000)
got = ask(ON, "key", path)
expect("rules on the parent's request, passed on: they run for the rest too", good(got, path) and [a[2] for a in o[0].asked + o[1].asked] == ["secret"] * 2, (show(got), o[0].asked, o[1].asked))
reset(cut=CUT)
path = fresh(600000)
got = ask(ON, "key", path)
expect("  shared with other clients: cut short, as documented", short(got, path) and o[1].asked == [], (show(got), o[1].asked))

# A client that goes while the rest is waited for leaves nothing behind.
reset(cut=CUT)
o[1].slow = 0.5
path = fresh(3000000)
c = socket.create_connection(("127.0.0.1", ON))
c.sendall(("GET %s HTTP/1.1\r\nHost: plain.test\r\n\r\n" % path).encode())
c.recv(1000)
c.close()
time.sleep(1)
reset()
got = ask(ON, "plain", path)
expect("a client gone meanwhile: the next has it whole", good(got, path), show(got))

# Stopped while it waits: no longer than a request may take.
reset(cut=CUT, stall=False)
for x in o[1:]: x.slow = 30
path = fresh(600000)
threading.Thread(target=ask, args=(ON, "patient", path), daemon=True).start()
while not o[1].asked: time.sleep(0.01)
t = time.monotonic()
os.kill(pid, signal.SIGTERM)
gone = False
while time.monotonic() - t < 15:
    try:
        with open("/proc/%d/stat" % pid) as f: gone = f.read().rsplit(")", 1)[1].split()[0] == "Z"
    except OSError: gone = True
    if gone: break
    time.sleep(0.05)
expect("stopped meanwhile: gone in %.1f s" % (time.monotonic() - t), gone and time.monotonic() - t < 12)

if problems: sys.exit("check-resume: %d problem(s)" % problems)
print("check-resume: all passed")
PY
python3 -I "$tmp/check.py" $port $first $main "$tmp/0.log" || { grep -v "^burrow: parent body" "$tmp/0.log" | tail -30; exit 1; }
grep -q "panic" "$tmp"/*.log && { grep -A30 panic "$tmp"/*.log | head -60; echo "FAIL: burrow panicked"; exit 1; }
exit 0
