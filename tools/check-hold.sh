#!/bin/sh
# End-to-end check of a parent that holds its answer back (docs/caching.md, "Held
# requests"): many clients ask an edge burrow for one URL, the edge asks a
# middle burrow, and that asks the parent, which answers only once every
# client is waiting. The parent counts what it is asked: 1 where the
# answer is shared. Errors that may not be stored are shared only by a
# rule with share_errors; the rule without it is the control. A parent's
# 502 or 504 is shared by any rule, unless it is for one client or not to
# be stored; the control is a burrow that shares them all
# (BURROW_TEST_SHARE_ALL_502).
#
# usage: tools/check-hold.sh   (after "zig build"; needs python3.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
eport=18995 # the edge
mport=18996 # the middle tier
oport=18997 # the parent
cport=18998 # the control
pids=
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

config() { # NAME PORT FROM PARENT HOLD-MS LATE-MS
  cat > "$tmp/$1.zon" <<EOF
.{ .port = $2, .https_port = 0, .management_port = 0, .stats_path = "/_stats", .remap_rules_file = "$tmp/$1-remap.zon" }
EOF
  cat > "$tmp/$1-remap.zon" <<EOF
.{
    .retry_num = 0,
    .retry_codes = .{},
    .timeout_ms = $5,
    .parent_selection = .consistent_hash,
    .stats = .{ .allow = .{"127.0.0.1/32"} },
    .rules = .{
        .{ .from = "$3/shared", .share_errors = true, .to = .{.{ .url = "$4/shared" }} },
        .{ .from = "$3/plain", .to = .{.{ .url = "$4/plain" }} },
        .{ .from = "$3/late", .timeout_ms = $6, .to = .{.{ .url = "$4/late" }} },
    },
}
EOF
  "$burrow" -cfg "$tmp/$1.zon" > "$tmp/$1.out" 2>&1 &
  pids="$pids $!"
}
config middle $mport "http://127.0.0.1:$mport" "http://127.0.0.1:$oport" 30000 2000
config edge $eport "http://live.test" "http://127.0.0.1:$mport" 40000 8000
export BURROW_TEST_SHARE_ALL_502=1
config control $cport "http://live.test" "http://127.0.0.1:$oport" 40000 8000
unset BURROW_TEST_SHARE_ALL_502

cat > "$tmp/hold.py" <<'PY'
import collections, http.server, json, socket, sys, threading, time, urllib.request
eport, mport, oport, cport = map(int, sys.argv[1:5])
N = 100
no_store = {"Cache-Control": "no-store"}
answers = {  # the path's last part: status, body length, fields
    "large": (200, 1000000, {"Cache-Control": "max-age=60"}),
    "small": (200, 10000, {"Cache-Control": "max-age=60"}),
    "left": (200, 10000, {"Cache-Control": "max-age=60"}),
    "stored404": (404, 9, {"Cache-Control": "max-age=1"}),
    "404": (404, 9, no_store),
    "503": (503, 9, {}),
    "200": (200, 9, no_store),
    "private": (404, 9, {"Cache-Control": "private"}),
    "cookie": (404, 9, {"Cache-Control": "no-store", "Set-Cookie": "id=1"}),
    "vary": (404, 9, {"Cache-Control": "no-store", "Vary": "X-Client"}),
    "502": (502, 9, {}),
    "504": (504, 9, {}),
    "private502": (502, 9, {"Cache-Control": "private"}),
    "private504": (504, 9, {"Cache-Control": "private"}),
    "nostore502": (502, 9, no_store),
    "cookie502": (502, 9, {"Set-Cookie": "id=1"}),
    "auth502": (502, 9, {}),
    "auth": (404, 9, no_store),
    "auth-first": (404, 9, no_store),
    "auth-later": (404, 9, no_store),
    "late": (200, 9, {"Cache-Control": "max-age=60"}),
}
asked, gate, lock = collections.Counter(), threading.Event(), threading.Lock()

class Parent(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        with lock: asked[self.path] += 1
        gate.wait(60)
        code, size, fields = answers[self.path.split("/")[-1]]
        try:
            self.send_response(code)
            for k, v in fields.items(): self.send_header(k, v)
            self.send_header("Content-Length", str(size))
            self.end_headers()
            self.wfile.write(b"x" * size)
        except OSError: pass
    def log_message(self, *a): pass
class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 1024
    daemon_threads = True
threading.Thread(target=Server(("127.0.0.1", oport), Parent).serve_forever, daemon=True).start()

def until(what, name, limit=30):
    end = time.monotonic() + limit
    while not what():
        if end < time.monotonic(): sys.exit("FAIL: waited too long for " + name)
        time.sleep(0.01)
def stats(port):
    try: return json.load(urllib.request.urlopen("http://127.0.0.1:%d/_stats" % port, timeout=5))
    except OSError: return None
def waiting(): return stats(eport)["waiting"]

def connect(path, fields):
    s = socket.create_connection(("127.0.0.1", eport))
    s.settimeout(60)
    lines = ["GET %s HTTP/1.1" % path, "Host: live.test", "Connection: close"] + ["%s: %s" % f for f in fields]
    s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    return s
def read(s, out):
    data = b""
    try:
        while d := s.recv(65536): data += d
        head, _, body = data.partition(b"\r\n\r\n")
        out.append((int(head.split(b" ")[1]), len(body)))
    except (OSError, IndexError) as e: out.append((type(e).__name__, len(data)))

def ask(path, fields=lambda i: [], first=None, leave=False, release=True):
    """Asks for path from N clients at once, releases the parent's answer
    once they all wait, and returns how often the parent was asked, how
    many answers came before that, and the answers."""
    gate.clear()
    out = []
    # The one that fetches.
    author = connect(path, fields(0) if first is None else first)
    until(lambda: asked[path] == 1, "the parent to be asked for " + path)
    readers = [] if leave else [threading.Thread(target=read, args=(author, out))]
    readers += [threading.Thread(target=read, args=(connect(path, fields(i)), out)) for i in range(1, N)]
    for t in readers: t.start()
    if release:
        until(lambda: waiting() == N - 1, "the clients to wait for " + path)
        if leave: author.close()
    early = len(out)
    if release: gate.set()
    for t in readers: t.join()
    gate.set()
    return asked[path], early, dict(collections.Counter(out))

problems = 0
def expect(name, got, want):
    global problems
    if got == want: print("ok:", name)
    else:
        problems += 1
        print("PROBLEM: %s: got %s, want %s" % (name, got, want))

until(lambda: stats(eport) and stats(mport), "both burrows to start")
def auth(i): return [("Authorization", "Bearer %d" % i)]
expect("a held 1 MB answer: asked once, sent to all", ask("/plain/large"), (1, 0, {(200, 1000000): N}))
expect("a held small answer: asked once, sent to all", ask("/plain/small"), (1, 0, {(200, 10000): N}))
expect("the client that fetches leaves: the others still get it", ask("/plain/left", leave=True), (1, 0, {(200, 10000): N - 1}))
expect("a 404 that may be stored is shared without share_errors", ask("/plain/stored404"), (1, 0, {(404, 9): N}))
expect("no answer in time: one 504 for all", ask("/late/late", release=False)[::2], (1, {(504, 15): N}))
def stored(): return [sum(c["objects"] for c in stats(p)["caches"]) for p in (eport, mport)]
before = stored()
for code in 404, 503:
    expect("share_errors: a %d not to be stored, asked once" % code, ask("/shared/%d" % code), (1, 0, {(code, 9): N}))
    expect("control: without share_errors, the %d asked for by each" % code, ask("/plain/%d" % code), (N, 0, {(code, 9): N}))
gate.set()
read(connect("/shared/404", []), [])
expect("the shared 404 was not stored: the next request asks again", asked["/shared/404"], 2)
expect("nor is any of them in either tier's memory", stored(), before)
for kind, code in ("200", 200), ("private", 404), ("cookie", 404):
    expect("share_errors: %s is not shared" % kind, ask("/shared/" + kind), (N, 0, {(code, 9): N}))
expect("share_errors: clients with Authorization are not shared with", ask("/shared/auth", auth), (N, 0, {(404, 9): N}))
# The others, let go, may share among themselves at the middle tier.
n, early, got = ask("/shared/auth-first", first=auth(0))
expect("share_errors: nor is the error of one with Authorization", (2 <= n, early, got), (True, 0, {(404, 9): N}))
expect("share_errors: nor do others' errors go to those with it", ask("/shared/auth-later", auth, first=[]), (N, 0, {(404, 9): N}))
expect("share_errors: an error that varies goes to its own only",
       ask("/shared/vary", lambda i: [("X-Client", str(i))]), (N, 0, {(404, 9): N}))
for code in 502, 504:
    expect("a parent's plain %d: asked once, sent to all" % code, ask("/plain/%d" % code), (1, 0, {(code, 9): N}))
own = [("private502", 502), ("private504", 504), ("nostore502", 502), ("cookie502", 502)]
for kind, code in own:
    expect("a parent's %s goes to its own client only" % kind, ask("/plain/" + kind), (N, 0, {(code, 9): N}))
expect("nor is a 502 shared with, or by, those with Authorization", ask("/plain/auth502", auth), (N, 0, {(502, 9): N}))
expect("share_errors: a no-store 502, asked once", ask("/shared/nostore502"), (1, 0, {(502, 9): N}))
expect("share_errors: a private 502 is not shared", ask("/shared/private502"), (N, 0, {(502, 9): N}))
edge, eport = eport, cport
until(lambda: stats(eport), "the control to start")
for kind, code in own:
    asked.clear()
    expect("control: with all shared, one client's %s goes to all" % kind, ask("/plain/" + kind), (1, 0, {(code, 9): N}))
eport = edge
expect("nothing is left waiting", (stats(eport)["waiting"], stats(mport)["waiting"]), (0, 0))
if problems: sys.exit("check-hold: %d problem(s)" % problems)
print("check-hold: all passed")
PY
status=0
python3 "$tmp/hold.py" $eport $mport $oport $cport || status=$?
if [ "$status" -ne 0 ]; then
  echo "edge:" && tail -5 "$tmp/edge.out"
  echo "middle:" && tail -5 "$tmp/middle.out"
fi
exit "$status"
