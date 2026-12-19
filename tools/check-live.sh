#!/bin/sh
# End-to-end check of the live video example (docs/live.md): the files in
# conf/live/ as they are, but for hosts, ports, networks and paths. An
# edge, over HTTPS, two mids, and an origin that holds requests.
#  - Held for 10 s: the origin is asked once, and every client has the
#    segment once it is released.
#  - Held for ever: one 504 for all, from the mid, and nothing asked again.
#    Control: an edge with the timeout of conf/remap.zon gives up before,
#    and has the origin asked twice.
#  - A held error is everyone's.
#  - Two edges wait at the same mid: the origin is asked once.
#  - A mid killed while it holds requests, and gone after: the other one
#    has them.
#
# usage: tools/check-live.sh   (after "zig build"; needs python3, curl and
# openssl. BURROW=path picks another binary, CONF=dir other files;
# BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
conf=${CONF:-$here/../conf/live}
T=$(mktemp -d)
pids=
cleanup() {
    for p in $pids; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    rm -rf "$T"
}
trap cleanup EXIT INT TERM
set -- $(python3 -I -c '
import socket
s = [socket.socket() for _ in range(7)]
for x in s: x.bind(("127.0.0.1", 0))
print(*[x.getsockname()[1] for x in s])')
http=$1 https=$2 mid1=$3 mid2=$4 origin=$5 chttp=$6 chttps=$7

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=live.example.com -keyout "$T/live.key" -out "$T/live.pem" 2>/dev/null
openssl pkey -in "$T/live.key" -pubout -out "$T/revalidate.pub" 2>/dev/null

start() { # NAME KIND PORT HTTPS-PORT
    for f in "$conf/$2"*.zon; do
        # A mid's origin is asked by its own URL, at our address.
        sed -e "s,\.port = [0-9]*\,,.port = $3\,," \
            -e "s,\.https_port = [0-9]*\,,.https_port = $4\,," \
            -e "s,\.management_port = [0-9]*,.management_port = 0," \
            -e "s,conf/live/,$T/$1-," -e "s,/etc/burrow/,$T/," \
            -e "s,10\.0\.0\.0/8,127.0.0.0/8," \
            -e "s,mid1\.example\.net:8080,127.0.0.1:$mid1," \
            -e "s,mid2\.example\.net:8080,127.0.0.2:$mid2," \
            -e "s|{ \.url = \"http://origin\.example\.net\" }|{ .url = \"http://origin.example.net\", .proxy_url = \"http://127.0.0.1:$origin\" }|" \
            "$f" > "$T/$1-$(basename "$f")"
    done
    if [ "$1" = control ]; then sed -i 's/\.timeout_ms = 20000/.timeout_ms = 5000/' "$T/control-edge-remap.zon"; fi
    "$burrow" -cfg "$T/$1-$2.zon" > "$T/$1.out" 2>&1 &
    pids="$pids $!"
    eval "pid_$1=$!"
}
start mid1 mid "$mid1" 0
start mid2 mid "$mid2" 0
start edge edge "$http" "$https"
start control edge "$chttp" "$chttps"

cat > "$T/live.py" <<'PY'
import collections, http.client, http.server, json, os, signal, ssl, subprocess, sys, threading, time, urllib.parse
http_, https, origin, chttp, chttps, pid_mid1, mid1, mid2 = map(int, sys.argv[1:9])
N, SIZE, HOLD = 100, 1000000, 10
asked, lock, gate = collections.Counter(), threading.Lock(), threading.Event()
first, released = {}, {}

class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        with lock:
            asked[path] += 1
            first.setdefault(path, time.monotonic())
        kind = path.split("/")[2]
        if kind == "never": time.sleep(60)
        elif kind == "gate": gate.wait(60)
        else: time.sleep(HOLD)
        released.setdefault(path, time.monotonic())
        body = b"" if kind == "none" else b"x" * SIZE
        try:
            self.send_response(404 if kind == "none" else 200)
            self.send_header("Cache-Control", "no-store" if kind == "none" else "max-age=60")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError: pass
    def log_message(self, *a): pass
class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 1024
    daemon_threads = True
threading.Thread(target=Server(("127.0.0.1", origin), Origin).serve_forever, daemon=True).start()

tls = ssl._create_unverified_context()
def stats(port):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.request("GET", "/_stats")
        return json.load(c.getresponse())
    except OSError: return None
    finally: c.close()
def until(what, name, limit=30):
    end = time.monotonic() + limit
    while not what():
        if end < time.monotonic(): sys.exit("FAIL: waited too long for " + name)
        time.sleep(0.02)
def get(port, path):
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=60, context=tls)
    try:
        c.request("GET", path, headers={"Host": "live.example.com"})
        r = c.getresponse()
        return r.status, len(r.read())
    except (OSError, http.client.HTTPException) as e: return type(e).__name__, 0
    finally: c.close()
class Crowd:
    """n clients asking for path at once."""
    def __init__(self, port, path, n=N):
        self.path, self.out, self.ended, self.began = path, [], [], time.monotonic()
        self.threads = [threading.Thread(target=self.one, args=(port,)) for _ in range(n)]
        for t in self.threads: t.start()
    def one(self, port):
        got = get(port, self.path)
        self.out.append(got)
        self.ended.append(time.monotonic())
    def join(self):
        for t in self.threads: t.join()
        return dict(collections.Counter(self.out))

problems = 0
def expect(name, got, want):
    global problems
    if got == want: print("ok: %s: %s" % (name, got))
    else:
        problems += 1
        print("PROBLEM: %s: %s, not %s" % (name, got, want))

until(lambda: all(stats(p) for p in (http_, chttp, mid1, mid2)), "the burrows to start")
print("edge and mids run")

# All at once: they wait on their own.
held = Crowd(https, "/live/held/1.m4s")
none = Crowd(https, "/live/none/1.m4s")
never = Crowd(https, "/live/never/1.m4s")
control = Crowd(chttps, "/live/never/2.m4s", 5)
h2 = None
if "HTTP2" in subprocess.run(["curl", "-V"], capture_output=True, text=True).stdout:
    h2 = subprocess.Popen(["curl", "-sk", "--http2", "-o", "/dev/null", "-w", "%{http_code} %{http_version} %{size_download}",
        "--connect-to", "::127.0.0.1:%d" % https, "https://live.example.com/live/h2/1.m4s"], stdout=subprocess.PIPE, text=True)
else: print("skipped: HTTP/2 (curl without it)")
until(lambda: 3 * N - 3 <= stats(http_)["waiting"], "the clients to wait", 9)
expect("answers while they wait", len(held.out) + len(none.out) + len(never.out), 0)

expect("held 10 s", held.join(), {(200, SIZE): N})
expect("held 10 s: the origin was asked", asked[held.path], 1)
expect("no one had it early", released[held.path] <= min(held.ended), True)
expect("a held 404 not to be stored", none.join(), {(404, 0): N})
expect("held 404: the origin was asked", asked[none.path], 1)
if h2: expect("held 10 s over HTTP/2", h2.communicate()[0], "200 2 %d" % SIZE)
expect("held for ever", set(s for s, _ in never.join()), {504})
expect("held for ever: the origin was asked", asked[never.path], 1)
took = max(never.ended) - never.began
expect("the mid gave up, not the edge", 14.5 <= took and took < 19.5, True)
expect("control: a timeout of 5 s", set(s for s, _ in control.join()), {504})
expect("control: the origin was asked", asked[control.path], 2)

# The same segment by two edges.
shared = "/live/gate/shared.m4s"
both = [Crowd(https, shared, 5), Crowd(chttps, shared, 5)]
until(lambda: stats(mid1)["waiting"] + stats(mid2)["waiting"] == 1, "one edge to wait for the other's request", 4)
gate.set()
expect("held for two edges", [c.join() for c in both], [{(200, SIZE): 5}] * 2)
expect("two edges: the origin was asked", asked[shared], 1)
gate.clear()

# A mid killed while it holds some of these; then gone for the rest.
def failed(): return sum(stats(http_)["parent_errors"].values())
def paths(tag): return ["/live/gate/%s-%d.m4s" % (tag, i) for i in range(16)]
before, held_by_1 = failed(), None
crowds = [Crowd(https, p, 3) for p in paths("cut")]
until(lambda: sum(asked[p] for p in paths("cut")) == 16, "16 segments to be held")
os.kill(pid_mid1, signal.SIGKILL)
until(lambda: 16 < sum(asked[p] for p in paths("cut")), "the other mid to be asked")
gate.set()
for c in crowds: c.join()
expect("a mid killed while it holds", set().union(*[c.out for c in crowds]), {(200, SIZE)})
cut = failed() - before
expect("segments it held, asked for again", sum(asked[p] for p in paths("cut")) - 16, cut)
expect("control: some were the other mid's", 0 < cut and cut < 16, True)
before = failed()
crowds = [Crowd(https, p, 3) for p in paths("gone")]
for c in crowds: c.join()
expect("with it gone", set().union(*[c.out for c in crowds]), {(200, SIZE)})
expect("the origin was asked once for each", max(asked[p] for p in paths("gone")), 1)
expect("control: the edge tried the mid that is gone", 0 < failed() - before, True)

if problems: sys.exit("check-live: %d problem(s)" % problems)
print("PASS")
PY
status=0
python3 -I "$T/live.py" "$http" "$https" "$origin" "$chttp" "$chttps" "$pid_mid1" "$mid1" "$mid2" || status=$?
if [ "$status" -ne 0 ]; then tail -n 8 "$T"/*.out >&2; fi
exit "$status"
