#!/bin/sh
# End-to-end check of cache behaviour that the cache-tests suite cannot
# see:
#  - stale-while-revalidate (RFC 5861 §3): a stale hit within the window
#    is answered at once, from the cache, while one validation runs in the
#    background, however many stale hits come meanwhile; the next request
#    gets what it fetched. Where rules act on the parent's request, the
#    stale response is validated first, as any other.
#
# usage: tools/check-cache.sh   (after `zig build`; needs python3 and
# curl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18970  # burrow
oport=18971 # origin
problems=0
bpid=
opid=
cleanup() {
  if [ -n "$bpid" ]; then kill "$bpid" 2>/dev/null || true; fi
  if [ -n "$opid" ]; then kill "$opid" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

ok() { echo "ok: $*"; }
problem() {
  echo "PROBLEM: $*"
  problems=$((problems + 1))
}
expect() { # NAME GOT WANT
  if [ "$2" = "$3" ]; then ok "$1"; else problem "$1: got '$2', want '$3'"; fi
}

cd "$tmp"
# GET /swr/NAME: a new body each fetch ("NAME:N", N counting NAME's
# fetches), after `delay` seconds. GET /count/NAME: how many fetches of
# NAME there were.
cat > origin.py <<'PY'
import http.server, sys, threading, time, urllib.parse
counts = {}
lock = threading.Lock()
delay = float(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def out(self, hdrs, b):
        self.send_response(200)
        for k, v in hdrs: self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        p = u.path.strip("/").split("/")
        if p[0] == "count":
            with lock: n = counts.get(p[1], 0)
            return self.out([("Cache-Control", "no-store")], str(n).encode())
        with lock:
            n = counts[p[1]] = counts.get(p[1], 0) + 1
        time.sleep(delay)
        self.out([("Cache-Control", "max-age=4, stale-while-revalidate=60")], b"%s:%d" % (p[1].encode(), n))
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 -I origin.py $oport 1 &
opid=$!
for _ in $(seq 50); do
  curl -s -o /dev/null "http://127.0.0.1:$oport/count/x" && break
  sleep 0.1
done

cat > send.zig <<'RULES'
const burrow = @import("burrow");

pub fn send_request(sreq: burrow.ServerRequest) void {
    sreq.setHeader("X-Sent-By", "rules");
}
RULES
cat > remap.zon <<ZON
.{
    .retry_num = 0,
    .timeout_ms = 5000,
    .header_timeout_ms = 5000,
    .retry_codes = .{},
    .range_miss = .full,
    .parent_selection = .consistent_hash,
    .rules = .{
        .{ .name = "c", .from = "http://c.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "r", .from = "http://r.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }},
           .rules_file = "$tmp/send.zig" },
    },
}
ZON
config() { # burrow.zon
  cat > burrow.zon <<ZON
.{
    .port = $port,
    .https_port = 0,
    .management_port = 0,
    .remap_rules_file = "remap.zon",
}
ZON
}
start() {
  "$burrow" -cfg burrow.zon >> burrow.log 2>&1 &
  bpid=$!
  for _ in $(seq 50); do
    curl -s -o /dev/null "http://127.0.0.1:$port/" && return 0
    sleep 0.1
  done
  problem "burrow did not start"; cat burrow.log; exit 1
}

get() { # HOST PATH: "BODY SECONDS"
  curl -s -m 10 -H "Host: $1" -w ' %{time_total}' "http://127.0.0.1:$port$2"
}
fast() { # "BODY SECONDS": the body, and whether it came in under half a second
  echo "$1" | awk '{ print $1, ($2 < 0.5 ? "fast" : "slow") }'
}
count() { curl -s "http://127.0.0.1:$oport/count/$1"; }

config
start

# --- stale-while-revalidate ---

expect "swr: a miss waits on the parent" "$(fast "$(get c.test /swr/a)")" "a:1 slow"
sleep 5
expect "swr: stale, within the window: served at once" "$(fast "$(get c.test /swr/a)")" "a:1 fast"
sleep 0.3
expect "swr: validated in the background" "$(count a)" 2
sleep 1.2
expect "swr: the next request gets what it fetched, fresh" "$(fast "$(get c.test /swr/a)")" "a:2 fast"
expect "swr: without another fetch" "$(count a)" 2

sleep 5
pids=
for i in $(seq 20); do
  { get c.test /swr/a; echo; } > burst.$i &
  pids="$pids $!"
done
wait $pids
expect "swr: a burst of stale hits, all served at once" \
  "$(cat burst.* | awk '{ print $1, ($2 < 0.5 ? "fast" : "slow") }' | sort | uniq -c | awk '{ print $1, $2, $3 }')" "20 a:2 fast"
sleep 1.2
expect "swr: and validated once" "$(count a)" 3

expect "swr, rules on the parent's request: a miss" "$(fast "$(get r.test /swr/b)")" "b:1 slow"
sleep 5
expect "swr, rules on the parent's request: stale is validated first" "$(fast "$(get r.test /swr/b)")" "b:2 slow"

# A shutdown while a validation waits on the parent: burrow still ends,
# at once.
expect "swr, then a shutdown: a miss" "$(fast "$(get c.test /swr/s)")" "s:1 slow"
sleep 5
expect "swr, then a shutdown: stale, at once" "$(fast "$(get c.test /swr/s)")" "s:1 fast"
kill "$bpid"
i=0
while kill -0 "$bpid" 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
if kill -0 "$bpid" 2>/dev/null; then
  problem "swr, then a shutdown: burrow still running 5 s on"
  kill -9 "$bpid"
else ok "swr, then a shutdown: burrow ended ($((i * 100)) ms)"; fi
wait "$bpid" 2>/dev/null || true
bpid=
start

if grep -E 'panic|reached unreachable|Segmentation' burrow.log; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
