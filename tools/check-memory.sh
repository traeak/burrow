#!/bin/sh
# End-to-end check that the memory cache stays near its limit
# (docs/caching.md, "Memory accounting"), whatever its objects are made of:
# many small objects, long keys, large request fields, kept (named by Vary)
# or not. What burrow's memory grew by is compared with cache_size_bytes.
# The control counts bodies and response fields alone
# (BURROW_TEST_COUNT_BODY).
#
# usage: tools/check-memory.sh   (after zig build; needs python3.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18995
oport=18997
bpid= opid=
cleanup() {
  for p in $bpid $opid; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

cat > "$tmp/origin.py" <<'PY'
import http.server, sys, time
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    wbufsize = -1
    def log_message(self, *a): pass
    def do_GET(self):
        body = b"x" * int(self.path.split("/")[2])
        # Every connection's at once: see load.py.
        if self.path.startswith("/warm/"): time.sleep(0.25)
        self.send_response(200)
        self.send_header("Cache-Control", "max-age=600")
        if self.path.startswith("/vary/"): self.send_header("Vary", "X-Client")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 1024
    daemon_threads = True
Server(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 -I "$tmp/origin.py" $oport &
opid=$!

limit=8388608
cat > "$tmp/burrow.zon" <<EOF
.{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .cache_size_bytes = $limit, .remap_rules_file = "$tmp/remap.zon" }
EOF
cat > "$tmp/remap.zon" <<EOF
.{ .retry_num = 0, .timeout_ms = 30000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .stats = .{ .allow = .{"127.0.0.1/32"} },
   .rules = .{ .{ .from = "http://mem.test/", .to = .{.{ .url = "http://127.0.0.1:$oport/" }} } } }
EOF

cat > "$tmp/load.py" <<'PY'
# What burrow's memory grew by, in percent of the limit, for COUNT objects
# under PATH, with that much more key and request field; what it counted;
# and whether one more, asked for twice, is a hit.
import http.client, json, sys, threading, time, urllib.request
port, pid, limit, path, count, key, field = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4], *map(int, sys.argv[5:8])
threads = 48
def anon():
    for line in open("/proc/%s/status" % pid):
        if line.startswith("RssAnon"): return int(line.split()[1]) * 1024
def stats(): return json.load(urllib.request.urlopen("http://127.0.0.1:%d/_stats" % port, timeout=10))
conns = [http.client.HTTPConnection("127.0.0.1", port, timeout=60) for _ in range(threads)]
def ask(c, i, path=path):
    c.request("GET", "%s/%s%d" % (path, "k" * key, i), headers={"Host": "mem.test", "X-Client": "%d-%s" % (i, "f" * field)})
    r = c.getresponse()
    r.read()
    assert r.status == 200, r.status
def each(first, last, *under):
    failed = []
    def run(t):
        try:
            for i in range(first + t, last, threads): ask(conns[t], i, *under)
        except Exception as e: failed.append(e)
    ts = [threading.Thread(target=run, args=(t,)) for t in range(threads)]
    for t in ts: t.start()
    for t in ts: t.join()
    if failed: raise failed[0]
# The connections' own memory, before. With BURROW_IO=threaded that is
# mostly the stacks of its threads, about 350 KB each in a debug build and
# up to three a connection, started as requests overlap: the origin holds
# these answers so that all do, and none is started while objects are
# counted.
each(0, 4 * threads, "/warm/0")
base = anon()
each(0, count)
grew = anon() - base
s = stats()
hits = s["requests"]["mem_hit"]
for _ in range(2): ask(conns[0], count)
# A request is counted once its answer is sent, so maybe just after it is
# read here.
until = time.monotonic() + 5
while (hit := stats()["requests"]["mem_hit"] - hits) == 0 and time.monotonic() < until: time.sleep(0.05)
print(grew * 100 // limit, s["caches"][0]["bytes"] * 100 // limit, hit)
PY

problems=0
measure() { # PATH COUNT KEY FIELD, with the burrow's environment
  "$burrow" -cfg "$tmp/burrow.zon" > "$tmp/burrow.log" 2>&1 &
  bpid=$!
  n=0
  until curl -s -o /dev/null "http://127.0.0.1:$port/_stats"; do
    n=$((n + 1))
    [ $n -lt 100 ] || { cat "$tmp/burrow.log"; echo "FAIL: burrow did not start"; exit 1; }
    sleep 0.1
  done
  got=$(python3 -I "$tmp/load.py" $port $bpid $limit "$@") || { echo "FAIL: the requests for $1"; exit 1; }
  kill $bpid
  wait $bpid 2>/dev/null || true
  bpid=
}
# At most this much, in percent of the limit: a debug build's allocator
# keeps about 1 KB an object of its own, malloc some of what is freed.
# The control's is over the other.
most=400
least=900
check() { # NAME CONTROL PATH COUNT KEY FIELD
  name=$1
  control=$2
  shift 2
  measure "$@"
  set -- "$@" $got
  if [ "$5" -le $most ] && [ "$6" -le 100 ] && [ "$7" = 1 ]; then
    echo "ok: $name: memory grew by $5% of the limit"
  else
    problems=$((problems + 1))
    echo "PROBLEM: $name: memory grew by $5% of the limit (at most $most), $6% counted, $7 hit (1)"
  fi
  [ "$control" = control ] || return 0
  export BURROW_TEST_COUNT_BODY=1
  measure "$1" "$2" "$3" "$4"
  unset BURROW_TEST_COUNT_BODY
  set -- $got
  if [ $least -lt "$1" ]; then
    echo "ok: control: bodies and response fields counted alone, it grew by $1%"
  else
    problems=$((problems + 1))
    echo "PROBLEM: control: $name: memory grew by $1% only"
  fi
}
check "small objects" control /plain/100 40000 0 0
check "long keys" control /plain/0 12000 7000 0
check "request fields Vary names" control /vary/0 12000 0 7000
# Not kept: there is nothing to count, so no control.
check "request fields not kept" "" /plain/0 12000 0 7000
check "bodies of 100 KB" "" /plain/100000 1500 0 0

[ $problems = 0 ] || { echo "check-memory: $problems problem(s)"; exit 1; }
echo "check-memory: all passed"
