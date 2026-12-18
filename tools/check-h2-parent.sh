#!/bin/sh
# End-to-end check of HTTP/2 to parents (src/parent.zig, src/h2/client.zig):
# a burrow asks another burrow over HTTPS, where ALPN chooses h2 under
# `.protocol = .auto` and `.http2`, and over plain HTTP by prior knowledge
# under `.http2`; requests at once share a connection per thread of the
# child (at most), past the parent's stream limit too; a cached response
# is revalidated over it (304); `.http1` keeps HTTP/1.1; idle connections
# close; a parent's restart (GOAWAY) is ridden out; the child exits at once
# with connections open. With HTTP/2 off at the parent, `.auto` gets
# HTTP/1.1, `.http2` fails as a protocol mismatch (both ways: ALPN refused,
# and an HTTP/1.1 answer to the preface), and a POST goes on to the next
# parent.
#
# usage: tools/check-h2-parent.sh   (after `zig build`; needs python3,
# curl, openssl and ss. BURROW=path picks another binary; BURROW_IO is
# passed on.)
set -u

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
oport=18980  # origin (HTTP/1.1)
pport=18981  # parent burrow, plain HTTP
psport=18982 # parent burrow, HTTPS
cport=18983  # child burrow
problems=0
opid=
ppid=
cpid=
cleanup() {
  for p in $opid $ppid $cpid; do kill "$p" 2>/dev/null || true; done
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
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null

cat > origin.py <<'EOF'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def out(self, code, hdrs, b=b""):
        self.send_response(code)
        for k, v in hdrs: self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        if self.command != "HEAD": self.wfile.write(b)
    def do_GET(self):
        p = self.path.strip("/").split("/")
        if p[0] == "len": self.out(200, [("Cache-Control", "no-store")], b"x" * int(p[1]))
        elif p[0] == "cached":
            # Fresh for three seconds; then revalidated with its ETag.
            tag = '"v1"'
            if self.headers.get("If-None-Match") == tag: self.out(304, [("ETag", tag), ("Cache-Control", "max-age=3")])
            else: self.out(200, [("ETag", tag), ("Cache-Control", "max-age=3")], b"cached body")
        else: self.out(404, [], b"nope")
    do_HEAD = do_GET
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0")); got = self.rfile.read(n)
        self.out(201, [], b"got " + got)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
python3 -I origin.py $oport &
opid=$!

cat > premap.zon <<EOF
.{ .retry_num = 0, .timeout_ms = 5000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .name = "s", .from = "https://127.0.0.1:$psport", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
     .{ .name = "p", .from = "http://127.0.0.1:$pport", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
   } }
EOF
pconfig() { # HTTP2
  cat > parent.zon <<EOF
.{ .port = $pport, .https_port = $psport, .management_port = 0, .remap_rules_file = "premap.zon",
   .cert_file = "cert.pem", .key_file = "key.pem", .http2 = $1, .http2_max_concurrent_streams = 5 }
EOF
}
cat > cremap.zon <<EOF
.{ .retry_num = 0, .timeout_ms = 5000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .name = "auto", .from = "http://a.test", .to = .{.{ .url = "https://127.0.0.1:$psport" }} },
     .{ .name = "h2s", .from = "http://h.test", .to = .{.{ .url = "https://127.0.0.1:$psport", .protocol = .http2 }} },
     .{ .name = "h2c", .from = "http://p.test", .to = .{.{ .url = "http://127.0.0.1:$pport", .protocol = .http2 }} },
     .{ .name = "h1s", .from = "http://one.test", .to = .{.{ .url = "https://127.0.0.1:$psport", .protocol = .http1 }} },
     .{ .name = "next", .from = "http://n.test", .parent_selection = .round_robin, .retry_num = 1, .to = .{
         .{ .url = "http://127.0.0.1:$oport", .protocol = .http2 },
         .{ .url = "http://127.0.0.1:$pport" },
     } },
   } }
EOF
cat > child.zon <<EOF
.{ .port = $cport, .management_port = 0, .remap_rules_file = "cremap.zon", .parent_ca_file = "cert.pem",
   .stats_path = "/_stats", .parent_request_idle_connection_timeout_ms = 2000 }
EOF

up() { # PORT
  for _ in $(seq 50); do
    curl -s -o /dev/null "http://127.0.0.1:$1/" && return 0
    sleep 0.1
  done
  problem "nothing listening on $1"; cat ./*.log; exit 1
}
pstart() {
  "$burrow" -cfg parent.zon >> parent.log 2>&1 &
  ppid=$!
  up $pport
}
pstop() {
  kill "$ppid"; wait "$ppid" 2>/dev/null || true; ppid=
}
up $oport
pconfig true
pstart
"$burrow" -cfg child.zon >> child.log 2>&1 &
cpid=$!
up $cport

burst() { # HOST N: N GETs at once; the statuses, counted
  i=0; : > codes; pids=""
  while [ $i -lt "$2" ]; do
    curl -s -o /dev/null -w '%{http_code}\n' --max-time 10 -H "Host: $1" "http://127.0.0.1:$cport/len/$((1000 + i))" >> codes &
    pids="$pids $!"
    i=$((i + 1))
  done
  for j in $pids; do wait "$j"; done
  sort codes | uniq -c | awk '{print $2 "x" $1}' | tr '\n' ' ' | sed 's/ $//'
}
conns() { ss -tnH state established "( dport = :$1 )" | wc -l; }
# HTTP/2: at most a connection per thread of the child's (a thread for
# each core, at most 64), however many requests at once; HTTP/1.1 needs
# one per request in progress.
threads=$(nproc); [ "$threads" -gt 64 ] && threads=64
h2conns() { # NAME PORT
  n=$(conns "$2")
  # More than one where there is more than one thread: the threads' own.
  least=1; [ "$threads" -gt 1 ] && least=2
  if [ "$n" -ge "$least" ] && [ "$n" -le "$threads" ]; then ok "$1 ($n, threads $threads)"; else problem "$1: $n connections, threads $threads"; fi
}
stat() { # JSON-PATH (python): from the child's stats
  curl -s -H 'Host: a.test' "http://127.0.0.1:$cport/_stats" | python3 -I -c "import json,sys; s=json.load(sys.stdin); print($1)"
}

# --- HTTP/2 on at the parent (5 streams at once at most) ---

burst_n=$((threads * 3))
expect "auto over https: $burst_n at once" "$(burst a.test $burst_n)" "200x$burst_n"
h2conns "auto over https: a connection per thread at most (ALPN chose h2)" $psport
expect "http2 over https: $burst_n at once" "$(burst h.test $burst_n)" "200x$burst_n"
h2conns "http2 over https: still" $psport
expect "http2 over http (prior knowledge): $burst_n at once" "$(burst p.test $burst_n)" "200x$burst_n"
h2conns "http2 over http: a connection per thread at most" $pport
get() { curl -s --max-time 5 -H "Host: $1" "http://127.0.0.1:$cport$2"; }
expect "a cacheable response over h2" "$(get h.test /cached)" "cached body"
# Ages count in whole seconds, so under max-age=1 a second ending between
# these two requests made the next one stale already.
hits=$(stat 's["requests"]["mem_hit"]')
expect "then a hit" "$(get h.test /cached)" "cached body"
expect "counted as a hit" "$(stat 's["requests"]["mem_hit"]')" "$((hits + 1))"
# Asked until it has gone stale and one request revalidates it.
revalidated=0; body="cached body"; i=0
while [ "$revalidated" = 0 ] && [ "$body" = "cached body" ] && [ $i -lt 50 ]; do
  sleep 0.2
  body=$(get h.test /cached)
  revalidated=$(stat 's["requests"]["mem_revalidated"]')
  i=$((i + 1))
done
expect "then revalidated (304 over h2)" "$body" "cached body"
expect "counted as revalidated" "$revalidated" "1"
expect "a POST over h2" "$(curl -s --max-time 5 -H 'Host: p.test' --data-binary posted http://127.0.0.1:$cport/post)" "got posted"

# --- idle HTTP/2 connections close; a parent's restart is ridden out ---

sleep 3.5
expect "idle: every connection to the parent closed" "$(( $(conns $psport) + $(conns $pport) ))" "0"
expect "then new ones" "$(burst h.test 5)" "200x5"
pstop
pstart
expect "the parent restarted (GOAWAY): http2 over https" "$(burst h.test 5)" "200x5"
expect "the parent restarted: http2 over http" "$(burst p.test 5)" "200x5"

# HTTP/1.1 (after the idle check: its idle connections close only as the
# pool is next used).
expect "http1 over https: $burst_n at once" "$(burst one.test $burst_n)" "200x$burst_n"
n=$(conns $psport)
if [ "$n" -gt "$threads" ]; then ok "http1 over https: connections of their own ($n)"; else problem "http1 over https: $n connections"; fi

# --- the next parent after a mismatch: the first `to` is HTTP/1.1 only ---

before=$(stat 's["parent_errors"]["protocol_mismatch"]')
i=0; codes=""
while [ $i -lt 4 ]; do
  codes="$codes $(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: n.test' --data-binary x http://127.0.0.1:$cport/post)"
  i=$((i + 1))
done
expect "a POST goes on to the next parent after a mismatch" "$codes" " 201 201 201 201"
after=$(stat 's["parent_errors"]["protocol_mismatch"]')
if [ "$after" -gt "$before" ]; then ok "the mismatches counted ($((after - before)))"; else problem "no mismatch counted"; fi

# --- HTTP/2 off at the parent ---

pstop
pconfig false
pstart
before=$(stat 's["parent_errors"]["protocol_mismatch"]')
expect "off: auto over https gets HTTP/1.1" "$(burst a.test 10)" "200x10"
expect "off: http2 over https is a mismatch (ALPN refused)" "$(burst h.test 1)" "502x1"
expect "off: http2 over http is a mismatch (an HTTP/1.1 answer)" "$(burst p.test 1)" "502x1"
expect "off: both counted" "$(stat 's["parent_errors"]["protocol_mismatch"]')" "$((before + 2))"
grep -q "no application protocol in common" child.log && ok "stderr says ALPN found nothing" || problem "no ALPN message in the log"
grep -q "does not speak HTTP/2" child.log && ok "stderr says the parent does not speak HTTP/2" || problem "no prior-knowledge message in the log"

# --- the child exits at once with HTTP/2 connections open ---

burst h.test 3 > /dev/null
burst p.test 3 > /dev/null
start_ms=$(date +%s%3N)
kill "$cpid"; wait "$cpid" 2>/dev/null; cpid=
took=$(( $(date +%s%3N) - start_ms ))
if [ "$took" -lt 3000 ]; then ok "the child exited in $took ms"; else problem "the child took $took ms to exit"; fi

if [ $problems -ne 0 ]; then
  echo "--- child.log"; tail -20 child.log
  echo "$problems problem(s)"
  exit 1
fi
echo "all ok"
