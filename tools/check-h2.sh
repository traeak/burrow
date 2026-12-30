#!/bin/sh
# End-to-end check of HTTP/2 (src/h2/conn.zig): with `.http2 = true`,
# ALPN chooses h2 over HTTPS and a client's preface starts it over plain
# HTTP; curl, nghttp and h2load get their requests answered (GET, HEAD,
# POST, bodies past the flow-control windows, several streams at once);
# tools/check-h2.py's frame-level cases get RFC 9113's answers; client
# timeouts end a stream or an idle connection; connection_close ends one
# after a response, with GOAWAY; a shutdown lets a stream
# in progress finish, then sends GOAWAY. With `.http2 = false` (the
# default) both ways give HTTP/1.1, and a reload turns it on.
#
# usage: tools/check-h2.sh   (after `zig build`; needs python3 with
# hyperframe and hpack, curl with HTTP/2, and openssl; nghttp and h2load
# are used if installed. BURROW=path picks another binary; BURROW_IO is
# passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18960  # plain HTTP
sport=18961 # HTTPS
oport=18962 # origin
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
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj "/CN=w.test" \
  -addext "subjectAltName=DNS:w.test" 2>/dev/null

cat > origin.py <<'EOF'
import http.server, sys
def body(n): return (b"0123456789abcdef" * (n // 16 + 1))[:n]
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def out(self, code, hdrs, b=b""):
        self.send_response(code)
        for k, v in hdrs: self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        p = self.path.strip("/").split("/")
        if p[0] == "len": self.out(200, [("Cache-Control", "max-age=3600"), ("Content-Type", "text/plain")], body(int(p[1])))
        else: self.out(404, [("Content-Type", "text/plain")], b"nope\n")
    do_HEAD = do_GET
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0")); got = self.rfile.read(n)
        self.out(201, [("Content-Type", "text/plain")], b"got %d: %s\n" % (n, got[:20]))
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
python3 -I origin.py $oport &
opid=$!
for _ in $(seq 50); do
  curl -s -o /dev/null "http://127.0.0.1:$oport/len/1" && break
  sleep 0.1
done

cat > remap.zon <<EOF
.{
    .retry_num = 0,
    .timeout_ms = 3000,
    .header_timeout_ms = 2000,
    .retry_codes = .{},
    .range_miss = .full,
    .parent_selection = .consistent_hash,
    .rules = .{
        .{ .name = "w", .from = "http://w.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "c", .from = "http://c.test", .connection_close = true, .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "ws", .from = "https://w.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
EOF
config() { # HTTP2 [TIMEOUT_MS [SHUTDOWN_MS]]: burrow.zon
  t=${2:-60000}
  cat > burrow.zon <<EOF
.{
    .port = $port,
    .https_port = $sport,
    .management_port = 0,
    .remap_rules_file = "remap.zon",
    .cert_file = "cert.pem",
    .key_file = "key.pem",
    .http2 = $1,
    .connection_close = ${close:-false},
    .stats_path = "/_stats",
    .http2_control_frames_per_second = ${control:-100},
    .http2_canceled_requests_per_second = ${cancels:-20},
    .client_idle_timeout_ms = $t,
    .client_header_timeout_ms = $t,
    .client_body_timeout_ms = $t,
    .client_write_timeout_ms = $t,
    .shutdown_timeout_ms = ${3:-60000},
}
EOF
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
stop() {
  kill "$bpid" 2>/dev/null; wait "$bpid" 2>/dev/null || true; bpid=
}
tls="--connect-to w.test:443:127.0.0.1:$sport -k"
version() { # CURL-ARGS...: the HTTP version and status curl got
  curl -s -o /dev/null -w '%{http_version} %{http_code}' --max-time 5 "$@" || true
}

# --- off (the default): HTTP/1.1 both ways; a reload turns it on ---

config false
start
expect "off: ALPN offers h2, gets HTTP/1.1" "$(version $tls --http2 https://w.test/len/10)" "1.1 200"
expect "off: a client's preface is not HTTP/2" "$(version --http2-prior-knowledge -H 'Host: w.test' http://127.0.0.1:$port/len/10 | cut -c1)" "0"
config true
kill -HUP "$bpid"; sleep 0.5
expect "reloaded on: ALPN chooses h2" "$(version $tls --http2 https://w.test/len/10)" "2 200"
stop

# --- on: clients ---

start
expect "TLS: curl GET" "$(version $tls --http2 https://w.test/len/100)" "2 200"
expect "TLS: HTTP/1.1 still, for a client asking only for it" "$(version $tls --http1.1 https://w.test/len/100)" "1.1 200"
expect "plain: prior knowledge" "$(version --http2-prior-knowledge -H 'Host: w.test' http://127.0.0.1:$port/len/100)" "2 200"
expect "plain: HTTP/1.1 still" "$(version -H 'Host: w.test' http://127.0.0.1:$port/len/100)" "1.1 200"
expect "a body past the windows (200 KB)" \
  "$(curl -s $tls --http2 https://w.test/len/200000 --max-time 10 | wc -c | tr -d ' ')" "200000"
expect "HEAD: the length, no body" \
  "$(curl -s -I $tls --http2 https://w.test/len/5000 --max-time 5 | tr -d '\r' | grep -i '^content-length')" "content-length: 5000"
head -c 100000 /dev/zero > post.bin
expect "POST of 100 KB" \
  "$(curl -s $tls --http2 --data-binary @post.bin https://w.test/post --max-time 10 | cut -c1-12)" "got 100000: "
if command -v nghttp > /dev/null; then
  got=$(nghttp -nv http://127.0.0.1:$port/len/100 http://127.0.0.1:$port/len/5000 http://127.0.0.1:$port/nope \
    -H ':authority: w.test' 2>&1 | grep -c ':status: 200') || true
  expect "nghttp: three streams on one connection" "$got" "2"
fi
if command -v h2load > /dev/null; then
  got=$(h2load -n 2000 -c 4 -m 10 --connect-to=127.0.0.1:$sport https://w.test/len/10000 2>&1 | grep '^requests:') || true
  expect "h2load: 2000 requests, 10 streams at once on 4 connections" "$got" \
    "requests: 2000 total, 2000 started, 2000 done, 2000 succeeded, 0 failed, 0 errored, 0 timeout"
fi

# --- on: frame by frame ---

if python3 -I "$here/check-h2.py" cases $port > cases.out; then ok "$(tail -1 cases.out) frame-level cases"
else grep "^FAIL" cases.out || true; problem "frame-level cases: $(tail -1 cases.out)"; fi
http2_stat() { curl -s "http://127.0.0.1:$port/_stats" | python3 -c 'import json, sys; print(json.load(sys.stdin)["http2"][sys.argv[1]])' "$1"; }
floods() { http2_stat floods; }
expect "the stats count the connections ended for control frames without end" "$(floods)" "7"
expect "and those told GOAWAY for requests given up" "$(http2_stat cancel_goaways)" "4"
stop
control=0
cancels=0
config true
start
expect "control: with no limit on control frames, all are served" \
  "$(python3 -I "$here/check-h2.py" floods $port)" "served served served served served served served"
expect "control: and none counted" "$(floods)" "0"
expect "control: with no limit on canceled requests, all are served" \
  "$(python3 -I "$here/check-h2.py" cancels $port)" "served served served served"
expect "control: and none counted" "$(http2_stat cancel_goaways)" "0"
stop
control=
cancels=
config true
export BURROW_TEST_HPACK_REPEATS=1
start
unset BURROW_TEST_HPACK_REPEATS
expect "control: with no limit on repeats, a field named twice is taken twice" \
  "$(python3 -I "$here/check-h2.py" repeats $port)" "200 200 200"
stop

# --- connection_close: a connection takes no more after a response ---

closes() { # ARGS...: check-h2.py's cases
  if python3 -I "$here/check-h2.py" closes $port "$@" > closes.out; then ok "$(tail -1 closes.out) connection_close cases"
  else grep "^FAIL" closes.out || true; problem "connection_close cases: $(tail -1 closes.out)"; fi
}
start
close=true
config true
closes "$bpid"
closes
expect "HTTP/1.1: each request has a connection of its own" \
  "$(curl -s $tls --http1.1 -o /dev/null -o /dev/null -w '%{num_connects} ' https://w.test/len/1 https://w.test/len/2)" "1 1 "
stop
close=
config true
start
expect "control: off, HTTP/1.1 goes on with one connection" \
  "$(curl -s $tls --http1.1 -o /dev/null -o /dev/null -w '%{num_connects} ' https://w.test/len/1 https://w.test/len/2)" "1 0 "
stop

# --- timeouts (1 s), and a shutdown ---

control=0
config true 1000
control=
start
if python3 -I "$here/check-h2.py" timeouts $port > timeouts.out; then ok "$(tail -1 timeouts.out) timeout cases"
else grep "^FAIL" timeouts.out || true; problem "timeout cases: $(tail -1 timeouts.out)"; fi
stop
config true
start
if python3 -I "$here/check-h2.py" drain $port $bpid > drain.out; then ok "$(tail -1 drain.out) shutdown cases"
else grep "^FAIL" drain.out || true; problem "shutdown cases: $(tail -1 drain.out)"; fi
for _ in $(seq 20); do kill -0 "$bpid" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$bpid" 2>/dev/null; then problem "burrow still running after the shutdown"; else ok "burrow exited"; bpid=; fi

# Idle connections at a shutdown: told GOAWAY, then closed, in time for a
# shutdown_timeout_ms shorter than the second they have to leave.
idle() { # in ended.out: how 20 idle connections ended, and how burrow did
  config true 60000 700
  start
  python3 -I "$here/idle-h2.py" $port $sport 20 /len/10 wait > idle.out 2>&1 &
  ipid=$!
  for _ in $(seq 100); do grep -q '^idle' idle.out && break; sleep 0.1; done
  kill "$bpid"
  wait "$ipid" || true
  wait "$bpid" 2>/dev/null || true
  bpid=
  echo "$(tail -n +2 idle.out), $(grep '^burrow: stopped' burrow.log | tail -n 1)" > ended.out
}
idle
expect "idle at a shutdown: told, then closed (close_notify too), before the shutdown times out" "$(cat ended.out)" "20 told, burrow: stopped"
export BURROW_TEST_NO_IDLE_GOAWAY=1
idle
unset BURROW_TEST_NO_IDLE_GOAWAY
case $(cat ended.out) in
  *told*) problem "control: with no GOAWAY for idle connections: $(cat ended.out)" ;;
  *) ok "control: switched off, none is told: $(cat ended.out)" ;;
esac

if grep -E 'panic|reached unreachable|Segmentation' burrow.log; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
