#!/bin/sh
# End-to-end check of the access log sent to a socket
# (src/access_log_socket.zig):
#  - each kind (unix, unixgram) gets one line per request, and a
#    shutdown (SIGTERM) sends what was still queued: lines received equal
#    requests, and the stats count them sent;
#  - a datagram receiver that isn't there yet: burrow starts, lines are
#    dropped and counted, and once a receiver is there lines reach it;
#  - a reload while a stream collector is down keeps serving, and lines
#    reach the collector once it is back;
#  - a collector that accepts and never reads costs lines, not requests:
#    they are answered as fast as without it, and lines are dropped;
#  - a target that is not one (unix: with no path) refuses to start.
#
# usage: tools/check-access-log.sh   (after `zig build`; needs python3 and
# curl; h2load sends the requests if installed, else a Python client.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18920  # burrow
oport=18921 # origin
problems=0
bpid=
opid=
rpid=
cleanup() {
  for p in "$bpid" "$rpid" "$opid"; do
    if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; fi
  done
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
cat > origin.py <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        b = b"ok"
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 -I origin.py $oport &
opid=$!
for _ in $(seq 50); do
  curl -s -o /dev/null "http://127.0.0.1:$oport/" && break
  sleep 0.1
done

# A collector: KIND ADDRESS OUT [stuck]. Each line it gets is appended to
# OUT (a datagram as one line). "stuck" accepts a stream and never reads.
cat > rx.py <<'PY'
import os, socket, sys, threading, time
kind, addr, out = sys.argv[1], sys.argv[2], sys.argv[3]
stuck = len(sys.argv) > 4
f = open(out, "ab", buffering=0)
try: os.unlink(addr)
except FileNotFoundError: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM if kind == "unix" else socket.SOCK_DGRAM)
s.bind(addr)
if kind == "unix":
    s.listen(8)
    def serve(c):
        if stuck:
            time.sleep(3600)
        while True:
            d = c.recv(65536)
            if not d: return
            f.write(d)
    while True:
        c, _ = s.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()
else:
    while True:
        f.write(s.recv(65536) + b"\n")
PY
# A client: PORT N. N requests for /r/x, over 10 connections kept alive.
cat > client.py <<'PY'
import http.client, sys, threading
port, n = int(sys.argv[1]), int(sys.argv[2])
def run(k):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    for _ in range(k):
        c.request("GET", "/r/x", headers={"Host": "o.test"})
        c.getresponse().read()
    c.close()
ts = [threading.Thread(target=run, args=(n // 10 + (1 if i < n % 10 else 0),)) for i in range(10)]
for t in ts: t.start()
for t in ts: t.join()
PY
rx() { # KIND ADDRESS [stuck]: a collector, appending to rx.out
  python3 -I rx.py "$1" "$2" rx.out ${3:-} &
  rpid=$!
  sleep 0.3
}
rx_stop() { if [ -n "$rpid" ]; then kill "$rpid" 2>/dev/null; wait "$rpid" 2>/dev/null || true; rpid=; fi; }

cat > remap.zon <<ZON
.{ .retry_num = 0, .timeout_ms = 5000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{ .{ .name = "o", .from = "http://o.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }} } } }
ZON
config() { # PATH [BUFFER-BYTES]: burrow.zon, the access log sent there
  cat > burrow.zon <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .remap_rules_file = "remap.zon",
   .stats_path = "/_stats", .access_log = .{ .path = "$1", .buffer_bytes = ${2:-4194304} } }
ZON
}
start() {
  "$burrow" -cfg burrow.zon >> burrow.log 2>&1 &
  bpid=$!
  for _ in $(seq 50); do
    curl -s -o /dev/null "http://127.0.0.1:$port/_stats" && return 0
    sleep 0.1
  done
  problem "burrow did not start"; cat burrow.log; exit 1
}
stop() { kill "$bpid" 2>/dev/null; wait "$bpid" 2>/dev/null || true; bpid=; }
requests() { # N: N requests over (at most) 10 keep-alive connections
  if command -v h2load > /dev/null; then
    c=10
    [ "$1" -lt $c ] && c=$1 # h2load refuses fewer requests than connections
    h2load --h1 -n "$1" -c $c -H "Host: o.test" "http://127.0.0.1:$port/r/x" > h2load.out 2>&1 ||
      problem "h2load: $(tail -3 h2load.out)"
  else
    python3 -I client.py "$port" "$1"
  fi
}
stat() { # KEY: the access_log stats' KEY
  curl -s "http://127.0.0.1:$port/_stats" | python3 -I -c "import json,sys; print(json.load(sys.stdin)['access_log']['$1'])"
}
got() { if [ -f rx.out ]; then grep -c 'path=/r/' rx.out || true; else echo 0; fi; }

# --- each kind: lines received equal requests, after a shutdown ---
for kind in unix unixgram; do
  rm -f rx.out
  addr=$tmp/c.sock
  rx "$kind" "$addr"
  config "$kind:$addr"
  start
  requests 200
  sent=$(stat sent)
  stop
  sleep 0.3
  expect "$kind: lines received after the shutdown" "$(got)" 200
  # 200, and the startup probe's request for the stats.
  if [ "$sent" -le 201 ]; then ok "$kind: the stats counted $sent sent before the shutdown"; else problem "$kind: $sent sent for 200 requests and a probe"; fi
  if [ "$kind" = unixgram ]; then
    expect "$kind: a datagram is a line without its newline" "$(head -c 3 rx.out)" "ts="
  fi
  rx_stop
done

# --- a datagram receiver that isn't there yet ---
rm -f rx.out "$tmp/c.sock"
config "unixgram:$tmp/c.sock"
start
ok "burrow starts with no receiver"
requests 50
sleep 0.3
dropped=$(stat dropped)
if [ "$dropped" -ge 50 ]; then ok "with no receiver, lines are dropped and counted ($dropped)"; else problem "dropped $dropped of 50"; fi
rx unixgram "$tmp/c.sock"
for _ in $(seq 40); do
  requests 5
  [ "$(got)" -gt 0 ] && break
  sleep 0.25
done
if [ "$(got)" -gt 0 ]; then ok "once a receiver is there, lines reach it"; else problem "no line reached the receiver"; fi
stop
rx_stop

# --- a reload while a stream collector is down ---
rm -f rx.out
config "unix:$tmp/c.sock"
rx unix "$tmp/c.sock"
start
requests 10
rx_stop
kill -HUP "$bpid"
sleep 0.3
expect "a reload with the collector down: still answered" "$(curl -s -H 'Host: o.test' "http://127.0.0.1:$port/after-reload")" ok
rx unix "$tmp/c.sock"
for _ in $(seq 40); do
  requests 5
  grep -q 'path=/r/' rx.out 2>/dev/null && [ "$(got)" -gt 10 ] && break
  sleep 0.25
done
if [ "$(got)" -gt 10 ]; then ok "the collector back: lines reach it again"; else problem "after the reload, $(got) lines"; fi
connects=$(stat connects)
if [ "$connects" -ge 2 ]; then ok "a connection made again after the reload ($connects in all)"; else problem "connections made: $connects, want 2 or more"; fi
stop
rx_stop

# --- a collector that never reads ---
timed() { # N: milliseconds for N requests
  t0=$(date +%s%N)
  requests "$1"
  t1=$(date +%s%N)
  echo $(( (t1 - t0) / 1000000 ))
}
# The same requests logged to a file, for how long they take anyway.
config "$tmp/file.log"
start
base=$(timed 2000)
stop
rm -f rx.out
# The smallest buffer, so the lines can't all wait in it.
config "unix:$tmp/c.sock" 16384
rx unix "$tmp/c.sock" stuck
start
ms=$(timed 2000)
dropped=$(stat dropped)
if [ "$ms" -le $((base * 2 + 2000)) ]; then ok "2000 requests in $ms ms with a collector that never reads ($base ms logging to a file)"; else problem "2000 requests took $ms ms, against $base ms logging to a file"; fi
if [ "$dropped" -gt 0 ]; then ok "and lines were dropped and counted ($dropped)"; else problem "no line dropped with a collector that never reads"; fi
stop
rx_stop

# --- a bad target ---
config "unix:"
if "$burrow" -cfg burrow.zon > bad.log 2>&1; then
  problem "burrow started with access_log unix:"
else
  if grep -q "access_log 'unix:': needs a socket path" bad.log; then ok "a bad target refuses to start, saying why"; else problem "bad target: $(cat bad.log)"; fi
fi

echo
if [ $problems -eq 0 ]; then echo "check-access-log: all passed"; else echo "check-access-log: $problems problem(s)"; exit 1; fi
