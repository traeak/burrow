#!/bin/sh
# End-to-end check that a port that can't accept connections, for want of
# file descriptors, logs one line as that starts and one once it is over,
# also while connections that end let another in now and then; and that it
# answers again as soon as there are some. The control has no limit on
# messages (log_burst = 0), and logs every failure.
#
# usage: tools/check-outage.sh   (after zig build; needs python3 and curl.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18995
problems=0
bpid=
cleanup() {
  [ -z "$bpid" ] || kill "$bpid" 2>/dev/null || true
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

echo '.{ .rules = .{} }' > "$tmp/remap.zon"
cat > "$tmp/burrow.zon" <<EOF
.{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = "/_stats", .remap_rules_file = "$tmp/remap.zon" }
EOF
status() { curl -s -m 2 -o "$tmp/null" -w '%{http_code}' "http://127.0.0.1:$port/_stats" || true; }
start() { # LOG
  "$burrow" -cfg "$tmp/burrow.zon" > "$1" 2>&1 &
  bpid=$!
  n=0
  until [ "$(status)" = 200 ]; do
    n=$((n + 1))
    [ $n -lt 100 ] || { cat "$1"; echo "PROBLEM: burrow did not start"; exit 1; }
    sleep 0.1
  done
}
stop() {
  kill "$bpid"
  wait "$bpid" 2>/dev/null || true
  bpid=
}
count() { grep -c "$2" "$1" || true; } # LOG WHAT

cat > "$tmp/outage.py" <<'PY'
# Leaves burrow room for two more descriptors; then, ROUNDS times, eight
# connections at once, two let in, and all closed once an accept has failed.
# Then descriptors again.
import os, resource, socket, sys, time
port, pid, rounds = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
old = resource.prlimit(pid, resource.RLIMIT_NOFILE)
# The limit is on their numbers, and there may be free ones below the highest
# open (one burrow was started with): two free ones, wherever they are.
have = set(map(int, os.listdir("/proc/%d/fd" % pid)))
limit = free = 0
while free < 2:
    free += limit not in have
    limit += 1
resource.prlimit(pid, resource.RLIMIT_NOFILE, (limit, old[1]))
served = 0
for _ in range(rounds):
    ks = [socket.create_connection(("127.0.0.1", port)) for _ in range(8)]
    for k in ks:
        k.sendall(b"GET /_stats HTTP/1.1\r\nHost: x\r\n\r\n")
        k.settimeout(0.05)
    time.sleep(0.2)
    for k in ks:
        try: served += k.recv(12) == b"HTTP/1.1 200"
        except OSError: pass
        k.close()
resource.prlimit(pid, resource.RLIMIT_NOFILE, old)
print("let in" if rounds <= served else "%d served in %d rounds" % (served, rounds))
PY

failed="port $port: accept: ProcessFdQuotaExceeded"
again="port $port: accepting again"
start "$tmp/log"
expect "out of descriptors, some are let in" "$(python3 -I "$tmp/outage.py" $port "$bpid" 12)" "let in"
expect "said as it starts" "$(count "$tmp/log" "$failed")" 1
expect "with descriptors again, it answers" "$(status)" 200
n=0
while [ "$(count "$tmp/log" "$again")" = 0 ] && [ $n -lt 200 ]; do
  sleep 0.1
  status > "$tmp/null"
  n=$((n + 1))
done
expect "said once it is over" "$(count "$tmp/log" "$again")" 1
tries=$(sed -n "s/.*$again, after \([0-9]*\) failed tries in [0-9]* ms$/\1/p" "$tmp/log")
if [ 5 -le "${tries:-0}" ]; then ok "with the tries that failed: $tries"; else problem "the tries that failed: '$tries'"; fi
expect "and the start only once still" "$(count "$tmp/log" "$failed")" 1
python3 -I "$tmp/outage.py" $port "$bpid" 3 > "$tmp/null"
expect "another one is said too" "$(count "$tmp/log" "$failed")" 2
stop

sed -i 's/^.{/.{ .log_burst = 0,/' "$tmp/burrow.zon"
start "$tmp/control.log"
python3 -I "$tmp/outage.py" $port "$bpid" 12 > "$tmp/null"
n=$(count "$tmp/control.log" "$failed")
if [ 5 -le "$n" ]; then ok "control: each failure logged, $n lines"; else problem "control: $n lines only"; fi
stop

if grep -E 'panic|reached unreachable|Segmentation' "$tmp/log" "$tmp/control.log"; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
