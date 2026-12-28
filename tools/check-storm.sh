#!/bin/sh
# End-to-end check that what goes wrong for every request does not flood
# burrow's log: ten lines of each kind in 10 s, then one that says how many
# more there were, also when nothing follows and when burrow stops; while
# other kinds are still logged, and the access log has every request. The
# control has no limit (log_burst = 0), by a reload.
#
# usage: tools/check-storm.sh   (after zig build; needs python3 and curl.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18995
nobody=18996 # nothing listens there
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

cat > "$tmp/debug.zig" <<'ZIG'
const burrow = @import("burrow");
pub fn remap(req: burrow.ClientRequest) void {
    if (req.header("X-Debug").eql("1")) {
        burrow.setDebug();
    }
}
ZIG
cat > "$tmp/remap.zon" <<EOF
.{ .retry_num = 0, .timeout_ms = 5000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{ .{ .from = "http://dead.test/", .rules_file = "$tmp/debug.zig", .to = .{.{ .url = "http://127.0.0.1:$nobody/" }} } } }
EOF
conf() { # LOG_BURST
  echo ".{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = \"/_stats\", $1 .access_log = .{ .path = \"$tmp/access.log\" }, .remap_rules_file = \"$tmp/remap.zon\" }" > "$tmp/burrow.zon"
}
log=$tmp/log
conf ""
"$burrow" -cfg "$tmp/burrow.zon" > "$log" 2>&1 &
bpid=$!
n=0
until curl -s -o "$tmp/null" "http://127.0.0.1:$port/_stats"; do
  n=$((n + 1))
  [ $n -lt 100 ] || { cat "$log"; echo "PROBLEM: burrow did not start"; exit 1; }
  sleep 0.1
done

cat > "$tmp/ask.py" <<'PY'
# COUNT requests nobody can answer, over 8 connections, with X-Debug: DEBUG.
import http.client, sys, threading
port, count, debug = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
got = []
def ask(which):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    for i in which:
        c.request("GET", "/%s/%d" % (debug, i), headers={"Host": "dead.test", "X-Debug": debug})
        r = c.getresponse(); r.read(); got.append(r.status)
ts = [threading.Thread(target=ask, args=(range(k, count, 8),)) for k in range(8)]
for t in ts: t.start()
for t in ts: t.join()
print(got.count(502))
PY
ask() { python3 -I "$tmp/ask.py" $port "$1" "$2"; }
count() { grep -c "$1" "$2" || true; } # WHAT FILE
# LINES, and those summed up, of messages with WHAT: "said left".
lines() { echo "$(grep -v ' not logged, like: ' "$log" | grep -c "$1" || true) $(sed -n "s/^burrow: \([0-9]*\) more in [0-9]* s, not logged, like: .*$1.*/\1/p" "$log" | awk '{ n += $1 } END { print n + 0 }')"; }
total() { lines "$1" | awk '{ print $1 + $2 }'; }
flagged() { echo $(($(count "debug=true" "$log") + $(lines "a request a rules file flagged" | cut -d' ' -f2))); }
settled() { # WANT COMMAND...: what COMMAND says, once that is WANT; 25 s at most
  want=$1
  shift
  for _ in $(seq 250); do
    [ "$("$@")" != "$want" ] || break
    sleep 0.1
  done
  "$@"
}

expect "a parent that is not there, 400 times" "$(ask 400 0)" 400
said=$(lines "parent error for" | cut -d' ' -f1)
# More only if the requests took over 10 s.
if [ 10 -le "$said" ] && [ "$said" -le 40 ]; then ok "$said lines"; else problem "$said lines"; fi
expect "another kind meanwhile" "$(ask 5 1)" 5
expect "is logged" "$(lines "debug=true" | cut -d' ' -f1)" 5
expect "then the others are summed up, none lost" "$(settled 405 total "parent error for")" 405
if grep -q '^burrow: [0-9]* more in [0-9]* s, not logged, like: parent error for \.\.\. \.\.\.: \.\.\.$' "$log"; then ok "in a line that says what"; else problem "no such line: $(tail -n 3 "$log")"; fi
expect "requests flagged by a rules file, 200 times" "$(ask 200 1)" 200
expect "are limited too, and counted" "$(settled 205 flagged)" 205
if [ "$(count "debug=true" "$log")" -le 60 ]; then ok "$(count "debug=true" "$log") lines"; else problem "$(count "debug=true" "$log") lines"; fi
expect "the access log has them all" "$(count "host=dead.test" "$tmp/access.log")" 605
expect "and their parent's errors are summed up" "$(settled 605 total "parent error for")" 605

# --- the control: no limit, by a reload ---
conf ".log_burst = 0,"
kill -HUP "$bpid"
n=0
until grep -q "burrow: reloaded" "$log" || [ 100 -le $n ]; do sleep 0.1; n=$((n + 1)); done
before=$(lines "parent error for" | cut -d' ' -f1)
ask 200 0 > "$tmp/null"
expect "control: with no limit, a line for each" "$(($(lines "parent error for" | cut -d' ' -f1) - before))" 200

# --- burrow stops: what is left out is said ---
conf ""
kill -HUP "$bpid"
n=0
until [ "$(count "burrow: reloaded" "$log")" = 2 ] || [ 100 -le $n ]; do sleep 0.1; n=$((n + 1)); done
before=$(total "parent error for")
ask 50 0 > "$tmp/null"
kill "$bpid"
wait "$bpid" 2>/dev/null || true
bpid=
expect "as burrow stops, all are accounted for" "$(($(total "parent error for") - before))" 50
expect "before its last line" "$(tail -n 1 "$log")" "burrow: stopped"

if grep -E 'panic|reached unreachable|Segmentation' "$log"; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
