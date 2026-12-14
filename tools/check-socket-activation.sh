#!/bin/sh
# End-to-end check of socket activation (docs/fast-restart.md, step 1):
# burrow takes the listening sockets passed to it (LISTEN_FDS, as systemd
# passes them; tools/listen-holder.py stands in for systemd), so the ports
# stay open while it is down. Under load (tools/restart-load.py), burrow
# is killed (-9) and started again by the holder: no request may fail
# (one on a kept-alive connection the kill closed is sent again on a new
# one, as clients do, and counted as retried). Then SIGTERM: the same.
# Also: the management port, passed in, is used only on loopback, and a
# passed socket no port of the config names is reported.
#
# Negative control (run first): the same with nothing passed, burrow
# binding its own ports: requests fail while it is down.
#
# usage: tools/check-socket-activation.sh   (after `zig build`; needs
# python3 and curl. BURROW_IO is passed on.)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
burrow="$here/../zig-out/bin/burrow"
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
origin_pid= holder_pid= load_pid= fresh_pid=
cleanup() {
    touch "$T/stop" "$T/stop-load"
    for p in $load_pid $fresh_pid $holder_pid $origin_pid; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    if [ -n "${KEEP:-}" ]; then echo "kept $T" >&2; else rm -rf "${T:?}"; fi
}
trap cleanup EXIT INT TERM
problems=0
ok() { echo "ok: $*"; }
problem() { echo "PROBLEM: $*"; problems=$((problems + 1)); }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
oport=$(free_port) port=$(free_port) mport=$(free_port) spare=$(free_port)

python3 "$here/bench-origin.py" "$oport" > "$T/origin.out" 2>&1 &
origin_pid=$!
cat > "$T/remap.zon" <<ZON
.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000,
   .rules = .{ .{ .name = "o", .from = "http://127.0.0.1:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} } } }
ZON
cat > "$T/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = $mport, .stats_path = "/_stats",
   .remap_rules_file = "$T/remap.zon", .cache_size_bytes = 67108864 }
ZON

# run NAME [--no-pass]: under the holder, load for 3 s, kill -9, 3 s,
# SIGTERM, 3 s; sets fail and retried (the load's totals).
run() {
    name=$1; shift
    rm -f "$T/stop" "$T/stop-load"
    python3 "$here/listen-holder.py" "$@" "$T/stop" "$T/holder-$name.log" "$port" "$mport:lo" "$spare" -- "$burrow" -cfg "$T/burrow.zon" &
    holder_pid=$!
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$port/_stats"; do
        i=$((i + 1)); [ $i -lt 500 ] || { cat "$T/holder-$name.log" >&2; echo "FAIL: burrow did not start" >&2; exit 1; }
        sleep 0.01
    done
    # The management port answers (any status: it is served).
    mcode=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$mport/" || true)
    python3 -u "$here/restart-load.py" "$port" 4096 2000 0.9 8 "$T/stop-load" > "$T/load-$name.out" 2>&1 &
    load_pid=$!
    sleep 3
    pkill_one -9
    sleep 3
    # Across the SIGTERM, a connection per request too: one accepted by
    # no one, or refused, fails (requests running at a kill -9 fail
    # whatever is passed: not counted).
    python3 -u "$here/restart-load.py" "$port" 4096 2000 0.9 4 "$T/stop-load" fresh > "$T/load-$name-fresh.out" 2>&1 &
    fresh_pid=$!
    sleep 1
    pkill_one -TERM
    sleep 3
    touch "$T/stop-load"
    wait "$load_pid" || true
    wait "$fresh_pid" || true
    load_pid=
    fresh_fail=$(awk '{ s += $3 } END { print s + 0 }' "$T/load-$name-fresh.out")
    fresh_reqs=$(awk '{ s += $2 } END { print s + 0 }' "$T/load-$name-fresh.out")
    touch "$T/stop"
    wait "$holder_pid" || true
    holder_pid=
    fail=$(awk '{ s += $3 } END { print s + 0 }' "$T/load-$name.out")
    retried=$(awk '{ s += $4 } END { print s + 0 }' "$T/load-$name.out")
    reqs=$(awk '{ s += $2 } END { print s + 0 }' "$T/load-$name.out")
    echo "$name: $reqs answered, $fail failed, $retried retried; $(grep -c '^start' "$T/holder-$name.log") start(s); a connection each, across the SIGTERM: $fresh_reqs answered, $fresh_fail failed"
}
# The burrow the holder runs now (its only child).
pkill_one() {
    b=$(ps -o pid= --ppid "$holder_pid" | tr -d ' ' | head -1)
    [ -n "$b" ] || { echo "FAIL: no burrow under the holder" >&2; exit 1; }
    kill "$1" "$b"
    # Until the holder has started the next one.
    i=0
    while [ "$(ps -o pid= --ppid "$holder_pid" | tr -d ' ' | head -1)" = "$b" ]; do
        i=$((i + 1)); [ $i -lt 1000 ] || { echo "FAIL: burrow did not end" >&2; exit 1; }
        sleep 0.01
    done
}

run control --no-pass
if [ 0 -lt "$fresh_fail" ]; then ok "control: with nothing passed, $fresh_fail new connection(s) failed across the SIGTERM"; else problem "control: no new connection failed across the SIGTERM with nothing passed"; fi
if [ 0 -lt "$fail" ]; then ok "control: with nothing passed, $fail request(s) failed while burrow was down"; else problem "control: nothing failed with nothing passed: the check does not see a closed port"; fi

run passed
if [ "$fresh_fail" = 0 ]; then ok "passed sockets: no new connection failed across the SIGTERM ($fresh_reqs)"; else problem "passed sockets: $fresh_fail new connection(s) failed across the SIGTERM"; fi
if [ "$fail" = 0 ]; then ok "passed sockets: no request failed across a kill -9 and a SIGTERM ($retried retried)"; else problem "passed sockets: $fail request(s) failed"; fi
grep -q "port $port: the listening socket passed in" "$T/holder-passed.log" && ok "burrow says it took the passed socket" || problem "no 'passed in' line"
grep -q "port $spare was passed in, but no port of the config" "$T/holder-passed.log" && ok "an unused passed socket is reported" || problem "the unused passed socket was not reported"
[ "$mcode" != 000 ] && ok "the management port, passed in on loopback, answers ($mcode)" || problem "the management port did not answer"

# The management port passed in on a non-loopback address: refused (it
# has no credential).
rm -f "$T/stop"
python3 "$here/listen-holder.py" "$T/stop" "$T/holder-public.log" "$port" "$mport" -- "$burrow" -cfg "$T/burrow.zon" &
holder_pid=$!
i=0
until grep -q 'NotLoopback' "$T/holder-public.log" 2>/dev/null; do
    i=$((i + 1)); [ $i -lt 300 ] || break
    sleep 0.01
done
touch "$T/stop"
wait "$holder_pid" || true
holder_pid=
if grep -q 'management_port): NotLoopback' "$T/holder-public.log"; then ok "a management port passed in on a public address: refused"; else problem "public management socket: $(tail -2 "$T/holder-public.log")"; fi

echo
if [ $problems -eq 0 ]; then echo "check-socket-activation: all passed"; else echo "check-socket-activation: $problems problem(s)"; exit 1; fi
