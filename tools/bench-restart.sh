#!/bin/sh
# How a restart costs today (docs/fast-restart.md): burrow with a memory
# cache and a disk store serves a Zipf load (tools/restart-load.py) of
# SIZE-byte objects over KEYS keys from tools/bench-origin.py. After WARM
# seconds it is restarted (SIGTERM, then started again on the same store),
# and the load goes on for AFTER more. Prints the load's per-second lines
# (t req fail retried mem disk miss) with the restart marked, and burrow's own
# start and stop lines.
#
# usage: tools/bench-restart.sh WORKDIR [SIZE KEYS ZIPF_S MEM_BYTES STORE THREADS WARM AFTER]
#   defaults: 16384 400000 0.9 536870912 16G 16 120 90
set -eu
here=$(cd "$(dirname "$0")" && pwd)
burrow="$here/../zig-out/bin/burrow"
W=$1
size=${2:-16384} keys=${3:-400000} zs=${4:-0.9} mem=${5:-536870912} store=${6:-16G}
threads=${7:-16} warm=${8:-120} after=${9:-90}
mkdir -p "$W"
origin_pid= burrow_pid= load_pid=
cleanup() {
    for p in $load_pid $burrow_pid $origin_pid; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
oport=$(free_port)
port=$(free_port)

python3 "$here/bench-origin.py" "$oport" > "$W/origin.out" 2>&1 &
origin_pid=$!
cat > "$W/remap.zon" <<ZON
.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000,
   .rules = .{ .{ .name = "o", .from = "http://127.0.0.1:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} } } }
ZON
cat > "$W/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .remap_rules_file = "$W/remap.zon", .cache_size_bytes = $mem, .max_object_bytes = 1048576,
   .disk = .{ .path = "$W/store" } }
ZON
"$burrow" -format-disk "$W/store" "$store" -avg-object 16K -force > /dev/null

start() {
    t0=$(date +%s%N)
    "$burrow" -cfg "$W/burrow.zon" >> "$W/burrow.out" 2>&1 &
    burrow_pid=$!
    until curl -s -o /dev/null "http://127.0.0.1:$port/_stats"; do
        kill -0 "$burrow_pid" 2>/dev/null || { tail "$W/burrow.out" >&2; exit 1; }
        sleep 0.002
    done
    echo "# burrow answering after $(( ($(date +%s%N) - t0) / 1000000 )) ms" >> "$W/marks"
}
: > "$W/marks"
start
rm -f "$W/stop"
python3 -u "$here/restart-load.py" "$port" "$size" "$keys" "$zs" "$threads" "$W/stop" > "$W/load.out" 2>&1 &
load_pid=$!
sleep "$warm"
echo "# restart at t=$(tail -1 "$W/load.out" | cut -d' ' -f1)" >> "$W/marks"
t0=$(date +%s%N)
kill -TERM "$burrow_pid"
wait "$burrow_pid" 2>/dev/null || true
echo "# burrow exited after $(( ($(date +%s%N) - t0) / 1000000 )) ms" >> "$W/marks"
start
sleep "$after"
touch "$W/stop"
wait "$load_pid" 2>/dev/null || true
load_pid=
cat "$W/marks"
echo "# t req fail retried mem disk miss"
cat "$W/load.out"
grep -E "object\(s\)|shutting down|stopped" "$W/burrow.out"
