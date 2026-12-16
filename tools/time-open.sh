#!/bin/sh
# How long burrow's disk tier takes to open, and how slow requests are
# meanwhile (docs/fast-restart.md, step 3): burrow is started on DISK (a
# store's path, or a .disk value in ZON such as tools/fill-set.sh writes)
# with BURROW_IO=IO; tools/latency-probe.py runs CONNS kept-alive
# connections through the open. Prints the open's lines (its parts in
# ms) and the slowest request.
#
# usage: tools/time-open.sh DISK uring|threaded [CONNS]
#   BURROW=path runs another burrow binary (a build to compare with).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
disk=$1 io=$2 conns=${3:-64}
case $disk in .*) ;; *) disk=".{ .path = \"$disk\" }" ;; esac
W=$(mktemp -d)
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
echo '.{ .rules = .{} }' > "$W/remap.zon"
cat > "$W/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .remap_rules_file = "$W/remap.zon", .cache_size_bytes = 268435456,
   .disk = $disk }
ZON
BURROW_IO=$io "${BURROW:-$here/../zig-out/bin/burrow}" -cfg "$W/burrow.zon" > "$W/b.out" 2>&1 &
bp=$!
until curl -s -o /dev/null "http://127.0.0.1:$port/_stats"; do sleep 0.002; done
python3 "$here/latency-probe.py" "$port" "$conns" /_stats "$W/stop" > "$W/probe.out" 2>&1 &
pp=$!
i=0
until grep -q 'open after' "$W/b.out"; do i=$((i + 1)); [ $i -lt 6000 ] || break; sleep 0.01; done
sleep 1
touch "$W/stop"
wait "$pp" || true
kill -TERM "$bp"; wait "$bp" || true
grep -E "disk|open after|io_uring" "$W/b.out" | head -6
sort -t' ' -k6 -n "$W/probe.out" | grep -v slowest | tail -3
grep "slowest of all" "$W/probe.out"
echo "probe totals: $(awk '/^conn/ {n+=$3; s+=$8} END {print n " requests, " s " over 100 ms"}' "$W/probe.out")"
rm -rf "$W"
