#!/bin/sh
# What `-avg-object` costs a store of SIZE (docs/index-size.md): the
# index's table is SIZE / AVG entries at 15.2 bytes each, held in memory
# and written whole at every checkpoint. For each AVG, an empty store is
# formatted for it (the log is sparse: only the table's checkpoints and an
# object before each stop are ever written, the object so that there is
# something to checkpoint), and REPEATS times burrow is started on it and
# stopped (SIGTERM: the closing checkpoint, the first since the open,
# writes the whole table), then started
# again (the table loaded from the page cache: warm) and stopped, then
# started once more with the store's pages dropped (cold). One line a
# run:
#   avg  table_bytes  stop_ms  load_warm_ms  load_cold_ms  start_cold_ms  end_cold_ms  load1
# stop_ms is SIGTERM to exit (the checkpoint, most of it); load_*_ms the
# open's own "load" part; start_cold_ms burrow's start to its tier open,
# end_cold_ms the part of it after the replay: a mark, or a checkpoint;
# load1 the 1-minute load average at the run's start.
#
# usage: tools/bench-avg-object.sh WORKDIR SIZE REPEATS AVG...
#   BURROW=path runs another burrow binary. WORKDIR holds the store (as
#   large as two tables) and is removed at the end.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
W=$1 size=$2 repeats=$3
shift 3
mkdir -p "$W"
bp= op=
cleanup() {
    if [ -n "$op" ]; then kill "$op" 2>/dev/null || true; fi
    if [ -n "$bp" ]; then kill -9 "$bp" 2>/dev/null || true; fi
    rm -rf "${W:?}"
}
trap cleanup EXIT INT TERM
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
port=$(free_port) oport=$(free_port)
python3 "$here/disk-origin.py" serve "$oport" "$W/origin.log" &
op=$!
echo ".{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000, .rules = .{ .{ .name = \"o\", .from = \"http://127.0.0.1:$port\", .to = .{.{ .url = \"http://127.0.0.1:$oport\" }} } } }" > "$W/remap.zon"
cat > "$W/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .remap_rules_file = "$W/remap.zon", .cache_size_bytes = 67108864,
   .disk = .{ .path = "$W/store", .checkpoint_interval_s = 0 } }
ZON
now_ms() { echo $(($(date +%s%N) / 1000000)); }
start() { # sets started_ms: start to the tier's open
    : > "$W/b.out"
    t0=$(now_ms)
    "$burrow" -cfg "$W/burrow.zon" > "$W/b.out" 2>&1 &
    bp=$!
    until grep -q 'open after' "$W/b.out"; do
        kill -0 "$bp" 2>/dev/null || { cat "$W/b.out" >&2; exit 1; }
        sleep 0.005
    done
    started_ms=$(($(now_ms) - t0))
}
k=0
disk_stat() { curl -s "http://127.0.0.1:$port/_stats" | python3 -c 'import json, sys; s = json.load(sys.stdin); print([c for c in s["caches"] if c["name"] == ""][0]["disk"][sys.argv[1]])' "$1"; }
stop() { # stores a new object, then stops burrow; sets stop_ms
    k=$((k + 1))
    curl -sf -o /dev/null "http://127.0.0.1:$port/o/$k"
    until [ 1 -le "$(disk_stat written)" ]; do sleep 0.01; done
    t0=$(now_ms)
    kill -TERM "$bp"
    wait "$bp" || true
    bp=
    stop_ms=$(($(now_ms) - t0))
}
load_ms() {
    sed -n 's/.*opened in ms: load \([0-9]*\),.*/\1/p' "$W/b.out"
}
end_ms() {
    sed -n 's/.*replay [0-9]*, [a-z]* \([0-9]*\)).*/\1/p' "$W/b.out"
}
drop_pages() {
    sync
    python3 -c 'import os, sys; fd = os.open(sys.argv[1], os.O_RDONLY); os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)' "$W/store"
}
for avg in "$@"; do
    "$burrow" -format-disk "$W/store" "$size" -avg-object "$avg" -force > /dev/null
    r=0
    while [ "$r" -lt "$repeats" ]; do
        load1=$(cut -d' ' -f1 /proc/loadavg)
        start
        table=$(disk_stat table_bytes)
        stop
        first_stop=$stop_ms
        start
        warm=$(load_ms)
        stop
        drop_pages
        start
        cold=$(load_ms)
        cold_start=$started_ms cold_end=$(end_ms)
        stop
        echo "$avg $table $first_stop $warm $cold $cold_start $cold_end $load1"
        r=$((r + 1))
    done
done
