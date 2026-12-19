#!/bin/sh
# How much of the index's table a checkpoint writes under a steady fill,
# and how long it takes (docs/index-size.md, "The checkpoint is the
# table"): only the blocks changed since the checkpoint's area last had
# them are written. For each RATE, a
# store of SIZE is formatted for AVG, and burrow (checkpoints every
# INTERVAL s) is filled for SECONDS at RATE writes a second, each an
# object of OBJ bytes under a key of its own (h2load, four
# tools/bench-origin.py behind it). /_stats is read every second; each
# checkpoint is a step of checkpoints_written. One line a checkpoint
# written (not the first two after the open, which write their areas
# whole):
#   rate  t_s  blocks  table_blocks  frac  w1  w2  wrapped  ms  sync_ms
# frac is blocks / table_blocks; w1 and w2 the writes in the one and two
# intervals before it (an area's blocks wait two: the areas take turns);
# wrapped whether the log had come round (each write then also drops an
# entry: a second change); ms the checkpoint's time, start to its header
# synced, and sync_ms of it in its two syncs (the first takes the records
# written since the last checkpoint with it).
#
# usage: tools/bench-ckpt-fill.sh WORKDIR SIZE AVG OBJ INTERVAL SECONDS RATE...
#   (needs h2load; BURROW=path runs another burrow binary; CLIENTS h2load
#   clients, 4 by default, each given RATE / CLIENTS a second.) The store
#   is a file in WORKDIR, which is removed at the end.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
W=$1 size=$2 avg=$3 obj=$4 interval=$5 secs=$6
shift 6
mkdir -p "$W"
bp= ops= sp=
cleanup() {
    for p in $bp $ops $sp; do kill "$p" 2>/dev/null || true; done
    rm -rf "${W:?}"
}
trap cleanup EXIT INT TERM
fp() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
urls=
for i in 0 1 2 3; do
    p=$(fp)
    python3 "$here/bench-origin.py" $p > /dev/null 2>&1 &
    ops="$ops $!"
    urls="$urls .{ .url = \"http://127.0.0.1:$p\" },"
done
port=$(fp)
cat > "$W/remap.zon" <<ZON
.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000,
   .rules = .{ .{ .name = "o", .from = "http://127.0.0.1:$port", .to = .{$urls } } } }
ZON
cat > "$W/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .remap_rules_file = "$W/remap.zon", .cache_size_bytes = 67108864,
   .disk = .{ .path = "$W/store", .checkpoint_interval_s = $interval } }
ZON
for rate in "$@"; do
    "$burrow" -format-disk "$W/store" "$size" -avg-object "$avg" -force > /dev/null
    : > "$W/b.out"
    "$burrow" -cfg "$W/burrow.zon" > "$W/b.out" 2>&1 &
    bp=$!
    until grep -q 'open after' "$W/b.out"; do
        kill -0 "$bp" 2>/dev/null || { cat "$W/b.out" >&2; exit 1; }
        sleep 0.01
    done
    : > "$W/samples"
    ( t0=$(date +%s%N); while :; do
        echo "$(( ($(date +%s%N) - t0) / 1000000 )) $(curl -s "http://127.0.0.1:$port/_stats" | tr -d '\n')" >> "$W/samples"
        sleep 1
    done ) &
    sp=$!
    clients=${CLIENTS:-4}
    per=$((rate * secs / clients))
    hs=
    for k in $(seq 0 $((clients - 1))); do
        seq $((k * per + 1)) $(((k + 1) * per)) | sed "s|^|http://127.0.0.1:$port/obj/$obj/$rate-|" > "$W/uris.$k"
        h2load --h1 -c 1 -t 1 --rps=$((rate / clients)) -n "$per" -i "$W/uris.$k" > "$W/h2load.$k" 2>&1 &
        hs="$hs $!"
    done
    wait $hs
    sleep $((interval + 2))
    kill "$sp"; wait "$sp" 2>/dev/null || true
    sp=
    kill -TERM "$bp"; wait "$bp" || true
    bp=
    rm -f "$W"/uris.*
    python3 - "$W/samples" "$rate" "$size" "$obj" <<'PY'
import json, sys
path, rate, size, obj = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
units = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}
log = int(size[:-1]) * units[size[-1]] if size[-1] in units else int(size)
rows = []
for line in open(path):
    t, _, js = line.partition(" ")
    try:
        d = [c for c in json.loads(js)["caches"] if c["name"] == ""][0]["disk"]
    except Exception:
        continue
    rows.append((int(t) / 1000, d["written"], d["checkpoint_blocks"], d["table_bytes"] // 4096,
                 d["checkpoints_written"], d["checkpoint_last_us"], d["checkpoint_last_sync_us"]))
def written_at(t):
    for p, r in zip(rows, rows[1:]):
        if t <= r[0]:
            return p[1] + (r[1] - p[1]) * max(0.0, t - p[0]) / max(0.001, r[0] - p[0])
    return rows[-1][1]

# A checkpoint: a sample whose checkpoints_written rose (the first two,
# one into each area, are whole: the open itself writes none). Its
# blocks are copied as it starts, so w1 and w2 count writes from start
# to start, not to the end of a checkpoint that may take seconds.
ends = [r for p, r in zip(rows, rows[1:]) if p[4] < r[4]]
began = [written_at(r[0] - r[5] / 1e6) for r in ends]
for k in range(2, len(ends)):
    a, b = ends[k - 1], ends[k]
    blocks = b[2] - a[2]
    table = b[3]
    w1 = round(began[k] - began[k - 1])
    w2 = round(began[k] - began[k - 2])
    wrapped = int(log < a[1] * obj)
    print(f"{rate} {b[0]:.0f} {blocks} {table} {blocks / table:.3f} {w1} {w2} {wrapped} {b[5] / 1000:.1f} {b[6] / 1000:.1f}")
PY
done
