#!/bin/sh
# How much of the index's table a checkpoint writes under a steady fill
# (docs/index-size.md, "The checkpoint is the table"): only the blocks
# changed since the checkpoint's area last had them. For each RATE, a
# store of SIZE is formatted for AVG, and burrow (checkpoints every
# INTERVAL s) is filled for SECONDS at RATE writes a second, each an
# object of OBJ bytes under a key of its own (h2load, four
# tools/bench-origin.py behind it). /_stats is read every second; each
# checkpoint is a step of checkpoint_blocks. One line a checkpoint
# written (not the open's two, which write their areas whole):
#   rate  t_s  blocks  table_blocks  frac  w1  w2  wrapped
# frac is blocks / table_blocks; w1 and w2 the writes in the one and two
# intervals before it (an area's blocks wait two: the areas take turns);
# wrapped whether the log had come round (each write then also drops an
# entry: a second change).
#
# usage: tools/bench-ckpt-fill.sh WORKDIR SIZE AVG OBJ INTERVAL SECONDS RATE...
#   (needs h2load; BURROW=path runs another burrow binary.) WORKDIR is
#   removed at the end.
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
    clients=4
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
    rows.append((int(t) / 1000, d["written"], d["checkpoint_blocks"], d["table_bytes"] // 4096))
# A checkpoint: checkpoint_blocks rising over consecutive samples.
steps = []
i = 1
while i < len(rows):
    if rows[i - 1][2] < rows[i][2]:
        j = i
        while j + 1 < len(rows) and rows[j][2] < rows[j + 1][2]:
            j += 1
        steps.append((rows[i - 1], rows[j]))
        i = j + 1
    else:
        i += 1
ends = [s[1] for s in steps]
for k, (a, b) in enumerate(steps):
    if k < 2:
        continue  # the open's two: whole
    blocks = b[2] - a[2]
    table = b[3]
    w1 = a[1] - ends[k - 1][1]
    w2 = a[1] - ends[k - 2][1]
    wrapped = int(log < a[1] * obj)
    print(f"{rate} {a[0]:.0f} {blocks} {table} {blocks / table:.3f} {w1} {w2} {wrapped}")
PY
done
