#!/bin/bash
# What stopping the cache process costs (docs/shared-cache.md, "What a
# stop costs"): its stop (the queue written, a checkpoint), its start
# (the store opened, the records since the checkpoint replayed), and how
# long a burrow takes to have a disk hit again.
#
# usage: tools/bench-cache-stop.sh [N [SIZE [STORE_BYTES]]]
#   (defaults 100000 objects of 16384 bytes, a 4 GiB file store, in a
#   temporary directory: put TMPDIR on the disk to measure. Needs
#   h2load, curl and python3. BURROW=path picks another binary.)
set -u
N=${1:-100000} SIZE=${2:-16384} STORE=${3:-4294967296}
T=$(cd "$(dirname "$0")" && pwd)
B=${BURROW:-$T/../zig-out/bin/burrow}
W=$(mktemp -d)
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT
now() { date +%s%N; }
ms() { echo $(( ($2 - $1) / 1000000 )); }

python3 -I "$T/bench-origin.py" 18992 > /dev/null 2>&1 & pids+=($!)
"$B" -format-disk "$W/store" "$STORE" -avg-object "$SIZE"
cat > "$W/remap.zon" <<EOF
.{ .parent_selection = .consistent_hash, .retry_codes = .{}, .retry_num = 0, .timeout_ms = 5000,
   .rules = .{ .{ .name = "o", .from = "http://127.0.0.1:18990", .to = .{.{ .url = "http://127.0.0.1:18992" }} } } }
EOF
cat > "$W/b.zon" <<EOF
.{ .port = 18990, .https_port = 0, .management_port = 18991, .remap_rules_file = "$W/remap.zon",
   .cache_size_bytes = 1048576, .max_object_bytes = 1048576, .max_connections = 4096,
   .disk = .{ .path = "$W/store", .socket = "$W/cache.sock", .checkpoint_interval_s = 0, .queue_bytes = 1073741824 } }
EOF
cache_pid=
start_ms=
start_cache() { # sets cache_pid, start_ms: from exec to "serving"
  local t0 t1 n
  n=$(grep -c "serving cache" "$W/cache.log" 2>/dev/null || true)
  t0=$(now)
  "$B" cache -cfg "$W/b.zon" >> "$W/cache.log" 2>&1 & cache_pid=$!; pids+=($cache_pid)
  until [ "$(grep -c "serving cache" "$W/cache.log")" -gt "${n:-0}" ]; do
    sleep 0.005
    kill -0 "$cache_pid" 2>/dev/null || { echo "cache process exited:"; tail -3 "$W/cache.log"; exit 1; }
  done
  t1=$(now)
  start_ms=$(ms "$t0" "$t1")
}
disk() { curl -s http://127.0.0.1:18991/stats | python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d['caches'][0]['disk'], 'r': d['requests']}))" "$1"; }
fill() { # FROM TO [OUT]: 32 clients, each its own slice of the keys
  local k ps=() out=${3:-$W/fill.out}
  seq "$1" "$2" | sed "s|^|http://127.0.0.1:18990/obj/$SIZE/|" > "$W/urls"
  split -n l/32 -d -a 2 "$W/urls" "$W/urls."
  for k in $(seq -w 0 31); do
    h2load --h1 -c 1 -t 1 -i "$W/urls.$k" -n "$(wc -l < "$W/urls.$k")" > "$W/fill.$k" 2>&1 & ps+=($!)
  done
  wait "${ps[@]}"
  cat "$W"/fill.?? | awk '/^requests:/ { t += $2; f += $10 } END { print "requests " t ", failed " f }' > "$out"
}
drained() { local i; for i in $(seq 600); do [ "$(disk "d['queued_bytes']")" = 0 ] && return; sleep 0.05; done; echo "(queue not drained in 30 s)"; }
first_disk_hit() { # KEY: ms until a request is a disk hit, each try
  # a key not asked yet (one asked as a miss is kept in memory after)
  local t0 h0 h k=$1
  t0=$(now)
  h0=$(disk "r['disk_hit']")
  while :; do
    k=$((k + 1))
    curl -s -o /dev/null "http://127.0.0.1:18990/obj/$SIZE/$k"
    h=$(disk "r['disk_hit']")
    [ "$h" -gt "$h0" ] && break
    [ $(( ($(now) - t0) / 1000000 )) -gt 20000 ] && { echo "none in 20 s"; return; }
    sleep 0.01
  done
  ms "$t0" "$(now)"
}

start_cache; echo "start, empty store: $start_ms ms"
"$B" -cfg "$W/b.zon" > "$W/burrow.log" 2>&1 & pids+=($!)
until curl -s -o /dev/null http://127.0.0.1:18991/stats; do sleep 0.05; done
t0=$(now); fill 1 "$N"; drained; t1=$(now)
echo "filled $N x $SIZE B in $(ms "$t0" "$t1") ms: $(cat "$W/fill.out")"
echo "store: objects $(disk "d['objects']"), written $(disk "d['written']")"

# 1. A clean stop, the queue empty.
t0=$(now); kill -TERM "$cache_pid"; wait "$cache_pid" 2>/dev/null; t1=$(now)
echo "stop, queue empty: $(ms "$t0" "$t1") ms (writer done, checkpoint at stop)"
# During the outage: a request the disk had is a miss, from the parent.
c=$(curl -s -o /dev/null -w '%{http_code} %{time_total}' "http://127.0.0.1:18990/obj/$SIZE/7")
echo "  a request while it is down: $c s (miss, parent)"
start_cache; s=$start_ms; echo "start after a clean stop: $s ms (open, checkpoint, few records)"
echo "  burrow's first disk hit after: $(first_disk_hit 1000) ms"

# 2. A killed cache process: everything since the last checkpoint replayed.
fill $((N + 1)) $((2 * N)); drained
echo "filled $N more (no checkpoint since: checkpoint_interval_s 0)"
kill -9 "$cache_pid"; wait "$cache_pid" 2>/dev/null
start_cache; s=$start_ms; echo "start after kill -9: $s ms (replay of $N records)"
echo "  burrow's first disk hit after: $(first_disk_hit 3000) ms"
echo "  store: objects $(disk "d['objects']")"; grep "replayed" "$W/cache.log" | tail -1

# 3. A clean stop with the queue full.
fill $((2 * N + 1)) $((3 * N)) "$W/fill3.out" & hp=$!
sleep 1.5
q=$(disk "d['queued_bytes']")
t0=$(now); kill -TERM "$cache_pid"; wait "$cache_pid" 2>/dev/null; t1=$(now)
echo "stop, queue at $((q / 1048576)) MiB: $(ms "$t0" "$t1") ms (the queue written first)"
wait $hp
echo "  the fill meanwhile: $(cat "$W/fill3.out")"

# 4. Down 10 s: the burrow's backoff has reached 5 s.
sleep 10
start_cache; s=$start_ms; echo "start after 10 s down: $s ms"
echo "  burrow's first disk hit after: $(first_disk_hit 5000) ms (backoff up to 5 s)"
grep -c "disk" "$W/burrow.log" | sed 's/^/burrow log lines about the disk: /'
