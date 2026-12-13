#!/usr/bin/env bash
# Cache-fill benchmark for burrow's disk tier, one store against a set.
#
#   tools/bench-fill.sh BURROW WORK N_OBJECTS "STORES..." ROUNDS [QUEUE_BYTES]
#
# A python origin feeds a memory-only burrow (the fast origin), warmed
# once with N_OBJECTS objects of 256 KiB. Then for each round and each
# store count, a fresh front burrow (memory cache 1 MiB, 2*N*256K of disk
# split into that many stores) is filled from it: 32 h2load processes of
# one connection, each asking for its own N/32 URLs once. Measured: the
# fill's req/s and request times, the time until every store's queue is
# empty, what was written and dropped, and a second pass: how many of the
# N are disk hits.
# CP=1: the front burrow's disk tier is a cache process's, on the same
# CPUs; its CPU is added to the front's. CP=2: two front burrows on that
# cache process, filled at once, each with its own half of the N objects
# and half of the h2loads; the second on 4 CPUs of its own. CPS="0 1 2":
# each, taking turns each round (the stores column then reads 1, 1cp or
# 1cp2). The cpu column splits per process: front[+front B]+cache.
# DEVICE=/dev/X: a single store on that block device, formatted over each
# round (all on it is lost), in place of a file in WORK.
set -euo pipefail
CP=${CP:-0}
B=$1 W=$2 N=$3 STORES=$4 ROUNDS=$5 QUEUE=${6:-0}
here=$(cd "$(dirname "$0")" && pwd)
P=32
obj=262144
mkdir -p "$W"
mapfile -t order < <(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -k1,1n | cut -d, -f1)
cpus() { local IFS=,; echo "${order[*]:$1:$2}"; }
if [ "${#order[@]}" -ge 28 ]; then
  front_cpus=$(cpus 0 4); oburrow_cpus=$(cpus 4 8); py_cpus=$(cpus 12 4); client_cpus=$(cpus 16 8)
  frontb_cpus=$(cpus 24 4)
else
  front_cpus=$(cpus 0 4); oburrow_cpus=$(cpus 4 4); py_cpus=$(cpus 8 2); client_cpus=$(cpus 10 6)
  frontb_cpus=$(cpus 0 4)
fi

pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT

wait_url() { for _ in $(seq 100); do curl -s -o /dev/null "$1" && return 0; sleep 0.1; done; echo "no answer from $1" >&2; exit 1; }

remap() { # FILE PORT TO
  cat > "$1" <<EOF
.{ .parent_selection = .consistent_hash, .retry_num = 0, .timeout_ms = 30000, .retry_codes = .{},
   .rules = .{ .{ .name = "f", .from = "http://127.0.0.1:$2", .to = .{.{ .url = "$3" }} } } }
EOF
}

# Split URLs FROM..TO-1 (default all N) on PORT into PARTS (default P) files.
split_urls() { # PORT PREFIX [FROM TO PARTS]
  local from=${3:-0} to=${4:-$N} parts=${5:-$P}
  rm -f "$W/$2".*
  for i in $(seq "$from" $((to - 1))); do echo "http://127.0.0.1:$1/obj/$obj/$i" >> "$W/$2.$((i % parts))"; done
}

# PARTS (default P) parallel one-connection h2loads over PREFIX.0..; logs to LOG.k.
para() { # PREFIX LOG [PARTS]
  local k ps=()
  for k in $(seq 0 $((${3:-$P} - 1))); do
    rm -f "$W/$2.$k"
    taskset -c "$client_cpus" h2load --h1 -c 1 -t 1 -n "$(wc -l < "$W/$1.$k")" -i "$W/$1.$k" --log-file "$W/$2.$k" > "$W/$2.$k.out" 2>&1 &
    ps+=($!)
  done
  wait "${ps[@]}"
}

# --- origin and the fast origin, warmed once ---
taskset -c "$py_cpus" python3 -I "$here/bench-origin.py" 18901 & pids+=($!)
wait_url http://127.0.0.1:18901/count
od=$W/oburrow; rm -rf "$od"; mkdir -p "$od"
remap "$od/remap.zon" 18902 http://127.0.0.1:18901
cat > "$od/burrow.zon" <<EOF
.{ .port = 18902, .https_port = 0, .management_port = 0, .remap_rules_file = "$od/remap.zon",
   .cache_size_bytes = $((N * obj * 5 / 4 + (64 << 20))), .max_object_bytes = 1048576, .max_connections = 4096 }
EOF
taskset -c "$oburrow_cpus" "$B" -cfg "$od/burrow.zon" > "$od/log" 2>&1 & pids+=($!)
wait_url http://127.0.0.1:18902/obj/1/up
split_urls 18902 uo
para uo warmo; para uo warmo
c=$(curl -s http://127.0.0.1:18901/count)
echo "fast origin warmed: python origin answered $c (want $((N + 1)))" >&2

split_urls 18900 uf
# Two fronts: A the first half on 18900, B the second on 18910.
split_urls 18900 ua 0 $((N / 2)) $((P / 2))
split_urls 18910 ub $((N / 2)) "$N" $((P / 2))
ticks() { awk '{ print $14 + $15 }' "/proc/$1/stat"; }
hz=$(getconf CLK_TCK)
# written dropped queued_bytes objects disk_hit miss mem_hit: the disk's
# from the first front, the requests' summed over the fronts.
disk_line() {
  python3 -I -c '
import json, sys, urllib.request
js = [json.load(urllib.request.urlopen(f"http://127.0.0.1:{p}/stats")) for p in sys.argv[1:]]
d = js[0]["caches"][0]["disk"]
r = lambda k: sum(j["requests"][k] for j in js)
print(d["written"], d["dropped"], d["queued_bytes"], d["objects"], r("disk_hit"), r("miss"), r("mem_hit"))' 9900 ${fpb:+9910}
}

printf 'round\tstores\treq/s\tMB/s\tp50-ms\tp99-ms\tmax-ms\tdrain-s\tfill-MB/s\twritten\tdropped\tcpu-s/10k\trss-MB\tpass2-disk\tpass2-miss\n'
for r in $(seq 1 "$ROUNDS"); do
  for CP in ${CPS:-$CP}; do
  for s in $STORES; do
    d=$W/front; rm -rf "$d"; mkdir -p "$d"; sync -f "$W" 2>/dev/null || sync
    per=$((2 * N * obj / s))
    if [ "$s" = 1 ] && [ -n "${DEVICE:-}" ]; then
      # Formatted over each round: its first MiB zeroed first.
      dd if=/dev/zero of="$DEVICE" bs=1M count=1 conv=notrunc status=none
      "$B" -format-disk "$DEVICE" "$per" >/dev/null 2>&1 || { echo "formatting $DEVICE failed" >&2; exit 1; }
      dcfg=".path = \"$DEVICE\""
    elif [ "$s" = 1 ]; then
      "$B" -format-disk "$d/store" "$per" >/dev/null 2>&1
      dcfg=".path = \"$d/store\""
    else
      set_id=$("$B" -format-disk "$d/store0" "$per" 2>&1 | sed -n 's/.*, set \([0-9a-f]*\)$/\1/p')
      paths="\"$d/store0\", "
      for i in $(seq 1 $((s - 1))); do "$B" -format-disk "$d/store$i" "$per" -set "$set_id" >/dev/null 2>&1; paths+="\"$d/store$i\", "; done
      dcfg=".paths = .{ $paths}, .state = \"$d/disk.state\""
    fi
    # QUEUE: per store; tN: N bytes in all, split over the stores.
    case $QUEUE in 0) ;; t*) dcfg+=", .queue_bytes = $(( ${QUEUE#t} / s ))" ;; *) dcfg+=", .queue_bytes = $QUEUE" ;; esac
    [ "$CP" = 0 ] || dcfg+=", .socket = \"$d/cache.sock\""
    remap "$d/remap.zon" 18900 http://127.0.0.1:18902
    remap "$d/remap-b.zon" 18910 http://127.0.0.1:18902
    cat > "$d/burrow.zon" <<EOF
.{ .port = 18900, .https_port = 0, .remap_rules_file = "$d/remap.zon",
   .cache_size_bytes = 1048576, .max_object_bytes = 1048576, .max_connections = 4096,
   .disk = .{ $dcfg } }
EOF
    cat > "$d/burrow-b.zon" <<EOF
.{ .port = 18910, .https_port = 0, .management_port = 9910, .remap_rules_file = "$d/remap-b.zon",
   .cache_size_bytes = 1048576, .max_object_bytes = 1048576, .max_connections = 4096,
   .disk = .{ $dcfg } }
EOF
    cpp= fpb=
    if [ "$CP" != 0 ]; then
      taskset -c "$front_cpus" "$B" cache -cfg "$d/burrow.zon" > "$d/cache.log" 2>&1 &
      cpp=$!; pids+=($cpp)
      for _ in $(seq 100); do grep -q 'serving cache' "$d/cache.log" && break; sleep 0.1; done
    fi
    taskset -c "$front_cpus" "$B" -cfg "$d/burrow.zon" > "$d/log" 2>&1 &
    fp=$!; pids+=($fp)
    wait_url http://127.0.0.1:9900/stats
    if [ "$CP" = 2 ]; then
      taskset -c "$frontb_cpus" "$B" -cfg "$d/burrow-b.zon" > "$d/log-b" 2>&1 &
      fpb=$!; pids+=($fpb)
      wait_url http://127.0.0.1:9910/stats
    fi
    procs="$fp $fpb $cpp"
    t0=$(for p in $procs; do ticks $p; done | paste -sd,); s0=$EPOCHREALTIME
    if [ -n "$fpb" ]; then
      para ua fill $((P / 2)) & pa=$!
      para ub fillb $((P / 2)) & pb=$!
      wait $pa $pb
      for k in $(seq 0 $((P / 2 - 1))); do mv "$W/fillb.$k" "$W/fill.$((P / 2 + k))"; done
    else
      para uf fill
    fi
    s1=$EPOCHREALTIME
    # Until every queue is empty and the counts stop moving.
    prev=""
    while :; do
      read -r wr dr qb ob dh mi mh < <(disk_line)
      cur="$wr $dr"
      [ "$qb" = 0 ] && [ "$cur" = "$prev" ] && break
      prev=$cur; sleep 0.05
    done
    s2=$EPOCHREALTIME
    t1=$(for p in $procs; do ticks $p; done | paste -sd,)
    rss=$(awk '/^VmRSS/ { t += $2 } END { printf "%d", t / 1024 }' $(for p in $procs; do echo "/proc/$p/status"; done))
    read -r _ _ _ _ dh0 mi0 _ < <(disk_line)
    if [ -n "$fpb" ]; then
      para ua pass2 $((P / 2)) & pa=$!
      para ub pass2b $((P / 2)) & pb=$!
      wait $pa $pb
    else
      para uf pass2
    fi
    read -r _ _ _ _ dh1 mi1 _ < <(disk_line)
    case $CP in 1) tag=cp ;; 2) tag=cp2 ;; *) tag= ;; esac
    python3 -I - "$W" "$P" "$N" "$s0" "$s1" "$s2" "$wr" "$dr" "$t0" "$t1" "$hz" "$r" "$s$tag" "$rss" "$((dh1 - dh0))" "$((mi1 - mi0))" "$obj" <<'PY'
import sys, statistics
W, P, N, s0, s1, s2, wr, dr, t0, t1, hz, r, s, rss, dh, mi, obj = sys.argv[1:]
P, N, wr, dr, obj = int(P), int(N), int(wr), int(dr), int(obj)
lat, ok = [], 0
for k in range(P):
    for line in open(f"{W}/fill.{k}"):
        f = line.split()
        if len(f) >= 3:
            lat.append(int(f[2]) / 1000)
            ok += f[1] == "200"
lat.sort()
q = lambda p: lat[min(len(lat) - 1, int(p * len(lat)))]
fill = float(s1) - float(s0); drain = float(s2) - float(s0)
cpus = [(int(b) - int(a)) / int(hz) * 10000 / N for a, b in zip(t0.split(","), t1.split(","))]
assert ok == N, f"{ok} of {N} answered 200"
print("\t".join([r, s, f"{N / fill:.0f}", f"{N * obj / fill / 1e6:.0f}", f"{q(.5):.2f}", f"{q(.99):.2f}", f"{lat[-1]:.1f}",
                 f"{drain:.2f}", f"{wr * obj / drain / 1e6:.0f}", str(wr), str(dr), f"{sum(cpus):.3f}" + ("" if len(cpus) == 1 else " (" + "+".join(f"{c:.2f}" for c in cpus) + ")"), rss, dh, mi]))
PY
    kill -TERM $fp; wait $fp 2>/dev/null || true
    if [ -n "$fpb" ]; then kill -TERM $fpb; wait $fpb 2>/dev/null || true; fi
    if [ -n "$cpp" ]; then kill -TERM $cpp; wait $cpp 2>/dev/null || true; fi
  done
  done
done
