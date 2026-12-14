#!/usr/bin/env bash
# Disk hits through one cache process from one burrow and from two at
# once, against the in-process tier.
#
#   tools/bench-two-burrows.sh BURROW WORK ROUNDS [SECONDS]
#
# One store (ext4, in WORK), filled once with 2000 objects of 256 KiB,
# then read over and over: each front burrow has a 1 MiB memory cache, so
# every request is a disk hit (tools/bench.sh's disk-256k). Modes, taking
# turns each round:
#   local1  burrow alone, its own disk tier, on 4 CPUs (2 cores)
#   cp1     burrow (the same 4 CPUs) through a cache process on 4 of its own
#   cp2     two burrows (4 CPUs each) through that cache process, loaded at once
# The second burrow's requests carry the first's host: the same keys, as
# when two instances bind the same ports in a migration. Each burrow gets
# 32 connections from h2load on 4 CPUs of its own, for SECONDS (after 2 s
# of warm-up). Reported per burrow: req/s, p50/p99, and each process's
# CPU (user+system) per 10k requests of all burrows together.
#
# OBJ=BYTES and COUNT=N change the objects (256 KiB, 2000), MODES the
# modes run ("local1 cp1 cp2"); tools/bench-cache-rtt.sh runs it on
# small objects.
set -euo pipefail
B=$1 W=$2 ROUNDS=$3 SECS=${4:-8}
here=$(cd "$(dirname "$0")" && pwd)
obj=${OBJ:-262144} N=${COUNT:-2000}
mkdir -p "$W"
mapfile -t order < <(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -k1,1n | cut -d, -f1)
cpus() { local IFS=,; echo "${order[*]:$1:$2}"; }
if [ "${#order[@]}" -ge 24 ]; then
  a_cpus=$(cpus 0 4); b_cpus=$(cpus 4 4); c_cpus=$(cpus 8 4); py_cpus=$(cpus 12 4)
  ca_cpus=$(cpus 16 4); cb_cpus=$(cpus 20 4)
else # a smoke test's
  a_cpus=$(cpus 0 2); b_cpus=$(cpus 2 2); c_cpus=$(cpus 4 2); py_cpus=$(cpus 6 2)
  ca_cpus=$(cpus 8 4); cb_cpus=$(cpus 12 4)
fi
hz=$(getconf CLK_TCK)

pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT
wait_url() { for _ in $(seq 100); do curl -s -o /dev/null "$1" && return 0; sleep 0.1; done; echo "no answer from $1" >&2; exit 1; }
ticks() { awk '{ print $14 + $15 }' "/proc/$1/stat"; }

taskset -c "$py_cpus" python3 -I "$here/bench-origin.py" 18911 & pids+=($!)
wait_url http://127.0.0.1:18911/count

rm -f "$W/urls"
for i in $(seq 0 $((N - 1))); do echo "http://127.0.0.1:18910/obj/$obj/$i" >> "$W/urls"; done
sed 's/:18910\//:18920\//' "$W/urls" > "$W/urls-b"

if [ ! -f "$W/store.filled" ]; then
  rm -f "$W/store"
  if [ -n "${OBJ:-}" ]; then
    "$B" -format-disk "$W/store" $((4 * N * obj + (256 << 20))) -avg-object $(( obj < 4096 ? 4096 : obj )) >/dev/null
  else
    "$B" -format-disk "$W/store" $((4 * N * obj)) >/dev/null
  fi
fi

# config FILE PORT MGMT [socket]
config() {
  local dcfg=".path = \"$W/store\", .name = \"\""
  [ -z "${4:-}" ] || dcfg+=", .socket = \"$4\""
  cat > "$1" <<EOF
.{ .port = $2, .https_port = 0, .management_port = $3, .remap_rules_file = "$W/remap.zon",
   .cache_size_bytes = 1048576, .max_object_bytes = 1048576, .max_connections = 4096,
   .disk = .{ $dcfg } }
EOF
}
cat > "$W/remap.zon" <<EOF
.{ .parent_selection = .consistent_hash, .retry_num = 0, .timeout_ms = 30000, .retry_codes = .{},
   .rules = .{ .{ .name = "f", .from = "http://127.0.0.1:18910", .to = .{.{ .url = "http://127.0.0.1:18911" }} } } }
EOF

start() { # NAME CPUS CFG -> pid in $started
  taskset -c "$2" "$B" "${@:3}" > "$W/$1.log" 2>&1 &
  started=$!; pids+=($started)
}
stop() { kill -TERM "$1"; wait "$1" 2>/dev/null || true; }

start_cache() {
  config "$W/cache.zon" 18930 0 "$W/cache.sock"
  rm -f "$W/cache.sock"
  start cache "$c_cpus" cache -cfg "$W/cache.zon"; cp=$started
  for _ in $(seq 100); do grep -q 'serving cache' "$W/cache.log" && return; sleep 0.1; done
  echo "the cache process did not start" >&2; cat "$W/cache.log" >&2; exit 1
}

# The first time: filled through a burrow alone, until written.
if [ ! -f "$W/store.filled" ]; then
  config "$W/a.zon" 18910 9910
  start fill "$a_cpus" -cfg "$W/a.zon"; f=$started
  wait_url http://127.0.0.1:9910/stats
  taskset -c "$ca_cpus" h2load --h1 -c 1 -t 1 -n $N -i "$W/urls" >/dev/null 2>&1
  for _ in $(seq 600); do
    w=$(curl -s http://127.0.0.1:9910/stats | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["caches"][0]["disk"]["written"])')
    [ "$w" -ge $N ] && break; sleep 0.1
  done
  stop "$f"
  touch "$W/store.filled"
  echo "filled: $w written" >&2
fi

load() { # LABEL CLIENT_CPUS URLS -> h2load output in $W/h2-LABEL
  taskset -c "$2" h2load --h1 -c 32 -t 4 -D "$SECS" --warm-up-time 2 -H ":authority: 127.0.0.1:18910" -i "$3" > "$W/h2-$1" 2>&1
}

report() { # MODE ROUND SECS "label..." "pid name..."
  python3 -I - "$@" "$W" "$hz" <<'PY'
import re, sys
mode, rnd, secs, labels, procs, W, hz = sys.argv[1:]
total = 0; rows = []
for l in labels.split():
    out = open(f"{W}/h2-{l}").read()
    rps = float(re.search(r"finished in [\d.]+[mu]?s, ([\d.]+) req/s", out).group(1))
    ok = int(re.search(r"(\d+) succeeded", out).group(1)); bad = int(re.search(r"(\d+) failed", out).group(1))
    tm = re.search(r"\nrequest\s*:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", out)
    total += rps; rows.append(f"{l} {rps:.0f} req/s p50 {tm.group(3)} p99 {tm.group(5)} failed {bad}")
reqs = total * float(secs)
cpu = []
for p in procs.split(","):
    name, d = p.split("=")
    cpu.append(f"{name} {int(d) / int(hz) * 10000 / reqs:.3f}")
print(f"{rnd}\t{mode}\t{total:.0f}\t" + "; ".join(rows) + "\tcpu-s/10k: " + ", ".join(cpu))
PY
}

for r in $(seq 1 "$ROUNDS"); do
  for mode in ${MODES:-local1 cp1 cp2}; do
    a= b= cp=
    if [ "$mode" != local1 ]; then start_cache; fi
    config "$W/a.zon" 18910 9910 ${cp:+"$W/cache.sock"}
    start a "$a_cpus" -cfg "$W/a.zon"; a=$started
    wait_url http://127.0.0.1:9910/stats
    if [ "$mode" = cp2 ]; then
      config "$W/b.zon" 18920 9920 "$W/cache.sock"
      start b "$b_cpus" -cfg "$W/b.zon"; b=$started
      wait_url http://127.0.0.1:9920/stats
    fi
    sleep 1
    o0=$(curl -s http://127.0.0.1:18911/count)
    # The CPU counted over the measured part only: from after warm-up.
    ( sleep 2; echo "$(ticks $a) ${b:+$(ticks $b)} ${cp:+$(ticks $cp)}" > "$W/t0" ) &
    if [ -n "$b" ]; then
      load a "$ca_cpus" "$W/urls" & la=$!
      load b "$cb_cpus" "$W/urls-b" & lb=$!
      wait $la $lb
    else
      load a "$ca_cpus" "$W/urls"
    fi
    read -r xa xb xc < <(echo "$(ticks $a) ${b:+$(ticks $b)} ${cp:+$(ticks $cp)}")
    read -r sa sb sc < "$W/t0"
    origin=$(( $(curl -s http://127.0.0.1:18911/count) - o0 ))
    if [ "$mode" = local1 ]; then procs="burrow=$((xa - sa))"; labels=a
    elif [ "$mode" = cp1 ]; then procs="burrow=$((xa - sa)),cache=$((xb - sb))"; labels=a
    else procs="burrowA=$((xa - sa)),burrowB=$((xb - sb)),cache=$((xc - sc))"; labels="a b"; fi
    report "$mode" "$r" "$SECS" "$labels" "$procs" | sed "s/\$/\torigin $origin/"
    [ -z "$b" ] || stop "$b"
    stop "$a"
    [ -z "$cp" ] || stop "$cp"
  done
done
