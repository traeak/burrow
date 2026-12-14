#!/bin/bash
# What a round trip to the cache process costs (docs/shared-cache.md,
# "What a round trip costs").
#
# Part A, the round trip alone: `burrow cache-rtt` (the burrow's own
# client, no memory cache in front) against a cache process, each on
# CPUs of its own. Finds of keys never stored (`miss`: the locate's round
# trip and nothing else) and of stored ones (`hit`: the locate, then the
# record read from the store in the client and checked, as a burrow's
# disk hit), one at a time and with 8 and 64 in flight. Reported: the
# latency of a find, finds a second, and the CPU and context switches
# per find of the client and of the cache process.
#
# Part B, in a burrow: disk hits of small objects through the in-process
# tier and through the cache process (tools/bench-two-burrows.sh, local1
# and cp1), where the round trip is the most of what the cache process
# adds.
#
# usage: tools/bench-cache-rtt.sh [WORK [ROUNDS]]
#   (WORK defaults to a temporary directory, often tmpfs: give one on
#   ext4 to measure, as tmpfs reads cost io_uring a hand-off. SIZES="1024 16384", N=50000 finds a run, OBJECTS=20000.
#   PART=A or PART=B for one part. Needs h2load for part B. BURROW=path
#   picks another binary: build with -Doptimize=ReleaseFast.)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
B=${BURROW:-$here/../zig-out/bin/burrow}
W=${1:-}
ROUNDS=${2:-3}
own=
if [ -z "$W" ]; then W=$(mktemp -d); own=1; fi
mkdir -p "$W"
# On tmpfs io_uring hands every buffered read to its iou-wrk threads,
# which costs the two modes differently (docs/shared-cache.md, "What a
# round trip costs"): measure on a disk's file system.
if [ "$(stat -f -c %T "$W")" = tmpfs ]; then
  echo "warning: '$W' is on tmpfs: the disk hits will measure io_uring's hand-off of tmpfs reads; give a WORK directory on ext4 or another disk file system" >&2
fi
SIZES=${SIZES:-1024 16384}
N=${N:-50000}
OBJECTS=${OBJECTS:-20000}
PART=${PART:-AB}

mapfile -t order < <(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -k1,1n | cut -d, -f1)
cpus() { local IFS=,; echo "${order[*]:$1:$2}"; }
if [ "${#order[@]}" -ge 16 ]; then cache_cpus=$(cpus 0 4); client_cpus=$(cpus 4 4); else cache_cpus=$(cpus 0 2); client_cpus=$(cpus 2 2); fi

pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  [ -z "$own" ] || rm -rf "$W"
}
trap cleanup EXIT
# On-CPU nanoseconds of all of PID's threads (schedstat: finer than
# /proc/PID/stat's clock ticks).
cpu_ns() { cat /proc/"$1"/task/*/schedstat | awk '{ s += $1 } END { printf "%d", s }'; }
switches() { # all threads of PID
  cat /proc/"$1"/task/*/status | awk '/ctxt_switches/ { s += $2 } END { print s }'
}

if [[ $PART == *A* ]]; then
  echo "== part A: the round trip alone (cache process on CPUs $cache_cpus, client on $client_cpus)"
  for size in $SIZES; do
    rm -f "$W/rtt-store" "$W/rtt.sock"
    "$B" -format-disk "$W/rtt-store" $(( OBJECTS * size * 4 + (256 << 20) )) -avg-object $(( size < 4096 ? 4096 : size )) > /dev/null
    cat > "$W/rtt.zon" <<EOF
.{ .port = 18940, .https_port = 0, .management_port = 0,
   .cache_size_bytes = 1048576, .max_object_bytes = 1048576,
   .disk = .{ .path = "$W/rtt-store", .socket = "$W/rtt.sock", .queue_bytes = 268435456 } }
EOF
    taskset -c "$cache_cpus" "$B" cache -cfg "$W/rtt.zon" > "$W/rtt-cache.log" 2>&1 &
    cp=$!; pids+=($cp)
    for _ in $(seq 200); do grep -q 'serving cache' "$W/rtt-cache.log" && break; sleep 0.05; done
    taskset -c "$client_cpus" "$B" cache-rtt -socket "$W/rtt.sock" -phase fill -objects "$OBJECTS" -size "$size" 2>&1
    for r in $(seq 1 "$ROUNDS"); do
      # hit: found in the shared index; hit/0: located through the socket.
      for phase in miss hit hit/0; do
        for inflight in 1 8 64; do
          t0=$(cpu_ns $cp); s0=$(switches $cp)
          line=$(taskset -c "$client_cpus" "$B" cache-rtt -socket "$W/rtt.sock" -phase ${phase%/0} -index $([ "$phase" = hit/0 ] && echo 0 || echo 1) -n "$N" -objects "$OBJECTS" -size "$size" -inflight $inflight 2>&1)
          [ "$phase" = hit/0 ] && line="(index 0) $line"
          t1=$(cpu_ns $cp); s1=$(switches $cp)
          # The cache process's share, per find (the warm-up's finds, up
          # to 2000, counted in too).
          finds=$(( N + (OBJECTS < 2000 ? OBJECTS : 2000) ))
          echo "$r $line; cache $(python3 -I -c "import sys; t,s,f=map(int,sys.argv[1:]); print(f'{t/1e3/f:.2f} cpu-us/find, {s/f:.3f} switches/find')" $((t1 - t0)) $((s1 - s0)) $finds)"
        done
      done
    done
    kill "$cp"; wait "$cp" 2>/dev/null || true
  done
fi

if [[ $PART == *B* ]]; then
  for size in $SIZES; do
    echo "== part B: disk hits of $size bytes in a burrow, in-process (local1) and through the cache process (cp1)"
    echo "round	mode	req/s	per burrow	cpu	origin"
    OBJ=$size COUNT=$OBJECTS MODES="local1 cp1" "$here/bench-two-burrows.sh" "$B" "$W/two-$size" "$ROUNDS" 8
  done
fi
