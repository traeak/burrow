#!/usr/bin/env bash
# Measures slicing (docs/slicing.md, step 5): large objects read from disk,
# sliced in 4 MiB blocks over 1, 2 and 3 stores, against the same objects
# kept whole (streamed in fragments to one store, .max_streamed_bytes).
#
#   tools/bench-slice.sh --burrow BIN --devices "DEV1 DEV2 DEV3"
#                        [--size BYTES] [--objects N] [--rounds N]
#                        [--cores N] [--work DIR] [--only CASE,...]
#                        [--fill-rate RATE] [--fill-client curl|paced]
#                        [--queue-bytes N] [--stream-wait-ms N]
#                        [--checkpoint-s N] [--sample]
#
# Cases: whole (the first device, not sliced), slice1, slice2, slice3 (the
# first one, two or three devices). Each round fills every case afresh (the
# stores formatted, N objects of SIZE fetched once), restarts burrow, and
# measures, the cases in turn:
#  - seq: one client reads each object whole, one after another, the
#    devices' page cache dropped first (cold); MB/s, and burrow's CPU
#    seconds per GiB served (user + system; the loop devices' own I/O runs
#    in kernel threads, not charged to it).
#  - conc: N clients at once, one object each, cold; MB/s in all.
#  - warm: seq again without dropping the cache: what the path costs when
#    the device is not the limit.
#  - (The fill is paced, by its client, to --fill-rate: curl's
#    --limit-rate (default 400M), which reads in bursts, or with --fill-client
#    paced tools/paced-get.py, which reads steadily. fill.log has each
#    object's time and when all was written. --queue-bytes and
#    --stream-wait-ms set .disk's (else burrow's defaults); --sample
#    records the stores' queue every 10 ms while filling (queue.log).)
#  - ranges: 400 random 256 KiB ranges over 8 connections, cold, the same
#    offsets in every case (tools/bench-ranges.py); p50 and p99 in ms.
#    Then the same again, warm: the client's and the path's share, apart
#    from the devices'.
# A run counts only if it measured what it says: after the fill, every
# block (or every object, whole) written and none lost; while measuring,
# the origin, the runs of missing blocks and the blocks missed all
# unchanged, and nothing rewritten. A failed gate ends the run.
#
# The page cache is dropped without root (tools/drop-cache.py). Devices
# are block devices (loop devices do), read and written by the user, and
# formatted (-force: whatever they hold is lost). Every
# figure is of this machine: loop devices on one NVMe show what spreading
# blocks costs or saves in burrow, not what separate drives give.
#
# burrow must be a ReleaseFast build. CPUs as tools/bench.sh: the proxy N
# (default 4: 2 cores), the origin the next two, the clients the N
# after, a physical core at a time.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
burrow="" devices="" size=$((1 << 30)) objects=4 rounds=3 cores=4 work="" only="" fill_rate=400M queue_bytes="" stream_wait="" checkpoint_s=60 fill_client=curl sample=0
while [ $# -ne 0 ]; do
    case $1 in
    --burrow) burrow=$2; shift 2 ;;
    --devices) devices=$2; shift 2 ;;
    --size) size=$2; shift 2 ;;
    --objects) objects=$2; shift 2 ;;
    --rounds) rounds=$2; shift 2 ;;
    --cores) cores=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --only) only=$2; shift 2 ;;
    --fill-rate) fill_rate=$2; shift 2 ;;
    --queue-bytes) queue_bytes=$2; shift 2 ;;
    --checkpoint-s) checkpoint_s=$2; shift 2 ;;
    --stream-wait-ms) stream_wait=$2; shift 2 ;;
    --fill-client) fill_client=$2; shift 2 ;;
    --sample) sample=1; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -x "$burrow" ] || { echo "usage: $0 --burrow BIN --devices \"DEV1 DEV2 DEV3\" [...]" >&2; exit 2; }
read -r -a devs <<< "$devices"
[ 1 -le "${#devs[@]}" ] || { echo "--devices is needed" >&2; exit 2; }
for d in "${devs[@]}"; do [ -b "$d" ] && [ -w "$d" ] || { echo "$d: not a block device this user can write" >&2; exit 2; }; done
command -v curl >/dev/null || { echo "curl is needed" >&2; exit 2; }

work=${work:-$(mktemp -d "${TMPDIR:-/tmp}/bench-slice.XXXXXX")}
mkdir -p "$work"
mapfile -t order < <(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -k1,1n | cut -d, -f1)
cpus() { local IFS=,; echo "${order[*]:$1:$2}"; } # FIRST COUNT
proxy_cpus=$(cpus 0 "$cores")
origin_cpus=$(cpus "$cores" 2)
client_cpus=$(cpus $((cores + 2)) "$cores")
oport=18911
pport=18910
block=$((4 << 20))
blocks=$(( (size + block - 1) / block ))
say() { echo "$(date +%T) $*" >&2; }

cases=()
for c in whole slice1 slice2 slice3; do
    n=${c#slice}; [ "$c" = whole ] && n=1
    [ "$n" -le "${#devs[@]}" ] || continue
    [ -z "$only" ] || [[ ",$only," == *",$c,"* ]] || continue
    cases+=("$c")
done

origin_pid="" burrow_pid=""
cleanup() {
    [ -z "$burrow_pid" ] || kill "$burrow_pid" 2>/dev/null || true
    [ -z "$origin_pid" ] || kill "$origin_pid" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM
taskset -c "$origin_cpus" python3 -I "$here/bench-origin.py" "$oport" > "$work/origin.log" 2>&1 &
origin_pid=$!
until curl -s -o /dev/null "http://127.0.0.1:$oport/count"; do sleep 0.1; done
origin_count() { curl -s "http://127.0.0.1:$oport/count"; }

configure() { # CASE
    local c=$1 n slice=true list=""
    n=${c#slice}
    if [ "$c" = whole ]; then n=1 slice=false; fi
    used=("${devs[@]:0:$n}")
    for d in "${used[@]}"; do list="$list \"$d\","; done
    cat > "$work/remap.zon" <<ZON
.{
    .retry_num = 0,
    .retry_codes = .{},
    .timeout_ms = 60000,
    .parent_selection = .round_robin,
    .stats = .{ .allow = .{"127.0.0.1/32"} },
    .rules = .{
        .{ .name = "b", .from = "http://127.0.0.1:$pport", .slice = $slice, .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
ZON
    cat > "$work/burrow.zon" <<ZON
.{
    .port = $pport,
    .https_port = 0,
    .management_port = 0,
    .cache_size_bytes = 67108864,
    .max_object_bytes = 1048576,
    .stats_path = "/_stats",
    .remap_rules_file = "$work/remap.zon",
    .disk = .{ .paths = .{$list }, .state = "$work/disk.state", .max_streamed_bytes = $size, .rewrite_window_pct = 0, ${queue_bytes:+.queue_bytes = $queue_bytes, }${stream_wait:+.stream_wait_ms = $stream_wait, }.checkpoint_interval_s = $checkpoint_s },
}
ZON
    rm -f "$work/disk.state"
    local set_id=""
    for d in "${used[@]}"; do
        if [ -z "$set_id" ]; then
            "$burrow" -format-disk "$d" -force > "$work/fmt.out" 2>&1 || { cat "$work/fmt.out" >&2; exit 1; }
            set_id=$(grep -o 'set [0-9a-f]\{32\}' "$work/fmt.out" | head -1 | cut -d' ' -f2)
            [ -n "$set_id" ] || { cat "$work/fmt.out" >&2; exit 1; }
        else
            "$burrow" -format-disk "$d" -force -set "$set_id" > "$work/fmt.out" 2>&1 || { cat "$work/fmt.out" >&2; exit 1; }
        fi
    done
}

start() {
    taskset -c "$proxy_cpus" "$burrow" -cfg "$work/burrow.zon" > "$work/burrow.log" 2>&1 &
    burrow_pid=$!
    local i=0
    until curl -s -o /dev/null "http://127.0.0.1:$pport/_stats"; do
        i=$((i + 1)); [ "$i" -lt 200 ] || { cat "$work/burrow.log" >&2; exit 1; }
        sleep 0.05
    done
    # The disk tier opens after the listener: wait for it.
    i=0
    until curl -s "http://127.0.0.1:$pport/_stats" | python3 -I -c 'import json,sys; sys.exit(0 if json.load(sys.stdin)["caches"][0]["disk"] else 1)' 2>/dev/null; do
        i=$((i + 1)); [ "$i" -lt 200 ] || { cat "$work/burrow.log" >&2; exit 1; }
        sleep 0.05
    done
}
stop() { kill -TERM "$burrow_pid"; wait "$burrow_pid" 2>/dev/null || true; burrow_pid=""; }
stats() { curl -s "http://127.0.0.1:$pport/_stats" > "$work/stats.json"; }
disk() { # FIELD...: of the last stats(), the disk tier's, summed over stores
    python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1]))["caches"][0]["disk"]; print(" ".join(str(d[k]) for k in sys.argv[2:]))' "$work/stats.json" "$@"
}
per_store() { # FIELD: each store's, by path
    python3 -I -c 'import json, sys; c = json.load(open(sys.argv[1]))["caches"][0]; print(" ".join("%s:%s" % (s["path"].rsplit("/", 1)[-1], s["stats"][sys.argv[2]]) for s in c["disk_stores"]))' "$work/stats.json" "$1"
}
ticks() { awk '{ print $14 + $15 }' "/proc/$burrow_pid/stat"; }
cold() { # fails unless the devices' cache was dropped (Buffers under 1 GiB after)
    local before after
    read -r before after <<< "$(taskset -c "$client_cpus" python3 -I "$here/drop-cache.py" "${used[@]}")"
    [ "$after" -lt 1024 ] || fail "the page cache was not dropped (Buffers $before -> $after MiB)"
}
url() { echo "http://127.0.0.1:$pport/obj/$size/$1"; }
fail() { echo "GATE: $*" >&2; exit 1; }

peak_line() { # CASE: the most queued, against what streams may take (half)
    [ -s "$work/queue.log" ] || return 0
    echo "$1: peak queued $(( $(sort -k2 -n "$work/queue.log" | tail -1 | cut -d' ' -f2) >> 20 )) MiB, streams may take $(( ${queue_bytes:-268435456} >> 21 ))" >> "$work/fill.log"
}

fill() { # CASE
    configure "$1"
    start
    # --sample: the queue for the stores, every 10 ms while it fills, by
    # one process on the clients' CPUs (queue.log; the peak in fill.log).
    local sampler=""
    rm -f "$work/queue.log"
    if [ "$sample" = 1 ]; then
        taskset -c "$client_cpus" python3 -I - "$pport" "$work/queue.log" <<'PY' &
import json, sys, time, urllib.request
url = "http://127.0.0.1:%s/_stats" % sys.argv[1]
with open(sys.argv[2], "w") as out:
    while True:
        try: q = json.load(urllib.request.urlopen(url))["caches"][0]["disk"]["queued_bytes"]
        except Exception: break
        out.write("%.4f %d\n" % (time.time(), q)); out.flush()
        time.sleep(0.01)
PY
        sampler=$!
    fi
    local t f0
    f0=$(date +%s.%N)
    for i in $(seq 1 "$objects"); do
        if [ "$fill_client" = paced ]; then
            t=$(taskset -c "$client_cpus" python3 -I "$here/paced-get.py" "$pport" "/obj/$size/$i" "$(numfmt --from=iec "$fill_rate")" | cut -d' ' -f2)
        else
            t=$(taskset -c "$client_cpus" curl -sf --limit-rate "$fill_rate" -o /dev/null -w '%{time_total}' "$(url "$i")")
        fi
        echo "$1 object $i: client $t s" >> "$work/fill.log"
    done
    local i=0
    while :; do
        stats
        if [ "$1" = whole ]; then
            read -r done lost <<< "$(disk streams_written streams_abandoned)"
            want=$objects
        else
            read -r done lost <<< "$(disk blocks_written blocks_lost)"
            heads=$(disk heads_written)
            [ "$heads" -eq "$objects" ] || done=0
            want=$((objects * blocks))
        fi
        [ "$lost" -eq 0 ] || { [ -z "$sampler" ] || kill "$sampler" 2>/dev/null; peak_line "$1"; fail "$1: $lost lost in the fill"; }
        [ "$done" -lt "$want" ] || break
        i=$((i + 1)); [ "$i" -lt 600 ] || fail "$1: $done of $want written after 60 s"
        sleep 0.1
    done
    [ -z "$sampler" ] || { kill "$sampler" 2>/dev/null; wait "$sampler" 2>/dev/null || true; }
    python3 -I -c "import time; s = time.time() - $f0; print('$1: all written in %.2f s, %.0f MB/s' % (s, $objects * $size / s / 1e6))" >> "$work/fill.log"
    peak_line "$1"
    read -r entries dropped <<< "$(disk objects dropped)"
    [ "$dropped" -eq 0 ] || fail "$1: $dropped dropped in the fill"
    stop
}

seq_read() { # TAG: one client, each object whole; prints MB/s and CPU s/GiB
    local t0 c0 bytes=0 secs=0 b s
    c0=$(ticks)
    for i in $(seq 1 "$objects"); do
        read -r b s <<< "$(taskset -c "$client_cpus" curl -sf -o /dev/null -w '%{size_download} %{time_total}' "$(url "$i")")"
        [ "$b" -eq "$size" ] || fail "$1: object $i: $b bytes"
        bytes=$((bytes + b)); secs=$(python3 -I -c "print($secs + $s)")
    done
    python3 -I -c "print('%.0f %.3f' % ($bytes / $secs / 1e6, ($(ticks) - $c0) / 100 / ($bytes / 2**30)))"
}

conc_read() { # all objects at once; prints MB/s in all
    local t0 t1 pids=()
    t0=$(date +%s.%N)
    for i in $(seq 1 "$objects"); do
        taskset -c "$client_cpus" curl -sf -o /dev/null "$(url "$i")" & pids+=($!)
    done
    for p in "${pids[@]}"; do wait "$p" || fail "conc: a client failed"; done
    t1=$(date +%s.%N)
    python3 -I -c "print('%.0f' % ($objects * $size / ($t1 - $t0) / 1e6))"
}

ranges() { # prints p50 p99 (ms)
    local paths="" out
    for i in $(seq 1 "$objects"); do paths="$paths${paths:+,}/obj/$size/$i"; done
    out=$(taskset -c "$client_cpus" python3 -I "$here/bench-ranges.py" "$pport" "$paths" "$size" 262144 400 8 1)
    read -r n _ p50 p99 _ wrong <<< "$out"
    [ "$wrong" -eq 0 ] || fail "ranges: $wrong wrong answers"
    echo "$p50 $p99"
}

measure() { # CASE ROUND
    start
    stats
    local o0 r0 m0 w0
    o0=$(origin_count)
    read -r r0 m0 w0 <<< "$(disk runs_fetched blocks_missing rewrites)"
    cold; local s; s=$(seq_read seq)
    cold; local c; c=$(conc_read)
    local w; w=$(seq_read warm)
    cold; local r; r=$(ranges)
    local rw; rw=$(ranges)
    stats
    read -r r1 m1 w1 <<< "$(disk runs_fetched blocks_missing rewrites)"
    [ "$(origin_count)" = "$o0" ] || fail "$1: the origin was asked while measuring"
    [ "$r1" = "$r0" ] && [ "$m1" = "$m0" ] || fail "$1: blocks missing while measuring ($m0 -> $m1, runs $r0 -> $r1)"
    [ "$w1" = "$w0" ] || fail "$1: rewrites while measuring"
    local spread="-"
    [ "$1" = whole ] || spread=$(per_store block_reads | tr ' ' ',')
    echo "$1 $2 ${s% *} ${s#* } $c ${w% *} ${w#* } $r $entries $spread $rw" | tee -a "$work/results"
    stop
}

: > "$work/results"
say "work $work; proxy CPUs $proxy_cpus, origin $origin_cpus, clients $client_cpus; $objects objects of $size bytes ($blocks blocks); cases ${cases[*]}"
for round in $(seq 1 "$rounds"); do
    for c in "${cases[@]}"; do
        say "round $round: $c: fill"
        fill "$c"
        say "round $round: $c: measure"
        measure "$c" "$round" > /dev/null
    done
done

echo
echo "case    seq MB/s  CPU s/GiB (min-max)    conc MB/s  warm MB/s  warm CPU s/GiB  ranges cold p50/p99  warm p50/p99  entries  block reads (last round)"
python3 -I - "$work/results" "${cases[@]}" <<'PY'
import statistics, sys
rows = [l.split() for l in open(sys.argv[1]) if l.strip()]
for c in sys.argv[2:]:
    mine = [r for r in rows if r[0] == c]
    med = lambda k: statistics.median(float(r[k]) for r in mine)
    lo = min(float(r[3]) for r in mine)
    hi = max(float(r[3]) for r in mine)
    print("%-7s %9.0f %6.3f (%.3f-%.3f) %10.0f %10.0f %15.3f %9.2f / %5.2f %7.2f / %5.2f %8d  %s" % (c, med(2), med(3), lo, hi, med(4), med(5), med(6), med(7), med(8), med(11), med(12), int(med(9)), mine[-1][10]))
print("(medians of %d rounds; loop devices on one NVMe)" % len([r for r in rows if r[0] == sys.argv[2]]))
PY
