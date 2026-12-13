#!/bin/sh
# End-to-end check of burrow's disk tier (docs/disk.md): objects stored
# through burrow come back from disk, byte for byte and without the
# origin, after burrow is killed (SIGKILL) and after a clean stop; an
# invalidation reaches the origin, and still does after a SIGKILL (its
# tombstone replayed); a stale object from disk is revalidated with a
# 304, written as an update, and read back after a restart; a store is
# opened only for the cache its label names. Negative control:
# restarted on an empty store, the same check fails.
#
# With --remote, the stores are a cache process's (`burrow cache`,
# docs/shared-cache.md) that burrow reaches on a socket: the same checks,
# a SIGKILL killing both, and two of its own: burrow killed alone finds
# everything still there; the cache process killed alone, burrow answers
# from the origin, waits on nothing, and is back on disk when it returns;
# stalled, it holds nothing up; stopped under load, no request fails; and
# two burrows on it, on ports of their own, a POST through one takes the
# object out of the other's memory.
#
# BURROW_TEST_DEVICE=/dev/X puts the main store on that block device (its
# first MiB zeroed and the store formatted over it, so all on it is lost).
#
# usage: tools/check-disk.sh [--remote]   (after `zig build`; needs python3 and curl)
set -eu
remote=0
[ "${1:-}" = --remote ] && remote=1

here=$(cd "$(dirname "$0")" && pwd)
burrow="$here/../zig-out/bin/burrow"
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
store=${BURROW_TEST_DEVICE:-$T/store}
origin_pid=
burrow_pid=
burrow2_pid=
cache_pid=
cleanup() {
    if [ -n "$burrow_pid" ]; then kill -9 "$burrow_pid" 2>/dev/null || true; fi
    if [ -n "$burrow2_pid" ]; then kill -9 "$burrow2_pid" 2>/dev/null || true; fi
    if [ -n "$cache_pid" ]; then kill -9 "$cache_pid" 2>/dev/null || true; fi
    if [ -n "$origin_pid" ]; then kill "$origin_pid" 2>/dev/null || true; fi
    rm -rf "${T:?}"
}
trap cleanup EXIT INT TERM

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}
oport=$(free_port)
bport=$(free_port)
n=40

: > "$T/origin.log"
python3 "$here/disk-origin.py" serve "$oport" "$T/origin.log" &
origin_pid=$!

cat > "$T/remap.zon" <<ZON
.{
    .retry_num = 0,
    .retry_codes = .{},
    .timeout_ms = 5000,
    .parent_selection = .round_robin,
    .stats = .{ .allow = .{"127.0.0.1/32"} },
    .rules = .{
        .{ .name = "t", .from = "http://127.0.0.1:$bport", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
ZON
write_config() { # store [checkpoint interval] [disk name]
    name_field=
    if [ $# -ge 3 ]; then name_field=", .name = \"$3\""; fi
    if [ $remote = 1 ]; then name_field="$name_field, .socket = \"$T/cache.sock\""; fi
    cat > "$T/burrow.zon" <<ZON
.{
    .port = $bport,
    .https_port = 0,
    .management_port = 0,
    .cache_size_bytes = 2097152,
    .max_object_bytes = 1048576,
    .stats_path = "/_stats",
    .remap_rules_file = "$T/remap.zon",
    .disk = .{ .path = "$1", .checkpoint_interval_s = ${2:-1}$name_field },
}
ZON
}

start_cache() {
    "$burrow" cache -cfg "$T/burrow.zon" > "$T/cache.out" 2>&1 &
    cache_pid=$!
    i=0
    until grep -q 'serving cache' "$T/cache.out"; do
        i=$((i + 1))
        if [ $i -gt 100 ] || ! kill -0 "$cache_pid" 2>/dev/null; then cat "$T/cache.out" >&2; echo "the cache process did not start" >&2; exit 1; fi
        sleep 0.1
    done
}

stop_cache() {
    kill -TERM "$cache_pid"
    wait "$cache_pid" 2>/dev/null || true
    cache_pid=
}

# What burrow logs about the stores (the cache process's log, with --remote).
disk_log() {
    if [ $remote = 1 ]; then cat "$T/cache.out"; else cat "$T/burrow.out"; fi
}

# A crash: burrow, and the cache process, killed (SIGKILL).
crash() {
    kill -9 "$burrow_pid"
    wait "$burrow_pid" 2>/dev/null || true
    burrow_pid=
    if [ $remote = 1 ]; then
        kill -9 "$cache_pid"
        wait "$cache_pid" 2>/dev/null || true
        cache_pid=
    fi
}

start() {
    if [ $remote = 1 ] && [ -z "$cache_pid" ]; then start_cache; fi
    "$burrow" -cfg "$T/burrow.zon" > "$T/burrow.out" 2>&1 &
    burrow_pid=$!
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$bport/_stats"; do
        i=$((i + 1))
        if [ $i -gt 100 ]; then cat "$T/burrow.out" >&2; echo "burrow did not start" >&2; exit 1; fi
        sleep 0.1
    done
}

stat() { # a field of the default cache's disk stats, or of requests
    stat_at "$bport" "$1"
}

stat_at() { # port field: as stat, of the burrow on port
    curl -s "http://127.0.0.1:$1/_stats" | python3 -c '
import json, sys
s = json.load(sys.stdin)
d = [c for c in s["caches"] if c["name"] == ""][0]["disk"]
k = sys.argv[1]
print(s["requests"][k[9:]] if k.startswith("requests.") else d[k])' "$2"
}

origin_gets() {
    grep -c '^GET /o/' "$T/origin.log" || true
}

stop() {
    kill -TERM "$burrow_pid"
    wait "$burrow_pid" 2>/dev/null || true
    burrow_pid=
    if [ $remote = 1 ]; then stop_cache; fi
}

wait_written() { # count
    i=0
    until [ "$(stat written)" -ge "$1" ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: not written" >&2; exit 1; }
        sleep 0.1
    done
}

fetch_stale() {
    curl -sf -o "$T/got" "http://127.0.0.1:$bport/s/1"
    python3 "$here/disk-origin.py" body 1001 > "$T/want"
    cmp -s "$T/got" "$T/want" || { echo "FAIL: /s/1 differs from the origin's" >&2; exit 1; }
}

# Objects FROM to TO through burrow, compared with the origin's bodies.
fetch_range() {
    k=$1
    while [ $k -le $2 ]; do
        curl -sf -o "$T/got" "http://127.0.0.1:$bport/o/$k"
        python3 "$here/disk-origin.py" body $k > "$T/want"
        cmp -s "$T/got" "$T/want" || { echo "FAIL: /o/$k differs from the origin's" >&2; exit 1; }
        k=$((k + 1))
    done
}

# Objects FROM to TO fetched on 4 connections at once, bodies discarded.
fill_range() {
    for j in 0 1 2 3; do
        ( k=$(($1 + j)); while [ $k -le $2 ]; do curl -s -o /dev/null "http://127.0.0.1:$bport/o/$k" || true; k=$((k + 4)); done ) &
    done
}

# Every object through burrow, compared with the origin's body.
fetch_all() {
    k=1
    while [ $k -le $n ]; do
        curl -sf -o "$T/got" "http://127.0.0.1:$bport/o/$k"
        python3 "$here/disk-origin.py" body $k > "$T/want"
        cmp -s "$T/got" "$T/want" || { echo "FAIL: /o/$k differs from the origin's" >&2; exit 1; }
        k=$((k + 1))
    done
}

if [ -n "${BURROW_TEST_DEVICE:-}" ]; then
    [ -b "$store" ] || { echo "BURROW_TEST_DEVICE=$store is not a block device" >&2; exit 1; }
    dd if=/dev/zero of="$store" bs=1M count=1 conv=notrunc status=none
    echo "check-disk: the store on block device $store"
fi
"$burrow" -format-disk "$store" 64M -avg-object 16K
"$burrow" -format-disk "$T/empty" 64M -avg-object 16K
if "$burrow" -format-disk "$store" 64M 2> "$T/err"; then
    echo "FAIL: formatting a store again was not refused" >&2; exit 1
fi

# Labels: a store for another cache is refused, naming both.
"$burrow" -format-disk "$T/media" 64M -avg-object 16K -cache media > "$T/fmt.out" 2>&1
set_id=$(sed -n "s/.*cache 'media', set \([0-9a-f]*\).*/\1/p" "$T/fmt.out")
[ ${#set_id} -eq 32 ] || { echo "FAIL: no set id printed: $(cat "$T/fmt.out")" >&2; exit 1; }
"$burrow" -format-disk "$T/media2" 64M -avg-object 16K -cache media -set "$set_id" > "$T/fmt2.out" 2>&1
grep -q "set $set_id" "$T/fmt2.out" || { echo "FAIL: -set not kept: $(cat "$T/fmt2.out")" >&2; exit 1; }
write_config "$T/media" 1 ""
if [ $remote = 1 ]; then refused_cmd="cache -cfg"; else refused_cmd="-cfg"; fi
# shellcheck disable=SC2086
if "$burrow" $refused_cmd "$T/burrow.zon" > "$T/err" 2>&1; then
    echo "FAIL: a store labelled for another cache was opened" >&2; exit 1
fi
grep -q "the store is for cache 'media', the config's .disk.name is ''" "$T/err" || { cat "$T/err" >&2; echo "FAIL: wrong refusal" >&2; exit 1; }
echo "ok: a store labelled for another cache is refused"
# Without .disk.name, the label picks the cache.
write_config "$T/media"
start
disk_log | grep -q "disk '$T/media' (cache 'media', set $set_id)" || { disk_log >&2; echo "FAIL: the label did not pick the cache" >&2; exit 1; }
curl -s "http://127.0.0.1:$bport/_stats" | python3 -c 'import json,sys; s=json.load(sys.stdin); assert [c for c in s["caches"] if c["name"] == "media"][0]["disk"] is not None' || { echo "FAIL: no disk behind cache media" >&2; exit 1; }
stop
echo "ok: without .disk.name, the store's label picks the cache"

write_config "$store"
start
disk_log | grep -q "(cache '', set [0-9a-f]\{32\})" || { disk_log >&2; echo "FAIL: label not reported" >&2; exit 1; }
fetch_all
[ "$(origin_gets)" -eq $n ] || { echo "FAIL: expected $n origin fetches" >&2; exit 1; }
i=0
until [ "$(stat written)" -ge $n ]; do
    i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: not all written" >&2; exit 1; }
    sleep 0.1
done
if [ $remote = 1 ]; then
    # Most of the objects are past 64 KiB: their bodies were written into
    # the store by burrow itself (`put`), none left half done.
    [ "$(stat reserved)" -gt 0 ] || { echo "FAIL: no body was written into the store by burrow" >&2; exit 1; }
    [ "$(stat open_bytes)" -eq 0 ] || { echo "FAIL: reservations left open" >&2; exit 1; }
    echo "ok: $(stat reserved) of $n bodies written into the store by burrow"
fi
if "$burrow" -format-disk "$store" 64M -force 2> "$T/err"; then
    echo "FAIL: formatting a store in use was not refused" >&2; exit 1
fi
grep -q 'in use' "$T/err"

# Killed: what was written since the last checkpoint is replayed.
crash
start
disk_log | grep 'disk'
fetch_all
[ "$(origin_gets)" -eq $n ] || { echo "FAIL: after SIGKILL, the origin was asked again" >&2; exit 1; }
[ "$(stat requests.disk_hit)" -eq $n ] || { echo "FAIL: expected $n disk hits" >&2; exit 1; }
[ "$(stat read_failures)" -eq 0 ]
echo "ok: after SIGKILL, $n objects from disk"

# An invalidation: the next GET goes to the origin.
curl -sf -o /dev/null -X POST --data x "http://127.0.0.1:$bport/o/5"
curl -sf -o /dev/null "http://127.0.0.1:$bport/o/5"
[ "$(origin_gets)" -eq $((n + 1)) ] || { echo "FAIL: /o/5 was served after a POST invalidated it" >&2; exit 1; }
echo "ok: a POST invalidates the disk copy"

# An invalidation outlasts a SIGKILL: no checkpoint after it (interval 0),
# so only its tombstone keeps /o/6 gone.
stop
write_config "$store" 0
start
curl -sf -o /dev/null -X POST --data x "http://127.0.0.1:$bport/o/6"
i=0
until [ "$(stat tombstones)" -ge 1 ]; do
    i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: no tombstone written" >&2; exit 1; }
    sleep 0.1
done
crash
write_config "$store"
start
before=$(origin_gets)
curl -sf -o /dev/null "http://127.0.0.1:$bport/o/6"
[ "$(origin_gets)" -eq $((before + 1)) ] || { echo "FAIL: /o/6 came back from disk after a SIGKILL" >&2; exit 1; }
echo "ok: an invalidation outlasts a SIGKILL"

# A clean stop: checkpointed, nothing to replay.
stop
start
disk_log | grep -q 'replayed (0 hole(s)), stopped'
before=$(origin_gets)
fetch_all
[ "$(origin_gets)" -eq "$before" ] || { echo "FAIL: after a clean stop, the origin was asked again" >&2; exit 1; }
echo "ok: after a clean stop, $n objects from disk"

# Stale on disk: revalidated (a 304), and the freshened copy written back
# (with only the Vary-named request fields) reads back after a restart.
fetch_stale
wait_written 1
stop
start
sleep 3
fetch_stale
[ "$(stat requests.disk_revalidated)" -eq 1 ] || { echo "FAIL: /s/1 was not revalidated from disk" >&2; exit 1; }
[ "$(grep -c '^GET /s/1 304$' "$T/origin.log")" -eq 1 ] || { echo "FAIL: expected one 304 for /s/1" >&2; exit 1; }
wait_written 1
[ "$(stat updates)" -eq 1 ] || { echo "FAIL: the freshened /s/1 was not written as an update" >&2; exit 1; }
stop
start
sleep 3
fetch_stale
[ "$(stat requests.disk_revalidated)" -eq 1 ] || { echo "FAIL: the freshened /s/1 was not read back from disk" >&2; exit 1; }
[ "$(grep -c '^GET /s/1$' "$T/origin.log")" -eq 1 ] || { echo "FAIL: /s/1 was fetched whole again" >&2; exit 1; }
echo "ok: a stale object from disk is revalidated, and its freshened copy read back"
stop

if [ $remote = 1 ]; then
    # A .disk.socket naming something that is not a socket: refused, and
    # left as it was.
    printf 'keep me' > "$T/cache.sock"
    if "$burrow" cache -cfg "$T/burrow.zon" > "$T/err" 2>&1; then echo "FAIL: a file at .disk.socket was taken" >&2; exit 1; fi
    grep -q 'is not a socket' "$T/err" || { cat "$T/err" >&2; echo "FAIL: wrong refusal" >&2; exit 1; }
    [ "$(cat "$T/cache.sock")" = "keep me" ] || { echo "FAIL: the file at .disk.socket was changed" >&2; exit 1; }
    rm "$T/cache.sock"
    echo "ok: a file at .disk.socket is refused and left alone"

    # burrow killed alone: the cache process has every object still.
    start
    fetch_all
    crash_burrow_only=$burrow_pid
    kill -9 "$crash_burrow_only"; wait "$crash_burrow_only" 2>/dev/null || true; burrow_pid=
    start
    before=$(origin_gets)
    fetch_all
    [ "$(origin_gets)" -eq "$before" ] || { echo "FAIL: burrow killed alone: the origin was asked again" >&2; exit 1; }
    echo "ok: burrow killed alone: $n objects from the cache process"

    # The cache process killed alone: burrow answers from the origin and
    # waits on nothing. What it fetched meanwhile it kept in memory, so
    # the copies on disk may be older: they are dropped when the cache
    # process is back, as is /o/7, invalidated meanwhile. The rest are
    # on disk again.
    kill -9 "$cache_pid"; wait "$cache_pid" 2>/dev/null || true; cache_pid=
    before=$(origin_gets)
    t0=$(date +%s)
    for k in 1 2 3; do curl -sf -o /dev/null "http://127.0.0.1:$bport/o/$k"; done
    [ $(( $(date +%s) - t0 )) -le 5 ] || { echo "FAIL: requests waited on the cache process that is gone" >&2; exit 1; }
    [ "$(origin_gets)" -eq $((before + 3)) ] || { echo "FAIL: without the cache process, not from the origin" >&2; exit 1; }
    curl -sf -o /dev/null -X POST --data x "http://127.0.0.1:$bport/o/7"
    start_cache
    i=0
    until [ "$(stat objects)" -gt 0 ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: burrow did not reconnect" >&2; exit 1; }
        sleep 0.1
    done
    sleep 0.5
    before=$(origin_gets)
    curl -sf -o /dev/null "http://127.0.0.1:$bport/o/8"
    [ "$(origin_gets)" -eq "$before" ] || { echo "FAIL: back, /o/8 not from disk" >&2; exit 1; }
    curl -sf -o /dev/null "http://127.0.0.1:$bport/o/7"
    [ "$(origin_gets)" -eq $((before + 1)) ] || { echo "FAIL: /o/7, invalidated while the cache process was gone, came back from disk" >&2; exit 1; }
    # Fetched while it was gone, so dropped: burrow restarted alone (its
    # memory emptied), /o/2 is not on disk.
    kill -TERM "$burrow_pid"; wait "$burrow_pid" 2>/dev/null || true; burrow_pid=
    start
    curl -sf -o /dev/null "http://127.0.0.1:$bport/o/2"
    [ "$(origin_gets)" -eq $((before + 2)) ] || { echo "FAIL: /o/2, kept while the cache process was gone, still came from its older copy" >&2; exit 1; }
    echo "ok: the cache process killed alone: burrow from the origin, then on disk again; an invalidation meanwhile kept"

    # Stalled (SIGSTOP), not gone: each connection ends when a request on
    # it is not answered in 2 s; nothing waits longer, and an invalidation
    # meanwhile is kept for when it is back (SIGCONT).
    kill -STOP "$cache_pid"
    t0=$(date +%s)
    curl -sf -o /dev/null "http://127.0.0.1:$bport/o/10"
    curl -sf -o /dev/null -X POST --data x "http://127.0.0.1:$bport/o/11"
    curl -sf -o /dev/null "http://127.0.0.1:$bport/o/12"
    [ $(( $(date +%s) - t0 )) -le 8 ] || { echo "FAIL: requests waited on a stalled cache process" >&2; exit 1; }
    kill -CONT "$cache_pid"
    sleep 1
    i=0
    until [ "$(stat objects)" -gt 0 ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: burrow did not reconnect after SIGCONT" >&2; exit 1; }
        sleep 0.1
    done
    sleep 0.5
    kill -TERM "$burrow_pid"; wait "$burrow_pid" 2>/dev/null || true; burrow_pid=
    start
    before=$(origin_gets)
    curl -sf -o /dev/null "http://127.0.0.1:$bport/o/11"
    [ "$(origin_gets)" -eq $((before + 1)) ] || { echo "FAIL: /o/11, invalidated while the cache process was stalled, came back from disk" >&2; exit 1; }
    curl -sf -o /dev/null "http://127.0.0.1:$bport/o/20"
    [ "$(origin_gets)" -eq $((before + 1)) ] || { echo "FAIL: after SIGCONT, /o/20 not from disk" >&2; exit 1; }
    echo "ok: a stalled cache process: nothing waits; an invalidation meanwhile kept"

    # The cache process killed while burrow is stopped (SIGSTOP), so its
    # store files, and their lock, are still held: the new cache process
    # waits for the store instead of starting without it (as a store
    # failing to open would), and has its contents once burrow lets go.
    kill -STOP "$burrow_pid"
    kill -9 "$cache_pid"; wait "$cache_pid" 2>/dev/null || true; cache_pid=
    "$burrow" cache -cfg "$T/burrow.zon" > "$T/cache.out" 2>&1 &
    cache_pid=$!
    sleep 1
    grep -q 'in use' "$T/cache.out" || { cat "$T/cache.out" >&2; echo "FAIL: a store held by a stopped burrow was not waited for" >&2; exit 1; }
    ! grep -q 'serving cache' "$T/cache.out" || { echo "FAIL: the cache process served without the store held" >&2; exit 1; }
    # Stopped (SIGTERM) while it waits: it goes, and another waits again.
    kill -TERM "$cache_pid"
    i=0
    while kill -0 "$cache_pid" 2>/dev/null; do
        i=$((i + 1)); [ $i -lt 20 ] || { echo "FAIL: a cache process waiting for its store did not stop on SIGTERM" >&2; exit 1; }
        sleep 0.1
    done
    wait "$cache_pid" 2>/dev/null || true
    "$burrow" cache -cfg "$T/burrow.zon" > "$T/cache.out" 2>&1 &
    cache_pid=$!
    sleep 1
    grep -q 'in use' "$T/cache.out" || { cat "$T/cache.out" >&2; echo "FAIL: the next cache process did not wait for the store" >&2; exit 1; }
    kill -CONT "$burrow_pid"
    i=0
    until grep -q 'serving cache' "$T/cache.out"; do
        i=$((i + 1)); [ $i -lt 100 ] || { cat "$T/cache.out" >&2; echo "FAIL: the cache process did not start once burrow let go" >&2; exit 1; }
        sleep 0.1
    done
    ! grep -q 'started without it' "$T/cache.out" || { cat "$T/cache.out" >&2; echo "FAIL: the store was left out" >&2; exit 1; }
    i=0
    until [ "$(stat objects)" -gt 0 ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: burrow did not reconnect" >&2; exit 1; }
        sleep 0.1
    done
    sleep 0.5
    kill -TERM "$burrow_pid"; wait "$burrow_pid" 2>/dev/null || true; burrow_pid=
    start
    before=$(origin_gets)
    curl -sf -o /dev/null "http://127.0.0.1:$bport/o/20"
    [ "$(origin_gets)" -eq "$before" ] || { echo "FAIL: after waiting for the store, /o/20 not from disk" >&2; exit 1; }
    echo "ok: the cache process restarted under a stopped burrow waits for the store, and keeps it"

    # Killed (SIGKILL) mid-fill with reservations open (replay finds
    # holes), and then burrow alone mid-fill: every object read back
    # afterwards is the origin's, byte for byte, from memory, disk or the
    # origin, and again from disk alone once burrow restarts.
    # burrow stopped (SIGSTOP) mid-fill, the cache process going on with
    # what it had queued, then both killed. A reservation open then is a
    # hole at replay (rarely caught here: the unit tests make them).
    wait_fill() { while [ -n "$(jobs -p)" ]; do wait || true; done; }
    tries=1
    fill_range 1000 1199
    sleep 0.3
    kill -STOP "$burrow_pid"
    sleep 0.3
    kill -9 "$cache_pid"; wait "$cache_pid" 2>/dev/null || true; cache_pid=
    kill -9 "$burrow_pid"; wait "$burrow_pid" 2>/dev/null || true; burrow_pid=
    wait_fill
    start_cache
    holes=$(sed -n 's/.*replayed (\([0-9]*\) hole(s)).*/\1/p' "$T/cache.out" | head -1)
    holes=${holes:-0}
    start
    fill_range 300 499
    sleep 0.3
    kill -9 "$burrow_pid"; wait "$burrow_pid" 2>/dev/null || true; burrow_pid=
    wait_fill
    fetch_tried() { j=1; while [ $j -le $tries ]; do fetch_range $((1000 * j)) $((1000 * j + 199)); j=$((j + 1)); done; fetch_range 300 499; }
    start
    fetch_tried
    kill -TERM "$burrow_pid"; wait "$burrow_pid" 2>/dev/null || true; burrow_pid=
    start
    fetch_tried
    [ "$(stat open_bytes)" -eq 0 ] || { echo "FAIL: reservations left open" >&2; exit 1; }
    echo "ok: the cache process ($holes hole(s) replayed) and burrow killed mid-fill: every object read back whole"

    # Two burrows on one cache process, the second on a port of its own.
    # Its requests carry the first's Host, as when both bind the same
    # ports in a migration: the same cache keys. A POST through either
    # takes the object out of the other's memory, not only off the disk.
    b2port=$(free_port)
    sed "s/\.port = $bport,/.port = $b2port,/" "$T/burrow.zon" > "$T/burrow2.zon"
    "$burrow" -cfg "$T/burrow2.zon" > "$T/burrow2.out" 2>&1 &
    burrow2_pid=$!
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$b2port/_stats"; do
        i=$((i + 1)); [ $i -lt 100 ] || { cat "$T/burrow2.out" >&2; echo "FAIL: the second burrow did not start" >&2; exit 1; }
        sleep 0.1
    done
    sleep 0.5
    get1() { curl -sf -o /dev/null "http://127.0.0.1:$bport/o/$1"; }
    get2() { curl -sf -o /dev/null -H "Host: 127.0.0.1:$bport" "http://127.0.0.1:$b2port/o/$1"; }
    for k in 30 31 32; do get1 $k; get2 $k; get1 $k; get2 $k; done
    # From memory in both: neither the origin nor either disk asked. (Else
    # a POST's tombstone alone would send the next GET to the origin.)
    before=$(origin_gets)
    dh1=$(stat_at "$bport" requests.disk_hit); dh2=$(stat_at "$b2port" requests.disk_hit)
    for k in 30 31 32; do get1 $k; get2 $k; done
    [ "$(origin_gets)" -eq "$before" ] || { echo "FAIL: two burrows: /o/30-32 not cached in both" >&2; exit 1; }
    [ "$(stat_at "$bport" requests.disk_hit)" -eq "$dh1" ] && [ "$(stat_at "$b2port" requests.disk_hit)" -eq "$dh2" ] || { echo "FAIL: two burrows: /o/30-32 not in both memories" >&2; exit 1; }
    curl -sf -o /dev/null -X POST --data x -H "Host: 127.0.0.1:$bport" "http://127.0.0.1:$b2port/o/30"
    get1 30
    [ "$(origin_gets)" -eq $((before + 1)) ] || { echo "FAIL: two burrows: a POST through the second left /o/30 in the first's memory" >&2; exit 1; }
    curl -sf -o /dev/null -X POST --data x "http://127.0.0.1:$bport/o/31"
    get2 31
    [ "$(origin_gets)" -eq $((before + 2)) ] || { echo "FAIL: two burrows: a POST through the first left /o/31 in the second's memory" >&2; exit 1; }
    get1 32; get2 32
    [ "$(origin_gets)" -eq $((before + 2)) ] || { echo "FAIL: two burrows: /o/32, not invalidated, went to the origin" >&2; exit 1; }
    kill -TERM "$burrow2_pid"; wait "$burrow2_pid" 2>/dev/null || true; burrow2_pid=
    get1 33
    echo "ok: two burrows on one cache process: a POST through either takes the object out of the other's memory"

    # SIGTERM to the cache process under load: it stops within seconds, and
    # burrow's requests go on succeeding (from the origin).
    ( while :; do k=1; while [ $k -le $n ]; do curl -sf -o /dev/null "http://127.0.0.1:$bport/o/$k" || echo fail >> "$T/load.err"; k=$((k + 1)); done; done ) &
    load_pid=$!
    sleep 1
    t0=$(date +%s)
    stop_cache
    [ $(( $(date +%s) - t0 )) -le 5 ] || { echo "FAIL: the cache process took more than 5 s to stop under load" >&2; exit 1; }
    sleep 1
    kill "$load_pid"; wait "$load_pid" 2>/dev/null || true
    [ ! -s "$T/load.err" ] || { echo "FAIL: $(wc -l < "$T/load.err") request(s) failed while the cache process stopped" >&2; exit 1; }
    echo "ok: the cache process stops under load; burrow's requests go on"
    kill -TERM "$burrow_pid"; wait "$burrow_pid" 2>/dev/null || true; burrow_pid=
fi

# Negative control: on an empty store the origin is asked for every one.
write_config "$T/empty"
start
before=$(origin_gets)
fetch_all
[ "$(origin_gets)" -eq $((before + n)) ] || { echo "FAIL: control: an empty store served objects" >&2; exit 1; }
echo "ok: control: on an empty store, all $n from the origin"
stop
echo "check-disk: all passed"
