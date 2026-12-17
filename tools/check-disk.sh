#!/bin/sh
# End-to-end check of burrow's disk tier (docs/disk.md): objects stored
# through burrow come back from disk, byte for byte and without the
# origin, after burrow is killed (SIGKILL) and after a clean stop; an
# invalidation reaches the origin, and still does after a SIGKILL (its
# tombstone replayed); a stale object from disk is revalidated with a
# 304, written as an update, and read back after a restart; a store is
# opened only for the cache its label names; the newest checkpoint (the
# index's table, docs/index-size.md, step 5C) damaged, the older one is
# taken and replayed from; an object too large for memory is streamed to
# disk (docs/index-size.md, step 7B). Negative controls: restarted on an empty store,
# the same check fails; both checkpoints damaged, the store starts over.
#
# BURROW_TEST_DEVICE=/dev/X puts the main store on that block device (its
# first MiB zeroed and the store formatted over it, so all on it is lost).
#
# usage: tools/check-disk.sh   (after `zig build`; needs python3 and curl)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow="$here/../zig-out/bin/burrow"
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
store=${BURROW_TEST_DEVICE:-$T/store}
origin_pid=
burrow_pid=
cleanup() {
    if [ -n "$burrow_pid" ]; then kill -9 "$burrow_pid" 2>/dev/null || true; fi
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
    cat > "$T/burrow.zon" <<ZON
.{
    .port = $bport,
    .https_port = 0,
    .management_port = 0,
    .cache_size_bytes = 2097152,
    .max_object_bytes = 1048576,
    .stats_path = "/_stats",
    .remap_rules_file = "$T/remap.zon",
    .disk = .{ .path = "$1", .checkpoint_interval_s = ${2:-1}$name_field, .max_streamed_bytes = ${streamed:-0} },
}
ZON
}

start() {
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
    curl -s "http://127.0.0.1:$bport/_stats" | python3 -c '
import json, sys
s = json.load(sys.stdin)
d = [c for c in s["caches"] if c["name"] == ""][0]["disk"]
k = sys.argv[1]
print(s["requests"][k[9:]] if k.startswith("requests.") else d[k])' "$1"
}

origin_gets() {
    grep -c '^GET /o/' "$T/origin.log" || true
}

stop() {
    kill -TERM "$burrow_pid"
    wait "$burrow_pid" 2>/dev/null || true
    burrow_pid=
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
if "$burrow" -cfg "$T/burrow.zon" > "$T/err" 2>&1; then
    echo "FAIL: a store labelled for another cache was opened" >&2; exit 1
fi
grep -q "the store is for cache 'media', the config's .disk.name is ''" "$T/err" || { cat "$T/err" >&2; echo "FAIL: wrong refusal" >&2; exit 1; }
echo "ok: a store labelled for another cache is refused"
# Without .disk.name, the label picks the cache.
write_config "$T/media"
start
grep -q "disk '$T/media' (cache 'media', set $set_id)" "$T/burrow.out" || { cat "$T/burrow.out" >&2; echo "FAIL: the label did not pick the cache" >&2; exit 1; }
curl -s "http://127.0.0.1:$bport/_stats" | python3 -c 'import json,sys; s=json.load(sys.stdin); assert [c for c in s["caches"] if c["name"] == "media"][0]["disk"] is not None' || { echo "FAIL: no disk behind cache media" >&2; exit 1; }
stop
echo "ok: without .disk.name, the store's label picks the cache"

write_config "$store"
start
grep -q "(cache '', set [0-9a-f]\{32\})" "$T/burrow.out" || { cat "$T/burrow.out" >&2; echo "FAIL: label not reported" >&2; exit 1; }
fetch_all
[ "$(origin_gets)" -eq $n ] || { echo "FAIL: expected $n origin fetches" >&2; exit 1; }
i=0
until [ "$(stat written)" -ge $n ]; do
    i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: not all written" >&2; exit 1; }
    sleep 0.1
done
if "$burrow" -format-disk "$store" 64M -force 2> "$T/err"; then
    echo "FAIL: formatting a store in use was not refused" >&2; exit 1
fi
grep -q 'in use' "$T/err"

# Killed: what was written since the last checkpoint is replayed.
kill -9 "$burrow_pid"
wait "$burrow_pid" 2>/dev/null || true
burrow_pid=
start
grep 'disk' "$T/burrow.out"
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
kill -9 "$burrow_pid"
wait "$burrow_pid" 2>/dev/null || true
burrow_pid=
write_config "$store"
start
before=$(origin_gets)
curl -sf -o /dev/null "http://127.0.0.1:$bport/o/6"
[ "$(origin_gets)" -eq $((before + 1)) ] || { echo "FAIL: /o/6 came back from disk after a SIGKILL" >&2; exit 1; }
echo "ok: an invalidation outlasts a SIGKILL"

# A clean stop: checkpointed, nothing to replay.
kill -TERM "$burrow_pid"
wait "$burrow_pid" 2>/dev/null || true
burrow_pid=
start
grep -q 'replayed, stopped' "$T/burrow.out"
before=$(origin_gets)
fetch_all
[ "$(origin_gets)" -eq "$before" ] || { echo "FAIL: after a clean stop, the origin was asked again" >&2; exit 1; }
echo "ok: after a clean stop, $n objects from disk"

[ "$(stat table_refused)" -eq 0 ] || { echo "FAIL: the table refused an entry" >&2; exit 1; }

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

# A checkpoint is the table (docs/index-size.md, step 5C), a CRC to each
# block of it. The newest one's first block of table damaged: the open
# takes the older one, and replays from its head to every object. With
# interval 0 the two newest are the open's and the stop's, one record
# (/o/$((n + 1))) between them.
write_config "$store" 0
start
curl -sf -o /dev/null "http://127.0.0.1:$bport/o/$((n + 1))"
wait_written 1
stop
u64_at() { # the little-endian u64 at byte $1 of the store
    od -An -tu8 -j "$1" -N8 "$store" | tr -d ' '
}
damage_table() { # a checkpoint area's first block of table, overwritten
    head -c 4096 /dev/urandom | dd of="$store" bs=4096 seek=$(($1 / 4096 + 1)) conv=notrunc status=none
}
ckpt_a=$(u64_at 56)
ckpt_b=$(u64_at 64)
newest=$ckpt_a
older=$ckpt_b
if [ "$(u64_at $((ckpt_a + 24)))" -lt "$(u64_at $((ckpt_b + 24)))" ]; then newest=$ckpt_b; older=$ckpt_a; fi
older_gen=$(u64_at $((older + 24)))
damage_table "$newest"
start
grep -q "checkpoint $older_gen, [1-9][0-9]* record(s) replayed" "$T/burrow.out" || { cat "$T/burrow.out" >&2; echo "FAIL: the damaged checkpoint was not passed over for generation $older_gen" >&2; exit 1; }
before=$(origin_gets)
fetch_all
[ "$(origin_gets)" -eq "$before" ] || { echo "FAIL: after the newest checkpoint was damaged, the origin was asked again" >&2; exit 1; }
stop
echo "ok: the newest checkpoint damaged, generation $older_gen and replay: $n objects from disk"

# Negative control: both damaged, the store starts over, empty.
ckpt_a=$(u64_at 56)
ckpt_b=$(u64_at 64)
damage_table "$ckpt_a"
damage_table "$ckpt_b"
start
grep -q "checkpoint 0, 0 record(s) replayed, stopped: no_checkpoint" "$T/burrow.out" || { cat "$T/burrow.out" >&2; echo "FAIL: control: with both checkpoints damaged, the store did not start over" >&2; exit 1; }
before=$(origin_gets)
fetch_all
[ "$(origin_gets)" -eq $((before + n)) ] || { echo "FAIL: control: a store started over served objects" >&2; exit 1; }
stop
echo "ok: control: both checkpoints damaged, the store starts over and all $n come from the origin"

# Too large for memory (docs/index-size.md, step 7B): written to disk as it
# arrives, in fragments, and found there after a restart (a miss still,
# counted, until step 7C serves such objects). Control: streams off
# (max_streamed_bytes 0), nothing is streamed or found.
large_check() { # max_streamed_bytes, expected streams written
    streamed=$1
    "$burrow" -format-disk "$T/large-$1" 64M -avg-object 16K > /dev/null
    write_config "$T/large-$1"
    start
    curl -sf -o "$T/got" "http://127.0.0.1:$bport/l/1"
    python3 "$here/disk-origin.py" large 1 > "$T/want"
    cmp -s "$T/got" "$T/want" || { echo "FAIL: /l/1 differs from the origin's" >&2; exit 1; }
    i=0
    until [ "$2" -le "$(stat streams_written)" ] && [ "$2" -le "$(stat streams)" ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: /l/1 was not streamed to disk" >&2; exit 1; }
        sleep 0.1
    done
    sleep 0.3
    [ "$(stat streams)" -eq "$2" ] || { echo "FAIL: $(stat streams) stream(s) begun, not $2" >&2; exit 1; }
    [ "$(stat objects)" -eq "$2" ] || { echo "FAIL: $(stat objects) object(s) on disk, not $2" >&2; exit 1; }
    stop
    start
    curl -sf -o "$T/got" "http://127.0.0.1:$bport/l/1"
    cmp -s "$T/got" "$T/want" || { echo "FAIL: /l/1 differs from the origin's after a restart" >&2; exit 1; }
    [ "$(stat fragmented_misses)" -eq "$2" ] || { echo "FAIL: after a restart, $(stat fragmented_misses) lookup(s) found /l/1 in fragments, not $2" >&2; exit 1; }
    stop
    streamed=0
}
large_check 8388608 1
echo "ok: an object too large for memory is streamed to disk, and found there after a restart"
large_check 0 0
echo "ok: control: streams off, nothing streamed or found"

# A stream begun by a revalidation is not canceled by dropping what it
# supersedes (dropped before it began); a fill that fails mid-body leaves
# no object, its stream abandoned; one with Vary is kept as a variant
# (its record and itself: two objects). Control: the superseded copy
# dropped after the stream began as well (BURROW_TEST_STREAM_DROP_AFTER):
# it is canceled, and nothing written.
reval_check() { # expected streams written; env for burrow
    streamed=8388608
    "$burrow" -format-disk "$T/reval-$1" 64M -avg-object 16K > /dev/null
    write_config "$T/reval-$1"
    if [ "$1" -eq 0 ]; then
        BURROW_TEST_STREAM_DROP_AFTER=1 start
    else
        start
    fi
    curl -sf -o /dev/null "http://127.0.0.1:$bport/g/2"
    sleep 1.5
    curl -sf -o "$T/got" "http://127.0.0.1:$bport/g/2"
    python3 "$here/disk-origin.py" large 2 > "$T/want"
    cmp -s "$T/got" "$T/want" || { echo "FAIL: /g/2 after its revalidation differs from the origin's" >&2; exit 1; }
    sleep 0.5
    [ "$(stat streams)" -eq 1 ] || { echo "FAIL: $(stat streams) stream(s) begun by the revalidation, not 1" >&2; exit 1; }
    [ "$(stat streams_written)" -eq "$1" ] || { echo "FAIL: $(stat streams_written) stream(s) written after the revalidation, not $1" >&2; exit 1; }
    stop
    streamed=0
}
reval_check 1
echo "ok: a revalidation that brings a large response streams it to disk"
reval_check 0
echo "ok: control: dropping the superseded copy after the stream began cancels it"

streamed=8388608
"$burrow" -format-disk "$T/cut" 64M -avg-object 16K > /dev/null
write_config "$T/cut"
start
curl -s -o /dev/null "http://127.0.0.1:$bport/x/3" || true
i=0
until [ 1 -le "$(stat streams_abandoned)" ]; do
    i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: a fill cut short did not abandon its stream" >&2; exit 1; }
    sleep 0.1
done
[ "$(stat streams_written)" -eq 0 ] && [ "$(stat objects)" -eq 0 ] || { echo "FAIL: a fill cut short left $(stat objects) object(s) on disk" >&2; exit 1; }
echo "ok: a fill that fails mid-body abandons its stream, and leaves nothing on disk (control: /l/1 above, written)"
curl -sf -o "$T/got" -H 'Accept-Encoding: gzip' "http://127.0.0.1:$bport/v/4"
python3 "$here/disk-origin.py" large 4 > "$T/want"
cmp -s "$T/got" "$T/want" || { echo "FAIL: /v/4 differs from the origin's" >&2; exit 1; }
i=0
until [ 1 -le "$(stat streams_written)" ]; do
    i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: /v/4 was not streamed" >&2; exit 1; }
    sleep 0.1
done
sleep 0.3
[ "$(stat objects)" -eq 2 ] || { echo "FAIL: /v/4 left $(stat objects) object(s) on disk, not its record and itself" >&2; exit 1; }
stop
start
curl -sf -o /dev/null -H 'Accept-Encoding: gzip' "http://127.0.0.1:$bport/v/4"
[ "$(stat fragmented_misses)" -eq 1 ] || { echo "FAIL: after a restart, /v/4's variant was not found in fragments" >&2; exit 1; }
stop
streamed=0
echo "ok: a streamed response with Vary is kept as a variant, found after a restart"

# Negative control: on an empty store the origin is asked for every one.
write_config "$T/empty"
start
before=$(origin_gets)
fetch_all
[ "$(origin_gets)" -eq $((before + n)) ] || { echo "FAIL: control: an empty store served objects" >&2; exit 1; }
echo "ok: control: on an empty store, all $n from the origin"
stop
echo "check-disk: all passed"
