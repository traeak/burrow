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
# disk (docs/index-size.md, step 7B) and served from it a fragment at a
# time (step 7C): whole, in ranges, to HEAD, a conditional and h2, cut
# short where a fragment is damaged (a miss if it is the first one
# needed), and kept on disk through a 304.
# Negative controls: restarted on an empty store, the same check fails;
# both checkpoints damaged, the store starts over; and each 7B and 7C
# section's own.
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
    .cache_size_bytes = ${memory:-2097152},
    .max_object_bytes = ${largest:-1048576},
    .response_body_memory_bytes = ${held:-0},
    .stats_path = "/_stats",
    .remap_rules_file = "$T/remap.zon",
    .http2 = true,
    .disk = .{ .path = "$1", .checkpoint_interval_s = ${2:-1}$name_field, .max_streamed_bytes = ${streamed:-0}, .verify_bodies = ${verify:-true}, .rewrite_window_pct = ${rewrite:-25} },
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
    # It serves before its store is open, and says then what it found.
    until grep -q ': open after' "$T/burrow.out"; do
        i=$((i + 1))
        if [ 200 -lt $i ]; then cat "$T/burrow.out" >&2; echo "the store did not open" >&2; exit 1; fi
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

# An open after a clean stop writes a mark, not a checkpoint
# (docs/fast-restart.md, step 3). What is stored and invalidated after it,
# with no checkpoint (interval 0), outlasts a SIGKILL. Control: the mark
# not read, the replay stops short of both: the object stored is asked for
# again, and the one invalidated is served from disk.
after_mark() { # NEW-KEY INVALIDATED-KEY [control]
    stop
    write_config "$store" 0
    start
    grep -q '0 record(s) replayed.*replay [0-9]*, mark [0-9]*)' "$T/burrow.out" || { cat "$T/burrow.out" >&2; echo "FAIL: the open after a clean stop wrote no mark" >&2; exit 1; }
    curl -sf -o /dev/null "http://127.0.0.1:$bport/o/$1"
    curl -sf -o /dev/null -X POST --data x "http://127.0.0.1:$bport/o/$2"
    wait_written 1
    i=0
    until [ 1 -le "$(stat tombstones)" ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: no tombstone written" >&2; exit 1; }
        sleep 0.1
    done
    kill -9 "$burrow_pid"
    wait "$burrow_pid" 2>/dev/null || true
    burrow_pid=
    write_config "$store"
    if [ -n "${3:-}" ]; then export BURROW_TEST_IGNORE_MARK=1; fi
    start
    unset BURROW_TEST_IGNORE_MARK
    before=$(origin_gets)
    curl -sf -o "$T/got" "http://127.0.0.1:$bport/o/$1"
    new_gets=$(($(origin_gets) - before))
    python3 "$here/disk-origin.py" body "$1" > "$T/want"
    cmp -s "$T/got" "$T/want" || { echo "FAIL: /o/$1 differs from the origin's" >&2; exit 1; }
    before=$(origin_gets)
    curl -sf -o /dev/null "http://127.0.0.1:$bport/o/$2"
    gone_gets=$(($(origin_gets) - before))
}
after_mark $((n + 1)) 7
[ "$new_gets" -eq 0 ] || { echo "FAIL: an object stored after the open's mark was lost to a SIGKILL" >&2; exit 1; }
[ "$gone_gets" -eq 1 ] || { echo "FAIL: /o/7, invalidated after the open's mark, came back after a SIGKILL" >&2; exit 1; }
echo "ok: stored and invalidated after an open that wrote a mark, both outlast a SIGKILL"
after_mark $((n + 2)) 8 control
[ "$new_gets" -eq 1 ] && [ "$gone_gets" -eq 0 ] || { echo "FAIL: control: the mark not read, $new_gets and $gone_gets GETs, not 1 and 0: the check does not see it" >&2; exit 1; }
echo "ok: control: the mark not read, the object stored is lost and the one invalidated comes back"
# Not left in the store as it was invalidated.
curl -sf -o /dev/null -X POST --data x "http://127.0.0.1:$bport/o/8"
curl -sf -o /dev/null "http://127.0.0.1:$bport/o/8"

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
# interval 0 the two newest are the last two stops', one record
# (/o/$((n + 3))) between them, after the mark of the open between (which
# the older one is read with).
write_config "$store" 0
start
curl -sf -o /dev/null "http://127.0.0.1:$bport/o/$((n + 3))"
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
# arrives, in fragments, and served from there after a restart, a fragment
# at a time (step 7C), the origin not asked again: whole, a range across
# the first fragment's end, two ranges, HEAD, If-None-Match, and over h2.
# Control: streams off (max_streamed_bytes 0), nothing is streamed or
# found, and the origin is asked again.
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
    asked=$(grep -c '^GET /l/1$' "$T/origin.log")
    curl -sf -o "$T/got" "http://127.0.0.1:$bport/l/1"
    cmp -s "$T/got" "$T/want" || { echo "FAIL: /l/1 differs from the origin's after a restart" >&2; exit 1; }
    [ "$(stat fragmented_hits)" -eq "$2" ] || { echo "FAIL: after a restart, $(stat fragmented_hits) hit(s) on /l/1 in fragments, not $2" >&2; exit 1; }
    if [ "$2" -eq 0 ]; then
        [ "$(grep -c '^GET /l/1$' "$T/origin.log")" -eq $((asked + 1)) ] || { echo "FAIL: control: /l/1 was not fetched again" >&2; exit 1; }
        stop
        streamed=0
        return
    fi
    [ "$(stat requests.disk_hit)" -eq 1 ] || { echo "FAIL: /l/1 was not a disk hit" >&2; exit 1; }
    slice() { # from, to (exclusive): those bytes of $T/want
        python3 -c 'import sys; sys.stdout.buffer.write(open(sys.argv[1], "rb").read()[int(sys.argv[2]):int(sys.argv[3])])' "$T/want" "$1" "$2"
    }
    curl -sf -r 1048000-1049999 -o "$T/got" "http://127.0.0.1:$bport/l/1"
    slice 1048000 1050000 > "$T/want-r"
    cmp -s "$T/got" "$T/want-r" || { echo "FAIL: a range of /l/1 across its first fragment's end differs" >&2; exit 1; }
    curl -sf -r 0-9,2097150-2097159 -D "$T/hdr" -o "$T/got" "http://127.0.0.1:$bport/l/1"
    grep -qi '^content-type: multipart/byteranges' "$T/hdr" || { echo "FAIL: two ranges of /l/1 were not multipart" >&2; exit 1; }
    slice 0 10 > "$T/want-a"
    slice 2097150 2097160 > "$T/want-b"
    python3 -c 'import sys; g = open(sys.argv[1], "rb").read(); a = open(sys.argv[2], "rb").read(); b = open(sys.argv[3], "rb").read(); sys.exit(0 if a in g and b in g and g.index(a) < g.index(b) else 1)' "$T/got" "$T/want-a" "$T/want-b" || { echo "FAIL: two ranges of /l/1 differ" >&2; exit 1; }
    len=$(wc -c < "$T/want" | tr -d ' ')
    curl -sf -I "http://127.0.0.1:$bport/l/1" | tr -d '\r' | grep -qi "^content-length: $len$" || { echo "FAIL: HEAD /l/1 does not give its length" >&2; exit 1; }
    code=$(curl -s -o /dev/null -w '%{http_code}' -H 'If-None-Match: "l1"' "http://127.0.0.1:$bport/l/1")
    [ "$code" = 304 ] || { echo "FAIL: If-None-Match on /l/1 got $code, not 304" >&2; exit 1; }
    version=$(curl -sf --http2-prior-knowledge -o "$T/got" -w '%{http_version}' "http://127.0.0.1:$bport/l/1")
    [ "$version" = 2 ] && cmp -s "$T/got" "$T/want" || { echo "FAIL: /l/1 over h2 (version $version) differs" >&2; exit 1; }
    [ "$(grep -c '^GET /l/1$' "$T/origin.log")" -eq "$asked" ] || { echo "FAIL: the origin was asked for /l/1 again" >&2; exit 1; }
    [ "$(stat read_failures)" -eq 0 ] || { echo "FAIL: $(stat read_failures) read failure(s)" >&2; exit 1; }
    stop
    streamed=0
}
large_check 8388608 1
echo "ok: an object too large for memory is streamed to disk, and served from its fragments after a restart"
large_check 0 0
echo "ok: control: streams off, nothing streamed or found"

# A fragment damaged on disk (step 7C): the first fragment (1 MiB) is sent,
# then the response is cut short: the connection closed (curl: 18) in
# HTTP/1.1, the stream reset (curl: 92) in h2. Control: bodies not checked
# (verify_bodies false), each is sent whole, the damaged byte with it.
damage_check() { # verify_bodies
    streamed=8388608
    verify=$1
    "$burrow" -format-disk "$T/damage-$1" 64M -avg-object 16K > /dev/null
    write_config "$T/damage-$1"
    start
    curl -sf -o /dev/null "http://127.0.0.1:$bport/l/1"
    curl -sf -o /dev/null "http://127.0.0.1:$bport/l/2"
    i=0
    until [ 2 -le "$(stat streams_written)" ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: /l/1 and /l/2 were not streamed" >&2; exit 1; }
        sleep 0.1
    done
    stop
    python3 "$here/disk-origin.py" damage "$T/damage-$1" 1
    python3 "$here/disk-origin.py" damage "$T/damage-$1" 2
    start
    python3 "$here/disk-origin.py" large 1 > "$T/want1"
    python3 "$here/disk-origin.py" large 2 > "$T/want2"
    c1=0
    curl -s -o "$T/got1" "http://127.0.0.1:$bport/l/1" || c1=$?
    c2=0
    curl -s --http2-prior-knowledge -o "$T/got2" "http://127.0.0.1:$bport/l/2" || c2=$?
    if [ "$1" = true ]; then
        [ "$c1" -eq 18 ] && [ "$c2" -eq 92 ] || { echo "FAIL: damaged, /l/1 ended with curl $c1 (not 18), /l/2 over h2 with $c2 (not 92)" >&2; exit 1; }
        for k in 1 2; do
            [ "$(wc -c < "$T/got$k" | tr -d ' ')" -eq 1048576 ] || { echo "FAIL: damaged, /l/$k sent $(wc -c < "$T/got$k") bytes, not its first fragment" >&2; exit 1; }
            cmp -s -n 1048576 "$T/got$k" "$T/want$k" || { echo "FAIL: damaged, /l/$k's first fragment differs" >&2; exit 1; }
        done
        [ "$(stat read_failures)" -eq 2 ] || { echo "FAIL: $(stat read_failures) read failure(s), not 2" >&2; exit 1; }
    else
        [ "$c1" -eq 0 ] && [ "$c2" -eq 0 ] || { echo "FAIL: control: unchecked, /l/1 ended with curl $c1, /l/2 with $c2" >&2; exit 1; }
        for k in 1 2; do
            [ "$(cmp -l "$T/got$k" "$T/want$k" | wc -l | tr -d ' ')" -eq 1 ] || { echo "FAIL: control: /l/$k was not sent whole with its one damaged byte" >&2; exit 1; }
        done
    fi
    stop
    streamed=0
    verify=true
}
damage_check true
echo "ok: a damaged fragment cuts the response short after the fragments before it, in HTTP/1.1 and h2"
damage_check false
echo "ok: control: bodies unchecked, the damaged byte is sent"

# The first fragment an answer needs is read before its head is sent: if it
# is damaged, the hit is a miss, fetched whole from the origin, and kept
# again. /l/1 and /l/2 (over h2) damaged in their first fragment, as is
# /r/6, stale (asked for whole, not validated); /l/3 in its second, where a
# range of it starts (passed on to the origin, which ignores Range: a 200). A range of /l/1 past the damage still comes from
# disk. Control (BURROW_TEST_NO_FIRST_READ): found only once the answer has
# begun, each ends with nothing sent (curl: 52, an empty reply, the head
# still buffered; 92 in h2).
first_check() { # checked | control
    streamed=8388608
    "$burrow" -format-disk "$T/first-$1" 64M -avg-object 16K > /dev/null
    write_config "$T/first-$1"
    start
    for p in l/1 l/2 l/3 r/6; do curl -sf -o /dev/null "http://127.0.0.1:$bport/$p"; done
    i=0
    until [ 4 -le "$(stat streams_written)" ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: the four large objects were not streamed" >&2; exit 1; }
        sleep 0.1
    done
    stop
    for k in 1 2 6; do python3 "$here/disk-origin.py" damage "$T/first-$1" $k 524288; done
    python3 "$here/disk-origin.py" damage "$T/first-$1" 3
    for k in 1 2 3 6; do python3 "$here/disk-origin.py" large $k > "$T/want$k"; done
    sleep 1.5 # /r/6 stale
    if [ "$1" = control ]; then BURROW_TEST_NO_FIRST_READ=1 start; else start; fi
    : > "$T/origin.log"
    curl -sf -r 2097152-2097251 -o "$T/got" "http://127.0.0.1:$bport/l/1"
    slice "$T/want1" 2097152 2097252 > "$T/want-r"
    cmp -s "$T/got" "$T/want-r" || { echo "FAIL: a range of /l/1 past its damaged fragment differs" >&2; exit 1; }
    [ ! -s "$T/origin.log" ] && [ "$(stat read_failures)" -eq 0 ] || { echo "FAIL: a range past the damaged fragment was not served from disk" >&2; exit 1; }
    # curl makes no file for an empty reply: none is left from before.
    rm -f "$T/got1" "$T/got2" "$T/got3" "$T/got6"
    c1=0; curl -s -o "$T/got1" "http://127.0.0.1:$bport/l/1" || c1=$?
    c2=0; curl -s --http2-prior-knowledge -o "$T/got2" "http://127.0.0.1:$bport/l/2" || c2=$?
    c3=0; code=$(curl -s -r 1500000-1599999 -o "$T/got3" -w '%{http_code}' "http://127.0.0.1:$bport/l/3") || c3=$?
    c6=0; curl -s -o "$T/got6" "http://127.0.0.1:$bport/r/6" || c6=$?
    [ "$(stat read_failures)" -eq 4 ] || { echo "FAIL: $1: $(stat read_failures) read failure(s), not 4" >&2; exit 1; }
    if [ "$1" = control ]; then
        [ "$c1 $c2 $c3 $c6" = "52 92 52 52" ] || { echo "FAIL: control: curl ended with $c1 $c2 $c3 $c6, not 52 92 52 52" >&2; exit 1; }
        for k in 1 2 3 6; do
            [ ! -s "$T/got$k" ] || { echo "FAIL: control: bytes of $k's damaged fragment were sent" >&2; exit 1; }
        done
    else
        [ "$c1 $c2 $c3 $c6 $code" = "0 0 0 0 200" ] || { echo "FAIL: first fragment damaged: curl ended with $c1 $c2 $c3 $c6, the range with $code" >&2; exit 1; }
        for k in 1 2 3 6; do
            cmp -s "$T/got$k" "$T/want$k" || { echo "FAIL: first fragment damaged: $k's answer differs" >&2; exit 1; }
        done
        for p in l/1 l/2 r/6; do
            [ "$(grep -c "^GET /$p" "$T/origin.log")" -eq 1 ] && grep -q "^GET /$p$" "$T/origin.log" || { cat "$T/origin.log" >&2; echo "FAIL: /$p was not fetched whole, once" >&2; exit 1; }
        done
        [ "$(stat requests.disk_hit)" -eq 1 ] && [ "$(stat requests.miss)" -eq 4 ] || { echo "FAIL: $(stat requests.disk_hit) disk hit(s) and $(stat requests.miss) miss(es), not 1 and 4" >&2; exit 1; }
        i=0
        until [ 3 -le "$(stat streams_written)" ]; do
            i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: what was fetched again was not streamed again" >&2; exit 1; }
            sleep 0.1
        done
        curl -sf -o "$T/got1" "http://127.0.0.1:$bport/l/1"
        cmp -s "$T/got1" "$T/want1" && [ "$(grep -c '^GET /l/1$' "$T/origin.log")" -eq 1 ] || { echo "FAIL: /l/1, fetched again, is not served from disk" >&2; exit 1; }
    fi
    stop
    streamed=0
}
slice() { # file, from, to (exclusive): those bytes of it
    python3 -c 'import sys; sys.stdout.buffer.write(open(sys.argv[1], "rb").read()[int(sys.argv[2]):int(sys.argv[3])])' "$1" "$2" "$3"
}
# Objects stored whole, with no room to hold one (response_body_memory_bytes
# 1): sent from the store in small pieces, their one CRC known at the end.
# And objects in fragments, each with its own.
# /l/1 and /l/2 (over h2) damaged: cut short before their last piece. A
# range of /l/3 that does not touch its damage: the CRC is checked before
# the head, so a miss, fetched (passed on, there being no room: asked for
# whole, then with the range, which this origin ignores). Control (BURROW_TEST_RANGE_UNCHECKED): it is
# served from disk. /l/4, whole: itself, ranges of it, HEAD and a 304, all
# from disk. /r/5, stale: a 304 for it written over the body it has.
pieces_check() { # checked | control, whole | fragments
    if [ "$2" = whole ]; then memory=16777216 largest=4194304; else streamed=8388608; fi
    "$burrow" -format-disk "$T/pieces-$1-$2" 64M -avg-object 16K > /dev/null
    write_config "$T/pieces-$1-$2"
    start
    for p in l/1 l/2 l/3 l/4 r/5; do curl -sf -o /dev/null "http://127.0.0.1:$bport/$p"; done
    wait_written 5
    if [ "$2" = whole ]; then want_streams=0; else want_streams=5; fi
    [ "$(stat streams_written)" -eq $want_streams ] || { echo "FAIL: $2: $(stat streams_written) objects in fragments, not $want_streams" >&2; exit 1; }
    stop
    for k in 1 2 3; do python3 "$here/disk-origin.py" damage "$T/pieces-$1-$2" $k; done
    for k in 1 2 3 4 5; do python3 "$here/disk-origin.py" large $k > "$T/want$k"; done
    held=1
    write_config "$T/pieces-$1-$2"
    sleep 1.5 # /r/5 stale
    if [ "$1" = control ]; then BURROW_TEST_RANGE_UNCHECKED=1 start; else start; fi
    : > "$T/origin.log"
    code=$(curl -s -r 1048576-1048675 -o "$T/got3" -w '%{http_code}' "http://127.0.0.1:$bport/l/3")
    if [ "$1" = control ]; then
        [ "$code" = 206 ] && [ ! -s "$T/origin.log" ] || { echo "FAIL: control: a range of damaged /l/3 was answered $code, or fetched" >&2; exit 1; }
    else
        [ "$code" = 200 ] && cmp -s "$T/got3" "$T/want3" && grep -q '^GET /l/3$' "$T/origin.log" || { cat "$T/origin.log" >&2; echo "FAIL: a range of damaged /l/3 was answered $code, or not fetched" >&2; exit 1; }
        : > "$T/origin.log"
        c1=0; curl -s -o "$T/got1" "http://127.0.0.1:$bport/l/1" || c1=$?
        c2=0; curl -s --http2-prior-knowledge -o "$T/got2" "http://127.0.0.1:$bport/l/2" || c2=$?
        [ "$c1 $c2" = "18 92" ] || { echo "FAIL: damaged, in pieces: curl ended with $c1 $c2, not 18 92" >&2; exit 1; }
        for k in 1 2; do
            [ "$(wc -c < "$T/got$k")" -lt "$(wc -c < "$T/want$k")" ] || { echo "FAIL: damaged /l/$k was sent whole" >&2; exit 1; }
        done
        [ "$(stat read_failures)" -eq 3 ] || { echo "FAIL: $(stat read_failures) read failure(s), not 3" >&2; exit 1; }
        for o in --http1.1 --http2-prior-knowledge; do
            curl -sf $o -o "$T/got" "http://127.0.0.1:$bport/l/4"
            cmp -s "$T/got" "$T/want4" || { echo "FAIL: $o: /l/4 in pieces differs" >&2; exit 1; }
            curl -sf $o -r 1000000-2999999 -o "$T/got" "http://127.0.0.1:$bport/l/4"
            slice "$T/want4" 1000000 3000000 > "$T/want-r"
            cmp -s "$T/got" "$T/want-r" || { echo "FAIL: $o: a range of /l/4 in pieces differs" >&2; exit 1; }
        done
        curl -sf -r 3000000-3000099,5-14 -o "$T/got" "http://127.0.0.1:$bport/l/4"
        python3 - "$T/got" "$T/want4" <<'PY' || { echo "FAIL: two ranges of /l/4 in pieces differ" >&2; exit 1; }
import sys
got, want = (open(p, "rb").read() for p in sys.argv[1:])
b = got.split(b"\r\n", 1)[0]
parts = [p.split(b"\r\n\r\n", 1)[1] for p in (b"\r\n" + got).split(b"\r\n" + b)[1:-1]]
sys.exit(parts != [want[3000000:3000100], want[5:15]])
PY
        [ "$(curl -sI -o /dev/null -w '%{http_code}' "http://127.0.0.1:$bport/l/4")" = 200 ] || { echo "FAIL: HEAD of /l/4" >&2; exit 1; }
        [ "$(curl -s -H 'If-None-Match: "l4"' -o /dev/null -w '%{http_code}' "http://127.0.0.1:$bport/l/4")" = 304 ] || { echo "FAIL: a 304 for /l/4" >&2; exit 1; }
        [ ! -s "$T/origin.log" ] || { cat "$T/origin.log" >&2; echo "FAIL: /l/4 was not served from disk" >&2; exit 1; }
        curl -sf -o "$T/got" "http://127.0.0.1:$bport/r/5"
        cmp -s "$T/got" "$T/want5" || { echo "FAIL: stale /r/5 in pieces differs" >&2; exit 1; }
        i=0
        until [ 1 -le "$(stat updates)" ]; do
            i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: the 304 for /r/5 was not written" >&2; exit 1; }
            sleep 0.1
        done
        stop
        start
        curl -sf -o "$T/got" "http://127.0.0.1:$bport/r/5"
        cmp -s "$T/got" "$T/want5" && ! grep -v ' 304$' "$T/origin.log" || { echo "FAIL: /r/5, freshened, was not served from disk after a restart" >&2; exit 1; }
    fi
    stop
    held= memory= largest= streamed=0
}
for layout in whole fragments; do
    pieces_check checked $layout
    echo "ok: with no room for it, an object ($layout) is sent from the store in pieces, damage never sent as whole"
    pieces_check control $layout
    echo "ok: control: a range of a damaged object ($layout), not checked first, is served"
done

first_check checked
echo "ok: a hit whose first fragment needed is damaged is a miss, fetched whole and kept again"
first_check control
echo "ok: control: not read first, each request gets no answer"

# A large object revalidated (step 7C): the parent's 304 is answered from
# the fragments, whose manifest is written again with the 304's fields;
# after a restart it is revalidated again, never fetched whole a second
# time. Control: the freshened object dropped from disk instead
# (BURROW_TEST_NO_REMANIFEST): fetched whole again after the restart.
fresh_check() { # expected whole fetches of /r/5; env for burrow
    streamed=8388608
    "$burrow" -format-disk "$T/fresh-$1" 64M -avg-object 16K > /dev/null
    write_config "$T/fresh-$1"
    before=$(grep -c '^GET /r/5' "$T/origin.log" || true)
    [ "$before" -eq 0 ] || { echo "FAIL: /r/5 asked for before" >&2; exit 1; }
    run() { if [ "$1" -eq 2 ]; then BURROW_TEST_NO_REMANIFEST=1 start; else start; fi; }
    run "$1"
    python3 "$here/disk-origin.py" large 5 > "$T/want"
    curl -sf -o "$T/got" "http://127.0.0.1:$bport/r/5"
    i=0
    until [ 1 -le "$(stat streams_written)" ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: /r/5 was not streamed" >&2; exit 1; }
        sleep 0.1
    done
    sleep 1.5
    curl -sf -o "$T/got" "http://127.0.0.1:$bport/r/5"
    cmp -s "$T/got" "$T/want" || { echo "FAIL: /r/5 after a 304 differs from the origin's" >&2; exit 1; }
    [ "$(stat requests.disk_revalidated)" -eq 1 ] || { echo "FAIL: /r/5 was not revalidated from disk" >&2; exit 1; }
    what=fragmented_updates
    if [ "$1" -eq 2 ]; then what=tombstones; fi
    i=0
    until [ 1 -le "$(stat $what)" ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: /r/5's 304 wrote no $what" >&2; exit 1; }
        sleep 0.1
    done
    stop
    run "$1"
    sleep 1.5
    curl -sf -o "$T/got" "http://127.0.0.1:$bport/r/5"
    cmp -s "$T/got" "$T/want" || { echo "FAIL: /r/5 after a restart differs from the origin's" >&2; exit 1; }
    [ "$(grep -c '^GET /r/5$' "$T/origin.log")" -eq "$1" ] || { echo "FAIL: /r/5 fetched whole $(grep -c '^GET /r/5$' "$T/origin.log") time(s), not $1" >&2; exit 1; }
    stop
    streamed=0
    sed -i '/^GET \/r\/5/d' "$T/origin.log"
}
fresh_check 1
echo "ok: a large object freshened by a 304 stays on disk, its manifest written again"
fresh_check 2
echo "ok: control: dropped instead, it is fetched whole again"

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
curl -sf -o "$T/got" -H 'Accept-Encoding: gzip' "http://127.0.0.1:$bport/v/4"
cmp -s "$T/got" "$T/want" || { echo "FAIL: /v/4 from disk differs from the origin's" >&2; exit 1; }
[ "$(stat fragmented_hits)" -eq 1 ] || { echo "FAIL: after a restart, /v/4's variant was not served from its fragments" >&2; exit 1; }
stop
streamed=0
echo "ok: a streamed response with Vary is kept as a variant, served from disk after a restart"

# Two objects asked for throughout, so always served from memory and never
# read from disk, one of them a variant (Vary: found through its URL's
# record, which must last too), while the store is written over more than
# twice: still on disk after a restart. Control: rewriting off, both gone.
hot_check() { # WANT (200 or 504), the rewrite window
    rewrite=$2
    "$burrow" -format-disk "$T/hot-$2" 32M -avg-object 16K > /dev/null
    write_config "$T/hot-$2"
    start
    k=2000
    while [ $k -lt 2600 ]; do
        for p in o/$k o/1 w/1; do
            echo "url = \"http://127.0.0.1:$bport/$p\""
            echo "output = \"/dev/null\""
        done
        k=$((k + 1))
    done > "$T/urls"
    curl -sf -H 'Accept-Encoding: gzip' -K "$T/urls"
    [ "$(stat hits)" -eq 0 ] || { echo "FAIL: a hot object was read from disk: not the case to check" >&2; exit 1; }
    stop
    start
    for p in o/1 w/1; do
        code=$(curl -s -o "$T/got" -w '%{http_code}' -H 'Accept-Encoding: gzip' -H 'Cache-Control: only-if-cached' "http://127.0.0.1:$bport/$p")
        [ "$code" = "$1" ] || { echo "FAIL: hot /$p after a restart, rewrite window $2: $code, not $1" >&2; exit 1; }
        [ "$1" = 504 ] || python3 "$here/disk-origin.py" body 1 | cmp -s - "$T/got" || { echo "FAIL: hot /$p differs from the origin's" >&2; exit 1; }
    done
    stop
    rewrite=25
}
hot_check 200 25
echo "ok: objects hot in memory, a variant too, outlast the store's laps on disk"
hot_check 504 0
echo "ok: control: with rewriting off, both are gone"

# Negative control: on an empty store the origin is asked for every one.
write_config "$T/empty"
start
before=$(origin_gets)
fetch_all
[ "$(origin_gets)" -eq $((before + n)) ] || { echo "FAIL: control: an empty store served objects" >&2; exit 1; }
echo "ok: control: on an empty store, all $n from the origin"
stop
echo "check-disk: all passed"
