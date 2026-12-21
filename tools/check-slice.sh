#!/bin/sh
# End-to-end check of slicing a full fetch (docs/slicing.md, step 2), one
# cache on three disk stores, a rule that slices in 64 KiB blocks:
#  - a response longer than one block is written as a head and blocks as
#    it streams through; a later GET, a Range request across blocks, and
#    a variant (Vary) are served from the blocks, after a restart too, and
#    the origin is not asked again. Control: the rule does not slice
#    (.slice = false), and the origin is asked every time.
#  - a stale sliced object revalidated with a 304 is served from its
#    blocks, its head written again, after a restart too. Control
#    (BURROW_TEST_FRESHEN_UNSLICED): the 304's object loses the head's
#    shape, and the body sent is wrong.
#  - a response of one block or less is kept whole, as an object.
#    Control (BURROW_TEST_SLICE_SMALL): it is sliced, a head written.
#  - one object's blocks spread over the three stores. Control
#    (BURROW_TEST_BLOCKS_WITH_HEAD): all in its head's store.
#  - a store missing at start: the blocks it held are gone, and a request
#    that needs them is a miss, fetched whole and sliced again, never cut
#    short. Control (BURROW_TEST_NO_FIRST_READ): the blocks are not
#    looked for before the head is sent, and the response is cut short.
#  - a rule that slices, on a cache without a disk tier, refuses to start.
#
# usage: tools/check-slice.sh   (after zig build; needs python3 and curl.
# BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow="$here/../zig-out/bin/burrow"
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
origin_pid=
burrow_pid=
problems=0
cleanup() {
    if [ -n "$burrow_pid" ]; then kill -9 "$burrow_pid" 2>/dev/null || true; fi
    if [ -n "$origin_pid" ]; then kill "$origin_pid" 2>/dev/null || true; fi
    wait 2>/dev/null || true
    rm -rf "${T:?}"
}
trap cleanup EXIT INT TERM

ok() { echo "ok: $*"; }
problem() {
    echo "PROBLEM: $*"
    problems=$((problems + 1))
}

free_port() {
    python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}
oport=$(free_port)
bport=$(free_port)

: > "$T/origin.log"
python3 -I "$here/disk-origin.py" serve "$oport" "$T/origin.log" &
origin_pid=$!

rules() { # SLICE
    cat > "$T/remap.zon" <<ZON
.{
    .retry_num = 0,
    .retry_codes = .{},
    .timeout_ms = 5000,
    .parent_selection = .round_robin,
    .stats = .{ .allow = .{"127.0.0.1/32"} },
    .rules = .{
        .{ .name = "t", .from = "http://127.0.0.1:$bport", .slice = $1, .slice_bytes = 65536, .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
ZON
}
config() { # STORE...: burrow.zon with those stores and the state file
    list=
    for s in "$@"; do list="$list \"$T/$s\","; done
    cat > "$T/burrow.zon" <<ZON
.{
    .port = $bport,
    .https_port = 0,
    .management_port = 0,
    .cache_size_bytes = 4194304,
    .max_object_bytes = 1048576,
    .stats_path = "/_stats",
    .remap_rules_file = "$T/remap.zon",
    .disk = .{ .paths = .{$list }, .state = "$T/disk.state", .checkpoint_interval_s = 1 },
}
ZON
}

start() { # [ENV=VALUE...]
    env "$@" "$burrow" -cfg "$T/burrow.zon" > "$T/burrow.out" 2>&1 &
    burrow_pid=$!
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$bport/_stats"; do
        i=$((i + 1))
        if [ 100 -lt $i ]; then cat "$T/burrow.out" >&2; echo "burrow did not start" >&2; exit 1; fi
        sleep 0.1
    done
}

stop() {
    kill -TERM "$burrow_pid"
    wait "$burrow_pid" 2>/dev/null || true
    burrow_pid=
}

stats() { curl -s "http://127.0.0.1:$bport/_stats"; }
disk() { # FIELD: the default cache's summed disk stats
    stats | python3 -I -c 'import json,sys; s=json.load(sys.stdin); print([c for c in s["caches"] if c["name"]==""][0]["disk"][sys.argv[1]])' "$1"
}
headless_store() { # a store with blocks and no head
    stats | python3 -I -c '
import json, os, sys
s = json.load(sys.stdin)
c = [c for c in s["caches"] if c["name"] == ""][0]
print([os.path.basename(d["path"]) for d in c["disk_stores"] if d["stats"]["heads_written"] == 0 and d["stats"]["blocks_written"] != 0][0])'
}
blocks_per_store() { # "store:blocks_written ..."
    stats | python3 -I -c '
import json, os, sys
s = json.load(sys.stdin)
c = [c for c in s["caches"] if c["name"] == ""][0]
print(" ".join("%s:%d" % (os.path.basename(d["path"]), d["stats"]["blocks_written"]) for d in c["disk_stores"]))'
}
asked() { grep -c "^GET $1\$" "$T/origin.log" || true; }
want_large() { python3 -I "$here/disk-origin.py" large "$1" > "$T/want"; }
wait_heads() { # COUNT
    i=0
    until [ "$1" -le "$(disk heads_written)" ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: no head written" >&2; cat "$T/burrow.out" >&2; exit 1; }
        sleep 0.1
    done
}
get() { # PATH [CURL ARGS...]: the body to $T/got, or fail
    p=$1; shift
    curl -sf "$@" -o "$T/got" "http://127.0.0.1:$bport$p"
}
same() { cmp -s "$T/got" "$T/want"; }

fresh_stores() { # stores a, b and c, empty, of a new set
    rm -f "$T/a" "$T/b" "$T/c" "$T/disk.state"
    "$burrow" -format-disk "$T/a" 64M -avg-object 16K > "$T/fmt.out" 2>&1
    set_id=$(grep -o 'set [0-9a-f]\{32\}' "$T/fmt.out" | head -1 | cut -d' ' -f2)
    [ -n "$set_id" ] || { cat "$T/fmt.out" >&2; echo "FAIL: no set id printed" >&2; exit 1; }
    for s in b c; do "$burrow" -format-disk "$T/$s" 64M -avg-object 16K -set "$set_id" > /dev/null 2>&1; done
}

# --- sliced: served from the blocks, the origin asked once ---
# true: sliced; false: the control, asked every time.
served_check() { # SLICE: the origin's counts for /l/1 and /v/2, sliced hits, answers that differed
    fresh_stores
    rules "$1"
    config a b c
    : > "$T/origin.log"
    bad=0
    start
    want_large 1
    { get /l/1 && same; } || bad=$((bad + 1))
    if [ "$1" = true ]; then wait_heads 1; fi
    { get /l/1 && same; } || bad=$((bad + 1))
    # Across blocks 22 to 39: a 206 of those bytes. The control's is not
    # stored: burrow asks the origin with the client's Range, which this
    # origin ignores, and its whole 200 is passed on (RFC 9110 §14.2).
    code=$(curl -s -o "$T/got" -w '%{http_code}' -r 1500000-2600000 "http://127.0.0.1:$bport/l/1")
    if [ "$1" = true ]; then
        python3 -I -c 'import sys; d=open(sys.argv[1],"rb").read(); sys.stdout.buffer.write(d[1500000:2600001])' "$T/want" > "$T/want.r"
        { [ "$code" = 206 ] && cmp -s "$T/got" "$T/want.r"; } || bad=$((bad + 1))
    else
        { [ "$code" = 200 ] && same; } || bad=$((bad + 1))
    fi
    want_large 2
    { get /v/2 -H 'Accept-Encoding: gzip' && same; } || bad=$((bad + 1))
    if [ "$1" = true ]; then wait_heads 2; fi
    { get /v/2 -H 'Accept-Encoding: gzip' && same; } || bad=$((bad + 1))
    stop
    start
    want_large 1
    { get /l/1 && same; } || bad=$((bad + 1))
    echo "$(asked /l/1) $(asked /v/2) $(disk sliced_hits) $bad"
    stop
}
set -- $(served_check true)
if [ "$1" -eq 1 ] && [ "$2" -eq 1 ] && [ 1 -le "$3" ] && [ "$4" -eq 0 ]; then
    ok "sliced: /l/1 (and a Range of it) and the variant /v/2 served from their blocks, after a restart too; the origin asked once each"
else
    problem "sliced: the origin asked $1 time(s) for /l/1, $2 for /v/2; $3 sliced hit(s); $4 answer(s) differed"
fi
set -- $(served_check false)
if [ 1 -lt "$1" ] && [ 1 -lt "$2" ] && [ "$3" -eq 0 ] && [ "$4" -eq 0 ]; then
    ok "control: not sliced, the origin asked every time"
else
    problem "control: the origin asked $1 time(s) for /l/1, $2 for /v/2; $3 sliced hit(s); $4 answer(s) differed"
fi

# --- a 304 over a sliced object ---
# /r/5 is fresh for a second, with a strong ETag: a 304 to it.
revalidate_check() { # [ENV]: answers that differed, the origin's 200s and 304s, heads written
    fresh_stores
    rules true
    config a b c
    : > "$T/origin.log"
    bad=0
    want_large 5
    start "$@"
    { get /r/5 && same; } || bad=$((bad + 1))
    wait_heads 1
    sleep 2
    { get /r/5 && same; } || bad=$((bad + 1))
    i=0
    until [ 2 -le "$(disk heads_written)" ]; do i=$((i + 1)); [ $i -lt 30 ] || break; sleep 0.1; done
    heads=$(disk heads_written)
    stop
    start "$@"
    sleep 2
    { get /r/5 && same; } || bad=$((bad + 1))
    echo "$bad $(asked /r/5) $(grep -c '^GET /r/5 304$' "$T/origin.log" || true) $heads"
    stop
}
set -- $(revalidate_check)
if [ "$1" -eq 0 ] && [ "$2" -eq 1 ] && [ "$3" -eq 2 ] && [ "$4" -eq 2 ]; then
    ok "a stale sliced object revalidated (304) is served from its blocks, its head written again, after a restart too"
else
    problem "304: $1 answer(s) differed; the origin sent $2 200(s), $3 304(s); $4 head(s) written"
fi
set -- $(revalidate_check BURROW_TEST_FRESHEN_UNSLICED=1)
if [ 0 -lt "$1" ]; then
    ok "control: the 304's object without the head's shape, $1 answer(s) wrong"
else
    problem "control: every answer right"
fi

# --- one block or less: kept whole ---
small_check() { # [ENV]: heads written for /g/1 (7 bytes, with an ETag)
    fresh_stores
    rules true
    config a b c
    start "$@"
    get /g/1
    i=0
    until [ 1 -le "$(disk written)" ]; do i=$((i + 1)); [ $i -lt 100 ] || break; sleep 0.1; done
    sleep 0.3
    disk heads_written
    stop
}
heads=$(small_check)
if [ "$heads" -eq 0 ]; then ok "an object of one block or less is kept whole"; else problem "/g/1 written as a head ($heads)"; fi
heads=$(small_check BURROW_TEST_SLICE_SMALL=1)
if [ "$heads" -eq 1 ]; then ok "control: sliced even so, a head written"; else problem "control: $heads head(s) for /g/1"; fi

# --- the blocks spread over the stores ---
spread_check() { # [ENV]: blocks written per store for /l/3 (49 blocks)
    fresh_stores
    rules true
    config a b c
    start "$@"
    get /l/3
    wait_heads 1
    blocks_per_store
    stop
}
spread=$(spread_check)
case "$spread" in
    *":0"*) problem "blocks not spread: $spread" ;;
    *) ok "one object's 49 blocks spread over three stores ($spread)" ;;
esac
spread=$(spread_check BURROW_TEST_BLOCKS_WITH_HEAD=1)
case "$spread" in
    *":49"*) ok "control: all in its head's store ($spread)" ;;
    *) problem "control: $spread" ;;
esac

# --- a store missing: a miss, fetched whole and sliced again ---
# /l/4 sliced over a, b and c, then asked for with a store that has some
# of its blocks, but not its head, left out.
missing_check() { # [ENV]: curl's exit, and the origin's count for /l/4
    fresh_stores
    rules true
    config a b c
    : > "$T/origin.log"
    start
    get /l/4
    wait_heads 1
    gone=$(headless_store)
    stop
    config $(for s in a b c; do [ $s = "$gone" ] || echo $s; done)
    start "$@"
    status=0
    get /l/4 || status=$?
    echo "$status $(asked /l/4)"
    stop
}
want_large 4
set -- $(missing_check)
if [ "$1" -eq 0 ] && same && [ "$2" -eq 2 ]; then
    ok "blocks on a store left out: a miss, fetched whole again, never cut short"
else
    problem "store left out: curl $1, the origin asked $2 time(s)"
fi
set -- $(missing_check BURROW_TEST_NO_FIRST_READ=1)
if [ "$1" -ne 0 ] && [ "$2" -eq 1 ]; then
    ok "control: the blocks not looked for first, the response is cut short (curl $1)"
else
    problem "control: curl $1, the origin asked $2 time(s)"
fi

# --- a rule that slices, and no disk tier ---
rules true
cat > "$T/nodisk.zon" <<ZON
.{ .port = $bport, .https_port = 0, .management_port = 0, .remap_rules_file = "$T/remap.zon" }
ZON
if "$burrow" -cfg "$T/nodisk.zon" > "$T/err" 2>&1; then problem "a sliced rule without a disk tier started"; else
    if grep -q 'slice needs a disk tier' "$T/err"; then ok "a sliced rule on a cache without a disk tier refuses to start"; else problem "no disk: $(cat "$T/err")"; fi
fi

echo
if [ $problems -eq 0 ]; then echo "check-slice: all passed"; else echo "check-slice: $problems problem(s)"; exit 1; fi
