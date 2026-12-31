#!/bin/sh
# End-to-end check of slicing (docs/slicing.md, steps 2 to 4), one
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
#  - a store missing at start: the blocks it held are gone, and only they
#    are fetched again (runs, with Range and If-Range), the response
#    whole. Control (BURROW_TEST_REFETCH_WHOLE): the whole object.
#  - a representation changed at the origin: a run's answer of another
#    validator is refused, the object fetched whole, a new head written.
#    Control (BURROW_TEST_RUN_ANY_VALIDATOR): taken, no new head.
#  - a parent failing (503) for a run: that request fails, the head and
#    blocks kept; once it is back only runs are fetched. Control
#    (BURROW_TEST_FAILED_RUN_DROPS): the head dropped, fetched whole.
#  - clients that come while a slow fill can be joined share it: one
#    fetch, every answer right. Control (BURROW_TEST_HEAD_FIRST): the head
#    written as the fill begins, later clients sent to it.
#  - a client that leaves mid-download: the fill finishes the block under
#    way, writes the head, and a later GET fetches only the rest. Control
#    (BURROW_TEST_SLICE_GIVE_UP): that block is lost.
#  - a first request with Range: only a run of blocks around it fetched
#    and sliced, a head written; a later GET fetches only the rest.
#    Control (BURROW_TEST_NO_RANGE_SLICE): forwarded, nothing sliced.
#  - more first requests with Range (no controls: the section above has
#    it): bytes=N- kept, the origin asked once; one block or less, and an
#    origin that ignores Range, not sliced (as in any rule).
#  - a first request with Range so far past the end that its blocks' end
#    does not fit in 64 bits: answered as in a rule that does not slice
#    (the control), burrow still there.
#  - a parent that says a response is nearly 2^64 bytes long: refused,
#    burrow still there. Control: 2^56 bytes, the most, served in runs.
#  - a sliced object read often outlives laps of the log: its head and
#    blocks written again near eviction. Control
#    (BURROW_TEST_NO_SLICE_REWRITE): fetched from the origin again.
#  - step 4, a stale head changed at the origin: a Range request fetches
#    the run of the new one (conditionally), then the whole is had in
#    runs, never whole. Controls: BURROW_TEST_NO_RANGE_REVAL (the whole
#    fetched), BURROW_TEST_KEEP_SLICE_ID (old blocks mixed in). Without
#    Range, the new one fetched whole.
#  - step 4, a stale head unchanged, asked for a range: one 304, the head
#    written again. Control (BURROW_TEST_FRESHEN_UNSLICED): answer wrong.
#  - step 4, a parent that ignores the condition (a 206 of the head's own
#    representation): the head freshened. Control
#    (BURROW_TEST_NO_RUN_FRESHEN): it stays stale, the origin asked again.
#  - step 4, stale with a failing parent: the whole an error, never cut
#    short; a stored range served stale, the parent asked once. Control
#    (BURROW_TEST_STALE_UNCHECKED): cut short.
#  - step 4, a revalidation rule makes a head stale: the new one. Control:
#    no rule, the old one.
#  - step 4, a POST during a sliced fill: no head after it. Control
#    (BURROW_TEST_NO_STREAM_CANCEL): the head written, served.
#  - a rule that slices, on a cache without a disk tier, refuses to start.
#
# usage: tools/check-slice.sh   (after zig build; needs python3, curl and openssl.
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
    python3 -I "$here/free-port.py"
}
oport=$(free_port)
bport=$(free_port)

: > "$T/origin.log"
python3 -I "$here/disk-origin.py" serve "$oport" "$T/origin.log" &
origin_pid=$!

rules() { # SLICE [BLOCK BYTES, default 65536] [MORE OF THE RULE]
    cat > "$T/remap.zon" <<ZON
.{
    .retry_num = 0,
    .retry_codes = .{},
    .timeout_ms = 5000,
    .parent_selection = .round_robin,
    .stats = .{ .allow = .{"127.0.0.1/32"} },
    .rules = .{
        .{ .name = "t", .from = "http://127.0.0.1:$bport", .slice = $1, .slice_bytes = ${2:-65536}, ${3:-} .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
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
    # The disk tier opens after the listener: a request before it is open
    # is not kept on disk (nor sliced).
    if grep -q '\.disk' "$T/burrow.zon"; then
        i=0
        until stats | python3 -I -c 'import json,sys; s=json.load(sys.stdin); sys.exit(0 if [c for c in s["caches"] if c["name"]==""][0]["disk"] else 1)' 2>/dev/null; do
            i=$((i + 1))
            if [ 100 -lt $i ]; then cat "$T/burrow.out" >&2; echo "the disk tier did not open" >&2; exit 1; fi
            sleep 0.1
        done
    fi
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
wait_written() { # until all that is queued for the stores is in them
    i=0
    zeros=0
    # Twice in a row: a fill's last part is queued as its answer ends.
    while [ $zeros -lt 2 ]; do
        i=$((i + 1)); [ $i -lt 400 ] || { echo "FAIL: the stores' queue never emptied" >&2; exit 1; }
        if [ "$(disk queued_bytes)" -eq 0 ]; then zeros=$((zeros + 1)); else zeros=0; sleep 0.05; fi
    done
}
get() { # PATH [CURL ARGS...]: the body to $T/got, or fail
    p=$1; shift
    curl -sf --max-time 30 "$@" -o "$T/got" "http://127.0.0.1:$bport$p"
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

# --- a store missing: only its blocks fetched again ---
# /p/4 (it answers Range) sliced over a, b and c, then asked for with a
# store that has some of its blocks, but not its head, left out.
missing_check() { # [ENV]: curl's exit, the origin's whole GETs of /p/4, its 206s, the bytes they had, and the blocks the store left out had
    fresh_stores
    rules true
    config a b c
    : > "$T/origin.log"
    start
    get /p/4
    wait_heads 1
    gone=$(headless_store)
    gone_blocks=$(blocks_per_store | tr ' ' '\n' | grep "^$gone:" | cut -d: -f2)
    stop
    config $(for s in a b c; do [ $s = "$gone" ] || echo $s; done)
    start "$@"
    status=0
    get /p/4 || status=$?
    ranged=$(grep -c '^GET /p/4 206 ' "$T/origin.log" || true)
    bytes=$(grep '^GET /p/4 206 ' "$T/origin.log" | awk '{ split($4, r, "-"); n += r[2] - r[1] + 1 } END { print n + 0 }')
    echo "$status $(asked /p/4) $ranged $bytes $gone_blocks"
    stop
}
want_large 4
set -- $(missing_check)
# The last block (3 MiB + 4052 bytes: 49 blocks) may be the short one.
if [ "$1" -eq 0 ] && same && [ "$2" -eq 1 ] && [ 0 -lt "$3" ] && [ "$4" -le $(($5 * 65536)) ] && [ $((($5 - 1) * 65536)) -lt "$4" ]; then
    ok "blocks on a store left out: only they are fetched again ($5 blocks, $4 bytes in $3 run(s)), the response whole"
else
    problem "store left out: curl $1, the origin sent $2 whole and $3 206(s) of $4 bytes, for $5 blocks"
fi
set -- $(missing_check BURROW_TEST_REFETCH_WHOLE=1)
if [ "$1" -eq 0 ] && [ "$2" -eq 2 ] && [ "$3" -eq 0 ]; then
    ok "control: fetched whole again"
else
    problem "control: curl $1, the origin sent $2 whole and $3 206(s)"
fi

# --- a representation changed at the origin: a miss, never mixed ---
# /c/5's ETag changes at every request: a run asked for with If-Range
# gets a 200 of another representation, and the head is replaced.
changed_check() { # [ENV]: curl's exit, heads written after the store left out
    fresh_stores
    rules true
    config a b c
    start
    get /c/5
    wait_heads 1
    gone=$(headless_store)
    stop
    config $(for s in a b c; do [ $s = "$gone" ] || echo $s; done)
    start "$@"
    # Found before the response head (the first block missing): a miss,
    # fetched whole, whole. Found after (a later one): cut short. Either
    # way the head is dropped, and the next GET fetches it whole.
    status=0
    get /c/5 || status=$?
    first=ok
    if [ "$status" -eq 0 ]; then same || first=wrong; elif [ "$status" -ne 18 ]; then first="curl $status"; fi
    status=0
    get /c/5 || status=$?
    same || status=wrong
    i=0
    until [ 1 -le "$(disk heads_written)" ]; do i=$((i + 1)); [ $i -lt 30 ] || break; sleep 0.1; done
    echo "$first $status $(disk heads_written)"
    stop
}
want_large 5
set -- $(changed_check)
if [ "$1" = ok ] && [ "$2" = 0 ] && [ "$3" -eq 1 ]; then
    ok "a representation changed at the origin: the run refused, never mixed; fetched whole, a new head written"
else
    problem "changed: first answer $1, then $2; $3 head(s) written"
fi
set -- $(changed_check BURROW_TEST_RUN_ANY_VALIDATOR=1)
if [ "$3" -eq 0 ]; then
    ok "control: the other representation's bytes taken for the run, no new head"
else
    problem "control: $3 head(s) written"
fi

# --- a parent failing for a run: the head and its blocks stay ---
# /p/12 sliced, a store left out, then the origin failing (503) for the
# request that needs its blocks: that request fails, and once the origin
# is back only the missing blocks are fetched, never the whole.
failrun_check() { # [ENV]: the failing request's curl exit, then the origin's whole GETs and 206s after it, the answer right
    fresh_stores
    rules true
    config a b c
    start
    get /p/12
    wait_heads 1
    gone=$(headless_store)
    stop
    config $(for s in a b c; do [ $s = "$gone" ] || echo $s; done)
    start "$@"
    : > "$T/origin.log.fail"
    status=0
    get /p/12 || status=$?
    rm -f "$T/origin.log.fail"
    : > "$T/origin.log"
    right=yes
    get /p/12 && same || right=no
    echo "$status $(asked /p/12) $(grep -c '^GET /p/12 206 ' "$T/origin.log" || true) $right"
    stop
}
want_large 12
set -- $(failrun_check)
if [ "$1" -ne 0 ] && [ "$2" -eq 0 ] && [ 0 -lt "$3" ] && [ "$4" = yes ]; then
    ok "a parent failing for a run: that request fails (curl $1), the head kept; then only runs fetched ($3)"
else
    problem "failing run: curl $1; then the origin sent $2 whole and $3 206(s); answer right $4"
fi
set -- $(failrun_check BURROW_TEST_FAILED_RUN_DROPS=1)
if [ "$2" -eq 1 ] && [ "$4" = yes ]; then
    ok "control: the head dropped, fetched whole again"
else
    problem "control: curl $1; then the origin sent $2 whole and $3 206(s); answer right $4"
fi

# --- clients that come while a fill can be joined share it ---
# /d/9 arrives slowly (over about a second); four more clients come within
# its first 200 ms: one fetch from the origin, no runs, every answer right.
collapse_check() { # [ENV]: the origin's whole GETs and 206s of /d/9, answers wrong
    fresh_stores
    rules true
    config a b c
    start "$@"
    : > "$T/origin.log"
    curl -s --max-time 30 -o "$T/c0" "http://127.0.0.1:$bport/d/9" &
    pids=$!
    for k in 1 2 3 4; do
        sleep 0.04
        curl -s --max-time 30 -o "$T/c$k" "http://127.0.0.1:$bport/d/9" &
        pids="$pids $!"
    done
    for p in $pids; do wait "$p" || true; done
    bad=0
    for k in 0 1 2 3 4; do cmp -s "$T/c$k" "$T/want" || bad=$((bad + 1)); done
    echo "$(asked /d/9) $(grep -c '^GET /d/9 206 ' "$T/origin.log" || true) $bad $(disk heads_written)"
    stop
}
want_large 9
set -- $(collapse_check)
if [ "$1" -eq 1 ] && [ "$2" -eq 0 ] && [ "$3" -eq 0 ] && [ "$4" -eq 1 ]; then
    ok "five clients within a slow fill's first 200 ms: one fetch from the origin, every answer right, one head"
else
    problem "collapsing: the origin sent $1 whole and $2 206(s); $3 answer(s) wrong; $4 head(s)"
fi
set -- $(collapse_check BURROW_TEST_HEAD_FIRST=1)
if [ 1 -lt "$1" ] && [ "$3" -eq 0 ]; then
    ok "control: the head written as the fill begins, later clients sent to it, the origin asked $1 times, every answer right"
else
    problem "control: the origin sent $1 whole and $2 206(s); $3 answer(s) wrong"
fi

# --- a client that leaves mid-download: the block under way is finished ---
# /p/20000 read slowly for a second, then let go: the fill finishes its block
# and writes the head; a later GET fetches only the rest.
leave_check() { # [ENV]: blocks lost, heads written, then the origin's whole GETs and 206s
    fresh_stores
    # Blocks of 100000 bytes: the fill, which moves in steps of 64 KiB,
    # seldom stops on a block's end.
    rules true 100000
    config a b c
    : > "$T/origin.log"
    start "$@"
    curl -s --limit-rate 300K --max-time 1 -o /dev/null "http://127.0.0.1:$bport/p/20000" || true
    # Until the fill has ended: every block begun written or lost, and no
    # more begun.
    i=0
    was=
    while [ $i -lt 50 ]; do
        now="$(disk blocks) $(disk blocks_written) $(disk blocks_lost)"
        set -- $now
        if [ "$now" = "$was" ] && [ "$1" -eq $(($2 + $3)) ]; then break; fi
        was=$now
        i=$((i + 1))
        sleep 0.3
    done
    lost=$(disk blocks_lost)
    heads=$(disk heads_written)
    get /p/20000 && same || lost=bad
    echo "$lost $heads $(asked /p/20000) $(grep -c '^GET /p/20000 206 ' "$T/origin.log" || true)"
    stop
}
want_large 20000
set -- $(leave_check)
if [ "$1" = 0 ] && [ "$2" -eq 1 ] && [ "$3" -eq 1 ] && [ 0 -lt "$4" ]; then
    ok "a client that leaves: its block finished, no block lost, the head written; the rest fetched later in $4 run(s)"
else
    problem "client left: $1 block(s) lost, $2 head(s), the origin sent $3 whole and $4 206(s)"
fi
set -- $(leave_check BURROW_TEST_SLICE_GIVE_UP=1)
if [ "$1" = 1 ]; then
    ok "control: given up, the block under way lost"
else
    problem "control: $1 block(s) lost"
fi

# --- a first request with Range: its blocks fetched and sliced ---
# /p/10, never asked for, asked for bytes 1000000-1099999: the origin is
# asked for the blocks around it only, a head written; a GET of the whole
# then fetches only the rest, never the whole.
range_check() { # [ENV]: the Range answer right, the origin's whole GETs and 206s after it, heads, then after the full GET
    fresh_stores
    rules true
    config a b c
    : > "$T/origin.log"
    start "$@"
    right=no
    curl -sf --max-time 30 -H 'Range: bytes=1000000-1099999' -o "$T/part" "http://127.0.0.1:$bport/p/10" &&
        tail -c +1000001 "$T/want" | head -c 100000 | cmp -s - "$T/part" && right=yes
    i=0
    until [ 1 -le "$(disk heads_written)" ]; do i=$((i + 1)); [ $i -lt 30 ] || break; sleep 0.1; done
    first="$(asked /p/10) $(grep -c '^GET /p/10 206 ' "$T/origin.log" || true) $(disk heads_written)"
    whole=no
    get /p/10 && same && whole=yes
    echo "$right $first $whole $(asked /p/10)"
    stop
}
want_large 10
set -- $(range_check)
if [ "$1" = yes ] && [ "$2" -eq 0 ] && [ "$3" -eq 1 ] && [ "$4" -eq 1 ] && [ "$5" = yes ] && [ "$6" -eq 0 ]; then
    ok "a first request with Range: one run of blocks fetched, a head written; then the whole served, the origin never asked for it whole"
else
    problem "Range first: answer right $1; the origin sent $2 whole and $3 206(s), $4 head(s); then whole right $5, $6 whole"
fi
set -- $(range_check BURROW_TEST_NO_RANGE_SLICE=1)
if [ "$1" = yes ] && [ "$4" -eq 0 ]; then
    ok "control: the Range forwarded, nothing sliced"
else
    problem "control: answer right $1, $4 head(s)"
fi

# --- more first requests with Range ---
# bytes=N- (to the end): kept, the origin asked once. A representation of
# one block or less, and an origin that ignores Range (/l/N answers 200):
# not sliced, the miss goes on as in any rule; each answer right.
range_more() { # BLOCK BYTES PATH RANGE START LEN: answers right (of two), origin requests for PATH, heads written, objects written
    fresh_stores
    rules true "$1"
    config a b c
    : > "$T/origin.log"
    start
    right=0
    for k in 1 2; do
        curl -sf --max-time 30 -H "Range: $3" -o "$T/part" "http://127.0.0.1:$bport$2" &&
            tail -c +$(($4 + 1)) "$T/want" | head -c "$5" | cmp -s - "$T/part" && right=$((right + 1))
        sleep 0.5
    done
    echo "$right $(grep -c "^GET $2" "$T/origin.log" || true) $(disk heads_written) $(disk written)"
    stop
}
want_large 13
len13=$(wc -c < "$T/want")
set -- $(range_more 65536 /p/13 "bytes=3000000-" 3000000 $((len13 - 3000000)))
if [ "$1" -eq 2 ] && [ "$2" -eq 1 ] && [ "$3" -eq 1 ]; then
    ok "Range bytes=N- first: right twice, the origin asked once, a head written"
else
    problem "bytes=N-: $1 of 2 right, the origin asked $2 times, $3 head(s)"
fi
set -- $(range_more 4194304 /p/13 "bytes=100-199" 100 100)
if [ "$1" -eq 2 ] && [ "$3" -eq 0 ]; then
    ok "Range first, one block or less: not sliced, right twice"
else
    problem "one block: $1 of 2 right, $3 head(s)"
fi
set -- $(range_more 65536 /l/13 "bytes=100-199" 100 100)
if [ "$3" -eq 0 ]; then
    ok "Range first, an origin that ignores Range: not sliced (its 200 passed on, as in any rule)"
else
    problem "Range ignored: $1 of 2 right, $3 head(s)"
fi

# --- a first request with Range far past the end ---
# The blocks around it would end past what 64 bits count: no run, the miss
# goes on as in any rule, and burrow with it. Control: a rule that does not
# slice answers the same.
far_check() { # SLICE: the statuses of three such, and whether /p/14 is right after them
    fresh_stores
    rules "$1"
    config a b c
    start
    n=15
    for far in 18446744073709551615- 18446744073709551615-18446744073709551615 18446744073709289472-; do
        printf '%s ' "$(curl -s --max-time 30 -o /dev/null -w '%{http_code}' -H "Range: bytes=$far" "http://127.0.0.1:$bport/p/$n" || true)"
        n=$((n + 1))
    done
    if get /p/14 && same; then echo yes; else echo no; fi
    stop || true
}
want_large 14
far=$(far_check true)
if [ "$far" = "200 200 200 yes" ]; then
    ok "Range first, far past the end: answered as any miss ($far)"
else
    problem "Range far past the end: $far"
fi
far=$(far_check false)
if [ "$far" = "200 200 200 yes" ]; then
    ok "control: the same without slicing"
else
    problem "control: far past the end without slicing: $far"
fi

# --- a parent that says a response is nearly 2^64 bytes long ---
# No such length is taken (a sum with it would wrap): an error, and burrow
# goes on. Control: the longest one that is taken, 2^56, has its first and
# last bytes served from runs of blocks.
long_check() { # LENGTH: the statuses for its first and last bytes and the whole, and whether /p/14 is right after them
    fresh_stores
    rules true
    config a b c
    start
    for range in bytes=0-9 bytes=-1; do
        status=$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -H "Range: $range" "http://127.0.0.1:$bport/h/$1" || true)
        printf '%s ' "$status"
        # Its head, which the last byte is found by.
        if [ "$range $status" = "bytes=0-9 206" ]; then wait_heads 1; fi
    done
    printf '%s ' "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$bport/h/$1?whole" || true)"
    if get /p/14 && same; then echo yes; else echo no; fi
    stop || true
}
want_large 14
long=$(long_check 18446744073709551615)
if [ "$long" = "502 502 502 yes" ]; then
    ok "a response said to be 2^64-1 bytes long: refused ($long)"
else
    problem "a response said to be 2^64-1 bytes long: $long"
fi
long=$(long_check 72057594037927936)
case "$long" in
"206 206 "*" yes") ok "control: one of 2^56 bytes: its first and last bytes served ($long)" ;;
*) problem "control: one of 2^56 bytes: $long" ;;
esac

# --- a sliced object read often outlives laps of the log ---
# One store; /p/11 sliced, then three laps of other sliced objects written
# over it, /p/11 asked for after each two: its head and blocks are written
# again as they near eviction, and the origin is never asked for it again.
# The writer is waited for each time: on a slow disk it would fall behind
# the requests, and write over blocks they had found in no danger.
evict_check() { # [ENV]: answers wrong, the origin's whole GETs and 206s of /p/11 after the first, rewrites, blocks written again
    fresh_stores
    rules true
    config a
    start "$@"
    get /p/11
    : > "$T/origin.log"
    bad=0
    n=100
    while [ $n -lt 166 ]; do
        curl -s --max-time 30 -o /dev/null "http://127.0.0.1:$bport/l/$n"
        curl -s --max-time 30 -o /dev/null "http://127.0.0.1:$bport/l/$((n + 1))"
        wait_written
        get /p/11 && same || bad=$((bad + 1))
        wait_written
        n=$((n + 2))
    done
    sleep 1.5
    get /p/11 && same || bad=$((bad + 1))
    echo "$bad $(asked /p/11) $(grep -c '^GET /p/11 206 ' "$T/origin.log" || true) $(disk rewrites) $(disk blocks_rewritten)"
    stop
}
want_large 11
set -- $(evict_check)
if [ "$1" -eq 0 ] && [ "$2" -eq 0 ] && [ "$3" -eq 0 ] && [ 0 -lt "$4" ] && [ 0 -lt "$5" ]; then
    ok "a sliced object read often, over three laps of the log: never fetched again ($4 rewrites, $5 blocks written again)"
else
    problem "eviction: $1 answer(s) wrong; the origin sent $2 whole and $3 206(s) again; $4 rewrites, $5 blocks written again"
fi
set -- $(evict_check BURROW_TEST_NO_SLICE_REWRITE=1)
if [ "$1" -eq 0 ] && [ 0 -lt $(($2 + $3)) ] && [ "$5" -eq 0 ]; then
    ok "control: not written again, fetched from the origin again ($2 whole, $3 206(s))"
else
    problem "control: $1 answer(s) wrong; the origin sent $2 whole and $3 206(s); $5 blocks written again"
fi

# --- step 4: a stale head whose representation changed ---
want_v() { python3 -I "$here/disk-origin.py" large_v "$1" "$2" > "$T/want"; }
# /e/14 sliced at version 0, then the origin at version 1 and the head
# stale: a GET with Range has the new bytes, and the origin is asked only
# for the run around it (conditionally: RFC 9110 §13.2.2); a GET of the
# whole then has the new bytes, its other blocks fetched in runs, the
# origin never asked for the whole.
stale_setup() { # [ENV]: started, /e/14 sliced at version 0, now stale at 1
    rm -f "$T/origin.log.version"
    fresh_stores
    rules true
    config a b c
    start "$@"
    want_v 14 0
    get /e/14
    wait_heads 1
    echo 1 > "$T/origin.log.version"
    want_v 14 1
    sleep 1.3
    : > "$T/origin.log"
}
reval_check() { # [ENV]: the Range answer right, the whole right, the origin's whole GETs and 206s of /e/14
    stale_setup "$@"
    part=no
    curl -sf --max-time 30 -H 'Range: bytes=1000000-1099999' -o "$T/part" "http://127.0.0.1:$bport/e/14" &&
        tail -c +1000001 "$T/want" | head -c 100000 | cmp -s - "$T/part" && part=yes
    whole=no
    get /e/14 && same && whole=yes
    echo "$part $whole $(asked /e/14) $(grep -c '^GET /e/14 206 ' "$T/origin.log" || true)"
    stop
}
set -- $(reval_check)
if [ "$1" = yes ] && [ "$2" = yes ] && [ "$3" -eq 0 ] && [ 0 -lt "$4" ]; then
    ok "a stale head, changed at the origin, asked for a range: the run of the new one fetched, then the rest in runs ($4), never the whole"
else
    problem "stale and changed: range right $1, whole right $2; the origin sent $3 whole and $4 206(s)"
fi
set -- $(reval_check BURROW_TEST_NO_RANGE_REVAL=1)
if [ 0 -lt "$3" ]; then
    ok "control: validated whole, the origin asked for the whole ($3)"
else
    problem "control (whole validation): the origin sent $3 whole and $4 206(s)"
fi
set -- $(reval_check BURROW_TEST_KEEP_SLICE_ID=1)
if [ "$2" = no ]; then
    ok "control: the new head with the old id, the whole mixes old blocks in"
else
    problem "control (old id): range right $1, whole right $2"
fi
# The same without Range: the new one fetched whole, a new head.
stale_setup
get /e/14 && same && whole=yes || whole=no
# The new head is written after its last block, behind the response.
i=0
until [ 2 -le "$(disk heads_written)" ]; do i=$((i + 1)); [ $i -lt 100 ] || break; sleep 0.1; done
heads=$(disk heads_written)
stop
# Two: version 0's, and version 1's.
if [ "$whole" = yes ] && [ "$heads" -eq 2 ]; then
    ok "a stale head, changed at the origin, asked for whole: the new one, a new head"
else
    problem "stale and changed, whole: right $whole, $heads head(s)"
fi

# --- step 4: a stale head, unchanged, asked for a range ---
# One 304 (no 206, no whole GET), the head written again, the bytes right.
# Control (BURROW_TEST_FRESHEN_UNSLICED): the 304's object loses the
# head's shape, and the answer is wrong.
same_check() { # [ENV]: the answer right, the origin's 304s, 206s and whole GETs, heads written after
    rm -f "$T/origin.log.version"
    fresh_stores
    rules true
    config a b c
    start "$@"
    want_v 14 0
    get /e/14
    wait_heads 1
    sleep 1.3
    : > "$T/origin.log"
    right=no
    curl -sf --max-time 30 -H 'Range: bytes=1000000-1099999' -o "$T/part" "http://127.0.0.1:$bport/e/14" &&
        tail -c +1000001 "$T/want" | head -c 100000 | cmp -s - "$T/part" && right=yes
    sleep 0.3
    echo "$right $(grep -c '^GET /e/14 304' "$T/origin.log" || true) $(grep -c '^GET /e/14 206 ' "$T/origin.log" || true) $(asked /e/14) $(disk heads_written)"
    stop
}
set -- $(same_check)
if [ "$1" = yes ] && [ "$2" -eq 1 ] && [ "$3" -eq 0 ] && [ "$4" -eq 0 ] && [ "$5" -eq 2 ]; then
    ok "a stale head, unchanged, asked for a range: one 304, the head written again, the bytes right"
else
    problem "stale and unchanged: right $1; $2 304(s), $3 206(s), $4 whole; $5 head(s)"
fi
set -- $(same_check BURROW_TEST_FRESHEN_UNSLICED=1)
if [ "$1" = no ]; then
    ok "control: the 304's object without the head's shape, the answer wrong"
else
    problem "control (unsliced freshen): right $1"
fi

# --- step 4: a parent that ignores the condition ---
# With LOG.noinm the origin answers a stale head's ranged validation with
# a 206 of the same representation: the head is freshened by it, and the
# next request is a hit. Control (BURROW_TEST_NO_RUN_FRESHEN): the head
# stays stale, and the next request asks the origin again.
noinm_check() { # [ENV]: the answers right (of two), the origin's requests for /e/16 after the head went stale
    rm -f "$T/origin.log.version"
    : > "$T/origin.log.noinm"
    fresh_stores
    rules true
    config a b c
    start "$@"
    want_v 16 0
    get /e/16
    wait_heads 1
    sleep 3.3
    : > "$T/origin.log"
    right=0
    for r in 1000000-1099999 2000000-2099999; do
        a=${r%-*}
        curl -sf --max-time 30 -H "Range: bytes=$r" -o "$T/part" "http://127.0.0.1:$bport/e/16" &&
            tail -c +$((a + 1)) "$T/want" | head -c 100000 | cmp -s - "$T/part" && right=$((right + 1))
    done
    echo "$right $(grep -c '^GET /e/16' "$T/origin.log" || true)"
    rm -f "$T/origin.log.noinm"
    stop
}
set -- $(noinm_check)
if [ "$1" -eq 2 ] && [ "$2" -eq 1 ]; then
    ok "a validation answered with the head's own representation (206): the head freshened, the next request a hit"
else
    problem "condition ignored: $1 of 2 right, the origin asked $2 times"
fi
set -- $(noinm_check BURROW_TEST_NO_RUN_FRESHEN=1)
if [ "$2" -eq 2 ]; then
    ok "control: the head left stale, the origin asked again"
else
    problem "control (not freshened): the origin asked $2 times"
fi

# --- step 4: a stale sliced object and a failing parent ---
# A head made by a first request with Range (blocks 15 to 18), then stale,
# the origin failing (503): a GET of the whole gets an error (its first
# block missing, and not to be had), never a response cut short; a Range
# within the stored blocks is served stale, right, the origin asked once.
# Control (BURROW_TEST_STALE_UNCHECKED): the whole sent stale at once, and
# cut short.
stale_fail_check() { # [ENV]: the whole GET's status and curl exit, the Range answer right, the origin's 503s for it
    rm -f "$T/origin.log.version" "$T/origin.log.fail"
    fresh_stores
    rules true
    config a b c
    start "$@"
    want_v 17 0
    curl -sf --max-time 30 -H 'Range: bytes=1000000-1099999' -o /dev/null "http://127.0.0.1:$bport/e/17"
    wait_heads 1
    sleep 1.3
    : > "$T/origin.log.fail"
    status=0
    code=$(curl -s --max-time 30 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$bport/e/17") || status=$?
    : > "$T/origin.log"
    right=no
    curl -sf --max-time 30 -H 'Range: bytes=1000000-1099999' -o "$T/part" "http://127.0.0.1:$bport/e/17" &&
        tail -c +1000001 "$T/want" | head -c 100000 | cmp -s - "$T/part" && right=yes
    echo "$code $status $right $(grep -c '^GET /e/17 503' "$T/origin.log" || true)"
    rm -f "$T/origin.log.fail"
    stop
}
set -- $(stale_fail_check)
if [ "$1" -eq 502 ] && [ "$2" -eq 0 ] && [ "$3" = yes ] && [ "$4" -eq 1 ]; then
    ok "stale with a failing parent: the whole an error (502), not cut short; a stored range served stale, the parent asked once"
else
    problem "stale, parent failing: whole $1 (curl $2); range right $3; the parent asked $4 times for it"
fi
set -- $(stale_fail_check BURROW_TEST_STALE_UNCHECKED=1)
if [ "$2" -ne 0 ]; then
    ok "control: the whole sent stale unchecked, cut short (curl $2)"
else
    problem "control (unchecked): whole $1, curl $2"
fi

# --- step 4: a revalidation rule reaches the blocks through the head ---
# /e/1015 (fresh for an hour) sliced at version 0; the origin at 1; a
# rule for it (docs/revalidate.md): the new bytes. Control: no rule, the old.
for k in key; do
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/$k.pem" 2>/dev/null
    openssl pkey -in "$T/$k.pem" -pubout -out "$T/$k.pub" 2>/dev/null
done
reval_file() { # RULES
    printf '.{ .keys = .{.{ .alg = .es256, .public_key_file = "%s" }}, .accept = false, .rules = .{ %s } }\n' "$T/key.pub" "$1" > "$T/reval.zon"
}
rule_check() { # WITH RULE (true/false): the answer is version 1's
    rm -f "$T/origin.log.version"
    fresh_stores
    reval_file ""
    rules true 65536 ".revalidate = \"$T/reval.zon\","
    config a b c
    start
    want_v 1015 0
    get /e/1015
    wait_heads 1
    stop
    echo 1 > "$T/origin.log.version"
    now=$(date +%s)
    while [ "$(date +%s)" -le "$now" ]; do sleep 0.05; done
    if [ "$1" = true ]; then
        reval_file "$("$burrow" -sign-revalidate "$T/key.pem" -alg es256 -for 600 -at "$now" -regex '/e/1015')"
    fi
    start
    want_v 1015 1
    get /e/1015 && same && echo yes || echo no
    stop
}
if [ "$(rule_check true)" = yes ]; then
    ok "a revalidation rule makes a sliced object's head stale: the new one served"
else
    problem "a revalidation rule: the old one served"
fi
if [ "$(rule_check false)" = no ]; then
    ok "control: no rule, the old one served"
else
    problem "control (no rule): the new one served"
fi

# --- step 4: an unsafe request during a fill ---
# A POST to /d/9 while it is being fetched and sliced: no head is written
# after it (RFC 9111 §4.4), and the next GET is a miss.
post_check() { # [ENV]: the origin's GETs of /d/9 after the fill
    fresh_stores
    rules true
    config a b c
    start "$@"
    curl -s --max-time 30 -o /dev/null "http://127.0.0.1:$bport/d/9" &
    p=$!
    sleep 0.2
    curl -s --max-time 10 -o /dev/null -X POST -d x "http://127.0.0.1:$bport/d/9"
    wait "$p" || true
    sleep 0.5
    : > "$T/origin.log"
    curl -s --max-time 30 -o /dev/null "http://127.0.0.1:$bport/d/9"
    echo "$(asked /d/9)"
    stop
}
if [ "$(post_check)" -eq 1 ]; then
    ok "a POST during a sliced fill: no head after it, the next GET fetched"
else
    problem "a POST during a fill: the next GET served from a head"
fi
if [ "$(post_check BURROW_TEST_NO_STREAM_CANCEL=1)" -eq 0 ]; then
    ok "control: the fill's head written after the POST, served"
else
    problem "control (no cancel): fetched"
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
