#!/bin/sh
# End-to-end check of one cache on several disk stores (docs/disk.md,
# "Several stores"):
#  - objects spread over the stores, and all come back from disk after a
#    restart;
#  - a store added takes only keys that move to it: the rest are still
#    disk hits, and the origin is asked only for the ones that moved;
#  - a store removed: only its keys go to the origin;
#  - a store that missed a run rejoins empty, so an object invalidated
#    while it was away is not served from it;
#  - a store that won't open is left out, and burrow serves from the rest;
#  - .paths without .state, and a store of another set, refuse to start.
#
# BURROW_TEST_DEVICES="/dev/X /dev/Y" puts stores a and b on those block
# devices (reached through symlinks; their first MiB zeroed and a store
# formatted over each, so all on them is lost).
#
# usage: tools/check-disk-set.sh   (after `zig build`; needs python3 and
# curl. BURROW_IO is passed on.)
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
n=60

: > "$T/origin.log"
python3 -I "$here/disk-origin.py" serve "$oport" "$T/origin.log" &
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

start() {
    "$burrow" -cfg "$T/burrow.zon" > "$T/burrow.out" 2>&1 &
    burrow_pid=$!
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$bport/_stats"; do
        i=$((i + 1))
        if [ $i -gt 100 ]; then cat "$T/burrow.out" >&2; echo "burrow did not start" >&2; exit 1; fi
        sleep 0.1
    done
    # The disk tier opens after the listener (as in check-slice.sh): a
    # request before it is open is not kept on disk, and its generation
    # is not logged yet.
    i=0
    until stats | python3 -I -c 'import json,sys; s=json.load(sys.stdin); sys.exit(0 if [c for c in s["caches"] if c["name"]==""][0]["disk"] else 1)' 2>/dev/null; do
        i=$((i + 1))
        if [ 100 -lt $i ]; then cat "$T/burrow.out" >&2; echo "the disk tier did not open" >&2; exit 1; fi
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
objects_per_store() { # "path:objects ..."
    stats | python3 -I -c '
import json, os, sys
s = json.load(sys.stdin)
c = [c for c in s["caches"] if c["name"] == ""][0]
print(" ".join("%s:%d" % (os.path.basename(d["path"]), d["stats"]["objects"]) for d in c["disk_stores"]))'
}
origin_gets() { grep -c '^GET /o/' "$T/origin.log" || true; }

fetch_all() { # every object, checked against the origin's body
    k=1
    while [ $k -le $n ]; do
        curl -sf -o "$T/got" "http://127.0.0.1:$bport/o/$k"
        python3 -I "$here/disk-origin.py" body $k > "$T/want"
        cmp -s "$T/got" "$T/want" || { echo "FAIL: /o/$k differs from the origin's" >&2; exit 1; }
        k=$((k + 1))
    done
}
wait_written() { # COUNT
    i=0
    until [ "$(disk written)" -ge "$1" ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: not written" >&2; exit 1; }
        sleep 0.1
    done
}

if [ -n "${BURROW_TEST_DEVICES:-}" ]; then
    set -- $BURROW_TEST_DEVICES
    [ $# -eq 2 ] && [ -b "$1" ] && [ -b "$2" ] || { echo "BURROW_TEST_DEVICES: two block devices" >&2; exit 1; }
    for d in "$1" "$2"; do dd if=/dev/zero of="$d" bs=1M count=1 conv=notrunc status=none; done
    ln -s "$1" "$T/a"; ln -s "$2" "$T/b"
    echo "check-disk-set: stores a and b on block devices $1 and $2"
fi
"$burrow" -format-disk "$T/a" 32M -avg-object 16K > "$T/fmt.out" 2>&1
set_id=$(grep -o 'set [0-9a-f]\{32\}' "$T/fmt.out" | head -1 | cut -d' ' -f2)
[ -n "$set_id" ] || { cat "$T/fmt.out"; echo "FAIL: no set id printed" >&2; exit 1; }
for s in b c; do "$burrow" -format-disk "$T/$s" 32M -avg-object 16K -set "$set_id" > /dev/null 2>&1; done
"$burrow" -format-disk "$T/stranger" 32M -avg-object 16K > /dev/null 2>&1

# --- two stores: objects spread, and come back from disk ---
config a b
start
fetch_all
wait_written $n
spread=$(objects_per_store)
stop
case "$spread" in
    "a:0 "* | *" b:0") problem "objects not spread: $spread" ;;
    *) ok "objects spread over two stores ($spread)" ;;
esac
before=$(origin_gets)
start
fetch_all
expect_gets=$before
if [ "$(origin_gets)" -eq "$expect_gets" ]; then ok "after a restart, all $n from disk"; else problem "after a restart, the origin was asked $(( $(origin_gets) - before )) time(s)"; fi
stop

# --- a store added: only the keys that move to it are fetched ---
config a b c
before=$(origin_gets)
start
grep -q 'generation 2 (changed)' "$T/burrow.out" || problem "no change of generation logged: $(cat "$T/burrow.out")"
fetch_all
moved=$(( $(origin_gets) - before ))
wait_written $moved
on_c=$(objects_per_store | tr ' ' '\n' | grep '^c:' | cut -d: -f2)
if [ "$moved" -gt 0 ] && [ "$moved" -lt $((n * 2 / 3)) ] && [ "$moved" -eq "$on_c" ]; then
    ok "store c added: $moved of $n fetched again, all now on c"
else
    problem "store c added: $moved fetched again, $on_c on c"
fi
stop

# --- a store removed: only its keys are fetched ---
start
on_b=$(objects_per_store | tr ' ' '\n' | grep '^b:' | cut -d: -f2)
stop
config a c
before=$(origin_gets)
start
fetch_all
moved=$(( $(origin_gets) - before ))
if [ "$moved" -eq "$on_b" ]; then ok "store b removed: its $on_b objects fetched again, no others"; else problem "store b removed: $moved fetched again, b had $on_b"; fi

# Invalidate every object while b is away.
k=1
while [ $k -le $n ]; do curl -sf -o /dev/null -X POST "http://127.0.0.1:$bport/o/$k"; k=$((k + 1)); done
stop

# --- b back, having missed that run: emptied ---
config a b c
before=$(origin_gets)
start
if grep "disk '$T/b'" "$T/burrow.out" | grep -q 'emptied'; then ok "store b, back after missing a run, is emptied"; else problem "b not emptied: $(grep "disk '$T/b'" "$T/burrow.out")"; fi
fetch_all
if [ "$(( $(origin_gets) - before ))" -eq $n ]; then ok "every object invalidated meanwhile is fetched again, none served from b"; else problem "$(( $(origin_gets) - before )) of $n fetched after the invalidations"; fi
stop

# --- a store that won't open ---
config a b missing
start
if grep -q "disk '$T/missing': FileNotFound; started without it" "$T/burrow.out"; then ok "a missing store is left out, and burrow starts"; else problem "missing store: $(cat "$T/burrow.out")"; fi
fetch_all
ok "serving from the rest"
stop

# --- refusals ---
cat > "$T/nostate.zon" <<ZON
.{ .port = $bport, .https_port = 0, .management_port = 0, .remap_rules_file = "$T/remap.zon",
   .disk = .{ .paths = .{ "$T/a", "$T/b" } } }
ZON
if "$burrow" -cfg "$T/nostate.zon" > "$T/err" 2>&1; then problem ".paths without .state started"; else
    if grep -q 'needs .state' "$T/err"; then ok ".paths without .state refuses to start"; else problem "no state: $(cat "$T/err")"; fi
fi
config a stranger
if "$burrow" -cfg "$T/burrow.zon" > "$T/err" 2>&1; then problem "a store of another set started"; else
    if grep -q 'format it with -set' "$T/err"; then ok "a store of another set refuses to start"; else problem "other set: $(cat "$T/err")"; fi
fi

echo
if [ $problems -eq 0 ]; then echo "check-disk-set: all passed"; else echo "check-disk-set: $problems problem(s)"; exit 1; fi
