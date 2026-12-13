#!/bin/sh
# End-to-end check of several disk tiers (`.disks`, docs/disk.md, "Several
# disk tiers"): two tiers, each its own store behind its own cache, and two
# remap rules choosing between them with `cache_name`:
#  - each rule's objects are written to its own tier's store, none to the
#    other's; after a restart, all come back from disk;
#  - control: with both rules on one cache, the other store gets nothing;
#  - refused at start: two tiers for one cache (given, or from their
#    stores' labels), one store in two tiers,
#    .disk and .disks together; with --remote, a tier on a cache process
#    without its .name, and a cache process not told which tier to serve.
#
# With --remote, each tier is a cache process of its own (`burrow cache
# -socket PATH`).
#
# BURROW_TEST_DEVICE=/dev/X puts the second tier's store on that block
# device (reached through a symlink; its first MiB zeroed and a store
# formatted over it, so all on it is lost).
#
# usage: tools/check-disk-tiers.sh [--remote]   (after `zig build`; needs
# python3 and curl. BURROW_IO is passed on.)
set -eu
remote=0
[ "${1:-}" = --remote ] && remote=1

here=$(cd "$(dirname "$0")" && pwd)
burrow="$here/../zig-out/bin/burrow"
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
origin_pid=
burrow_pid=
cache_pids=
problems=0
cleanup() {
    if [ -n "$burrow_pid" ]; then kill -9 "$burrow_pid" 2>/dev/null || true; fi
    for p in $cache_pids; do kill -9 "$p" 2>/dev/null || true; done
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

remap() { # CACHE_NAME_FOR_LIVE
    cat > "$T/remap.zon" <<ZON
.{
    .retry_num = 0,
    .retry_codes = .{},
    .timeout_ms = 5000,
    .parent_selection = .round_robin,
    .stats = .{ .allow = .{"127.0.0.1/32"} },
    .rules = .{
        .{ .name = "live", .from = "http://127.0.0.1:$bport/live/", .to = .{.{ .url = "http://127.0.0.1:$oport/" }}, .cache_name = "$1" },
        .{ .name = "main", .from = "http://127.0.0.1:$bport", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
ZON
}

# The tiers: in process, the live tier has no .name (its store's label
# gives it); on cache processes both are named, each with its socket.
tier_main() {
    if [ $remote = 1 ]; then
        echo ".{ .name = \"\", .path = \"$T/main\", .checkpoint_interval_s = 1, .socket = \"$T/main.sock\" },"
    else
        echo ".{ .path = \"$T/main\", .checkpoint_interval_s = 1 },"
    fi
}
tier_live() {
    if [ $remote = 1 ]; then
        echo ".{ .name = \"live\", .path = \"$T/live\", .checkpoint_interval_s = 1, .socket = \"$T/live.sock\" },"
    else
        echo ".{ .path = \"$T/live\", .checkpoint_interval_s = 1 },"
    fi
}
config() { # DISK_FIELDS (the .disks list's entries, or a whole field)
    cat > "$T/burrow.zon" <<ZON
.{
    .port = $bport,
    .https_port = 0,
    .management_port = 0,
    .cache_size_bytes = 4194304,
    .file_mem_bytes = 4194304,
    .max_object_bytes = 1048576,
    .stats_path = "/_stats",
    .remap_rules_file = "$T/remap.zon",
    $1
}
ZON
}
config_two() { config ".disks = .{ $(tier_main) $(tier_live) },"; }

start_caches() {
    [ $remote = 1 ] || return 0
    for s in main live; do
        rm -f "$T/$s.sock"
        "$burrow" cache -cfg "$T/burrow.zon" -socket "$T/$s.sock" > "$T/cache-$s.out" 2>&1 &
        cache_pids="$cache_pids $!"
        i=0
        until grep -q 'serving cache' "$T/cache-$s.out"; do
            i=$((i + 1))
            if [ $i -gt 100 ]; then cat "$T/cache-$s.out" >&2; echo "the cache process for $s did not start" >&2; exit 1; fi
            sleep 0.1
        done
    done
}
stop_caches() {
    for p in $cache_pids; do kill -TERM "$p"; wait "$p" 2>/dev/null || true; done
    cache_pids=
}

start() {
    start_caches
    "$burrow" -cfg "$T/burrow.zon" > "$T/burrow.out" 2>&1 &
    burrow_pid=$!
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$bport/_stats"; do
        i=$((i + 1))
        if [ $i -gt 100 ]; then cat "$T/burrow.out" >&2; echo "burrow did not start" >&2; exit 1; fi
        sleep 0.1
    done
}
stop() {
    kill -TERM "$burrow_pid"
    wait "$burrow_pid" 2>/dev/null || true
    burrow_pid=
    stop_caches
}

stats() { curl -s "http://127.0.0.1:$bport/_stats"; }
disk() { # CACHE FIELD: that cache's disk stat (- if it has no disk)
    stats | python3 -I -c '
import json, sys
s = json.load(sys.stdin)
c = [c for c in s["caches"] if c["name"] == sys.argv[1]]
print(c[0]["disk"][sys.argv[2]] if c and c[0]["disk"] else "-")' "$1" "$2"
}
origin_gets() { grep -c '^GET /o/' "$T/origin.log" || true; }

fetch() { # PREFIX FROM TO: each object, checked against the origin's body
    k=$2
    while [ "$k" -le "$3" ]; do
        curl -sf -o "$T/got" "http://127.0.0.1:$bport$1/o/$k"
        python3 -I "$here/disk-origin.py" body "$k" > "$T/want"
        cmp -s "$T/got" "$T/want" || { echo "FAIL: $1/o/$k differs from the origin's" >&2; exit 1; }
        k=$((k + 1))
    done
}
fetch_both() { fetch /live 1 20; fetch "" 21 60; }
wait_written() { # CACHE COUNT
    i=0
    until [ "$(disk "$1" written)" -ge "$2" ]; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: cache '$1': $(disk "$1" written) written, not $2" >&2; exit 1; }
        sleep 0.1
    done
}

format_stores() {
    rm -f "$T/main"
    if [ -n "${BURROW_TEST_DEVICE:-}" ]; then
        [ -b "$BURROW_TEST_DEVICE" ] || { echo "BURROW_TEST_DEVICE=$BURROW_TEST_DEVICE is not a block device" >&2; exit 1; }
        dd if=/dev/zero of="$BURROW_TEST_DEVICE" bs=1M count=1 conv=notrunc status=none
        ln -sf "$BURROW_TEST_DEVICE" "$T/live"
    else
        rm -f "$T/live"
    fi
    "$burrow" -format-disk "$T/main" 32M -avg-object 16K > /dev/null
    "$burrow" -format-disk "$T/live" 32M -avg-object 16K -cache live > /dev/null
}
[ -z "${BURROW_TEST_DEVICE:-}" ] || echo "check-disk-tiers: the live tier's store on block device $BURROW_TEST_DEVICE"

# --- two tiers, two rules: each rule's objects in its own store ---
format_stores
remap live
config_two
start
fetch_both
wait_written "" 40
wait_written live 20
m=$(disk "" objects) l=$(disk live objects)
if [ "$m" -eq 40 ] && [ "$l" -eq 20 ]; then ok "each rule's objects in its own tier's store (main $m, live $l)"; else problem "objects: main $m, live $l (want 40 and 20)"; fi
stop

before=$(origin_gets)
start
fetch_both
if [ "$(origin_gets)" -eq "$before" ]; then ok "after a restart, all 60 from disk, from both tiers"; else problem "$(( $(origin_gets) - before )) fetched from the origin after a restart"; fi
stop

# --- control: both rules on the default cache ---
format_stores
remap ""
start
fetch_both
wait_written "" 60
m=$(disk "" objects) l=$(disk live objects)
if [ "$m" -eq 60 ] && [ "$l" -eq 0 ]; then ok "control: both rules on one cache, its store takes all 60 and the other none"; else problem "control: main $m, live $l (want 60 and 0)"; fi
stop

# --- refusals ---
refused() { # WHAT GREP: burrow -cfg refuses the config with that message
    if "$burrow" -cfg "$T/burrow.zon" > "$T/err" 2>&1; then problem "$1: started"; else
        if grep -q "$2" "$T/err"; then ok "$1: refused"; else problem "$1: $(cat "$T/err")"; fi
    fi
}
config ".disks = .{ .{ .name = \"x\", .path = \"$T/main\" }, .{ .name = \"x\", .path = \"$T/live\" } },"
refused "two tiers for one cache" "both for cache 'x'"
config ".disks = .{ .{ .path = \"$T/main\" }, .{ .name = \"live\", .paths = .{ \"$T/live\", \"$T/main\" }, .state = \"$T/s\" } },"
refused "one store in two tiers" "both name the store"
"$burrow" -format-disk "$T/other" 32M -avg-object 16K > /dev/null 2>&1
config ".disks = .{ .{ .path = \"$T/main\" }, .{ .path = \"$T/other\" } },"
refused "two tiers whose stores' labels name one cache" "a second disk tier for cache ''"
config ".disk = .{ .path = \"$T/main\" }, .disks = .{ .{ .path = \"$T/live\" } },"
refused ".disk and .disks together" ".disk and .disks both given"
if [ $remote = 1 ]; then
    config ".disks = .{ .{ .path = \"$T/main\", .socket = \"$T/main.sock\" }, .{ .name = \"live\", .path = \"$T/live\", .socket = \"$T/live.sock\" } },"
    refused "a tier on a cache process without its .name" "needs its .name"
    config_two
    if "$burrow" cache -cfg "$T/burrow.zon" > "$T/err" 2>&1; then problem "a cache process with two tiers to choose from started"; else
        if grep -q "give -socket PATH" "$T/err" && grep -q "$T/live.sock" "$T/err"; then ok "a cache process not told which tier: refused, listing the sockets"; else problem "no -socket: $(cat "$T/err")"; fi
    fi
fi

echo
if [ $problems -eq 0 ]; then echo "check-disk-tiers: all passed"; else echo "check-disk-tiers: $problems problem(s)"; exit 1; fi
