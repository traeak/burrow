#!/bin/sh
# End-to-end check of a damaged or tampered disk store (docs/disk.md,
# "Reading"): the values in it that burrow does arithmetic with, set to ones
# no store has, under CRCs that fit (tools/damage-store.py). For each:
# burrow starts on the store, answers a small object, a sliced one, ranges
# of it and a HEAD right, over HTTP/1.1 and HTTP/2, and is still there. What
# the damage reaches is fetched from the origin again.
#  - Control, the store: with nothing changed but every CRC made again, all
#    is served from it, the origin not asked: the tool's CRCs are right.
#  - There is no switch for a burrow that takes such values: it ends.
#
# usage: tools/check-damage.sh   (after zig build; needs python3 and curl.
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
python3 -I "$here/disk-origin.py" body 1 > "$T/small"
python3 -I "$here/disk-origin.py" large 14 > "$T/large"
head -c 200000 "$T/large" | tail -c 100000 > "$T/part"
tail -c 1 "$T/large" > "$T/last"

cat > "$T/remap.zon" <<ZON
.{
    .retry_num = 0,
    .retry_codes = .{},
    .timeout_ms = 5000,
    .parent_selection = .round_robin,
    .stats = .{ .allow = .{"127.0.0.1/32"} },
    .rules = .{
        .{ .name = "t", .from = "http://127.0.0.1:$bport", .slice = true, .slice_bytes = 65536, .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
ZON
cat > "$T/burrow.zon" <<ZON
.{
    .port = $bport,
    .https_port = 0,
    .http2 = true,
    .management_port = 0,
    .cache_size_bytes = 4194304,
    .max_object_bytes = 1048576,
    .stats_path = "/_stats",
    .remap_rules_file = "$T/remap.zon",
    .disk = .{ .path = "$T/store", .state = "$T/disk.state", .checkpoint_interval_s = 1 },
}
ZON

disk() { # FIELD of the store's stats
    curl -s --max-time 5 "http://127.0.0.1:$bport/_stats" | python3 -I -c 'import json,sys; s=json.load(sys.stdin); print([c for c in s["caches"] if c["name"]==""][0]["disk"][sys.argv[1]])' "$1" 2>/dev/null
}
start() { # false if burrow ended, or its disk tier did not open
    "$burrow" -cfg "$T/burrow.zon" > "$T/burrow.out" 2>&1 &
    burrow_pid=$!
    i=0
    until [ -n "$(disk hits)" ]; do
        i=$((i + 1))
        if [ 100 -lt $i ] || ! kill -0 "$burrow_pid" 2>/dev/null; then return 1; fi
        sleep 0.1
    done
}
stop() { # false if it was gone, or did not end well
    kill -TERM "$burrow_pid" 2>/dev/null || true
    status=0
    wait "$burrow_pid" 2>/dev/null || status=$?
    burrow_pid=
    [ "$status" -eq 0 ]
}
same() { # WANT PATH [CURL ARGS...]
    want=$1 path=$2
    shift 2
    curl -sf --max-time 30 "$@" -o "$T/got" "http://127.0.0.1:$bport$path" && cmp -s "$T/got" "$want"
}

# The store: both objects in it, both checkpoints written, and (from an
# open with nothing to replay) a mark.
"$burrow" -format-disk "$T/store" 32M -avg-object 16K > "$T/format.out" 2>&1 || { cat "$T/format.out" >&2; exit 1; }
start || { cat "$T/burrow.out" >&2; echo "burrow did not start" >&2; exit 1; }
same "$T/small" /o/1 && same "$T/large" /p/14 || { echo "the first answers are wrong" >&2; exit 1; }
i=0
until [ "$(disk heads_written)" -eq 1 ] && [ 0 -lt "$(disk written)" ] && [ "$(disk queued_bytes)" -eq 0 ]; do
    i=$((i + 1)); [ $i -lt 100 ] || { echo "the store was not written" >&2; exit 1; }
    sleep 0.1
done
stop || { cat "$T/burrow.out" >&2; exit 1; }
start && stop || { cat "$T/burrow.out" >&2; exit 1; }
cp "$T/store" "$T/whole"
cp "$T/disk.state" "$T/whole.state"

try() { # WHAT: which answers were right, and whether burrow ended well
    cp "$T/whole" "$T/store"
    cp "$T/whole.state" "$T/disk.state"
    python3 -I "$here/damage-store.py" "$T/store" "$1" || { echo "not damaged"; return; }
    : > "$T/origin.log"
    if ! start; then stop || true; echo "did not start"; return; fi
    out=
    head=$(curl -s --max-time 30 -o /dev/null -w '%{http_code}' -I "http://127.0.0.1:$bport/o/1" || true)
    out="$head"
    if same "$T/small" /o/1; then out="$out yes"; else out="$out no"; fi
    if same "$T/part" /p/14 -r 100000-199999; then out="$out yes"; else out="$out no"; fi
    if same "$T/last" /p/14 -r -1; then out="$out yes"; else out="$out no"; fi
    if same "$T/large" /p/14 --http2-prior-knowledge; then out="$out yes"; else out="$out no"; fi
    if stop; then out="$out ended-well"; else out="$out crashed"; fi
    echo "$out"
}
all_right="200 yes yes yes yes ended-well"

got=$(try same)
asked=$(wc -l < "$T/origin.log")
if [ "$got" = "$all_right" ] && [ "$asked" -eq 0 ]; then
    ok "control: nothing changed, every CRC made again: all served from the store"
else
    problem "control, nothing changed: $got, the origin asked $asked time(s)"
fi
# What each reaches: the origin is asked again (1), or it need not be (0):
# the other checkpoint, or none of the entries, is touched.
for what in slot-before:1 slot-past:1 head-pos:1 next-seq:1 gen:1 length:1 time:1 code:1 code-100:1 mark:0 mark-serial:0 set:1; do
    name=${what%:*}
    got=$(try "$name")
    asked=$(wc -l < "$T/origin.log")
    if [ "$got" = "$all_right" ] && [ "${what#*:}" -le "$asked" ]; then
        ok "$name: every answer right, the origin asked $asked time(s)"
    else
        problem "$name: $got, the origin asked $asked time(s); $(grep -m1 panic "$T/burrow.out" || true)"
    fi
done

echo
if [ $problems -eq 0 ]; then echo "check-damage: all passed"; else echo "check-damage: $problems problem(s)"; exit 1; fi
