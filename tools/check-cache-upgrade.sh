#!/bin/sh
# End-to-end check of upgrading the cache process (docs/shared-cache.md,
# "Upgrading the cache process"): two burrows on one cache process serve
# disk hits under load while `burrow cache -take-over` takes the stores
# over. Passes if no request fails, every body is the origin's, no disk
# hit becomes an origin fetch (the origin sees none of the load's keys but
# the one invalidated during the hand-over, fetched again once by each
# burrow at most: they do not collapse fetches between them), the old process ends by
# itself (exit 0), the new one serves on the same path and writes (new
# objects are stored), and a key invalidated during the hand-over is
# fetched again. Throughout, keys invalidated through one burrow (POST)
# and then fetched through the other must each come from the origin:
# none is served stale from the other's memory or the disk.
#
# Negative control (run second): the old process stopped and a new one
# started (break before make): disk hits become origin fetches.
#
# usage: tools/check-cache-upgrade.sh   (after `zig build`; needs python3 and curl)
# STORES=2: two stores of one set instead of one.
# TAKEOVER_PAUSE=MS: the new process pauses that long between the stores
# handed over and serving (burrows held, past their request timeout).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow="${BURROW:-$here/../zig-out/bin/burrow}"
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
origin_pid=
b1_pid=
b2_pid=
cache_pid=
new_pid=
load_pid=
inv_pid=
cleanup() {
    for p in $inv_pid $load_pid $b1_pid $b2_pid $cache_pid $new_pid; do kill -9 "$p" 2>/dev/null || true; done
    if [ -n "$origin_pid" ]; then kill "$origin_pid" 2>/dev/null || true; fi
    wait 2>/dev/null || true
    if [ -n "${KEEP:-}" ]; then echo "kept $T" >&2; else rm -rf "${T:?}"; fi
}
trap cleanup EXIT INT TERM

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}
oport=$(free_port)
p1=$(free_port)
p2=$(free_port)
n=60

: > "$T/origin.log"
python3 "$here/disk-origin.py" serve "$oport" "$T/origin.log" &
origin_pid=$!

# STORES=2: two stores of one set (.paths), handed over in their order.
if [ "${STORES:-1}" = 2 ]; then
    "$burrow" -format-disk "$T/store" 128M -avg-object 16K > "$T/fmt.out" 2>&1
    set_id=$(grep -o 'set [0-9a-f]\{32\}' "$T/fmt.out" | head -1 | cut -d' ' -f2)
    [ -n "$set_id" ] || { cat "$T/fmt.out"; echo "FAIL: no set id printed" >&2; exit 1; }
    "$burrow" -format-disk "$T/store2" 128M -avg-object 16K -set "$set_id" > /dev/null
    disk_where=".paths = .{ \"$T/store\", \"$T/store2\" }, .state = \"$T/disk.state\""
else
    "$burrow" -format-disk "$T/store" 256M -avg-object 16K > /dev/null
    disk_where=".path = \"$T/store\""
fi

for port in $p1 $p2; do
    cat > "$T/remap-$port.zon" <<ZON
.{
    .retry_num = 0,
    .retry_codes = .{},
    .timeout_ms = 5000,
    .parent_selection = .round_robin,
    .stats = .{ .allow = .{"127.0.0.1/32"} },
    .rules = .{
        .{ .name = "t", .from = "http://127.0.0.1:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
ZON
    # A small memory cache: most hits come from the disk tier.
    cat > "$T/burrow-$port.zon" <<ZON
.{
    .port = $port,
    .https_port = 0,
    .management_port = 0,
    .cache_size_bytes = 1048576,
    .max_object_bytes = 1048576,
    .stats_path = "/_stats",
    .remap_rules_file = "$T/remap-$port.zon",
    .disk = .{ $disk_where, .socket = "$T/cache.sock", .checkpoint_interval_s = 1 },
}
ZON
done

start_cache() { # log [args]
    log=$1; shift
    "$burrow" cache -cfg "$T/burrow-$p1.zon" "$@" > "$log" 2>&1 &
    last_pid=$!
    i=0
    until grep -q 'serving cache' "$log"; do
        i=$((i + 1))
        if [ $i -gt 200 ] || ! kill -0 "$last_pid" 2>/dev/null; then cat "$log" >&2; echo "FAIL: the cache process did not start" >&2; exit 1; fi
        sleep 0.05
    done
}

start_burrows() {
    "$burrow" -cfg "$T/burrow-$p1.zon" > "$T/b1.out" 2>&1 &
    b1_pid=$!
    "$burrow" -cfg "$T/burrow-$p2.zon" > "$T/b2.out" 2>&1 &
    b2_pid=$!
    for port in $p1 $p2; do
        i=0
        until curl -s -o /dev/null "http://127.0.0.1:$port/_stats"; do
            i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: burrow did not start" >&2; exit 1; }
            sleep 0.1
        done
    done
}

disk_stat() { # port field
    curl -s "http://127.0.0.1:$1/_stats" | python3 -c '
import json, sys
s = json.load(sys.stdin)
print([c for c in s["caches"] if c["name"] == ""][0]["disk"][sys.argv[1]])' "$2"
}

wait_written() { # count
    i=0
    until [ "$(disk_stat $p1 written)" -ge "$1" ]; do
        i=$((i + 1)); [ $i -lt 200 ] || { echo "FAIL: not written" >&2; exit 1; }
        sleep 0.05
    done
}

# Origin fetches of the load's keys (1..n, but 5, invalidated during the
# hand-over), and of the invalidation loop's (1001..1040).
origin_gets() {
    awk -v n=$n '$1 == "GET" && $2 ~ /^\/o\// { k = substr($2, 4) + 0; if (k <= n && k != 5) c++ } END { print c + 0 }' "$T/origin.log"
}
inv_gets() {
    awk '$1 == "GET" && $2 ~ /^\/o\// { k = substr($2, 4) + 0; if (k > 1000) c++ } END { print c + 0 }' "$T/origin.log"
}

# Invalidations: POST /o/K through one burrow, then GET /o/K through the
# other (alternating), keys 1001..1040, until $T/stop-inv; pairs done in
# $T/inv.result (a pair whose requests failed is not counted, and is
# reported).
cat > "$T/inv.py" <<'PY'
import http.client, os, sys
p1, p2, stop, out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
c = {p: http.client.HTTPConnection("127.0.0.1", p, timeout=10) for p in (p1, p2)}
pairs = failed = 0
i = 0
while not os.path.exists(stop):
    k = 1001 + i % 40
    a, b = (p1, p2) if i % 2 == 0 else (p2, p1)
    i += 1
    try:
        c[a].request("POST", "/o/%d" % k, body=b""); r = c[a].getresponse(); r.read()
        c[b].request("GET", "/o/%d" % k); r2 = c[b].getresponse(); r2.read()
        if r.status == 200 and r2.status == 200: pairs += 1
        else: failed += 1
    except Exception:
        failed += 1
        c = {p: http.client.HTTPConnection("127.0.0.1", p, timeout=10) for p in (p1, p2)}
open(out, "w").write("%d %d\n" % (pairs, failed))
PY

# The load: GETs of /o/1..n through both burrows until $T/stop, each body
# compared with the origin's; counts in $T/load.result.
cat > "$T/load.py" <<'PY'
import http.client, os, sys, threading
sys.path.insert(0, sys.argv[1])
import importlib.util
spec = importlib.util.spec_from_file_location("origin", os.path.join(sys.argv[1], "disk-origin.py"))
origin = importlib.util.module_from_spec(spec); spec.loader.exec_module(origin)
ports = [int(p) for p in sys.argv[2].split(",")]
n = int(sys.argv[3]); stop = sys.argv[4]; out = sys.argv[5]
bodies = {k: origin.body(k) for k in range(1, n + 1)}
res = {"ok": 0, "failed": 0, "wrong": 0}
lock = threading.Lock()
def run(port, first):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    k = first
    while not os.path.exists(stop):
        k = k % n + 1
        try:
            conn.request("GET", "/o/%d" % k)
            r = conn.getresponse(); b = r.read()
            with lock:
                if r.status != 200: res["failed"] += 1
                elif b != bodies[k]: res["wrong"] += 1
                else: res["ok"] += 1
        except Exception:
            with lock: res["failed"] += 1
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
ts = [threading.Thread(target=run, args=(p, i * 7)) for p in ports for i in range(4)]
for t in ts: t.start()
for t in ts: t.join()
open(out, "w").write("%d %d %d\n" % (res["ok"], res["failed"], res["wrong"]))
PY

fill() {
    k=1
    while [ $k -le $n ]; do curl -sf -o /dev/null "http://127.0.0.1:$p1/o/$k"; k=$((k + 1)); done
    k=1001
    while [ $k -le 1040 ]; do curl -sf -o /dev/null "http://127.0.0.1:$p1/o/$k"; k=$((k + 1)); done
    wait_written $((n + 40))
}

start_load() {
    rm -f "$T/stop" "$T/load.result"
    python3 -I "$T/load.py" "$here" "$p1,$p2" "$n" "$T/stop" "$T/load.result" &
    load_pid=$!
}

stop_load() {
    touch "$T/stop"
    wait "$load_pid" || true
    load_pid=
    read ok failed wrong < "$T/load.result"
}

# --- the upgrade -----------------------------------------------------------
start_cache "$T/cache-old.out"
cache_pid=$last_pid
start_burrows
fill
start_load
rm -f "$T/stop-inv"
python3 -I "$T/inv.py" "$p1" "$p2" "$T/stop-inv" "$T/inv.result" &
inv_pid=$!
sleep 1
before=$(origin_gets)

t_start=$(date +%s%N)
${TAKEOVER_WRAP:-} "$burrow" cache -cfg "$T/burrow-$p1.zon" -take-over ${TAKEOVER_PAUSE:+-test-take-over-pause $TAKEOVER_PAUSE} > "$T/cache-new.out" 2>&1 &
new_pid=$!
# An invalidation during the hand-over (POST: RFC 9111 4.4), through
# burrow 2: its key must be fetched again, once.
sleep 0.05
curl -sf -o /dev/null -X POST "http://127.0.0.1:$p2/o/5"
i=0
until grep -q 'serving cache' "$T/cache-new.out"; do
    i=$((i + 1))
    if [ $i -gt 200 ] || ! kill -0 "$new_pid" 2>/dev/null; then cat "$T/cache-old.out" "$T/cache-new.out" >&2; echo "FAIL: the new cache process did not serve" >&2; exit 1; fi
    sleep 0.05
done
t_serving=$(date +%s%N)
old_rc=0
wait "$cache_pid" || old_rc=$?
t_old=$(date +%s%N)
[ -z "${KEEP:-}" ] || echo "timing: new serving after $(( (t_serving - t_start) / 1000000 )) ms, old ended after $(( (t_old - t_start) / 1000000 )) ms"
cache_pid=
sleep 1
stop_load
touch "$T/stop-inv"
wait "$inv_pid" || true
read pairs inv_failed < "$T/inv.result"
after=$(origin_gets)
post_gets=$(grep -c '^GET /o/5$' "$T/origin.log" || true)
if [ -n "${KEEP:-}" ]; then
    for port in $p1 $p2; do curl -s "http://127.0.0.1:$port/_stats" | python3 -c '
import json, sys
s = json.load(sys.stdin)
d = [c for c in s["caches"] if c["name"] == ""][0]["disk"]
print({k: d[k] for k in ("hits", "misses", "read_failures", "written", "dropped", "canceled", "objects")})'; done
fi
igets=$(inv_gets)
echo "invalidations: $pairs pairs ($inv_failed failed); origin fetches of their keys: $igets (want $((pairs + 40)): the fill, and one a pair)"
[ "$inv_failed" = 0 ] || { echo "FAIL: $inv_failed invalidation pair(s) failed" >&2; exit 1; }
[ "$igets" = $((pairs + 40)) ] || { echo "FAIL: a key fetched after its invalidation through the other burrow did not come from the origin" >&2; exit 1; }

echo "upgrade: $ok requests, $failed failed, $wrong wrong bodies; origin fetches during it: $((after - before)) (/o/5 fetched $post_gets time(s) in all)"
sed -n 's/^burrow cache: //p' "$T/cache-old.out" | sed 's/^/  old: /'
sed -n 's/^burrow cache: //p' "$T/cache-new.out" | sed 's/^/  new: /'
[ "$old_rc" = 0 ] || { echo "FAIL: the old cache process exited with $old_rc" >&2; exit 1; }
grep -q 'handed over; ending' "$T/cache-old.out" || { echo "FAIL: the old cache process did not hand over" >&2; exit 1; }
[ "$failed" = 0 ] || { echo "FAIL: $failed request(s) failed" >&2; exit 1; }
[ "$wrong" = 0 ] || { echo "FAIL: $wrong wrong bodies" >&2; exit 1; }
[ "$post_gets" -ge 2 ] && [ "$post_gets" -le 3 ] || { echo "FAIL: /o/5, invalidated during the hand-over, fetched $post_gets time(s) (want the fill and once or twice after)" >&2; exit 1; }
[ $((after - before)) = 0 ] || { echo "FAIL: $((after - before)) origin fetches of disk hits during the upgrade" >&2; exit 1; }
[ -S "$T/cache.sock" ] || { echo "FAIL: the socket is gone" >&2; exit 1; }
# The new process writes: new objects are stored.
w0=$(disk_stat $p1 written)
k=$((n + 1)); while [ $k -le $((n + 10)) ]; do curl -sf -o /dev/null "http://127.0.0.1:$p1/o/$k"; k=$((k + 1)); done
wait_written $((w0 + 10))
echo "PASS: upgraded under load; the new cache process writes"

# --- negative control: stop, then start -----------------------------------
cache_pid=$new_pid
new_pid=
start_load
sleep 1
before=$(origin_gets)
kill -TERM "$cache_pid"
wait "$cache_pid" 2>/dev/null || true
start_cache "$T/cache-again.out"
cache_pid=$last_pid
sleep 1
stop_load
after=$(origin_gets)
echo "control (stop, start): $ok requests, $failed failed, $wrong wrong; origin fetches: $((after - before))"
if [ $((after - before)) = 0 ]; then echo "FAIL: the control lost no disk hits: the check does not see them" >&2; exit 1; fi
echo "PASS: control: a stop and start loses disk hits"

# --- a successor killed once the stores are handed over --------------------
# The old process (frozen: it writes nothing more) ends with 1; a cache
# process started then opens the stores (the old one's final checkpoint)
# and the burrows' disk hits are still there.
"$burrow" cache -cfg "$T/burrow-$p1.zon" -take-over -test-take-over-pause 5000 > "$T/cache-doomed.out" 2>&1 &
new_pid=$!
i=0
until grep -q 'store(s) handed over' "$T/cache-doomed.out"; do
    i=$((i + 1))
    if [ $i -gt 200 ]; then cat "$T/cache-doomed.out" >&2; echo "FAIL: the stores were not handed over" >&2; exit 1; fi
    sleep 0.05
done
kill -9 "$new_pid"
wait "$new_pid" 2>/dev/null || true
new_pid=
rc=0; wait "$cache_pid" 2>/dev/null || rc=$?
cache_pid=
[ "$rc" = 1 ] || { cat "$T/cache-again.out" >&2; echo "FAIL: the old cache process, its successor killed, exited with $rc (want 1)" >&2; exit 1; }
start_cache "$T/cache-after.out"
cache_pid=$last_pid
grep -q 'record(s) replayed' "$T/cache-after.out" || { cat "$T/cache-after.out" >&2; echo "FAIL: the stores did not open" >&2; exit 1; }
sleep 1.5
before=$(origin_gets)
k=1; while [ $k -le $n ]; do curl -sf -o /dev/null "http://127.0.0.1:$p1/o/$k" || { echo "FAIL: /o/$k after the successor was killed" >&2; exit 1; }; k=$((k + 1)); done
after=$(origin_gets)
sed -n 's/^burrow: disk /  after: disk /p' "$T/cache-after.out"
[ $((after - before)) = 0 ] || { echo "FAIL: $((after - before)) origin fetches: the stores lost objects" >&2; exit 1; }
echo "PASS: a successor killed after the hand-over: the old process ends (1), a new one opens the stores with their objects"
