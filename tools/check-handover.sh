#!/bin/sh
# End-to-end check of a burrow handing over to its successor on SIGUSR2
# (docs/fast-restart.md, step 1; src/handover.zig):
#  - under load (tools/restart-load.py), a hand-over fails no request (one
#    on a kept-alive connection the drain closed is sent again on a new
#    one, as clients do); the old burrow exits 0, the successor serves on
#    the same port, its disk tier opens once the old one let the store go,
#    and it serves disk hits;
#  - an invalidation (POST, RFC 9111 4.4) in progress on the old burrow as
#    it hands over reaches the successor: a GET of the object through the
#    successor after the POST goes to the origin, not to the successor's
#    memory. Control: with forwarding off
#    (BURROW_TEST_HANDOVER_NO_FORWARD), the successor serves it from
#    memory;
#  - control: a stop and start fails requests.
#
# usage: tools/check-handover.sh   (after `zig build`; needs python3 and
# curl. BURROW_IO is passed on. STORE=DEVICE puts the main store on a
# block device, formatted over: a loop or RAM disk, never one with data.)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
burrow="$here/../zig-out/bin/burrow"
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
origin_pid= load_pid= fresh_pid= pids=
cleanup() {
    touch "$T/stop-load"
    for p in $load_pid $fresh_pid $origin_pid $pids $(cat "$T/pids" 2>/dev/null); do kill -9 "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    if [ -n "${KEEP:-}" ]; then echo "kept $T" >&2; else rm -rf "${T:?}"; fi
}
trap cleanup EXIT INT TERM
problems=0
ok() { echo "ok: $*"; }
problem() { echo "PROBLEM: $*"; problems=$((problems + 1)); }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
oport=$(free_port) port=$(free_port)

# The origin: /obj/SIZE/N as bench-origin.py; POST answered after 2 s;
# GETs of /p/N logged.
cat > "$T/origin.py" <<'PY'
import hashlib, http.server, sys, time
log = open(sys.argv[2], "a", buffering=1)
def rnd(size, n):
    out = bytearray()
    h = hashlib.sha256(n.encode()).digest()
    while len(out) < size:
        h = hashlib.sha256(h).digest()
        out += h
    return bytes(out[:size])
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def body(self, b, cc="max-age=3600"):
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", cc)
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        p = self.path.split("?")[0]
        if p.startswith("/p/"):
            log.write("GET %s\n" % p)
        if "/sg/" in p:
            time.sleep(2)
        if p.startswith("/obj/"):
            size = int(p.split("/")[2])
            return self.body(b"x" * size)
        if p.startswith("/rnd/"):
            _, _, size, n = p.split("/")
            return self.body(rnd(int(size), n))
        self.body(("object %s at %f" % (p, time.time())).encode())
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(n)
        if not self.headers.get("X-Quick"):
            time.sleep(5 if "/hold" in self.path else 2)
        self.body(b"posted", "no-store")
http.server.ThreadingHTTPServer.daemon_threads = True
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
: > "$T/origin.log"
python3 "$T/origin.py" "$oport" "$T/origin.log" &
origin_pid=$!
cat > "$T/remap.zon" <<ZON
.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000,
   .rules = .{ .{ .name = "o", .from = "http://127.0.0.1:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} } } }
ZON
if [ -n "${STORE:-}" ]; then
    store=$STORE
    "$burrow" -format-disk "$store" -avg-object 16K -force > /dev/null
else
    store=$T/store
    "$burrow" -format-disk "$store" 256M -avg-object 16K > /dev/null
fi
cat > "$T/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .remap_rules_file = "$T/remap.zon", .cache_size_bytes = 67108864,
   .disk = .{ .path = "$store", .state = "$T/store.state", .checkpoint_interval_s = 1 } }
ZON

start_burrow() { # LOG [env...]; waits for TIERS (default 1) tiers to open
    log=$1; shift
    env "$@" "$burrow" -cfg "$T/burrow.zon" > "$log" 2>&1 &
    first=$!
    echo "$first" >> "$T/pids"
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$port/_stats"; do
        i=$((i + 1)); [ $i -lt 500 ] || { cat "$log" >&2; echo "FAIL: burrow did not start" >&2; exit 1; }
        sleep 0.01
    done
    i=0
    until [ "${TIERS:-1}" -le "$(grep -c 'open after' "$log")" ]; do
        i=$((i + 1)); [ $i -lt 1000 ] || { cat "$log" >&2; echo "FAIL: the disk tier did not open" >&2; exit 1; }
        sleep 0.01
    done
}
# Waits for a process that is not this shell's child to end.
gone() { i=0; while kill -0 "$1" 2>/dev/null; do i=$((i + 1)); [ $i -lt 3000 ] || return 1; sleep 0.01; done; }
# The successor's pid, from the old burrow's log.
# SIGUSR2 to PID once the serving burrow's tier is open (one still
# opening refuses to hand over).
usr2() {
    i=0
    until stat_of objects > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
    kill -USR2 "$1"
}
# The newest successor's pid, from the log; handed_over counts them.
successor_of() { sed -n 's/^burrow: handed over to \([0-9]*\): draining$/\1/p' "$1" | tail -n 1; }
handed_over() { grep -c '^burrow: handed over to' "$1" || true; }
gets() { grep -c "^GET $1\$" "$T/origin.log" || true; }
stat_of() { # FIELD [CACHE]: a cache's disk stat (the default cache's)
    curl -s "http://127.0.0.1:$port/_stats" | python3 -I -c '
import json, sys
s = json.load(sys.stdin)
print([c for c in s["caches"] if c["name"] == sys.argv[2]][0]["disk"][sys.argv[1]])' "$1" "${2:-}"
}
# A process's open files but sockets (they come and go with the load),
# one a line, sorted: what a successor must have as a burrow started
# anew does (an fd inherited and not closed shows here).
files_of() {
    for f in /proc/"$1"/fd/*; do readlink "$f" || true; done 2>/dev/null | grep -v -e '^socket:' -e '\.out$' | sed 's/\[[0-9]*\]$//' | sort
}

# --- control: a stop and start under load -----------------------------
start_burrow "$T/b0.out"
files_of "$first" > "$T/files-fresh"
rm -f "$T/stop-load"
python3 -u "$here/restart-load.py" "$port" 4096 2000 0.9 8 "$T/stop-load" > "$T/load-control.out" 2>&1 &
load_pid=$!
python3 -u "$here/restart-load.py" "$port" 4096 2000 0.9 4 "$T/stop-load" fresh > "$T/load-control-fresh.out" 2>&1 &
fresh_pid=$!
sleep 2
kill -TERM "$first"; wait "$first" 2>/dev/null || true
start_burrow "$T/b1.out"
sleep 2
touch "$T/stop-load"; wait "$load_pid" || true; wait "$fresh_pid" || true; load_pid=
fail=$(awk '{ s += $3 } END { print s + 0 }' "$T/load-control.out" "$T/load-control-fresh.out")
if [ 0 -lt "$fail" ]; then ok "control: a stop and start failed $fail request(s)"; else problem "control: a stop and start failed nothing: the check does not see it"; fi

# --- a hand-over under load --------------------------------------------
old=$first
rm -f "$T/stop-load"
python3 -u "$here/restart-load.py" "$port" 4096 2000 0.9 8 "$T/stop-load" > "$T/load-handover.out" 2>&1 &
load_pid=$!
python3 -u "$here/restart-load.py" "$port" 4096 2000 0.9 4 "$T/stop-load" fresh > "$T/load-handover-fresh.out" 2>&1 &
fresh_pid=$!
sleep 2
# Under load descriptors close between the listing and their readlink:
# that one is skipped (under set -e, its failure had ended the loop, and
# every descriptor after it in name order was missed, the listening
# socket's too).
sockets_of() { for f in /proc/"$1"/fd/*; do readlink "$f" || true; done 2>/dev/null | grep '^socket:' | sort -u; }
sockets_of "$old" > "$T/sockets-old"
kill -USR2 "$old"
i=0
until [ -n "$(successor_of "$T/b1.out")" ]; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
sockets_of "$(successor_of "$T/b1.out")" > "$T/sockets-new"
rc=0; wait "$old" 2>/dev/null || rc=$?
new=$(successor_of "$T/b1.out")
[ -n "$new" ] || { cat "$T/b1.out" >&2; echo "FAIL: no successor" >&2; exit 1; }
echo "$new" >> "$T/pids"
sleep 2
touch "$T/stop-load"; wait "$load_pid" || true; wait "$fresh_pid" || true; load_pid=
reqs=$(awk '{ s += $2 } END { print s + 0 }' "$T/load-handover.out")
fail=$(awk '{ s += $3 } END { print s + 0 }' "$T/load-handover.out")
retried=$(awk '{ s += $4 } END { print s + 0 }' "$T/load-handover.out")
freqs=$(awk '{ s += $2 } END { print s + 0 }' "$T/load-handover-fresh.out")
ffail=$(awk '{ s += $3 } END { print s + 0 }' "$T/load-handover-fresh.out")
echo "hand-over: kept-alive $reqs answered, $fail failed, $retried retried; a connection each $freqs answered, $ffail failed"
[ "$fail" = 0 ] && ok "a hand-over under load failed no request on kept-alive connections" || problem "$fail request(s) failed across the hand-over"
[ "$ffail" = 0 ] && ok "a hand-over failed no new connection ($freqs)" || problem "$ffail new connection(s) failed across the hand-over"
[ "$rc" = 0 ] && ok "the old burrow exited 0" || problem "the old burrow exited $rc"
# Under load, the old burrow had client and parent connections: the
# successor shares only the listening socket with it.
shared=$(comm -12 "$T/sockets-old" "$T/sockets-new" | wc -l)
[ "$shared" = 1 ] && ok "the successor shares only the listening socket with the old burrow ($(wc -l < "$T/sockets-old") socket(s) open there)" || problem "the successor shares $shared socket(s) with the old burrow ($(wc -l < "$T/sockets-old") open there, $(wc -l < "$T/sockets-new") in the successor)"
kill -0 "$new" 2>/dev/null && ok "the successor ($new) serves" || problem "the successor is gone"
# The successor's output goes where the old one's did.
[ 2 -le "$(grep -c 'disk: open after' "$T/b1.out")" ] && ok "the successor's disk tier opened" || problem "the successor's disk tier did not open: $(tail -3 "$T/b1.out")"
h0=$(stat_of hits)
curl -sf -o /dev/null "http://127.0.0.1:$port/obj/4096/1"
curl -sf -o /dev/null "http://127.0.0.1:$port/obj/4096/1999"
sleep 0.5
[ "$h0" -lt "$(stat_of hits)" ] && ok "the successor serves disk hits" || problem "no disk hit on the successor"

# --- an invalidation in progress on the old burrow as it hands over ----
# forwarded MODE: 1 with forwarding, 0 without (control). Ends with the
# successor running, as `cur`.
invalidation() {
    mode=$1 key=/p/$2
    cur=$new
    if [ "$mode" = 0 ]; then
        # The control needs forwarding off in the burrow handing over:
        # restart it so (the store free first).
        kill -TERM "$cur"; gone "$cur"
        start_burrow "$T/c-$2.out" BURROW_TEST_HANDOVER_NO_FORWARD=1
        cur=$first
        log="$T/c-$2.out"
    else
        log="$T/b1.out"
    fi
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    [ "$(gets "$key")" = 1 ] || problem "$key: not cached before"
    # The POST, in progress on this burrow (the origin takes 2 s).
    curl -sf -o /dev/null -X POST -d x "http://127.0.0.1:$port$key" &
    post=$!
    sleep 0.3
    was=$(handed_over "$log")
    usr2 "$cur"
    # The successor serving: a GET now caches the object there (from the
    # origin: its disk is not open yet).
    i=0
    until [ "$was" -lt "$(handed_over "$log")" ]; do i=$((i + 1)); [ $i -lt 500 ] || break; sleep 0.01; done
    next=$(successor_of "$log")
    echo "$next" >> "$T/pids"
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    wait "$post" || problem "$key: the POST failed"
    before=$(gets "$key")
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    after=$(gets "$key")
    gone "$cur"
    new=$next
    [ "$before" -lt "$after" ]
}
if invalidation 1 1; then ok "an invalidation on the old burrow while it handed over reached the successor: the GET after it went to the origin"; else problem "the successor served an object invalidated on the old burrow"; fi
if invalidation 0 2; then problem "control: without forwarding the GET still went to the origin: the check does not see it"; else ok "control: without forwarding, the successor served the invalidated object"; fi

# --- a successor that cannot start: the old burrow goes on -----------
cur=$new
log="$T/c-2.out"
cp "$T/burrow.zon" "$T/burrow.zon.good"
echo '.{ .port = "not a port" }' > "$T/burrow.zon"
was=$(handed_over "$log")
usr2 "$cur"
i=0
until grep -q 'did not serve' "$log"; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
cp "$T/burrow.zon.good" "$T/burrow.zon"
if grep -q 'did not serve' "$log" && [ "$was" = "$(handed_over "$log")" ] && kill -0 "$cur" 2>/dev/null && curl -sf -o /dev/null "http://127.0.0.1:$port/obj/4096/1"; then
    ok "a successor that could not start: the old burrow still serves"
else
    problem "after a failed successor: $(tail -n 3 "$log")"
fi
# And it can hand over after that.
usr2 "$cur"
i=0
until [ "$was" -lt "$(handed_over "$log")" ]; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
next=$(successor_of "$log")
[ -n "$next" ] && echo "$next" >> "$T/pids"
gone "$cur" && [ -n "$next" ] && curl -sf -o /dev/null "http://127.0.0.1:$port/obj/4096/1" && ok "then a hand-over succeeds" || problem "no hand-over after a failed one"
cur=$next

# --- the successor's files: as a burrow started anew's ----------------
i=0
until stat_of objects > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
files_of "$cur" > "$T/files-successor"
if diff "$T/files-fresh" "$T/files-successor" > "$T/files.diff"; then ok "the successor has the files a burrow started anew has (no fd inherited and left open)"; else problem "the successor's files differ from a fresh burrow's: $(cat "$T/files.diff" | tr '\n' ' ')"; fi

# --- a successor stopped while its tier waits --------------------------
# A slow POST keeps the old burrow draining (and its store held); the
# successor fetches a key cached on disk again (noted), refuses a
# hand-over, and is stopped. It waits for its tier, drops the key from it
# and ends: a burrow started then does not serve the store's older copy.
# Stopped twice it does not wait, and killed (-9) it cannot (the old one
# is killed with it, or it would take over again): the next start reads the key from the file it was noted in. Control: with no such file
# (BURROW_TEST_NO_NOTED_FILE), the next start serves the older copy.
stopped_waiting() { # MODE (1: stop once; 0: twice; 9: kill -9) KEY
    mode=$1 key=/p/$2
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    sleep 1.5 # written to the store
    curl -sf -o /dev/null -X POST -d x "http://127.0.0.1:$port/p/slow$2" &
    post=$!
    sleep 0.3
    was=$(handed_over "$log")
    usr2 "$cur"
    i=0
    until [ "$was" -lt "$(handed_over "$log")" ]; do i=$((i + 1)); [ $i -lt 500 ] || break; sleep 0.01; done
    next=$(successor_of "$log")
    echo "$next" >> "$T/pids"
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    [ "$(gets "$key")" = 2 ] || problem "$key: not fetched again by the successor"
    refused=$(grep -c 'hand-over refused: a disk tier is still opening' "$log" || true)
    kill -USR2 "$next"
    sleep 0.2
    [ "$refused" -lt "$(grep -c 'hand-over refused: a disk tier is still opening' "$log" || true)" ] && ok "a successor refuses a hand-over while its tier opens" || problem "a successor handed over while its tier opened"
    if [ "$mode" = 9 ]; then kill -9 "$next" "$cur"; else kill -TERM "$next"; fi
    [ "$mode" = 0 ] && { sleep 0.1; kill -TERM "$next"; }
    wait "$post" || true
    gone "$cur"; gone "$next"
    if grep -q 'takes over again' "$log"; then problem "$key: the old burrow took over from a successor told to stop"; fi
    start_burrow "$T/d-$2.out" $hook
    cur=$first log="$T/d-$2.out"
    before=$(gets "$key")
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    [ "$before" -lt "$(gets "$key")" ]
}
# Twice: the stores passed, their freeze delayed (the successor's tier
# waits for it); and not passed (it waits for the old burrow to end).
k=4
for hook in BURROW_TEST_FREEZE_DELAY_MS=3000 BURROW_TEST_HANDOVER_NO_STORES=1; do
    how="stores passed"; [ "$hook" = BURROW_TEST_HANDOVER_NO_STORES=1 ] && how="stores not passed"
    kill -TERM "$cur"; gone "$cur"
    start_burrow "$T/d-$k.out" $hook
    cur=$first log="$T/d-$k.out"
    if stopped_waiting 1 $((k + 1)); then ok "$how: a successor stopped while its tier waited dropped the key changed meanwhile from it"; else problem "$how: a successor stopped while its tier waited left the store's older copy to be served"; fi
    for mode in 0 9; do
        what="stopped twice"; [ $mode = 9 ] && what="killed (-9)"
        if stopped_waiting $mode $((k + 2)); then ok "$how: a successor $what while its tier waited: the next start dropped the key changed meanwhile"; else problem "$how: a successor $what while its tier waited: the next start served the store's older copy"; fi
        k=$((k + 1))
    done
    given=$hook hook="$hook BURROW_TEST_NO_NOTED_FILE=1"
    kill -TERM "$cur"; gone "$cur"
    start_burrow "$T/d-n$k.out" $hook
    cur=$first log="$T/d-n$k.out"
    for mode in 0 9; do
        what="stopped twice"; [ $mode = 9 ] && what="killed (-9)"
        if stopped_waiting $mode $((k + 2)); then problem "$how: control: $what with no file of the keys, the key was still dropped: the check does not see it"; else ok "$how: control: $what with no file of the keys, the store's older copy is served"; fi
        k=$((k + 1))
    done
    hook=$given
    k=$((k + 3))
done

# The same of an invalidation: a POST through the successor, answered
# while its tier waits, then a kill -9. Control as above.
killed_after_post() { # KEY [ENV]: 0 if the next start went to the origin
    kill -TERM "$cur"; gone "$cur"
    log="$T/kp-$1.out" key=/p/kp$1
    start_burrow "$log" BURROW_TEST_FREEZE_DELAY_MS=5000 ${2:-}
    cur=$first
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    i=0
    until [ 1 -le "$(stat_of written)" ]; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
    usr2 "$cur"
    i=0
    until [ 0 -lt "$(handed_over "$log")" ]; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
    next=$(successor_of "$log")
    echo "$next" >> "$T/pids"
    curl -sf -o /dev/null -X POST -d x "http://127.0.0.1:$port$key" || problem "$key: the POST failed"
    [ "$(grep -c 'open after' "$log")" = 1 ] || problem "$key: the successor's tier opened before the POST was answered: nothing is checked"
    kill -9 "$next" "$cur" # both, or the old one takes over again
    gone "$cur"
    start_burrow "$T/kp-$1-after.out" ${2:-}
    cur=$first
    before=$(gets "$key")
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    [ "$before" -lt "$(gets "$key")" ]
}
if killed_after_post 1; then ok "invalidated while the successor's tier waited, then kill -9: the next start goes to the origin"; else problem "invalidated while the successor's tier waited, then kill -9: the next start served it"; fi
if killed_after_post 2 BURROW_TEST_NO_NOTED_FILE=1; then problem "control: with no file of the keys the next start still went to the origin: the check does not see it"; else ok "control: with no file of the keys, the next start served the invalidated object"; fi

# --- HTTPS and HTTP/2 across a hand-over --------------------------------
# Clients: HTTPS (HTTP/1.1) and h2 over TLS a connection each; h2 with
# prior knowledge on the plain port a connection each; and one h2
# connection over TLS kept for 300 requests at 100/s (the old burrow's
# GOAWAY sends the rest to a new one, RFC 9113 6.8). None may fail.
kill -TERM "$cur"; gone "$cur"
sport=$(free_port)
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key.pem" -out "$T/cert.pem" -days 2 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
cat > "$T/remap.zon" <<ZON
.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000,
   .rules = .{
     .{ .name = "s", .from = "https://127.0.0.1:$sport", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
     .{ .name = "o", .from = "http://127.0.0.1:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} } } }
ZON
cat > "$T/burrow.zon" <<ZON
.{ .port = $port, .https_port = $sport, .management_port = 0, .stats_path = "/_stats", .http2 = true,
   .cert_file = "$T/cert.pem", .key_file = "$T/key.pem",
   .remap_rules_file = "$T/remap.zon", .cache_size_bytes = 67108864,
   .disk = .{ .path = "$store", .checkpoint_interval_s = 1 } }
ZON
start_burrow "$T/t.out"
cur=$first
rm -f "$T/stop-load"
each() { # NAME CURL-ARGS URL-BASE: a connection a request until stop-load
    n=0
    while [ ! -e "$T/stop-load" ]; do
        n=$((n % 500 + 1))
        curl -sS -o /dev/null -w '%{http_code} %{http_version}\n' --max-time 10 $2 "$3/obj/4096/$n" >> "$T/tls-$1.txt" 2> "$T/tls-$1.err" || echo "000 curl-exit-$?: $(cat "$T/tls-$1.err")" >> "$T/tls-$1.txt"
    done
}
: > "$T/tls-https.txt"; : > "$T/tls-h2.txt"; : > "$T/tls-h2c.txt"
each https "-k --http1.1" "https://127.0.0.1:$sport" &
p1=$!
each h2 "-k --http2" "https://127.0.0.1:$sport" &
p2=$!
each h2c "--http2-prior-knowledge" "http://127.0.0.1:$port" &
p3=$!
urls=$(for n in $(seq 1 300); do printf -- '-o /dev/null https://127.0.0.1:%s/obj/4096/%s ' "$sport" "$n"; done)
# shellcheck disable=SC2086
curl -s -k --http2 --rate 100/s -w '%{http_code} %{http_version} %{num_connects} exit %{exitcode}, request %{urlnum}, after %{time_total} s: %{errormsg}\n' --max-time 30 $urls > "$T/tls-kept.txt" 2>&1 &
p4=$!
pids="$pids $p1 $p2 $p3 $p4"
sleep 1
was=$(handed_over "$T/t.out")
usr2 "$cur"
gone "$cur"
next=$(successor_of "$T/t.out")
echo "$next" >> "$T/pids"
sleep 1.5
touch "$T/stop-load"
wait "$p1" "$p2" "$p3" "$p4" || true
for c in https h2 h2c; do
    n=$(wc -l < "$T/tls-$c.txt")
    bad=$(grep -vc '^200 ' "$T/tls-$c.txt" || true)
    want=1.1; [ "$c" = https ] || want=2
    wrong=$(grep '^200 ' "$T/tls-$c.txt" | grep -vc " $want\$" || true)
    [ "$bad" = 0 ] && [ "$wrong" = 0 ] && [ 0 -lt "$n" ] && ok "$c across a hand-over: $n request(s), each on its own connection, none failed" || problem "$c across a hand-over: $bad of $n failed, $wrong not HTTP/$want: $(grep -v "^200 $want\$" "$T/tls-$c.txt" | sort | uniq -c | head -3 | tr '\n' ' ')"
done
kn=$(wc -l < "$T/tls-kept.txt")
kbad=$(grep -vc '^200 2 ' "$T/tls-kept.txt" || true)
kconns=$(awk '{ s += $3 } END { print s + 0 }' "$T/tls-kept.txt")
[ "$kn" = 300 ] && [ "$kbad" = 0 ] && ok "one kept h2 connection across a hand-over: 300 requests, none failed, on $kconns connection(s)" || problem "kept h2 across a hand-over: $kbad of $kn failed: $(grep -v '^200 2 ' "$T/tls-kept.txt" | head -3 | tr '\n' ' ')"
[ 2 -le "$kconns" ] && ok "the kept h2 connection moved to the successor" || problem "the kept h2 connection never moved ($kconns connection(s)): the hand-over did not reach it"
cur=$next

# Connections the old burrow accepted before the hand-over, their first
# request (and TLS handshake) sent only once it drains: each is served
# there, not closed. Idle HTTP/2 ones are told GOAWAY first (control: the
# unit test's, src/h2/conn.zig).
rm -f "$T/go"
python3 -I "$here/idle-h2.py" "$port" "$sport" 120 /obj/4096/7 > "$T/idle.txt" 2>&1 &
idle=$!
pids="$pids $idle"
i=0
until grep -q '^idle' "$T/idle.txt"; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
python3 -I "$here/preconnect.py" "$port" "$sport" "$T/go" /obj/4096/7 > "$T/pre.txt" 2>&1 &
pre=$!
pids="$pids $pre"
i=0
until grep -q '^connected' "$T/pre.txt"; do i=$((i + 1)); [ $i -lt 500 ] || break; sleep 0.01; done
sleep 0.2
was=$(handed_over "$T/t.out")
usr2 "$cur"
i=0
until [ "$was" -lt "$(handed_over "$T/t.out")" ]; do i=$((i + 1)); [ $i -lt 3000 ] || break; sleep 0.01; done
sleep 0.2
touch "$T/go"
wait "$pre" || true
wait "$idle" || true
[ "$(cat "$T/idle.txt")" = "idle
120 told" ] && ok "120 idle h2 connections: each told GOAWAY before it was closed, a request that crossed it refused" || problem "idle h2 connections at a hand-over: $(head -c 600 "$T/idle.txt" | tr '\n' ' ')"
gone "$cur"
next=$(successor_of "$T/t.out")
echo "$next" >> "$T/pids"
for c in plain https h2; do
    grep -q "^$c 200\$" "$T/pre.txt" && ok "a $c connection accepted before the hand-over, its first request sent during the drain, was served" || problem "a $c connection accepted before the hand-over was not served: $(grep "^$c " "$T/pre.txt")"
done
cur=$next

# --- systemd's notifications (sd_notify) --------------------------------
# A stand-in for systemd's notify socket logs each datagram with its
# sender's pid (SCM_CREDENTIALS): READY=1 from burrow as it serves; at a
# hand-over, MAINPID= naming the successor, from the old burrow (the
# main process, the only one NotifyAccess=main hears); the successor
# sends no READY=1 of its own.
cat > "$T/notify.py" <<'PY'
import socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
s.bind(sys.argv[1])
log = open(sys.argv[2], "a", buffering=1)
while True:
    msg, anc, _, _ = s.recvmsg(4096, socket.CMSG_SPACE(12))
    pid = [struct.unpack("iII", d)[0] for l, t, d in anc if t == socket.SCM_CREDENTIALS][0]
    log.write("%d %s\n" % (pid, msg.decode().replace("\n", " ")))
PY
: > "$T/notify.log"
python3 "$T/notify.py" "$T/notify.sock" "$T/notify.log" &
pids="$pids $!"
i=0; until [ -S "$T/notify.sock" ]; do i=$((i + 1)); [ $i -lt 500 ] || break; sleep 0.01; done
kill -TERM "$cur"; gone "$cur"
start_burrow "$T/n.out" NOTIFY_SOCKET="$T/notify.sock"
cur=$first
usr2 "$cur"
gone "$cur"
next=$(successor_of "$T/n.out")
echo "$next" >> "$T/pids"
sleep 0.3
grep -qx "$cur READY=1" "$T/notify.log" && ok "systemd: READY=1 from burrow as it serves" || problem "systemd: no READY=1 from $cur: $(cat "$T/notify.log")"
grep -q "^$cur MAINPID=$next " "$T/notify.log" && ok "systemd: at the hand-over, MAINPID=$next from the old burrow" || problem "systemd: no MAINPID=$next from $cur: $(cat "$T/notify.log")"
grep -q "^$next " "$T/notify.log" && problem "systemd: the successor sent: $(grep "^$next " "$T/notify.log")" || ok "systemd: the successor sent nothing (it is not the main process when it starts)"
cur=$next

# --- several stores (.paths) and several tiers (.disks) ----------------
kill -TERM "$cur"; gone "$cur"
first_set=$("$burrow" -format-disk "$T/s1" 64M -avg-object 16K 2>&1 | sed -n 's/.*set \([0-9a-f]*\)$/\1/p')
"$burrow" -format-disk "$T/s2" 64M -avg-object 16K -set "$first_set" > /dev/null
"$burrow" -format-disk "$T/s3" 64M -avg-object 16K -set "$first_set" > /dev/null
"$burrow" -format-disk "$T/live" 64M -avg-object 16K -cache live > /dev/null
cat > "$T/remap.zon" <<ZON
.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000,
   .rules = .{
     .{ .name = "live", .from = "http://127.0.0.1:$port/live/", .to = .{.{ .url = "http://127.0.0.1:$oport/" }}, .cache_name = "live" },
     .{ .name = "o", .from = "http://127.0.0.1:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} } } }
ZON
cat > "$T/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .remap_rules_file = "$T/remap.zon", .cache_size_bytes = 4194304, .file_mem_bytes = 4194304,
   .disks = .{
     .{ .paths = .{ "$T/s1", "$T/s2", "$T/s3" }, .state = "$T/set.state", .checkpoint_interval_s = 1 },
     .{ .path = "$T/live", .checkpoint_interval_s = 1 } } }
ZON
TIERS=2 start_burrow "$T/m.out"
cur=$first
for n in $(seq 1 300); do curl -sf -o /dev/null "http://127.0.0.1:$port/obj/4096/$n"; done
for n in $(seq 1 100); do curl -sf -o /dev/null "http://127.0.0.1:$port/live/obj/4096/$n"; done
sleep 2
objs=$(stat_of objects) live_objs=$(stat_of objects live)
rm -f "$T/stop-load"
python3 -u "$here/restart-load.py" "$port" 4096 300 0.9 4 "$T/stop-load" fresh > "$T/load-multi.out" 2>&1 &
fresh_pid=$!
sleep 1
was=$(handed_over "$T/m.out")
usr2 "$cur"
gone "$cur"
next=$(successor_of "$T/m.out")
echo "$next" >> "$T/pids"
i=0
until [ 4 -le "$(grep -c 'open after' "$T/m.out")" ]; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
sleep 1
touch "$T/stop-load"; wait "$fresh_pid" || true
mfail=$(awk '{ s += $3 } END { print s + 0 }' "$T/load-multi.out")
mreqs=$(awk '{ s += $2 } END { print s + 0 }' "$T/load-multi.out")
after=$(sed -n '/^burrow: handed over to/,$p' "$T/m.out")
[ "$mfail" = 0 ] && ok "several tiers: a hand-over failed no new connection ($mreqs)" || problem "several tiers: $mfail new connection(s) failed"
[ 4 -le "$(grep -c 'open after' "$T/m.out")" ] && ok "several tiers: both of the successor's tiers opened" || problem "several tiers: the successor's tiers did not both open: $(tail -n 4 "$T/m.out")"
if echo "$after" | grep -E '\(changed\)|emptied|now another store|started without it|missing: every store'; then problem "several tiers: the successor changed the set's members"; else ok "several tiers: the successor opened every store, the set unchanged"; fi
o2=$(stat_of objects) l2=$(stat_of objects live)
# Keys the successor kept or dropped while its tiers opened (the load
# fetches them again) are dropped from the disk as they open: those
# alone may be missing.
noted=$(echo "$after" | sed -n 's/.* \([0-9]*\) key(s) changed while the tier opened.*/\1/p' | awk '{ s += $1 } END { print s + 0 }')
[ "$objs" -le $((o2 + noted)) ] && [ "$live_objs" -le "$l2" ] && ok "several tiers: the successor has every object but the $noted changed while its tiers opened ($objs then $o2; live $live_objs then $l2)" || problem "several tiers: objects lost ($objs then $o2, $noted changed while opening; live $live_objs then $l2)"
cur=$next

# --- the old burrow reads its frozen stores as the successor writes ----
# A 16 MiB store of 48 objects of 256 KiB, each its own bytes; a memory
# cache of 1 MiB (so the old burrow's hits come from disk), and bodies
# not checked by their CRC: only the successor's write limit keeps the
# old burrow from serving what the successor wrote over them. Connections
# to the old burrow opened before the hand-over; the successor writes 8
# MiB, past the store's end and over the oldest objects; then each of the
# 48 is asked of the old burrow on one of those connections. Twice: with
# the tables passed (docs/index-size.md, step 6), the old burrow's index
# goes with them and its finds miss from the freeze on: all 48 come from
# the origin; and not passed (BURROW_TEST_HANDOVER_NO_TABLE, as for a
# store past the 64 passed), the old burrow reads its frozen store.
overlap() { # MODE: table (the tables passed) or none (BURROW_TEST_HANDOVER_NO_TABLE)
kill -TERM "$cur"; gone "$cur"
"$burrow" -format-disk "$T/lap" 16M -avg-object 64K -force > /dev/null
cat > "$T/remap.zon" <<ZON
.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000,
   .rules = .{ .{ .name = "o", .from = "http://127.0.0.1:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} } } }
ZON
cat > "$T/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .remap_rules_file = "$T/remap.zon", .cache_size_bytes = 1048576,
   .disk = .{ .path = "$T/lap", .checkpoint_interval_s = 1, .verify_bodies = false, .rewrite_window_pct = 0 } }
ZON
if [ "$1" = none ]; then start_burrow "$T/lap-$1.out" BURROW_TEST_HANDOVER_NO_TABLE=1; else start_burrow "$T/lap-$1.out"; fi
cur=$first
for n in $(seq 1 48); do curl -sf -o /dev/null "http://127.0.0.1:$port/rnd/262144/$n"; done
sleep 2
lap_objs=$(stat_of objects)
rm -f "$T/go-$1"
python3 -I "$here/overlap-reads.py" "$port" 262144 48 "$T/go-$1" "$T/lap-stats-$1.json" > "$T/lap-reads-$1.txt" 2>&1 &
reads=$!
pids="$pids $reads"
i=0
until grep -q '^connected' "$T/lap-reads-$1.txt"; do i=$((i + 1)); [ $i -lt 500 ] || break; sleep 0.01; done
h0=$(stat_of hits) m0=$(stat_of misses)
opened=$(grep -c 'open after' "$T/lap-$1.out")
usr2 "$cur"
i=0
until [ "$opened" -lt "$(grep -c 'open after' "$T/lap-$1.out")" ]; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
next=$(successor_of "$T/lap-$1.out")
echo "$next" >> "$T/pids"
kill -0 "$cur" 2>/dev/null && ok "overlap ($1): the successor's tier opened while the old burrow still ran" || problem "overlap ($1): the old burrow was gone before the successor's tier opened"
for n in $(seq 101 132); do curl -sf -o /dev/null "http://127.0.0.1:$port/rnd/262144/$n"; done
sleep 2
# The old burrow still drains (it reads behind the successor's limits):
# the successor does not hand over in turn.
refused=$(grep -c 'is still draining' "$T/lap-$1.out" || true)
kill -USR2 "$next"
sleep 0.3
[ "$refused" -lt "$(grep -c 'is still draining' "$T/lap-$1.out" || true)" ] && ok "overlap ($1): a successor refuses a hand-over while the burrow before it still drains" || problem "overlap ($1): a successor handed over while the burrow before it still drained"
touch "$T/go-$1"
wait "$reads" || true
gone "$cur"
lok=$(grep -c ' ok$' "$T/lap-reads-$1.txt" || true)
lwrong=$(grep -c ' wrong$' "$T/lap-reads-$1.txt" || true)
lfail=$(grep -c ' fail' "$T/lap-reads-$1.txt" || true)
lap_stats=$(python3 -I -c '
import json, sys
d = [c for c in json.load(open(sys.argv[1]))["caches"] if c["name"] == ""][0]["disk"]
print(d["hits"] - int(sys.argv[2]), d["misses"] - int(sys.argv[3]))' "$T/lap-stats-$1.json" "$h0" "$m0" 2>/dev/null || echo "0 0")
dh=${lap_stats% *} dm=${lap_stats#* }
echo "overlap ($1): $lap_objs objects; the old burrow answered $lok right, $lwrong wrong, $lfail failed; $dh from its disk, $dm disk misses"
[ "$lwrong" = 0 ] && [ "$lfail" = 0 ] && [ "$lok" = 48 ] && ok "overlap ($1): every object the old burrow served as the successor wrote its store was its own bytes ($lok)" || problem "overlap ($1): $lwrong wrong and $lfail failed of 48: $(grep -v ' ok$' "$T/lap-reads-$1.txt" | head -3 | tr '\n' ' ')"
if [ "$1" = none ]; then
    [ 1 -le "$dh" ] && [ 1 -le "$dm" ] && ok "overlap ($1): the old burrow served hits from its frozen store ($dh), and missed those the successor wrote over ($dm)" || problem "overlap ($1): the check did not exercise both: $dh disk hits, $dm disk misses in the old burrow"
else
    [ "$dh" = 0 ] && ok "overlap ($1): the table passed, the old burrow found nothing in its store ($dm disk misses), and fetched all 48 again" || problem "overlap ($1): the table passed, the old burrow still found $dh in its store"
fi
cur=$next
}
overlap table
# The control of the table's run: with the tables not passed, the old
# burrow finds keys in its frozen store (and the limits are checked).
overlap none
# Once it has ended, the successor hands over.
sleep 0.2
was=$(handed_over "$T/lap-none.out")
usr2 "$cur"
i=0
until [ "$was" -lt "$(handed_over "$T/lap-none.out")" ]; do i=$((i + 1)); [ $i -lt 500 ] || break; sleep 0.01; done
[ "$was" -lt "$(handed_over "$T/lap-none.out")" ] && ok "once the burrow before it ended, the successor hands over" || problem "the successor did not hand over once the burrow before it ended"
next=$(successor_of "$T/lap-none.out")
echo "$next" >> "$T/pids"
gone "$cur"
cur=$next

# --- a keep on the old burrow after it froze its stores -----------------
# An object stored; then fetched again on the old burrow (no-cache), its
# answer slow enough to come after the freeze, when the old burrow's keep
# no longer reaches its stores. The successor must not serve the stores'
# older copy: a GET through it goes to the origin. Control: forwarding
# off, the successor serves the stores' copy.
keep_after_freeze() { # KEY [ENV]: 0 if the successor went to the origin
    kill -TERM "$cur"; gone "$cur"
    start_burrow "$T/k-$1.out" ${2:-}
    cur=$first
    key=/p/sg/$1
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    sleep 1.5
    curl -sf -o /dev/null -H 'Cache-Control: no-cache' "http://127.0.0.1:$port$key" &
    get=$!
    sleep 0.3
    was=$(handed_over "$T/k-$1.out") opened=$(grep -c 'open after' "$T/k-$1.out")
    usr2 "$cur"
    i=0
    until [ "$opened" -lt "$(grep -c 'open after' "$T/k-$1.out")" ]; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
    next=$(successor_of "$T/k-$1.out")
    echo "$next" >> "$T/pids"
    wait "$get" || true
    before=$(gets "$key")
    curl -sf -o /dev/null "http://127.0.0.1:$port$key"
    after=$(gets "$key")
    gone "$cur"
    cur=$next
    [ "$before" -lt "$after" ]
}
if keep_after_freeze 1; then ok "a keep on the old burrow after the freeze: the successor fetched the key again"; else problem "a keep on the old burrow after the freeze: the successor served the stores' older copy"; fi
if keep_after_freeze 2 BURROW_TEST_HANDOVER_NO_FORWARD=1; then problem "control: without forwarding, the successor still fetched the key again: the check does not see it"; else ok "control: without forwarding, the successor served the stores' older copy"; fi

# --- the table passed with the stores (docs/index-size.md, step 6) ------
# Objects stored, then a hand-over: the successor maps the table the old
# burrow passed, loads no checkpoint, and serves them from disk. Control:
# the stores passed without their tables (BURROW_TEST_HANDOVER_NO_TABLE):
# the successor loads the freeze's checkpoint.
table_passed() { # NAME [ENV]: 0 if the successor took the table; its open line in $T/t-NAME.line
    kill -TERM "$cur"; gone "$cur"
    start_burrow "$T/t-$1.out" ${2:-}
    cur=$first
    for j in 1 2 3 4 5 6 7 8; do curl -sf -o /dev/null "http://127.0.0.1:$port/p/tp/$1/$j"; done
    sleep 1.5
    opened=$(grep -c 'open after' "$T/t-$1.out")
    usr2 "$cur"
    i=0
    until [ "$opened" -lt "$(grep -c 'open after' "$T/t-$1.out")" ]; do i=$((i + 1)); [ $i -lt 1000 ] || break; sleep 0.01; done
    next=$(successor_of "$T/t-$1.out")
    echo "$next" >> "$T/pids"
    gone "$cur"
    cur=$next
    before=$(gets "/p/tp/$1/1")
    h0=$(stat_of hits)
    for j in 1 2 3 4 5 6 7 8; do curl -sf -o /dev/null "http://127.0.0.1:$port/p/tp/$1/$j"; done
    sleep 0.3
    t_hits=$(($(stat_of hits) - h0))
    [ "$before" = "$(gets "/p/tp/$1/1")" ] || t_hits=0
    grep "^burrow: disk '" "$T/t-$1.out" | tail -n 1 > "$T/t-$1.line"
    grep -q '; table passed' "$T/t-$1.line"
}
if table_passed 1; then ok "the successor took the table passed: $(sed 's/.*object(s); //' "$T/t-1.line")"; else problem "the successor did not take the table passed: $(cat "$T/t-1.line")"; fi
[ 8 -le "$t_hits" ] && ok "and served all 8 objects from disk" || problem "the successor served $t_hits of 8 objects from disk"
if table_passed 2 BURROW_TEST_HANDOVER_NO_TABLE=1; then problem "control: without the tables passed, the successor still took one: the check does not see it"; else ok "control: without the tables passed, the successor loaded a checkpoint: $(sed 's/.*object(s); //' "$T/t-2.line")"; fi
[ 8 -le "$t_hits" ] && ok "and served all 8 objects from disk" || problem "the successor served $t_hits of 8 objects from disk"

# --- the successor killed (-9) at each stage ---------------------------
# Before it says ready, and before it says serving (it has been told to
# accept): the old burrow goes on, its disk hits too, and hands over
# later. Once it serves, the old one takes over again if it still drains
# (below); ended, it cannot: nothing serves until a burrow is started,
# which then has every object from disk.
sweep() { # LAST: GETs the origin saw for /p/ks/1 to LAST through burrow
    n0=$(grep -c '^GET /p/ks/' "$T/origin.log" || true)
    bad=0
    for j in $(seq 1 "$1"); do curl -sf -o /dev/null "http://127.0.0.1:$port/p/ks/$j" || bad=$((bad + 1)); done
    echo $(($(grep -c '^GET /p/ks/' "$T/origin.log" || true) - n0 + 100 * bad))
}
until_log() { i=0; until [ "$3" -lt "$(grep -c "$2" "$1" || true)" ]; do i=$((i + 1)); [ $i -lt 1500 ] || return 1; sleep 0.01; done; }
written_to() { i=0; until [ "$1" -le "$(stat_of written)" ]; do i=$((i + 1)); [ $i -lt 1000 ] || return 1; sleep 0.01; done; }
kill -TERM "$cur"; gone "$cur"
start_burrow "$T/ks-fill.out"
cur=$first
got=$(sweep 8)
[ "$got" = 8 ] && written_to 8 || problem "killed at each stage: the fill: $got GETs at the origin, not 8"
for stage in ready serving; do
    kill -TERM "$cur"; gone "$cur"
    log="$T/ks-$stage.out"
    start_burrow "$log" BURROW_TEST_SUCCESSOR_PAUSE=$stage
    cur=$first
    usr2 "$cur"
    if until_log "$log" "waits before '$stage'" 0; then
        next=$(sed -n "s/^burrow: test: successor \([0-9]*\) waits before.*/\1/p" "$log" | tail -n 1)
        kill -9 "$next"
        until_log "$log" 'did not serve' 0 || true
        got=$(sweep 8)
        [ "$got" = 0 ] && kill -0 "$cur" 2>/dev/null && [ "$(handed_over "$log")" = 0 ] && ok "a successor killed before it says $stage: the old burrow serves on, all 8 objects from disk" || problem "a successor killed before it says $stage: $got of 8 asked again (100 a failure): $(tail -n 2 "$log")"
    else
        problem "no successor waited before '$stage': $(tail -n 2 "$log")"
    fi
done
# Once serving, its tier open, the old one ended.
kill -TERM "$cur"; gone "$cur"
log="$T/ks-gone.out"
start_burrow "$log"
cur=$first
usr2 "$cur"
until_log "$log" '^burrow: handed over to' 0 || problem "gone: no hand-over"
next=$(successor_of "$log")
echo "$next" >> "$T/pids"
until_log "$log" 'open after' 1 || problem "the successor's tier did not open"
curl -sf -o /dev/null "http://127.0.0.1:$port/p/ks/9"
written_to 1 || problem "the successor wrote nothing"
gone "$cur"
kill -9 "$next"; gone "$next"
if curl -s -o /dev/null "http://127.0.0.1:$port/_stats"; then problem "the successor killed, the old burrow ended: the port still answers"; else echo "known: the successor killed once the old burrow has ended: nothing serves until a burrow is started"; fi
start_burrow "$T/ks-gone-after.out"
cur=$first
got=$(sweep 9)
[ "$got" = 0 ] && ok "a successor killed once the old burrow ended: a burrow started then has all 9 objects from disk" || problem "a successor killed once the old burrow ended: $got of 9 asked again (100 a failure): $(grep "^burrow: disk '" "$T/ks-gone-after.out")"

# --- the old burrow takes over again -----------------------------------
# The successor killed (-9) while a request keeps the old burrow draining,
# before the stores are frozen (WHEN unfrozen) or with the successor's tier
# open. An object stored and then invalidated through the successor, which
# does not say so to the old one: its copies in the old one's memory and
# (unfrozen) in the stores must not be served. A second one (inval2) is
# asked for only once the tier is open again, so that the stores could
# serve it. Sets: t_first (the first
# request after the kill, 0 if answered), t_inval, t_inval2 and t_held (1 if
# the objects invalidated through the successor, and the one by the
# request held, were fetched again), t_asked (of 8 others, how many the origin was
# asked for again), t_ports (the HTTPS and management ports that answer).
tsport=$(free_port) tmport=$(free_port)
cat > "$T/remap.zon" <<ZON
.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000,
   .rules = .{
     .{ .name = "s", .from = "https://127.0.0.1:$tsport", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
     .{ .name = "o", .from = "http://127.0.0.1:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} } } }
ZON
cat > "$T/burrow.zon" <<ZON
.{ .port = $port, .https_port = $tsport, .management_port = $tmport, .stats_path = "/_stats",
   .cert_file = "$T/cert.pem", .key_file = "$T/key.pem",
   .remap_rules_file = "$T/remap.zon", .cache_size_bytes = 67108864,
   .disk = .{ .path = "$store", .state = "$T/store.state", .checkpoint_interval_s = 1 } }
ZON
asked_again() { # KEY: 1 if a GET of it went to the origin
    n0=$(gets "$1")
    curl -sf -o /dev/null "http://127.0.0.1:$port$1" || true
    if [ "$n0" -lt "$(gets "$1")" ]; then echo 1; else echo 0; fi
}
take_over() { # NAME WHEN [ENV...]
    tag=$1 when=$2; shift 2
    kill -TERM "$cur"; gone "$cur"
    log="$T/to-$tag.out"
    delay=; [ "$when" = unfrozen ] && delay=BURROW_TEST_FREEZE_DELAY_MS=3000
    start_burrow "$log" $delay "$@"
    cur=$first
    w0=$(stat_of written)
    for j in 1 2 3 4 5 6 7 8 inval inval2 hold; do curl -sf -o /dev/null "http://127.0.0.1:$port/p/to/$tag/$j"; done
    written_to $((w0 + 11)) || problem "take-over ($tag): the fill was not written"
    curl -s -o /dev/null -w '%{http_code}' -X POST -d x "http://127.0.0.1:$port/p/to/$tag/hold" > "$T/to-$tag.held" &
    held=$!
    sleep 0.3 # on its way to the origin
    usr2 "$cur"
    until_log "$log" '^burrow: handed over to' 0 || problem "take-over ($tag): no hand-over"
    next=$(successor_of "$log")
    echo "$next" >> "$T/pids"
    opened=1
    if [ "$when" = open ]; then
        until_log "$log" 'open after' 1 || problem "take-over ($tag): the successor's tier did not open"
        opened=2
    fi
    for j in inval inval2; do
        curl -sf -o /dev/null -X POST -H 'X-Quick: 1' -d x "http://127.0.0.1:$port/p/to/$tag/$j" || problem "take-over ($tag): the POST failed"
    done
    [ "$(grep -c 'open after' "$log")" = $opened ] || problem "take-over ($tag): the successor's tier opened too soon"
    kill -9 "$next"
    t_first=0
    curl -sf -o /dev/null --max-time 10 "http://127.0.0.1:$port/_stats" || t_first=$?
    [ "$t_first" = 0 ] || { wait "$held" || true; gone "$cur"; start_burrow "$T/to-$tag-after.out"; cur=$first; return 0; }
    t_inval=$(asked_again "/p/to/$tag/inval")
    kill -USR2 "$cur" # refused, whichever comes first: the tier opening, or the request held
    t_refused=0; until_log "$log" 'hand-over refused' 0 && t_refused=1
    until_log "$log" 'open after' $opened || problem "take-over ($tag): the tier did not open again: $(tail -n 3 "$log")"
    t_inval2=$(asked_again "/p/to/$tag/inval2")
    t_asked=0
    for j in 1 2 3 4 5 6 7 8; do t_asked=$((t_asked + $(asked_again "/p/to/$tag/$j"))); done
    t_ports=0
    curl -sfk -o /dev/null "https://127.0.0.1:$tsport/p/to/$tag/1" && t_ports=$((t_ports + 1))
    curl -s -o /dev/null "http://127.0.0.1:$tmport/" && t_ports=$((t_ports + 1))
    wait "$held" || true
    t_held=$(asked_again "/p/to/$tag/hold")
}
for when in unfrozen open; do
    take_over $when $when
    if [ "$t_first" = 0 ]; then
        ok "the successor killed ($when) while the old burrow drains: the next request is answered"
        [ "$t_inval$t_inval2" = 11 ] && ok "taken over ($when): objects invalidated through the successor are fetched again, before the tier opens and after" || problem "taken over ($when): an object invalidated through the successor was served (fetched again before the tier opened: $t_inval, after: $t_inval2)"
        [ "$t_asked" = 0 ] && ok "taken over ($when): all 8 others served from disk" || problem "taken over ($when): $t_asked of 8 asked for again"
        [ "$t_held" = 1 ] && [ "$(cat "$T/to-$when.held")" = 200 ] && ok "taken over ($when): the request held was answered, and what it invalidated is fetched again" || problem "taken over ($when): the request held: status $(cat "$T/to-$when.held"), its object fetched again: $t_held"
        [ "$t_refused" = 1 ] && [ "$t_ports" = 2 ] && ok "taken over ($when): HTTPS and the management port answer; a hand-over waits for what came before" || problem "taken over ($when): $t_ports of 2 other ports answer, hand-over refused: $t_refused"
    else problem "the successor killed ($when) while the old burrow drains: the next request failed (curl $t_first): $(tail -n 3 "$log")"; fi
    # Invalidated since: not served by a burrow started later.
    curl -sf -o /dev/null -X POST -H 'X-Quick: 1' -d x "http://127.0.0.1:$port/p/to/$when/1" || problem "taken over ($when): a POST failed"
    # And it hands over again, to a successor with its stores.
    was=$(handed_over "$log") opened=$(grep -c 'open after' "$log")
    i=0
    until [ "$was" -lt "$(handed_over "$log")" ]; do
        kill -USR2 "$cur" 2>/dev/null || true
        i=$((i + 1)); [ $i -lt 20 ] || break
        until_log "$log" '^burrow: handed over to' "$was" && break
    done
    until_log "$log" 'open after' "$opened" || problem "taken over ($when): the next successor's tier did not open"
    gone "$cur"
    cur=$(successor_of "$log")
    echo "$cur" >> "$T/pids"
    if [ "$was" -lt "$(handed_over "$log")" ] && [ "$(asked_again "/p/to/$when/2")" = 0 ] && [ "$(asked_again "/p/to/$when/1")" = 1 ]; then ok "taken over ($when): it hands over again, its objects and its invalidations with it"; else problem "taken over ($when): the next hand-over: $(tail -n 3 "$log")"; fi
done
take_over off open BURROW_TEST_NO_TAKE_OVER=1
[ "$t_first" = 0 ] && problem "control: no take-over, and the request after the kill was answered: the check does not see it" || ok "control: with no take-over, the request after the kill fails (curl $t_first)"
take_over memory open BURROW_TEST_TAKE_OVER_KEEP_MEMORY=1
[ "$t_inval" = 0 ] && ok "control: memory kept, the object invalidated through the successor is served" || problem "control: memory kept, the invalidated object was still fetched again: the check does not see it"
take_over nofile unfrozen BURROW_TEST_NO_NOTED_FILE=1
[ "$t_inval2" = 0 ] && ok "control: with no file of the successor's keys, the stores' copy of the object it invalidated is served" || problem "control: with no file of the successor's keys, the object was still fetched again: the check does not see it"

# Every burrow that ended checked its memory (a debug build).
if grep -l 'leaked' "$T"/*.out; then problem "a burrow leaked memory: $(grep -h -m1 -A3 leaked "$T"/*.out | grep src/ | head -3)"; else ok "no burrow leaked memory"; fi

echo
if [ $problems -eq 0 ]; then echo "check-handover: all passed"; else echo "check-handover: $problems problem(s)"; exit 1; fi
