#!/bin/sh
# End-to-end check of cache behaviour that the cache-tests suite cannot
# see:
#  - stale-while-revalidate (RFC 5861 §3): a stale hit within the window
#    is answered at once, from the cache, while one validation runs in the
#    background, however many stale hits come meanwhile; the next request
#    gets what it fetched. Where rules act on the parent's request, the
#    stale response is validated first, as any other.
#  - Vary (RFC 9111 §4.1): a response for each combination of the values
#    of the fields Vary names is kept at once, in memory and on disk; an
#    unsafe request's invalidation (§4.4) drops all of them, and so does a
#    response varying on other fields.
#  - fields a client's Connection names (RFC 9110 §7.6.1): taken off as the
#    request comes, so that the response made without them is not kept as
#    the variant for them, and what burrow and its rules send stays (control:
#    taken off as the parent is asked).
#  - a malformed Cache-Control ("private; max-age=60"): not stored for all
#    when it seems to say so (control: passed over, it is).
#  - a response that sets a cookie is not stored, whole, streamed or by a
#    304, and nobody waits for the next (control: store_set_cookie, and all
#    get the first client's); without the cookie, taken off by a rule, it is.
#  - a memory cache split by size (ram_small_object_bytes): small objects
#    keep their part while large ones pass through; in one list
#    (control) they are pushed out. A share out of range is refused, and
#    so is a small part too small for the largest small object.
#  - collapsed requests (RFC 9111 §4): a burst for a URL whose response
#    may not be stored waits for the first response, once; the next bursts
#    go to the parent at once (control: they wait each time). Once the
#    response may be stored, a burst makes one fetch again; and so it
#    does after a 404 not to be stored, for what was asked for early.
#    Requests with `no-store` (§5.2.1.5) go to the parent at once, and
#    hold up no other (control: they do both). They still join another's
#    fetch, make one validation of a stale response, and share an error
#    where the rule does.
#
# usage: tools/check-cache.sh   (after `zig build`; needs python3 and
# curl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18970  # burrow
oport=18971 # origin
problems=0
bpid=
opid=
cleanup() {
  if [ -n "$bpid" ]; then kill "$bpid" 2>/dev/null || true; fi
  if [ -n "$opid" ]; then kill "$opid" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

ok() { echo "ok: $*"; }
problem() {
  echo "PROBLEM: $*"
  problems=$((problems + 1))
}
expect() { # NAME GOT WANT
  if [ "$2" = "$3" ]; then ok "$1"; else problem "$1: got '$2', want '$3'"; fi
}

cd "$tmp"
# GET /swr/NAME: a new body each fetch ("NAME:N", N counting NAME's
# fetches), after `delay` seconds. GET /vary/NAME: at once,
# "NAME:VALUE:N", with `Vary: FIELD`, FIELD the request's X-By or else
# Foo, and VALUE the request's FIELD. POST /vary/NAME: a 200, not stored.
# GET /nostore/NAME: as /swr/, not to be stored; GET /turns/NAME: the first
# not to be stored, the next kept for a second; GET /early/NAME: the same,
# the first a 404. GET /etag/NAME: kept for a second, then a 304; GET
# /err/NAME: a 503 not to be stored.
# GET /cc/NAME/VALUE: "NAME:N", old enough to be kept for hours by its
# Last-Modified, with Cache-Control: VALUE.
# GET /cookie/NAME[/BYTES]: a second later, kept for an hour, with the
# cookie id=N; GET /later/NAME: kept for a second, with no cookie until it
# is validated: the 304 has one.
# GET /size/NAME/BYTES: BYTES bytes, kept for an hour. GET /count/NAME:
# how many fetches of NAME there were.
cat > origin.py <<'PY'
import http.server, sys, threading, time, urllib.parse
counts = {}
lock = threading.Lock()
delay = float(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def out(self, hdrs, b):
        self.send_response(200)
        for k, v in hdrs: self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        p = u.path.strip("/").split("/")
        if p[0] == "count":
            with lock: n = counts.get(p[1], 0)
            return self.out([("Cache-Control", "no-store")], str(n).encode())
        with lock:
            n = counts[p[1]] = counts.get(p[1], 0) + 1
        if p[0] == "size":
            return self.out([("Cache-Control", "max-age=3600")], b"x" * int(p[2]))
        if p[0] == "vary":
            by = self.headers.get("X-By", "Foo")
            v = self.headers.get(by, "-")
            return self.out([("Cache-Control", "max-age=3600"), ("Vary", by)], b"%s:%s:%d" % (p[1].encode(), v.encode(), n))
        if p[0] == "cc":
            return self.out([("Cache-Control", urllib.parse.unquote(p[2])), ("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")], b"%s:%d" % (p[1].encode(), n))
        time.sleep(delay)
        if p[0] == "nostore" or (p[0] == "turns" and n == 1):
            return self.out([("Cache-Control", "no-store")], b"%s:%d" % (p[1].encode(), n))
        if p[0] == "cookie":
            size = int(p[2]) if len(p) == 3 else 2
            return self.out([("Cache-Control", "max-age=3600"), ("ETag", '"%d"' % n), ("Set-Cookie", "id=%d" % n)], b"x" * size)
        if p[0] == "later":
            if self.headers.get("If-None-Match"):
                self.send_response(304); self.send_header("ETag", '"e"'); self.send_header("Set-Cookie", "id=%d" % n)
                self.send_header("Cache-Control", "max-age=3600")
                return self.end_headers()
            return self.out([("Cache-Control", "max-age=1"), ("ETag", '"e"')], b"%s:%d" % (p[1].encode(), n))
        if p[0] == "err":
            self.send_response(503); self.send_header("Cache-Control", "no-store"); self.send_header("Content-Length", "0")
            return self.end_headers()
        if p[0] == "etag":
            if self.headers.get("If-None-Match"):
                with lock: counts[p[1] + "-304"] = counts.get(p[1] + "-304", 0) + 1
                self.send_response(304); self.send_header("ETag", '"e"'); self.send_header("Cache-Control", "max-age=1")
                return self.end_headers()
            return self.out([("Cache-Control", "max-age=1"), ("ETag", '"e"')], b"%s:%d" % (p[1].encode(), n))
        if p[0] == "early" and n == 1:
            self.send_response(404); self.send_header("Cache-Control", "no-store"); self.send_header("Content-Length", "0")
            return self.end_headers()
        if p[0] in ("turns", "early"):
            return self.out([("Cache-Control", "max-age=1")], b"%s:%d" % (p[1].encode(), n))
        self.out([("Cache-Control", "max-age=4, stale-while-revalidate=60")], b"%s:%d" % (p[1].encode(), n))
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.out([("Cache-Control", "no-store")], b"posted")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 -I origin.py $oport 1 &
opid=$!
for _ in $(seq 50); do
  curl -s -o /dev/null "http://127.0.0.1:$oport/count/x" && break
  sleep 0.1
done

cat > send.zig <<'RULES'
const burrow = @import("burrow");

pub fn send_request(sreq: burrow.ServerRequest) void {
    sreq.setHeader("X-Sent-By", "rules");
}
RULES
cat > strip.zig <<'RULES'
const burrow = @import("burrow");

pub fn read_response(resp: burrow.ServerResponse) void {
    resp.rmHeader("Set-Cookie");
}
RULES
cat > remap.zon <<ZON
.{
    .retry_num = 0,
    .timeout_ms = 5000,
    .header_timeout_ms = 5000,
    .retry_codes = .{},
    .range_miss = .full,
    .parent_selection = .consistent_hash,
    .rules = .{
        .{ .name = "c", .from = "http://c.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "r", .from = "http://r.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }},
           .rules_file = "$tmp/send.zig" },
        .{ .name = "e", .from = "http://e.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }}, .share_errors = true },
        .{ .name = "k", .from = "http://k.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }}, .store_set_cookie = true },
        .{ .name = "s", .from = "http://s.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }},
           .rules_file = "$tmp/strip.zig" },
    },
}
ZON
mem= # more of burrow.zon's keys
config() { # [DISK-STORE]: burrow.zon, with that disk tier
  disk=
  if [ $# -ge 1 ]; then disk=".disk = .{ .path = \"$1\", .checkpoint_interval_s = 1 },"; fi
  cat > burrow.zon <<ZON
.{
    .port = $port,
    .https_port = 0,
    .management_port = 0,
    .remap_rules_file = "remap.zon",
    $disk
    $mem
}
ZON
}
start() { # [VAR=VALUE...]: with those in its environment
  opened=$(grep -c ': open after' burrow.log || true)
  env "$@" "$burrow" -cfg burrow.zon >> burrow.log 2>&1 &
  bpid=$!
  for _ in $(seq 100); do
    # A disk tier opens after the ports: until then nothing comes from it.
    if curl -s -o /dev/null "http://127.0.0.1:$port/" &&
      { [ -z "$disk" ] || [ "$opened" -lt "$(grep -c ': open after' burrow.log)" ]; }; then return 0; fi
    sleep 0.1
  done
  problem "burrow did not start"; cat burrow.log; exit 1
}
stop() { # a clean stop: the disk tier writes what it has queued
  kill "$bpid" 2>/dev/null; wait "$bpid" 2>/dev/null || true; bpid=
}

get() { # HOST PATH [FIELD]: "BODY SECONDS"
  curl -s -m 10 -H "Host: $1" ${3:+-H "$3"} -w ' %{time_total}' "http://127.0.0.1:$port$2"
}
fast() { # "BODY SECONDS": the body, and whether it came in under half a second
  echo "$1" | awk '{ print $1, ($2 < 0.5 ? "fast" : "slow") }'
}
count() { curl -s "http://127.0.0.1:$oport/count/$1"; }
foo() { # NAME FOO-VALUE [VARY-FIELD]: the body for that request
  curl -s -m 10 -H "Host: c.test" -H "Foo: $2" -H "X-By: ${3:-Foo}" "http://127.0.0.1:$port/vary/$1"
}
post() { curl -s -m 10 -H "Host: c.test" -d x "http://127.0.0.1:$port/vary/$1"; }

config
start

# --- stale-while-revalidate ---

expect "swr: a miss waits on the parent" "$(fast "$(get c.test /swr/a)")" "a:1 slow"
sleep 5
expect "swr: stale, within the window: served at once" "$(fast "$(get c.test /swr/a)")" "a:1 fast"
sleep 0.3
expect "swr: validated in the background" "$(count a)" 2
sleep 1.2
expect "swr: the next request gets what it fetched, fresh" "$(fast "$(get c.test /swr/a)")" "a:2 fast"
expect "swr: without another fetch" "$(count a)" 2

sleep 5
pids=
for i in $(seq 20); do
  { get c.test /swr/a; echo; } > burst.$i &
  pids="$pids $!"
done
wait $pids
expect "swr: a burst of stale hits, all served at once" \
  "$(cat burst.* | awk '{ print $1, ($2 < 0.5 ? "fast" : "slow") }' | sort | uniq -c | awk '{ print $1, $2, $3 }')" "20 a:2 fast"
sleep 1.2
expect "swr: and validated once" "$(count a)" 3

expect "swr, rules on the parent's request: a miss" "$(fast "$(get r.test /swr/b)")" "b:1 slow"
sleep 5
expect "swr, rules on the parent's request: stale is validated first" "$(fast "$(get r.test /swr/b)")" "b:2 slow"

# --- a malformed Cache-Control ---

twice() { # NAME VALUE: the bodies of two requests
  for _ in 1 2; do curl -s -m 10 -H "Host: c.test" "http://127.0.0.1:$port/cc/$1/$2"; echo; done | tr '\n' ' '
}
expect "malformed: 'private; max-age=60' is not kept" "$(twice cc1 'private;%20max-age=60')" "cc1:1 cc1:2 "
expect "malformed: nor 'max-age=60; no-store'" "$(twice cc2 'max-age=60;%20no-store')" "cc2:1 cc2:2 "
expect "malformed: nor 'private max-age=60'" "$(twice cc3 'private%20max-age=60')" "cc3:1 cc3:2 "
expect "malformed: 'max-age=0; x' is not served as fresh" "$(twice cc4 'max-age=0;%20x')" "cc4:1 cc4:2 "
expect "malformed: 'x; y, max-age=60' is kept, for what is well formed" "$(twice cc5 'x;%20y,%20max-age=60')" "cc5:1 cc5:1 "
expect "well formed: 'private, max-age=60' is not kept" "$(twice cc6 'private,%20max-age=60')" "cc6:1 cc6:2 "
stop
start BURROW_TEST_NO_SALVAGE=1
expect "malformed, control: passed over, one client's page is another's" "$(twice cc7 'private;%20max-age=60')" "cc7:1 cc7:1 "
stop
start

# --- a URL whose response may not be stored ---
burst() { # PATH [FIELD [HOST]]: eight at once; how many took over one of the parent's 1 s
  rm -f b8.*
  pids=
  for i in $(seq 8); do
    { get "${3:-c.test}" "$1" "${2:-}"; echo; } > b8.$i &
    pids="$pids $!"
  done
  wait $pids
  cat b8.* | awk '1.5 < $2 { n++ } END { print n + 0 }'
}
expect "uncacheable: the first burst waits for one response" "$(burst /nostore/n)" 7
expect "uncacheable: the next goes to the parent at once" "$(burst /nostore/n)" 0
expect "uncacheable: and the next" "$(burst /nostore/n)" 0
expect "uncacheable: a fetch for each request" "$(count n)" 24

# --- Set-Cookie ---

cookie() { # HOST PATH: the cookie that came, or "-"
  curl -s -m 10 -D - -o /dev/null -H "Host: $1" "http://127.0.0.1:$port$2" | tr -d '\r' |
    awk -F= 'tolower($1) == "set-cookie: id" { v = $2 } END { print (v == "" ? "-" : v) }'
}
cookies() { # HOST PATH: how many different ones eight at once get
  rm -f ck.*
  pids=
  for i in $(seq 8); do cookie "$1" "$2" > ck.$i & pids="$pids $!"; done
  wait $pids
  cat ck.* | sort -u | wc -l
}
expect "cookie: each client gets its own" "$(cookie c.test /cookie/ka) $(cookie c.test /cookie/ka)" "1 2"
expect "cookie, control: with store_set_cookie, the first one's" "$(cookie k.test /cookie/kb) $(cookie k.test /cookie/kb)" "1 1"
expect "cookie: eight at once, each its own" "$(cookies c.test /cookie/kc)" 8
expect "cookie, control: with store_set_cookie, one for all" "$(cookies k.test /cookie/kd)" 1
expect "cookie: a body sent as it arrives, each its own" "$(cookies c.test /cookie/ke/400000)" 8
expect "cookie, control: with store_set_cookie, one for all" "$(cookies k.test /cookie/kf/400000)" 1
expect "cookie: the next do not wait for each other" "$(burst /cookie/kc)" 0
expect "cookie: taken off by a rule, the response is stored" \
  "$(cookie s.test /cookie/kg) $(cookie s.test /cookie/kg) $(count kg)" "- - 1"
cookie c.test /later/kh > /dev/null
cookie k.test /later/ki > /dev/null
sleep 2
expect "cookie: a 304's is for who asked alone" "$(cookie c.test /later/kh) $(cookie c.test /later/kh)" "2 -"
expect "cookie, control: with store_set_cookie, it is stored" "$(cookie k.test /later/ki) $(cookie k.test /later/ki)" "2 2"

# --- one that may be stored later ---
get c.test /turns/t > /dev/null
get c.test /turns/t > /dev/null
sleep 2
burst /turns/t > /dev/null
expect "uncacheable, then not: a burst makes one fetch" "$(count t)" 3
get c.test /early/e > /dev/null
burst /early/e > /dev/null
expect "a 404 not to be stored, then there: a burst makes one fetch" "$(count e)" 2

# --- requests with no-store ---
ns="Cache-Control: no-store"
expect "no-store requests: a burst goes to the parent at once" "$(burst /swr/q "$ns")" 0
expect "no-store requests: a fetch for each" "$(count q)" 8
get c.test /swr/m "$ns" > /dev/null &
first=$!
sleep 0.3
expect "no-store request: another does not wait for it" "$(get c.test /swr/m | awk '{ print ($2 < 1.5 ? "at once" : "waited") }')" "at once"
wait $first
get c.test /swr/j > /dev/null &
first=$!
sleep 0.3
expect "no-store request: joins a fetch under way" "$(get c.test /swr/j "$ns" | awk '{ print $1 }')" "j:1"
wait $first
expect "no-store request: with no fetch of its own" "$(count j)" 1
get c.test /etag/g > /dev/null
sleep 2
burst /etag/g "$ns" > /dev/null
expect "no-store requests: a stale response is validated once" "$(count g)" 2
burst /err/x "$ns" e.test > /dev/null
expect "no-store requests: an error is shared where the rule says so" "$(count x)" 1

# Control: with waiting always on, all of these wait.
stop
start BURROW_TEST_ALWAYS_COLLAPSE=1
burst /nostore/cn > /dev/null
expect "control: uncacheable: the next burst waits too" "$(burst /nostore/cn)" 7
burst /cookie/cc > /dev/null
expect "control: cookie: the next burst waits too" "$(burst /cookie/cc)" 7
expect "control: no-store requests: a burst waits" "$(burst /swr/cq "$ns")" 7
get c.test /swr/cm "$ns" > /dev/null &
first=$!
sleep 0.3
expect "control: no-store request: another waits for it" "$(get c.test /swr/cm | awk '{ print ($2 < 1.5 ? "at once" : "waited") }')" "waited"
wait $first
stop
start

# A shutdown while a validation waits on the parent: burrow still ends,
# at once.
expect "swr, then a shutdown: a miss" "$(fast "$(get c.test /swr/s)")" "s:1 slow"
sleep 5
expect "swr, then a shutdown: stale, at once" "$(fast "$(get c.test /swr/s)")" "s:1 fast"
kill "$bpid"
i=0
while kill -0 "$bpid" 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
if kill -0 "$bpid" 2>/dev/null; then
  problem "swr, then a shutdown: burrow still running 5 s on"
  kill -9 "$bpid"
else ok "swr, then a shutdown: burrow ended ($((i * 100)) ms)"; fi
wait "$bpid" 2>/dev/null || true
bpid=
start

# --- Vary ---

vary_checks() { # NAME WHERE
  n=$1
  expect "vary$2: a miss" "$(foo $n 1)" "$n:1:1"
  expect "vary$2: another variant, a miss" "$(foo $n 2)" "$n:2:2"
  expect "vary$2: the first variant, kept" "$(foo $n 1)" "$n:1:1"
  expect "vary$2: the second, kept too" "$(foo $n 2)" "$n:2:2"
  expect "vary$2: the same value, with an empty line" \
    "$(curl -s -H 'Host: c.test' -H 'Foo: 1' -H 'Foo;' "http://127.0.0.1:$port/vary/$n")" "$n:1:1"
  expect "vary$2: no Foo is a variant of its own" "$(curl -s -H 'Host: c.test' "http://127.0.0.1:$port/vary/$n")" "$n:-:3"
  expect "vary$2: three fetches" "$(count $n)" 3
}
vary_checks va ""
expect "vary: a POST to the URL" "$(post va)" "posted"
expect "vary: invalidates the first variant" "$(foo va 1)" "va:1:4"
expect "vary: and the second" "$(foo va 2)" "va:2:5"
expect "vary: which are kept again" "$(foo va 1)$(foo va 2)" "va:1:4va:2:5"
expect "vary: a response varying on another field" "$(foo va 3 Bar)" "va:-:6"
expect "vary: replaces the variants on Foo" "$(foo va 1)$(foo va 2)" "va:-:6va:-:6"
expect "vary: six fetches" "$(count va)" 6

# --- Fields a client's Connection names (RFC 9110 §7.6.1) ---

# They end at burrow, and the parent never sees them: so nor may they choose
# the variant a response is kept as, or be taken from what burrow and its
# rules send.
named() { # HOST PATH CURL-ARGS...: the body
  h=$1 p=$2
  shift 2
  curl -s -m 10 -H "Host: $h" "$@" "http://127.0.0.1:$port$p"
}
kept_as() { # NAME CURL-ARGS...: what that request got, then an honest `Foo: 1`, and one without
  n=$1
  shift
  echo "$(named c.test /vary/$n "$@") $(foo $n 1) $(named c.test /vary/$n)"
}
by_rule() { # NAME CURL-ARGS...: X-Sent-By, set by a rule, as the parent got it
  n=$1
  shift
  named r.test /vary/$n -H "X-By: X-Sent-By" "$@"
}
connection_checks() { # WHERE
  expect "Connection naming a field$1: kept as a request without it" \
    "$(kept_as na$2 -H 'Foo: 1' -H 'Connection: Foo')" "na$2:-:1 na$2:1:2 na$2:-:1"
  expect "Connection naming a field$1: before it, in any case, on a second line" \
    "$(kept_as nb$2 -H 'Connection: keep-alive' -H 'connection: x, fOO' -H 'Foo: 1')" "nb$2:-:1 nb$2:1:2 nb$2:-:1"
}
connection_checks "" 1
expect "Connection naming what a rule sets: the parent still gets it" "$(by_rule nc -H 'Connection: X-Sent-By')" "nc:rules:1"
expect "Connection naming X-Request-Id: the parent still gets one" \
  "$(named c.test /vary/nd -H 'X-By: X-Request-Id' -H 'Connection: X-Request-Id' | grep -c '^nd:[0-9A-Za-z][^:]*:1$')" "1"
expect "Connection naming If-None-Match: a stale response is still validated" \
  "$(named c.test /etag/ne > /dev/null; sleep 2; named c.test /etag/ne -H 'Connection: If-None-Match'; echo " $(count ne-304)")" "ne:1 1"
expect "Connection naming Host: answered as ever" "$(named c.test /vary/nf -H 'Foo: 1' -H 'Connection: Host')" "nf:1:1"
ends() { # CONNECTION-VALUE: whether burrow closes the connection after its response, within 2 s
  python3 -I - "$port" "$1" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"GET /vary/ng HTTP/1.1\r\nHost: c.test\r\nFoo: 1\r\nConnection: %s\r\n\r\n" % sys.argv[2].encode())
s.settimeout(2)
try:
    while s.recv(65536): pass
    print("closed")
except TimeoutError: print("open")
PY
}
expect "Connection: close, with others: closed all the same" "$(ends 'close') $(ends 'close, Foo') $(ends 'Foo')" "closed closed open"
stop
start BURROW_TEST_CONNECTION_LATE=1
expect "control: taken off only as the parent is asked, it is kept as another's" \
  "$(kept_as nh -H 'Foo: 1' -H 'Connection: Foo')" "nh:-:1 nh:-:1 nh:-:2"
expect "control: and takes off what a rule sets" "$(by_rule ni -H 'Connection: X-Sent-By')" "ni:-:1"
stop
start

# --- A memory cache split by size ---

# A cache of 1 MB, a fifth of it for objects under 64 KiB: ten small ones
# (10 kB), twenty large ones (100 kB) after them, and the small ones again.
# Not in a subshell: it starts burrow.
split_round() { # NAME BURROW-ZON-KEYS: sets refetched, how many small ones were fetched again
  stop
  mem=$2
  config
  start
  for i in $(seq 10); do get c.test /size/$1s$i/10000 > /dev/null; done
  for i in $(seq 20); do get c.test /size/$1l$i/100000 > /dev/null; done
  for i in $(seq 10); do get c.test /size/$1s$i/10000 > /dev/null; done
  refetched=0
  for i in $(seq 10); do refetched=$((refetched + $(count $1s$i) - 1)); done
}
split_round ms '.cache_size_bytes = 1000000, .ram_small_object_bytes = 65536,'
expect "memory split: the small objects stay while large ones pass" "$refetched" 0
split_round mc '.cache_size_bytes = 1000000,'
expect "memory split, control: in one list they are pushed out" "$refetched" 10
stop
mem='.ram_small_object_bytes = 65536, .ram_small_share_pct = 0,'
config
status=0
timeout 5 "$burrow" -cfg burrow.zon > refused.log 2>&1 || status=$?
expect "memory split: a share of 0 is refused" "$status $(grep -c 'ram_small_share_pct is 0' refused.log)" "1 1"
mem='.cache_size_bytes = 100000, .ram_small_object_bytes = 65536,'
config
status=0
timeout 5 "$burrow" -cfg burrow.zon > refused.log 2>&1 || status=$?
expect "memory split: a small part under the threshold is refused" "$status $(grep -c 'part of cache_size_bytes (20000 bytes' refused.log)" "1 1"
mem=
config
start

stop
"$burrow" -format-disk "$tmp/store" 64M -avg-object 16K > /dev/null 2>&1
config "$tmp/store"
start
vary_checks vd ", on disk"
stop
start
expect "vary, after a restart: the first variant, from disk" "$(foo vd 1)" "vd:1:1"
expect "vary, after a restart: the second" "$(foo vd 2)" "vd:2:2"
expect "vary, after a restart: no fetch" "$(count vd)" 3
connection_checks ", on disk" 2
expect "vary, after a restart: a POST" "$(post vd)" "posted"
stop
start
expect "vary, after another restart: invalidated, the first" "$(foo vd 1)" "vd:1:4"
expect "vary, after another restart: and the second" "$(foo vd 2)" "vd:2:5"

if grep -E 'panic|reached unreachable|Segmentation' burrow.log; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
