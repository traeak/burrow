#!/bin/sh
# End-to-end check of `burrow -ctl purge` and `DELETE /cache` (docs/management.md):
# a URL dropped from the cache.
#  - Purged, it is fetched again, from memory and from disk, also after a
#    crash right behind the purge. Control: a URL not purged is still
#    there, and its origin is not asked.
#  - The key a request has: a rules file's own, a query left out, a
#    signature and a token cut out. Control: a wrong header purges nothing.
#  - Every copy goes at once, by Vary and by coding; a sliced object too.
#  - A fetch under way as it is purged, of an object of every size and
#    kind, held by the origin before its head or in its body: its client
#    gets the old one, which is not stored after the purge, nor over what
#    was fetched since; and a request that comes after the purge does not
#    join it. A validation too. Control: with BURROW_TEST_PURGE_DROPS_ONLY,
#    the old one is served after the purge.
#  - A URL once purged is stored and validated as ever after.
#  - What it can't purge: no rule, no URL, asked by another site's page.
#
# usage: tools/check-purge.sh   (after `zig build`; needs python3 and
# curl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
bpid= opid=
cleanup() {
  rm -f "$T/hold"
  for p in $bpid $opid; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$T"
}
trap cleanup EXIT INT TERM
problems=0
ok() { echo "ok: $*"; }
problem() { echo "PROBLEM: $*"; problems=$((problems + 1)); }
expect() { # WHAT GOT WANT
  if [ "$2" = "$3" ]; then ok "$1: $2"; else problem "$1: '$2', not '$3'"; fi
}
contains() { # WHAT TEXT PART
  case $2 in *"$3"*) ok "$1" ;; *) problem "$1: '$3' not in: $2" ;; esac
}
free_port() { python3 -I "$here/free-port.py"; }

# Every body begins with the version of the moment it was asked for, v1 or
# v2. The first version is held while there is a file "hold": before the
# head, or ("body" in it) with half the body sent.
cat > "$T/origin.py" <<'PY'
import http.server, os, sys, time
T = sys.argv[1]
log = open(T + "/origin.log", "a", buffering=1)
sizes = {"small": 10, "text": 6000, "large": 600000, "huge": 2 << 20, "big": 327680}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        v = open(T + "/version").read().strip()
        hold = ""
        if v == "v1" and os.path.exists(T + "/hold"): hold = open(T + "/hold").read().strip()
        name = self.path.split("?")[0].rsplit("/", 1)[-1].split(".")[0]
        body = (v + "\n").encode() + b"a line of text\n" * (sizes.get(name, 10) // 15 + 1)
        body = body[:sizes.get(name, 10)]
        fields = {"Cache-Control": "max-age=600", "ETag": '"%s"' % v, "Content-Type": "text/plain"}
        if name == "vary": fields["Vary"] = "X-Kind"
        status, r = 200, self.headers.get("Range")
        if name == "same":
            # Its validator never changes, whatever it has become.
            fields.update({"ETag": '"same"', "Cache-Control": "max-age=1"})
            if self.headers.get("If-None-Match") == '"same"': status, body = 304, b""
        if name == "behind": fields["Cache-Control"] = "max-age=1, stale-while-revalidate=600"
        if r and name == "big":
            a, b = r.split("=")[1].split("-")
            a, b = int(a), min(int(b or len(body)), len(body) - 1)
            fields["Content-Range"] = "bytes %d-%d/%d" % (a, b, len(body))
            status, body = 206, body[a:b + 1]
        log.write("%s %d %s\n" % (self.path, status, v))
        if hold == "head": self.wait()
        self.send_response(status)
        for f in fields.items(): self.send_header(*f)
        if status != 304: self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        half = len(body) // 2
        self.wfile.write(body[:half])
        self.wfile.flush()
        if hold == "body": self.wait()
        self.wfile.write(body[half:])
    def wait(self):
        while os.path.exists(T + "/hold"): time.sleep(0.01)
    def log_message(self, *a): pass
class S(http.server.ThreadingHTTPServer):
    def handle_error(self, *a): pass # burrow closing a connection
S(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
PY
echo v1 > "$T/version"
oport=$(free_port) port=$(free_port) mport=$(free_port)
python3 -I "$T/origin.py" "$T" "$oport" &
opid=$!
i=0
until curl -s -o /dev/null "http://127.0.0.1:$oport/up"; do
  i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: the origin did not start" >&2; exit 1; }
  sleep 0.05
done

"$burrow" -new-url-keys > "$T/keys.zon"
head -c 32 /dev/urandom | base64 > "$T/secret"
cat > "$T/cat.zon" <<EOF
.{ .issuers = .{.{ .iss = "portal", .keys = .{ .{ .kid = "s", .alg = .hs256, .secret_file = "$T/secret" } } }}, .audience = .{"cdn"} }
EOF
echo '.{ .min_bytes = 1000 }' > "$T/compress.zon"
cat > "$T/rules.zig" <<'EOF'
const burrow = @import("burrow");
pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("ruled/gone/")) {
        req.redirect(302, "http://www.test/");
    }
    req.setCacheKey(.{ "http://key.test/", req.path(), "/kind=", req.header("X-Kind").encoded() });
}
EOF
rule() { # NAME MORE
  echo ".{ .name = \"$1\", .from = \"http://$1.test\", .to = .{.{ .url = \"http://127.0.0.1:$oport/$1\" }}, $2 },"
}
cat > "$T/remap.zon" <<EOF
.{ .retry_num = 0, .retry_codes = .{}, .timeout_ms = 30000, .parent_selection = .consistent_hash, .rules = .{
$(rule plain "")
$(rule query ".query_string = .{ .remap = true, .cache = false }")
$(rule ruled ".rules_file = \"$T/rules.zig\"")
$(rule signed ".url_sig = \"$T/keys.zon\", .query_string = .{ .remap = true, .cache = true }")
$(rule token ".cat = \"$T/cat.zon\", .query_string = .{ .remap = true, .cache = true }")
$(rule zipped ".compress = \"$T/compress.zon\"")
$(rule sliced ".slice = true, .slice_bytes = 65536")
$(rule other ".cache_name = \"other\"")
} }
EOF
"$burrow" -format-disk "$T/store" 64M -avg-object 16K > /dev/null 2>&1
"$burrow" -format-disk "$T/other" 32M -avg-object 16K -cache other > /dev/null 2>&1
cat > "$T/burrow.zon" <<EOF
.{ .port = $port, .https_port = 0, .management_port = $mport, .remap_rules_file = "$T/remap.zon",
   .cache_size_bytes = 8388608, .file_mem_bytes = 1048576, .max_object_bytes = 1048576,
   .disks = .{ .{ .path = "$T/store", .max_streamed_bytes = 8388608 }, .{ .name = "other", .path = "$T/other" } } }
EOF
start() { # VARIABLES
  env "$@" "$burrow" -cfg "$T/burrow.zon" >> "$T/log" 2>&1 &
  bpid=$!
  i=0
  until curl -s -o /dev/null "http://127.0.0.1:$mport/"; do
    i=$((i + 1)); [ $i -lt 100 ] || { cat "$T/log"; echo "FAIL: burrow did not start" >&2; exit 1; }
    sleep 0.05
  done
}
stop() { kill "$bpid"; wait "$bpid" 2>/dev/null || true; bpid=; }
get() { # URL, curl's options: the version in the body
  what=$1; shift
  curl -s -g -m 30 --connect-to "::127.0.0.1:$port" "$@" "$what" | tr -d '\0' | sed -un 1p
}
purge() { "$burrow" -ctl -port "$mport" purge "$@" 2>&1 || echo "exit $?"; }
of() { # COMMAND EXPRESSION, its arguments: of its JSON, d
  c=$1 e=$2; shift 2
  "$burrow" -ctl -port "$mport" "$c" -json "$@" | python3 -I -c 'import json, sys; d = json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$e"
}
until_is() { # WANT, a command: 10 s at most
  want=$1; shift
  for _ in $(seq 100); do
    if [ "$("$@")" = "$want" ]; then break; fi
    sleep 0.1
  done
}
on_disk() { until_is yes of lookup 'd["disk"]' "$@"; }
version() { echo "$1" > "$T/version.new"; mv "$T/version.new" "$T/version"; }
start A=

# --- gone, and only it ---
u=http://plain.test/small
expect "before any request: was not cached" "$(of purge 'd["purged"], d["memory"], d["disk"]' $u)" "(False, False, 'no')"
for x in $u http://plain.test/small.kept http://other.test/small; do get $x > /dev/null; on_disk $x; done
version v2
expect "control: cached, the old one is served" "$(get $u)" v1
r=$(purge $u)
contains "purged from both places" "$r" "purged   from memory and the disk tier"
contains "with its key" "$r" "key      GET:http://127.0.0.1:$oport/plain/small"
expect "then not cached" "$(of lookup 'd["cached"], d["memory"], d["disk"]' $u)" "(False, False, 'no')"
expect "again: nothing there, no error" "$(purge $u | tail -n 1)" "  was not cached"
expect "the next request gets the new one" "$(get $u)" v2
expect "control: another URL is still the old one" "$(get http://plain.test/small.kept)" v1
contains "in another cache" "$(purge http://other.test/small)" "cache    other"
expect "gone there too" "$(get http://other.test/small)" v2
m() { curl -s -g -o /dev/null -w '%{http_code}' "$@"; }
at="http://127.0.0.1:$mport/cache?url=http%3A%2F%2Fplain.test%2Fsmall"
expect "a page of another site may not" "$(m -X DELETE -H 'Origin: http://evil.test' "$at")" 403
expect "and has not" "$(of lookup 'd["cached"]' $u)" True
expect "control: without one, it does" "$(m -X DELETE "$at") $(of lookup 'd["cached"]' $u)" "200 False"

# --- after a crash ---
version v1
for x in a b; do get http://plain.test/small.$x > /dev/null; on_disk http://plain.test/small.$x; done
stop
start A=
version v2
expect "after a restart: on disk only" "$(of lookup 'd["memory"], d["disk"]' http://plain.test/small.a)" "(False, 'yes')"
contains "purged from there" "$(purge http://plain.test/small.a)" "purged   from the disk tier"
kill -9 "$bpid"; wait "$bpid" 2>/dev/null || true
start A=
expect "a crash does not bring it back" "$(get http://plain.test/small.a)" v2
expect "control: the other one is there" "$(get http://plain.test/small.b)" v1

# --- the key a request has ---
version v1
s=$("$burrow" -sign-url "$T/keys.zon" "http://signed.test/small?x=1")
t=$("$burrow" -sign-cat "$T/secret" -alg hs256 -kid s -iss portal -aud cdn)
get "http://query.test/small?x=1" > /dev/null
get http://ruled.test/small -H 'X-Kind: one' > /dev/null
get "$s" > /dev/null
get "http://token.test/small?CAT=$t" > /dev/null
version v2
expect "a query the key leaves out" "$(of purge 'd["purged"]' "http://query.test/small?x=2")" True
expect "control: a rules file's key, without the header" "$(of purge 'd["purged"]' http://ruled.test/small)" False
expect "and with it" "$(of purge 'd["purged"]' -H 'X-Kind: one' http://ruled.test/small)" True
expect "a signed URL, by one not signed" "$(of purge 'd["purged"]' "http://signed.test/small?x=1")" True
expect "one with a token, without it" "$(of purge 'd["purged"]' http://token.test/small)" True
expect "all are fetched again" "$(get "http://query.test/small?x=1") $(get http://ruled.test/small -H 'X-Kind: one') $(get "$s") $(get "http://token.test/small?CAT=$t")" "v2 v2 v2 v2"
contains "a rules file that answers itself" "$(purge http://ruled.test/gone/a)" "nothing to purge: the rule's rules file answers it, 302"

# --- every copy ---
version v1
u=http://plain.test/vary
for k in a b; do get $u -H "X-Kind: $k" > /dev/null; done
z=http://zipped.test/text
zipped() { get $z --compressed -H "Accept-Encoding: $1"; }
for k in gzip identity; do zipped $k > /dev/null; done
version v2
expect "control: two copies by Vary, two by coding" "$(get $u -H 'X-Kind: a') $(get $u -H 'X-Kind: b') $(zipped gzip) $(zipped identity)" "v1 v1 v1 v1"
contains "Vary: purged with no header" "$(purge $u)" "every copy, by x-kind"
contains "compressed: so too" "$(purge $z)" "every copy, by accept-encoding"
expect "all are gone" "$(get $u -H 'X-Kind: a') $(get $u -H 'X-Kind: b') $(zipped gzip) $(zipped identity)" "v2 v2 v2 v2"
version v1
u=http://sliced.test/big
get $u > /dev/null
until_is 5 of lookup 'd["blocks"] and d["blocks"]["stored"]' $u
version v2
expect "control: a sliced object, stored" "$(get $u)" v1
expect "purged" "$(of purge 'd["purged"]' $u)" True
expect "its next range is the new one's" "$(get $u -r 0-9)" v2

# --- a fetch under way ---
held() { # URL HOW, curl's options: one at the origin, held
  held_url=$1; version v1; echo "$2" > "$T/hold"; shift 2
  n=$(wc -l < "$T/origin.log")
  get "$held_url" "$@" > "$T/first" &
  first=$!
  i=0
  until [ "$n" -lt "$(wc -l < "$T/origin.log")" ]; do
    i=$((i + 1)); [ $i -lt 200 ] || { problem "the request for $held_url did not reach the origin"; break; }
    sleep 0.05
  done
  # In its body: burrow has the head once it sends the client some.
  if [ "$(cat "$T/hold")" = body ]; then until_is v1 cat "$T/first"; fi
}
let_go() { rm -f "$T/hold"; wait "$first"; }
controls=
settle() { # URL
  if [ -n "$controls" ]; then until_is True of lookup 'd["cached"]' "$1"; else sleep 0.3; fi
}
under_way() { # NAME HOW, curl's options: what the next request gets, after a purge meanwhile
  v=http://$1.$(date +%s%N); how=$2; shift 2
  held "$v" "$how" "$@"
  version v2
  purge "$v" > /dev/null
  let_go
  # What it stores, it stores behind its answer: waited for where it is
  # expected, and else given a moment.
  settle "$v"
  get "$v" "$@"
}
kinds="plain.test/small:head plain.test/vary:head zipped.test/text:head plain.test/large:head plain.test/large:body plain.test/huge:head sliced.test/big:head"
for x in $kinds plain.test/huge:body sliced.test/big:body; do
  expect "$x held as it is purged: not stored" "$(under_way "${x%:*}" "${x#*:}")" v2
done
expect "a range of a sliced object" "$(under_way sliced.test/big head -r 0-9)" v2
for x in plain.test/small:head plain.test/large:body sliced.test/big:body; do
  u=http://${x%:*}.after
  held "$u" "${x#*:}"
  version v2
  purge "$u" > /dev/null
  expect "$x: one that comes after the purge does not wait for it" "$(get "$u" -m 10)" v2
  until_is True of lookup 'd["cached"]' "$u"
  let_go
  expect "its own client gets what it asked for" "$(cat "$T/first")" v1
  sleep 0.3
  expect "nor does it replace, or drop, what was fetched since" "$(of lookup 'd["cached"]' "$u") $(get "$u")" "True v2"
done
validation() { # NAME: how its next request is answered by the origin
  u=http://plain.test/same.$1
  rm -f "$T/hold"; version v1; get "$u" > /dev/null
  until_is stale of lookup 'd["state"]' "$u"
  held "$u" head
  purge "$u" > /dev/null
  let_go
  settle "$u"
  get "$u" > /dev/null
  grep "^/plain/same.$1 " "$T/origin.log" | cut -d ' ' -f 2 | tr '\n' ' '
}
expect "a validation: what it validated is gone all the same" "$(validation a)" "200 304 200 "
u=http://plain.test/behind
version v1
purge "$u" > /dev/null
get "$u" > /dev/null
until_is stale_while_revalidate of lookup 'd["state"]' "$u"
version v2
expect "once purged, then fetched and stale: served" "$(get "$u")" v1
until_is v2 get "$u"
expect "and validated behind it, stored as ever" "$(get "$u")" v2
stop
start BURROW_TEST_PURGE_DROPS_ONLY=1
controls=yes
for x in $kinds; do
  expect "control: $x stored after the purge" "$(under_way "${x%:*}.control" "${x#*:}")" v1
done
expect "control: a range of a sliced object too" "$(under_way sliced.test/big.control head -r 0-9)" v1
expect "control: what was validated is back" "$(validation b)" "200 304 "
u=http://plain.test/large.joined
held "$u" body
version v2
purge "$u" > /dev/null
get "$u" -m 10 > "$T/second" &
second=$!
until_is v1 cat "$T/second"
let_go
wait "$second"
expect "control: one that comes after joins it" "$(cat "$T/second")" v1
stop
start A=

# --- nothing to purge ---
r=$(purge http://nowhere.test/a)
contains "no rule: said" "$r" "no remap rule is for this URL"
contains "with status 1" "$r" "exit 1"
contains "no URL" "$(purge plain.test/a)" "not a URL a request could be for"
expect "the endpoint without a URL" "$(m -X DELETE "http://127.0.0.1:$mport/cache")" 400
stop

if [ $problems -eq 0 ]; then echo "check-purge: all passed"; else echo "check-purge: $problems problem(s)"; exit 1; fi
