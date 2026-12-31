#!/bin/sh
# End-to-end check of `burrow -ctl lookup` and `GET /cache` (docs/management.md):
# what a request for a URL would find cached.
#  - Not cached, then cached: in memory, on disk, and after a restart on
#    disk only; fresh, stale, or validated each time. Each is looked at
#    before what changes it, and the origin's log says whether a request
#    then found what the lookup said.
#  - The key a request has: a rules file's own, a query left out, a
#    signature and a token cut out. Control: a URL that differs in what
#    counts is not cached.
#  - Copies by Vary and by coding: the one for the headers given, and
#    none for others.
#  - A sliced object: how many of its blocks are stored.
#  - A revalidation rule makes it stale. Control: before the rule.
#  - Looking leaves no trace: no count in the stats changes, no rules
#    file's counter, and the origin is not asked. Control: requests change
#    all of them.
#  - What it can't look for: no rule, no URL.
#
# usage: tools/check-lookup.sh   (after `zig build`; needs python3 and
# curl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
bpid= opid=
cleanup() {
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

cat > "$T/origin.py" <<'PY'
import http.server, sys
log = open(sys.argv[1], "a", buffering=1)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        log.write(self.path + "\n")
        path = self.path.split("?")[0]
        name = path.rsplit("/", 1)[-1]
        body = b"0123456789"
        fields = {"Cache-Control": "max-age=600", "ETag": '"1"', "Content-Type": "text/plain"}
        if name == "short": fields["Cache-Control"] = "max-age=1"
        if name == "each": fields["Cache-Control"] = "no-cache"
        if name == "secret": fields["Cache-Control"] = "no-store"
        if name == "vary": fields["Vary"] = "X-Kind"
        if name == "text": body = b"a line of text\n" * 400
        if name == "big": body = b"0123456789abcdef" * 20480 # 320 KiB: 5 blocks
        if name == "odd": fields["X-Odd"] = "caf\xe9\tb"
        if name == "steer": fields["X-Steer"] = "a\x1b[2Jb"
        status, r = 200, self.headers.get("Range")
        if r and name == "big":
            a, b = r.split("=")[1].split("-")
            a, b = int(a), min(int(b or len(body)), len(body) - 1)
            fields["Content-Range"] = "bytes %d-%d/%d" % (a, b, len(body))
            status, body = 206, body[a:b + 1]
        self.send_response(status)
        for f in fields.items(): self.send_header(*f)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
PY
oport=$(free_port) port=$(free_port) mport=$(free_port)
python3 -I "$T/origin.py" "$T/origin.log" "$oport" &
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
echo '.{ .rules = .{} }' > "$T/revalidate.zon"
cat > "$T/rules.zig" <<'EOF'
const burrow = @import("burrow");
const seen = burrow.counter("rules.seen");

pub fn remap(req: burrow.ClientRequest) void {
    seen.increment();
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
.{ .retry_num = 0, .retry_codes = .{}, .timeout_ms = 5000, .parent_selection = .consistent_hash, .rules = .{
$(rule plain "")
$(rule query ".query_string = .{ .remap = true, .cache = false }")
$(rule ruled ".rules_file = \"$T/rules.zig\"")
$(rule signed ".url_sig = \"$T/keys.zon\", .query_string = .{ .remap = true, .cache = true }")
$(rule token ".cat = \"$T/cat.zon\", .query_string = .{ .remap = true, .cache = true }")
$(rule small ".compress = \"$T/compress.zon\"")
$(rule sliced ".slice = true, .slice_bytes = 65536")
$(rule old ".revalidate = \"$T/revalidate.zon\"")
$(rule mem ".cache_name = \"other\"")
} }
EOF
"$burrow" -format-disk "$T/store" 32M -avg-object 16K > /dev/null 2>&1
"$burrow" -format-disk "$T/other" 32M -avg-object 16K -cache other > /dev/null 2>&1
cat > "$T/burrow.zon" <<EOF
.{ .port = $port, .https_port = 0, .management_port = $mport, .remap_rules_file = "$T/remap.zon",
   .cache_size_bytes = 8388608, .file_mem_bytes = 1048576, .max_object_bytes = 1048576,
   .disks = .{ .{ .path = "$T/store" }, .{ .name = "other", .path = "$T/other" } } }
EOF
start() {
  "$burrow" -cfg "$T/burrow.zon" >> "$T/log" 2>&1 &
  bpid=$!
  i=0
  until curl -s -o /dev/null "http://127.0.0.1:$mport/"; do
    i=$((i + 1)); [ $i -lt 100 ] || { cat "$T/log"; echo "FAIL: burrow did not start" >&2; exit 1; }
    sleep 0.05
  done
}
stop() { kill "$bpid"; wait "$bpid" 2>/dev/null || true; bpid=; }
get() { # URL, curl's options: the status
  what=$1; shift
  curl -s -g -o /dev/null -w '%{http_code}' --connect-to "::127.0.0.1:$port" "$@" "$what"
}
look() { "$burrow" -ctl -port "$mport" lookup "$@" 2>&1 || echo "exit $?"; }
of() { # EXPRESSION, lookup's arguments: of its JSON, d
  e=$1; shift
  "$burrow" -ctl -port "$mport" lookup -json "$@" | python3 -I -c 'import json, sys; d = json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$e"
}
fetches() { grep -c "^/$1" "$T/origin.log" || true; }
until_is() { # WANT EXPRESSION, lookup's arguments: 10 s at most
  want=$1; shift
  for _ in $(seq 100); do
    if [ "$(of "$@")" = "$want" ]; then break; fi
    sleep 0.1
  done
}
start

# --- cached or not, and where ---
u=http://plain.test/a
contains "before any request: not cached" "$(look $u)" "  not cached"
expect "with its key all the same" "$(of 'd["key"]' $u)" "GET:http://127.0.0.1:$oport/plain/a"
get $u > /dev/null
until_is "(True, 'yes')" '(d["memory"], d["disk"])' $u
r=$(look $u)
contains "after one: cached, fresh" "$r" "  cached   fresh"
contains "in both places" "$r" "in       memory and on disk"
contains "with its status and size" "$r" "status   200, 10 B"
contains "and its headers" "$r" '| ETag: "1"'
expect "for as long as the origin said" "$(of '590 < d["fresh_for_s"] <= 600 and d["age_s"] + d["fresh_for_s"] == 600' $u)" True
contains "in another cache" "$(get http://mem.test/a > /dev/null; look http://mem.test/a)" "  cache    other"
expect "as a client may write it" "$(of 'd["cached"]' "HTTP://PLAIN.test:80/a")" True
expect "control: another path is not cached" "$(of 'd["cached"]' ${u}b)" False
get http://plain.test/secret > /dev/null
expect "nor what may not be stored" "$(of 'd["cached"]' http://plain.test/secret)" False
stop
start
until_is yes 'd["disk"]' $u
expect "after a restart: on disk only" "$(of 'd["memory"], d["disk"], d["bytes"], d["state"]' $u)" "(False, 'yes', 10, 'fresh')"
expect "and looking has not put it in memory" "$(of 'd["memory"]' $u)" False
get $u > /dev/null
expect "control: a request does" "$(of 'd["memory"]' $u)" True
expect "and found it, as the lookup said" "$(fetches plain/a)" 1

# --- stale ---
u=http://plain.test/short
get $u > /dev/null
expect "fresh for a second" "$(of 'd["cached"]' $u)" True
sleep 2.1
contains "then stale" "$(look $u)" "cached   stale: validated before it is served"
contains "since when" "$(look $u)" ", stale since "
get http://plain.test/each > /dev/null
contains "no-cache: validated each time" "$(look http://plain.test/each)" "validated each time"

# --- the key a request has ---
get "http://query.test/a?x=1" > /dev/null
expect "a query the key leaves out" "$(of 'd["cached"], d["key"].endswith("/query/a")' "http://query.test/a?x=2")" "(True, True)"
get http://ruled.test/a -H 'X-Kind: one two' > /dev/null
expect "a rules file's key" "$(of 'd["cached"], d["key"]' -H 'X-Kind: one two' http://ruled.test/a)" "(True, 'GET:http://key.test/ruled/a/kind=one%20two')"
expect "control: with another header" "$(of 'd["cached"]' -H 'X-Kind: three' http://ruled.test/a)" False
contains "a rules file that answers itself" "$(look http://ruled.test/gone/a)" "the rule's rules file answers it, 302"
s=$("$burrow" -sign-url "$T/keys.zon" "http://signed.test/a?x=1")
expect "a signed URL is served" "$(get "$s")" 200
for v in "$s" "http://signed.test/a?x=1" "$("$burrow" -sign-url "$T/keys.zon" -expires 1000000000 "http://signed.test/a?x=1")"; do
  expect "its lookup: signed, not signed, expired" "$(of 'd["cached"], d["url"]' "$v")" "(True, 'http://signed.test/a?x=1')"
done
expect "control: a query it was not signed with" "$(of 'd["cached"]' "http://signed.test/a?x=2")" False
t=$("$burrow" -sign-cat "$T/secret" -alg hs256 -kid s -iss portal -aud cdn)
expect "a URL with a token is served" "$(get "http://token.test/a?CAT=$t")" 200
expect "its lookup without the token" "$(of 'd["cached"]' http://token.test/a)" True
expect "and with it, which is not shown" "$(of 'd["cached"], d["url"]' "http://token.test/a?CAT=$t")" "(True, 'http://token.test/a')"

# --- copies ---
u=http://plain.test/vary
get $u -H 'X-Kind: a' > /dev/null
contains "Vary: the copy for a header" "$(look -H 'X-Kind: a' $u)" "varies   by x-kind"
contains "control: none for another" "$(look -H 'X-Kind: b' $u)" "not cached for this request; there may be copies for others, by x-kind"
u=http://small.test/text
get $u -H 'Accept-Encoding: gzip' > /dev/null
expect "compressed: a client's that takes gzip" "$(of 'd["cached"], [f["value"] for f in d["fields"] if f["name"].lower() == "content-encoding"]' -H 'Accept-Encoding: br;q=0, gzip' $u)" "(True, ['gzip'])"
expect "control: not one's that takes br" "$(of 'd["cached"]' -H 'Accept-Encoding: br' $u)" False

# --- values no one should print as they are ---
get http://plain.test/odd > /dev/null
odd='[f["value"] for f in d["fields"] if f["name"] == "X-Odd"] == ["caf\xe9\tb"]'
expect "a value that is not UTF-8: a string in JSON" "$(of "$odd" http://plain.test/odd)" True
contains "a tab in it is written out" "$(look http://plain.test/odd)" '\x09b'
get http://plain.test/steer > /dev/null
r=$(look http://plain.test/steer)
if [ "$(printf %s "$r" | tr -d '\033')" = "$r" ]; then ok "no escape character reaches the terminal"; else problem "an escape character reaches the terminal"; fi

# --- blocks ---
u=http://sliced.test/big
get $u -r 70000-70010 > /dev/null
until_is 1 'd["blocks"] and d["blocks"]["stored"]' $u
contains "sliced, a range asked for: its block" "$(look $u)" "blocks   1 of 5 stored, 64.0 KiB each"
get $u > /dev/null
until_is 5 'd["blocks"]["stored"]' $u
contains "then all" "$(look $u)" "blocks   5 of 5 stored"
expect "with the whole length" "$(of 'd["bytes"]' $u)" 327680

# --- a revalidation rule ---
u=http://old.test/a
get $u > /dev/null
expect "control: no rule for it yet" "$(of 'd["state"]' $u)" fresh
sleep 1.1
now=$(date +%s)
echo ".{ .rules = .{ .{ .regex = \"/old/a\", .time = $now, .expires = $((now + 600)) } } }" > "$T/revalidate.zon"
contains "the rule is read" "$("$burrow" -ctl -port "$mport" reload 2>&1)" reloaded
contains "stale by it" "$(look $u)" "stale by a revalidation rule"

# --- no trace ---
counts() { "$burrow" -ctl -port "$mport" stats | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
print(d["requests"], d["status"], d["counters"], d["revalidate"], d["cat_replay"], [(c["bytes"], c["objects"], c["admission"], c["disk"]["hits"], c["disk"]["misses"], c["disk"]["queued_hits"], c["disk"]["rewrites"], c["disk"]["blocks_missing"]) for c in d["caches"]], [p["attempts"] for p in d["parents"]])'; }
stop
start
until_is yes 'd["disk"]' http://plain.test/a
all="http://plain.test/a http://plain.test/none http://plain.test/short http://plain.test/vary http://ruled.test/a http://ruled.test/gone/a http://small.test/text http://sliced.test/big http://signed.test/a?x=1 http://old.test/a http://token.test/a?CAT=$t"
before=$(counts) asked=$(wc -l < "$T/origin.log")
for u in $all; do look "$u" > /dev/null; done
expect "looking changes no count" "$(counts)" "$before"
expect "and asks the origin nothing" "$(wc -l < "$T/origin.log")" "$asked"
for u in $all; do get "$u" > /dev/null; done
if [ "$(counts)" != "$before" ] && [ "$asked" -lt "$(wc -l < "$T/origin.log")" ]; then ok "control: requests do both"; else problem "control: requests changed nothing"; fi

# --- nothing to look for ---
r=$(look http://nowhere.test/a)
contains "no rule: said" "$r" "no remap rule is for this URL"
contains "with status 1" "$r" "exit 1"
for v in plain.test/a ftp://plain.test/a http:///a 'http://plain.test/a#b' 'http://plain.test/a b'; do
  contains "no URL: $v" "$(look "$v")" "not a URL a request could be for"
done
contains "a path a parent could read otherwise" "$(look http://plain.test/x/../a)" "a request for this URL is refused"
expect "as the request is" "$(get http://plain.test/x/../a --path-as-is)" 400
m() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
expect "the endpoint without a URL" "$(m "http://127.0.0.1:$mport/cache")" 400
expect "and a POST to it" "$(m -X POST "http://127.0.0.1:$mport/cache?url=http%3A%2F%2Fplain.test%2Fa")" 405
stop

if [ $problems -eq 0 ]; then echo "check-lookup: all passed"; else echo "check-lookup: $problems problem(s)"; exit 1; fi
