#!/bin/sh
# End-to-end check of Common Access Tokens (docs/cat.md), made with
# `burrow -sign-cat`, each refusal with its control.
#  - Missing, expired, by another key, or for another URL, method or
#    client: 403, also once the response is stored. Control: the same rule
#    without `cat`.
#  - Tokens in the field, the query, the path and a cookie share one stored
#    response, and the parent sees none of them. Control: without `cat`.
#  - A token bound to a key: only with that key's proof of this request.
#    Controls: a token that is not bound; a proof that is left out.
#  - `Authorization`, where the file says it is for burrow, and 401s with
#    a challenge. Control: a file that does not, where the parent gets it.
#  - Every response says `private`: a miss, a hit, a 304, ranges, a HEAD,
#    a POST, a 403, over HTTP/2, and when a rules file takes Cache-Control
#    away. Control: without `cat`.
#  - A token good for one request: the second is refused, also when both
#    come at once and after a reload. Controls: tokens that are not.
#  - A reload takes up new keys, and keeps the old ones when the file is
#    bad, without printing them.
#
# usage: tools/check-url-sig.sh   (after `zig build`; needs python3,
# curl and openssl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
bpid= opid= apid=
cleanup() {
    for p in $bpid $opid $apid; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    rm -rf "$T"
}
trap cleanup EXIT INT TERM
problems=0
ok() { echo "ok: $*"; }
problem() { echo "PROBLEM: $*"; problems=$((problems + 1)); }
expect() { # WHAT GOT WANT
    if [ "$2" = "$3" ]; then ok "$1: $2"; else problem "$1: $2, not $3"; fi
}
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }


# Logs each request's method, target, and any field a token could be in.
cat > "$T/origin.py" <<'PY'
import http.server, sys
log = open(sys.argv[1], "a", buffering=1)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        log.write("%s %s token=%s cookie=%s auth=%s proof=%s\n" % (self.command, self.path,
            *(str(self.headers.get(f)).replace(" ", "_") for f in
              ("CTA-Common-Access-Token", "Cookie", "Authorization", "DPoP"))))
        self.send_response(200)
        self.send_header("Cache-Control", "max-age=600")
        self.send_header("ETag", '"1"')
        self.send_header("Content-Length", "10")
        self.end_headers()
        self.wfile.write(b"0123456789")
    do_GET = do_POST = answer
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
PY
oport=$(free_port) port=$(free_port)
python3 -I "$T/origin.py" "$T/origin.log" "$oport" &
opid=$!
# Listening, before burrow asks: a refused connection is a 502.
i=0
until curl -s -o /dev/null "http://127.0.0.1:$oport/"; do
    i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: the origin did not start" >&2; exit 1; }
    sleep 0.05
done

for k in ec ec2; do
    openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/$k.key"
    openssl pkey -in "$T/$k.key" -pubout -out "$T/$k.pub"
done
openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$T/rsa.key"
openssl pkey -in "$T/rsa.key" -pubout -out "$T/rsa.pub"
openssl rand -base64 32 > "$T/secret"
cat > "$T/cat.zon" <<ZON
.{
    .issuers = .{.{ .iss = "portal", .keys = .{
        .{ .kid = "e", .alg = .es256, .public_key_file = "$T/ec.pub" },
        .{ .kid = "s", .alg = .hs256, .secret_file = "$T/secret" },
    } }},
    .audience = .{"cdn"},
    .cookie = "cat",
}
ZON
cat > "$T/cat.json" <<JSON
{ "issuers": [{ "iss": "portal", "keys": [{ "kid": "r", "alg": "ps256", "public_key_file": "$T/rsa.pub" }] }],
  "name": "tok", "field": "X-Tok", "authorization": true }
JSON
cat > "$T/rules.zig" <<'ZIG'
const burrow = @import("burrow");

pub fn send_response(resp: burrow.ClientResponse) void {
    resp.rmHeader("Cache-Control");
}
ZIG
rule() { # NAME MORE
    echo ".{ .name = \"$1\", .from = \"http://$1.test\", .to = .{.{ .url = \"http://127.0.0.1:$oport/$1\" }}, .query_string = .{ .remap = true, .cache = true }, $2 },"
}
cat > "$T/remap.zon" <<ZON
.{ .retry_num = 0, .timeout_ms = 5000, .retry_codes = .{}, .parent_selection = .consistent_hash, .rules = .{
.{ .name = "inner", .from = "http://vod.test/i/", .to = .{.{ .url = "http://127.0.0.1:$oport/inner" }} },
$(rule vod ".cat = \"$T/cat.zon\"")
$(rule json ".cat = \"$T/cat.json\"")
$(rule ruled ".cat = \"$T/cat.zon\", .rules_file = \"$T/rules.zig\"")
$(rule openruled ".rules_file = \"$T/rules.zig\"")
$(rule open "")
} }
ZON
cat > "$T/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .http2 = true, .management_port = 0, .stats_path = "/_stats", .remap_rules_file = "$T/remap.zon", .access_log = .{ .path = "$T/access.log" } }
ZON
"$burrow" -cfg "$T/burrow.zon" > "$T/burrow.log" 2>&1 &
bpid=$!
i=0
until curl -s -o /dev/null "http://127.0.0.1:$port/"; do
    i=$((i + 1)); [ $i -lt 100 ] || { cat "$T/burrow.log"; echo "FAIL: burrow did not start" >&2; exit 1; }
    sleep 0.05
done
sign() { "$burrow" -sign-cat "$T/ec.key" -alg es256 -kid e -iss portal -aud cdn "$@"; }
# [CURL OPTIONS] URL: its status; the head is left in $T/head, the request
# id in $T/id.
get() {
    cat /proc/sys/kernel/random/uuid > "$T/id"
    curl -s -g --path-as-is -o "$T/body" -D "$T/head" -w '%{http_code}' -H "X-Request-Id: $(cat "$T/id")" --connect-to "::127.0.0.1:$port" "$@"
}
cc() { tr -d '\r' < "$T/head" | sed -n 's/^[Cc]ache-[Cc]ontrol: //p'; } # of the last `get`
fetches() { grep -c "^GET $1" "$T/origin.log" || true; } # TARGET-PREFIX
refused() { # the reason in the log line of the last `get`
    i=0
    while [ $i -lt 100 ]; do
        line=$(grep " id=$(cat "$T/id") " "$T/access.log" || true)
        case $line in
        *" refused="*) echo "$line" | sed 's/.* refused=\([a-z_.0-9]*\).*/\1/'; return;;
        ?*) break;;
        esac
        i=$((i + 1)); sleep 0.02
    done
    echo none
}

# --- let in, or not ------------------------------------------------------
u=http://vod.test/a/b.ts
t=$(sign -host vod.test -path /a/)
t2=$(sign)
expect "no token" "$(get "$u")" 403
expect "its reason" "$(refused)" cat_missing
expect "a 403 says" "$(cc)" "private"
expect "in the query" "$(get "$u?CAT=$t")" 200
expect "control: no reason for one let in" "$(refused)" none
expect "a miss says" "$(cc)" "max-age=600, private"
expect "in the field" "$(get -H "CTA-Common-Access-Token: $t" "$u")" 200
expect "a hit says" "$(cc)" "max-age=600, private"
expect "in the path" "$(get "http://vod.test/a;CAT=$t/b.ts")" 200
expect "in a cookie" "$(get -H "Cookie: x=1; cat=$t" "$u")" 200
expect "by a shared secret" "$(get "$u?CAT=$("$burrow" -sign-cat "$T/secret" -alg hs256 -kid s -iss portal -aud cdn)")" 200
expect "a bad one and a good one" "$(get "$u?CAT=x&CAT=$t")" 200
expect "in the field, and another in the query" "$(get -H "CTA-Common-Access-Token: $t" "$u?CAT=$(sign)")" 200
expect "fetches for them all" "$(fetches /vod/)" 1
expect "what the parent was sent" "$(grep /vod/ "$T/origin.log")" "GET /vod/a/b.ts token=None cookie=None auth=None proof=None"
for where in "CTA-Common-Access-Token: $t" "Cookie: x=1; cat=$t"; do
    n=$(fetches /vod/a/new)
    expect "a miss with it in ${where%%:*}" "$(get -H "$where" "http://vod.test/a/new$n")" 200
done
expect "what the parent was sent for those" "$(grep -o '/vod/a/new.*' "$T/origin.log" | tr '\n' ' ')" "/vod/a/new0 token=None cookie=None auth=None proof=None /vod/a/new1 token=None cookie=x=1 auth=None proof=None "
expect "no token, with the response stored" "$(get "$u")" 403
# burrow's own answer to a TRACE (RFC 9110 §9.3.8) has no token either.
traced() { get -X TRACE -H 'Max-Forwards: 0' "$@"; echo " $(head -1 "$T/body" | tr -d '\r') tokens=$(grep -cF -e "$t" "$T/body" || true)"; }
expect "a TRACE, its token in the query" "$(traced "$u?CAT=$t")" "200 TRACE /a/b.ts HTTP/1.1 tokens=0"
expect "in the path" "$(traced "http://vod.test/a;CAT=$t/b.ts")" "200 TRACE /a/b.ts HTTP/1.1 tokens=0"
expect "in the field" "$(traced -H "CTA-Common-Access-Token: $t" "$u")" "200 TRACE /a/b.ts HTTP/1.1 tokens=0"
expect "control: in a field that is none of its" "$(traced -H "X-Other: $t" "$u?CAT=$t")" "200 TRACE /a/b.ts HTTP/1.1 tokens=1"
expect "without one" "$(traced "$u")" "403 Forbidden tokens=0"
expect "a bad one in the field, a good one in the query" "$(get -H "CTA-Common-Access-Token: x" "$u?CAT=$t")" 403
expect "expired" "$(get "$u?CAT=$(sign -expires 1000)")" 403
expect "its reason" "$(refused)" cat_claim.exp
expect "expired a minute ago" "$(get "$u?CAT=$(sign -expires $(($(date +%s) - 60)))")" 403
expect "from ten minutes on" "$(get "$u?CAT=$(sign -not-before $(($(date +%s) + 600)))")" 403
expect "its reason" "$(refused)" cat_claim.nbf
expect "from a minute ago" "$(get "$u?CAT=$(sign -not-before $(($(date +%s) - 60)))")" 200
expect "two bad ones" "$(get "$u?CAT=x&CAT=$(sign -expires 1000)")" 403
expect "the reason of the first" "$(refused)" cat_malformed
expect "for another path" "$(get "http://vod.test/b?CAT=$t")" 403
expect "its reason" "$(refused)" cat_claim.catu
expect "out of its path by dots" "$(get "http://vod.test/a/%2e./b?CAT=$t")" 403
expect "by an encoded slash" "$(get "http://vod.test/a/..%2fb?CAT=$t")" 403
expect "its reason" "$(refused)" cat_path
expect "an encoded slash in its path" "$(get "http://vod.test/a/b%2fc?CAT=$t")" 403
expect "its reason" "$(refused)" cat_path
expect "control: a slash" "$(get "http://vod.test/a/b/c?CAT=$t")" 200
# With the rules' check of the path off, the token's refuses them; with
# that off too, they are let in.
main=$port port=$(free_port)
for how in 1:403 tokens:200; do
    sed "s/port = $main/port = $port/; s/access\.log/access2.log/" "$T/burrow.zon" > "$T/any.zon"
    BURROW_TEST_ANY_READING=${how%:*} "$burrow" -cfg "$T/any.zon" >> "$T/burrow.log" 2>&1 &
    apid=$!
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$port/"; do
        i=$((i + 1)); [ $i -lt 100 ] || { problem "burrow for the control did not start"; break; }
        sleep 0.05
    done
    for p in ..%2fb b%2fc; do
        expect "control ${how%:*}: /a/$p" "$(get "http://vod.test/a/$p?CAT=$t")" "${how#*:}"
    done
    kill "$apid"; wait "$apid" 2>/dev/null || true; apid=
done
port=$main
expect "cut, the URL of another rule" "$(get "http://vod.test/i;CAT=$(sign)/x")" 403
expect "its reason" "$(refused)" cat_path
expect "for another method" "$(get "$u?CAT=$(sign -method POST)")" 403
expect "its reason" "$(refused)" cat_claim.catm
expect "for this network" "$(get "$u?CAT=$(sign -net 127.0.0.0/24)")" 200
expect "for another" "$(get "$u?CAT=$(sign -net 192.0.2.0/24)")" 403
expect "its reason" "$(refused)" cat_claim.catnip
expect "for another audience" "$(get "$u?CAT=$("$burrow" -sign-cat "$T/ec.key" -alg es256 -kid e -iss portal -aud x)")" 403
expect "its reason" "$(refused)" cat_claim.aud
expect "by another key" "$(get "$u?CAT=$("$burrow" -sign-cat "$T/ec2.key" -alg es256 -kid e -iss portal -aud cdn)")" 403
expect "its reason" "$(refused)" cat_signature
# Control: no `cat`: no refusal, and the tokens are passed on like the rest.
o=http://open.test/a/b.ts
expect "control: no token" "$(get "$o")" 200
expect "control: a miss says" "$(cc)" "max-age=600"
get "$o?CAT=$t" > /dev/null
get "$o?CAT=$(sign)" > /dev/null
expect "control: fetches" "$(fetches /open/)" 3
get -H "CTA-Common-Access-Token: $t" -H "Cookie: cat=$t" http://open.test/h > /dev/null
expect "control: what the parent was sent" "$(grep -c "/open/h token=$t cookie=cat=$t" "$T/origin.log" || true)" 1

# --- every response is private -------------------------------------------
says() { # HOST WANT-SUFFIX
    q="http://$1.test/a/b.ts?CAT=$t"
    expect "$1: 304" "$(get -H 'If-None-Match: "1"' "$q") $(cc)" "304 max-age=600$2"
    expect "$1: a range" "$(get -H 'Range: bytes=1-2' "$q") $(cc)" "206 max-age=600$2"
    expect "$1: two ranges" "$(get -H 'Range: bytes=0-0,5-6' "$q") $(cc)" "206 max-age=600$2"
    expect "$1: HEAD" "$(get -I "$q") $(cc)" "200 max-age=600$2"
    expect "$1: POST" "$(get -d x "$q") $(cc)" "200 max-age=600$2"
    expect "$1: HTTP/2" "$(get --http2-prior-knowledge "$q") $(cc)" "200 max-age=600$2"
}
says vod ", private"
says open ""
expect "a rules file that takes it away" "$(get "http://ruled.test/?CAT=$(sign)") $(cc)" "200 private"
expect "control: without cat" "$(get "http://openruled.test/") $(cc)" "200 "

# --- JSON, RSA, and another name -----------------------------------------
r=$("$burrow" -sign-cat "$T/rsa.key" -alg ps256 -kid r -iss portal)
expect "JSON: another name" "$(get "http://json.test/a?tok=$r&x=1")" 200
expect "JSON: another field" "$(get -H "X-Tok: $r" "http://json.test/a?x=1")" 200
expect "JSON: what the parent was sent" "$(grep -o '/json/a.*' "$T/origin.log")" "/json/a?x=1 token=None cookie=None auth=None proof=None"

# --- bound to a key ------------------------------------------------------
openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/client.key"
jkt=$("$burrow" -dpop-jkt "$T/client.key")
bound=$(sign -jkt "$jkt")
prove() { "$burrow" -sign-dpop "$T/client.key" "$@"; }
d=http://vod.test/d/1
expect "bound, with a proof" "$(get -H "DPoP: $(prove -url "$d")" "$d?CAT=$bound")" 200
expect "bound, without" "$(get "$d?CAT=$bound")" 403
expect "its reason" "$(refused)" cat_proof.missing
expect "control: not bound, without" "$(get "$d?CAT=$t2")" 200
expect "a proof by another key" "$(get -H "DPoP: $("$burrow" -sign-dpop "$T/rsa.key" -url "$d")" "$d?CAT=$bound")" 403
expect "its reason" "$(refused)" cat_proof.key
p=$(prove -url "$d")
changed=$(echo "$p" | sed -e 's/\.A\([^.]*\)$/.#\1/' -e 's/\.[^.#]\([^.]*\)$/.A\1/' -e 's/\.#/.B/')
expect "control: a proof" "$(get -H "DPoP: $p" "$d?CAT=$bound")" 200
expect "its signature changed" "$(get -H "DPoP: $changed" "$d?CAT=$bound")" 403
expect "its reason" "$(refused)" cat_proof.signature
expect "a proof for another URL" "$(get -H "DPoP: $(prove -url "$d")" "${d}0?CAT=$bound")" 403
expect "its reason" "$(refused)" cat_proof.url
expect "for another method" "$(get -H "DPoP: $(prove -url "$d" -method POST)" "$d?CAT=$bound")" 403
expect "its reason" "$(refused)" cat_proof.method
expect "a proof two minutes old" "$(get -H "DPoP: $(prove -url "$d" -at $(($(date +%s) - 120)))" "$d?CAT=$bound")" 403
expect "its reason" "$(refused)" cat_proof.time
expect "where the token allows it" "$(get -H "DPoP: $(prove -url "$d" -at $(($(date +%s) - 120)))" "$d?CAT=$(sign -jkt "$jkt" -dpop-window 300)")" 200
expect "with the token in the path" "$(get -H "DPoP: $(prove -url "http://vod.test/d;CAT=$bound/1")" "http://vod.test/d;CAT=$bound/1")" 200
expect "over HTTP/2" "$(get --http2-prior-knowledge -H "DPoP: $(prove -url "$d")" "$d?CAT=$bound")" 200
expect "what the parent was sent" "$(grep -o '/vod/d/.*' "$T/origin.log")" "/vod/d/1 token=None cookie=None auth=None proof=None"

# --- Authorization -------------------------------------------------------
www() { tr -d '\r' < "$T/head" | sed -n 's/^[Ww][Ww][Ww]-[Aa]uthenticate: //p'; } # of the last `get`
algs='algs="ES256 PS256"'
j=http://json.test/auth
rb=$("$burrow" -sign-cat "$T/rsa.key" -alg ps256 -kid r -iss portal -jkt "$jkt")
expect "Bearer" "$(get -H "Authorization: Bearer $r" "$j")" 200
expect "DPoP" "$(get -H "Authorization: DPoP $rb" -H "DPoP: $(prove -url "$j" -token "$rb")" "$j")" 200
expect "what the parent was sent" "$(grep -o '/json/auth.*' "$T/origin.log")" "/json/auth token=None cookie=None auth=None proof=None"
expect "no token" "$(get "$j") $(www)" "401 Bearer, DPoP $algs"
expect "a 401 says" "$(cc)" "private"
expect "no token, only Basic" "$(get -H "Authorization: Basic dTpw" "$j") $(www)" "401 Bearer, DPoP $algs"
expect "a bad one" "$(get -H "Authorization: Bearer x" "$j") $(www)" "401 Bearer error=\"invalid_token\", DPoP $algs"
expect "DPoP, a proof not of the token" "$(get -H "Authorization: DPoP $rb" -H "DPoP: $(prove -url "$j")" "$j") $(www)" "401 Bearer, DPoP error=\"invalid_dpop_proof\", $algs"
expect "its reason" "$(refused)" cat_proof.token
expect "bound, sent as Bearer" "$(get -H "Authorization: Bearer $rb" -H "DPoP: $(prove -url "$j" -token "$rb")" "$j")" 401
expect "its reason" "$(refused)" cat_proof.bearer
expect "not bound, sent as DPoP" "$(get -H "Authorization: DPoP $r" -H "DPoP: $(prove -url "$j" -token "$r")" "$j")" 401
expect "its reason" "$(refused)" cat_proof.unbound
expect "Basic beside a token" "$(get -H "Authorization: Basic dTpw" "$j/basic?tok=$r")" 200
expect "is the parent's" "$(grep -o '/json/auth/basic.*' "$T/origin.log")" "/json/auth/basic token=None cookie=None auth=Basic_dTpw proof=None"
expect "control: where it is not for burrow" "$(get -H "Authorization: Bearer $t" "$u") $(www)" "403 "
get -H "Authorization: Bearer opaque" "http://vod.test/d/2?CAT=$t2" > /dev/null
expect "control: what the parent was sent" "$(grep -o '/vod/d/2.*' "$T/origin.log")" "/vod/d/2 token=None cookie=None auth=Bearer_opaque proof=None"

# Tokens are still good once logged, so none is: let in or not.
get "http://vod.test/b?CAT=$t" > /dev/null
expect "tokens logged" "$(grep -v ' rule=open ' "$T/access.log" | grep -c "$t\|$r\|$bound\|$rb" || true)" 0
expect "control: without cat" "$([ "$(grep ' rule=open ' "$T/access.log" | grep -c "$t" || true)" -lt 1 ] && echo none || echo some)" some

# Logged as any query is, so after the count above.
expect "JSON: CAT is nothing there" "$(get "http://json.test/a?CAT=$r")" 401

# --- reload --------------------------------------------------------------
reload() { # waits for TEXT in the log, after what it has
    n=$(grep -c "$1" "$T/burrow.log" || true)
    kill -HUP "$bpid"
    i=0
    while [ "$(grep -c "$1" "$T/burrow.log" || true)" -le "$n" ]; do
        i=$((i + 1)); [ $i -lt 200 ] || { problem "no '$1' in the log after SIGHUP"; return; }
        sleep 0.05
    done
}
cp "$T/secret" "$T/old.secret"
echo 'sesame, open' > "$T/secret"
reload "keeping the running config"
expect "with a bad secret file, the old keys" "$(get "$u?CAT=$t")" 200
grep "cat.zon" "$T/burrow.log" || problem "the log does not name the file"
expect "secrets in the log" "$(grep -c sesame "$T/burrow.log" || true)" 0
cp "$T/old.secret" "$T/secret"
cp "$T/ec2.pub" "$T/ec.pub"
reload "reloaded"
expect "the old key, replaced" "$(get "$u?CAT=$t")" 403
cp "$T/ec2.key" "$T/ec.key"
expect "the new one" "$(get "$u?CAT=$(sign)")" 200

# --- good for one request ------------------------------------------------
o=http://vod.test/once
one=$(sign -replay 1)
expect "good for one request, its first" "$(get "$o?CAT=$one")" 200
expect "its second" "$(get "$o?CAT=$one")" 403
expect "its reason" "$(refused)" cat_replay
expect "in the field" "$(get -H "CTA-Common-Access-Token: $one" "$o")" 403
expect "for another URL" "$(get "http://vod.test/other?CAT=$one")" 403
expect "another such token" "$(get "$o?CAT=$(sign -replay 1)")" 200
for n in 0 2; do
    again=$(sign -replay $n)
    expect "control: -replay $n, twice" "$(get "$o?CAT=$again") $(get "$o?CAT=$again")" "200 200"
done
expect "what is said of 2" "$(grep -c "tokens of portal have catreplay 2" "$T/burrow.log" || true)" 1
far=$(sign -replay 1 -path /far/)
expect "refused for its path" "$(get "$o?CAT=$far")" 403
expect "its reason" "$(refused)" cat_claim.catu
expect "is not used up" "$(get "http://vod.test/far/1?CAT=$far")" 200
key=$(sign -replay 1 -jkt "$jkt")
expect "bound, without its proof" "$(get "$o?CAT=$key")" 403
expect "is not used up" "$(get -H "DPoP: $(prove -url "$o")" "$o?CAT=$key")" 200
expect "and then is" "$(get -H "DPoP: $(prove -url "$o")" "$o?CAT=$key")" 403
# At once, of one token: one is let in.
at_once() { # TOKEN: how many of 20
    waits=
    for n in $(seq 20); do
        curl -s -o /dev/null -w '%{http_code}\n' --connect-to "::127.0.0.1:$port" "$o?CAT=$1" > "$T/once.$n" &
        waits="$waits $!"
    done
    wait $waits
    cat "$T"/once.* | grep -c 200 || true
}
expect "20 at once" "$(at_once "$(sign -replay 1)")" 1
expect "control: 20 at once, as often as it likes" "$(at_once "$(sign)")" 20
reload "reloaded"
expect "after a reload" "$(get "$o?CAT=$one")" 403
expect "control: another, after it" "$(get "$o?CAT=$(sign -replay 1)")" 200
expect "in the stats" "$(curl -s "http://127.0.0.1:$port/_stats" | python3 -c '
import json, sys
s = json.load(sys.stdin)["cat_replay"]
print(s["used"], s["refused"], s["forgotten"])')" "6 24 0"

[ "$problems" -eq 0 ] || { echo "FAIL: $problems problem(s)" >&2; cat "$T/burrow.log" >&2; exit 1; }
echo "PASS"
