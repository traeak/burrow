#!/bin/sh
# End-to-end check of revalidation rules (docs/revalidate.md), made with
# `burrow -sign-revalidate`: two edges and a middle tier, whose URLs are
# not the edges', in front of an origin whose files change.
#  - A rule at an edge has the new file at once, through the middle tier,
#    and then hits again. Control: the edge without the rule has the old
#    one, and gets the new one, from the middle tier, with the rule.
#  - A rule is for the URL at the parent, so for every client URL of it.
#    Control: one written for a client URL does nothing. With `url_type`
#    `pristine` it is the other way round.
#  - Edges that ask for the origin's own URL through the middle tier
#    (`proxy_url`), whose rule has the same `from` and `to`: one whole-URL
#    pattern is for both tiers, and the middle one uses it for the edge
#    that does not have it. Control: the same before it was passed up.
#  - An https origin through it is a tunnel, which burrow refuses.
#  - An unchanged file is validated once, with a 304.
#  - Where `stale-while-revalidate` would serve the old one, it is not.
#  - Control: a middle tier that does not `accept` answers with the old
#    file; the edge asks again each time, and has the new one once it does.
#  - A client's rule stops at the edge; a forged one at the middle tier.
#    Control: a genuine one sent to the middle tier itself. One that has
#    expired does nothing there.
#  - The middle tier remembers rules, for other requests, through a reload.
#  - A rule no key signed is not loaded, and the running ones stay.
#  - With the origin gone, the old file is served.
#
# usage: tools/check-revalidate.sh   (after `zig build`; needs python3,
# curl and openssl. BURROW=path picks another binary; BURROW_IO is passed
# on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
pids=
cleanup() {
    for p in $pids; do kill "$p" 2>/dev/null || true; done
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

# Every file is the word in $T/version, but /same; /swr has a window.
cat > "$T/origin.py" <<'PY'
import http.server, sys
log = open(sys.argv[1], "a", buffering=1)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = b"same" if "/same" in self.path else open(sys.argv[3], "rb").read()
        tag = '"%s"' % body.decode()
        known = self.headers.get("If-None-Match") == tag
        log.write("%s %d\n" % (self.path, 304 if known else 200))
        self.send_response(304 if known else 200)
        self.send_header("Cache-Control", "max-age=1, stale-while-revalidate=600" if "/swr" in self.path else "max-age=600")
        self.send_header("ETag", tag)
        if not known:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not known:
            self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
PY
printf old > "$T/version"
: > "$T/origin.log"
oport=$(free_port) mport=$(free_port) p0=$(free_port) p1=$(free_port)
python3 -I "$T/origin.py" "$T/origin.log" "$oport" "$T/version" &
opid=$!
pids=$opid
for k in key other; do
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/$k.pem" 2>/dev/null
    openssl pkey -in "$T/$k.pem" -pubout -out "$T/$k.pub" 2>/dev/null
done

file() { # NAME ACCEPT RULES: a revalidate file
    # Not echo: a shell's may take the backslashes of $3 for its own.
    printf '.{ .keys = .{.{ .alg = .es256, .public_key_file = "%s" }}, .accept = %s, .rules = .{ %s } }\n' "$T/key.pub" "$2" "$3" > "$T/$1.zon"
}
file edge0 false ""
file edge1 false ""
file mid true ""
file off false ""
rule() { # NAME FROM TO MORE
    echo ".{ .name = \"$1\", .from = \"$2\", .to = .{.{ .url = \"$3\" }}, $4 },"
}
config() { # NAME PORT RULES
    cat > "$T/$1-remap.zon" <<ZON
.{ .retry_num = 0, .timeout_ms = 5000, .retry_codes = .{}, .parent_selection = .consistent_hash, .stats = .{ .allow = .{"127.0.0.1/32"} }, .rules = .{
$3
} }
ZON
    echo ".{ .port = $2, .https_port = 0, .management_port = 0, .stats_path = \"/_stats\", .remap_rules_file = \"$T/$1-remap.zon\" }" > "$T/$1-burrow.zon"
}
for n in 0 1; do
    [ $n = 0 ] && p=$p0 || p=$p1
    config "edge$n" "$p" "
$(rule www http://www.test "http://127.0.0.1:$mport/site" ".revalidate = \"$T/edge$n.zon\"")
$(rule off http://off.test "http://127.0.0.1:$mport/off" ".revalidate = \"$T/edge$n.zon\"")
$(rule alias http://alias.test "http://127.0.0.1:$mport/site" ".revalidate = \"$T/edge$n.zon\"")
$(rule plain http://plain.test "http://127.0.0.1:$mport/site" "")
.{ .name = \"fwd\", .from = \"http://fwd.test\", .revalidate = \"$T/edge$n.zon\", .to = .{.{ .url = \"http://127.0.0.1:$oport/fwd\", .proxy_url = \"http://127.0.0.1:$mport\" }} },
.{ .name = \"tls\", .from = \"http://tls.test\", .to = .{.{ .url = \"https://127.0.0.1:$oport\", .proxy_url = \"http://127.0.0.1:$mport\" }} },"
done
config mid "$mport" "
$(rule fwd "http://127.0.0.1:$oport/fwd" "http://127.0.0.1:$oport/fwd" ".revalidate = \"$T/mid.zon\"")
$(rule site "http://127.0.0.1:$mport/site" "http://127.0.0.1:$oport/site" ".revalidate = \"$T/mid.zon\"")
$(rule off "http://127.0.0.1:$mport/off" "http://127.0.0.1:$oport/off" ".revalidate = \"$T/off.zon\"")"

up() { # WHAT PORT PATH
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$2$3"; do
        i=$((i + 1)); [ $i -lt 100 ] || { cat "$T"/*.out; echo "FAIL: $1 did not start" >&2; exit 1; }
        sleep 0.05
    done
}
up "the origin" "$oport" /up
for n in mid edge0 edge1; do
    "$burrow" -cfg "$T/$n-burrow.zon" > "$T/$n.out" 2>&1 &
    eval "pid_$n=$!"
    pids="$pids $!"
done
up mid "$mport" /_stats; up edge0 "$p0" /_stats; up edge1 "$p1" /_stats

at0() { curl -s --connect-to "::127.0.0.1:$p0" "$@"; }
at1() { curl -s --connect-to "::127.0.0.1:$p1" "$@"; }
mid() { p=$1; shift; curl -s "$@" "http://127.0.0.1:$mport$p"; }
asked() { grep -c "^$1 " "$T/origin.log" || true; }
stat() { # PORT NAME
    curl -s "http://127.0.0.1:$1/_stats" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["revalidate"][sys.argv[1]])' "$2"
}
reload() { # NAME TEXT: waits for TEXT in its output, after what it has
    n=$(grep -c "$2" "$T/$1.out" || true)
    eval "kill -HUP \$pid_$1"
    i=0
    while [ "$(grep -c "$2" "$T/$1.out" || true)" -le "$n" ]; do
        i=$((i + 1)); [ $i -lt 200 ] || { problem "no '$2' from $1 after SIGHUP"; return; }
        sleep 0.05
    done
}
sign() { "$burrow" -sign-revalidate "$T/key.pem" -alg es256 -for 600 "$@"; }
# A rule stales what is as old as its second: what is fetched in the
# next one is newer.
pass() { while [ "$(date +%s)" -le "$1" ]; do sleep 0.05; done; }
wire() { # a rule in JSON, as a tier passes it up
    python3 -I -c 'import json, sys, urllib.parse as u; r = json.loads(sys.argv[1]); print(u.quote(r["regex"], safe=""), r["expires"], r["time"], r["signature"])' "$1"
}

# --- a rule at one edge, then at the other -------------------------------
for f in a b d same swr; do at0 "http://www.test/$f" > /dev/null; at1 "http://www.test/$f" > /dev/null; done
at0 http://off.test/a > /dev/null
for f in a b c; do at0 "http://fwd.test/$f" > /dev/null; done
for f in x y z; do mid "/site/shared/$f" > /dev/null; done
mid /site/direct > /dev/null
expect "fetches for two edges" "$(asked /site/a)" 1
now=$(date +%s)
pass $((now + 1)) # /swr is past its max-age
printf new > "$T/version"
expect "control: no rule" "$(at0 http://www.test/a)" old
expect "control: no rule, with a window" "$(at1 http://www.test/swr)" old
# That validated it behind the response, at both tiers.
now=$(date +%s)
r=$(sign -at "$now" -regex "^http://127\.0\.0\.1:$mport/(site|off)/")
file edge0 false "$(sign -at "$now" -regex '^http://(www|alias)\.test/')"
pass "$now"
reload edge0 reloaded
expect "control: a rule for the client's URL" "$(at0 http://www.test/b)" old
pristine() { sed -i 's/\.accept/.url_type = .pristine, .accept/' "$T/$1.zon"; }
pristine edge0
reload edge0 reloaded
expect "the same, pristine" "$(at0 http://www.test/d)" new
file edge0 false "$r"
pristine edge0
reload edge0 reloaded
expect "control: a rule for the URL at the parent, pristine" "$(at0 http://alias.test/b)" old
file edge0 false "$r"
reload edge0 reloaded
expect "with a rule, by another client URL" "$(at0 http://alias.test/b)" new
expect "with a rule" "$(at0 http://www.test/a)" new
expect "fetches" "$(asked /site/a)" 2
forced=$(stat "$p0" forced)
expect "again" "$(at0 http://www.test/a)" new
expect "validated for the second" "$(($(stat "$p0" forced) - forced))" 0
expect "fetches after it" "$(asked /site/a)" 2
expect "not served while validated" "$(at0 http://www.test/swr)" new
expect "unchanged" "$(at0 http://www.test/same)" same
at0 http://www.test/same > /dev/null
expect "asked of the origin" "$(grep '^/site/same' "$T/origin.log" | tr '\n' ' ')" "/site/same 200 /site/same 304 "
expect "control: the other edge" "$(at1 http://www.test/a)" old
file edge1 false "$r"
reload edge1 reloaded
expect "with the rule" "$(at1 http://www.test/a)" new
expect "fetches for both" "$(asked /site/a)" 2

# --- a middle tier that does not take them -------------------------------
expect "control: rules not accepted" "$(at0 http://off.test/a)" old
forced=$(stat "$p0" forced)
at0 http://off.test/a > /dev/null
expect "asked again" "$(($(stat "$p0" forced) - forced))" 1
file off true ""
reload mid reloaded
expect "once accepted" "$(at0 http://off.test/a)" new
forced=$(stat "$p0" forced)
at0 http://off.test/a > /dev/null
expect "asked again, now" "$(($(stat "$p0" forced) - forced))" 0

# --- who may send them ---------------------------------------------------
learned=$(stat "$mport" learned)
j=$(sign -at "$now" -json -regex /direct)
w=$(wire "$j")
for h in plain www; do # plain first: www has the middle tier's copy renewed
    at0 -H "X-Revalidate-Rule: $w" "http://$h.test/direct" > "$T/got"
    expect "a client's rule, by $h.test" "$(cat "$T/got")" "$([ $h = www ] && echo new || echo old)"
done 2>/dev/null
expect "rules the middle tier learned from a client" "$(($(stat "$mport" learned) - learned))" 0
mid /site/direct2 > /dev/null
printf newer > "$T/version"
forged=$(echo "$w" | sed 's,direct,direct2,')
expect "a forged one" "$(mid /site/direct2 -H "X-Revalidate-Rule: $forged")" new
expect "refused" "$(stat "$mport" refused)" 1
now=$(date +%s)
w=$(wire "$("$burrow" -sign-revalidate "$T/key.pem" -alg es256 -at "$now" -expires $((now + 1)) -json -regex /direct2)")
pass $((now + 1))
expect "an expired one" "$(mid /site/direct2 -H "X-Revalidate-Rule: $w")" new
w=$(wire "$(sign -at "$now" -json -regex /direct2)")
expect "control: a genuine one" "$(mid /site/direct2 -H "X-Revalidate-Rule: $w")" newer
expect "learned" "$(($(stat "$mport" learned) - learned))" 1

# --- what the middle tier remembers --------------------------------------
expect "control: before" "$(mid /site/shared/x)" old
now=$(date +%s)
file edge0 false "$r $(sign -at "$now" -regex /shared/)"
pass "$now"
reload edge0 reloaded
at0 http://www.test/shared/new > /dev/null
expect "another URL of the rule's, with no rule sent" "$(mid /site/shared/x)" newer
reload mid reloaded
expect "after a reload" "$(mid /site/shared/y)" newer
expect "control: no rule for it" "$(mid /site/a)" new

# --- the origin's URL at every tier --------------------------------------
expect "control: the other edge, before" "$(at1 http://fwd.test/b)" old
now=$(date +%s)
file edge0 false "$(sign -at "$now" -regex "^http://127\.0\.0\.1:$oport/fwd/")"
pass "$now"
reload edge0 reloaded
expect "control: before it is passed up" "$(at1 http://fwd.test/a)" old
expect "through the middle tier" "$(at0 http://fwd.test/a)" newer
expect "fetches" "$(asked /fwd/a)" 2
expect "another URL, by the edge without the rule" "$(at1 http://fwd.test/c)" newer
expect "an https origin" "$(at0 -o /dev/null -w '%{http_code}' http://tls.test/a)" 502
grep -q "refused CONNECT.* 501" "$T/edge0.out" && ok "the log says why" || problem "the log does not say why"
file edge0 false "$r"
reload edge0 reloaded

# --- a file that is not right --------------------------------------------
bad=$("$burrow" -sign-revalidate "$T/other.pem" -alg es256 -for 600 -regex /q)
file edge0 false "$bad"
reload edge0 "keeping the running config"
grep -q "none of the keys" "$T/edge0.out" && ok "the log says why" || problem "the log does not say why"
expect "the rules it had" "$(stat "$p0" refused)" 0
expect "the file for both" "$(at0 http://www.test/a)" new

# --- no origin -----------------------------------------------------------
now=$(date +%s)
file edge0 false "$(sign -at "$now" -regex /a)"
pass "$now"
kill "$opid"; wait "$opid" 2>/dev/null || true
reload edge0 reloaded
forced=$(stat "$p0" forced)
expect "with the origin gone" "$(at0 -w ' %{http_code}' http://www.test/a)" "new 200"
expect "it was asked for" "$(($(stat "$p0" forced) - forced))" 1

[ "$problems" -eq 0 ] || { echo "FAIL: $problems problem(s)" >&2; cat "$T"/*.out "$T/origin.log" >&2; exit 1; }
echo "PASS"
