#!/bin/sh
# End-to-end check of signed URLs (docs/url-sig.md), made with
# `burrow -sign-url`, each refusal with its control.
#  - Unsigned, expired, changed or for another client: 403, also once the
#    response is stored. Control: the same rule without `url_sig`.
#  - Two signatures of one URL share one stored response, and the parent
#    sees neither; nor do a rules file's cache keys. Control: the rule
#    without `url_sig`, where they are two.
#  - Signatures in the path, after an anchor and in a segment.
#  - `error_url`: 302.
#  - A reload takes up new keys, and keeps the old ones when the file is
#    bad, without printing them.
#
# usage: tools/check-url-sig.sh   (after `zig build`; needs python3 and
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
    if [ "$2" = "$3" ]; then ok "$1: $2"; else problem "$1: $2, not $3"; fi
}
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

# Logs each request's target.
cat > "$T/origin.py" <<'PY'
import http.server, sys
log = open(sys.argv[1], "a", buffering=1)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        log.write(self.path + "\n")
        self.send_response(200)
        self.send_header("Cache-Control", "max-age=600")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
PY
oport=$(free_port) port=$(free_port)
python3 -I "$T/origin.py" "$T/origin.log" "$oport" &
opid=$!
# Listening, before burrow asks: a refused connection is a 502.
for p in "$oport"; do
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$p/"; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: the origin did not start" >&2; exit 1; }
        sleep 0.05
    done
done

"$burrow" -new-url-keys > "$T/keys.zon"
"$burrow" -new-url-keys > "$T/keys2.zon"
cmp -s "$T/keys.zon" "$T/keys2.zon" && problem "-new-url-keys made the same keys twice"
# The same keys as JSON, with an anchor and an error_url.
python3 -I - "$T/keys.zon" "$T/keys.json" <<'PY'
import json, re, sys
keys = re.findall(r'"([^"]+)"', open(sys.argv[1]).read())
assert len(keys) == 16, keys
json.dump({"keys": keys, "sig_anchor": "urlsig", "error_url": "https://www.test/login"}, open(sys.argv[2], "w"))
PY
cat > "$T/sorted.zig" <<'ZIG'
const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("k/")) {
        req.setCacheKey(.{ "http://k/", req.path(), "?", req.sortedQuery() });
    }
}
ZIG
rule() { # NAME MORE
    echo ".{ .name = \"$1\", .from = \"http://$1.test\", .to = .{.{ .url = \"http://127.0.0.1:$oport/$1\" }}, .query_string = .{ .remap = true, .cache = true }, .rules_file = \"$T/sorted.zig\", $2 },"
}
cat > "$T/remap.zon" <<ZON
.{ .retry_num = 0, .timeout_ms = 5000, .retry_codes = .{}, .parent_selection = .consistent_hash, .rules = .{
$(rule signed ".url_sig = \"$T/keys.zon\"")
$(rule anchor ".url_sig = \"$T/keys.json\"")
$(rule open "")
} }
ZON
cat > "$T/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .remap_rules_file = "$T/remap.zon", .access_log = .{ .path = "$T/access.log" } }
ZON
"$burrow" -cfg "$T/burrow.zon" > "$T/burrow.log" 2>&1 &
bpid=$!
i=0
until curl -s -o /dev/null "http://127.0.0.1:$port/"; do
    i=$((i + 1)); [ $i -lt 100 ] || { cat "$T/burrow.log"; echo "FAIL: burrow did not start" >&2; exit 1; }
    sleep 0.05
done
sign() { "$burrow" -sign-url "$@"; }
# URL: its status, asked of burrow whatever its host. Its request id is
# left in $T/id, for `refused`.
get() {
    cat /proc/sys/kernel/random/uuid > "$T/id"
    curl -s -g --path-as-is -o /dev/null -w '%{http_code}' -H "X-Request-Id: $(cat "$T/id")" --connect-to "::127.0.0.1:$port" "$1"
}
fetches() { grep -c "^$1" "$T/origin.log" || true; } # TARGET-PREFIX
refused() { # the reason in the log line of the last `get`
    i=0
    while [ $i -lt 100 ]; do
        line=$(grep " id=$(cat "$T/id") " "$T/access.log" || true)
        case $line in
        *" refused="*) echo "$line" | sed 's/.* refused=\([a-z_]*\).*/\1/'; return;;
        ?*) break;;
        esac
        i=$((i + 1)); sleep 0.02
    done
    echo none
}

# --- in the query --------------------------------------------------------
u=http://signed.test/a/b.ts?x=1
a=$(sign "$T/keys.zon" "$u")
b=$(sign "$T/keys.zon" -key 7 -md5 -for 4000 -parts 01 "$u")
expect "unsigned" "$(get "$u")" 403
expect "its reason" "$(refused)" url_sig_missing
expect "signed" "$(get "$a")" 200
expect "control: no reason for one let in" "$(refused)" none
expect "signed by another key" "$(get "$b")" 200
expect "fetches for the two signatures" "$(fetches /signed/a/b.ts)" 1
expect "what the parent was asked" "$(grep '^/signed/a' "$T/origin.log")" "/signed/a/b.ts?x=1"
expect "unsigned, with the response stored" "$(get "$u")" 403
expect "expired" "$(get "$(sign "$T/keys.zon" -expires 1000 "$u")")" 403
expect "its reason" "$(refused)" url_sig_expired
expect "signed for another URL" "$(get "$(echo "$a" | sed 's/x=1/x=2/')")" 403
expect "its reason" "$(refused)" url_sig_mismatch
expect "for this client" "$(get "$(sign "$T/keys.zon" -client 127.0.0.1 "$u")")" 200
expect "for another" "$(get "$(sign "$T/keys.zon" -client 127.0.0.2 "$u")")" 403
expect "its reason" "$(refused)" url_sig_client
free=$(sign "$T/keys.zon" -parts 110 http://signed.test/free/x)
expect "a path only its start signed" "$(get "$(echo "$free" | sed 's,/free/x,/free/y,')")" 200
expect "out of it by dots" "$(get "$(echo "$free" | sed 's,/free/x,/free/%2e./paid,')")" 403
expect "its reason" "$(refused)" url_sig_path
# Control: no url_sig, no refusal, and the signatures are just queries.
o=http://open.test/a/b.ts?x=1
expect "control: unsigned, no url_sig" "$(get "$o")" 200
get "$(sign "$T/keys.zon" "$o")" > /dev/null
get "$(sign "$T/keys.zon" -key 7 "$o")" > /dev/null
expect "control: fetches, no url_sig" "$(fetches /open/a/b.ts)" 3

# --- a rules file's cache key --------------------------------------------
for h in signed open; do
    for k in 1 2; do get "$(sign "$T/keys.zon" -key $k "http://$h.test/k/$h?x=1")" > /dev/null; done
done
expect "fetches, keyed by the sorted query" "$(fetches /signed/k/)" 1
expect "control: no url_sig" "$(fetches /open/k/)" 2

# --- in the path, and error_url ------------------------------------------
p=http://anchor.test/v/index.m3u8?x=1
anchored=$(sign "$T/keys.json" -in-path "$p")
case $anchored in *";urlsig="*) ;; *) problem "no anchor in $anchored";; esac
expect "after the anchor" "$(get "$anchored")" 200
expect "in a segment" "$(get "$(sign "$T/keys.zon" -in-path "$p")")" 200
expect "a playlist's segment, by the same signature" "$(get "$(echo "$anchored" | sed 's/index.m3u8/1.ts/')")" 200
expect "what the parent was asked" "$(sort -u "$T/origin.log" | grep '^/anchor' | tr '\n' ' ')" "/anchor/v/1.ts?x=1 /anchor/v/index.m3u8?x=1 "
expect "fetches for the two" "$(fetches /anchor/v/index.m3u8)" 1
expect "another directory" "$(get "$(echo "$anchored" | sed 's,test/v;,test/w;,')")" 302
expect "where it is sent" "$(curl -s -o /dev/null -w '%{redirect_url}' --connect-to "::127.0.0.1:$port" "$p")" "https://www.test/login"

# A request let in leaves no signature in the log.
expect "signatures logged for the good" "$(grep ' status=200 ' "$T/access.log" | grep -v ' rule=open ' | grep -c 'S=\|urlsig' || true)" 0
expect "control: without url_sig" "$(grep ' status=200 ' "$T/access.log" | grep ' rule=open ' | grep -c 'S=' || true)" 4

# Nor in burrow's answer to a TRACE (RFC 9110 §9.3.8).
traced() { curl -s -g -X TRACE -H 'Max-Forwards: 0' --connect-to "::127.0.0.1:$port" "$1" | tr -d '\r' | head -1; } # URL
expect "a TRACE, signed in the query" "$(traced "$a")" "TRACE /a/b.ts?x=1 HTTP/1.1"
expect "in the path" "$(traced "$anchored")" "TRACE /v/index.m3u8?x=1 HTTP/1.1"
expect "unsigned" "$(traced "$u")" Forbidden
expect "control: without url_sig" "$(traced "$(sign "$T/keys.zon" "$o")" | grep -c 'S=' || true)" 1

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
cp "$T/keys.zon" "$T/old.zon"
echo '.{ .keys = .{"sesame"}, .open = sesame }' > "$T/keys.zon"
reload "keeping the running config"
expect "with a bad key file, the old keys" "$(get "$a")" 200
grep "url_sig" "$T/burrow.log" || problem "the log does not name the file"
expect "keys in the log" "$(grep -c sesame "$T/burrow.log" || true)" 0
cp "$T/keys2.zon" "$T/keys.zon"
reload "reloaded"
expect "the old keys, replaced" "$(get "$a")" 403
expect "the new ones" "$(get "$(sign "$T/keys.zon" "$u")")" 200

[ "$problems" -eq 0 ] || { echo "FAIL: $problems problem(s)" >&2; cat "$T/burrow.log" >&2; exit 1; }
echo "PASS"
