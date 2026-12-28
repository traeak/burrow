#!/bin/sh
# End-to-end check of the Via field (RFC 9110 §7.6.3): a parent gets the
# client's and burrow's own; a request that has been through this burrow
# before, by a rule whose parent is burrow itself, by another burrow and
# back, or by a rules file's setBodyFrom, is refused with 508; and
# one that only passes through two burrows is not. The control sends no Via
# (BURROW_TEST_NO_VIA), and its loops go on until something times out.
#
# And of Max-Forwards (§7.6.2): an OPTIONS or a TRACE goes that many hops,
# and the one it ends at answers it, also where it has come round a loop. The
# control passes it on as it came (BURROW_TEST_IGNORE_MAX_FORWARDS).
#
# usage: tools/check-loop.sh   (after zig build; needs python3 and curl
# with HTTP/2. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18995
bport=18996 # the other burrow
cport=18997 # the control
oport=18998 # the origin
problems=0
pids=
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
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

cat > "$tmp/origin.py" <<'PY'
# Answers with the Via lines it got; /count/X with how many paths that start
# with /X it was asked for; and 404 for one under /missing. OPTIONS and TRACE
# with the method, and the Max-Forwards it got.
import http.server, sys
asked = []
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path.startswith("/count/"): b = b"%d" % sum(p.startswith(self.path[6:]) for p in asked)
        else:
            asked.append(self.path)
            b = " | ".join(self.headers.get_all("Via") or ["none"]).encode()
        self.send_response(404 if self.path.startswith("/missing/") else 200)
        self.send_header("Cache-Control", "no-store" if self.path.startswith("/count/") else "max-age=60")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def limited(self):
        b = ("%s %s" % (self.command, self.headers.get("Max-Forwards"))).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    do_OPTIONS = do_TRACE = limited
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 -I "$tmp/origin.py" $oport 2> "$tmp/origin.log" &
pids="$pids $!"

cat > "$tmp/refuse.zig" <<'ZIG'
const burrow = @import("burrow");
pub fn remap(req: burrow.ClientRequest) void {
    req.setHeader("X-Secret", "of-the-rules");
    if (req.path().eql("refused")) {
        req.respond(403, "no", "text/plain");
    }
}
ZIG
cat > "$tmp/page.zig" <<'ZIG'
const burrow = @import("burrow");
pub fn read_response(sresp: burrow.ServerResponse, req: burrow.ClientRequest) void {
    if (sresp.status().eql(404)) {
        sresp.setBodyFrom(.{ "http://page.test/", req.path() });
    }
}
ZIG
start() { # NAME PORT OTHER: burrow on PORT, whose loops go by OTHER
  cat > "$tmp/$1-remap.zon" <<EOF
.{ .retry_num = 0, .timeout_ms = 1500, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .from = "http://origin.test/", .to = .{.{ .url = "http://127.0.0.1:$oport/" }} },
     .{ .from = "http://rules.test/", .rules_file = "$tmp/refuse.zig", .to = .{.{ .url = "http://127.0.0.1:$oport/" }} },
     // Through the other burrow, to the origin.
     .{ .from = "http://tier.test/", .to = .{.{ .url = "http://127.0.0.1:$3/up/" }} },
     .{ .from = "http://127.0.0.1:$2/up/", .to = .{.{ .url = "http://127.0.0.1:$oport/" }} },
     // To this one, for ever.
     .{ .from = "http://self.test/", .to = .{.{ .url = "http://127.0.0.1:$2/self/" }} },
     .{ .from = "http://127.0.0.1:$2/self/", .to = .{.{ .url = "http://127.0.0.1:$2/self/" }} },
     // To the other, and back.
     .{ .from = "http://round.test/", .to = .{.{ .url = "http://127.0.0.1:$3/round/" }} },
     .{ .from = "http://127.0.0.1:$2/round/", .to = .{.{ .url = "http://127.0.0.1:$3/round/" }} },
     // An error page that is one itself, by a longer URL each time.
     .{ .from = "http://error.test/", .rules_file = "$tmp/page.zig", .to = .{.{ .url = "http://127.0.0.1:$oport/missing/" }} },
     .{ .from = "http://page.test/", .to = .{.{ .url = "http://127.0.0.1:$2/error/" }} },
     .{ .from = "http://127.0.0.1:$2/error/", .rules_file = "$tmp/page.zig", .to = .{.{ .url = "http://127.0.0.1:$oport/missing/$1/" }} },
   } }
EOF
  cat > "$tmp/$1.zon" <<EOF
.{ .port = $2, .https_port = 0, .management_port = 0, .stats_path = "/_stats", .http2 = true,
   .max_connections = 64, .remap_rules_file = "$tmp/$1-remap.zon" }
EOF
  "$burrow" -cfg "$tmp/$1.zon" > "$tmp/$1.log" 2>&1 &
  pids="$pids $!"
  n=0
  until curl -s -o "$tmp/null" "http://127.0.0.1:$2/_stats"; do
    n=$((n + 1))
    [ $n -lt 100 ] || { cat "$tmp/$1.log"; echo "PROBLEM: burrow did not start"; exit 1; }
    sleep 0.1
  done
}
start burrow $port $bport
start other $bport $port
export BURROW_TEST_NO_VIA=1 BURROW_TEST_IGNORE_MAX_FORWARDS=1
start control $cport $cport
unset BURROW_TEST_NO_VIA BURROW_TEST_IGNORE_MAX_FORWARDS

ask() { # PORT HOST PATH [CURL OPTIONS]: the body and the status
  p=$1 host=$2 path=$3
  shift 3
  curl -s -m 20 -w ' %{http_code}' -H "Host: $host" "$@" "http://127.0.0.1:$p$path"
}
names() { sed 's/burrow-[0-9a-f]\{16\}/NAME/g'; }
loops() { curl -s "http://127.0.0.1:$1/_stats" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["loops"])'; }

# --- what a parent gets ---
expect "burrow's own" "$(ask $port origin.test /a | names)" "1.1 NAME 200"
expect "HTTP/1.0" "$(ask $port origin.test /b --http1.0 | names)" "1.0 NAME 200"
expect "HTTP/2" "$(ask $port origin.test /c --http2-prior-knowledge | names)" "2 NAME 200"
expect "after the client's, in order" "$(ask $port origin.test /d -H 'Via: 1.0 fred' -H 'Via: 1.1 lucy (a, b)' | names)" "1.0 fred | 1.1 lucy (a, b) | 1.1 NAME 200"
expect "of a request with a body" "$(ask $port origin.test /e -X GET -d x | names)" "1.1 NAME 200"
expect "of one for a range" "$(ask $port origin.test /f -r 0-2 | names)" "1.1 206"
tier=$(ask $port tier.test /t)
expect "through two burrows" "$(echo "$tier" | names)" "1.1 NAME | 1.1 NAME 200"
expect "each with a name of its own" "$(echo "$tier" | grep -o 'burrow-[0-9a-f]*' | sort -u | wc -l)" 2
expect "the same name for the next" "$(ask $port origin.test /g | cut -d' ' -f2)" "$(echo "$tier" | cut -d' ' -f2)"
expect "none was refused" "$(loops $port) $(loops $bport)" "0 0"

expect "control: none" "$(ask $cport origin.test /control)" "none 200"

# --- loops ---
expect "a rule whose parent is burrow itself" "$(ask $port self.test /x)" "Loop Detected 508"
expect "over HTTP/2" "$(ask $port self.test /y --http2-prior-knowledge)" "Loop Detected 508"
expect "a POST" "$(ask $port self.test /x -d body)" "Loop Detected 508"
expect "each counted" "$(loops $port)" 3
expect "to another burrow and back" "$(ask $port round.test /x)" "Loop Detected 508"
expect "counted by the one that saw it" "$(loops $port) $(loops $bport)" "4 0"
name=$(echo "$tier" | cut -d' ' -f2)
expect "a hit is refused too" "$(ask $port origin.test /a -H "Via: 1.0 fred, 1.1 $name (x), 1.1 lucy")" "Loop Detected 508"
expect "and not kept" "$(ask $port origin.test /a | names)" "1.1 NAME 200"
expect "another's name is not" "$(ask $port origin.test /a -H "Via: 1.1 burrow-0123456789abcdef" | names)" "1.1 NAME 200"
expect "an error page that is one itself" "$(ask $port error.test /e | names)" "1.1 NAME 404"
expect "which is not asked for" "$(ask $oport x /count/missing/burrow/)" "0 200"

# --- the control: not refused ---
expect "control: the loop ends with its timeout" "$(ask $cport self.test /x)" "Gateway Timeout 504"
ask $cport error.test /e > "$tmp/null"
n=$(ask $oport x /count/missing/control/ | cut -d' ' -f1)
if [ 10 -le "$n" ]; then ok "control: $n error pages asked for"; else problem "control: $n error pages asked for"; fi

# --- Max-Forwards ---
mf() { # PORT HOST METHOD VALUE [CURL OPTIONS]: as ask, on one line
  p=$1 host=$2 method=$3 value=$4
  shift 4
  ask "$p" "$host" /m -X "$method" -H "Max-Forwards: $value" "$@" | tr -d '\r' | tr '\n' ';' | names | sed 's/X-Request-Id: [0-9a-f]*/ID/I'
}
for m in OPTIONS TRACE; do
  expect "$m: one less for the parent" "$(mf $port origin.test $m 5)" "$m 4 200"
  expect "$m: the last hop" "$(mf $port origin.test $m 1)" "$m 0 200"
  expect "$m: through two burrows, two less" "$(mf $port tier.test $m 2)" "$m 0 200"
  expect "$m: more than it counts to" "$(mf $port origin.test $m 99999999999)" "$m 4294967294 200"
  expect "$m: none is not made up" "$(ask $port origin.test /m -X $m)" "$m None 200"
  for bad in x -1 "1, 2"; do expect "$m: '$bad' is no number" "$(mf $port origin.test $m "$bad")" "Bad Request 400"; done
  expect "$m: control: passed on as it came" "$(mf $cport origin.test $m 0) $(mf $cport origin.test $m 5)" "$m 0 200 $m 5 200"
done
expect "OPTIONS: at 0 burrow answers" "$(mf $port origin.test OPTIONS 0)" " 200"
expect "a TRACE with its message" "$(mf $port origin.test TRACE 0 -A me -H 'Accept: x' -H 'X-Request-Id: ab' | tr ';' '\n' | sed '/^$/d' | LC_ALL=C sort | tr '\n' ';')" " 200;Accept: x;Host: origin.test;ID;Max-Forwards: 0;TRACE /m HTTP/1.1;User-Agent: me;"
expect "over HTTP/2" "$(mf $port origin.test TRACE 0 --http2-prior-knowledge | cut -d';' -f1)" "TRACE /m HTTP/2"
expect "without its credentials" "$(mf $port origin.test TRACE 0 -H 'Cookie: s=1' -H 'Authorization: Basic x' | grep -ciE 'cookie|authorization' || true)" 0
expect "as message/http, not to be stored" "$(curl -s -o "$tmp/null" -D - -X TRACE -H 'Host: origin.test' -H 'Max-Forwards: 0' "http://127.0.0.1:$port/m" | tr -d '\r' | grep -iE '^(content-type|cache-control)' | tr 'A-Z' 'a-z' | sort | tr '\n' ' ')" "cache-control: no-store content-type: message/http "
expect "the second burrow answers a 1, and shows the first" "$(mf $port tier.test TRACE 1 | grep -o 'Max-Forwards: 0;.*Via: 1.1 NAME' | grep -c Via)" 1
expect "not what a rules file put there" "$(mf $port rules.test TRACE 0 | grep -c of-the-rules || true)" 0
expect "which may refuse it" "$(ask $port rules.test /refused -X TRACE -H 'Max-Forwards: 0')" "no 403"
expect "a loop: refused where it comes round" "$(mf $port round.test TRACE 9)" "Loop Detected 508"
expect "but traced up to there" "$(mf $port round.test TRACE 2 | grep -o 'Via: 1.1 NAME' | wc -l)" 2
expect "a GET's is let be" "$(ask $port origin.test /g0 -H 'Max-Forwards: 0' | names)" "1.1 NAME 200"

if grep -E 'panic|reached unreachable|Segmentation' "$tmp"/*.log; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
