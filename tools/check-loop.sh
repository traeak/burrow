#!/bin/sh
# End-to-end check of the Via field (RFC 9110 §7.6.3): a parent gets the
# client's and burrow's own; a request that has been through this burrow
# before, by a rule whose parent is burrow itself, by another burrow and
# back, or by a rules file's setBodyFrom, is refused with 508; and
# one that only passes through two burrows is not. The control sends no Via
# (BURROW_TEST_NO_VIA), and its loops go on until something times out.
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
# with /X it was asked for; and 404 for one under /missing.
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
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 -I "$tmp/origin.py" $oport 2> "$tmp/origin.log" &
pids="$pids $!"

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
export BURROW_TEST_NO_VIA=1
start control $cport $cport
unset BURROW_TEST_NO_VIA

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

if grep -E 'panic|reached unreachable|Segmentation' "$tmp"/*.log; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
