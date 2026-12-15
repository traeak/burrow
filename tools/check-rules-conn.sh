#!/bin/sh
# End-to-end check of what rules read about a request's connections and
# its remap rule (docs/rules.md, "Connections and the remap rule"):
# req.clientPort() is the client's port; burrow.fromUrl and burrow.toUrl
# are the rule's from and first parent, with the scheme's port when the
# URL has none; burrow.nextHopHost() and burrow.nextHopPort() in
# send_request are the parent the request goes to, and burrow.serverUrl
# the URL sent there; .url is each URL whole; burrow.fileReadable reads a
# file beside the rules and sees it go; burrow.httpCntl
# reads the logging control a rule turned off; and burrow.isInternal()
# never holds for a client's request.
#
# usage: tools/check-rules-conn.sh   (after `zig build`; needs python3 and
# curl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18910
oport=18911
problems=0
bpid=
opid=
cleanup() {
  # A process already gone must not stop the rest.
  [ -z "$bpid" ] || kill "$bpid" 2>/dev/null || true
  [ -z "$opid" ] || kill "$opid" 2>/dev/null || true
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
field() { # HEAD FIELD: FIELD's value in the response head HEAD
  printf '%s\n' "$1" | tr -d '\r' | awk -F': ' -v f="$(echo "$2" | tr A-Z a-z)" 'tolower($1) == f { print $2 }'
}

python3 -I "$here/plugin-origin.py" $oport 2> "$tmp/origin.log" &
opid=$!

cat > "$tmp/burrow.zon" <<EOF
.{ .port = $port, .https_port = 0, .management_port = 0, .remap_rules_file = "$tmp/remap.zon" }
EOF
cat > "$tmp/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_num = 0,
    .timeout_ms = 5000,
    .retry_codes = .{},
    .rules = .{
        .{ .name = "conn", .from = "http://conn.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }},
           .query_string = .{ .remap = true }, .rules_file = "$tmp/conn.zig" },
    },
}
EOF
cat > "$tmp/conn.zig" <<'RULES'
const burrow = @import("burrow");
const from = burrow.state("from");
const to = burrow.state("to");
const hop = burrow.state("hop");
const sent = burrow.state("sent");
const whole = burrow.state("whole");
const sent_whole = burrow.state("sent_whole");
const quiet = burrow.state("quiet");

pub fn remap(req: burrow.ClientRequest) void {
    from.set(.{ burrow.fromUrl(.scheme), "://", burrow.fromUrl(.host), ":", burrow.fromUrl(.port) });
    to.set(.{ burrow.toUrl(.host), ":", burrow.toUrl(.port), "/", burrow.toUrl(.path) });
    whole.set(.{ burrow.fromUrl(.url), " -> ", burrow.toUrl(.url) });
    if (req.header("X-Quiet").exists()) {
        burrow.setHttpCntl(.logging, false);
    }
    if (!burrow.httpCntl(.logging)) {
        quiet.set(true);
    }
}

pub fn send_request(sreq: burrow.ServerRequest) void {
    hop.set(.{ burrow.nextHopHost(), ":", burrow.nextHopPort() });
    sent.set(.{ burrow.serverUrl(.scheme), "://", burrow.serverUrl(.host), ":", burrow.serverUrl(.port), "/", burrow.serverUrl(.path), "?", burrow.serverUrl(.query) });
    sent_whole.set(burrow.serverUrl(.url));
}

pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
    resp.setHeader("X-Client-Port", req.clientPort());
    resp.setHeader("X-From", from);
    resp.setHeader("X-To", to);
    resp.setHeader("X-Hop", hop);
    resp.setHeader("X-Sent", sent);
    resp.setHeader("X-Whole", whole);
    resp.setHeader("X-Sent-Whole", sent_whole);
    if (quiet.isSet()) {
        resp.setHeader("X-Quiet-Seen", "1");
    }
    if (burrow.isInternal()) {
        resp.setHeader("X-Internal", "1");
    }
    if (burrow.fileReadable("healthy")) {
        resp.setHeader("X-Healthy", "1");
    }
}
RULES
: > "$tmp/healthy"
"$burrow" -cfg "$tmp/burrow.zon" >> "$tmp/log" 2>&1 &
bpid=$!
for _ in $(seq 50); do
  curl -s -o /dev/null -H 'Host: conn.test' "http://127.0.0.1:$port/count" && break
  sleep 0.1
done

# The system picks curl's port, which curl reports; a port of the check's
# own could still be in TIME_WAIT from the last run.
head=$(curl -s -m 5 -D - -o /dev/null -w 'local-port: %{local_port}\n' \
  -H 'Host: conn.test' "http://127.0.0.1:$port/count?n=1") || problem "curl failed: $?"
[ -n "$(field "$head" local-port)" ] || problem "curl gave no local port"
expect "clientPort() is the client's port" "$(field "$head" x-client-port)" "$(field "$head" local-port)"
expect "fromUrl() is the rule's from, with the scheme's port" "$(field "$head" x-from)" "http://conn.test:80"
expect "toUrl() is the rule's first parent" "$(field "$head" x-to)" "127.0.0.1:$oport/"
expect "nextHopHost() and nextHopPort() are the parent sent to" "$(field "$head" x-hop)" "127.0.0.1:$oport"
expect "serverUrl() is the URL sent there" "$(field "$head" x-sent)" "http://127.0.0.1:$oport/count?n=1"
expect "fromUrl(.url) and toUrl(.url) are the rule's whole URLs" "$(field "$head" x-whole)" "http://conn.test/ -> http://127.0.0.1:$oport/"
expect "serverUrl(.url) is the whole URL sent" "$(field "$head" x-sent-whole)" "http://127.0.0.1:$oport/count?n=1"
expect "httpCntl(.logging) is on by default" "$(field "$head" x-quiet-seen)" ""
expect "isInternal() does not hold for a client's request" "$(field "$head" x-internal)" ""

head=$(curl -s -m 5 -D - -o /dev/null -H 'Host: conn.test' -H 'X-Quiet: 1' "http://127.0.0.1:$port/count") ||
  problem "curl failed: $?"
expect "httpCntl(.logging) reads the control a rule turned off" "$(field "$head" x-quiet-seen)" 1
expect "fileReadable() finds the file beside the rules" "$(field "$head" x-healthy)" 1

# Gone while burrow runs: seen within the check's second, with no reload.
rm "$tmp/healthy"
seen=
for _ in $(seq 50); do
  head=$(curl -s -m 5 -D - -o /dev/null -H 'Host: conn.test' "http://127.0.0.1:$port/count") || problem "curl failed: $?"
  if [ -z "$(field "$head" x-healthy)" ]; then
    seen=1
    break
  fi
  sleep 0.1
done
expect "fileReadable() sees the file go" "$seen" 1

if [ "$problems" -ne 0 ]; then
  echo "$problems problem(s); burrow's log:"
  cat "$tmp/log"
  exit 1
fi
echo "all ok"
