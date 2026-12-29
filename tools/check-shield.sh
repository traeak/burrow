#!/bin/sh
# End-to-end check of the abuse shield (docs/abuse-shield.md): requests over
# a rate answered 429 with Retry-After, or their connection closed; an
# address blocked, for its time; too many connections, at once or held
# open; HTTP/2 errors, while a flood runs, but not those burrow makes;
# clients refused by fingerprint; trusted addresses; reloads, which keep
# what is counted; the counts in the stats, and the blocked addresses listed
# and unblocked. Clients come from several loopback addresses. Each section
# has its control.
#
# usage: tools/check-shield.sh   (after zig build; needs python3 with hpack,
# curl and openssl. BURROW=path picks another binary; BURROW_IO the
# backend.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=$here/../zig-out/bin/burrow
[ -z "$(printenv BURROW || true)" ] || burrow=$(printenv BURROW)
tmp=$(mktemp -d)
port=18990
sport=18991
oport=18992
mport=18994
problems=0
bpid=
opid=
cleanup() {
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
is() { # GOT WANT WHAT
    if [ "$1" = "$2" ]; then ok "$3"; else problem "$3: '$1', want '$2'"; fi
}

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" -days 2 -subj "/CN=s.test" \
    -addext "subjectAltName=DNS:s.test" 2>/dev/null

cat > "$tmp/origin.py" <<'PY'
import http.server, sys, time
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/slow": time.sleep(3)
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        # Larger than burrow fetches whole before it answers.
        self.send_header("Content-Length", "60000000" if self.path == "/cut" else "2")
        self.end_headers()
        self.wfile.write(b"ok" * 100000 if self.path == "/cut" else b"ok")
        if self.path == "/cut": self.close_connection = True
class S(http.server.ThreadingHTTPServer):
    request_queue_size = 512
S(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 -I "$tmp/origin.py" $oport 2> "$tmp/origin.log" &
opid=$!

cat > "$tmp/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_num = 0,
    .timeout_ms = 10000,
    .retry_codes = .{},
    .rules = .{
        .{ .name = "p", .from = "http://s.test:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "s", .from = "https://s.test:$sport", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
EOF
config() { # SHIELD-FILE, or nothing
    cat > "$tmp/burrow.zon" <<EOF
.{ .port = $port, .https_port = $sport, .management_port = $mport, .http2 = true, .remap_rules_file = "$tmp/remap.zon",
   .cert_file = "$tmp/cert.pem", .key_file = "$tmp/key.pem", .access_log = .{ .path = "$tmp/access.log" }, .abuse_shield = "$1", $extra }
EOF
}
extra=
start() {
    : > "$tmp/log"
    "$burrow" -cfg "$tmp/burrow.zon" 2>> "$tmp/log" &
    bpid=$!
    i=0
    until curl -s -o /dev/null --interface 127.0.0.99 "http://127.0.0.1:$port/"; do
        i=$((i + 1))
        if [ 50 -lt $i ]; then cat "$tmp/log"; echo "burrow did not start"; exit 1; fi
        sleep 0.1
    done
}
stop() {
    kill "$bpid"
    wait "$bpid" 2>/dev/null || true
    bpid=
}
restart() { # SHIELD-FILE
    [ -z "$bpid" ] || stop
    config "$1"
    start
}
reload() {
    n=$(grep -c "reload" "$tmp/log" || true)
    kill -HUP "$bpid"
    i=0
    while [ "$(grep -c "reload" "$tmp/log" || true)" = "$n" ] && [ $i -lt 50 ]; do i=$((i + 1)); sleep 0.1; done
}
# codes ADDRESS N [CURL ARGS]: the statuses of N requests on one connection.
codes() {
    from=$1 n=$2
    shift 2
    urls=
    while [ 0 -lt "$n" ]; do urls="$urls -o /dev/null http://s.test:$port/ok"; n=$((n - 1)); done
    # shellcheck disable=SC2086
    curl -s -m 10 --interface "$from" --resolve "s.test:$port:127.0.0.1" -w '%{http_code} ' "$@" $urls || true
}
one() { codes "$@" | tr -d ' '; }
h2() { python3 "$here/shield-h2.py" $port "$1" s.test "$2" "$3" 2>&1 | tr '\n' ' '; }

# --- requests over a rate, rejected ---

cat > "$tmp/reject.zon" <<'EOF'
.{ .rules = .{ .{ .name = "requests", .max_req_rate = 1, .req_burst = 3, .actions = .{ .log, .reject } } } }
EOF
restart "$tmp/reject.zon"
is "$(codes 127.0.0.2 5)" "200 200 200 429 429 " "three at once are served, then 429"
is "$(codes 127.0.0.2 1 -D "$tmp/head")" "429 " "on a new connection too"
case "$(tr -d '\r' < "$tmp/head" | grep -i '^retry-after')" in "Retry-After: "[34]) ok "Retry-After: the time until one would be served" ;; *) problem "Retry-After: $(cat "$tmp/head")" ;; esac
is "$(one 127.0.0.3 1)" 200 "control: another address is served"
is "$(codes 127.0.0.4 5 --http2-prior-knowledge)" "200 200 200 429 429 " "over HTTP/2 the same"
sleep 4.2
is "$(one 127.0.0.2 1)" 200 "served again after that time"
is "$(grep -c "shield: client=127.0.0.2 actions=log,reject rule=requests" "$tmp/log")" 1 "logged once"
restart ""
is "$(codes 127.0.0.2 5)" "200 200 200 200 200 " "control: without a shield, all are served"

# --- closed, and blocked for a time ---

cat > "$tmp/block.json" <<'EOF'
{ "block_s": 3, "trusted": ["127.0.0.99", "127.0.0.64/26"], "rules": [
    { "name": "requests", "max_req_rate": 1, "req_burst": 3, "actions": ["block", "close"] } ] }
EOF
restart "$tmp/block.json"
is "$(codes 127.0.0.2 4 --retry 0)" "200 200 200 000 " "the fourth: closed, with no answer"
is "$(one 127.0.0.2 1)" 000 "then blocked"
out=$(curl -s -m 5 --interface 127.0.0.2 --cacert "$tmp/cert.pem" --resolve "s.test:$sport:127.0.0.1" -w '%{http_code}' "https://s.test:$sport/ok" || true)
is "$out" 000 "over HTTPS too"
is "$(one 127.0.0.3 1)" 200 "control: another address is not"
is "$(h2 127.0.0.8 leaving 60 | cut -d' ' -f1)$(one 127.0.0.8 1)" closed000 "requests after the client's own GOAWAY count as any"
is "$(codes 127.0.0.65 6)" "200 200 200 200 200 200 " "nor a trusted one, whatever it asks"
sleep 3.2
is "$(one 127.0.0.2 1)" 200 "served again after block_s"

# --- reloads ---

restart "$tmp/block.json"
codes 127.0.0.2 4 > /dev/null
cat > "$tmp/more.zon" <<'EOF'
.{ .block_s = 30, .slots = 1000, .trusted = .{"127.0.0.99"}, .rules = .{
    .{ .name = "other", .max_conn_rate = 100, .actions = .{.log} },
    .{ .name = "requests", .max_req_rate = 1, .req_burst = 3, .actions = .{ .block, .close } },
} }
EOF
codes 127.0.0.5 2 > /dev/null
config "$tmp/more.zon"
reload
is "$(one 127.0.0.2 1)" 000 "a reload with other rules keeps the block"
is "$(codes 127.0.0.5 1)$(one 127.0.0.5 1)" "200 000" "and what was counted"
is "$(codes 127.0.0.6 3)" "200 200 200 " "control: one not seen before starts afresh"
echo ".{ .rule = .{} }" > "$tmp/wrong.zon"
config "$tmp/wrong.zon"
reload
if grep -q "abuse_shield '$tmp/wrong.zon': 1:" "$tmp/log"; then ok "a wrong file is refused, with where"; else problem "a wrong file: $(tail -2 "$tmp/log")"; fi
is "$(one 127.0.0.5 1)" 000 "and the shield that runs stays"
config ""
reload
is "$(one 127.0.0.5 1)" 200 "control: reloaded without a shield, served"

# --- the management port: what is blocked, and undone ---

m() { curl -s -m 5 -X "$1" "http://127.0.0.1:$mport$2"; }
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1" 2>&1 || true; }
is "$(m GET /shield/blocks | json 'd["error"][:16]')" "no abuse shield " "without a shield, there is no list"
is "$(m GET /stats | json 'd["shield"]')" None "nor counts"
cat > "$tmp/long.zon" <<'EOF'
.{ .block_s = 100, .trusted = .{"127.0.0.99"}, .rules = .{
    .{ .name = "requests", .max_req_rate = 1, .req_burst = 3, .actions = .{.block} },
    .{ .name = "other", .max_conn_rate = 1000, .actions = .{.log} },
} }
EOF
restart "$tmp/long.zon"
is "$(m GET /shield/blocks | json 'd')" "{'total': 0, 'blocked': []}" "none is blocked at first"
# Not closed, each asks on, into a debt that lasts longer than this check.
for a in 2 3 4; do codes 127.0.0.$a 60 > /dev/null; done
is "$(m GET /shield/blocks | json 'd["total"], sorted(b["address"] for b in d["blocked"]), all(80 < b["for_s"] <= 100 for b in d["blocked"])')" \
    "(3, ['127.0.0.2', '127.0.0.3', '127.0.0.4'], True)" "the blocked addresses are listed, with the time left"
is "$(m GET '/shield/blocks?limit=1' | json 'd["total"], len(d["blocked"])')" "(3, 1)" "or some of them"
is "$(one 127.0.0.2 1)" 000 "control: blocked until unblocked"
is "$(m GET /stats | json '[d["shield"][k] for k in ("closed", "refused", "rejected", "blocked_now")], 150 < d["shield"]["blocked"] == d["shield"]["matched"] <= 171')" \
    "([0, 1, 0, 3], True)" "the stats count it"
is "$(m GET /stats | json 'd["shield"]["rules"][1], d["shield"]["rules"][0]["matched"] == d["shield"]["matched"], d["shield"]["requests"]["events"], d["shield"]["h2_errors"]')" \
    "({'name': 'other', 'matched': 0}, True, 180, None)" "by rule, and by rate"
is "$(m DELETE /shield/blocks/127.0.0.2 | json 'd')" "{'unblocked': 1}" "one is unblocked"
is "$(codes 127.0.0.2 2)" "200 200 " "and served, its debt forgotten"
is "$(one 127.0.0.3 1)" 000 "control: another stays blocked"
is "$(m DELETE /shield/blocks/127.0.0.2 | json 'd')" "{'unblocked': 0}" "again: it was not blocked"
is "$(m DELETE /shield/blocks/nonsense | json 'd["error"][:14]')" "not an address" "nonsense is refused"
is "$(m POST /shield/blocks | json 'd["error"]')" "method not allowed here" "and a POST, which any web page could send"
is "$(m DELETE /shield/blocks | json 'd')" "{'unblocked': 2}" "all are unblocked"
is "$(one 127.0.0.3 1)$(one 127.0.0.4 1)" 200200 "and served"
is "$(m GET /stats | json 'd["shield"]["blocked_now"], 150 < d["shield"]["blocked"]')" "(0, True)" "none is blocked now; the counts stay"

# --- connections ---

cat > "$tmp/conn.zon" <<'EOF'
.{ .trusted = .{"127.0.0.99"}, .rules = .{ .{ .name = "connections", .max_conn_rate = 1, .conn_burst = 3, .actions = .{.close} } } }
EOF
restart "$tmp/conn.zon"
r=
for _ in 1 2 3 4 5 6 7 8; do r=$r$(one 127.0.0.2 1); done
case "$r" in 200200200*000*) ok "past three at once, connections are refused" ;; *) problem "eight connections at once: $r" ;; esac
is "$(codes 127.0.0.3 6)" "200 200 200 200 200 200 " "control: one connection may ask as often as it likes"

# --- connections held open ---

cat > "$tmp/hold.py" <<'PY'
"""hold.py PORT FROM N [FILE]: N connections from FROM, one after another, a
request on each; prints how many were served. Then, one of them closed,
whether another is; or, with FILE, holds them until FILE is gone."""
import http.client, os, ssl, sys, time
port, src, n = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
def one():
    if port == int(os.environ["SPORT"]): c = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, source_address=(src, 0), context=ssl._create_unverified_context())
    else: c = http.client.HTTPConnection("127.0.0.1", port, timeout=10, source_address=(src, 0))
    try:
        c.request("GET", "/ok", headers={"Host": "s.test:%d" % port})
        if c.getresponse().read() == b"ok": return c
    except (OSError, http.client.HTTPException): pass
    c.close()
held = [c for c in (one() for _ in range(n)) if c]
if len(sys.argv) == 5:
    print(len(held), flush=True)
    while os.path.exists(sys.argv[4]): time.sleep(0.05)
else:
    held.pop().close()
    end = time.time() + 5
    again = None
    while not again and time.time() < end: again = one() or time.sleep(0.05)
    print(len(held) + 1, "again" if again else "never again")
PY
hold() { SPORT=$sport python3 -I "$tmp/hold.py" "$@" 2>&1; }
hold_on() { # ADDRESS N: in the background, until let_go
    : > "$tmp/holding"
    : > "$tmp/held" # not the last one's, until this one writes
    hold $port "$1" "$2" "$tmp/holding" > "$tmp/held" &
    hpid=$!
    i=0
    until [ -s "$tmp/held" ] || [ 300 -lt $i ]; do i=$((i + 1)); sleep 0.1; done
}
let_go() { rm -f "$tmp/holding"; wait $hpid || true; }
served_soon() { # ADDRESS
    i=0
    while [ "$(one "$1" 1)" != 200 ]; do i=$((i + 1)); if [ 50 -lt $i ]; then return 1; fi; sleep 0.1; done
}
cat > "$tmp/held.zon" <<'EOF'
.{ .trusted = .{"127.0.0.99"}, .rules = .{
    .{ .name = "held", .max_connections = 5, .actions = .{ .log, .close } },
    .{ .name = "partner", .max_connections = 8, .addresses = .{"127.0.0.32/28"}, .actions = .{.close} },
} }
EOF
restart "$tmp/held.zon"
is "$(hold $port 127.0.0.2 12)" "5 again" "five held at once, no more; one closed makes room for one"
is "$(hold $sport 127.0.0.3 12)" "5 again" "over HTTPS the same"
is "$(hold $port 127.0.0.33 12)" "8 again" "an address with a limit of its own"
is "$(hold $port 127.0.0.99 12)" "12 again" "control: a trusted one has none"
if grep -q "shield: client=127.0.0.2 actions=log,close rule=held" "$tmp/log"; then ok "logged"; else problem "not logged: $(tail -2 "$tmp/log")"; fi
hold_on 127.0.0.4 5
is "$(one 127.0.0.4 1)$(one 127.0.0.5 1)" 000200 "past its limit an address is refused, and another is served"
is "$(m GET /stats | json 'd["shield"]["open"]["most"]')" 5 "the stats have the most one holds"
let_go
if served_soon 127.0.0.4; then ok "served again once they are closed"; else problem "still refused after they are closed"; fi
# A reload that brings the rule knows of those open before it.
restart ""
hold_on 127.0.0.2 7
is "$(cat "$tmp/held")$(one 127.0.0.2 1)" 7200 "control: without a shield, seven are held and one more served"
config "$tmp/held.zon"
reload
is "$(one 127.0.0.2 1)$(one 127.0.0.3 1)" 000200 "a reload brings the limit: those seven count"
let_go
if served_soon 127.0.0.2; then ok "and are taken off as they end"; else problem "still refused after the seven ended"; fi
# What it is for: one address with all the connections there are.
extra='.max_connections = 40'
restart "$tmp/held.zon"
hold_on 127.0.0.2 60
is "$(cat "$tmp/held")$(one 127.0.0.3 1 -m 3)" 5200 "one address cannot take all of burrow's connections"
let_go
cat > "$tmp/rate.zon" <<'EOF'
.{ .trusted = .{"127.0.0.99"}, .rules = .{ .{ .name = "connections", .max_conn_rate = 100, .actions = .{.close} } } }
EOF
restart "$tmp/rate.zon"
hold_on 127.0.0.2 40
is "$(cat "$tmp/held")$(one 127.0.0.3 1 -m 3)" 40000 "control: with a limit on their rate alone it does, and another client waits"
let_go
extra=

# --- HTTP/2 errors ---

cat > "$tmp/h2.zon" <<'EOF'
.{ .trusted = .{"127.0.0.99"}, .rules = .{ .{ .name = "h2", .max_h2_error_rate = 5, .h2_error_burst = 4, .actions = .{ .block, .close } } } }
EOF
flooded() { # ADDRESS WHAT N WHAT-IT-IS
    r=$(h2 "$1" "$2" "$3")
    case "$r" in closed*) ok "$4: the connection is closed" ;; *) problem "$4: '$r'" ;; esac
    is "$(one "$1" 1)" 000 "$4: and the address blocked"
}
restart "$tmp/h2.zon"
flooded 127.0.0.2 reset 60 "a flood of resets"
flooded 127.0.0.8 quiet 60 "resets that give no error"
flooded 127.0.0.3 bad 60 "malformed requests"
flooded 127.0.0.4 many 160 "streams past the limit"
flooded 127.0.0.5 big 40 "header lists too large"
# Cut off with its window full, a client must hear of it.
hung=0
for a in $(seq 101 130); do timeout 5 python3 "$here/shield-h2.py" $port 127.0.0.$a s.test big 40 > /dev/null 2>&1 || hung=$((hung + 1)); done
is $hung 0 "thirty clients cut off while they send all hear of it"
is "$(h2 127.0.0.6 reset 10)" "open 0 " "control: ten resets are within the burst"
is "$(h2 127.0.0.7 cut 40)" "open 40 " "a parent that fails is not the client's fault: 40 streams reset, still served"
is "$(one 127.0.0.7 1)" 200 "nor is that address blocked"
extra='.http2_max_concurrent_streams = 8'
restart "$tmp/h2.zon"
is "$(h2 127.0.0.9 full 2000 | cut -d' ' -f1)$(one 127.0.0.9 1)" open200 "as many streams as allowed, each replaced as it ends: no fault"
extra=
restart ""
is "$(h2 127.0.0.2 reset 60 | cut -d' ' -f1)" open "control: without a shield the flood goes on"

# --- fingerprints ---

client() { python3 -I "$here/fingerprint-client.py" "$tmp/cert.pem" $sport s.test /ok "$@" 2>&1; }
ja4=$(client | sed -n 1p | cut -d' ' -f2)
case "$ja4" in t13d*_*_*) ;; *) problem "no fingerprint: '$ja4'" ;; esac
cat > "$tmp/ja4.zon" <<EOF
.{ .rules = .{ .{ .name = "tls", .ja4 = .{"$ja4"}, .actions = .{ .log, .close } } } }
EOF
config "$tmp/ja4.zon"
reload
case "$(client | tail -1)" in *HANDSHAKE_FAILURE* | *handshake\ failure*) ok "refused by JA4, in the handshake" ;; *) problem "by JA4: $(client | tail -1)" ;; esac
is "$(client tls1.2 | tail -1)" ok "control: another client from the same address is served"
is "$(client split | tail -1 | grep -ci 'handshake.failure')" 1 "refused with its hello in several records"
if grep -q "shield: client=127.0.0.1 actions=log,close ja4=$ja4 rule=tls" "$tmp/log"; then ok "logged with the fingerprint"; else problem "not logged: $(tail -2 "$tmp/log")"; fi

if [ "$problems" -eq 0 ]; then echo "check-shield: all passed"; else echo "check-shield: $problems problem(s)"; exit 1; fi
