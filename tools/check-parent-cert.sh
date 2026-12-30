#!/bin/sh
# End-to-end check of burrow's own certificate towards https parents
# (parent_cert_file, docs/connections.md), one burrow (the edge) asking
# another (the mid tier) whose rule has client_certs, over HTTP/1.1 and
# HTTP/2: the edge is let in by it, and not without it (the control); a
# reload takes up another certificate on connections already open, which
# one that changes nothing leaves alone; and when the mid tier's CAs
# change, its 421 is asked again on a new connection, not passed on. Then
# parents that end a connection without a good certificate, over TLS 1.2
# and 1.3, and HTTP/2: burrow says why. And one whose answer is always 421,
# which is then the client's.
#
# usage: tools/check-parent-cert.sh   (after zig build; needs python3, curl,
# openssl and ss. BURROW=path picks another binary; BURROW_IO the
# backend.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=$here/../zig-out/bin/burrow
[ -z "$(printenv BURROW || true)" ] || burrow=$(printenv BURROW)
tmp=$(mktemp -d)
port=19096   # the edge
msport=19097 # the mid tier, HTTPS
mport=19098  # and HTTP
oport=19099  # the origin
p12=19094    # a parent that must have a certificate, TLS 1.2
p13=19095    # and TLS 1.3
ph2=19093    # and one that chooses HTTP/2, which it never gets to
always=19092 # a parent that answers 421 to everything
problems=0
pids=
edge=
mid=
cleanup() {
    for p in $pids $edge $mid; do kill "$p" 2>/dev/null || true; done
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

# --- certificates ---

cd "$tmp"
ca() { # NAME
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.pem" -days 2 -subj "/CN=$1" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}
cert() { # NAME CA USE SAN
    openssl req -new -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$1" 2>/dev/null
    printf '%s\n' "basicConstraints=CA:FALSE" "extendedKeyUsage=$3" "subjectAltName=$4" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -CAcreateserial -days 2 -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}
ca servers
ca clients
ca others
cert server servers serverAuth DNS:localhost
cert edge1 clients clientAuth DNS:edge1.test
cert edge2 clients clientAuth DNS:edge2.test
cert stranger others clientAuth DNS:edge1.test
cd - > /dev/null

# --- the origin, and parents that must have a certificate ---

python3 -I "$here/bench-origin.py" $oport &
pids="$pids $!"
cat > "$tmp/strict.py" <<'PY'
# strict.py PORT DIR VERSION [h2|421]: answers with the certificate's common
# name; or chooses HTTP/2; or asks for no certificate and answers 421.
import http.server, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        if how == "421":
            self.send_response(421)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        b = dict(x[0] for x in self.connection.getpeercert()["subject"])["commonName"].encode()
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
class S(http.server.ThreadingHTTPServer):
    def get_request(self):
        s, a = self.socket.accept()
        return ctx.wrap_socket(s, server_side=True, do_handshake_on_connect=False), a
    def handle_error(self, *a): pass
d = sys.argv[2]
how = (sys.argv + [""])[4]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ctx.maximum_version = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}[sys.argv[3]]
ctx.load_cert_chain(d + "/server.pem", d + "/server.key")
ctx.load_verify_locations(d + "/clients.pem")
if how != "421": ctx.verify_mode = ssl.CERT_REQUIRED
if how == "h2": ctx.set_alpn_protocols(["h2"])
S(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 -I "$tmp/strict.py" $p12 "$tmp" 1.2 &
pids="$pids $!"
python3 -I "$tmp/strict.py" $p13 "$tmp" 1.3 &
pids="$pids $!"
python3 -I "$tmp/strict.py" $ph2 "$tmp" 1.3 h2 &
pids="$pids $!"
python3 -I "$tmp/strict.py" $always "$tmp" 1.3 421 &
pids="$pids $!"

# --- the two burrows ---

common='.parent_selection = .consistent_hash, .retry_num = 0, .timeout_ms = 5000, .retry_codes = .{}'
allow() { # NAME: whom the mid tier lets in
    cat > "$tmp/mid-remap.zon" <<EOF
.{ $common, .rules = .{
    .{ .name = "edges", .from = "https://localhost:$msport", .client_certs = .{"$1"}, .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
} }
EOF
}
cat > "$tmp/mid.zon" <<EOF
.{ .port = $mport, .https_port = $msport, .management_port = 0, .http2 = true, .remap_rules_file = "$tmp/mid-remap.zon",
   .cert_file = "$tmp/server.pem", .key_file = "$tmp/server.key", .client_ca_file = "$tmp/trusted.pem" }
EOF
cat > "$tmp/edge-remap.zon" <<EOF
.{ $common, .rules = .{
    .{ .name = "h1", .from = "http://h1.test:$port", .to = .{.{ .url = "https://localhost:$msport", .protocol = .http1 }} },
    .{ .name = "h2", .from = "http://h2.test:$port", .to = .{.{ .url = "https://localhost:$msport", .protocol = .http2 }} },
    .{ .name = "p12", .from = "http://p12.test:$port", .to = .{.{ .url = "https://localhost:$p12" }} },
    .{ .name = "p13", .from = "http://p13.test:$port", .to = .{.{ .url = "https://localhost:$p13" }} },
    .{ .name = "ph2", .from = "http://ph2.test:$port", .to = .{.{ .url = "https://localhost:$ph2", .protocol = .http2 }} },
    .{ .name = "always", .from = "http://always.test:$port", .to = .{.{ .url = "https://localhost:$always" }} },
} }
EOF
shows() { # NAME: the edge's certificate; "" for none
    pair=
    if [ -n "$1" ]; then
        cp "$tmp/$1.pem" "$tmp/edge.pem"
        cp "$tmp/$1.key" "$tmp/edge.key"
        pair=".parent_cert_file = \"$tmp/edge.pem\", .parent_key_file = \"$tmp/edge.key\","
    fi
    cat > "$tmp/edge.zon" <<EOF
.{ .port = $port, .management_port = 0, .remap_rules_file = "$tmp/edge-remap.zon", .parent_ca_file = "$tmp/servers.pem",
   $pair }
EOF
}
up() { # PORT LOG
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$1/"; do
        i=$((i + 1))
        if [ 50 -lt $i ]; then cat "$2"; echo "burrow did not start"; exit 1; fi
        sleep 0.1
    done
}
reloads() { grep -c 'burrow: reloaded:' "$1" || true; }
reload() { # PID LOG
    n=$(reloads "$2")
    kill -HUP "$1"
    i=0
    while [ "$(reloads "$2")" -le "$n" ]; do
        i=$((i + 1))
        if [ 100 -lt $i ]; then problem "no reload in 10 s: $(tail -1 "$2")"; return; fi
        sleep 0.1
    done
}
allow edge1.test
cp "$tmp/clients.pem" "$tmp/trusted.pem"
shows edge1
# One thread, so that every request goes on the one HTTP/2 connection.
"$burrow" -cfg "$tmp/mid.zon" > "$tmp/mid.log" 2>&1 &
mid=$!
taskset -c 0 "$burrow" -cfg "$tmp/edge.zon" > "$tmp/edge.log" 2>&1 &
edge=$!
up $mport "$tmp/mid.log"
up $port "$tmp/edge.log"

echo 0 > "$tmp/asked"
get() { # RULE: the status, for a URL not asked for before
    asked=$(($(cat "$tmp/asked") + 1))
    echo $asked > "$tmp/asked"
    curl -s -m 10 -o "$tmp/body" -w '%{http_code}' -H "Host: $1.test:$port" "http://127.0.0.1:$port/obj/100/$1-$asked" || echo " (curl $?)"
}
conns() { # the edge's connections to the mid tier, by their ports
    ss -tnpH state established "dport = :$msport" | grep "pid=$edge," | awk '{ print $3 }' | sort | tr '\n' ' '
}

for v in h1 h2; do
    expect "$v: let in by its certificate" "$(get $v)" 200
    before=$(conns)
    reload "$edge" "$tmp/edge.log"
    expect "$v: and after a reload that changes nothing" "$(get $v)" 200
    expect "$v: on the same connection" "$(conns)" "$before"

    shows edge2
    reload "$edge" "$tmp/edge.log"
    expect "$v: with another certificate, not (403)" "$(get $v)" 403
    allow edge2.test
    reload "$mid" "$tmp/mid.log"
    expect "$v: until that is the one let in" "$(get $v)" 200
    # The old ones close.
    i=0
    while [ "$(conns | wc -w)" -ne 1 ] && [ $i -lt 50 ]; do
        i=$((i + 1))
        sleep 0.1
    done
    expect "$v: the connection made with the old one is closed" "$(conns | wc -w | tr -d ' ')" 1

    cat "$tmp/others.pem" >> "$tmp/trusted.pem"
    reload "$mid" "$tmp/mid.log"
    expect "$v: the parent's CAs changed: its 421 is not passed on" "$(get $v)" 200

    # Control.
    shows ""
    reload "$edge" "$tmp/edge.log"
    expect "$v: control: without a certificate, 403" "$(get $v)" 403

    shows edge1
    allow edge1.test
    reload "$mid" "$tmp/mid.log"
    reload "$edge" "$tmp/edge.log"
done

for v in p12 p13 ph2; do
    if [ $v != ph2 ]; then
        shows edge1
        reload "$edge" "$tmp/edge.log"
        expect "$v: a parent that must have a certificate gets it" "$(get $v) $(cat "$tmp/body")" "200 edge1"
    fi
    for who in "" stranger; do
        shows "$who"
        reload "$edge" "$tmp/edge.log"
        port_of=$(eval "echo \$$v")
        n=$(grep -c "TLS with parent localhost:$port_of: .*alert" "$tmp/edge.log" || true)
        expect "$v: ${who:-no certificate}: 502" "$(get $v)" 502
        # Said once the connection is freed: over HTTP/2, within a second.
        i=0 m=$n
        while [ "$m" -eq "$n" ] && [ $i -lt 50 ]; do
            i=$((i + 1))
            sleep 0.1
            m=$(grep -c "TLS with parent localhost:$port_of: .*alert" "$tmp/edge.log" || true)
        done
        expect "$v: which the log explains, once ($(grep "TLS with parent localhost:$port_of" "$tmp/edge.log" | tail -1 | sed 's/.*: //'))" $((m - n)) 1
    done
done

expect "a parent's 421 on every connection is the answer, each time" "$(get always) $(get always) $(get always)" "421 421 421"

if [ "$problems" -eq 0 ]; then echo "check-parent-cert: all passed"; else echo "check-parent-cert: $problems problem(s)"; exit 1; fi
