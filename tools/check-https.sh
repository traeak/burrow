#!/bin/sh
# End-to-end check of HTTPS (src/tls.zig, src/parent.zig): burrow serves
# its default certificate, or a rule's chosen by SNI (wildcards too);
# a rule's scheme is part of what it matches; TLS 1.2 and 1.3; ALPN
# chooses HTTP/1.1, or refuses a client offering only other protocols; bodies whole, hits and misses, kept-alive connections;
# a response ends with close_notify; the kernel encrypts (kTLS) with .ktls =
# true where its tls module is loaded, and doesn't unless asked; a SIGHUP takes up
# a renewed certificate and refuses one that doesn't match its key; a
# handshake that never comes is cut off at client_header_timeout_ms; and
# parents over TLS: trusted through parent_ca_file, refused when untrusted
# or when the certificate doesn't name the host asked for.
#
# usage: tools/check-https.sh   (after `zig build`; needs python3, curl
# and openssl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18950   # plain HTTP
sport=18951  # HTTPS
oport=18952  # plain origin
pport=18953  # HTTPS origin, trusted
uport=18954  # HTTPS origin, untrusted
problems=0
bpid=
pids=
cleanup() {
  [ -n "$bpid" ] && kill "$bpid" 2>/dev/null
  for p in $pids; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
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
contains() { # NAME TEXT PART
  case $2 in *"$3"*) ok "$1" ;; *) problem "$1: '$3' not in: $2" ;; esac
}

# --- certificates: a test CA, and what it signs ---

cd "$tmp"
ca() { # NAME CN: a CA certificate, as strict verifiers want one
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.pem" -days 2 -subj "/CN=$2" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" 2>/dev/null
}
ca ca "burrow check CA"
cert() { # NAME CN SAN [CA]: NAME.pem and NAME.key, signed by CA (default ca)
  ca=${4:-ca}
  openssl req -new -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" 2>/dev/null
  printf '%s\n' "subjectAltName=$3" "basicConstraints=CA:FALSE" "keyUsage=critical,digitalSignature,keyEncipherment" \
    "extendedKeyUsage=serverAuth" "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid,issuer" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$ca.pem" -CAkey "$ca.key" -CAcreateserial -days 2 -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}
# The default certificate also names the hosts of rules without one.
names=DNS:default.test,DNS:plain.test,DNS:tp.test,DNS:ip.test,DNS:ut.test
cert default default.test $names
cert media media.test DNS:media.test
cert wild wild.test 'DNS:*.wild.test'
cert renewed default2.test $names
cert parent localhost DNS:localhost
# Another CA, which burrow does not trust.
ca other "other CA"
cert stranger localhost DNS:localhost other
cd - > /dev/null

# --- origins: plain, and two over TLS ---

python3 -I "$here/bench-origin.py" $oport &
pids="$pids $!"
cat > "$tmp/tls-origin.py" <<'PY'
# tls-origin.py PORT CERT KEY: GET /p/SIZE answers SIZE bytes; /count the
# requests answered so far.
import http.server, ssl, sys
count = 0
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        global count
        parts = self.path.strip("/").split("/")
        if parts == ["count"]:
            b = str(count).encode()
        elif len(parts) == 2 and parts[0] == "p" and parts[1].isdigit():
            count += 1
            n = int(parts[1])
            b = (b"0123456789abcdef" * (n // 16 + 1))[:n]
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store" if parts == ["count"] else "max-age=3600")
        self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a):
        pass
s = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[2], sys.argv[3])
s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
python3 -I "$tmp/tls-origin.py" $pport "$tmp/parent.pem" "$tmp/parent.key" 2> "$tmp/origin.log" &
pids="$pids $!"
python3 -I "$tmp/tls-origin.py" $uport "$tmp/stranger.pem" "$tmp/stranger.key" 2>> "$tmp/origin.log" &
pids="$pids $!"

# --- a TLS client, for what curl doesn't say ---

cat > "$tmp/probe.py" <<'PY'
# probe.py CA PORT WHAT ...
#   cert SNI          the certificate's subject CN (SNI "-": none sent)
#   version MAX       the version made, the client allowing at most MAX
#   alpn [P,...]      the protocol ALPN chose (None: none) for those offered
#                     (none: no ALPN), or "refused: REASON"
#   close HOST PATH   how a Connection: close response ends: "close_notify",
#                     or what went wrong
#   idle              seconds until burrow closes a connection that never
#                     starts a handshake
import socket, ssl, sys, time
ca, port, what, args = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4:]

def context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(ca)
    ctx.check_hostname = False
    return ctx

def connect(ctx, sni, ragged=True):
    raw = socket.create_connection(("127.0.0.1", port), timeout=10)
    return ctx.wrap_socket(raw, server_hostname=sni, suppress_ragged_eofs=ragged)

if what == "cert":
    s = connect(context(), None if args[0] == "-" else args[0])
    print(dict(x[0] for x in s.getpeercert()["subject"])["commonName"])
elif what == "version":
    ctx = context()
    ctx.maximum_version = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}[args[0]]
    print(connect(ctx, "default.test").version())
elif what == "alpn":
    ctx = context()
    if args: ctx.set_alpn_protocols(args[0].split(","))
    try:
        print(connect(ctx, "default.test").selected_alpn_protocol())
    except ssl.SSLError as e:
        print("refused:", e.reason)
elif what == "close":
    s = connect(context(), args[0], ragged=False)
    s.sendall(("GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n" % (args[1], args[0], port)).encode())
    try:
        while s.recv(65536):
            pass
        print("close_notify")
    except ssl.SSLEOFError:
        print("no close_notify")
    except Exception as e:
        print(type(e).__name__)
elif what == "idle":
    raw = socket.create_connection(("127.0.0.1", port), timeout=30)
    t = time.time()
    raw.recv(1)
    print(round(time.time() - t))
PY
probe() { python3 -I "$tmp/probe.py" "$tmp/ca.pem" $sport "$@" 2>&1 | tail -1; }

# --- burrow ---

config() { # [KTLS]: burrow.zon, without .ktls if not given
  cat > "$tmp/burrow.zon" <<EOF
.{
    .port = $port,
    .https_port = $sport,
    .management_port = 0,
    .remap_rules_file = "$tmp/remap.zon",
    .cert_file = "$tmp/default.pem",
    .key_file = "$tmp/default.key",
    .parent_ca_file = "$tmp/ca.pem",
    .client_header_timeout_ms = 2000,
${1:+    .ktls = $1,}
}
EOF
}
config true
cat > "$tmp/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_num = 0,
    .timeout_ms = 5000,
    .retry_codes = .{},
    .rules = .{
        .{ .name = "default", .from = "https://default.test:$sport", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "plain", .from = "http://default.test:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "media", .from = "https://media.test:$sport", .to = .{.{ .url = "http://127.0.0.1:$oport" }},
           .certificate_file = "$tmp/media.pem", .certificate_key_file = "$tmp/media.key" },
        .{ .name = "wild", .from = "https://a.wild.test:$sport", .to = .{.{ .url = "http://127.0.0.1:$oport" }},
           .certificate_file = "$tmp/wild.pem", .certificate_key_file = "$tmp/wild.key" },
        .{ .name = "tlsparent", .from = "https://tp.test:$sport", .to = .{.{ .url = "https://localhost:$pport" }} },
        .{ .name = "byip", .from = "https://ip.test:$sport", .to = .{.{ .url = "https://127.0.0.1:$pport" }} },
        .{ .name = "untrusted", .from = "https://ut.test:$sport", .to = .{.{ .url = "https://localhost:$uport" }} },
    },
}
EOF
start() {
  "$burrow" -cfg "$tmp/burrow.zon" >> "$tmp/log" 2>&1 &
  bpid=$!
  for _ in $(seq 50); do
    curl -s -o /dev/null "http://127.0.0.1:$port/" && return 0
    sleep 0.1
  done
  echo "burrow did not start:"; tail -5 "$tmp/log"; exit 1
}
stop() {
  kill "$bpid"; wait "$bpid" 2>/dev/null || true; bpid=
}
start

# get HOST PATH [CURL ARGS]: the status; the body in $tmp/body.
get() {
  host=$1 path=$2; shift 2
  curl -s -m 10 --cacert "$tmp/ca.pem" --resolve "$host:$sport:127.0.0.1" -o "$tmp/body" -w '%{http_code}' "$@" \
    "https://$host:$sport$path" || echo " (curl $?)"
}
want() { # SIZE: what the origins send for it
  python3 -I -c 'import sys; n = int(sys.argv[1]); sys.stdout.buffer.write((b"0123456789abcdef" * (n // 16 + 1))[:n])' "$1" > "$tmp/want"
}
same() { cmp -s "$tmp/body" "$tmp/want" && echo same || echo differs; }

# Certificates.
expect "the default certificate, for a client that sends no name" "$(probe cert -)" default.test
expect "and for a name no rule's certificate covers" "$(probe cert other.test)" default.test
expect "a rule's certificate, by SNI" "$(probe cert media.test)" media.test
expect "a wildcard certificate covers its names" "$(probe cert a.wild.test)" wild.test
expect "curl trusts the chain for the name" "$(get media.test /obj/100/1)" 200

# Versions and protocols.
expect "TLS 1.3" "$(probe version 1.3)" TLSv1.3
expect "TLS 1.2" "$(probe version 1.2)" TLSv1.2
expect "ALPN: HTTP/1.1 chosen over h2" "$(probe alpn h2,http/1.1)" http/1.1
expect "ALPN: HTTP/1.1 alone" "$(probe alpn http/1.1)" http/1.1
expect "no ALPN offered: none in the answer" "$(probe alpn)" None
expect "ALPN: only protocols burrow doesn't serve: refused (RFC 7301)" "$(probe alpn h2,spdy/3)" "refused: TLSV1_ALERT_NO_APPLICATION_PROTOCOL"
expect "curl asking for HTTP/2 gets 1.1" \
  "$(curl -s -m 10 --http2 --cacert "$tmp/ca.pem" --resolve "default.test:$sport:127.0.0.1" -o /dev/null -w '%{http_version}' "https://default.test:$sport/obj/100/1")" 1.1

# Schemes: a rule matches its own.
expect "an https rule serves https" "$(get default.test /obj/100/1)" 200
expect "an http-only rule's host over https is 404" "$(get plain.test /obj/100/1 --resolve "plain.test:$sport:127.0.0.1")" 404
expect "and the https rule's host over http is 404" \
  "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Host: media.test:$port" "http://127.0.0.1:$port/obj/100/1")" 404

# Bodies: a miss, then a hit; small and large; many on one connection.
for size in 100 70000 3000000; do
  want $size
  get default.test /obj/$size/b > /dev/null
  expect "a $size-byte miss" "$(same)" same
  get default.test /obj/$size/b > /dev/null
  expect "and hit" "$(same)" same
done
want 70000
n=$(curl -s -m 20 --cacert "$tmp/ca.pem" --resolve "default.test:$sport:127.0.0.1" -w '%{num_connects}\n' \
  -o "$tmp/k1" "https://default.test:$sport/obj/70000/k" -o "$tmp/k2" "https://default.test:$sport/obj/70000/k" \
  -o "$tmp/k3" "https://default.test:$sport/obj/70000/k2" | awk '{ n += $1 } END { print n }')
expect "three requests on one kept-alive connection" "$n" 1
expect "with whole bodies" "$(cat "$tmp/k1" "$tmp/k2" "$tmp/k3" | wc -c | tr -d ' ')" 210000

# The end of a connection: close_notify (RFC 9112 §9.8).
expect "a closed connection ends with close_notify" "$(probe close default.test /obj/100/c)" close_notify

# SIGHUP, then waits for the log line the reload ends with (taken up or
# refused), however long it takes.
reloads() { grep -c -e 'burrow: reloaded:' -e 'reload failed' "$tmp/log" || true; }
reload() {
  n=$(reloads)
  kill -HUP "$bpid"
  for _ in $(seq 100); do
    [ "$(reloads)" -le "$n" ] || return 0
    sleep 0.1
  done
  problem "no answer to a SIGHUP in 10 s"
}

# kTLS: the kernel takes over encrypting, where it can.
ktls_tx() { awk '$1 == "TlsTxSw" { print $2 }' /proc/net/tls_stat 2>/dev/null; }
if [ -n "$(ktls_tx)" ]; then
  before=$(ktls_tx)
  get default.test /obj/70000/t > /dev/null
  after=$(ktls_tx)
  expect "kTLS takes a connection (TlsTxSw)" "$([ "$after" -gt "$before" ] && echo yes || echo "no: $before -> $after")" yes
  for k in false ""; do
    config $k
    reload
    before=$(ktls_tx)
    want 70000
    get default.test /obj/70000/t > /dev/null
    expect "a body OpenSSL encrypts" "$(same)" same
    expect "${k:+.ktls = }${k:-no .ktls} leaves it to OpenSSL" "$(ktls_tx)" "$before"
  done
  config true
  reload
else
  echo "skipped: kTLS (no /proc/net/tls_stat: modprobe tls)"
fi

# Reloading certificates: a renewed one is used by new connections; one
# that doesn't match its key is refused, the running one kept.
cp "$tmp/renewed.pem" "$tmp/default.pem"
cp "$tmp/renewed.key" "$tmp/default.key"
reload
expect "a SIGHUP takes up a renewed certificate" "$(probe cert -)" default2.test
cp "$tmp/media.key" "$tmp/default.key"
reload
contains "a key that doesn't match is refused" "$(grep -e 'burrow: reloaded:' -e 'reload failed' "$tmp/log" | tail -1)" "reload failed, keeping the running config"
expect "and the running certificate kept" "$(probe cert -)" default2.test
cp "$tmp/renewed.key" "$tmp/default.key"

# A connection that never starts a handshake.
expect "no handshake: closed at client_header_timeout_ms" "$(probe idle)" 2

# Parents over TLS.
want 50000
expect "a parent over TLS, trusted by parent_ca_file" "$(get tp.test /p/50000)" 200
expect "its body" "$(same)" same
n=$(curl -s "https://localhost:$pport/count" --cacert "$tmp/ca.pem")
get tp.test /p/50000 > /dev/null
expect "stored: asked once" "$(curl -s "https://localhost:$pport/count" --cacert "$tmp/ca.pem")" "$n"
get tp.test /p/100 > /dev/null
get tp.test /p/200 > /dev/null
expect "its connection is reused" \
  "$(ss -tnH state established "dport = :$pport" | wc -l | tr -d ' ')" 1
expect "a certificate that doesn't name the IP asked for: 502" "$(get ip.test /p/100)" 502
contains "and says why" "$(cat "$tmp/log")" "TLS with parent 127.0.0.1:$pport"
expect "an untrusted parent: 502" "$(get ut.test /p/100)" 502
contains "and says why" "$(cat "$tmp/log")" "TLS with parent localhost:$uport"

stop
echo
if [ "$problems" -eq 0 ]; then echo "check-https: all passed"; else echo "check-https: $problems problem(s)"; exit 1; fi
