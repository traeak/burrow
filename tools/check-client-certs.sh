#!/bin/sh
# End-to-end check of client certificates (docs/connections.md): a remap
# rule, here one for the management port, and the stats endpoint answer
# only clients whose certificate has a name they list and is signed by a CA
# of client_ca_file; any other gets 403 there and is served elsewhere, on
# the same connection; over HTTP/1.1 and HTTP/2, TLS 1.2 and 1.3, on a
# rule's own certificate (SNI) and in a resumed session; plain HTTP has
# none; and a reload that takes out a name, or changes the CAs, counts for
# connections that are open. Rules files read the certificate's fields and
# the access log has its names, by the same judgement. The control: the
# same without client_certs.
#
# usage: tools/check-client-certs.sh   (after zig build; needs python3 with
# hpack and hyperframe, curl and openssl. BURROW=path picks another binary; BURROW_IO the
# backend.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=$here/../zig-out/bin/burrow
[ -z "$(printenv BURROW || true)" ] || burrow=$(printenv BURROW)
tmp=$(mktemp -d)
port=19086
sport=19087
oport=19088
mport=19089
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
expect() { # NAME GOT WANT
    if [ "$2" = "$3" ]; then ok "$1"; else problem "$1: got '$2', want '$3'"; fi
}

# --- certificates ---

cd "$tmp"
ca() { # NAME
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.pem" -days 2 -subj "/CN=$1" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}
cert() { # NAME CA USE SAN DAYS
    openssl req -new -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$1" 2>/dev/null
    printf '%s\n' "basicConstraints=CA:FALSE" "extendedKeyUsage=$3" "subjectAltName=$4" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -CAcreateserial -days "$5" -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}
ca servers
ca clients
ca others
cert default servers serverAuth DNS:open.test,DNS:plain.test 2
cert admin servers serverAuth DNS:admin.test 2
cert ops clients clientAuth DNS:ops.test 2
cert dev clients clientAuth DNS:dev.test 2
cert stranger others clientAuth DNS:ops.test 2
cert server clients serverAuth DNS:ops.test 2
cert late clients clientAuth DNS:ops.test 0
cd - > /dev/null
expect "control: the late certificate is good but for its date" \
    "$(openssl verify -CAfile "$tmp/clients.pem" "$tmp/late.pem" 2>&1 | grep -c 'certificate has expired' | tr -d ' ')" 1

python3 -I "$here/bench-origin.py" $oport &
opid=$!

# --- a client that keeps a connection, or resumes a session ---

cat > "$tmp/client.py" <<'PY'
# client.py PORT CA CERT resume VERSION: two connections to admin.test, the
#   second resuming the first's session: whether it did, and the status of
#   each one's request.
# client.py PORT CA CERT hold FIFO h1|h2: one connection to admin.test. Each
#   line of FIFO, "HOST PATH", is a request on it; its status goes to
#   stdout, with "closed" if burrow then closes the connection (over
#   HTTP/2: sends GOAWAY, without an error, looked for after a 421).
import http.client, socket, ssl, sys
from hyperframe.frame import Frame, GoAwayFrame, HeadersFrame, SettingsFrame
port, ca, cert, what, arg = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
ctx = ssl.create_default_context(cafile=ca)
ctx.load_cert_chain(cert + ".pem", cert + ".key")

def connect(session=None):
    raw = socket.create_connection(("127.0.0.1", port), timeout=10)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return ctx.wrap_socket(raw, server_hostname="admin.test", session=session)

def ask(s, host, path):
    s.sendall(("GET %s HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (path, host, port)).encode())
    r = http.client.HTTPResponse(s, method="GET")
    r.begin()
    r.read()
    return r.status, r.will_close

class H2:
    def __init__(self, s):
        import hpack
        self.enc, self.dec, self.sid, self.buf = hpack.Encoder(), hpack.Decoder(), 1, b""
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + SettingsFrame(0).serialize())
    def frame(self, s):
        while True:
            if 9 <= len(self.buf):
                f, n = Frame.parse_frame_header(memoryview(self.buf[:9]))
                if 9 + n <= len(self.buf):
                    f.parse_body(memoryview(self.buf[9:9 + n]))
                    self.buf = self.buf[9 + n:]
                    return f
            b = s.recv(65536)
            if not b: raise EOFError("closed")
            self.buf += b
    def ask(self, s, host, path):
        sid, status, ended, told = self.sid, None, False, False
        self.sid += 2
        s.sendall(HeadersFrame(sid, self.enc.encode([(":method", "GET"), (":scheme", "https"), (":path", path),
            (":authority", "%s:%d" % (host, port))]), flags=["END_HEADERS", "END_STREAM"]).serialize())
        while not ended or (status == 421 and not told):
            f = self.frame(s)
            if isinstance(f, HeadersFrame): status = int(dict(self.dec.decode(f.data))[":status"])
            if isinstance(f, GoAwayFrame) and f.error_code == 0: told = True
            if f.stream_id == sid and "END_STREAM" in f.flags: ended = True
        return status, told

if what == "resume":
    ctx.maximum_version = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}[arg]
    a = connect()
    first = ask(a, "admin.test", "/config")[0]
    b = connect(a.session)
    print(b.version(), "resumed" if b.session_reused else "not resumed", first, ask(b, "admin.test", "/config")[0])
else:
    if sys.argv[6] == "h2": ctx.set_alpn_protocols(["h2"])
    s = connect()
    if sys.argv[6] == "h2": ask = H2(s).ask
    with open(arg) as f:
        for line in f:
            status, closing = ask(s, *line.split())
            print(str(status) + (" closed" if closing else ""), flush=True)
PY

# --- burrow ---

remap() { # RULE'S-NAMES STATS'-NAMES: remap.zon; "" for no client_certs
    rule='' stats=''
    [ -z "$1" ] || rule=".client_certs = .{ $1 },"
    [ -z "$2" ] || stats=".client_certs = .{ $2 }"
    cat > "$tmp/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_num = 0,
    .timeout_ms = 5000,
    .retry_codes = .{},
    .stats = .{ $stats },
    .rules = .{
        .{ .name = "admin", .from = "https://admin.test:$sport", $rule
           .certificate_file = "$tmp/admin.pem", .certificate_key_file = "$tmp/admin.key",
           .to = .{.{ .url = "http://127.0.0.1:$mport" }} },
        .{ .name = "open", .from = "https://open.test:$sport", .rules_file = "$tmp/cert.zig", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "plain", .from = "http://plain.test:$port", .rules_file = "$tmp/cert.zig", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
EOF
}
cat > "$tmp/cert.zig" <<'EOF'
const burrow = @import("burrow");
pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().matches("only") and !req.clientCert(.san_dns).matches("(^|;)ops\\.test($|;)")) {
        req.respond(403, "", "text/plain");
    }
}
pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
    resp.setHeader("X-Cert", .{ "[", req.clientCert(.subject), "|", req.clientCert(.issuer), "|", req.clientCert(.serial), "|", req.clientCert(.not_after), "|", req.clientCert(.san_dns), "]" });
}
EOF
cat > "$tmp/burrow.zon" <<EOF
.{ .access_log = .{ .path = "$tmp/access.log" }, .port = $port, .https_port = $sport, .management_port = $mport, .http2 = true, .stats_path = "/_stats",
   .remap_rules_file = "$tmp/remap.zon", .cert_file = "$tmp/default.pem", .key_file = "$tmp/default.key",
   .client_ca_file = "$tmp/trusted.pem" }
EOF
cp "$tmp/clients.pem" "$tmp/trusted.pem"
remap '"ops.test"' '"ops.test", "dev.test"'
"$burrow" -cfg "$tmp/burrow.zon" > "$tmp/log" 2>&1 &
bpid=$!
i=0
until curl -s -o /dev/null "http://127.0.0.1:$port/"; do
    i=$((i + 1))
    if [ 50 -lt $i ]; then cat "$tmp/log"; echo "burrow did not start"; exit 1; fi
    sleep 0.1
done
reloads() { grep -c 'burrow: reloaded:' "$tmp/log" || true; }
reload() {
    n=$(reloads)
    kill -HUP "$bpid"
    i=0
    while [ "$(reloads)" -le "$n" ]; do
        i=$((i + 1))
        if [ 100 -lt $i ]; then problem "no reload in 10 s: $(tail -1 "$tmp/log")"; return; fi
        sleep 0.1
    done
}

get() { # CERT ("-": none) HOST PATH [CURL ARGS]: the status
    who=$1 host=$2 path=$3
    shift 3
    [ "$who" = - ] || set -- --cert "$tmp/$who.pem" --key "$tmp/$who.key" "$@"
    curl -s -m 10 --cacert "$tmp/servers.pem" --resolve "$host:$sport:127.0.0.1" -o "$tmp/body" -w '%{http_code}' "$@" \
        "https://$host:$sport$path" || echo " (curl $?)"
}

for v in --http1.1 --http2; do
    for t in 1.2 1.3; do
        expect "$v, TLS $t: the certificate a rule lists opens it" "$(get ops admin.test /config $v --tls-max $t)" 200
        expect "and none does not" "$(get - admin.test /config $v --tls-max $t)" 403
        expect "nor another name of the same CA" "$(get dev admin.test /config $v --tls-max $t)" 403
        expect "nor the name, of another CA" "$(get stranger admin.test /config $v --tls-max $t)" 403
    done
done
get ops admin.test /config > /dev/null
expect "what answers is the management port" "$(grep -c '"management_port"' "$tmp/body" | tr -d ' ')" 1
expect "a certificate that ran out does not" "$(get late admin.test /config)" 403
expect "nor one for servers only" "$(get server admin.test /config)" 403

for who in - ops dev stranger late; do
    expect "a rule for all serves a client with certificate '$who'" "$(get $who open.test /obj/100/1)" 200
done

for who in ops:200 dev:200 -:403 stranger:403; do
    expect "stats, certificate '${who%:*}'" "$(get "${who%:*}" open.test /_stats)" "${who#*:}"
done
expect "stats over plain HTTP: 403" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/_stats")" 403
expect "and what plain HTTP is for still answers" \
    "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Host: plain.test:$port" "http://127.0.0.1:$port/obj/100/1")" 200

# What a rules file reads, and what the log says.
logged() { # PATH [QUERY]: the names its line has, "none" without; waits for the line
    i=0
    want=" path=$1 ${2:+query=$2 }"
    until grep -q "$want" "$tmp/access.log"; do
        i=$((i + 1))
        if [ 50 -lt $i ]; then echo "no line"; return; fi
        sleep 0.1
    done
    line=$(grep "$want" "$tmp/access.log" | tail -1)
    case $line in *" cert="*) echo "$line" | sed 's/.* cert=\([^ ]*\) .*/\1/' ;; *) echo none ;; esac
}
says() { # CERT: the same fields, from openssl
    for f in "-subject -nameopt oneline" "-issuer -nameopt oneline" -serial -enddate; do
        # shellcheck disable=SC2086
        openssl x509 -in "$tmp/$1.pem" -noout $f | sed 's/^[a-zA-Z]*= *//' | tr '\n' '|'
    done
}
seen() { grep -i '^x-cert:' "$tmp/head" | sed 's/^[^:]*: //' | tr -d '\r'; }
for v in --http1.1 --http2; do
    for who in ops dev; do
        get $who open.test "/obj/100/f$v-$who" $v -D "$tmp/head" > /dev/null
        expect "$v, $who: a rules file reads what openssl does" "$(seen)" "[$(says $who)$who.test]"
        expect "$v, $who: the log has its name" "$(logged "/obj/100/f$v-$who")" "$who.test"
    done
    for who in - stranger late server; do
        get $who open.test "/obj/100/f$v-$who" $v -D "$tmp/head" > /dev/null
        expect "$v, certificate '$who': no fields" "$(seen)" "[||||]"
        expect "$v, certificate '$who': none in the log" "$(logged "/obj/100/f$v-$who")" none
    done
done
for pair in ops:ops.test dev:dev.test -:none; do
    get "${pair%:*}" open.test "/_stats?log-${pair%:*}" > /dev/null
    get "${pair%:*}" admin.test "/config?log-${pair%:*}" > /dev/null
    expect "the stats' line has who came: ${pair#*:}" "$(logged /_stats "log-${pair%:*}")" "${pair#*:}"
    expect "and the management port's rule's, let in or not" "$(logged /config "log-${pair%:*}")" "${pair#*:}"
done
for who in ops:200 dev:403 -:403 stranger:403; do
    expect "a rules file that wants ops.test, certificate '${who%:*}'" "$(get "${who%:*}" open.test /obj/100/only)" "${who#*:}"
done
curl -s -m 5 -D "$tmp/head" -o /dev/null -H "Host: plain.test:$port" "http://127.0.0.1:$port/obj/100/f-plain"
expect "plain HTTP: no fields" "$(seen)" "[||||]"
expect "plain HTTP: none in the log" "$(logged /obj/100/f-plain)" none

# One connection, refused in one place and served in another.
expect "403, then 200, on one connection" \
    "$(curl -s -m 10 --http1.1 --cacert "$tmp/servers.pem" --resolve "open.test:$sport:127.0.0.1" -o /dev/null -o /dev/null \
        -w '%{http_code} %{num_connects},' "https://open.test:$sport/_stats" "https://open.test:$sport/obj/100/1")" "403 1,200 0,"

for t in 1.2 1.3; do
    expect "a resumed TLS $t session keeps the certificate" \
        "$(python3 -I "$tmp/client.py" $sport "$tmp/servers.pem" "$tmp/ops" resume $t 2>&1 | tail -1)" "TLSv$t resumed 200 200"
done

# Connections that stay open over a reload.
hold() { # h1|h2: opens one as ops, for `held`
    rm -f "$tmp/fifo"
    mkfifo "$tmp/fifo"
    : > "$tmp/held"
    python3 -I "$tmp/client.py" $sport "$tmp/servers.pem" "$tmp/ops" hold "$tmp/fifo" "$1" > "$tmp/held" 2>&1 &
    exec 9> "$tmp/fifo"
}
held() { # HOST PATH: the status on that connection
    n=$(wc -l < "$tmp/held")
    echo "$1 $2" >&9
    i=0
    while [ "$(wc -l < "$tmp/held")" -le "$n" ]; do
        i=$((i + 1))
        if [ 100 -lt $i ]; then echo "no answer: $(tail -1 "$tmp/held")"; return; fi
        sleep 0.1
    done
    tail -1 "$tmp/held"
}
for v in h1 h2; do
    cp "$tmp/clients.pem" "$tmp/trusted.pem"
    remap '"ops.test"' '"ops.test"'
    reload
    hold $v
    expect "$v: a connection opened before a reload" "$(held admin.test /config)" 200
    reload
    expect "$v: goes on after one that changed nothing" "$(held admin.test /config)" 200
    remap '"dev.test"' '"ops.test"'
    reload
    expect "$v: a name taken out counts at once, on the open connection" "$(held admin.test /config)" 403
    expect "$v: which is served elsewhere" "$(held open.test /obj/100/1)" 200
    expect "$v: and for the name put in" "$(get dev admin.test /config)" 200
    remap '"ops.test"' '"ops.test"'
    reload
    expect "$v: the name is back, on the same connection" "$(held admin.test /config)" 200
    expect "$v: rules files have it" "$(held open.test "/obj/100/only-$v-a")" 200
    expect "$v: and the log" "$(logged "/obj/100/only-$v-a")" ops.test
    cp "$tmp/others.pem" "$tmp/trusted.pem"
    reload
    expect "$v: other CAs: to rules files it has no certificate" "$(held open.test "/obj/100/only-$v-b")" 403
    expect "$v: nor in the log" "$(logged "/obj/100/only-$v-b")" none
    expect "$v: other CAs: it is told to come back on another (421)" "$(held admin.test /config)" "421 closed"
    exec 9>&-
    expect "$v: where the old CA's certificate is no use" "$(get ops admin.test /config)" 403
    expect "$v: and the new CA's is" "$(get stranger admin.test /config)" 200
done

# Control: the same without client_certs.
remap "" ""
reload
expect "control: without client_certs, anyone has the rule" "$(get - admin.test /config)" 200
expect "control: and the stats" "$(get - open.test /_stats)" 200
expect "a rules file that reads certificates is enough to be asked" "$(get stranger open.test /obj/100/only-last)" 200

if [ "$problems" -eq 0 ]; then echo "check-client-certs: all passed"; else echo "check-client-certs: $problems problem(s)"; exit 1; fi
