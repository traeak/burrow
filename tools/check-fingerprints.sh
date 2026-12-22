#!/bin/sh
# End-to-end check of TLS fingerprints (docs/abuse-shield.md): with
# .tls_fingerprints, the access log and a rules file have the JA3 and JA4
# of each HTTPS client's hello, as another implementation works them out
# from the bytes sent (tools/fingerprint-client.py): over TLS 1.3 and 1.2,
# without ALPN, the hello in several records, and over HTTP/2 (curl's);
# a rules file can refuse by one; plain HTTP has none, nor has HTTPS
# without the key, which a reload takes up.
#
# usage: tools/check-fingerprints.sh   (after zig build; needs python3,
# curl and openssl. BURROW=path picks another binary; BURROW_IO the
# backend.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=$here/../zig-out/bin/burrow
[ -z "$(printenv BURROW || true)" ] || burrow=$(printenv BURROW)
tmp=$(mktemp -d)
port=18974
sport=18975
oport=18976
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

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" -days 2 -subj "/CN=fp.test" \
    -addext "subjectAltName=DNS:fp.test" 2>/dev/null

# An origin that answers with the fingerprints burrow's rules sent it.
cat > "$tmp/origin.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        b = ("ja3=%s ja4=%s" % (self.headers.get("X-Client-JA3", "-"), self.headers.get("X-Client-JA4", "-"))).encode()
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 -I "$tmp/origin.py" $oport &
opid=$!

cat > "$tmp/edge.zig" <<'EOF'
const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    req.setHeader("X-Client-JA3", burrow.ja3());
    req.setHeader("X-Client-JA4", burrow.ja4());
    if (req.path().eql("no-tls12")) {
        if (burrow.ja4().startsWith("t12")) {
            req.respond(403, "refused", "text/plain");
        }
    }
}
EOF
cat > "$tmp/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_num = 0,
    .timeout_ms = 5000,
    .retry_codes = .{},
    .rules = .{
        .{ .name = "s", .from = "https://fp.test:$sport", .rules_file = "$tmp/edge.zig", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "p", .from = "http://fp.test:$port", .rules_file = "$tmp/edge.zig", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
EOF
config() { # EXTRA
    cat > "$tmp/burrow.zon" <<EOF
.{ .port = $port, .https_port = $sport, .management_port = 0, .http2 = true, .remap_rules_file = "$tmp/remap.zon",
   .cert_file = "$tmp/cert.pem", .key_file = "$tmp/key.pem", .access_log = .{ .path = "$tmp/access.log" }, $1 }
EOF
}
config '.tls_fingerprints = .{ .ja3, .ja4 }'
"$burrow" -cfg "$tmp/burrow.zon" > "$tmp/log" 2>&1 &
bpid=$!
i=0
until curl -s -o /dev/null "http://127.0.0.1:$port/"; do
    i=$((i + 1))
    if [ 50 -lt $i ]; then cat "$tmp/log"; echo "burrow did not start"; exit 1; fi
    sleep 0.1
done

client() { python3 -I "$here/fingerprint-client.py" "$tmp/cert.pem" $sport fp.test "$@" 2>&1; }
logged() { # PATH: the line's ja3 and ja4
    n=0
    until grep -q " path=$1 " "$tmp/access.log"; do
        n=$((n + 1))
        [ $n -lt 50 ] || { echo "no line"; return; }
        sleep 0.1
    done
    grep " path=$1 " "$tmp/access.log" | tail -1 | tr ' ' '\n' | grep '^ja[34]=' | tr '\n' ' '
}
compared() { # PATH [CLIENT ARGS]: "ok" or what was wrong
    out=$(client "$@")
    sent=$(echo "$out" | sed -n 1p)
    want="ja3=$(echo "$sent" | cut -d' ' -f1) ja4=$(echo "$sent" | cut -d' ' -f2)"
    [ "$(echo "$out" | sed -n 2p)" = "$want" ] || { echo "the parent was told '$(echo "$out" | tail -1)', want '$want'"; return; }
    [ "$(logged "$1")" = "$want " ] || { echo "logged '$(logged "$1")', want '$want'"; return; }
    echo ok
}

for how in "" tls1.2 noalpn split; do
    # shellcheck disable=SC2086
    r=$(compared "/a$how" $how)
    if [ "$r" = ok ]; then ok "JA3 and JA4, to the rules and the log, as worked out from the hello (${how:-TLS 1.3})"; else problem "client $how: $r"; fi
done

a=$(logged /a) b=$(logged /atls1.2)
if [ "$a" = "$b" ]; then problem "control: two different hellos have the same fingerprints"; else ok "control: another hello, other fingerprints"; fi

curl -s -m 5 --http2 --cacert "$tmp/cert.pem" --resolve "fp.test:$sport:127.0.0.1" "https://fp.test:$sport/h2" > "$tmp/h2"
case "$(logged /h2)" in *ja4=t13d????h2_*) ok "over HTTP/2: $(logged /h2)" ;; *) problem "over HTTP/2: '$(logged /h2)'" ;; esac

r=$(client /no-tls12 tls1.2 | tail -1)
if [ "$r" = refused ]; then ok "a rules file refuses by JA4"; else problem "refusing by JA4: '$r'"; fi
r=$(client /no-tls12 | tail -1)
if [ "$r" = refused ]; then problem "control: another client was refused too"; else ok "control: another client is not refused"; fi

r=$(curl -s -m 5 -H "Host: fp.test:$port" -H "X-Client-JA4: forged" "http://127.0.0.1:$port/plain")
if [ "$r" = "ja3= ja4=" ] && [ -z "$(logged /plain)" ]; then ok "plain HTTP: none, and a client's own claim is not passed on"; else problem "plain HTTP: '$r', logged '$(logged /plain)'"; fi

# Control: without the key, taken up by a reload.
config ''
kill -HUP "$bpid"
sleep 1
r=$(client /off | tail -1)
if [ "$r" = "ja3= ja4=" ] && [ -z "$(logged /off)" ]; then ok "control: reloaded without the key, none"; else problem "without the key: '$r', logged '$(logged /off)'"; fi

if [ "$problems" -eq 0 ]; then echo "check-fingerprints: all passed"; else echo "check-fingerprints: $problems problem(s)"; exit 1; fi
