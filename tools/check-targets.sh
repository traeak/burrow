#!/bin/sh
# End-to-end check that a client cannot choose which server burrow asks
# (src/target.zig, remap.join): a request target or Host that could be
# read as another part of the parent's URL is refused (400), or asked of
# the rule's own parent as a path. Two servers listen: the rules' parent,
# and another one that only the rule "other" names. An answer from that
# one to any other host's request is a problem. Also the absolute form a
# client may send (RFC 9112 §3.2.2), and the Host field's rules (§3.2),
# its case among them (RFC 9110 §4.2.3).
#
# usage: tools/check-targets.sh   (after `zig build`; needs python3, curl
# with HTTP/2 and openssl. BURROW=path picks another binary; BURROW_IO is
# passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18975  # plain HTTP
sport=18976 # HTTPS
oport=18977 # the rules' parent
xport=18978 # the other server
lport=18979 # burrow without its check of the head, the control
problems=0
lpid=
bpid=
opid=
cleanup() {
  if [ -n "$bpid" ]; then kill "$bpid" 2>/dev/null || true; fi
  if [ -n "$lpid" ]; then kill "$lpid" 2>/dev/null || true; fi
  if [ -n "$opid" ]; then kill "$opid" 2>/dev/null || true; fi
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

cd "$tmp"
cat > servers.py <<'PY'
# Answers "NAME PATH" on each port, "parent" on the first, "OTHER" on the second.
import http.server, sys, threading
def serve(port, name):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        count = 0
        def answer(self):
            if self.path == "/huge": # a chunk of a size that is none
                self.close_connection = True
                return self.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nhello")
            if self.path == "/count": # how often it was asked for
                H.count += 1
                b = b"count %d" % H.count
                self.send_response(200)
                self.send_header("Cache-Control", "max-age=600")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                return self.wfile.write(b)
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            b = ("%s %s" % (name, self.path)).encode()
            self.send_response(200)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            if self.command != "HEAD": self.wfile.write(b)
        do_GET = do_OPTIONS = do_HEAD = do_POST = answer
        def log_message(self, *a): pass
    http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
threading.Thread(target=serve, args=(int(sys.argv[1]), "parent"), daemon=True).start()
serve(int(sys.argv[2]), "OTHER")
PY
cat > raw.py <<'PY'
# raw.py PORT REQUEST [BODY]: sends REQUEST as given (\r and \n unescaped)
# with an empty line after it, then BODY, and prints "STATUS BODY" ("closed" for no answer).
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5)
s.settimeout(5)
s.sendall(sys.argv[2].encode().decode("unicode_escape").encode("latin-1") + b"\r\nConnection: close\r\n\r\n" + "".join(sys.argv[3:]).encode().decode("unicode_escape").encode("latin-1"))
got = b""
try:
    while True:
        b = s.recv(65536)
        if not b: break
        got += b
except OSError: pass
head, _, body = got.partition(b"\r\n\r\n")
print(head.split()[1].decode() + " " + body.decode() if head else "closed")
PY
python3 -I servers.py $oport $xport &
opid=$!
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=a.test -keyout key.pem -out cert.pem 2>/dev/null
cat > remap.zon <<ZON
.{
    .retry_num = 0,
    .timeout_ms = 5000,
    .retry_codes = .{},
    .parent_selection = .consistent_hash,
    .rules = .{
        .{ .name = "host", .from = "http://a.test", .query_string = .{ .remap = true, .cache = true }, .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "slash", .from = "http://b.test/", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "path", .from = "http://c.test/v1", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "named", .from = "http://d.test", .to = .{.{ .url = "http://127.0.0" }} },
        .{ .name = "tls", .from = "https://a.test", .certificate_file = "$tmp/cert.pem", .certificate_key_file = "$tmp/key.pem", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "admin", .from = "http://e.test/admin", .to = .{.{ .url = "http://127.0.0.1:$xport/admin" }} },
        .{ .name = "all", .from = "http://e.test", .query_string = .{ .remap = true, .cache = true }, .to = .{.{ .url = "http://127.0.0.1:$oport/base" }} },
        .{ .name = "caps", .from = "http://Caps.Test/V1", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "other", .from = "http://other.test", .to = .{.{ .url = "http://127.0.0.1:$xport" }} },
    },
}
ZON
cat > burrow.zon <<ZON
.{
    .port = $port,
    .https_port = $sport,
    .cert_file = "$tmp/cert.pem",
    .key_file = "$tmp/key.pem",
    .http2 = true,
    .management_port = 0,
    .remap_rules_file = "remap.zon",
}
ZON
"$burrow" -cfg burrow.zon >> burrow.log 2>&1 &
bpid=$!
up=
for _ in $(seq 50); do
  if curl -s -o /dev/null "http://127.0.0.1:$port/" && curl -s -o /dev/null "http://127.0.0.1:$oport/" && curl -s -o /dev/null "http://127.0.0.1:$xport/"; then up=1; break; fi
  sleep 0.1
done
if [ -z "$up" ]; then problem "burrow or the servers did not start"; cat burrow.log; exit 1; fi

raw() { python3 -I raw.py $port "$1"; }
ask() { raw "GET $2 HTTP/1.1\r\nHost: $1"; } # HOST TARGET
h2() { # HOST TARGET
  curl -s -m 5 --http2-prior-knowledge -H "Host: $1" --request-target "$2" -w ' %{http_code}' "http://127.0.0.1:$port/" || true
}
other="127.0.0.1:$xport"

expect "a plain request" "$(ask a.test '/x?q=1')" "200 parent /x?q=1"
# The control: an answer from the other server is seen as one.
expect "control: a rule naming the other server gets its answer" "$(ask other.test /x)" "200 OTHER /x"

# --- the target ---
expect "target @other" "$(ask a.test "@$other/x")" "400 Bad Request"
expect "target :y@other" "$(ask a.test ":y@$other/x")" "400 Bad Request"
expect "target without a slash" "$(ask a.test x)" "400 Bad Request"
expect "target .1:PORT, the rest of an address" "$(ask d.test ".1:$xport/x")" "400 Bad Request"
expect "/@other is a path, after a from ending in a slash" "$(ask b.test "/@$other/x")" "200 parent /@$other/x"
expect "/v1@other is a path, after a from ending in one" "$(ask c.test "/v1@$other/x")" "200 parent /@$other/x"
expect "//other is a path" "$(ask a.test "//$other/x" | cut -c1-10)" "200 parent"

# --- the Host field ---
expect "Host a.test@other" "$(ask "a.test@$other" /x)" "400 Bad Request"
expect "Host a.test:y@other" "$(ask "a.test:y@$other" /x)" "400 Bad Request"
expect "Host going on from the rule's name" "$(ask a.test.evil.test /x)" "404 Not Found"
expect "Host going on from the rule's name to an address" "$(ask "d.test.1:$xport" /x)" "404 Not Found"
expect "Host with another port" "$(ask "a.test:$xport" /x)" "404 Not Found"
expect "Host with the scheme's port" "$(ask a.test:80 /x)" "200 parent /x"
expect "no Host, HTTP/1.1" "$(raw 'GET /x HTTP/1.1\r\nX-A: b')" "400 Bad Request"
expect "no Host, HTTP/1.0" "$(raw 'GET /x HTTP/1.0\r\nX-A: b')" "404 Not Found"
expect "two Hosts" "$(raw 'GET /x HTTP/1.1\r\nHost: a.test\r\nHost: a.test')" "400 Bad Request"

# --- the head's own form: read otherwise by the parent, or a proxy in
# front, each of these would put the request's end elsewhere ---
heads() { # PORT: the statuses of the malformed heads
  for h in 'Transfer-Encoding : chunked' 'Transfer-Encoding\t: chunked' 'Content-Length : 5' 'X Y: 1' 'X-A: a\rb' 'X-A: a\x00b' 'X-A: a\nX-B: b' 'Content-Length: +0' 'Content-Length: -0' 'Content-Length: 0_0'; do
    python3 -I raw.py "$1" "GET /x HTTP/1.1\r\nHost: a.test\r\n$h" | cut -d' ' -f1
  done | sort | uniq -c | sed 's/^ *//'
}
expect "malformed heads" "$(heads $port)" "10 400"
expect "a well-formed Content-Length" "$(raw 'GET /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0')" "200 parent /x"
sed "s/port = $port/port = $lport/; /https_port/d; /cert_file/d; /key_file/d" burrow.zon > lax.zon
BURROW_TEST_HOST_CASE=1 BURROW_TEST_ANY_READING=1 BURROW_TEST_LAX_HEAD=1 BURROW_TEST_STD_CHUNKS=1 "$burrow" -cfg lax.zon >> burrow.log 2>&1 &
lpid=$!
for _ in $(seq 50); do if curl -s -o /dev/null "http://127.0.0.1:$lport/"; then break; fi; sleep 0.1; done
expect "control: with the check off, they are served" "$(heads $lport)" "10 200"

# --- chunked bodies ---
chunks() { # PORT BODY
  python3 -I raw.py "$1" 'POST /x HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked' "$2" | cut -d' ' -f1
}
expect "a chunked body" "$(chunks $port '5\r\nhello\r\n0\r\n\r\n')" 200
for c in '+5' '0x5' G '5 ' ffffffffffffffff; do
  expect "a chunk's size of '$c'" "$(chunks $port "$c\r\nhello\r\n0\r\n\r\n")" 400
done
expect "a HEAD with a chunked body" "$(raw 'HEAD /x HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked' | cut -d' ' -f1)" 400
expect "the parent's chunk of 2^64-1 bytes" "$(ask a.test /huge | cut -d' ' -f1)" 502
expect "and burrow goes on" "$(ask a.test /x)" "200 parent /x"
expect "control: std's reader takes +5 for the end" "$(chunks $lport '+5\r\nhello\r\n0\r\n\r\n')" 200

# --- a path that others read as another one ---
# Each may be /admin/x for the parent, which has a rule of its own, or
# leave the /base of the rule it is asked by.
odd() { # PORT: the statuses, and who answered
  for p in //admin/x /%61dmin/x /%2fadmin/x '/;a/admin/x' '/\\\\admin/x' /./admin/x /y/../admin/x /y/..%2fadmin/x '/y/..;/admin/x' /../secret /%2e%2e/secret '/a#b' '/a?b#c'; do
    python3 -I raw.py "$1" "GET $p HTTP/1.1\r\nHost: e.test" | cut -d' ' -f1,2
  done | sort | uniq -c | sed 's/^ *//'
}
expect "paths of another rule, dots and #" "$(odd $port)" "13 400 Bad"
expect "control: with the check off, the parent is asked for them" "$(odd $lport)" "13 200 parent"
expect "the rule's own path" "$(ask e.test /admin/x)" "200 OTHER /admin/x"
expect "a path none may read as another rule's goes on as it came" "$(ask e.test '//y/%61%2fb;c/.d?e=/../%2e')" "200 parent /base//y/%61%2fb;c/.d?e=/../%2e"
expect "h2: another rule's path" "$(h2 e.test //admin/x)" "Bad Request 400"

# --- the host's case: it is one host, however written ---
cases() { # PORT: the statuses for a rule's host in capitals, for a rule written with them asked in lower case, and in absolute form
  for r in "A.Test /x" "caps.test /V1/x" "other.test http://A.TEST/x"; do
    python3 -I raw.py "$1" "GET ${r#* } HTTP/1.1\r\nHost: ${r% *}" | cut -d' ' -f1-3 | tr '\n' ' '
  done | sed 's/ $//'
}
expect "a host in capitals, in the request or the rule" "$(cases $port)" "200 parent /x 200 parent /x 200 parent /x"
expect "control: taken as written, no rule names it" "$(cases $lport)" "404 Not Found 404 Not Found 404 Not Found"
expect "one cached response for every spelling" "$(ask a.test /count) $(ask A.TEST /count) $(ask a.Test:80 /count)" "200 count 1 200 count 1 200 count 1"
expect "a path's case matters" "$(ask caps.test /v1/x)" "404 Not Found"
expect "h2: a host in capitals" "$(h2 A.Test /x)" "parent /x 200"
kill "$lpid"; wait "$lpid" 2>/dev/null || true; lpid=

# --- absolute form ---
expect "absolute form" "$(ask a.test 'http://a.test/x?q=1')" "200 parent /x?q=1"
expect "absolute form: its host, not the Host field's" "$(ask other.test http://a.test/x)" "200 parent /x"
expect "absolute form without a path" "$(ask a.test http://a.test)" "200 parent /"
expect "absolute form, as curl asks a proxy" "$(curl -s -m 5 -x "http://127.0.0.1:$port" http://a.test/x)" "parent /x"
expect "absolute form, a host no rule names" "$(ask a.test "http://$other/x")" "404 Not Found"
expect "absolute form, userinfo" "$(ask a.test "http://a.test@$other/x")" "400 Bad Request"
expect "absolute form, https on a plain connection" "$(ask a.test https://a.test/x)" "421 Misdirected Request"
expect "OPTIONS *" "$(raw 'OPTIONS * HTTP/1.1\r\nHost: a.test')" "404 Not Found"
expect "CONNECT" "$(raw "CONNECT $other HTTP/1.1\r\nHost: $other")" "501 Not Implemented"

# --- HTTP/2, and TLS ---
expect "h2: a plain request" "$(h2 a.test /x)" "parent /x 200"
expect "h2: :path @other, the stream reset" "$(h2 a.test "@$other/x")" " 000"
expect "h2: :authority a.test@other" "$(h2 "a.test@$other" /x)" "Bad Request 400"
expect "h2: /v1@other is a path" "$(h2 c.test "/v1@$other/x")" "parent /@$other/x 200"
tls() { # TARGET
  curl -s -k -m 5 --http1.1 --connect-to "a.test:443:127.0.0.1:$sport" --request-target "$1" -w ' %{http_code}' https://a.test/ || true
}
expect "TLS: a plain request" "$(tls /x)" "parent /x 200"
expect "TLS: absolute form" "$(tls https://a.test/x)" "parent /x 200"
expect "TLS: target @other" "$(tls "@$other/x")" "Bad Request 400"

if grep -E 'panic|reached unreachable|Segmentation' burrow.log; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
