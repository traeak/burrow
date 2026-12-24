#!/bin/sh
# End-to-end check that a request to a parent never waits for the ACK of
# its own first part, which the parent's kernel delays 40 ms (Nagle's
# algorithm): misses with short and long request fields, and a POST, over
# plain and TLS connections kept open, each take a few ms. The control
# leaves the algorithm on for plain ones (BURROW_TEST_NAGLE).
#
# usage: tools/check-delay.sh   (after zig build; needs python3, openssl
# and curl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18995
cport=18996 # the control
oport=18997 # the parent, plain
sport=18998 # and over TLS
pids=
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" -days 2 \
  -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null

cat > "$tmp/origin.py" <<'PY'
import http.server, ssl, sys, threading
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Its own answers wait for nothing, and leave whole.
    disable_nagle_algorithm = True
    wbufsize = -1
    def log_message(self, *a): pass
    def answer(self):
        n = int(self.headers.get("Content-Length") or 0)
        b = ("%d %d" % (len(self.headers.get("Cookie") or ""), len(self.rfile.read(n)))).encode()
        self.send_response(200)
        self.send_header("Cache-Control", "max-age=60")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    do_GET = do_POST = answer
plain, tls = [http.server.ThreadingHTTPServer(("127.0.0.1", int(p)), H) for p in sys.argv[1:3]]
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain(sys.argv[3], sys.argv[4])
tls.socket = c.wrap_socket(tls.socket, server_side=True)
threading.Thread(target=tls.serve_forever, daemon=True).start()
plain.serve_forever()
PY
python3 -I "$tmp/origin.py" $oport $sport "$tmp/cert.pem" "$tmp/key.pem" 2> "$tmp/origin.log" &
pids="$pids $!"

cat > "$tmp/remap.zon" <<EOF
.{ .retry_num = 0, .timeout_ms = 10000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .from = "http://plain.test/", .to = .{.{ .url = "http://127.0.0.1:$oport/" }} },
     .{ .from = "http://tls.test/", .to = .{.{ .url = "https://127.0.0.1:$sport/" }} },
   } }
EOF
start() { # NAME PORT
  cat > "$tmp/$1.zon" <<EOF
.{ .port = $2, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .parent_ca_file = "$tmp/cert.pem", .remap_rules_file = "$tmp/remap.zon" }
EOF
  "$burrow" -cfg "$tmp/$1.zon" > "$tmp/$1.log" 2>&1 &
  pids="$pids $!"
  n=0
  until curl -s -o /dev/null "http://127.0.0.1:$2/_stats"; do
    n=$((n + 1))
    [ $n -lt 100 ] || { cat "$tmp/$1.log"; echo "FAIL: burrow did not start"; exit 1; }
    sleep 0.1
  done
}
start burrow $port
export BURROW_TEST_NAGLE=1
start control $cport
unset BURROW_TEST_NAGLE

cat > "$tmp/ask.py" <<'PY'
import http.client, statistics, sys, time
port, cport = map(int, sys.argv[1:3])
problems = 0
def median(port, host, cookie, body):
    """The median time of 21 misses in ms, over one connection."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    took = []
    for i in range(21):
        t = time.perf_counter()
        c.request("POST" if body else "GET", "/%d/%d/%d" % (cookie, body, i), body=b"b" * body or None,
                  headers={"Host": host, "Cookie": "c" * cookie})
        r = c.getresponse()
        got = r.read().decode()
        took.append((time.perf_counter() - t) * 1000)
        if (r.status, got) != (200, "%d %d" % (cookie, body)): sys.exit("FAIL: %s: %d %r" % (host, r.status, got))
    return statistics.median(took)
def expect(name, ms, good):
    global problems
    if good: print("ok: %s: %.1f ms" % (name, ms))
    else:
        problems += 1
        print("PROBLEM: %s: %.1f ms" % (name, ms))
cases = [(10, 0), (1200, 0), (6000, 0), (10, 3000), (1200, 100)]
for host in "plain.test", "tls.test":
    for cookie, body in cases:
        ms = median(port, host, cookie, body)
        expect("%s, a cookie of %d bytes, a body of %d" % (host, cookie, body), ms, ms < 20)
ms = median(cport, "plain.test", 10, 0)
expect("control: a short request does not wait either way", ms, ms < 20)
for cookie, body in cases[1:3]:
    ms = median(cport, "plain.test", cookie, body)
    expect("control: with Nagle's algorithm, a cookie of %d bytes" % cookie, ms, 30 < ms)
if problems: sys.exit("check-delay: %d problem(s)" % problems)
print("check-delay: all passed")
PY
python3 -I "$tmp/ask.py" $port $cport
