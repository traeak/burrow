#!/bin/sh
# End-to-end check that the idle timeout counts from when the client has
# the response, not from when the kernel has it: a client that takes
# longer than client_idle_timeout_ms to read one gets its next request
# answered on the same connection, over plain HTTP/1.1, TLS and HTTP/2, and
# is closed once it is idle for that time. One that only sends PINGs
# meanwhile is no less idle. The control counts from the last write
# (BURROW_TEST_IDLE_FROM_WRITE).
#
# usage: tools/check-idle.sh   (Linux; after zig build; needs python3 with
# hpack and hyperframe, openssl and curl. BURROW=path picks another binary;
# BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=$(realpath "${BURROW:-$here/../zig-out/bin/burrow}")
[ "$(uname)" = Linux ] || { echo "skipped: not Linux"; exit 0; }
tmp=$(mktemp -d)
port=19941
sport=19942
oport=19943
pids=
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
problems=0
expect() { # WHAT GOT WANT
  if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "PROBLEM: $1: got '$2', want '$3'"; problems=$((problems + 1)); fi
}

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" -days 2 \
  -subj "/CN=w.test" -addext "subjectAltName=DNS:w.test" 2>/dev/null

cat > "$tmp/origin.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        b = b"x" * int(self.path.rsplit("/", 1)[1])
        self.send_response(200)
        self.send_header("Cache-Control", "max-age=600")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 -I "$tmp/origin.py" "$oport" 2> "$tmp/origin.log" &
pids="$pids $!"

cat > "$tmp/remap.zon" <<EOF
.{ .retry_num = 0, .timeout_ms = 10000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .from = "http://w.test/", .to = .{.{ .url = "http://127.0.0.1:$oport/" }} },
     .{ .from = "https://w.test/", .to = .{.{ .url = "http://127.0.0.1:$oport/" }} },
   } }
EOF
cat > "$tmp/burrow.zon" <<EOF
.{ .port = $port, .https_port = $sport, .management_port = 0, .remap_rules_file = "remap.zon",
   .cert_file = "cert.pem", .key_file = "key.pem", .http2 = true,
   .client_idle_timeout_ms = 1000 }
EOF

cat > "$tmp/client.py" <<'PY'
# PORT TLS_PORT: a line for each way: whether a second request, sent once
# the first answer was read (2.5 s), was answered, and whether the
# connection then ended after its idle second.
import socket, ssl, sys, threading, time
import hpack
from hyperframe.frame import DataFrame, Frame, GoAwayFrame, HeadersFrame, PingFrame, SettingsFrame, WindowUpdateFrame
N, SLOW = 1 << 20, 2.5
def connect(tls):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
    s.connect(("127.0.0.1", int(sys.argv[2 if tls else 1])))
    s.settimeout(10)
    if tls:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
        s = c.wrap_socket(s, server_hostname="w.test")
    return s
class Slow:
    """Reads the first N bytes over SLOW seconds, and what follows freely."""
    def __init__(self, s): self.s, self.t0, self.got = s, time.monotonic(), 0
    def read(self, n):
        b = b""
        while len(b) < n:
            if self.got < N:
                wait = self.t0 + self.got * SLOW / N - time.monotonic()
                if 0 < wait: time.sleep(wait)
            x = self.s.recv(min(n - len(b), 16384))
            if not x: raise EOFError
            b += x; self.got += len(x)
        return b
def h1(tls):
    s = connect(tls); r = Slow(s)
    def get(n):
        s.sendall(b"GET /%d HTTP/1.1\r\nHost: w.test\r\n\r\n" % n)
        head = b""
        while not head.endswith(b"\r\n\r\n"): head += r.read(1)
        assert head.startswith(b"HTTP/1.1 200"), head
        assert r.read(n) == b"x" * n
    get(N)
    return s, lambda: get(10), lambda: None
def h2():
    s = connect(False); r = Slow(s); e = hpack.Encoder()
    def send(*f): s.sendall(b"".join(x.serialize() for x in f))
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    send(SettingsFrame(0, settings={4: 16 << 20}), WindowUpdateFrame(0, window_increment=16 << 20))
    def get(id, n):
        send(HeadersFrame(id, e.encode([(":method", "GET"), (":scheme", "http"), (":authority", "w.test"), (":path", "/%d" % n)]), flags=["END_HEADERS", "END_STREAM"]))
        got = 0
        while True:
            f, k = Frame.parse_frame_header(memoryview(r.read(9))); f.parse_body(memoryview(r.read(k)))
            if isinstance(f, GoAwayFrame): raise EOFError
            if isinstance(f, DataFrame): got += len(f.data)
            if f.stream_id == id and "END_STREAM" in f.flags: break
        assert got == n, got
    get(1, N)
    return s, lambda: get(3, 10), lambda: send(PingFrame(0, opaque_data=b"12345678"))
def run(name, how, out, *a):
    try: s, again, ping = how(*a)
    except Exception as x: out[name] = "first request: %r" % x; return
    try: again()
    except (EOFError, OSError): out[name] = "closed"; return
    t0 = time.monotonic()
    s.settimeout(0.05)
    while time.monotonic() - t0 < 8:
        try:
            ping()
            if not s.recv(65536): break
            time.sleep(0.05) # 20 PINGs a second: under the limit on them
        except TimeoutError: pass
        except OSError: break
    t = time.monotonic() - t0
    out[name] = "answered, then closed " + ("in time" if 0.8 <= t <= 3 else "after %.1f s" % t)
out = {}
ways = [("plain", h1, False), ("TLS", h1, True), ("HTTP/2", h2)]
T = [threading.Thread(target=run, args=(n, f, out, *a)) for n, f, *a in ways]
for x in T: x.start()
for x in T: x.join()
for n, *_ in ways: print(out.get(n, "no result"))
PY

start() {
  (cd "$tmp" && exec "$burrow" -cfg burrow.zon) >> "$tmp/burrow.log" 2>&1 &
  bpid=$!
  pids="$pids $bpid"
  for _ in $(seq 50); do
    # In the cache, so that it is written as fast as the kernel takes it.
    curl -s -o /dev/null -H 'Host: w.test' "http://127.0.0.1:$port/1048576" && return 0
    sleep 0.1
  done
  echo "burrow did not start"; cat "$tmp/burrow.log"; exit 1
}
each() { # WANT LABEL: client.py's lines
  python3 -I "$tmp/client.py" "$port" "$sport" > "$tmp/out" 2>&1 || true
  for n in 1 2 3; do
    way=$(echo "plain HTTP/1.1,TLS,HTTP/2" | cut -d, -f$n)
    expect "$2, $way" "$(sed -n ${n}p "$tmp/out")" "$1"
  done
}
start
each "answered, then closed in time" "a response read for 2.5 s, with 1 s idle allowed"
kill "$bpid"; wait "$bpid" 2>/dev/null || true
export BURROW_TEST_IDLE_FROM_WRITE=1
start
each "closed" "control: idle from the last write"

if grep -E 'panic|reached unreachable|Segmentation' "$tmp/burrow.log"; then problems=$((problems + 1)); fi
if [ 0 -lt $problems ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
