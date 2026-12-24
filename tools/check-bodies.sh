#!/bin/sh
# End-to-end check of request bodies (docs/connections.md, "Request
# bodies"): a request refused for its host, its client or its size is
# answered without its body, and without a 100-continue; bodies arrive at
# the parent whole; all together take no more memory than
# request_body_memory_bytes; and over HTTP/2 a refused one leaves the
# connection's other streams be. The control reads every body first, with
# no limit (BURROW_TEST_BODY_FIRST).
#
# usage: tools/check-bodies.sh   (after zig build; needs python3 with hpack
# and curl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18995
cport=18996 # the control
oport=18997
problems=0
bpid= cpid= opid=
cleanup() {
  for p in $bpid $cpid $opid; do kill "$p" 2>/dev/null || true; done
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
# Answers with the length and hash of the body it got.
import hashlib, http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def answer(self):
        got = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        b = ("%d %s" % (len(got), hashlib.md5(got).hexdigest())).encode()
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    do_GET = do_POST = answer
class S(http.server.ThreadingHTTPServer):
    request_queue_size = 256
S(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
cat > "$tmp/h1.py" <<'PY'
# h1.py PORT HEAD [BODY [HEAD2]]: sends HEAD and BODY (escapes undone), and
# HEAD2 once that is answered; prints the status lines that came within a
# second of each, and "closed" if the connection was.
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5)
s.settimeout(1)
un = lambda t: t.encode().decode("unicode_escape").encode("latin-1")
args = sys.argv[2:] + ["", "", ""]
out = []
def answers():
    got = b""
    try:
        while True:
            b = s.recv(65536)
            if not b: out.append("closed"); break
            got += b
    except TimeoutError: pass
    except OSError: out.append("closed")
    n = len(out) if "closed" not in out else len(out) - 1
    out[n:n] = [l.split()[1].decode() for l in got.split(b"\r\n") if l.startswith(b"HTTP/1.1 ")]
s.sendall(un(args[0]) + b"\r\n\r\n" + un(args[1]))
answers()
if args[2] and "closed" not in out:
    s.sendall(un(args[2]) + b"\r\n\r\n")
    answers()
print(" ".join(out) or "waiting")
PY
cat > "$tmp/flood.py" <<'PY'
# flood.py PORT PID HOST: 24 POSTs of 2 MiB each at once, their last byte
# held back; prints "STATUS..." of those answered and what burrow grew by,
# in MiB, and what its stats count meanwhile.
import collections, json, socket, sys, threading, time, urllib.request
port, pid, host = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def rss():
    for l in open("/proc/%s/status" % pid):
        if l.startswith("VmRSS"): return int(l.split()[1]) / 1024
got = collections.Counter(); stop = threading.Event(); size = 2 << 20
def one():
    s = socket.create_connection(("127.0.0.1", port), 10); s.settimeout(0.2)
    s.sendall(("POST /x HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n" % (host, size + 1)).encode())
    st = None
    try:
        for _ in range(size >> 16): s.settimeout(5); s.sendall(b"x" * 65536)
    except OSError: pass
    s.settimeout(0.2)
    while st is None and not stop.is_set():
        try: st = (s.recv(4096).split() + [b"closed"] * 2)[1].decode()
        except TimeoutError: pass
        except OSError: st = "closed"
    got[st or "held"] += 1
    stop.wait(); s.close()
base = rss(); peak = base
ts = [threading.Thread(target=one) for _ in range(24)]
for t in ts: t.start()
end = time.time() + 2
while time.time() < end: peak = max(peak, rss()); time.sleep(0.02)
counted = json.load(urllib.request.urlopen("http://127.0.0.1:%d/_stats" % port))["request_bodies"]
stop.set()
for t in ts: t.join()
print(got["held"], got["503"], int(peak - base), counted["bytes"], counted["refused"])
PY
cat > "$tmp/h2.py" <<'PY'
# h2.py PORT late|many: late, a refused POST goes on sending DATA past the
# connection's first window, then a GET on the connection; many, 40 POSTs
# of 1 MiB at once on one connection, their ends held back.
import collections, hpack, socket, struct, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5); s.settimeout(0.5)
enc, dec = hpack.Encoder(), hpack.Decoder()
def frame(t, f, i, p=b""): return struct.pack(">I", len(p))[1:] + bytes([t, f]) + struct.pack(">I", i) + p
status, resets, goaway, window = {}, {}, [], collections.Counter({0: 65535})
buf = b""
def take(wait):
    global buf
    s.settimeout(wait)
    try: b = s.recv(1 << 20)
    except TimeoutError: return False
    if not b: goaway.append("closed"); return False
    buf += b
    while 9 <= len(buf):
        n = int.from_bytes(buf[:3], "big")
        if len(buf) < 9 + n: break
        t, f, i, p = buf[3], buf[4], int.from_bytes(buf[5:9], "big"), buf[9:9 + n]
        buf = buf[9 + n:]
        if t == 1: status[i] = dict(dec.decode(p)).get(":status")
        elif t == 3: resets[i] = int.from_bytes(p, "big")
        elif t == 4 and not f & 1: s.sendall(frame(4, 1, 0))
        elif t == 7: goaway.append(int.from_bytes(p[4:8], "big"))
        elif t == 8: window[i] += int.from_bytes(p, "big")
    return True
def head(i, method, host, end): return frame(1, 5 if end else 4, i, enc.encode([(":method", method), (":scheme", "http"), (":path", "/x"), (":authority", host)]))
s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0))
while take(0.3): pass
def data(i, n):
    while window[0] < n and take(1): pass
    window[0] -= n; window[i] -= n
    s.sendall(frame(0, 0, i, b"x" * n))
if sys.argv[2] == "late":
    s.sendall(head(1, "POST", "shut.test", False))
    # The refusal is on its way, or here: a client may not have seen it.
    for _ in range(3): data(1, 16384)
    while take(0.3): pass
    for _ in range(100): data(1, 16384)
    s.sendall(head(3, "GET", "open.test", True))
    while 3 not in status and take(2): pass
    print(status.get(1), resets, status.get(3), goaway)
else:
    ids = range(1, 81, 2)
    for i in ids: s.sendall(head(i, "POST", "open.test", False)); window[i] = 65535
    left = {i: 1 << 20 for i in ids}
    end = time.time() + 15
    while left and time.time() < end:
        went = False
        for i in list(left):
            if i in status or i in resets: del left[i]; continue
            if 16384 <= min(window[i], window[0]) and 0 < left[i]:
                data(i, 16384); left[i] -= 16384; went = True
            if left[i] <= 0: del left[i]
        if not take(0.001 if went else 0.5) and not went: break
    while take(0.3): pass
    n = collections.Counter(status.values())
    print("some 503" if n["503"] else "no 503", dict(n), goaway)
PY
python3 -I "$tmp/origin.py" $oport &
opid=$!
cat > "$tmp/remap.zon" <<ZON
.{
    .retry_num = 0,
    .timeout_ms = 5000,
    .retry_codes = .{},
    .parent_selection = .consistent_hash,
    .rules = .{
        .{ .name = "open", .from = "http://open.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "shut", .from = "http://shut.test", .deny = .{"127.0.0.0/8"}, .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
ZON
conf() { # PORT
  echo ".{ .port = $1, .https_port = 0, .http2 = true, .management_port = 0, .stats_path = \"/_stats\", .request_body_memory_bytes = 8388608, .remap_rules_file = \"$tmp/remap.zon\" }"
}
conf $port > "$tmp/burrow.zon"
conf $cport > "$tmp/control.zon"
"$burrow" -cfg "$tmp/burrow.zon" > "$tmp/burrow.log" 2>&1 &
bpid=$!
BURROW_TEST_BODY_FIRST=1 "$burrow" -cfg "$tmp/control.zon" > "$tmp/control.log" 2>&1 &
cpid=$!
up=
for _ in $(seq 50); do
  if curl -s -o "$tmp/null" "http://127.0.0.1:$port/" && curl -s -o "$tmp/null" "http://127.0.0.1:$cport/" && curl -s -o "$tmp/null" "http://127.0.0.1:$oport/"; then up=1; break; fi
  sleep 0.1
done
[ -n "$up" ] || { problem "burrow or the parent did not start"; cat "$tmp"/*.log; exit 1; }

h1() { python3 -I "$tmp/h1.py" "$@"; }
post() { printf '%s' "POST /x HTTP/1.1\\r\\nHost: $1.test\\r\\n$2"; } # HOST FIELDS
get='GET /x HTTP/1.1\r\nHost: open.test'

# --- refused, with none of the body sent ---
big='Content-Length: 1000000'
expect "a host no rule names" "$(h1 $port "$(post none "$big")")" "404 closed"
expect "a client the rule denies" "$(h1 $port "$(post shut "$big")")" "403 closed"
expect "a denied client's chunked body" "$(h1 $port "$(post shut 'Transfer-Encoding: chunked')")" "403 closed"
expect "a body over the limit" "$(h1 $port "$(post open 'Content-Length: 8388609')")" "413 closed"
expect "control: the body is waited for" "$(h1 $cport "$(post none "$big")")" "waiting"
expect "one for the parent is waited for" "$(h1 $port "$(post open "$big")")" "waiting"
# std's reader, which the answer must not leave the body to, ends burrow.
expect "a refused body of a chunk of 2^64-1 bytes" "$(h1 $port "$(post none 'Transfer-Encoding: chunked')" 'ffffffffffffffff\r\nhello')" "404 closed"
expect "a small body, and the connection goes on" "$(h1 $port "$(post none 'Content-Length: 5')" hello "$get")" "404 200"

# --- 100-continue ---
expect "refused: no 100" "$(h1 $port "$(post shut "$big\\r\\nExpect: 100-continue")")" "403 closed"
expect "control: a 100" "$(h1 $cport "$(post shut "$big\\r\\nExpect: 100-continue")")" "100"
expect "for the parent: a 100" "$(h1 $port "$(post open "$big\\r\\nExpect: 100-continue")")" "100"

# --- whole bodies ---
for n in 0 5 16384 16385 65535 65536 65537 131073 5000000 8388608; do
  head -c $n /dev/urandom > "$tmp/body"
  want="$n $(md5sum < "$tmp/body" | cut -d' ' -f1) 200"
  for how in --http1.1 "--http1.1 -HTransfer-Encoding:chunked" --http2-prior-knowledge; do
    # shellcheck disable=SC2086
    expect "$n bytes, $how" "$(curl -s -m 20 $how -H 'Host: open.test' -H 'Content-Type: a/b' --data-binary "@$tmp/body" -w ' %{http_code}' "http://127.0.0.1:$port/x")" "$want"
  done
done
head -c 8388609 /dev/zero > "$tmp/body"
expect "8388609 bytes, chunked" "$(curl -s -m 20 --http1.1 -HTransfer-Encoding:chunked -H 'Host: open.test' --data-binary "@$tmp/body" -o "$tmp/null" -w '%{http_code}' "http://127.0.0.1:$port/x")" 413

# --- all together: 24 of 2 MiB, 8 MiB allowed ---
# shellcheck disable=SC2046
set -- $(python3 -I "$tmp/flood.py" $port $bpid open.test)
echo "   held $1, 503 $2, grew $3 MiB, counted $4 bytes, refused $5"
if [ "$1" -le 4 ] && [ 20 -le "$2" ]; then ok "those there is no room for get 503"; else problem "held $1, 503 for $2 of 24"; fi
if [ "$3" -lt 24 ]; then ok "burrow grows by about the limit"; else problem "burrow grew by $3 MiB"; fi
if [ "$4" -le 8388608 ] && [ 0 -lt "$5" ]; then ok "the stats count them"; else problem "the stats: $4 bytes, $5 refused"; fi
# shellcheck disable=SC2046
set -- $(python3 -I "$tmp/flood.py" $cport $cpid open.test)
if [ "$1" = 24 ] && [ 48 -le "$3" ]; then ok "control: all are held, $3 MiB"; else problem "control: held $1, grew $3 MiB"; fi
# shellcheck disable=SC2046
set -- $(python3 -I "$tmp/flood.py" $port $bpid shut.test)
if [ "$1" = 0 ] && [ "$3" -lt 8 ]; then ok "a denied client's take none, $3 MiB"; else problem "a denied client: held $1, grew $3 MiB"; fi
counted() { curl -s "http://127.0.0.1:$port/_stats" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["request_bodies"]["bytes"])'; }
i=0
while [ "$(counted)" != 0 ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
expect "none is left after" "$(counted)" 0
head -c 5000000 /dev/zero > "$tmp/body"
expect "and there is room again" "$(curl -s -m 20 -H 'Host: open.test' --data-binary "@$tmp/body" -o "$tmp/null" -w '%{http_code}' "http://127.0.0.1:$port/x")" 200

# --- HTTP/2 ---
expect "h2: a refused POST's DATA, late, is no error" "$(python3 -I "$tmp/h2.py" $port late)" "403 {1: 0} 200 []"
got=$(python3 -I "$tmp/h2.py" $port many)
case $got in "some 503"*"[]") ok "h2: 40 streams on one connection, $got" ;; *) problem "h2: 40 streams: $got" ;; esac
got=$(python3 -I "$tmp/h2.py" $cport many)
case $got in "no 503"*) ok "control: h2, $got" ;; *) problem "control: h2: $got" ;; esac

if grep -E 'panic|reached unreachable|Segmentation' "$tmp/burrow.log"; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
