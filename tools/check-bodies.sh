#!/bin/sh
# End-to-end check of request bodies (docs/connections.md, "Request
# bodies"): a request refused for its host, its client or its size is
# answered without its body, and without a 100-continue; bodies arrive at
# the parent whole; all together take no more memory than
# request_body_memory_bytes; over HTTP/2 a refused one leaves the
# connection's other streams be; and a GET with one neither fills the cache
# nor is answered from it. And of Expect (RFC 9110 §10.1.1): in any case and
# more than once, 100-continue gets its 100, but not in HTTP/1.0; anything
# else gets a 417 that is not stored; and no parent gets the field. The
# control reads every body first, with no limit (BURROW_TEST_BODY_FIRST),
# caches (BURROW_TEST_CACHE_WITH_BODY), and leaves Expect to std and the
# parent (BURROW_TEST_STD_EXPECT).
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
# Under /c/, storable, the body itself, or "plain"; /c/slow takes 1 s. Under
# /e/, storable, the Expect it got, with a 417 if that is foo.
import hashlib, http.server, sys, time
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def answer(self):
        got = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        b = ("%d %s" % (len(got), hashlib.md5(got).hexdigest())).encode()
        stored = self.path.startswith("/c/")
        if stored: b = got or b"plain"
        if self.path == "/c/slow": time.sleep(1)
        e = self.headers.get("Expect")
        if self.path.startswith("/e/"): stored = True; b = ("expect=%s" % e).encode()
        part = stored and self.headers.get("Range") == "bytes=1-2"
        self.send_response(206 if part else 417 if e == "foo" else 200)
        if part: self.send_header("Content-Range", "bytes 1-2/%d" % len(b)); b = b[1:3]
        self.send_header("Cache-Control", "max-age=600" if stored else "no-store")
        if stored and not part: self.send_header("ETag", '"%s"' % b.decode())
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
    out[n:n] = [l.split()[1].decode() for l in got.split(b"\r\n") if l.startswith(b"HTTP/1.")]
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
BURROW_TEST_CACHE_WITH_BODY=1 BURROW_TEST_BODY_FIRST=1 BURROW_TEST_STD_EXPECT=1 "$burrow" -cfg "$tmp/control.zon" > "$tmp/control.log" 2>&1 &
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
for e in 100-Continue '100-continue, 100-continue'; do
  expect "Expect: $e: a 100" "$(h1 $port "$(post open "$big\\r\\nExpect: $e")")" "100"
done
expect "in two fields: a 100" "$(h1 $port "$(post open "$big\\r\\nExpect: 100-continue\\r\\nExpect: 100-CONTINUE")")" "100"
expect "in two fields, one of them other: a 417" "$(h1 $port "$(post open "$big\\r\\nExpect: foo\\r\\nExpect: 100-continue")")" "417 closed"
expect "control: closed without an answer" "$(h1 $cport "$(post open "$big\\r\\nExpect: 100-Continue")")" "closed"
old='POST /x HTTP/1.0\r\nHost: open.test\r\nContent-Length: 2\r\nExpect: 100-continue'
expect "HTTP/1.0: no 100" "$(h1 $port "$old" hi)" "200 closed"
expect "control: a 100" "$(h1 $cport "$old" hi)" "100 200 closed"

# --- other expectations ---
for e in foo '100-continue, foo' '100-continue=1'; do
  expect "Expect: $e: no 100 for a body" "$(h1 $port "$(post open "$big\\r\\nExpect: $e")")" "417 closed"
done
expect "a small body, and the connection goes on" "$(h1 $port "$(post open 'Content-Length: 5\r\nExpect: foo')" hello "$get")" "417 200"
expect "a denied client's is a 403" "$(h1 $port "$(post shut 'Expect: foo')")" "403"
expect "control: closed without an answer" "$(h1 $cport "$get\\r\\nExpect: foo")" "closed"
x() { # PORT PATH CURL-OPTIONS...: the answer, its status and Cache-Control
  p=$1 path=$2
  shift 2
  curl -s -m 5 -H 'Host: open.test' -w ' %{http_code} %header{cache-control}' "$@" "http://127.0.0.1:$p/e/$path"
}
for how in --http1.1 --http2-prior-knowledge; do
  expect "$how: a GET's" "$(x $port "a$how" $how -H 'Expect: foo')" "Expectation Failed 417 no-store"
  expect "$how: not kept for the next" "$(x $port "a$how" $how)" "expect=None 200 max-age=600"
  expect "$how: nor a stored one served" "$(x $port "a$how" $how -H 'Expect: foo')" "Expectation Failed 417 no-store"
  expect "$how: 100-continue with no content is not passed on" "$(x $port "b$how" $how -H 'Expect: 100-continue')" "expect=None 200 max-age=600"
  expect "$how: nor with some" "$(x $port "c$how" $how -H 'Expect: 100-Continue' -d hi)" "expect=None 200 max-age=600"
done
expect "control: passed on" "$(x $cport b --http1.1 -H 'Expect: 100-continue')" "expect=100-continue 200 max-age=600"
expect "control: the parent's 417, and kept" "$(x $cport a --http2-prior-knowledge -H 'Expect: foo'), $(x $cport a)" "expect=foo 417 max-age=600, expect=foo 417 max-age=600"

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

# --- a GET's body, and the cache ---
c() { # PATH CURL-OPTIONS...: the answer, its status, and "stored" for a stored one
  p=$1; shift
  curl -s -m 5 -X GET -H 'Host: open.test' -D "$tmp/head" -w ' %{http_code}' "$@" "http://127.0.0.1:$port/c/$p"
  if grep -qi '^age:' "$tmp/head"; then echo " stored"; fi
}
for how in --http1.1 --http2-prior-knowledge; do
  expect "$how: a GET with a body gets its own answer" "$(c "a$how" $how -d other)" "other 200"
  expect "$how: the next, without, not that one" "$(c "a$how" $how)" "plain 200"
  expect "$how: which is stored" "$(c "a$how" $how)" "plain 200 stored"
  expect "$how: one with a body, then, its own" "$(c "a$how" $how -d third)" "third 200"
  expect "$how: and what is stored stays" "$(c "a$how" $how)" "plain 200 stored"
  expect "$how: a body of no bytes is none" "$(c "a$how" $how -d '')" "plain 200 stored"
done
expect "chunked" "$(c a--http1.1 --http1.1 -HTransfer-Encoding:chunked -d other)" "other 200"
expect "a range of its own answer" "$(c a--http1.1 -d other -H 'Range: bytes=1-2')" "th 206"
expect "its own validator" "$(c a--http1.1 -d other -H 'If-None-Match: "other"')" " 304"
expect "not the stored one's" "$(c a--http1.1 -d other -H 'If-None-Match: "plain"')" "other 200"
expect "only-if-cached" "$(c a--http1.1 -d other -H 'Cache-Control: only-if-cached' -o "$tmp/null")" " 504"
expect "a HEAD with a body" "$(h1 $port 'HEAD /c/a--http1.1 HTTP/1.1\r\nHost: open.test\r\nContent-Length: 5' other "$get")" "200 200"
c slow -d other > "$tmp/slow" &
slow=$!
sleep 0.3
expect "a GET meanwhile does not wait for it" "$(curl -s -m 5 -H 'Host: open.test' "http://127.0.0.1:$port/c/slow")" plain
wait $slow || true
expect "which got its own" "$(cat "$tmp/slow")" "other 200"
real=$port port=$cport
expect "control: cached with a body" "$(c b -d other) $(c b)" "other 200 other 200 stored"
port=$real

n=$(curl -s "http://127.0.0.1:$port/_stats" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["requests"]["not_cached"])')
expect "the stats count them" "$n" 10

if grep -E 'panic|reached unreachable|Segmentation' "$tmp/burrow.log"; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
