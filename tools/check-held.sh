#!/bin/sh
# End-to-end check that clients that ask for responses and do not take them
# hold no more memory than response_body_memory_bytes (docs/caching.md):
# over HTTP/2, with a window of 0 and a byte more now and then, which
# passes for progress; and over HTTP/1.1, reading as little. For responses
# that may be stored, that may not, and of unknown length. Meanwhile others
# get theirs whole, passed on as they come; those stalled get theirs whole
# once they read; and then burrow caches again. The same for objects stored
# on disk, sent from there in pieces. The control has no limit.
#
# usage: tools/check-held.sh   (after zig build; needs python3 and curl.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18995
cport=18996 # the control
oport=18997
problems=0
bpid= cpid= opid= hpid=
cleanup() {
  for p in $hpid $bpid $cpid $opid; do kill "$p" 2>/dev/null || true; done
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
# /KIND/SIZE/ANY: a body of SIZE bytes, each four its place: stored ("store"),
# not ("private"), or not and of unknown length ("chunked").
import http.server, sys
def body(n): return b"".join(b"%07x\n" % i for i in range(n // 8))
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        kind, size = (self.path.split("/") + ["", ""])[1:3]
        b = body(int(size or 0))
        whole = len(b)
        ranged = self.headers.get("Range", "")
        if ranged.startswith("bytes="):
            a, z = ranged[6:].split("-"); a, z = int(a), int(z)
            b = b[a:z + 1]
        self.send_response(206 if ranged else 200)
        if ranged: self.send_header("Content-Range", "bytes %d-%d/%d" % (a, z, whole))
        self.send_header("ETag", '"v"')
        self.send_header("Cache-Control", "max-age=600" if kind == "store" else "private, max-age=600")
        if kind == "chunked":
            self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            try:
                for i in range(0, len(b), 65536): p = b[i:i + 65536]; self.wfile.write(b"%x\r\n" % len(p) + p + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            except OSError: self.close_connection = True
            return
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        try: self.wfile.write(b)
        except OSError: self.close_connection = True
class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 1024
    daemon_threads = True
    def handle_error(self, *a): pass # burrow closes one it wants no more of
Server(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY

cat > "$tmp/hold.py" <<'PY'
# COUNT requests for SIZE bytes of KIND, over PROTO, stalled: a byte more
# each second. Once each has its head, and burrow has stopped growing: by
# how many MiB it grew.
# Then, once "go" is there, reads them all, and says how many came whole.
import os, socket, struct, sys, time
port, pid, proto, kind, count, size, go = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), int(sys.argv[6]), sys.argv[7]
want = b"".join(b"%07x\n" % i for i in range(size // 8))
def anon():
    for line in open("/proc/%s/status" % pid):
        if line.startswith("RssAnon"): return int(line.split()[1]) // 1024
def frame(t, f, s, b=b""): return struct.pack(">I", len(b))[1:] + bytes([t, f]) + struct.pack(">I", s) + b
def field(n, v): return b"\x10" + bytes([len(n)]) + n + bytes([len(v)]) + v
def update(s, n): return frame(8, 0, s, struct.pack(">I", n))
class H2:
    def __init__(self):
        self.k = socket.create_connection(("127.0.0.1", port)); self.k.settimeout(0.05)
        self.ids = [1 + 2 * i for i in range(count)]
        self.got = {s: bytearray() for s in self.ids}; self.ended = set(); self.gone = set(); self.heads = set(); self.buf = b""
        m = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, struct.pack(">HI", 4, 0)) + update(0, 1 << 30)
        for s in self.ids: m += frame(1, 5, s, field(b":method", b"GET") + field(b":scheme", b"http") + field(b":authority", b"held.test") + field(b":path", b"/%s/%d/h2-%d" % (kind.encode(), size, s)))
        self.k.sendall(m)
    def read(self):
        try: d = self.k.recv(1 << 20)
        except socket.timeout: return
        if not d: self.gone |= set(self.ids) - self.ended; return
        self.buf += d
        while 9 <= len(self.buf):
            n = int.from_bytes(self.buf[:3], "big")
            if len(self.buf) < 9 + n: break
            t, f, s, b = self.buf[3], self.buf[4], int.from_bytes(self.buf[5:9], "big"), self.buf[9:9 + n]
            self.buf = self.buf[9 + n:]
            if t == 0: self.got[s] += b
            if t == 1: self.heads.add(s)
            if t < 2 and f & 1: self.ended.add(s)
            if t == 3: self.gone.add(s)
            if t == 4 and not f & 1: self.k.sendall(frame(4, 1, 0))
    def begun(self):
        self.read()
        return count <= len(self.heads | self.gone)
    def drip(self):
        self.read()
        self.k.sendall(b"".join(update(s, 1) for s in self.ids))
    def rest(self):
        self.k.sendall(b"".join(update(s, 1 << 29) for s in self.ids))
        until = time.monotonic() + 60
        while time.monotonic() < until and len(self.ended | self.gone) < count: self.read()
        return sum(s in self.ended and s not in self.gone and bytes(self.got[s]) == want for s in self.ids)
class H1:
    def __init__(self):
        self.ks = []
        for i in range(count):
            k = socket.socket(); k.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096); k.connect(("127.0.0.1", port)); k.settimeout(0.05)
            k.sendall(b"GET /%s/%d/h1-%d HTTP/1.1\r\nHost: held.test\r\nConnection: close\r\n\r\n" % (kind.encode(), size, i))
            self.ks.append([k, bytearray()])
    def begun(self):
        for k in self.ks:
            if k[1]: continue
            try: k[1] += k[0].recv(1000)
            except socket.timeout: return False
        return True
    def drip(self):
        for k in self.ks:
            try: k[1] += k[0].recv(1000)
            except socket.timeout: pass
    def rest(self):
        n = 0
        for k, b in self.ks:
            k.settimeout(30)
            try:
                while d := k.recv(1 << 20): b += d
            except OSError: pass
            head, _, got = bytes(b).partition(b"\r\n\r\n")
            if b"chunked" in head.lower():
                out = b""
                while got:
                    n1, _, got = got.partition(b"\r\n"); n1 = int(n1, 16)
                    if n1 == 0: out += b"end"; break
                    out += got[:n1]; got = got[n1 + 2:]
                n += out == want + b"end"
            else: n += got == want
        return n
base = anon()
c = H2() if proto == "h2" else H1()
most, still, last = 0, 0, time.monotonic()
until = time.monotonic() + 90
while still < 6 and time.monotonic() < until:
    time.sleep(0.5)
    now = anon() - base
    still = still + 1 if now <= most + 1 and c.begun() else 0
    most = max(most, now)
    if 1 <= time.monotonic() - last: c.drip(); last = time.monotonic()
print(most, flush=True)
until = time.monotonic() + 60
# No more often than before: 60 windows a byte wider are 60 control frames,
# and http2_control_frames_per_second is 100.
while not os.path.exists(go) and time.monotonic() < until:
    if 1 <= time.monotonic() - last: c.drip(); last = time.monotonic()
    time.sleep(0.1)
print(c.rest(), flush=True)
PY
python3 -I "$tmp/origin.py" $oport &
opid=$!

cat > "$tmp/remap.zon" <<EOF
.{ .retry_num = 0, .timeout_ms = 30000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .stats = .{ .allow = .{"127.0.0.1/32"} },
   .rules = .{ .{ .from = "http://held.test/", .to = .{.{ .url = "http://127.0.0.1:$oport/" }} } } }
EOF
# A cache of 8 MiB, so that what is stored is mostly evicted while it is
# still being sent.
conf() { # PORT LIMIT
  echo ".{ .port = $1, .https_port = 0, .http2 = true, .management_port = 0, .stats_path = \"/_stats\", .cache_size_bytes = 8388608, .response_body_memory_bytes = $2, .remap_rules_file = \"$tmp/remap.zon\" }"
}
limit=16777216
conf $port $limit > "$tmp/burrow.zon"
conf $cport 0 > "$tmp/control.zon"
"$burrow" -cfg "$tmp/burrow.zon" > "$tmp/burrow.log" 2>&1 &
bpid=$!
"$burrow" -cfg "$tmp/control.zon" > "$tmp/control.log" 2>&1 &
cpid=$!
up=
for _ in $(seq 100); do
  if curl -s -o "$tmp/null" "http://127.0.0.1:$port/" && curl -s -o "$tmp/null" "http://127.0.0.1:$cport/" && curl -s -o "$tmp/null" "http://127.0.0.1:$oport/"; then up=1; break; fi
  sleep 0.1
done
[ -n "$up" ] || { problem "burrow or the parent did not start"; cat "$tmp"/*.log; exit 1; }

stat() { curl -s "http://127.0.0.1:$port/_stats" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["response_bodies"][sys.argv[1]])' "$1"; }
lines() { # N: once hold.py has said N things
  for _ in $(seq 1200); do
    [ "$1" -le "$(wc -l < "$tmp/held")" ] && return
    sleep 0.1
  done
}
hold() { # PORT PID PROTO KIND: starts it, and waits until burrow has stopped growing
  rm -f "$tmp/go"
  : > "$tmp/held"
  # 120 MiB in all. Over HTTP/1.1 larger ones: the kernel takes up to 4 MiB
  # of each (net.ipv4.tcp_wmem), and what it has whole burrow lets go.
  if [ "$3" = h2 ]; then count=60 size=2097152; else count=20 size=6291456; fi
  python3 -I "$tmp/hold.py" "$1" "$2" "$3" "$4" $count $size "$tmp/go" > "$tmp/held" &
  hpid=$!
  lines 1
  grew=$(sed -n 1p "$tmp/held")
}
let_go() { # the rest is read
  touch "$tmp/go"
  wait $hpid || true
  hpid=
  whole=$(sed -n 2p "$tmp/held")
}
get() { curl -s -m 20 -H 'Host: held.test' "$@"; }
python3 -I -c 'import sys; sys.stdout.write("".join("%07x\n" % i for i in range(262144)))' > "$tmp/want"

stores() { # NAME: whether each of two requests for it finds it stored
  for _ in 1 2; do
    get -D "$tmp/head" -o "$tmp/null" "http://127.0.0.1:$port/store/2097152/$1"
    grep -ci '^age:' "$tmp/head" || true
    sleep 0.5
  done | tr '\n' ' ' | sed 's/ $//'
}

# 120 MiB of responses. What passes through takes some too: a
# buffer each, and with BURROW_IO=threaded a stack.
most=90
for proto in h2 h1; do
  for kind in store private chunked; do
    before=$(stat passed_on)
    hold $port $bpid $proto $kind
    held=$(stat bytes)
    n=$(($(stat passed_on) - before))
    if [ "${grew:-999}" -le $most ]; then ok "$proto, $kind: burrow grew by $grew MiB"; else problem "$proto, $kind: burrow grew by $grew MiB"; fi
    # The first 64 KiB of each are not limited.
    if [ 4194304 -le "$held" ] && [ "$held" -le $((limit + 64 * 65536)) ] && [ $((count * 2 / 3)) -le $n ]; then ok "$proto, $kind: $held bytes held, $n passed on"; else problem "$proto, $kind: $held bytes held, $n passed on"; fi
    if [ $proto = h2 ]; then
      get -o "$tmp/got" "http://127.0.0.1:$port/$kind/2097152/other"
      expect "$kind: meanwhile another client gets one whole" "$(cmp "$tmp/got" "$tmp/want" 2>&1)" ""
      # Of one whose length is not known, the whole (RFC 9110 §14.2).
      if [ $kind = chunked ]; then want="200 2097152"; else want="206 8"; fi
      expect "$kind: and a range of one" "$(get -r 8-15 -o "$tmp/got" -w '%{http_code} %{size_download}' "http://127.0.0.1:$port/$kind/2097152/ranged")" "$want"
      if [ $kind != chunked ]; then expect "$kind: the right one" "$(cat "$tmp/got")" 0000001; fi
      # Those not to be stored have half the limit.
      if [ $kind != store ]; then expect "$kind: and what may be is stored" "$(stores "with-$kind")" "0 1"; fi
      expect "$kind: and a 304" "$(get -o "$tmp/null" -w '%{http_code}' -H 'If-None-Match: "v"' "http://127.0.0.1:$port/$kind/2097152/same")" 304
    fi
    let_go
    expect "$proto, $kind: then all come whole" "$whole" $count
  done
done
i=0
while [ 1048576 -lt "$(stat bytes)" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
if [ "$(stat bytes)" -le 1048576 ]; then ok "none are held after"; else problem "$(stat bytes) bytes held after"; fi
expect "and burrow stores again" "$(stores again)" "0 1"

for proto in h2 h1; do
  for kind in store private chunked; do
    hold $cport $cpid $proto $kind
    let_go
    if [ $most -lt "$grew" ]; then ok "control: $proto, $kind: with no limit it grew by $grew MiB"; else problem "control: $proto, $kind: grew by $grew MiB only"; fi
    expect "control: $proto, $kind: all come whole" "$whole" $count
  done
done

# Stored on disk, each more than once over what memory keeps: burrow and the
# control again, each with a store.
kill $bpid $cpid
wait $bpid $cpid 2>/dev/null || true
for c in burrow control; do
  "$burrow" -format-disk "$tmp/$c.store" 1G -avg-object 128K > "$tmp/null"
  sed "s|, .remap_rules_file|, .disk = .{ .path = \"$tmp/$c.store\" }&|" "$tmp/$c.zon" > "$tmp/$c-disk.zon"
done
"$burrow" -cfg "$tmp/burrow-disk.zon" >> "$tmp/burrow.log" 2>&1 &
bpid=$!
"$burrow" -cfg "$tmp/control-disk.zon" >> "$tmp/control.log" 2>&1 &
cpid=$!
dstat() { # PORT FIELD, of the disk tier (nothing until it is open)
  curl -s "http://127.0.0.1:$1/_stats" | python3 -I -c 'import json, sys; print((json.load(sys.stdin)["caches"][0]["disk"] or {}).get(sys.argv[1], ""))' "$2" 2>/dev/null || true
}
names() { # each PATH hold.py asks for
  for i in $(seq 0 59); do echo "store/2097152/h2-$((1 + 2 * i))"; done
  for i in $(seq 0 19); do echo "store/6291456/h1-$i"; done
}
for p in $port $cport; do
  i=0
  while [ -z "$(dstat $p written)" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
  for f in $(names); do get -o "$tmp/null" "http://127.0.0.1:$p/$f"; done
  i=0
  while [ "$(dstat $p written)" != 80 ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
  expect "port $p: 80 objects on disk" "$(dstat $p written)" 80
done
for proto in h2 h1; do
  before=$(stat in_pieces) misses=$(dstat $port misses)
  hold $port $bpid $proto store
  held=$(stat bytes)
  n=$(($(stat in_pieces) - before))
  if [ "${grew:-999}" -le $most ]; then ok "$proto, on disk: burrow grew by $grew MiB"; else problem "$proto, on disk: burrow grew by $grew MiB"; fi
  # Half the limit, and a buffer of 64 KiB each.
  if [ "$held" -le $((limit / 2 + 64 * 65536)) ] && [ $((count * 2 / 3)) -le $n ]; then ok "$proto, on disk: $held bytes held, $n in pieces"; else problem "$proto, on disk: $held bytes held, $n in pieces"; fi
  expect "$proto, on disk: and what is new is stored" "$(stores "disk-$proto")" "0 1"
  let_go
  expect "$proto, on disk: then all come whole" "$whole" $count
  expect "$proto, on disk: the parent asked for the new one only" "$(($(dstat $port misses) - misses))" 1
  hold $cport $cpid $proto store
  let_go
  if [ $most -lt "$grew" ]; then ok "control: $proto, on disk: with no limit it grew by $grew MiB"; else problem "control: $proto, on disk: grew by $grew MiB only"; fi
  expect "control: $proto, on disk: all come whole" "$whole" $count
done
i=0
while [ 1048576 -lt "$(stat bytes)" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
if [ "$(stat bytes)" -le 1048576 ]; then ok "on disk: none are held after"; else problem "on disk: $(stat bytes) bytes held after"; fi

if grep -E 'panic|reached unreachable|Segmentation' "$tmp/burrow.log" "$tmp/control.log"; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
