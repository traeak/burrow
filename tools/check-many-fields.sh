#!/bin/sh
# End-to-end check that a message with thousands of small header fields
# costs burrow CPU by their number, not by its square: a request with as
# many as burrow takes, one whose Connection names thousands, one matched to
# a response whose Vary names many, a parent's response with as many as
# burrow takes, and a 304 with them. Each is timed with N fields and with
# 4 N, in the CPU time burrow's threads ran (not the clock: the machine may
# be busy): about 4 times as much, or less for what every request costs. In
# the control each name is compared with every other, and it is over 8.
#
# Also that a response whose Vary names more fields than burrow looks for
# (rfc.max_vary) is not stored, and one with as many is.
#
# usage: tools/check-many-fields.sh   (after `zig build`; needs python3 and
# openssl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=19041  # burrow
oport=19042 # parent, HTTPS: burrow takes 64 KiB of fields from one
problems=0
bpid=
opid=
cleanup() {
  if [ -n "$bpid" ]; then kill "$bpid" 2>/dev/null || true; fi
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
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null

cat > many.py <<'PY'
"""many.py origin PORT | time PORT BURROW-PID ROUNDS EACH | vary PORT"""
import os, socket, ssl, sys, threading, time

def shape(path):
    # /KIND/N/...: the fields of a response, N the size asked for.
    kind, n = path.split("/")[1:3]; n = int(n)
    if kind == "many": return "a:\r\n" * n
    if kind == "conn": return "Connection: " + "b," * n + "\r\n" + "a:\r\n" * (n // 2)
    if kind == "vary": return "Vary: " + "b," * n + "\r\n"
    return ""

fetches = 0
def serve(s, ctx):
    global fetches
    try:
        s = ctx.wrap_socket(s, server_side=True)
        buf = b""
        while True:
            b = s.recv(1 << 20)
            if not b: return
            buf += b
            while b"\r\n\r\n" in buf:
                head, buf = buf.split(b"\r\n\r\n", 1)
                path = head.split(b" ")[1].decode(); fetches += 1
                age = 0 if path.endswith("/stale") else 3600
                common = "Cache-Control: max-age=%d\r\nETag: \"e\"\r\n" % age + shape(path) + "\r\n"
                # Other names than the 200 had: each of those is looked for
                # among all of these.
                if b"if-none-match" in head.lower(): out = "HTTP/1.1 304 Not Modified\r\n" + common.replace("a:", "b:")
                else:
                    body = "fetch %d" % fetches
                    out = "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n" % len(body) + common + body
                s.sendall(out.encode())
    except OSError: pass

def origin(port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("cert.pem", "key.pem")
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind(("127.0.0.1", port)); l.listen(64)
    while True: threading.Thread(target=serve, args=(l.accept()[0], ctx), daemon=True).start()

class Client:
    def __init__(self, port): self.s = socket.create_connection(("127.0.0.1", port)); self.s.settimeout(60)
    def get(self, path, fields=""):
        self.s.sendall(("GET %s HTTP/1.1\r\nHost: w.test\r\n%s\r\n" % (path, fields)).encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            b = self.s.recv(1 << 20)
            if not b: sys.exit("%s: closed after %r" % (path, buf[:80]))
            buf += b
        head, body = buf.split(b"\r\n\r\n", 1)
        if not head.startswith(b"HTTP/1.1 200"): sys.exit("%s: %r" % (path, head[:80]))
        n = [int(l.split(b":")[1]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")][0]
        while len(body) < n: body += self.s.recv(1 << 20)
        return body.decode()

def ran(pid): # ns of CPU, all burrow's threads together
    d = "/proc/%d/task" % pid
    total = 0
    for t in os.listdir(d):
        try: total += int(open("%s/%s/schedstat" % (d, t)).read().split()[0])
        except FileNotFoundError: pass
    return total

def timed(port, pid, rounds, each):
    # NAME, N, the request's fields for n, its path for n (and a number)
    a = lambda n: "a:\r\n" * n
    cases = [
        ("request", 900, a, lambda n, i: "/plain/0/%d" % i),
        ("request-connection", 900, lambda n: "Connection: " + "b," * n + "\r\n" + "a:\r\n" * (n // 2), lambda n, i: "/plain/0/%d" % i),
        ("request-vary", 900, a, lambda n, i: "/vary/%d/%d" % (n, i)),
        ("response", 3500, lambda n: "", lambda n, i: "/many/%d/%d" % (n, i)),
        ("response-connection", 3500, lambda n: "", lambda n, i: "/conn/%d/%d" % (n, i)),
        ("response-304", 3500, lambda n: "", lambda n, i: "/many/%d/x/stale" % n),
    ]
    c = Client(port); serial = int(time.time() * 1000)
    c.get("/plain/0/first")
    for name, small, fields, path in cases:
        cost = []
        for n in (small, 4 * small):
            f = fields(n); best = None
            c.get(path(n, 0), f)
            # The least of a few: what else ran meanwhile only adds.
            for _ in range(rounds):
                before = ran(pid)
                for _ in range(each): serial += 1; c.get(path(n, serial), f)
                took = ran(pid) - before
                best = took if best is None else min(best, took)
            cost.append(best / each / 1e6)
        print("%s %.1f %.3f %.3f" % (name, cost[1] / cost[0], cost[0], cost[1]), flush=True)

def vary(port):
    c = Client(port)
    print(" ".join("%d:%s" % (n, "stored" if c.get("/vary/%d/v" % n) == c.get("/vary/%d/v" % n) else "not") for n in (32, 33)))

{"origin": lambda: origin(int(sys.argv[2])), "vary": lambda: vary(int(sys.argv[2])), "time": lambda: timed(*map(int, sys.argv[2:6]))}[sys.argv[1]]()
PY
python3 -I many.py origin $oport &
opid=$!

cat > remap.zon <<ZON
.{
    .retry_num = 0,
    .timeout_ms = 60000,
    .header_timeout_ms = 60000,
    .retry_codes = .{},
    .range_miss = .full,
    .parent_selection = .consistent_hash,
    .rules = .{
        .{ .name = "w", .from = "http://w.test", .to = .{.{ .url = "https://127.0.0.1:$oport", .protocol = .http1 }} },
    },
}
ZON
cat > burrow.zon <<ZON
.{ .port = $port, .management_port = 0, .remap_rules_file = "remap.zon", .parent_ca_file = "cert.pem" }
ZON
up() { # PORT: until it takes connections
  python3 -I - "$1" <<'PY'
import socket, sys, time
for _ in range(100):
    try: socket.create_connection(("127.0.0.1", int(sys.argv[1]))).close(); sys.exit(0)
    except OSError: time.sleep(0.1)
sys.exit(1)
PY
}
start() { # [VAR=VALUE...]: with those in its environment
  env "$@" "$burrow" -cfg burrow.zon >> burrow.log 2>&1 &
  bpid=$!
  if ! up $port; then problem "burrow did not start"; cat burrow.log; exit 1; fi
}
stop() { kill "$bpid" 2>/dev/null; wait "$bpid" 2>/dev/null || true; bpid=; }

up $oport || { problem "the parent did not start"; exit 1; }
start
python3 -I many.py time $port $bpid 5 4 > times || problem "a request failed"
while read -r name ratio small large; do
  if awk "BEGIN { exit !($ratio < 8) }"; then ok "$name: 4 times the fields, $ratio times the CPU ($small ms, $large ms)"
  else problem "$name: 4 times the fields, $ratio times the CPU ($small ms, $large ms)"; fi
done < times
expect "each of the six was timed" "$(wc -l < times | tr -d ' ')" 6
expect "a Vary of 32 fields is stored, of 33 not" "$(python3 -I many.py vary $port)" "32:stored 33:not"
stop
start BURROW_TEST_PAIRWISE=1
python3 -I many.py time $port $bpid 2 1 > times || problem "control: a request failed"
while read -r name ratio small large; do
  # No Connection, and nothing to compare with it: the same either way.
  case $name in request | response) continue ;; esac
  if awk "BEGIN { exit !(8 < $ratio) }"; then ok "control: $name: $ratio times the CPU ($small ms, $large ms)"
  else problem "control: $name: only $ratio times the CPU ($small ms, $large ms)"; fi
done < times
expect "control: a Vary of 33 is stored too" "$(python3 -I many.py vary $port)" "32:stored 33:stored"
stop

if grep -E 'panic|reached unreachable|Segmentation' burrow.log; then problem "burrow's log has a crash"; fi
if [ $problems -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all checks passed"
