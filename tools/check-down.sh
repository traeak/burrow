#!/bin/sh
# End-to-end check that burrow remembers a dead parent
# (parent_down_failures, docs/connections.md): after three failures in a
# row it is asked no more, one request tries it when its time is up, it is
# back in its place once it answers, every rule that names it knows, and
# with all of them down they are asked all the same. A 503 counts only for
# a rule with it in its down_codes. Controls: with the
# setting off every request asks it; BURROW_TEST_DOWN_ALL_TRY lets every
# request try it; BURROW_TEST_DOWN_NO_LAST_RESORT asks none that is down.
#
# usage: tools/check-down.sh   (after zig build; needs python3 and curl.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18995 # and the three controls' after it
aport=19001 # the parent that dies
bport=19002 # the one that does not
pids=
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

to="$(printf '.{ .url = "http://127.0.0.1:%s" }, .{ .url = "http://127.0.0.1:%s" }' $aport $bport)"
rule() { # HOST SELECTION RETRIES CODES
  echo ".{ .name = \"$1\", .from = \"http://$1.test\", .parent_selection = .$2, .retry_num = $3, .retry_codes = .{$4}, .to = .{ $to } },"
}
cat > "$tmp/remap.zon" <<EOF
.{ .retry_num = 1, .timeout_ms = 1000, .retry_codes = .{}, .parent_selection = .round_robin,
   .rules = .{
     $(rule hash consistent_hash 1 "")
     $(rule hrw rendezvous 1 "")
     $(rule turn round_robin 1 "")
     $(rule once consistent_hash 0 "")
     .{ .name = "codes", .from = "http://codes.test", .down_codes = .{503}, .to = .{ $to } },
     .{ .name = "codes0", .from = "http://codes0.test", .parent_selection = .consistent_hash, .retry_num = 0, .down_codes = .{503}, .to = .{ $to } },
     .{ .name = "other", .from = "http://other.test", .retry_num = 0, .to = .{.{ .url = "http://127.0.0.1:$aport/other" }} },
   } }
EOF
start() { # NAME PORT FAILURES
  cat > "$tmp/$1.zon" <<EOF
.{ .port = $2, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .parent_down_failures = $3, .parent_down_ms = 4000, .remap_rules_file = "$tmp/remap.zon" }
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
start on $port 3
start off $((port + 1)) 0
BURROW_TEST_DOWN_ALL_TRY=1
export BURROW_TEST_DOWN_ALL_TRY
start all_try $((port + 2)) 3
unset BURROW_TEST_DOWN_ALL_TRY
BURROW_TEST_DOWN_NO_LAST_RESORT=1
export BURROW_TEST_DOWN_NO_LAST_RESORT
start no_resort $((port + 3)) 3
unset BURROW_TEST_DOWN_NO_LAST_RESORT

cat > "$tmp/check.py" <<'PY'
import http.client, http.server, json, socket, sys, threading, time
port, aport, bport = map(int, sys.argv[1:4])
log = sys.argv[4]
ON, OFF, ALL_TRY, NO_RESORT = range(port, port + 4)
problems = 0
def expect(name, good, got=""):
    global problems
    if good: print("ok: " + name)
    else:
        problems += 1
        print("PROBLEM: %s: %s" % (name, got))

class Origin:
    """A parent on a port: answers with its name, or, silent, only accepts."""
    def __init__(self, name, port, silent=False, status=200):
        origin = self
        self.asked = 0
        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass
            def answer(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                origin.asked += 1
                if silent:
                    time.sleep(1.5)
                    self.close_connection = True
                    return
                self.send_response(status)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(name)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(name.encode())
                self.close_connection = True
            do_GET = do_POST = answer
        class S(http.server.ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 128
            def handle_error(self, *a): pass
        self.s = S(("127.0.0.1", port), H)
        threading.Thread(target=self.s.serve_forever, args=(0.02,), daemon=True).start()
    def stop(self):
        self.s.shutdown()
        self.s.server_close()

n = 0
def ask(p, host, method="GET", body=None):
    global n
    n += 1
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=20)
    c.request(method, "/%d" % n, body=body, headers={"Host": host + ".test"})
    r = c.getresponse()
    out = r.status, r.read().decode()
    c.close()
    return out
def parent(p, rule, i=0):
    """The stats of a rule's i-th parent: 0 the one that dies."""
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=20)
    c.request("GET", "/_stats")
    ps = [x for x in json.loads(c.getresponse().read())["parents"] if x["rule"] == rule]
    c.close()
    return ps[i]
def attempts(p, rule, i=0): return parent(p, rule, i)["attempts"]
def at_once(p, host, count):
    out = []
    ts = [threading.Thread(target=lambda: out.append(ask(p, host))) for _ in range(count)]
    for t in ts: t.start()
    for t in ts: t.join()
    return out
def mark(p):
    """Has the dead one marked down, if it is not."""
    for _ in range(40):
        if parent(p, "hash")["down"]: return
        ask(p, "turn")
    sys.exit("FAIL: never marked down")

b = Origin("b", bport)
a = Origin("a", aport)
got = [ask(ON, "turn")[1] for _ in range(6)]
expect("both up: in turn", sorted(got) == list("aaabbb"), got)
x = parent(ON, "turn")
expect("both up: none down", not x["down"] and x["marked_down"] == 0, x)

# Dead: nothing listens there.
a.stop()
before = attempts(ON, "turn"), attempts(OFF, "turn")
got = [ask(ON, "turn") for _ in range(30)]
expect("one dead: every request answered by the other", got == [(200, "b")] * 30, got)
x = parent(ON, "turn")
expect("one dead: asked three times, then no more", x["down"] and x["marked_down"] == 1 and x["attempts"] - before[0] == 3, x)
[ask(OFF, "turn") for _ in range(30)]
x = parent(OFF, "turn")
expect("control: with the setting off, asked for half of them", not x["down"] and x["attempts"] - before[1] == 15, x)

# What one rule learned, the others know, whatever way they choose.
mark(ON)
for rule in "hash", "hrw", "once":
    before = attempts(ON, rule)
    got = [ask(ON, rule) for _ in range(15)]
    x = parent(ON, rule)
    expect("%s: knows it is down, never asks it" % rule, got == [(200, "b")] * 15 and x["down"] and x["attempts"] == before, (got, x))
before = attempts(OFF, "once")
got = [ask(OFF, "once")[0] for _ in range(40)]
expect("control: without retries and the setting off, some get 502", 502 in got and 200 in got, got)

# Its time is up: one of many at once tries it, and that one's client
# does not pay for it, though its rule has no retries.
time.sleep(4.2)
before = attempts(ON, "once")
got = at_once(ON, "once", 40)
tried = attempts(ON, "once") - before
expect("its time up, 40 at once: one tries it", tried == 1, tried)
expect("and all 40 are answered", got == [(200, "b")] * 40, got)

# One that can't be sent again leaves the trying to others, for as long
# again.
time.sleep(4.2)
before = attempts(ON, "once")
got = [ask(ON, "once", "POST", b"x") for _ in range(10)]
expect("its time up: a POST does not try it", got == [(200, "b")] * 10 and attempts(ON, "once") == before, got)
time.sleep(4.2)
got = [ask(ON, "once", "POST", b"x") for _ in range(10)]
expect("until no other has for as long again: one does", got == [(200, "b")] * 10 and attempts(ON, "once") == before + 1, got)

# With no other parent to go on to, the trying is the one request.
time.sleep(4.2)
before = attempts(ON, "other")
got = ask(ON, "other")
expect("its time up, the only parent: asked once", got[0] == 502 and attempts(ON, "other") == before + 1, (got, attempts(ON, "other") - before))

mark(ALL_TRY)
time.sleep(4.2)
before = attempts(ALL_TRY, "once")
at_once(ALL_TRY, "once", 40)
tried = attempts(ALL_TRY, "once") - before
expect("control: with every request let through, many try it", 10 < tried, tried)

# Back: found by the next that may try it, and in its place again.
a = Origin("a", aport)
got = [ask(ON, "once")[1] for _ in range(40)]
x = parent(ON, "once")
expect("back: up again, and has its share", not x["down"] and 5 < got.count("a") < 35, (got, x))
x = parent(ON, "other")
expect("back: for every rule", not x["down"] and ask(ON, "other") == (200, "a"), x)
text = open(log).read()
name = "parent http://127.0.0.1:%d is " % aport
expect("the log says when it went and when it came back, once each", text.count(name + "down") == 1 and text.count(name + "up again") == 1, text[-3000:])

# An answer is an answer, whatever its status (retry_codes are for that).
a.stop()
a = Origin("a", aport, status=503)
[ask(ON, "turn") for _ in range(12)]
expect("503s do not mark it down", not parent(ON, "turn")["down"])

# Unless the rule says so (down_codes): each goes on to the other parent.
before = attempts(ON, "codes"), attempts(OFF, "codes")
got = [ask(ON, "codes") for _ in range(12)]
x = parent(ON, "codes")
expect("down_codes: three 503s mark it down, and no client sees one", got == [(200, "b")] * 12 and x["down"] and x["attempts"] - before[0] == 3, (got, x))
got = [ask(OFF, "codes") for _ in range(12)]
x = parent(OFF, "codes")
expect("control: with the setting off they are retried, and it is asked on", got == [(200, "b")] * 12 and not x["down"] and x["attempts"] - before[1] == 6, (got, x))
got = [ask(OFF, "codes0")[0] for _ in range(40)]
expect("control: without retries, some get the 503", 503 in got and 200 in got, got)
time.sleep(4.2)
before = attempts(ON, "codes0")
got = at_once(ON, "codes0", 40)
tried = attempts(ON, "codes0") - before
expect("its time up, still 503: one tries it, all 40 are answered by the other", tried == 1 and got == [(200, "b")] * 40 and parent(ON, "codes0")["down"], (got, tried))
a.stop()
a = Origin("a", aport)
time.sleep(4.2)
[ask(ON, "codes") for _ in range(4)]
expect("down_codes: up again once it answers otherwise", not parent(ON, "codes")["down"])
a.stop()
a = Origin("a", aport, status=503)
got = [ask(ON, "codes", "POST", b"x")[0] for _ in range(12)]
expect("a POST's 503 counts, and it is not sent again", got.count(503) == 3 and got.count(200) == 9 and parent(ON, "codes")["down"], got)
text = open(log).read()
expect("the log says which status", "failures in a row, the last status 503" in text, text[-2000:])
a.stop()
a = Origin("a", aport)
time.sleep(4.2)
[ask(ON, "codes") for _ in range(4)]
expect("and up again", not parent(ON, "codes")["down"])
a.stop()

# Accepts, but never answers.
a = Origin("a", aport, silent=True)
[ask(ON, "turn") for _ in range(8)]
asked = a.asked
got = [ask(ON, "turn") for _ in range(6)]
expect("one that never answers is down too", parent(ON, "turn")["down"] and got == [(200, "b")] * 6 and a.asked - asked <= 1, (got, a.asked - asked))
a.stop()

# All down: asked all the same.
b.stop()
def all_down(p):
    for _ in range(40):
        ask(p, "turn")
        if parent(p, "turn")["down"] and parent(p, "turn", 1)["down"]: return
    sys.exit("FAIL: not both marked down")
all_down(ON)
all_down(NO_RESORT)
before = attempts(ON, "turn") + attempts(ON, "turn", 1)
got = ask(ON, "turn")
expect("all down: each is asked all the same, then 502", got[0] == 502 and attempts(ON, "turn") + attempts(ON, "turn", 1) - before == 2, got)
b = Origin("b", bport)
all_status = ask(ON, "turn")
expect("all down, one back before its time: found at once", all_status == (200, "b") and not parent(ON, "turn", 1)["down"], all_status)
got = ask(NO_RESORT, "turn")
expect("control: with those that are down never asked, 502", got[0] == 502, got)

if problems: sys.exit("check-down: %d problem(s)" % problems)
print("check-down: all passed")
PY
python3 -I "$tmp/check.py" $port $aport $bport "$tmp/on.log"
