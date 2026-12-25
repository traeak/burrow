#!/bin/sh
# End-to-end check of active health checks (health_check,
# docs/connections.md): a parent that fails them is marked down before any
# request finds out, and is up again with no request trying it, one of a
# backup group too; one that says 503 to them is left alone, whatever it
# answers requests; what requests find still counts beside them; a reload
# takes them up. Controls: a burrow with the same rules and no
# health_check, and one that marks parents down by requests alone.
#
# usage: tools/check-health.sh   (after zig build; needs python3 and curl.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=19021 # and the three others' after it
aport=19025
bport=19026
pids=
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

rules() { # FILE HEALTH_CHECK
  cat > "$1" <<EOF
.{ .retry_num = 0, .timeout_ms = 3000, .retry_codes = .{}, .parent_selection = .round_robin, $2
   .rules = .{
     .{ .name = "turn", .from = "http://turn.test", .to = .{ .{ .url = "http://127.0.0.1:$aport/base" }, .{ .url = "http://127.0.0.1:$bport/base" } } },
     .{ .name = "backup", .from = "http://backup.test", .retry_num = 1, .groups = .{ .{ .to = .{.{ .url = "http://127.0.0.1:$bport" }} }, .{ .to = .{.{ .url = "http://127.0.0.1:$aport" }} } } },
     .{ .name = "bare", .from = "http://bare.test", $3 .to = .{ .{ .url = "http://127.0.0.1:$aport" }, .{ .url = "http://127.0.0.1:$bport" } } },
   } }
EOF
}
hc='.health_check = .{ .path = "/up?by=burrow", .interval_ms = 200, .timeout_ms = 400, .failures = 2, .passes = 2 },'
none='.health_check = .{ .path = "" },'
rules "$tmp/checked.zon" "$hc" "$none"
rules "$tmp/unchecked.zon" "" ""
cp "$tmp/checked.zon" "$tmp/reloaded.zon"

config() { # NAME PORT FAILURES RULES
  cat > "$tmp/burrow-$1.zon" <<EOF
.{ .port = $2, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .parent_down_failures = $3, .parent_down_ms = 1500, .remap_rules_file = "$tmp/$4.zon" }
EOF
}
start() { # NAME PORT FAILURES RULES
  config "$@"
  "$burrow" -cfg "$tmp/burrow-$1.zon" > "$tmp/$1.log" 2>&1 &
  pid=$!
  pids="$pids $pid"
  n=0
  until curl -s -o /dev/null "http://127.0.0.1:$2/_stats"; do
    n=$((n + 1))
    [ $n -lt 100 ] || { cat "$tmp/$1.log"; echo "FAIL: burrow did not start"; exit 1; }
    sleep 0.1
  done
}

cat > "$tmp/check.py" <<'PY'
import http.client, http.server, json, os, shutil, signal, sys, threading, time
port, aport, bport, pid = map(int, sys.argv[1:5])
tmp = sys.argv[5]
ON, OFF, BOTH, PASSIVE = range(port, port + 4)
problems = 0
def expect(name, good, got=""):
    global problems
    if good: print("ok: " + name)
    else:
        problems += 1
        print("PROBLEM: %s: %s" % (name, got))
def until(what, seconds=20):
    """Whether `what` comes true, long as a slow machine may take."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if what(): return True
        time.sleep(0.02)
    return False

class Origin:
    """A parent: its name to requests; to health checks its `health` status,
    or no answer at all for None. `broken`: it drops requests."""
    def __init__(self, name, port):
        origin = self
        self.asked, self.checks, self.health, self.broken = 0, [], 200, False
        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True
            wbufsize = -1
            def log_message(self, *a): pass
            def do_GET(self):
                status = 200
                if self.path.startswith("/up"):
                    origin.checks.append((self.path, self.headers.get("User-Agent"), time.monotonic()))
                    status = origin.health
                    if status is None:
                        time.sleep(1)
                        self.close_connection = True
                        return
                else:
                    origin.asked += 1
                    if origin.broken:
                        self.close_connection = True
                        return
                self.send_response(status)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(name)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(name.encode())
                self.close_connection = True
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
def ask(p, host):
    global n
    n += 1
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=20)
    c.request("GET", "/%d" % n, headers={"Host": host + ".test"})
    r = c.getresponse()
    out = r.status, r.read().decode()
    c.close()
    return out
def parent(p, rule, which):
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=20)
    c.request("GET", "/_stats")
    ps = json.loads(c.getresponse().read())["parents"]
    c.close()
    return [x for x in ps if x["rule"] == rule and ":%d" % which in x["url"]][0]
def down(p, which=aport, rule="turn"): return parent(p, rule, which)["down"]

a, b = Origin("a", aport), Origin("b", bport)
expect("both are checked", until(lambda: 3 < len(a.checks) and 3 < len(b.checks)), (a.checks, b.checks))
# burrow started before them.
until(lambda: not any(down(p, q) for p in (ON, BOTH) for q in (aport, bport)))
expect("at the root, by path and query, and by name", all(c[:2] == ("/up?by=burrow", "burrow-health-check") for c in a.checks), a.checks[:3])
x = parent(ON, "turn", aport)
expect("and are up, with no request made", not x["down"] and a.asked == 0 and x["attempts"] == 0 and 0 < x["health_checks"], x)
x = parent(OFF, "turn", aport)
expect("control: none without health_check", x["health_checks"] == 0, x)

# Dead: found before any request does.
said = len(open(tmp + "/on.log").read())
a.stop()
expect("one dies: marked down with no request made", until(lambda: down(ON)) and parent(ON, "turn", aport)["attempts"] == 0, parent(ON, "turn", aport))
got = [ask(ON, "turn") for _ in range(20)]
x = parent(ON, "turn", aport)
expect("no request goes to it, nor is any lost, without retries", got == [(200, "b")] * 20 and x["attempts"] == 0, (got, x))
got = [ask(ON, "bare") for _ in range(20)]
expect("nor by a rule with no health_check of its own", got == [(200, "b")] * 20 and down(ON, rule="bare"), got)
got = [ask(OFF, "turn")[0] for _ in range(20)]
expect("control: without health_check half of them get 502", got.count(502) == 10, got)

# Marked down by requests too, its time up: checks try it, not requests.
until(lambda: down(BOTH))
before = parent(BOTH, "turn", aport)["attempts"]
[ask(PASSIVE, "turn") for _ in range(8)]
passive = parent(PASSIVE, "turn", aport)
time.sleep(1.7)
got = [ask(BOTH, "turn") for _ in range(10)]
expect("with parent_down_failures too: no request tries it", got == [(200, "b")] * 10 and parent(BOTH, "turn", aport)["attempts"] == before, got)
[ask(PASSIVE, "turn") for _ in range(10)]
x = parent(PASSIVE, "turn", aport)
expect("control: without health_check one does, its time up", passive["down"] and passive["attempts"] < x["attempts"], (passive, x))

# Back, as the backup, which no request comes to.
a = Origin("a", aport)
expect("back: up again with no request made", until(lambda: not down(ON) and not down(BOTH)) and a.asked == 0, a.asked)
got = [ask(ON, "turn")[1] for _ in range(20)]
expect("and has its share", got.count("a") == 10, got)
time.sleep(1.7)
got = [ask(PASSIVE, "backup") for _ in range(10)]
expect("control: without health_check a backup stays down", got == [(200, "b")] * 10 and down(PASSIVE, rule="backup"), got)
text = open(tmp + "/on.log").read()[said:]
name = "parent http://127.0.0.1:%d is " % aport
expect("the log says when it went and when it came back, once each", text.count(name + "down: 2 health check(s) in a row failed, the last ConnectFailed") == 1 and text.count(name + "up again") == 1, text[-3000:])

# It says it is not well, though it answers requests.
a.health = 503
expect("503 to the checks: down", until(lambda: down(ON)))
asked = a.asked
got = [ask(ON, "turn") for _ in range(10)]
expect("no request goes to it, though it would answer", got == [(200, "b")] * 10 and a.asked == asked, got)
got = [ask(OFF, "turn")[1] for _ in range(10)]
expect("control: without health_check it has its share", got.count("a") == 5, got)
b.stop()
expect("the other down as well", until(lambda: down(ON, bport)))
got = [ask(ON, "turn") for _ in range(6)]
expect("all down: asked all the same", (200, "a") in got, got)
expect("and that does not bring it up", down(ON))
expect("control: without health_check it is as up as ever", not down(OFF))
b = Origin("b", bport)
a.health = 200
expect("200 to them: up", until(lambda: not down(ON) and not down(ON, bport)))

# Accepts, and never answers: the others are checked as before.
a.health = None
expect("no answer in time: down", until(lambda: down(ON)))
seen = len(b.checks)
time.sleep(2)
expect("and the other is still checked in time", 5 < len(b.checks) - seen and not down(ON, bport), len(b.checks) - seen)
expect("control: without health_check nothing is known of it", not down(OFF))
a.health = 200
until(lambda: not any(down(p, q) for p in (ON, BOTH) for q in (aport, bport)))

# Fine by the checks, not by the requests it gets.
got = [ask(BOTH, "turn")[1] for _ in range(4)]
a.broken = True
since = time.monotonic()
got = [ask(BOTH, "turn")[0] for _ in range(6)]
x = parent(BOTH, "turn", aport)
expect("requests alone fail: they mark it down, though checks pass", x["down"] and got.count(502) == 3, (got, x))
expect("they bring it back once its time is up", until(lambda: not down(BOTH)) and 1.4 < time.monotonic() - since, time.monotonic() - since)
got = [ask(BOTH, "turn")[0] for _ in range(6)]
expect("the next that fails is enough then", down(BOTH) and got.count(502) == 1, got)
a.broken = False
until(lambda: not down(BOTH))
[ask(BOTH, "turn") for _ in range(2)]
a.broken = True
got = [ask(BOTH, "turn")[0] for _ in range(4)]
expect("but not once it has answered one", got.count(502) == 2 and not down(BOTH), got)
a.broken = False

# Reloads: checks taken away, and given.
a.health = 503
expect("before the reload: down", until(lambda: down(ON)))
def reload(rules):
    shutil.copy(tmp + "/" + rules + ".zon", tmp + "/reloaded.zon")
    os.kill(pid, signal.SIGHUP)
reload("unchecked")
expect("reloaded without health_check: as requests find it", until(lambda: not down(ON)))
seen = parent(ON, "turn", aport)["health_checks"]
time.sleep(1)
expect("and checked no more", parent(ON, "turn", aport)["health_checks"] - seen <= 1, parent(ON, "turn", aport))
reload("checked")
expect("reloaded with it: checked again", until(lambda: down(ON)))
a.health = 200
expect("and up", until(lambda: not down(ON)))

if problems: sys.exit("check-health: %d problem(s)" % problems)
PY

start on $port 0 reloaded
onpid=$pid
start off $((port + 1)) 0 unchecked
start both $((port + 2)) 3 checked
start passive $((port + 3)) 3 unchecked
python3 -I "$tmp/check.py" $port $aport $bport $onpid "$tmp"

# Two rules can't want a parent checked in two ways.
rules "$tmp/two.zon" "$hc" '.health_check = .{ .path = "/other" },'
config two $port 0 two
if "$burrow" -check -cfg "$tmp/burrow-two.zon" > "$tmp/two.log" 2>&1 || ! grep -q "different health_checks for parent http://127.0.0.1:$aport" "$tmp/two.log"; then
  cat "$tmp/two.log"
  echo "FAIL: two different health_checks for one parent"
  exit 1
fi
config one $port 0 checked
"$burrow" -check -cfg "$tmp/burrow-one.zon" > "$tmp/one.log" 2>&1 || { cat "$tmp/one.log"; echo "FAIL: control: the rules used above"; exit 1; }
echo "ok: two different health_checks for one parent are refused"
echo "check-health: all passed"
