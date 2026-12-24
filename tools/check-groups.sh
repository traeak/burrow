#!/bin/sh
# End-to-end check of a rule's groups of parents (`groups`,
# docs/connections.md): while the first group answers no other is asked, a
# retry uses the group up (`.same`) or goes to the next (`.next`), each group
# takes its own turns, a group that is all down is passed over and asked again
# once it is back, and with all of them gone each parent is asked once.
# Controls: the same parents as one list, each `retry_group` for the other,
# and burrow with parent_down_failures off.
#
# usage: tools/check-groups.sh   (after zig build; needs python3 and curl.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=19011 # with parents marked down, and the one without after it
first=19013 # the five parents: two, two and one
pids=
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

url() { echo ".{ .url = \"http://127.0.0.1:$((first + $1))\" }"; }
g0="$(url 0), $(url 1)"
g1="$(url 2), $(url 3)"
g2="$(url 4)"
groups=".groups = .{ .{ .to = .{ $g0 } }, .{ .parent_selection = .round_robin, .to = .{ $g1 } }, .{ .to = .{ $g2 } } }"
rules() { # RETRIES-OF-once
  cat <<EOF
.{ .retry_num = 4, .timeout_ms = 1000, .retry_codes = .{503}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .name = "same", .from = "http://same.test", $groups },
     .{ .name = "next", .from = "http://next.test", .retry_group = .next, .retry_num = 2, $groups },
     .{ .name = "turns", .from = "http://turns.test", .retry_group = .next, .retry_num = 2, .parent_selection = .round_robin, $groups },
     .{ .name = "once", .from = "http://once.test", .retry_num = $1, $groups },
     .{ .name = "list", .from = "http://list.test", .to = .{ $g0, $g1, $g2 } },
   } }
EOF
}
config() { # NAME PORT FAILURES RETRIES-OF-once
  rules "$4" > "$tmp/$1-remap.zon"
  cat > "$tmp/$1.zon" <<EOF
.{ .port = $2, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .parent_down_failures = $3, .parent_down_ms = 4000, .remap_rules_file = "$tmp/$1-remap.zon" }
EOF
}
start() { # NAME PORT
  "$burrow" -cfg "$tmp/$1.zon" > "$tmp/$1.log" 2>&1 &
  pids="$pids $!"
  n=0
  until curl -s -o /dev/null "http://127.0.0.1:$2/_stats"; do
    n=$((n + 1))
    [ $n -lt 100 ] || { cat "$tmp/$1.log"; echo "FAIL: burrow did not start"; exit 1; }
    sleep 0.1
  done
}

# With no parent ever down, no retries would never lead past a group.
config never $port 0 0
if "$burrow" -check -cfg "$tmp/never.zon" > "$tmp/never.log" 2>&1; then
  echo "FAIL: a group that is never asked was accepted"
  exit 1
fi
grep -q "rule once: its last group is never asked" "$tmp/never.log" || { cat "$tmp/never.log"; echo "FAIL: not said why"; exit 1; }
echo "ok: a group that is never asked is refused"

config on $port 3 0
config off $((port + 1)) 0 4
start on $port
start off $((port + 1))

cat > "$tmp/check.py" <<'PY'
import collections, http.client, http.server, json, sys, threading, time
port, first = map(int, sys.argv[1:3])
ON, OFF = port, port + 1
problems = 0
def expect(name, good, got=""):
    global problems
    if good: print("ok: " + name)
    else:
        problems += 1
        print("PROBLEM: %s: %s" % (name, got))

NAMES = ["a0", "a1", "b0", "b1", "c0"]
class Origin:
    """A parent: answers with its name."""
    def __init__(self, i, status=200):
        name = NAMES[i]
        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass
            def do_GET(self):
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
        self.s = S(("127.0.0.1", first + i), H)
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
def tally(p, host, count=40):
    """Who answered, and how often; a status in place of a name if not 200."""
    return collections.Counter(body if status == 200 else status for status, body in (ask(p, host) for _ in range(count)))
def stats(p, rule):
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=20)
    c.request("GET", "/_stats")
    ps = [x for x in json.loads(c.getresponse().read())["parents"] if x["rule"] == rule]
    c.close()
    return ps
def attempts(p, rule): return [x["attempts"] for x in stats(p, rule)]
def since(p, rule, before): return [x - y for x, y in zip(attempts(p, rule), before)]
def mark(*which):
    """Has these marked down."""
    for _ in range(60):
        if all(stats(ON, "same")[i]["down"] for i in which): return
        for host in "same", "next", "turns", "list": ask(ON, host)
    sys.exit("FAIL: never marked down: %s" % (stats(ON, "same"),))

o = [Origin(i) for i in range(5)]
groups = [x["group"] for x in stats(ON, "same")]
expect("the stats say which group", groups == [0, 0, 1, 1, 2] and {x["group"] for x in stats(ON, "list")} == {0}, groups)
for p, what in (ON, "on"), (OFF, "off"):
    for host in "same", "next", "turns", "once":
        got = tally(p, host)
        expect("all up, %s, %s: the first group has every request, both its parents" % (what, host), set(got) == {"a0", "a1"}, got)
got = tally(OFF, "list")
expect("control: in one list, the others have some", set(got) - {"a0", "a1"} != set(), got)

# One of the first group gone.
o[0].stop()
got = tally(OFF, "same")
expect("one gone, .same: the other of its group answers for it", got == {"a1": 40}, got)
got = tally(OFF, "next")
expect("one gone, .next: the next group does", 0 < got["a1"] and 0 < got["b0"] + got["b1"] and got["a1"] + got["b0"] + got["b1"] == 40, got)
got = tally(OFF, "turns")
expect("one gone, .next: the next group's turns are its own", got == {"a1": 20, "b0": 10, "b1": 10}, got)
mark(0)
for host in "same", "next", "turns", "once":
    before = attempts(ON, host)
    got = tally(ON, host)
    spent = since(ON, host, before)
    # On a slow machine its time may be up meanwhile: one tries it.
    expect("one down, %s: its group has every request, at once" % host, got["a1"] == 40 - got["b0"] - got["b1"] and got["b0"] + got["b1"] <= 1 and spent[0] <= 1, (got, spent))

# Both of it.
o[1].stop()
before = attempts(OFF, "same")
got = tally(OFF, "same")
spent = since(OFF, "same", before)
expect("a group gone, off: each request asks both, then the next group", got == {"b0": 20, "b1": 20} and spent == [40, 40, 20, 20, 0], (got, spent))
mark(0, 1)
for host in "same", "next", "turns", "once":
    before = attempts(ON, host)
    got = tally(ON, host)
    spent = since(ON, host, before)
    # One a parent may have been let through to try it, its time being up.
    expect("a group down, %s: passed over" % host, set(got) == {"b0", "b1"} and sum(spent[:2]) <= 2 and spent[4] == 0, (got, spent))

# Two groups.
o[2].stop()
o[3].stop()
got = tally(OFF, "same"), tally(OFF, "next")
expect("two groups gone, off: the last answers", got == ({"c0": 40}, {"c0": 40}), got)
mark(0, 1, 2, 3)
got = tally(ON, "once")
expect("two groups down, without retries: the last answers", got == {"c0": 40}, got)

# All gone: each asked once, group by group.
o[4].stop()
before = attempts(OFF, "same"), attempts(OFF, "next")
got = ask(OFF, "same")[0], ask(OFF, "next")[0]
spent = since(OFF, "same", before[0]), since(OFF, "next", before[1])
expect("all gone: 502, each parent asked once", got[0] == 502 and spent[0] == [1] * 5, (got, spent))
expect("all gone, .next, two retries: one of each group", got[1] == 502 and [sum(spent[1][:2]), sum(spent[1][2:4]), spent[1][4]] == [1, 1, 1], (got, spent))

# Back: the last group's first, then the first group's once tried again.
o[4] = Origin(4)
expect("the last is back: answers", ask(ON, "same") == (200, "c0"))
o[0], o[1] = Origin(0), Origin(1)
time.sleep(4.2)
tally(ON, "same")
got = tally(ON, "same")
expect("the first group is back: has every request again", set(got) == {"a0", "a1"}, got)

# A retry code goes on as a failure does.
o[0].stop(); o[1].stop()
o[0], o[1], o[2], o[3] = Origin(0, 503), Origin(1, 503), Origin(2), Origin(3)
before = attempts(OFF, "same"), attempts(OFF, "next")
got = tally(OFF, "same"), tally(OFF, "next")
spent = since(OFF, "same", before[0]), since(OFF, "next", before[1])
expect("a retry code, .same: both of the group, then the next", got[0] == {"b0": 20, "b1": 20} and spent[0] == [40, 40, 20, 20, 0], (got, spent))
expect("a retry code, .next: one of the group, then the next", got[1] == {"b0": 20, "b1": 20} and sum(spent[1][:2]) == 40, (got, spent))

if problems: sys.exit("check-groups: %d problem(s)" % problems)
print("check-groups: all passed")
PY
python3 -I "$tmp/check.py" $port $first
