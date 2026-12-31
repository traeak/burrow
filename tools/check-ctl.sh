#!/bin/sh
# End-to-end check of burrow -ctl (src/ctl.zig, docs/management.md): each
# command against a burrow that serves, with what it says held to what
# burrow does: status and its rates, across a restart too; parents, one of
# them down; stats; reload, of good files and bad; leave, which ends
# clients' connections and is written to the config file once; blocks and
# unblock. The port comes from the config (ZON or JSON) or the command.
# What fails says why, on stderr, with status 1. The controls: each state
# is looked at before the command that changes it (no parent down, a rule
# not served, connections kept, an address blocked), and what a command
# must not touch, after it.
#
# usage: tools/check-ctl.sh   (after zig build; needs python3 and curl.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=19060
mport=19061
oport=19062
dport=19063 # nothing listens here
problems=0
bpid=
opid=
wpid=
cleanup() {
  for p in $bpid $opid $wpid; do kill "$p" 2>/dev/null || true; done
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
contains() { # NAME TEXT PART
  case $2 in *"$3"*) ok "$1" ;; *) problem "$1: '$3' not in: $2" ;; esac
}
lacks() { # NAME TEXT PART
  case $2 in *"$3"*) problem "$1: '$3' in: $2" ;; *) ok "$1" ;; esac
}
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }
ctl() { # ARGS: stdout and stderr, then the exit status
  s=0
  "$burrow" -ctl -port $mport "$@" 2>&1 || s=$?
  echo "exit $s"
}
get() { # HOST [ADDRESS]: the status
  curl -s -o /dev/null -m 5 -w '%{http_code}' --interface "${2:-127.0.0.1}" -H "Host: $1.test" "http://127.0.0.1:$port/obj/10/x" || true
}
until_true() { # WHAT, a command: 10 s at most
  for _ in $(seq 100); do
    if eval "$1"; then return 0; fi
    sleep 0.1
  done
  return 1
}

python3 -I "$here/bench-origin.py" $oport &
opid=$!

config() { # SHIELD
  cat > "$tmp/burrow.zon" <<EOF
// A comment, there until the port changes the file.
.{ .port = $port, .https_port = 0, .management_port = $mport, .remap_rules_file = "$tmp/remap.zon",
   .cache_size_bytes = 1048576, .parent_down_failures = 2, .parent_down_ms = 60000, $1 }
EOF
}
rules() { # MORE RULES
  cat > "$tmp/remap.zon" <<EOF
.{ .retry_num = 0, .timeout_ms = 2000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .name = "good", .from = "http://good.test", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
     .{ .name = "dead", .from = "http://dead.test", .to = .{.{ .url = "http://127.0.0.1:$dport" }} }, $1
   } }
EOF
}
start() {
  "$burrow" -cfg "$tmp/burrow.zon" >> "$tmp/log" 2>&1 &
  bpid=$!
  until_true "curl -s -o /dev/null http://127.0.0.1:$mport/" || { cat "$tmp/log"; echo "FAIL: burrow did not start"; exit 1; }
}
stop() {
  kill "$bpid"; wait "$bpid" 2>/dev/null || true; bpid=
}

# --- nobody there, or someone else ---
contains "no burrow: it says so, and where it looked" "$(ctl status)" "nothing answers on 127.0.0.1:$mport"
expect "with status 1" "$(ctl status | tail -1)" "exit 1"
expect "and nothing on stdout" "$("$burrow" -ctl -port $mport status 2>/dev/null || true)" ""
until_true "curl -s -o /dev/null http://127.0.0.1:$oport/count"
r=$(s=0; "$burrow" -ctl -port $oport stats 2>&1 || s=$?; echo "exit $s")
contains "another server there: refused" "$r" "not as burrow's management port does"
contains "with status 1 too" "$r" "exit 1"
contains "a wrong command: the usage" "$(ctl stauts)" "burrow -ctl [-cfg FILE | -port PORT]"

config ""
rules ""
start

# --- status and parents ---
r=$(ctl status)
contains "status answers" "$r" "burrow on 127.0.0.1:$mport, up "
contains "no requests yet: no hit ratio" "$r" "requests   0, hit ratio -, 0 waiting"
contains "control: no parent is down" "$r" "parents    2, 0 down, 0 failed attempts"
lacks "control: nor in the list" "$(ctl parents)" DOWN
for _ in 1 2 3 4; do get good > /dev/null; done
for _ in 1 2; do get dead > /dev/null; done
r=$(ctl status)
contains "requests and hits are counted" "$r" "requests   6, hit ratio 50.0%"
contains "with the 5xx" "$r" "2xx 4 5xx 2 (33.33% 5xx)"
contains "a dead parent is down" "$r" "parents    2, 1 down, 2 failed attempts"
contains "by its URL" "$r" "  down: http://127.0.0.1:$dport"
contains "the memory cache, with its limit" "$r" " of 1.0 MiB, 1 objects"
expect "status -json" "$(ctl status -json | sed '$d' | json 'd["requests"], d["parents_down"], d["leaving"]')" "(6, ['http://127.0.0.1:$dport'], False)"
r=$(ctl parents)
contains "parents: the dead one, with why" "$(echo "$r" | grep DOWN)" "connect_failed 2"
contains "and the good one" "$(echo "$r" | grep '^up')" "good  http://127.0.0.1:$oport"
expect "parents -json" "$(ctl parents -json | sed '$d' | json '[(p["rule"], p["down"]) for p in d]')" "[('good', False), ('dead', True)]"
expect "stats: the whole report" "$(ctl stats | sed '$d' | json 'd["requests"]["mem_hit"], len(d["caches"])')" "(3, 1)"

# --- the port, from the config ---
from() { "$burrow" -ctl -cfg "$1" status 2>&1 | head -1 || true; }
contains "-cfg: the port of a ZON config" "$(from "$tmp/burrow.zon")" "burrow on 127.0.0.1:$mport"
echo "{\"port\": $port, \"management_port\": $mport}" > "$tmp/burrow.json"
contains "and of a JSON one" "$(from "$tmp/burrow.json")" "burrow on 127.0.0.1:$mport"
echo ".{ .management_port = 0 }" > "$tmp/none.zon"
contains "one without: it says so" "$(from "$tmp/none.zon")" "has no management port"

# --- reload ---
expect "control: a rule not read yet" "$(get new)" 404
rules ".{ .name = \"new\", .from = \"http://new.test\", .to = .{.{ .url = \"http://127.0.0.1:$oport\" }} },"
r=$(ctl reload)
contains "reload: how many rules" "$r" "3 remap rule(s)"
contains "with status 0" "$r" "exit 0"
expect "and it is served" "$(get new)" 200
rules ".{ .name = \"broken\", .from = \"nonsense\" },"
r=$(ctl reload)
contains "of a wrong file: refused, with why" "$r" "remap.zon"
contains "with status 1" "$r" "exit 1"
expect "and the rules before stay" "$(get new)" 200
rules ""
sed 's/1048576/2097152/' "$tmp/burrow.zon" > "$tmp/bigger" && cp "$tmp/bigger" "$tmp/burrow.zon"
contains "a key that needs a restart is named" "$(ctl reload)" "in effect only after a restart: cache_size_bytes"
config ""
ctl reload > /dev/null

# --- leave ---
closes() { # whether a response ends its connection: yes or no
  if curl -s -D - -o /dev/null -H "Host: good.test" "http://127.0.0.1:$port/obj/10/x" | grep -qi '^connection: close'; then echo yes; else echo no; fi
}
cp "$tmp/burrow.zon" "$tmp/before"
expect "control: connections are kept" "$(closes)" no
contains "leave: off" "$(ctl leave)" "off: clients keep their connections"
ctl leave off > /dev/null
if cmp -s "$tmp/before" "$tmp/burrow.zon"; then ok "off when it is off writes nothing"; else problem "off when off rewrote the file"; fi
contains "leave on: said, with the file" "$(ctl leave on)" "on: clients are told to leave, each with its next response (written to $tmp/burrow.zon)"
expect "and connections end" "$(closes)" yes
contains "it is in the file" "$(cat "$tmp/burrow.zon")" ".connection_close = true"
contains "status says so" "$(ctl status)" "leaving    clients are told to leave"
expect "leave -json" "$(ctl leave -json | sed '$d' | json 'd["leaving"]')" True
sed 's/^\.{/\/\/ by hand\n.{/' "$tmp/burrow.zon" > "$tmp/by-hand" && cp "$tmp/by-hand" "$tmp/burrow.zon"
ctl leave on > /dev/null
contains "on when it is on writes nothing" "$(cat "$tmp/burrow.zon")" "// by hand"
contains "leave off" "$(ctl leave off)" "off: clients keep their connections (written to"
expect "and connections are kept" "$(closes)" no
lacks "the key is gone from the file" "$(cat "$tmp/burrow.zon")" connection_close
sed 's/^\.{/.{ .connection_close = true,/' "$tmp/burrow.zon" > "$tmp/unread" && cp "$tmp/unread" "$tmp/burrow.zon"
r=$(ctl leave on)
contains "on in a file not read since: use reload" "$r" "has not read it since: use reload"
contains "with status 1" "$r" "exit 1"
expect "for it is not so yet" "$(closes)" no
ctl reload > /dev/null
expect "after which it is" "$(closes)" yes
ctl leave off > /dev/null

# --- leave, where burrow may not write its config ---
if [ "$(id -u)" -eq 0 ]; then echo "skipped: an unwritable config (root writes anywhere)"
else
  stop
  mkdir "$tmp/ro"
  config ""
  cp "$tmp/burrow.zon" "$tmp/ro/burrow.zon"
  chmod 555 "$tmp/ro"
  "$burrow" -cfg "$tmp/ro/burrow.zon" >> "$tmp/log" 2>&1 &
  bpid=$!
  until_true "curl -s -o /dev/null http://127.0.0.1:$mport/" || true
  r=$(ctl leave on)
  contains "a config burrow can't write: said, with the file" "$r" "$tmp/ro/burrow.zon"
  contains "with status 1" "$r" "exit 1"
  echo "  ($r)"
  expect "and connections are kept" "$(closes)" no
  stop
  chmod 755 "$tmp/ro"
  start
fi

# --- blocks ---
contains "no shield: it says so" "$(ctl blocks)" "no abuse shield is configured"
cat > "$tmp/shield.zon" <<EOF
.{ .block_s = 7550, .trusted = .{"127.0.0.1"}, .rules = .{ .{ .name = "requests", .max_req_rate = 1, .req_burst = 3, .actions = .{.block} } } }
EOF
config ".abuse_shield = \"$tmp/shield.zon\","
ctl reload > /dev/null
contains "none blocked" "$(ctl blocks)" "0 blocked"
for a in 2 3 4; do for _ in $(seq 20); do get good 127.0.0.$a > /dev/null; done; done
r=$(ctl blocks)
contains "three are" "$r" "3 blocked"
contains "each with the time left" "$(echo "$r" | grep '^127.0.0.2 ')" "2h 5m"
contains "or some of them" "$(ctl blocks -limit 1)" "3 blocked, the last 1 to end:"
contains "status counts them" "$(ctl status)" "shield     3 addresses blocked"
expect "control: blocked until unblocked" "$(get good 127.0.0.2)" 000
contains "unblock one" "$(ctl unblock 127.0.0.2)" "127.0.0.2 unblocked"
expect "it is served" "$(get good 127.0.0.2)" 200
expect "control: another is not" "$(get good 127.0.0.3)" 000
contains "one that was not blocked" "$(ctl unblock 127.0.0.9)" "127.0.0.9 was not blocked"
contains "an IPv6 range is one address" "$(ctl unblock 2001:db8::/64)" "2001:db8::/64 was not blocked"
r=$(ctl unblock '127.0.0.3?x') # a query, were it not escaped
contains "what is no address is refused, whole" "$r" "not an address"
contains "with status 1" "$r" "exit 1"
contains "which unblocked no one" "$(ctl blocks)" "2 blocked"
contains "unblock -all" "$(ctl unblock -all)" "2 unblocked"
expect "all are served" "$(get good 127.0.0.3)$(get good 127.0.0.4)" 200200

# --- rates, across a restart ---
# In a file of its own, a line at a time: seconds are enough.
"$burrow" -ctl -port $mport status -every 1 > "$tmp/watch" 2>&1 &
wpid=$!
rows() { grep -cE '^ +[0-9]' "$tmp/watch" || true; }
until_true '[ 2 -le "$(rows)" ]' || true
expect "rates: 0 without requests" "$(grep -E '^ +[0-9]' "$tmp/watch" | head -1 | awk '{print $1, $2}')" "0.0 -"
for _ in $(seq 30); do get good > /dev/null; done
n=$(rows)
until_true '[ $((n + 2)) -le "$(rows)" ]' || true
total=$(awk '/^ +[0-9]/ {s += $1} END {print (20 <= s && s <= 33) ? "about 30" : s}' "$tmp/watch")
expect "and with them, as many as were made" "$total" "about 30"
contains "all hits" "$(cat "$tmp/watch")" " 100.0 "
stop
until_true 'grep -q "no answer: waiting for burrow" "$tmp/watch"' || true
expect "burrow gone: said once" "$(sleep 2; grep -c "no answer" "$tmp/watch")" 1
start
until_true 'grep -q "burrow started again" "$tmp/watch"' || true
contains "and back: it goes on" "$(cat "$tmp/watch")" "burrow started again: counting from there"
n=$(rows)
until_true '[ $((n + 1)) -le "$(rows)" ]' && ok "with rates again" || problem "no rates after the restart: $(cat "$tmp/watch")"
kill "$wpid"; wait "$wpid" 2>/dev/null || true; wpid=
r=$(timeout 10 sh -c '"$1" -ctl -port "$2" status -every 1 2>&1 | head -1; echo ended' - "$burrow" $mport)
contains "it ends when no one reads it" "$r" ended
stop

# --- stores: the default cache's, and a named one's ---
"$burrow" -format-disk "$tmp/main" 32M -avg-object 16K > /dev/null
"$burrow" -format-disk "$tmp/live" 32M -avg-object 16K -cache live > /dev/null
config ".file_mem_bytes = 2097152, .disks = .{ .{ .path = \"$tmp/main\" }, .{ .name = \"live\", .path = \"$tmp/live\" } },"
rules ".{ .name = \"live\", .from = \"http://live.test\", .cache_name = \"live\", .to = .{.{ .url = \"http://127.0.0.1:$oport\" }} },"
start
r=$(ctl status)
contains "control: empty stores" "$(echo "$r" | grep 'cache      live')" "0 objects; disk 0 objects"
get good > /dev/null
get live > /dev/null
until_true '[ "$(ctl status | grep -c "; disk 1 objects")" = 2 ]' || true
r=$(ctl status)
contains "the default cache, its memory and its store" "$(echo "$r" | grep 'cache      default')" "of 1.0 MiB, 1 objects; disk 1 objects"
contains "a named one, with its own limit" "$(echo "$r" | grep 'cache      live')" "of 2.0 MiB, 1 objects; disk 1 objects"
expect "parents reads such a report too" "$(ctl parents | tail -1)" "exit 0"
stop

if [ $problems -eq 0 ]; then echo "check-ctl: all passed"; else echo "check-ctl: $problems problem(s)"; exit 1; fi
