#!/bin/sh
# End-to-end check of `burrow migrate` (src/migrate.zig): two instances
# from one config share a port; under load (tools/load-client.py, 32
# kept-alive HTTP/1.1 connections; then the same through a child burrow
# asking over HTTP/2, which sends again what a GOAWAY says was not
# processed), a move steps new connections from the old instance to the
# new, retires the old, waits for it to be idle, stops it and takes the
# program away: no request fails, the old instance exits cleanly, the new
# serves alone. Also: a rollback mid-move sends everything back and
# clears the retire; the new instance dying mid-move sends everything
# back; a third instance is refused (classic BPF steers two); and, the
# negative control, the old instance killed under load with no move
# fails requests.
#
# usage: tools/check-migrate.sh   (after `zig build`; needs python3 and
# curl. BURROW=path picks another binary; BURROW_IO=threaded
# runs it on std's threads.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18970
oport=18972
cport=18974
problems=0
pids=
cleanup() {
  for p in $pids $(jobs -p); do kill "$p" 2>/dev/null || true; done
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
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }

python3 -I "$here/bench-origin.py" $oport > /dev/null 2>&1 &
pids="$pids $!"

mkdir "$tmp/run"
cat > "$tmp/burrow.zon" <<EOF
.{
    .port = $port,
    .https_port = 0,
    .management_port = 0,
    .http2 = true,
    .instance_dir = "$tmp/run",
    .remap_rules_file = "$tmp/remap.zon",
    .shutdown_timeout_ms = 10000,
}
EOF
cat > "$tmp/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_codes = .{},
    .retry_num = 0,
    .timeout_ms = 5000,
    .rules = .{
        .{ .name = "o", .from = "http://127.0.0.1:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
EOF
sock() { echo "$tmp/run/$1/manage.sock"; }
msock=$tmp/run/migrate.sock
i_() { # NAME METHOD PATH: an instance's management socket
  curl -s --unix-socket "$(sock "$1")" -X "$2" "http://localhost$3"
}
mg() { # METHOD PATH [JSON]: burrow migrate's socket
  if [ $# -ge 3 ]; then
    curl -s --unix-socket "$msock" -X "$1" -H 'Content-Type: application/json' -d "$3" "http://localhost$2"
  else
    # A POST says JSON even with no body (the front door refuses one
    # that does not: a web page could send it).
    curl -s --unix-socket "$msock" -X "$1" -H 'Content-Type: application/json' "http://localhost$2"
  fi
}
start() { # NAME: the pid in $last
  "$burrow" -cfg "$tmp/burrow.zon" -instance "$1" >> "$tmp/$1.log" 2>&1 &
  last=$!
  pids="$pids $last"
  for _ in $(seq 50); do
    curl -s -o /dev/null --unix-socket "$(sock "$1")" http://localhost/ && return 0
    sleep 0.1
  done
  echo "burrow $1 did not start:"; tail -5 "$tmp/$1.log"; exit 1
}
served() { i_ "$1" GET /stats | json "sum(d['requests'].values())"; }
gone() { # PID: waits up to 20 s for it to exit; its status in $rc
  for _ in $(seq 200); do kill -0 "$1" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$1" 2>/dev/null; then rc=running; else wait "$1" 2>/dev/null; rc=$?; fi
}
wait_move() { # PHASE: waits up to 60 s for /move's phase to leave moving/retiring/stopping
  for _ in $(seq 600); do
    ph=$(mg GET /move | json "d['phase']")
    case $ph in moving|retiring|stopping) sleep 0.1 ;; *) break ;; esac
  done
  echo "$ph"
}
val() { sed -n "s/^$2=//p" "$1" | head -1; } # FILE KEY
load() { # PORT PATH SECONDS OUT: 32 clients, one request each 5 ms
  python3 -I "$here/load-client.py" "$1" "$2" 32 "$3" 5 > "$4" 2>&1
}
load_ok() { # NAME OUT
  n=$(val "$2" requests)
  if [ -n "$n" ] && [ "$n" -gt 1000 ]; then ok "$1: $n requests, over $(val "$2" connections) connections"; else problem "$1: too few: $(cat "$2")"; fi
  expect "  none failed" "$(val "$2" failed)" 0
  expect "  all 2xx" "$(val "$2" non2xx)" 0
  grep '^example=' "$2" | head -3 | sed 's/^/    /' || true
}

"$burrow" migrate -cfg "$tmp/burrow.zon" > "$tmp/migrate.log" 2>&1 &
mpid=$!
pids="$pids $mpid"
for _ in $(seq 50); do [ -S "$msock" ] && break; sleep 0.1; done

# The child, for the HTTP/2 move: asks the instances' port over HTTP/2.
mkdir "$tmp/child"
cat > "$tmp/child/burrow.zon" <<EOF
.{ .port = $cport, .https_port = 0, .management_port = 0, .remap_rules_file = "$tmp/child/remap.zon" }
EOF
cat > "$tmp/child/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_codes = .{},
    .retry_num = 0,
    .timeout_ms = 5000,
    .rules = .{
        .{ .name = "up", .from = "http://127.0.0.1:$cport", .to = .{.{ .url = "http://127.0.0.1:$port", .protocol = .http2 }} },
    },
}
EOF

# One move under load.
move_under_load() { # FROM TO LABEL TARGET-PORT
  from=$1 to=$2 label=$3 target=$4
  # The old one alone: everything to it, before the new one joins.
  expect "$label: all to $from while alone" "$(mg PUT /steering "{\"$from\": 100}" | json "d['shares']")" "[100]"
  start "$to"
  to_pid=$last
  expect "  $to joined with no share" "$(mg GET /instances | json "[i['name'] for i in d]")" "['$from', '$to']"
  # no-store, through the child: each request reaches the instances.
  if [ "$target" = "$port" ]; then path=/obj/100/x; else path=/nostore/100/x; fi
  load "$target" "$path" 8 "$tmp/load.$label" &
  lpid=$!
  sleep 1
  f0=$(served "$from")
  t0=$(served "$to")
  # What `from` has served, until it is gone.
  ( while v=$(served "$from" 2>/dev/null) && [ -n "$v" ]; do echo "$v" > "$tmp/f.$label"; sleep 0.1; done ) &
  code=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$msock" -X POST -H 'Content-Type: application/json' \
    -d "{\"from\": \"$from\", \"to\": \"$to\", \"steps\": [25, 50, 100], \"step_ms\": 1500, \"quiet_ms\": 300}" http://localhost/move)
  expect "  POST /move: 202" "$code" 202
  # At 50%, new connections go to both (the clients' kept-alive ones do
  # not move: `to` serves only these).
  for _ in $(seq 100); do [ "$(mg GET /move | json "d['share']")" = 50 ] && break; sleep 0.02; done
  m0=$(served "$to")
  for n in $(seq 40); do curl -s -o /dev/null -H 'Connection: close' "http://127.0.0.1:$port/obj/100/s$n"; done
  got=$(( $(served "$to") - m0 ))
  if [ "$got" -ge 5 ] && [ "$got" -le 35 ]; then ok "  at 50%: $got of 40 new connections to $to"; else problem "  at 50%: $got of 40 new connections to $to"; fi
  expect "  the move finished" "$(wait_move)" done
  gone "$from_pid"
  expect "  $from exited cleanly" "$rc" 0
  wait $lpid || true
  load_ok "  under load, through the move" "$tmp/load.$label"
  # The load reached the instances (through the child too): what both
  # served since the move began, against the client's count (the 40
  # above and the first second's aside).
  reached=$(( $(cat "$tmp/f.$label") - f0 + $(served "$to") - t0 - 40 ))
  n=$(val "$tmp/load.$label" requests)
  if [ "$reached" -ge $(( n / 2 )) ] && [ "$reached" -le "$n" ]; then ok "  the instances served $reached of the client's $n"; else problem "  the instances served $reached of the client's $n"; fi
  expect "  $to serves alone, no program" "$(i_ "$to" GET /steering | json "d['shares']")" None
  t0=$(served "$to")
  for n in $(seq 10); do curl -s -o /dev/null -H 'Connection: close' "http://127.0.0.1:$port/obj/100/n$n"; done
  expect "  new connections: all to $to" "$(( $(served "$to") - t0 ))" 10
}

start blue
from_pid=$last
move_under_load blue green h1 $port
"$burrow" -cfg "$tmp/child/burrow.zon" > "$tmp/child/log" 2>&1 &
pids="$pids $!"
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$cport/nostore/1/x" && break; sleep 0.1; done
from_pid=$to_pid
move_under_load green cyan h2 $cport

# A rollback mid-move.
from_pid=$to_pid
expect "rollback: all to cyan while alone" "$(mg PUT /steering '{"cyan": 100}' | json "d['shares']")" "[100]"
start blue
blue=$last
mg POST /move '{"from": "cyan", "to": "blue", "steps": [50, 100], "step_ms": 20000}' > /dev/null
sleep 0.5
expect "  moving" "$(mg GET /move | json "d['phase']")" moving
expect "  POST /rollback" "$(mg POST /rollback | json "d['phase']")" rolled_back
expect "  all to cyan again" "$(i_ cyan GET /steering | json "d['shares']")" "[100, 0]"
expect "  cyan not retiring" "$(i_ cyan GET /retire | json "d['state']")" serving
b0=$(served blue)
for n in $(seq 20); do curl -s -o /dev/null -H 'Connection: close' "http://127.0.0.1:$port/obj/100/r$n"; done
expect "  blue gets no new connection" "$(( $(served blue) - b0 ))" 0

# The new instance dying mid-move: everything back to the old.
mg POST /move '{"from": "cyan", "to": "blue", "steps": [50, 100], "step_ms": 20000}' > /dev/null
sleep 0.5
kill -9 "$blue"; wait "$blue" 2>/dev/null || true
expect "  blue died: the move failed" "$(wait_move)" failed
contains_msg=$(mg GET /move | json "d['message']")
case $contains_msg in *"blue died"*) ok "  it says so ($contains_msg)" ;; *) problem "  message: $contains_msg" ;; esac
expect "  no program" "$(i_ cyan GET /steering | json "d['shares']")" None
expect "  cyan not retiring" "$(i_ cyan GET /retire | json "d['state']")" serving
c0=$(served cyan)
for n in $(seq 20); do curl -s -o /dev/null -H 'Connection: close' "http://127.0.0.1:$port/obj/100/d$n"; done
expect "  cyan answers all 20" "$(( $(served cyan) - c0 ))" 20

# The old instance dying mid-step: the move goes on to the end, the new
# one alone.
start blue
blue=$last
mg POST /move '{"from": "cyan", "to": "blue", "steps": [50, 100], "step_ms": 20000}' > /dev/null
sleep 0.5
kill -9 "$from_pid"; wait "$from_pid" 2>/dev/null || true
expect "cyan died mid-step: the move done" "$(wait_move)" done
expect "  blue alone, no program" "$(i_ blue GET /steering | json "d['shares']")" None
b0=$(served blue)
for n in $(seq 20); do curl -s -o /dev/null -H 'Connection: close' "http://127.0.0.1:$port/obj/100/k$n"; done
expect "  blue answers all 20" "$(( $(served blue) - b0 ))" 20

# A third instance: refused.
start cyan
cyan=$last
start teal
teal=$last
code=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$msock" -X PUT -H 'Content-Type: application/json' -d '{"blue": 100}' http://localhost/steering)
expect "three instances: PUT /steering refused (409)" "$code" 409
kill "$teal"; wait "$teal" 2>/dev/null || true

# The negative control: the instance with every share killed under
# load, with no move.
mg PUT /steering '{"blue": 0, "cyan": 100}' > /dev/null
load $port /obj/100/x 3 "$tmp/load.control" &
lpid=$!
sleep 1.5
kill -9 "$cyan"
wait $lpid || true
bad=$(val "$tmp/load.control" failed)
if [ "$bad" -gt 0 ]; then ok "the control: killed under load, with no move, $bad request(s) failed"; else problem "the control failed nothing: the check cannot see failures"; fi

if [ "$problems" -ne 0 ]; then echo "$problems problem(s)"; tail -5 "$tmp/migrate.log"; exit 1; fi
echo "check-migrate: all passed"
