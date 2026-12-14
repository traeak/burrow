#!/bin/sh
# End-to-end check of the TCP management port's hand-over
# (docs/shared-cache.md, "Management ports"): `burrow migrate` takes the
# port from the instance holding it and serves its commands there, under
# the instances' rules (the Host localhost, a JSON media type on
# anything that changes something); at a stop it hands the port to the
# heir, the instance it came from while that one serves, else the
# oldest serving; killed by -9, the heir takes the port back itself.
#
# usage: tools/check-port-handover.sh   (after `zig build`; needs python3
# and curl. BURROW=path picks another binary; BURROW_IO=threaded runs it
# on std's threads.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18960
oport=18962
mport=18963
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
    .instance_dir = "$tmp/run",
    .remap_rules_file = "$tmp/remap.zon",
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
inst() { # NAME KEY: from GET /instance on NAME's socket
  curl -s --unix-socket "$(sock "$1")" http://localhost/instance | json "d['$2']"
}
# Who answers the TCP port: an instance's name, "front door", or "none".
who() {
  b=$(curl -s -m 2 "http://127.0.0.1:$mport/instance") || { echo none; return; }
  case $b in
    *'"name"'*) printf "%s" "$b" | json "d['name']" ;;
    *) echo "front door" ;;
  esac
}
await_who() { # WANT: up to 2 s
  for _ in $(seq 100); do [ "$(who)" = "$1" ] && break; sleep 0.02; done
  who
}
start() { # NAME [ARGS...]: the pid in $last
  name=$1; shift
  "$burrow" -cfg "$tmp/burrow.zon" -instance "$name" "$@" >> "$tmp/$name.log" 2>&1 &
  last=$!
  pids="$pids $last"
  for _ in $(seq 50); do
    curl -s -o /dev/null --unix-socket "$(sock "$name")" http://localhost/ && return 0
    sleep 0.1
  done
  echo "burrow $name did not start:"; tail -5 "$tmp/$name.log"; exit 1
}
migrate() { # LOG: the pid in $mig, once it holds the port (or 5 s)
  "$burrow" migrate -cfg "$tmp/burrow.zon" > "$tmp/$1" 2>&1 &
  mig=$!
  pids="$pids $mig"
  for _ in $(seq 100); do grep -q "burrow migrate: on" "$tmp/$1" 2>/dev/null && break; sleep 0.05; done
}
wait_move() {
  for _ in $(seq 300); do
    p=$(curl -s --unix-socket "$msock" http://localhost/move | json "d['phase']")
    case $p in done | failed | rolled_back) break ;; esac
    sleep 0.05
  done
  echo "$p"
}

start blue -management-port $mport
blue=$last
start green -management-port 0
green=$last
expect "before: blue answers the TCP port" "$(who)" blue

migrate migrate1.log
expect "burrow migrate started: it answers the port" "$(who)" "front door"
r=$(curl -s http://127.0.0.1:$mport/management-port)
expect "  GET /management-port: the port, from blue, blue its heir" "$(printf "%s" "$r" | json "(d['port'], d['taken_from'], d['heir'])")" "($mport, 'blue', 'blue')"
expect "  blue holds no port now" "$(inst blue management_port)" None
for _ in $(seq 40); do [ "$(inst blue heir_port)" = "$mport" ] && break; sleep 0.05; done
expect "  blue is told it is the heir" "$(inst blue heir_port)" "$mport"
expect "  green is not" "$(inst green heir_port)" None
expect "  the port's endpoints: the front door's (instances)" "$(curl -s http://127.0.0.1:$mport/instances | json "[i['name'] for i in d]")" "['blue', 'green']"
expect "  passed through on the port too" "$(curl -s http://127.0.0.1:$mport/instances/green/instance | json "d['name']")" green
# The instances' rules on the port.
expect "  Host: evil.example: 421" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' http://127.0.0.1:$mport/instances)" 421
expect "  POST /move as text/plain (a web page's): 415" "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: text/plain' -d '{"from": "blue", "to": "green"}' http://127.0.0.1:$mport/move)" 415
expect "  POST /move as a form: 415" "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d 'from=blue' http://127.0.0.1:$mport/move)" 415
expect "  POST /rollback with no media type: 415" "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:$mport/rollback)" 415
expect "  a passed-through POST /instances/blue/reload with none: 415" "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:$mport/instances/blue/reload)" 415
expect "  with JSON: taken" "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' http://127.0.0.1:$mport/instances/blue/reload)" 200
expect "  the hand-over on an instance's socket only" "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE http://127.0.0.1:$mport/instances/blue/management-port)" 409
# The 250 ms register loop says only what differs: blue let go of the
# port once.
sleep 1
expect "  over a second of registers: blue handed it over once" "$(grep -c 'handed to the front door' "$tmp/blue.log")" 1
expect "  and took nothing back" "$(grep -c 'management on 127.0.0.1' "$tmp/blue.log")" 1

kill "$mig"; wait "$mig" 2>/dev/null || true
expect "burrow migrate stopped (SIGTERM): blue answers the port again" "$(await_who blue)" blue
expect "  the front door cleared" "$(inst blue front_door_pid)" None
expect "  the heir cleared" "$(inst blue heir_port)" None
grep -q "handed to 'blue'" "$tmp/migrate1.log" && ok "  migrate says so" || problem "  migrate did not say it handed the port to blue"

# Killed by -9: the heir takes the port back itself.
migrate migrate2.log
expect "a new front door: it holds the port" "$(who)" "front door"
for _ in $(seq 40); do [ "$(inst blue heir_port)" = "$mport" ] && break; sleep 0.05; done
t0=$(date +%s%N)
kill -9 "$mig"; wait "$mig" 2>/dev/null || true
w=$(await_who blue)
t1=$(date +%s%N)
expect "  killed (-9): blue takes the port back" "$w" blue
ms=$(( (t1 - t0) / 1000000 ))
if [ "$ms" -le 500 ]; then ok "  in $ms ms"; else problem "  in $ms ms, want under 500"; fi
grep -q "the front door is gone; management on" "$tmp/blue.log" && ok "  blue says so" || problem "  blue did not say it took the port back"
rm -f "$msock"

# A move: the heir follows the instance left serving.
migrate migrate3.log
expect "a move: the front door holds the port" "$(who)" "front door"
code=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$msock" -X POST -H 'Content-Type: application/json' \
  -d '{"from": "blue", "to": "green", "steps": [100], "step_ms": 200, "quiet_ms": 100}' http://localhost/move)
expect "  POST /move blue to green: 202" "$code" 202
expect "  the move finished" "$(wait_move)" done
for _ in $(seq 40); do [ "$(inst green heir_port)" = "$mport" ] && break; sleep 0.05; done
expect "  green is the heir now" "$(inst green heir_port)" "$mport"
expect "  GET /management-port says so" "$(curl -s http://127.0.0.1:$mport/management-port | json "d['heir']")" green
wait "$blue" 2>/dev/null || true
kill "$mig"; wait "$mig" 2>/dev/null || true
expect "  burrow migrate stopped: green answers the port" "$(await_who green)" green
expect "  green's effective config says so" "$(curl -s http://127.0.0.1:$mport/config/effective | json "d['management_port']")" "$mport"

# A move and then -9: the new heir takes it.
start cyan -management-port 0
cyan=$last
migrate migrate4.log
expect "a second move: the front door holds the port, from green" "$(curl -s http://127.0.0.1:$mport/management-port | json "d['taken_from']")" green
code=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$msock" -X POST -H 'Content-Type: application/json' \
  -d '{"from": "green", "to": "cyan", "steps": [100], "step_ms": 200, "quiet_ms": 100}' http://localhost/move)
expect "  POST /move green to cyan: 202" "$code" 202
expect "  the move finished" "$(wait_move)" done
for _ in $(seq 40); do [ "$(inst cyan heir_port)" = "$mport" ] && break; sleep 0.05; done
expect "  cyan is the heir" "$(inst cyan heir_port)" "$mport"
wait "$green" 2>/dev/null || true
kill -9 "$mig"; wait "$mig" 2>/dev/null || true
expect "  killed (-9): cyan takes the port" "$(await_who cyan)" cyan
rm -f "$msock"

# No instance holds a port: commands on the socket only.
curl -s -o /dev/null --unix-socket "$(sock cyan)" -X PUT -H 'Content-Type: application/json' -d "{\"pid\": $$}" http://localhost/migration
r=$(curl -s --unix-socket "$(sock cyan)" -X DELETE http://localhost/management-port)
expect "cyan hands the port to a front door (this shell, as one)" "$(printf "%s" "$r" | json "d['port']")" "$mport"
expect "  no one answers it" "$(who)" none
migrate migrate5.log
expect "  burrow migrate started with no port held: it holds none" "$(curl -s --unix-socket "$msock" http://localhost/management-port | json "d['port']")" None
grep -q "no instance holds a TCP management port" "$tmp/migrate5.log" && ok "  and says so" || problem "  migrate did not say no instance holds a port"
expect "  its socket answers" "$(curl -s --unix-socket "$msock" http://localhost/instances | json "[i['name'] for i in d]")" "['cyan']"
kill "$mig"; wait "$mig" 2>/dev/null || true
# Handed back by hand; a port held by another process refused.
python3 -I -c "
import socket, sys, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', int(sys.argv[1]))); s.listen(4); time.sleep(30)
" $mport &
squat=$!
pids="$pids $squat"
sleep 0.3
curl -s -o /dev/null --unix-socket "$(sock cyan)" -X PUT -H 'Content-Type: application/json' -d "{\"pid\": $$}" http://localhost/migration
expect "PUT /management-port while another process holds it: 409" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock cyan)" -X PUT -H 'Content-Type: application/json' -d "{\"port\": $mport}" http://localhost/management-port)" 409
kill "$squat"; wait "$squat" 2>/dev/null || true
expect "  once it is free: taken" "$(curl -s --unix-socket "$(sock cyan)" -X PUT -H 'Content-Type: application/json' -d "{\"port\": $mport}" http://localhost/management-port | json "d['held']")" True
expect "  cyan answers it" "$(who)" cyan
expect "  without a front door, not handed over: 409" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock cyan)" -X DELETE -H 'Content-Type: application/json' http://localhost/migration; curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock cyan)" -X DELETE http://localhost/management-port)" 200409
expect "  cyan still answers it" "$(who)" cyan
kill "$cyan"; wait "$cyan" 2>/dev/null || true

if [ "$problems" -ne 0 ]; then
  echo "$problems problem(s)"
  for f in "$tmp"/*.log; do echo "== $f"; tail -5 "$f"; done
  exit 1
fi
echo "check-port-handover: all passed"
