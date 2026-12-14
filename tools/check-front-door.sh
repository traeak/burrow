#!/bin/sh
# End-to-end check of `burrow migrate`'s front door (src/migrate.zig):
# requests for one instance passed through to its management socket
# (`/instances/NAME/ENDPOINT`), answered as the socket answers; the
# refusals (a bad name, no such instance, one that does not answer, one
# that takes the connection and says nothing); and the front door kept
# answering meanwhile. Config writes through the front door: checked by
# the oldest instance (`?check`), written once, reloaded by every
# instance; the instances' own writes refused (409) while it runs, and
# taken again once it stops or dies.
#
# usage: tools/check-front-door.sh   (after `zig build`; needs python3 and
# curl. BURROW=path picks another binary; BURROW_IO=threaded runs it on
# std's threads.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18980
oport=18982
mport=18983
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
fd() { # ARGS...: curl to the front door
  curl -s --path-as-is --unix-socket "$msock" "$@"
}
code() { # ARGS...: the status only
  curl -s --path-as-is -o /dev/null -w '%{http_code}' --unix-socket "$msock" "$@"
}
start() { # NAME [ARGS...]: the pid in $last
  name=$1; shift
  set -- "$name" "$@"
  "$burrow" -cfg "${cfg:-$tmp/burrow.zon}" -instance "$@" >> "$tmp/$1.log" 2>&1 &
  last=$!
  pids="$pids $last"
  for _ in $(seq 50); do
    curl -s -o /dev/null --unix-socket "$(sock "$1")" http://localhost/ && return 0
    sleep 0.1
  done
  echo "burrow $1 did not start:"; tail -5 "$tmp/$1.log"; exit 1
}

start blue -management-port $mport
blue=$last
start green
green=$last
"$burrow" migrate -cfg "$tmp/burrow.zon" > "$tmp/migrate.log" 2>&1 &
mig=$!
pids="$pids $mig"
for _ in $(seq 50); do [ -S "$msock" ] && break; sleep 0.1; done
# The front door set on both (it looks every 250 ms).
fdpid() { curl -s --unix-socket "$(sock "$1")" http://localhost/instance | json "d['front_door_pid']"; }
for _ in $(seq 40); do [ "$(fdpid blue)" = "$mig" ] && [ "$(fdpid green)" = "$mig" ] && break; sleep 0.05; done
expect "the front door set on blue" "$(fdpid blue)" "$mig"
expect "  and on green" "$(fdpid green)" "$mig"

# Passed through, answered as the socket answers.
a=$(fd http://localhost/instances/blue/instance)
b=$(curl -s --unix-socket "$(sock blue)" http://localhost/instance)
expect "GET /instances/blue/instance: as blue's socket answers" "$a" "$b"
expect "  it is blue" "$(printf "%s" "$a" | json "d['name']")" blue
expect "GET /instances/green/config/effective: green's" "$(fd http://localhost/instances/green/config/effective | json "d['port']")" $port
expect "GET /instances/blue: blue's endpoint list" "$(fd http://localhost/instances/blue | json "'endpoints' in d or 'GET /stats' in str(d)")" True
expect "  the media type passed back" "$(curl -s -o /dev/null -w '%{content_type}' --unix-socket "$msock" http://localhost/instances/blue/stats)" "$(curl -s -o /dev/null -w '%{content_type}' --unix-socket "$(sock blue)" http://localhost/stats)"
# A merge patch, with its own media type, through to green: green
# refuses writes of its own while the front door runs (409), and checks
# one (`?check`).
expect "PATCH /instances/green/config: green refuses it (409)" "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"stats_path": "/_x"}' http://localhost/instances/green/config)" 409
r=$(fd -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"stats_path": "/_x"}' 'http://localhost/instances/green/config?check')
expect "  ?check: checked, not written" "$(printf "%s" "$r" | json "d['message']")" "checked: not written"
expect "  a media type it refuses: refused as green refuses it" "$(code -X PATCH -H 'Content-Type: text/plain' -d '{}' 'http://localhost/instances/green/config?check')" 415
expect "  a status passed back as it is (404, no such rule)" "$(code http://localhost/instances/green/remap/rules/nope)" 404
# The query passed on: the endpoint list ignores it, the path is kept.
expect "GET /instances/blue/instance?x=1: the query kept apart" "$(fd 'http://localhost/instances/blue/instance?x=1' | json "d['name']")" blue
expect "GET /instances/blue?x=1" "$(code 'http://localhost/instances/blue?x=1')" 200

# Config writes through the front door.
cfgsum() { sha256sum "$tmp/burrow.zon" | cut -c1-16; }
eff() { curl -s --unix-socket "$(sock "$1")" http://localhost/config/effective | json "d['$2']"; }
expect "an instance's socket refuses a write (409)" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock blue)" -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"stats_path": "/_x"}' http://localhost/config)" 409
case $(curl -s --unix-socket "$(sock blue)" -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{}' http://localhost/config | json "d['error']") in
  *"front door"*) ok "  saying to use the front door" ;; *) problem "  the 409 does not say why" ;; esac
# blue's TCP port is the front door's now (check-port-handover.sh has
# the hand-over itself).
expect "  blue's TCP port taken by the front door" "$(curl -s http://127.0.0.1:$mport/management-port | json "d['taken_from']")" blue
for w in "PUT /remap" "PUT /remap/rules/x" "DELETE /remap/rules/x"; do
  expect "  $w refused too (409)" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock blue)" -X "${w% *}" -H 'Content-Type: application/json' -d '{}' "http://localhost${w#* }")" 409
done
expect "  a reload is still taken" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock blue)" -X POST http://localhost/reload)" 200
s0=$(cfgsum)
r=$(fd -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"stats_path": "/_fd_stats", "client_idle_timeout_ms": 61000}' http://localhost/config)
expect "PATCH /config on the front door: written" "$(printf "%s" "$r" | json "d['written']")" "$(realpath "$tmp/burrow.zon")"
expect "  reloaded by both" "$(printf "%s" "$r" | json "[(i['name'], i['status']) for i in d['instances']]")" "[('blue', 200), ('green', 200)]"
expect "  none failed" "$(printf "%s" "$r" | json "d['reload_failed']")" "[]"
expect "  blue runs it" "$(eff blue stats_path) $(eff blue client_idle_timeout_ms)" "/_fd_stats 61000"
expect "  green runs it" "$(eff green stats_path) $(eff green client_idle_timeout_ms)" "/_fd_stats 61000"
[ "$(cfgsum)" != "$s0" ] && ok "  the file changed" || problem "  the file did not change"
[ -f "$tmp/burrow.zon.prev" ] && ok "  the old one kept as .prev" || problem "  no burrow.zon.prev"
expect "GET /config on the front door: the file's" "$(fd http://localhost/config | json "d['stats_path']")" /_fd_stats
# The same change again: no change, nothing written.
s1=$(cfgsum)
expect "the same patch again: no change" "$(fd -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"stats_path": "/_fd_stats"}' http://localhost/config | json "d['message']")" "no change"
expect "  the file as it was" "$(cfgsum)" "$s1"
# Invalid: refused by the check, nothing written.
expect "an invalid change: 400 from the check" "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"no_such_key": 1}' http://localhost/config)" 400
expect "  the file as it was" "$(cfgsum)" "$s1"
expect "  both run what they ran" "$(eff blue stats_path) $(eff green stats_path)" "/_fd_stats /_fd_stats"
expect "  a restart-only key reported" "$(fd -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"max_connections": 2048}' http://localhost/config | json "d['restart_required']")" "['max_connections']"
# A remap rule added, then removed.
r=$(fd -X PUT -H 'Content-Type: application/json' -d "{\"name\": \"o2\", \"from\": \"http://other.example:$port\", \"to\": [{\"url\": \"http://127.0.0.1:$oport\"}]}" http://localhost/remap/rules/o2)
expect "PUT /remap/rules/o2: rules 2" "$(printf "%s" "$r" | json "d['rules']")" 2
expect "  green has it" "$(curl -s --unix-socket "$(sock green)" http://localhost/remap/rules/o2 | json "d['name']")" o2
expect "  served by both instances' rules" "$(curl -s -o /dev/null -w '%{http_code}' -H "Host: other.example:$port" http://127.0.0.1:$port/obj/10/r)" 200
expect "DELETE /remap/rules/o2" "$(fd -X DELETE http://localhost/remap/rules/o2 | json "d['rules']")" 1
expect "  gone from blue" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock blue)" http://localhost/remap/rules/o2)" 404
# An instance started after the front door: refused its own writes too,
# and reloaded with the others.
start teal
teal=$last
for _ in $(seq 40); do [ "$(fdpid teal)" = "$mig" ] && break; sleep 0.05; done
expect "teal, started later: the front door set" "$(fdpid teal)" "$mig"
r=$(fd -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"client_idle_timeout_ms": 62000}' http://localhost/config)
expect "  reloaded with the others" "$(printf "%s" "$r" | json "[i['name'] for i in d['instances'] if i['status'] == 200]")" "['blue', 'green', 'teal']"
expect "  teal runs it" "$(eff teal client_idle_timeout_ms)" 62000
kill "$teal"; wait "$teal" 2>/dev/null || true
# An instance alive but not answering (stopped): written, the others
# reloaded, and it reported, not left out.
kill -STOP "$green"
r=$(fd -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"client_idle_timeout_ms": 62500}' http://localhost/config)
expect "green stopped (SIGSTOP): written, blue reloaded" "$(printf "%s" "$r" | json "[(i['name'], i['status']) for i in d['instances']]")" "[('blue', 200), ('green', None)]"
expect "  green in reload_failed" "$(printf "%s" "$r" | json "d['reload_failed']")" "['green']"
expect "  blue runs it" "$(eff blue client_idle_timeout_ms)" 62500
kill -CONT "$green"
expect "  green, going again, reloaded through the front door" "$(fd -X POST -H 'Content-Type: application/json' http://localhost/instances/green/reload | json "d['message']")" reloaded
expect "  green runs it" "$(eff green client_idle_timeout_ms)" 62500

# An instance from another config file: the front door will not write.
cp "$tmp/burrow.zon" "$tmp/other.zon"
cfg=$tmp/other.zon start plum
plum=$last
expect "an instance on another config file: the write refused (409)" "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"client_idle_timeout_ms": 63000}' http://localhost/config)" 409
kill "$plum"; wait "$plum" 2>/dev/null || true

# The refusals.
expect "a name with '..': 400" "$(code http://localhost/instances/../x)" 400
expect "a name with a space: 400" "$(code 'http://localhost/instances/a%20b/stats')" 400
expect "no such instance: 404" "$(code http://localhost/instances/nosuch/stats)" 404
kill -9 "$green"; wait "$green" 2>/dev/null || true
expect "green killed: 503" "$(code http://localhost/instances/green/stats)" 503
case $(fd http://localhost/instances/green/stats | json "d['error']") in *"does not answer"*) ok "  it says so" ;; *) problem "  the answer does not say green does not answer" ;; esac
r=$(fd -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"client_idle_timeout_ms": 66000}' http://localhost/config)
expect "  a write now: green's socket left behind is skipped, not reported" "$(printf "%s" "$r" | json "[(i['name'], i['status']) for i in d['instances']]")" "[('blue', 200)]"

# A socket that takes the connection and says nothing (as an instance
# still opening its stores): 503 after the call's 5 s; the front door
# answers other requests meanwhile.
mkdir "$tmp/run/mute"
python3 -I -c "
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(16)
held = []
while True:
    c, _ = s.accept(); held.append(c)
" "$(sock mute)" &
pids="$pids $!"
for _ in $(seq 50); do [ -S "$(sock mute)" ] && break; sleep 0.1; done
t0=$(date +%s%N)
code http://localhost/instances/mute/stats > "$tmp/mute.code" &
mpid=$!
sleep 0.5
t1=$(date +%s%N)
c=$(code http://localhost/move)
t2=$(date +%s%N)
expect "  GET /move while a passthrough waits: 200" "$c" 200
if [ $(( (t2 - t1) / 1000000 )) -lt 1000 ]; then ok "  answered in $(( (t2 - t1) / 1000000 )) ms"; else problem "  GET /move took $(( (t2 - t1) / 1000000 )) ms"; fi
wait $mpid
t3=$(date +%s%N)
expect "a socket that says nothing: 503" "$(cat "$tmp/mute.code")" 503
ms=$(( (t3 - t0) / 1000000 ))
if [ "$ms" -ge 4500 ] && [ "$ms" -le 7000 ]; then ok "  after $ms ms"; else problem "  after $ms ms, want about 5000"; fi

# The front door's own endpoints still there.
rm -rf "$tmp/run/mute"
expect "GET /instances: blue alone answers" "$(fd http://localhost/instances | json "[i['name'] for i in d]")" "['blue']"

# The front door stopped: blue takes writes again.
kill "$mig"; wait "$mig" 2>/dev/null || true
expect "burrow migrate stopped: the front door cleared" "$(fdpid blue)" None
expect "  blue takes a write again" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock blue)" -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"client_idle_timeout_ms": 64000}' http://localhost/config)" 200
# Killed (-9), it clears nothing itself: blue sees it gone (pidfd).
"$burrow" migrate -cfg "$tmp/burrow.zon" > "$tmp/migrate2.log" 2>&1 &
mig=$!
pids="$pids $mig"
for _ in $(seq 40); do [ "$(fdpid blue)" = "$mig" ] && break; sleep 0.05; done
expect "a new front door set" "$(fdpid blue)" "$mig"
kill -9 "$mig"; wait "$mig" 2>/dev/null || true
expect "  killed: blue sees it gone" "$(fdpid blue)" None
expect "  blue takes a write again" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock blue)" -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"client_idle_timeout_ms": 65000}' http://localhost/config)" 200
kill "$blue"; wait "$blue" 2>/dev/null || true

if [ "$problems" -ne 0 ]; then echo "$problems problem(s)"; tail -5 "$tmp/migrate.log"; exit 1; fi
echo "check-front-door: all passed"
