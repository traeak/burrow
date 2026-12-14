#!/bin/sh
# End-to-end check of `burrow migrate`'s front door (src/migrate.zig):
# requests for one instance passed through to its management socket
# (`/instances/NAME/ENDPOINT`), answered as the socket answers; the
# refusals (a bad name, no such instance, one that does not answer, one
# that takes the connection and says nothing); and the front door kept
# answering meanwhile.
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

start blue
blue=$last
start green
green=$last
"$burrow" migrate -cfg "$tmp/burrow.zon" > "$tmp/migrate.log" 2>&1 &
pids="$pids $!"
for _ in $(seq 50); do [ -S "$msock" ] && break; sleep 0.1; done

# Passed through, answered as the socket answers.
a=$(fd http://localhost/instances/blue/instance)
b=$(curl -s --unix-socket "$(sock blue)" http://localhost/instance)
expect "GET /instances/blue/instance: as blue's socket answers" "$a" "$b"
expect "  it is blue" "$(echo "$a" | json "d['name']")" blue
expect "GET /instances/green/config/effective: green's" "$(fd http://localhost/instances/green/config/effective | json "d['port']")" $port
expect "GET /instances/blue: blue's endpoint list" "$(fd http://localhost/instances/blue | json "'endpoints' in d or 'GET /stats' in str(d)")" True
expect "  the media type passed back" "$(curl -s -o /dev/null -w '%{content_type}' --unix-socket "$msock" http://localhost/instances/blue/stats)" "$(curl -s -o /dev/null -w '%{content_type}' --unix-socket "$(sock blue)" http://localhost/stats)"
# A merge patch, with its own media type, through to green.
r=$(fd -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"stats_path": "/_fd_stats"}' http://localhost/instances/green/config)
expect "PATCH /instances/green/config (merge patch): applied" "$(echo "$r" | json "d['message']")" "applied and written"
expect "  green runs it" "$(curl -s --unix-socket "$(sock green)" http://localhost/config/effective | json "d['stats_path']")" /_fd_stats
expect "  a media type it refuses: refused as green refuses it" "$(code -X PATCH -H 'Content-Type: text/plain' -d '{}' http://localhost/instances/green/config)" 415
expect "  a status passed back as it is (404, no such rule)" "$(code http://localhost/instances/green/remap/rules/nope)" 404
# The query passed on: the endpoint list ignores it, the path is kept.
expect "GET /instances/blue/instance?x=1: the query kept apart" "$(fd 'http://localhost/instances/blue/instance?x=1' | json "d['name']")" blue
expect "GET /instances/blue?x=1" "$(code 'http://localhost/instances/blue?x=1')" 200

# The refusals.
expect "a name with '..': 400" "$(code http://localhost/instances/../x)" 400
expect "a name with a space: 400" "$(code 'http://localhost/instances/a%20b/stats')" 400
expect "no such instance: 404" "$(code http://localhost/instances/nosuch/stats)" 404
kill -9 "$green"; wait "$green" 2>/dev/null || true
expect "green killed: 503" "$(code http://localhost/instances/green/stats)" 503
case $(fd http://localhost/instances/green/stats | json "d['error']") in *"does not answer"*) ok "  it says so" ;; *) problem "  the answer does not say green does not answer" ;; esac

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
expect "GET /instances: blue alone answers" "$(fd http://localhost/instances | json "[i['name'] for i in d]")" "['blue']"
kill "$blue"; wait "$blue" 2>/dev/null || true

if [ "$problems" -ne 0 ]; then echo "$problems problem(s)"; tail -5 "$tmp/migrate.log"; exit 1; fi
echo "check-front-door: all passed"
