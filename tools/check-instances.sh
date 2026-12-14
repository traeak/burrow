#!/bin/sh
# End-to-end check of instance management sockets (docs/shared-cache.md,
# "Management ports"): a burrow started with -instance NAME answers the
# management API on INSTANCE_DIR/NAME/manage.sock as well, the directory
# 0750 and the socket 0660; GET /instance says which burrow it is, on the
# socket and on the port; -management-port overrides the config's port
# (0: no port, the socket alone); a socket another burrow answers on is
# refused, one left by a killed burrow replaced, and a file that is not a
# socket left alone; the socket goes when burrow stops, with clients
# connected to it; /config/effective shows the port it holds; bad names, a
# missing .instance_dir and a path too long for a socket are refused.
#
# usage: tools/check-instances.sh   (after `zig build`; needs python3 and
# curl. BURROW=path picks another binary; BURROW_IO=threaded runs it on
# std's threads.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
problems=0
pids=
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null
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
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }

run=$tmp/run
mkdir "$run"
# Two burrows, each with its own client port (two from one config share
# the client ports, which waits for reuseport and BPF, step 8).
conf() { # NAME PORT MPORT
  cat > "$tmp/$1.zon" <<EOF
.{
    .port = $2,
    .https_port = 0,
    .management_port = $3,
    .remap_rules_file = "$tmp/remap.zon",
    .instance_dir = "$run",
}
EOF
}
cat > "$tmp/remap.zon" <<EOF
.{ .rules = .{} }
EOF
conf a 18940 18941
conf b 18942 18941 # the same management port as a's
conf r 18944 18941 # for the refusals: a client port of its own

sock() { echo "$run/$1/manage.sock"; }
u() { # NAME PATH [CURL ARGS]: body, then the status on the last line
  name=$1 path=$2; shift 2
  curl -s --unix-socket "$(sock "$name")" -w '\n%{http_code}' "$@" "http://localhost$path"
}
started() { # LOG NAME
  for _ in $(seq 50); do
    [ -S "$(sock "$2")" ] && curl -s -o /dev/null --unix-socket "$(sock "$2")" http://localhost/ && return 0
    sleep 0.1
  done
  echo "burrow $2 did not start:"; tail -5 "$1"; exit 1
}
start() { # LOG NAME ARGS...: the pid in $last
  log=$1 name=$2; shift 2
  "$burrow" "$@" >> "$log" 2>&1 &
  last=$!
  pids="$pids $last"
  started "$log" "$name"
}
refused() { # NAME WANT_IN_LOG ARGS...: burrow exits non-zero, saying so
  name=$1 want=$2; shift 2
  if "$burrow" "$@" > "$tmp/refused.log" 2>&1; then
    problem "$name: burrow started"
  else
    contains "$name" "$(cat "$tmp/refused.log")" "$want"
  fi
}

start "$tmp/blue.log" blue -cfg "$tmp/a.zon" -instance blue
blue=$last
# Under umask 077: the modes below are set, not left to the umask.
old_umask=$(umask)
umask 077
start "$tmp/green.log" green -cfg "$tmp/b.zon" -instance green -management-port 0
green=$last
umask "$old_umask"

# Which burrow answers.
out=$(u blue /instance)
expect "blue's socket: 200" "$(echo "$out" | tail -1)" 200
body=$(echo "$out" | sed '$d')
expect "blue's socket: its name" "$(echo "$body" | json "d['name']")" blue
expect "blue's socket: its pid" "$(echo "$body" | json "d['pid']")" "$blue"
expect "blue's socket: its port" "$(echo "$body" | json "d['management_port']")" 18941
expect "blue's socket: its path" "$(echo "$body" | json "d['management_socket']")" "$(sock blue)"
body=$(curl -s http://127.0.0.1:18941/instance)
expect "blue's port: the same burrow" "$(echo "$body" | json "d['name']")" blue
body=$(u green /instance | sed '$d')
expect "green's socket: its name" "$(echo "$body" | json "d['name']")" green
expect "green's socket: its pid" "$(echo "$body" | json "d['pid']")" "$green"
expect "green: no port (-management-port 0)" "$(echo "$body" | json "d['management_port']")" None

# Who may use it: the file's mode.
expect "the instance directory is 0750" "$(stat -c %a "$run/blue")" 750
expect "the socket is 0660" "$(stat -c %a "$(sock blue)")" 660
expect "under umask 077, the directory is 0750" "$(stat -c %a "$run/green")" 750
expect "under umask 077, the socket is 0660" "$(stat -c %a "$(sock green)")" 660

# The port in effect is the one it holds, not the file's.
expect "green's effective port: 0" "$(u green /config/effective | sed '$d' | json "d['management_port']")" 0
expect "blue's effective port" "$(u blue /config/effective | sed '$d' | json "d['management_port']")" 18941

# The same API as the port.
expect "stats on the socket" "$(u blue /stats | tail -1)" 200
out=$(u green /config -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"stats_path": "/_s"}')
expect "a config change on the socket" "$(echo "$out" | tail -1)" 200
contains "written to green's file" "$(cat "$tmp/b.zon")" '"/_s"'
expect "the Host is checked there too" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock blue)" -H 'Host: evil.test' http://localhost/stats)" 421

# Refusals.
refused "a second burrow on blue's port" "management_port" -cfg "$tmp/r.zon"
refused "a second burrow as blue" "another burrow answers" -cfg "$tmp/r.zon" -instance blue -management-port 0
expect "blue still answers" "$(u blue /instance | tail -1)" 200
refused "a bad name" "a name is" -cfg "$tmp/r.zon" -instance ../x -management-port 0
refused "a bad port" "not a port" -cfg "$tmp/r.zon" -instance x -management-port 70000
mkdir "$run/file"
echo keep > "$run/file/manage.sock"
refused "a file at the socket's path" "is not a socket" -cfg "$tmp/r.zon" -instance file -management-port 0
expect "the file left alone" "$(cat "$run/file/manage.sock")" keep
sed "s|$run|$tmp/missing|" "$tmp/r.zon" > "$tmp/c.zon"
refused "a missing instance_dir" "is missing" -cfg "$tmp/c.zon" -instance x -management-port 0
long=$tmp/$(printf 'd%.0s' $(seq 100))
mkdir "$long"
sed "s|$run|$long|" "$tmp/r.zon" > "$tmp/c.zon"
refused "a path too long for a socket" "too long" -cfg "$tmp/c.zon" -instance x -management-port 0

# A burrow killed leaves its socket: the next one replaces it.
kill -9 "$green"; wait "$green" 2>/dev/null || true
[ -S "$(sock green)" ] && ok "a killed burrow's socket stays" || problem "the killed burrow's socket is gone"
start "$tmp/green.log" green -cfg "$tmp/b.zon" -instance green -management-port 0
green=$last
expect "the next green replaced it" "$(u green /instance | sed '$d' | json "d['pid']")" "$green"

# Stopping: the socket goes, and it does not hang, with clients holding
# connections to it: one that has sent nothing, one idle after a request.
hold() { # SOCKET: holds two connections until killed
  python3 -I -c '
import socket, sys, time
path = sys.argv[1]
silent = socket.socket(socket.AF_UNIX); silent.connect(path)
idle = socket.socket(socket.AF_UNIX); idle.connect(path)
idle.sendall(b"GET /instance HTTP/1.1\r\nHost: localhost\r\n\r\n")
idle.recv(65536)
print("held", flush=True)
time.sleep(60)
' "$1" > "$tmp/hold.out" 2>&1 &
  holder=$!
  for _ in $(seq 50); do grep -q held "$tmp/hold.out" 2>/dev/null && return 0; sleep 0.1; done
  problem "the connections to $1 were not made"
}
for p in $blue $green; do
  if [ "$p" = "$blue" ]; then hold "$(sock blue)"; else hold "$(sock green)"; fi
  kill "$p"
  for _ in $(seq 50); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$p" 2>/dev/null; then problem "burrow $p did not stop in 5 s"; else ok "burrow $p stopped"; fi
  wait "$p" 2>/dev/null || true
  kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null || true
done
[ -e "$(sock blue)" ] && problem "blue's socket is still there" || ok "blue's socket is gone"
[ -e "$(sock green)" ] && problem "green's socket is still there" || ok "green's socket is gone"

if [ "$problems" -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "all ok"
