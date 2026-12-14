#!/bin/sh
# End-to-end check of steering between two burrow instances that share
# their client port (src/steering.zig; docs/shared-cache.md, "Steering
# with BPF"): instances bind it with reuseport, a burrow run alone
# keeps it to itself; PUT /steering on an instance's management socket
# attaches a classic BPF program giving each socket of the port's group,
# by the order they listened, its share of new connections; DELETE takes
# it away (the kernel's hash); when the first instance stops, the second
# takes its place in the order.
#
# usage: tools/check-steering.sh   (after `zig build`; needs python3 and
# curl. BURROW=path picks another binary; BURROW_IO=threaded runs it on
# std's threads.)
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
contains() { # NAME TEXT PART
  case $2 in *"$3"*) ok "$1" ;; *) problem "$1: '$3' not in: $2" ;; esac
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
m() { # NAME METHOD PATH [CURL ARGS]
  name=$1 method=$2 path=$3; shift 3
  curl -s --unix-socket "$(sock "$name")" -X "$method" "$@" "http://localhost$path"
}
start() { # NAME [ARGS]: the pid in $last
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
served() { # NAME: requests it has answered
  m "$1" GET /stats | json "sum(d['requests'].values())"
}
steer() { # NAME SHARES: PUT /steering on NAME's socket; the status
  curl -s -o /dev/null -w '%{http_code}' --unix-socket "$(sock "$1")" -X PUT \
    -H 'Content-Type: application/json' -d "{\"shares\": $2}" http://localhost/steering
}
# N requests, each on a new connection: how many each instance answered.
split() { # N: "BLUE GREEN"
  b0=$(served blue) g0=$(served green)
  i=0
  while [ $i -lt "$1" ]; do
    echo "url = \"http://127.0.0.1:$port/obj/100/$i\""
    echo "output = /dev/null"
    i=$((i + 1))
  done > "$tmp/urls"
  curl -s --parallel --parallel-max 16 -H 'Connection: close' -K "$tmp/urls"
  echo "$(( $(served blue) - b0 )) $(( $(served green) - g0 ))"
}

start blue -management-port $mport
blue=$last
start green
green=$last

lb=$(m blue GET /instance | json "d['listened_ms']")
lg=$(m green GET /instance | json "d['listened_ms']")
if [ "$lb" -lt "$lg" ]; then ok "blue listened first ($lb, green $lg): index 0"; else problem "listened: blue $lb, green $lg"; fi
expect "no program yet" "$(m blue GET /steering | json "d['shares']")" None

set -- $(split 200)
if [ "$1" -gt 0 ] && [ "$2" -gt 0 ]; then ok "no program: the kernel's hash, both answer ($1, $2)"; else problem "no program: $1 and $2"; fi

expect "PUT /steering [100, 0]" "$(steer blue '[100, 0]')" 200
expect "  shown" "$(m blue GET /steering | json "d['shares']")" "[100, 0]"
set -- $(split 200)
expect "  all 200 to blue" "$1 $2" "200 0"

expect "PUT /steering [70, 30]" "$(steer blue '[70, 30]')" 200
set -- $(split 400)
expect "  400 answered" "$(($1 + $2))" 400
if [ "$2" -ge 80 ] && [ "$2" -le 160 ]; then ok "  about 30% to green ($2 of 400)"; else problem "  green got $2 of 400, want about 120"; fi

expect "PUT /steering [0, 100] through green's socket" "$(steer green '[0, 100]')" 200
set -- $(split 200)
expect "  all 200 to green" "$1 $2" "0 200"

expect "DELETE /steering" "$(m blue DELETE /steering | json "d['shares']")" None
set -- $(split 200)
if [ "$1" -gt 0 ] && [ "$2" -gt 0 ]; then ok "  the kernel's hash again ($1, $2)"; else problem "  after DELETE: $1 and $2"; fi

# Refusals.
expect "shares not adding up to 100: 400" "$(steer blue '[50, 40]')" 400
expect "a share over 255: 400" "$(steer blue '[300, 0]')" 400
expect "on the management port, not the socket: 409" "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H 'Content-Type: application/json' -d '{"shares": [100]}' http://127.0.0.1:$mport/steering)" 409
cat > "$tmp/alone.zon" <<EOF
.{ .port = $port, .https_port = 0, .management_port = 0, .remap_rules_file = "$tmp/remap.zon" }
EOF
if "$burrow" -cfg "$tmp/alone.zon" > "$tmp/alone.log" 2>&1; then
  problem "a burrow run alone joined the instances' port"
else
  contains "a burrow run alone does not join the instances' port" "$(cat "$tmp/alone.log")" AddressInUse
fi

# Blue stops: green takes index 0.
steer green '[100, 0]' > /dev/null
kill "$blue"; wait "$blue" 2>/dev/null || true
b_before=$(served green)
for i in $(seq 20); do curl -s -o /dev/null -H 'Connection: close' "http://127.0.0.1:$port/obj/100/x$i"; done
expect "blue stopped, [100, 0]: green, now index 0, answers all 20" "$(( $(served green) - b_before ))" 20

if [ "$problems" -ne 0 ]; then echo "$problems problem(s)"; exit 1; fi
echo "check-steering: all passed"
