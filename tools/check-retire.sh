#!/bin/sh
# End-to-end check of retiring and idle (src/retire.zig; docs/shared-cache.md,
# "Draining without stopping"), on the management socket:
#
#   - retiring, a response on a kept-alive HTTP/1.1 connection closes it,
#     and a new connection is still served (and closed after its answer);
#   - a connection idle since before the retire is closed after the quiet
#     spell; one connected but not yet asking is not, and is answered;
#   - HTTP/2: a connection with no stream gets GOAWAY (NO_ERROR) and ends;
#     a stream sent while retiring is answered, with a GOAWAY naming
#     2^31-1 and, a round trip (PING) later, one naming it (RFC 9113
#     §6.8), and the connection ends; five streams sent at once on a new
#     connection are all answered, none refused;
#   - DELETE /retire: kept alive again;
#   - idle is reported only once no request waits on a parent, no body is
#     still being read in the background, and no client is connected;
#   - SIGTERM while retiring stops burrow cleanly;
#   - a child burrow asking it over HTTP/2 under load while it retires
#     fails no request: what the retiring parent did not process (streams
#     past its GOAWAY) the child sends again, on a new connection.
#
# With --disk, burrow has a disk tier, and idle waits for what it was
# asked to write; with --remote, the tier is on a cache process, and idle
# waits for this burrow's requests to it.
#
# usage: tools/check-retire.sh [--disk|--remote]   (after `zig build`;
# needs python3, curl, h2load and ss. BURROW=path picks another binary; BURROW_IO=threaded runs it on
# std's threads.)
set -eu
disk=none
case ${1:-} in
  --disk) disk=local ;;
  --remote) disk=remote ;;
  "") ;;
  *) echo "usage: $0 [--disk|--remote]" >&2; exit 2 ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18950
oport=18952
cport=18954
host=site.test:$port
problems=0
bpid=
opid=
cpid_child=
cache_pid=
cleanup() {
  for p in $bpid $opid $cpid_child $cache_pid $(jobs -p); do kill "$p" 2>/dev/null || true; done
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
val() { sed -n "s/^$2=//p" "$1" | head -1; } # FILE KEY
between() { # NAME VALUE LOW HIGH: LOW <= VALUE <= HIGH (seconds)
  if python3 -I -c "import sys; v=sys.argv[1]; sys.exit(0 if v not in ('', 'never') and float(sys.argv[2]) <= float(v) <= float(sys.argv[3]) else 1)" "$2" "$3" "$4"; then
    ok "$1 ($2 s)"
  else
    problem "$1: $2 s, want $3 to $4"
  fi
}

cat > "$tmp/origin.py" <<'EOF'
import http.server, sys, time
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        parts = self.path.strip("/").split("/")
        if parts[0] == "slow":       # /slow/MS: the answer after MS ms
            time.sleep(int(parts[1]) / 1000)
            b = b"slow"
            self.send_response(200)
            self.send_header("Cache-Control", "no-store")
        elif parts[0] == "trickle":  # /trickle/MS/N: 512 KiB over MS ms, cacheable
            n = 512
            self.send_response(200)
            self.send_header("Cache-Control", "max-age=3600")
            self.send_header("Content-Length", str(n * 1024))
            self.end_headers()
            for _ in range(n):
                self.wfile.write(b"x" * 1024)
                self.wfile.flush()
                time.sleep(int(parts[1]) / 1000 / n)
            return
        elif parts[0] == "big":      # /big/N/K: K KiB, cacheable
            b = b"b" * (int(parts[2]) * 1024)
            self.send_response(200)
            self.send_header("Cache-Control", "max-age=3600")
        else:                        # /obj/N
            b = b"object " + parts[-1].encode()
            self.send_response(200)
            self.send_header("Cache-Control", "max-age=3600")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
python3 -I "$tmp/origin.py" $oport &
opid=$!

mkdir "$tmp/run"
cat > "$tmp/burrow.zon" <<EOF
.{
    .port = $port,
    .https_port = 0,
    .management_port = 0,
    .http2 = true,
    .instance_dir = "$tmp/run",
    .remap_rules_file = "$tmp/remap.zon",
    .client_idle_timeout_ms = 60000,
    $(case $disk in
        local) echo ".disk = .{ .path = \"$tmp/store\", .checkpoint_interval_s = 1 }," ;;
        remote) echo ".disk = .{ .path = \"$tmp/store\", .checkpoint_interval_s = 1, .socket = \"$tmp/cache.sock\" }," ;;
      esac)
}
EOF
if [ $disk != none ]; then
  "$burrow" -format-disk "$tmp/store" 256M -avg-object 16K > /dev/null
fi
if [ $disk = remote ]; then
  "$burrow" cache -cfg "$tmp/burrow.zon" > "$tmp/cache.log" 2>&1 &
  cache_pid=$!
  for _ in $(seq 50); do [ -S "$tmp/cache.sock" ] && break; sleep 0.1; done
fi
cat > "$tmp/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_codes = .{},
    .retry_num = 0,
    .timeout_ms = 10000,
    .rules = .{
        .{ .name = "site", .from = "http://$host", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        // What a child sends: the parent's authority as the Host.
        .{ .name = "child", .from = "http://127.0.0.1:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
EOF
mkdir "$tmp/child"
cat > "$tmp/child/burrow.zon" <<EOF
.{
    .port = $cport,
    .https_port = 0,
    .management_port = 0,
    .remap_rules_file = "$tmp/child/remap.zon",
}
EOF
cat > "$tmp/child/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_codes = .{},
    .retry_num = 0,
    .timeout_ms = 10000,
    .rules = .{
        .{ .name = "up", .from = "http://127.0.0.1:$cport", .to = .{.{ .url = "http://127.0.0.1:$port", .protocol = .http2 }} },
    },
}
EOF
sock=$tmp/run/blue/manage.sock
m() { # METHOD PATH [CURL ARGS]: the body
  method=$1 path=$2; shift 2
  curl -s --unix-socket "$sock" -X "$method" "$@" "http://localhost$path"
}
retire() { # [JSON]
  m POST /retire -H 'Content-Type: application/json' -d "${1:-{\}}" > /dev/null
}
state() { m GET /retire | json "d['state']"; }
start() {
  "$burrow" -cfg "$tmp/burrow.zon" -instance blue >> "$tmp/log" 2>&1 &
  bpid=$!
  for _ in $(seq 50); do
    curl -s -o /dev/null --unix-socket "$sock" http://localhost/ && return 0
    sleep 0.1
  done
  echo "burrow did not start:"; tail -5 "$tmp/log"; exit 1
}
client() { # NAME MODE [ARGS]: runs in the background, output in $tmp/NAME
  name=$1 mode=$2; shift 2
  rm -rf "$tmp/$name.d"; mkdir "$tmp/$name.d"
  python3 -I "$here/retire-client.py" "$mode" $port "$host" "$@" > "$tmp/$name" 2>&1 &
}
client_dir() { # MODE NAME ARGS: DIR as the last argument
  mode=$1 name=$2; shift 2
  rm -rf "$tmp/$name.d"; mkdir "$tmp/$name.d"
  python3 -I "$here/retire-client.py" "$mode" $port "$host" "$@" "$tmp/$name.d" > "$tmp/$name" 2>&1 &
}
ready() { # FILE: waits for ready=1 in it, or DIR/ready
  for _ in $(seq 100); do
    { grep -q '^ready=1' "$1" 2>/dev/null || [ -e "$1.d/ready" ]; } && return 0
    sleep 0.05
  done
  problem "client $1 never got ready: $(cat "$1")"
}
curl_conn() { # PATH: the Connection header of a new connection's answer
  curl -s -o /dev/null -D - -H "Host: $host" "http://127.0.0.1:$port$1" | tr -d '\r' | sed -n 's/^[Cc]onnection: //p'
}

start
expect "serving at first" "$(state)" serving
expect "GET /instance says so" "$(m GET /instance | json "d['state']")" serving
expect "kept alive while serving" "$(curl_conn /obj/0)" ""

# Connections made before the retire: an HTTP/1.1 one idle after a
# request, one that will ask again, an HTTP/2 one with no stream, and
# one that will open a stream.
client idle h1idle
client_dir h1two two
client h2idle h2idle
client_dir h2stream h2s
ready "$tmp/idle"; ready "$tmp/two"; ready "$tmp/h2idle"; ready "$tmp/h2s"
expect "the idle connection was kept alive" "$(val "$tmp/idle" connection)" ""
sleep 0.3

t0=$(date +%s.%N)
retire '{"quiet_ms": 1000}'
out=$(m GET /retire)
expect "retiring" "$(echo "$out" | json "d['state']")" retiring
expect "its quiet spell" "$(echo "$out" | json "d['quiet_ms']")" 1000
expect "GET /instance says retiring" "$(m GET /instance | json "d['state']")" retiring

# A new connection, while retiring: answered, then closed.
expect "a new connection: served and closed" "$(curl_conn /obj/7)" close
# One that waits longer than the quiet spell before asking: answered.
client first h1first 1.8
client_dir h2multi h2m
ready "$tmp/h2m"
touch "$tmp/two.d/go" "$tmp/h2s.d/go" "$tmp/h2m.d/go"
wait_clients() {
  for _ in $(seq 100); do
    n=0
    for f in idle two h2idle h2s h2m first; do grep -q "$2" "$tmp/$f" 2>/dev/null && [ "$f" = "$1" ] && n=1; done
    [ $n = 1 ] && return 0
    sleep 0.1
  done
}
for f in idle h2idle; do wait_clients $f '^ended=\|^closed_after='; done
for f in two h2s h2m first; do wait_clients $f '^closed_after=\|^ended=\|^connection='; done
sleep 0.5

expect "kept alive before: a second request's answer closes it" "$(val "$tmp/two" second_connection)" close
expect "  and it is answered" "$(val "$tmp/two" second_status)" 200
case $(val "$tmp/two" closed_after) in never|"") problem "  the connection stayed open" ;; *) ok "  the connection was closed" ;; esac
between "an idle HTTP/1.1 connection closed after the quiet spell" "$(val "$tmp/idle" closed_after)" 0.9 3.5
expect "one connected but not asking for 1.8 s: answered" "$(val "$tmp/first" status)" 200
expect "  and closed after" "$(val "$tmp/first" connection)" close
expect "an idle HTTP/2 connection: GOAWAY NO_ERROR" "$(val "$tmp/h2idle" goaway_code)" 0
expect "  naming no stream" "$(val "$tmp/h2idle" goaway_last)" 0
between "  after the quiet spell" "$(val "$tmp/h2idle" goaway_after)" 0.9 3.5
case $(val "$tmp/h2idle" ended) in never|"") problem "  the HTTP/2 connection did not end" ;; *) ok "  and the connection ended" ;; esac
expect "an HTTP/2 stream while retiring: answered" "$(val "$tmp/h2s" answered)" True
expect "  its body whole" "$(val "$tmp/h2s" body_done)" True
expect "  first a GOAWAY naming 2^31-1" "$(val "$tmp/h2s" goaway_first_last)" 2147483647
expect "  then one naming it as the last" "$(val "$tmp/h2s" goaway_last)" 1
expect "  NO_ERROR" "$(val "$tmp/h2s" goaway_code)" 0
expect "  nothing refused" "$(val "$tmp/h2s" refused)" 0
between "  and the connection ended, without waiting for the quiet spell" "$(val "$tmp/h2s" ended)" 0 0.9
expect "five streams at once on a new connection: all answered" "$(val "$tmp/h2m" answered)" 5
expect "  none refused" "$(val "$tmp/h2m" refused)" 0
expect "  the last GOAWAY names the fifth" "$(val "$tmp/h2m" goaway_last)" 9

# Idle, once everything is done.
for _ in $(seq 50); do [ "$(state)" = idle ] && break; sleep 0.1; done
out=$(m GET /retire)
expect "idle" "$(echo "$out" | json "d['state']")" idle
expect "  no client connection" "$(echo "$out" | json "d['client_connections']")" 0

# A request waiting on its parent: not idle until it is answered.
curl -s -o /dev/null -H "Host: $host" "http://127.0.0.1:$port/slow/1500" &
cpid=$!
sleep 0.4
out=$(m GET /retire)
expect "a request waiting on its parent: not idle" "$(echo "$out" | json "d['state']")" retiring
expect "  one client connection" "$(echo "$out" | json "d['client_connections']")" 1
wait $cpid
for _ in $(seq 50); do [ "$(state)" = idle ] && break; sleep 0.1; done
expect "  idle once it was answered" "$(state)" idle

# A body still read in the background, its client gone: not idle.
curl -s -o /dev/null --max-time 0.3 -H "Host: $host" "http://127.0.0.1:$port/trickle/3000/1" || true
# Its connection ends at burrow's next write to it.
for _ in $(seq 30); do [ "$(m GET /retire | json "d['client_connections']")" = 0 ] && break; sleep 0.1; done
out=$(m GET /retire)
expect "a body read in the background: not idle" "$(echo "$out" | json "d['state']")" retiring
expect "  one background fill" "$(echo "$out" | json "d['background_fills']")" 1
expect "  no client connection" "$(echo "$out" | json "d['client_connections']")" 0
for _ in $(seq 60); do [ "$(state)" = idle ] && break; sleep 0.1; done
expect "  idle once it was read" "$(state)" idle

# With a disk tier: a burst of objects to write, then idle only once
# they are written.
if [ $disk != none ]; then
  for i in $(seq 1 300); do echo "url = \"http://127.0.0.1:$port/big/$i/200\""; echo "output = /dev/null"; done > "$tmp/burst.cfg"
  curl -s -H "Host: $host" --parallel --parallel-max 32 -K "$tmp/burst.cfg" &
  burst=$!
  most=0 seen_idle_early=0
  # Sampled while the burst runs, and after.
  while kill -0 $burst 2>/dev/null; do
    u=$(m GET /retire | json "d['disk_unwritten']")
    [ "$u" -gt "$most" ] && most=$u
  done
  wait $burst || true
  for _ in $(seq 100); do
    out=$(m GET /retire)
    u=$(echo "$out" | json "d['disk_unwritten']")
    st=$(echo "$out" | json "d['state']")
    [ "$u" -gt "$most" ] && most=$u
    [ "$st" = idle ] && [ "$u" -gt 0 ] && seen_idle_early=1
    [ "$st" = idle ] && break
    sleep 0.05
  done
  if [ "$most" -gt 0 ]; then ok "with a disk ($disk): unwritten objects counted during the burst (up to $most)"; else problem "with a disk ($disk): nothing unwritten ever counted"; fi
  expect "  idle once written" "$st" idle
  expect "  never idle with something unwritten" "$seen_idle_early" 0
  written=$(curl -s --unix-socket "$sock" http://localhost/stats | json "sum(c['disk']['written'] for c in d['caches'] if c['disk'])")
  if [ "$written" -ge 300 ]; then ok "  the burst was written ($written objects)"; else problem "  only $written objects written"; fi
fi

# A client that never answers the PING: the last GOAWAY all the same,
# about a second after the first.
m DELETE /retire > /dev/null
client_dir h2noack noack
ready "$tmp/noack"
retire '{"quiet_ms": 5000}'
touch "$tmp/noack.d/go"
for _ in $(seq 100); do grep -q '^ended=' "$tmp/noack" 2>/dev/null && break; sleep 0.1; done
expect "a client never answering the PING: two GOAWAYs" "$(val "$tmp/noack" goaways)" 2
between "  the last about a second after the first" "$(val "$tmp/noack" second_goaway_after)" 0.9 2.5
case $(val "$tmp/noack" ended) in never|"") problem "  the connection did not end" ;; *) ok "  and the connection ended" ;; esac

# The budget: two closes a second, for 20 kept-alive clients asking every
# 50 ms. Every connection closed was told so first; about two a second.
m DELETE /retire > /dev/null
for i in $(seq 20); do client loop$i h1loop 4; done
sleep 0.3
retire '{"quiet_ms": 60000, "closes_per_second": 2}'
for _ in $(seq 100); do
  n=0; for i in $(seq 20); do grep -q '^requests=' "$tmp/loop$i" 2>/dev/null && n=$((n + 1)); done
  [ $n = 20 ] && break; sleep 0.1
done
closed=0 untold=0
for i in $(seq 20); do
  [ "$(val "$tmp/loop$i" closed)" = 1 ] && closed=$((closed + 1))
  [ "$(val "$tmp/loop$i" closed)" = 1 ] && [ "$(val "$tmp/loop$i" told)" = 0 ] && untold=$((untold + 1))
done
expect "at two closes a second: none closed without being told" "$untold" 0
if [ "$closed" -ge 4 ] && [ "$closed" -le 12 ]; then ok "  $closed of 20 closed in about 4 s"; else problem "  $closed of 20 closed in about 4 s, want 4 to 12"; fi

# Cleared: kept alive again.
out=$(m DELETE /retire)
expect "DELETE /retire: serving" "$(echo "$out" | json "d['state']")" serving
expect "  kept alive again" "$(curl_conn /obj/8)" ""
client idle2 h1idle
ready "$tmp/idle2"
sleep 2
expect "  an idle connection is left open" "$(val "$tmp/idle2" closed_after)" ""

# Refusals.
expect "POST /retire without a JSON body: 415" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$sock" -X POST http://localhost/retire)" 415
expect "an unknown key: 400" "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$sock" -X POST -H 'Content-Type: application/json' -d '{"quiet": 1}' http://localhost/retire)" 400
expect "  and not retiring" "$(state)" serving

# A child over HTTP/2 under load while its parent retires: no request
# fails. Every request goes to the parent (no-store).
"$burrow" -cfg "$tmp/child/burrow.zon" > "$tmp/child/log" 2>&1 &
cpid_child=$!
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$cport/slow/0" && break; sleep 0.1; done
expect "the child answers, through the parent" "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$cport/slow/0")" 200
ports() { ss -Htn state established "( dport = :$port )" | awk '{print $3}' | sed 's/.*://' | sort -u; }
load() { # OUT: h2load through the child for 4 s, 128 clients
  h2load --h1 -D 4 -c 128 -m 1 "http://127.0.0.1:$cport/slow/5" > "$1" 2>&1
}
field() { # OUT WORD: the number before WORD on the requests: line
  grep '^requests:' "$1" | tr ',' '\n' | sed -n "s/^ *\([0-9]*\) $2\$/\1/p"
}
# The control: the same load with no retire.
load "$tmp/h2load.base"
base=$(field "$tmp/h2load.base" done)
expect "  the control: all succeeded" "$(field "$tmp/h2load.base" succeeded)" "$base"
load "$tmp/h2load.out" &
lpid=$!
sleep 1
ports > "$tmp/before"
retire '{"quiet_ms": 300}'
sleep 1.5
ports > "$tmp/after"
wait $lpid || true
m DELETE /retire > /dev/null
done_n=$(field "$tmp/h2load.out" done)
status2xx=$(sed -n 's/^status codes: \([0-9]*\) 2xx.*/\1/p' "$tmp/h2load.out")
if [ -n "$done_n" ] && [ "$done_n" -gt 100 ]; then ok "under load: $done_n requests through the child (the control: $base)"; else problem "too few requests: $(grep '^requests:' "$tmp/h2load.out")"; fi
expect "  all succeeded" "$(field "$tmp/h2load.out" succeeded)" "$done_n"
expect "  none failed" "$(field "$tmp/h2load.out" failed)" 0
expect "  none errored" "$(field "$tmp/h2load.out" errored)" 0
expect "  all 2xx" "$status2xx" "$done_n"
if [ $((done_n * 2)) -ge "$base" ]; then ok "  at least half the control's"; else problem "  $done_n requests, the control $base"; fi
new=$(comm -13 "$tmp/before" "$tmp/after" | wc -l)
if [ "$new" -gt 0 ]; then ok "  the child opened $new new connection(s) to the retiring parent"; else problem "  no new connection from the child: the retire was not exercised"; fi
kill "$cpid_child"; wait "$cpid_child" 2>/dev/null || true
cpid_child=

# SIGTERM while retiring.
retire
kill "$bpid"
for _ in $(seq 50); do kill -0 "$bpid" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$bpid" 2>/dev/null; then problem "SIGTERM while retiring: still running after 5 s"; else
  wait "$bpid"; rc=$?
  expect "SIGTERM while retiring: stopped cleanly" "$rc" 0
fi
bpid=

if [ "$problems" -ne 0 ]; then echo "$problems problem(s)"; tail -20 "$tmp/log"; exit 1; fi
echo "check-retire: all passed"
