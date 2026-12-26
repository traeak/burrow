#!/bin/sh
# End-to-end check of HTTP/2 to parents against servers other than burrow:
# tools/h2-bad-origin.py, which misbehaves on purpose, and nghttpd (when
# installed). For each kind of trouble: what the client gets, whether the
# next request works, whether the connection was kept or replaced, and
# that nothing broken was cached (a repeat reaches the origin again).
#
# The child runs on one CPU: one thread, so one connection to each parent,
# and "kept or replaced" is the origin's count of connections. It keeps
# nothing over 1 MiB, so bodies past that are passed on as they come (a
# smaller one is read whole first, whatever the client does).
#
#   bad origin: a refused stream is retried (GET and POST); GOAWAY below a
#   stream sends it on a new connection; a reset or a closed connection
#   mid-body, a content-length that disagrees with the DATA, a response
#   without :status, and DATA past the flow-control window all fail the
#   request without caching it; a reset stream's late DATA is discarded
#   and the connection kept; CONTINUATION, padding and trailers are read;
#   a parent allowing one stream gets one at a time; a POST waits for the
#   parent's window.
#   nghttpd (TLS and prior knowledge): bodies of 0 B, 1 B, 70 kB and 5 MiB
#   arrive whole; a POST is echoed back whole; a response before the
#   request body ended (--early-response) is passed on; a burst past its
#   stream limit of 2.
#
# The PING timeout (15 s) is left to src/parent.zig's unit test.
#
# usage: tools/check-h2-origins.sh   (after `zig build`; needs python3 with
# hyperframe and hpack, curl, openssl, taskset and ss; nghttpd optional.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -u

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
bport=18984  # bad origin
tport=18985  # bad origin, tight: one stream, a small window
sport=18986  # bad origin's stats (HTTP/1.1)
nsport=18987 # nghttpd over TLS, --echo-upload
ncport=18988 # nghttpd without TLS, --early-response, 2 streams
cport=18989  # child burrow
problems=0
opid=
nspid=
ncpid=
cpid=
cleanup() {
  for p in $opid $nspid $ncpid $cpid; do kill "$p" 2>/dev/null || true; done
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

for port in $bport $tport $sport $nsport $ncport $cport; do
  if ss -ltnH "sport = :$port" | grep -q .; then echo "port $port is in use (a run left behind?)"; exit 1; fi
done

cd "$tmp"
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null

python3 -I "$here/h2-bad-origin.py" $bport $tport $sport 2> origin.log &
opid=$!
have_nghttpd=false
if command -v nghttpd > /dev/null; then
  have_nghttpd=true
  mkdir htdocs
  : > htdocs/zero
  printf x > htdocs/one
  head -c 70000 /dev/urandom > htdocs/b70k
  head -c 5242880 /dev/urandom > htdocs/b5m
  nghttpd -d "$tmp/htdocs" --echo-upload $nsport key.pem cert.pem > nghttpd-tls.log 2>&1 &
  nspid=$!
  nghttpd -d "$tmp/htdocs" --no-tls --early-response -m 2 $ncport > nghttpd.log 2>&1 &
  ncpid=$!
fi

cat > cremap.zon <<EOF
.{ .retry_num = 0, .timeout_ms = 5000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .name = "bad", .from = "http://m.test", .to = .{.{ .url = "http://127.0.0.1:$bport", .protocol = .http2 }} },
     .{ .name = "tight", .from = "http://t.test", .to = .{.{ .url = "http://127.0.0.1:$tport", .protocol = .http2 }} },
     .{ .name = "ngs", .from = "http://ns.test", .to = .{.{ .url = "https://127.0.0.1:$nsport", .protocol = .http2 }} },
     .{ .name = "ngc", .from = "http://nc.test", .to = .{.{ .url = "http://127.0.0.1:$ncport", .protocol = .http2 }} },
   } }
EOF
cat > child.zon <<EOF
.{ .port = $cport, .management_port = 0, .remap_rules_file = "cremap.zon", .parent_ca_file = "cert.pem", .parent_response_header_bytes = 65536,
   .max_object_bytes = 1048576 }
EOF

up() { # PORT
  for _ in $(seq 50); do
    curl -s -o /dev/null "http://127.0.0.1:$1/" && return 0
    sleep 0.1
  done
  problem "nothing listening on $1"; cat ./*.log; exit 1
}
up $sport
cpu=$(taskset -cp $$ | sed 's/.*: //; s/[,-].*//')
taskset -c "$cpu" "$burrow" -cfg child.zon >> child.log 2>&1 &
cpid=$!
up $cport

ostat() { # PYTHON-EXPRESSION over the bad origin's stats, `s`
  curl -s "http://127.0.0.1:$sport/stats" | python3 -I -c "import json,sys; s=json.load(sys.stdin); print($1)"
}
asked() { ostat "s['requests'].get('$1', 0)"; } # "METHOD PATH": how often it reached the origin
conns() { ostat "s['conns'].get('$1', 0)"; }
# status, then curl's exit (0, or why the body did not arrive whole)
fetch() { # HOST PATH [CURL-ARGS...]
  h=$1; p=$2; shift 2
  code=$(curl -s -o body --max-time 8 -w '%{http_code}' -H "Host: $h" "$@" "http://127.0.0.1:$cport$p")
  echo "$code $?"
}
sha() { sha256sum "$1" | cut -c1-64; }
failed() { # NAME RESULT: a 5xx, or a body that did not arrive whole
  case $2 in
  5*|"200 18"|"200 56"|"200 92") ok "$1 ($2)" ;;
  *) problem "$1: got '$2', want a 5xx or a broken body" ;;
  esac
}

# --- the bad origin ---

expect "a plain 200" "$(fetch m.test /ok/1000) $(wc -c < body)" "200 0 1000"
expect "then a hit" "$(fetch m.test /ok/1000) $(asked 'GET /ok/1000')" "200 0 1"
c0=$(conns $bport)

# Limited for clients only (tools/check-h2.sh): an origin may send a large
# field twice, and does so in a few bytes from its second response on.
expect "a large field sent again and again is taken" "$(fetch m.test /repeats?1)" "200 0"
expect "and once it is all from the header table" "$(fetch m.test /repeats?2)" "200 0"

expect "a refused GET is retried" "$(fetch m.test /refuse-get) $(cat body)" "200 0 after refuse-get"
expect "it reached the origin twice" "$(asked 'GET /refuse-get')" "2"
head -c 50000 /dev/urandom > post.bin
want="50000 $(sha post.bin)"
expect "a refused POST is retried, its body whole" "$(fetch m.test /refuse-post --data-binary @post.bin) $(cat body)" "200 0 $want"
expect "it reached the origin twice" "$(asked 'POST /refuse-post')" "2"
expect "on the same connection" "$(conns $bport)" "$c0"

expect "GOAWAY below a stream: it goes on a new connection" "$(fetch m.test /goaway-get) $(cat body)" "200 0 after goaway-get"
expect "one new connection" "$(conns $bport)" "$((c0 + 1))"
c0=$((c0 + 1))

for p in /rst-mid /close-mid /cl-mismatch /no-status /over-window; do
  # Past the window: a client reading slowly keeps the child's window shut.
  slow=""; [ $p = /over-window ] && slow="--limit-rate 4k"
  r=$(fetch m.test $p $slow)
  # Past the window, what the child holds already takes the slow client
  # longer than curl waits: its reset is checked at the parent below.
  [ $p = /over-window ] && [ "$r" = "200 28" ] && r="200 18"
  failed "$p fails" "$r"
  fetch m.test $p $slow > /dev/null
  expect "$p was not cached (asked again)" "$(asked "GET $p")" "2"
  expect "then the next request works" "$(fetch m.test /ok/7)" "200 0"
done
expect "a frame past the window was sent (twice)" "$(ostat "s['over_window_sent']")" "2"
# §6.9.1: FLOW_CONTROL_ERROR (3), for the stream or the connection.
expect "and the child answered FLOW_CONTROL_ERROR each time" \
  "$(ostat "s['rst_codes'].get('3', 0) + s['goaway_codes'].get('3', 0)")" "2"
# A stream reset, a malformed response and a stream's flow-control error
# are the stream's: the connection stays. Only the two closes replace it.
expect "the connection kept but for /close-mid's two" "$(conns $bport)" "$((c0 + 2))"

c0=$(conns $bport)
r0=$(ostat "s['rst_codes'].get('8', 0)")
curl -s -o /dev/null --max-time 0.5 -H "Host: m.test" "http://127.0.0.1:$cport/slow"
for _ in $(seq 20); do
  r1=$(ostat "s['rst_codes'].get('8', 0)")
  [ "$r1" -gt "$r0" ] && break
  sleep 0.1
done
if [ "$r1" -gt "$r0" ]; then ok "a client gone: the child reset its stream (CANCEL)"; else problem "the child sent no RST_STREAM CANCEL ($r0, $r1)"; fi
sleep 3
expect "the stream's late DATA discarded: the next request works" "$(fetch m.test /ok/8)" "200 0"
expect "on the same connection" "$(conns $bport)" "$c0"

expect "CONTINUATION, padding and trailers" "$(fetch m.test /cont) $(cat body)" "200 0 continued"

i=0; : > codes; pids=""
while [ $i -lt 20 ]; do
  curl -s -o /dev/null -w '%{http_code}\n' --max-time 10 -H "Host: t.test" "http://127.0.0.1:$cport/ok/2000?$i" >> codes &
  pids="$pids $!"; i=$((i + 1))
done
for j in $pids; do wait "$j"; done
expect "a parent allowing one stream: 20 at once" "$(sort codes | uniq -c | awk '{print $2 "x" $1}')" "200x20"
expect "one stream at a time" "$(ostat "s['max_streams'].get('$tport', 0)")" "1"
head -c 200000 /dev/urandom > big.bin
expect "a POST of 200 kB waits for the parent's window (16 KiB, opened after 0.2 s)" "$(fetch t.test /post --data-binary @big.bin) $(cat body)" "200 0 200000 $(sha big.bin)"

# --- nghttpd ---

if $have_nghttpd; then
  for h in ns.test nc.test; do
    for f in zero one b70k b5m; do
      expect "nghttpd $h: /$f whole" "$(fetch $h /$f) $(sha body)" "200 0 $(sha htdocs/$f)"
    done
  done
  head -c 1048576 /dev/urandom > mib.bin
  expect "nghttpd over TLS: a POST of 1 MiB echoed whole" "$(fetch ns.test /one --data-binary @mib.bin) $(sha body)" "200 0 $(sha mib.bin)"
  expect "nghttpd: a response before the request body ended" "$(fetch nc.test /one --data-binary @mib.bin) $(cat body)" "200 0 x"
  i=0; : > codes; pids=""
  while [ $i -lt 40 ]; do
    curl -s -o /dev/null -w '%{http_code}\n' --max-time 10 -H "Host: nc.test" "http://127.0.0.1:$cport/b70k?$i" >> codes &
    pids="$pids $!"; i=$((i + 1))
  done
  for j in $pids; do wait "$j"; done
  expect "nghttpd allowing 2 streams: 40 at once" "$(sort codes | uniq -c | awk '{print $2 "x" $1}')" "200x40"
else
  echo "skipped: nghttpd is not installed"
fi

# --- the child is unharmed ---

start_ms=$(date +%s%3N)
kill "$cpid"; wait "$cpid" 2>/dev/null; cpid=
took=$(( $(date +%s%3N) - start_ms ))
if [ "$took" -lt 3000 ]; then ok "the child exited in $took ms"; else problem "the child took $took ms to exit"; fi
if grep -q "panic\|reached unreachable" child.log; then problem "the child panicked"; fi

if [ $problems -ne 0 ]; then
  echo "--- child.log"; tail -40 child.log
  echo "--- origin.log"; tail -20 origin.log
  echo "$problems problem(s)"
  exit 1
fi
echo "all ok"
