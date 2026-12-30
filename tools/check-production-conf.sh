#!/bin/sh
# End-to-end check of the config docs/production-test.md starts from: the
# files in conf/production/ as they are, but for ports, paths, hosts and
# parents.
#  - As they come, with nothing filled in, burrow refuses them.
#  - Filled in, -check takes them and burrow serves: HTTPS, HTTP/2 and
#    plain HTTP, both rules sharing what is cached, each query apart.
#  - Only GET and HEAD reach the parents. Control: without copy-only.zig a
#    POST does.
#  - The access log has no query. Control: with .query = true it does.
#  - Both stores open, and what was stored is a hit from disk after a
#    restart. One that is no store is left out, named in the log, and
#    missing from the stats.
#
# usage: tools/check-production-conf.sh   (after "zig build"; needs python3,
# curl and openssl. BURROW=path picks another binary; BURROW_IO is passed
# on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
problems=0
bpid=
opid=
cleanup() {
    [ -z "$bpid" ] || kill "$bpid" 2>/dev/null || true
    [ -z "$opid" ] || kill "$opid" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -rf "$T"
}
trap cleanup EXIT INT TERM

ok() { echo "ok: $*"; }
problem() {
    echo "PROBLEM: $*"
    problems=$((problems + 1))
}
expect() { # NAME GOT WANT
    if [ "$2" = "$3" ]; then ok "$1"; else problem "$1: got '$2', want '$3'"; fi
}

set -- $(python3 -I -c '
import socket
s = [socket.socket() for _ in range(4)]
for x in s: x.bind(("127.0.0.1", 0))
print(*[x.getsockname()[1] for x in s])')
http=$1 https=$2 mport=$3 origin=$4

cp "$here"/../conf/production/*.zon "$here"/../conf/production/*.zig "$T/"
cd "$T"
status=0
"$burrow" -check -cfg burrow.zon > unfilled.txt 2>&1 || status=$?
expect "with nothing filled in, it is refused" "$status" 1

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=www.example.com -keyout site.key -out site.pem 2>/dev/null
"$burrow" -format-disk store1 64M > format.txt 2>&1
set_id=$(sed -n 's/.*, set \([0-9a-f]*\)$/\1/p' format.txt)
"$burrow" -format-disk store2 64M -set "$set_id" >> format.txt 2>&1

# Two parents, one server: 127.0.0.1 and 127.0.0.2. It notes what it is
# asked.
cat > origin.py <<'PY'
import http.server, sys
class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        with open("asked", "a") as f: f.write(self.command + " " + self.path + "\n")
        body = ("body of " + self.path).encode()
        self.send_response(200)
        self.send_header("Cache-Control", "max-age=600")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    do_GET = do_HEAD = do_POST = do_DELETE = answer
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), Origin).serve_forever()
PY
: > asked
python3 -I origin.py "$origin" &
opid=$!

sed -i -e "s,\.port = 80\,,.port = $http\,," -e "s,\.https_port = 443\,,.https_port = $https\,," \
    -e "s,\.management_port = 9900\,,.management_port = $mport\,," \
    -e "s,\"FILL-IN\.,\"site.," -e "s,/dev/disk/by-id/FILL-IN-,$T/store," \
    -e "s,/var/lib/burrow/,$T/lib/," -e "s,/var/log/burrow/,$T/log/," burrow.zon
sed -i -e "s,parent\([12]\)\.example\.net,127.0.0.\1:$origin," remap.zon

# The checklist has both directories made first.
mkdir lib log
for d in lib log; do
    rmdir "$d"
    status=0
    "$burrow" -check -cfg burrow.zon > check.txt 2>&1 || status=$?
    expect "without the directory $d, -check refuses it" "$status" 1
    mkdir "$d"
done
status=0
"$burrow" -check -cfg burrow.zon > check.txt 2>&1 || status=$?
expect "filled in, -check takes it" "$status" 0
[ "$status" -eq 0 ] || cat check.txt
# But for the limit on open files, which is this shell's.
expect "  and warns of nothing in it" "$(grep 'burrow: warning:' check.txt | grep -c -v 'max_connections' || true)" 0

stores=2
start() { # until $stores stores are open: tiers open after burrow serves
    "$burrow" -cfg burrow.zon >> burrow.txt 2>&1 &
    bpid=$!
    tries=0
    until curl -sf "http://127.0.0.1:$http/_stats" > stats.json 2>/dev/null && opened; do
        tries=$((tries + 1))
        [ "$tries" -lt 300 ] || { echo "burrow did not start:"; cat burrow.txt; exit 1; }
        sleep 0.1
    done
}
opened() { [ "$(python3 -I -c '
import json
print(len(json.load(open("stats.json"))["caches"][0].get("disk_stores") or []))')" = "$stores" ]; }
stop() {
    kill "$bpid"
    wait "$bpid" 2>/dev/null || true
    bpid=
}
get() { # SCHEME PATH [CURL-ARGS]: the status
    scheme=$1 path=$2
    shift 2
    if [ "$scheme" = https ]; then p=$https; else p=$http; fi
    curl -sk -o body.txt -w '%{http_code}' --connect-to "::127.0.0.1:$p" "$@" "$scheme://www.example.com$path"
}
asked() { grep -c -F -x -e "$1" asked || true; }
# The result of the last request for PATH, once its line is there.
logged() { # PATH COUNT
    tries=0
    until [ "$2" -le "$(grep -c -F " path=$1 " log/access.log || true)" ]; do
        tries=$((tries + 1))
        [ "$tries" -lt 100 ] || break
        sleep 0.1
    done
    grep -F " path=$1 " log/access.log | tail -n 1 | sed 's/.* result=\([a-z_]*\).*/\1/'
}

start
ok "it starts, with both stores"
expect "HTTPS is answered" "$(get https '/a?x=1')" 200
expect "  a miss" "$(logged /a 1)" miss
expect "again" "$(get https '/a?x=1')" 200
expect "  a hit" "$(logged /a 2)" mem_hit
expect "over plain HTTP" "$(get http '/a?x=1')" 200
expect "  a hit too: the rules share the cache" "$(logged /a 3)" mem_hit
expect "the parents were asked once, with the query" "$(asked 'GET /a?x=1')" 1
expect "another query" "$(get https '/a?x=2')" 200
expect "  is another object" "$(cat body.txt)" "body of /a?x=2"
expect "HTTP/2 is spoken" "$(curl -sk --http2 -o body.txt -w '%{http_version}' --connect-to "::127.0.0.1:$https" 'https://www.example.com/a?x=1')" 2
expect "HEAD is answered" "$(get https '/a?x=1' -I)" 200

expect "a POST is refused" "$(get https /p -X POST -d data)" 403
expect "  so is a DELETE" "$(get http /p -X DELETE)" 403
expect "  and the parents have neither" "$(grep -c ' /p$' asked || true)" 0
expect "the access log has the POST" "$(logged /p 2)" answered
expect "  and no query" "$(grep -c 'query=\|x=1' log/access.log || true)" 0

stop
start
expect "after a restart" "$(get https '/a?x=1')" 200
expect "  the store has it" "$(logged /a 7)" disk_hit
expect "  and no parent was asked again" "$(asked 'GET /a?x=1')" 1
stop

# The controls.
sed -i -e '/\.rules_file = "copy-only\.zig"/d' remap.zon
sed -i -e 's/\.query = false/.query = true/' burrow.zon
start
expect "control: without copy-only.zig, a POST" "$(get https /p -X POST -d data)" 200
expect "  reaches a parent" "$(asked 'POST /p')" 1
get https '/c?x=1' > /dev/null
logged /c 1 > /dev/null
expect "control: with .query = true, the query is logged" "$(grep -c 'path=/c query="x=1"' log/access.log || true)" 1
stop

mv store2 aside
head -c 1048576 /dev/zero > store2
stores=1
: > burrow.txt
start
ok "with one that is no store, burrow serves with the other"
expect "  the log names it" "$(grep -c "$T/store2" burrow.txt | sed 's/^[1-9][0-9]*$/yes/')" yes
expect "  the stats have the other alone" "$(python3 -I -c '
import json
print(*[s["path"] for s in json.load(open("stats.json"))["caches"][0]["disk_stores"]])')" "$T/store1"
stop

[ "$problems" -eq 0 ] || { echo "$problems problem(s)"; exit 1; }
echo "conf/production serves as docs/production-test.md says"
