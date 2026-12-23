#!/bin/sh
# End-to-end check of the keys a rules file sets (docs/rules.md, "Cache
# key" and "Parent key"), each with its control: a rule without them.
#  - A cache key whose query drops some parameters
#    (`sortedQuery().withoutMatching(...)`): requests differing only in
#    those share one stored response, and the parent still gets the whole
#    query. Control: the key with the whole sorted query.
#  - A parent key (`setParentKey`): with three parents chosen by
#    consistent hashing, requests for different paths that share a key go
#    to one parent. Control: hashed by path, they spread. The same under
#    rendezvous hashing.
#  - A header in a cache key, encoded (`.encoded()`): one with a space
#    works, two that would be alike decoded stay apart. Control: not
#    encoded, the space makes the key no key, and the client gets a 500.
#
# usage: tools/check-rules-keys.sh   (after `zig build`; needs python3 and
# curl. BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
T=$(mktemp -d)
bpid= opid=
cleanup() {
    for p in $bpid $opid; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    rm -rf "$T"
}
trap cleanup EXIT INT TERM
problems=0
ok() { echo "ok: $*"; }
problem() { echo "PROBLEM: $*"; problems=$((problems + 1)); }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

# Three origins in one process: each answers with its own port, and logs
# "PORT TARGET" for every request.
cat > "$T/origins.py" <<'PY'
import http.server, sys, threading
log = open(sys.argv[1], "a", buffering=1)
lock = threading.Lock()
def handler(port):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            with lock:
                log.write("%d %s\n" % (port, self.path))
            body = str(port).encode()
            self.send_response(200)
            self.send_header("Cache-Control", "max-age=600")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass
    return H
servers = [http.server.ThreadingHTTPServer(("127.0.0.1", int(p)), handler(int(p))) for p in sys.argv[2:]]
for s in servers[1:]:
    threading.Thread(target=s.serve_forever, daemon=True).start()
servers[0].serve_forever()
PY
o1=$(free_port) o2=$(free_port) o3=$(free_port) port=$(free_port)
python3 -I "$T/origins.py" "$T/origins.log" "$o1" "$o2" "$o3" &
opid=$!
# Listening, before burrow asks: a refused connection is a 502.
for p in "$o1" "$o2" "$o3"; do
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$p/"; do
        i=$((i + 1)); [ $i -lt 100 ] || { echo "FAIL: an origin did not start" >&2; exit 1; }
        sleep 0.05
    done
done

# k.test: the keys; c.test: the control, the same without them.
cat > "$T/keys.zig" <<'ZIG'
const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("q/")) {
        req.setCacheKey(.{ "http://k.test/", req.path(), "?", req.sortedQuery().withoutMatching("^utm_") });
    }
    if (req.path().startsWith("e/")) {
        req.setCacheKey(.{ "http://k.test/", req.path(), "/client=", req.header("X-Client").encoded() });
    }
    if (req.path().matches("^v/([^/]+)/")) |m| {
        req.setParentKey(.{ "v/", m.group(1) });
    }
}
ZIG
cat > "$T/control.zig" <<'ZIG'
const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("q/")) {
        req.setCacheKey(.{ "http://c.test/", req.path(), "?", req.sortedQuery() });
    }
    if (req.path().startsWith("e/")) {
        req.setCacheKey(.{ "http://c.test/", req.path(), "/client=", req.header("X-Client") });
    }
}
ZIG
parents=".{ .url = \"http://127.0.0.1:$o1\" }, .{ .url = \"http://127.0.0.1:$o2\" }, .{ .url = \"http://127.0.0.1:$o3\" }"
cat > "$T/remap.zon" <<ZON
.{ .retry_num = 0, .timeout_ms = 5000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{
       .{ .name = "k", .from = "http://k.test", .to = .{ $parents }, .rules_file = "$T/keys.zig",
          .query_string = .{ .remap = true, .cache = true } },
       .{ .name = "c", .from = "http://c.test", .to = .{ $parents }, .rules_file = "$T/control.zig",
          .query_string = .{ .remap = true, .cache = true } },
       .{ .name = "h", .from = "http://h.test", .to = .{ $parents }, .rules_file = "$T/keys.zig",
          .parent_selection = .rendezvous, .query_string = .{ .remap = true, .cache = true } },
   } }
ZON
cat > "$T/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .remap_rules_file = "$T/remap.zon" }
ZON
"$burrow" -cfg "$T/burrow.zon" > "$T/burrow.log" 2>&1 &
bpid=$!
i=0
until curl -s -o /dev/null "http://127.0.0.1:$port/"; do
    i=$((i + 1)); [ $i -lt 100 ] || { cat "$T/burrow.log"; echo "FAIL: burrow did not start" >&2; exit 1; }
    sleep 0.05
done
get() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $1" "http://127.0.0.1:$port$2"; }
fetches() { grep -c " $1" "$T/origins.log" || true; } # PATH-PREFIX: origin requests for it

# --- a cache key without the tracking parameters ------------------------
# k.test asks for /q/a, the control c.test for /q/b: the origin's log
# tells them apart.
for q in "id=1&utm_source=mail" "utm_campaign=x&id=1" "id=1"; do
    get k.test "/q/a?$q" > /dev/null
    get c.test "/q/b?$q" > /dev/null
done
n=$(fetches "/q/a?")
cn=$(fetches "/q/b?")
[ "$n" = 1 ] && ok "a key without utm_ parameters: three requests, one fetch" || problem "query filter: $n origin fetches for /q/a, want 1: $(grep ' /q/a' "$T/origins.log" | tr '\n' ' ')"
[ "$cn" = 3 ] && ok "control: a key with the whole query: three fetches" || problem "control: $cn origin fetches for /q/b, want 3"
grep -q " /q/a?id=1&utm_source=mail\$" "$T/origins.log" && ok "the parent got the whole query" || problem "the parent did not get the whole query: $(grep ' /q/a' "$T/origins.log" | head -1)"

# --- a header in the key, encoded ----------------------------------------
as() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $1" -H "X-Client: $3" "http://127.0.0.1:$port$2"; }
got="$(as k.test /e/a "app 2") $(as k.test /e/a "app 2") $(as k.test /e/a "app%202")"
n=$(fetches "/e/a")
[ "$got $n" = "200 200 200 2" ] && ok "an encoded header in the key: a space works, and 'app%202' is another key" || problem "encoded: got '$got' and $n fetches, want three 200s and 2"
got="$(as c.test /e/b "app 2") $(as c.test /e/b app2)"
[ "$got" = "500 200" ] && ok "control: not encoded, a space makes a 500" || problem "control: not encoded: got '$got', want '500 200'"

# --- a parent key -------------------------------------------------------
# Without a key of its own, a /v/ object is keyed on the first parent's
# URL, the same for both rules: the control's carry a query to differ.
for n in $(seq 1 24); do get k.test "/v/abc/seg-$n.ts" > /dev/null; get c.test "/v/abc/seg-$n.ts?r=c" > /dev/null; done
k_parents=$(grep " /v/abc/.*\.ts\$" "$T/origins.log" | cut -d' ' -f1 | sort -u | wc -l)
c_parents=$(grep " /v/abc/.*?r=c\$" "$T/origins.log" | cut -d' ' -f1 | sort -u | wc -l)
[ "$(grep -c " /v/abc/" "$T/origins.log")" = 48 ] || problem "parent key: $(grep -c " /v/abc/" "$T/origins.log") fetches, want 48"
[ "$k_parents" = 1 ] && ok "24 paths with one parent key went to one parent" || problem "parent key: 24 paths went to $k_parents parents"
[ 2 -le "$c_parents" ] && ok "control: hashed by path, they went to $c_parents parents" || problem "control: hashed by path, all went to one parent: the check does not see the key"

# --- the same under rendezvous hashing ----------------------------------
# Keyed apart from the others by a query of their own.
for n in $(seq 1 24); do get h.test "/v/abc/seg-$n.ts?r=hk" > /dev/null; get h.test "/w/abc/seg-$n.ts?r=hp" > /dev/null; done
hk=$(grep " /v/abc/.*?r=hk\$" "$T/origins.log" | cut -d' ' -f1 | sort -u | wc -l)
hp=$(grep " /w/abc/.*?r=hp\$" "$T/origins.log" | cut -d' ' -f1 | sort -u | wc -l)
[ "$hk" = 1 ] && ok "rendezvous: 24 paths with one parent key went to one parent" || problem "rendezvous: 24 paths with one parent key went to $hk parents"
[ 2 -le "$hp" ] && ok "rendezvous, control: hashed by path, they went to $hp parents" || problem "rendezvous, control: hashed by path, all went to one parent"

if [ "$problems" = 0 ]; then echo "check-rules-keys: all passed"; else echo "check-rules-keys: $problems problem(s)"; exit 1; fi
