#!/bin/sh
# End-to-end check of plugins (docs/plugins.md), with the example plugin
# (examples/plugins/stamp.zig): a global plugin and a rule's own run in
# order, in every hook; a rules file calls one (burrow.plugin) and reads
# what it set; a remap answer reaches the client, and a hook's error is a
# 500; a plugin changes a body: kept and stored within max_object_bytes,
# with its new length, a weak ETag, and revalidated by a 304 to the
# parent's; passed on unstored past it; never for no-transform or a
# content-coded body; once for collapsed requests; a failure before the
# body goes out is a 502, after it a cut connection; a
# reload (SIGHUP) runs the rebuilt library for new requests, and burrow
# unloads the old copy; a config whose plugin does not load is refused and
# the running one kept; plugin_dir is taken up only by a restart.
#
# usage: tools/check-plugins.sh   (after `zig build` and `zig build
# plugins`; needs python3 and curl. BURROW=path picks another binary;
# BURROW_IO=uring runs it on io_uring.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
lib=$here/../zig-out/lib
tmp=$(mktemp -d)
port=18940
mport=18941
oport=18942
problems=0
bpid=
opid=
cleanup() {
  # A process already gone must not stop the rest.
  [ -z "$bpid" ] || kill "$bpid" 2>/dev/null || true
  [ -z "$opid" ] || kill "$opid" 2>/dev/null || true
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
stamps() { # HOST [FIELD [PATH]]: the response's FIELD (X-Stamp) values, comma-separated
  curl -s -m 5 -D - -o /dev/null -H "Host: $1:$port" "http://127.0.0.1:$port${3:-/obj/10/1}" |
    tr -d '\r' | awk -F': ' -v f="$(echo "${2:-x-stamp}" | tr A-Z a-z)" 'tolower($1) == f { printf "%s%s", sep, $2; sep = "," }'
}
copies() { grep -o '/memfd:burrow-plugin-[^ ]*' "/proc/$bpid/maps" | sort -u | wc -l | tr -d ' '; }
reload() { # wait for the log line the reload adds
  n=$(grep -c 'reload' "$tmp/log" || true)
  kill -HUP "$bpid"
  for _ in $(seq 50); do
    [ "$(grep -c 'reload' "$tmp/log" || true)" -gt "$n" ] && return 0
    sleep 0.1
  done
  problem "no reload logged"
}

[ -f "$lib/libstamp.so" ] && [ -f "$lib/libstamp-b.so" ] || { echo "run zig build plugins first"; exit 1; }
mkdir "$tmp/plugins"
cp "$lib/libstamp.so" "$tmp/plugins/stamp.so"

python3 -I "$here/plugin-origin.py" $oport 2> "$tmp/origin.log" &
opid=$!

cat > "$tmp/burrow.zon" <<EOF
.{
    .port = $port,
    .https_port = 0,
    .management_port = $mport,
    .remap_rules_file = "$tmp/remap.zon",
    .plugin_dir = "$tmp/plugins",
    .max_object_bytes = 65536,
}
EOF
cat > "$tmp/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_num = 0,
    .timeout_ms = 5000,
    .retry_codes = .{},
    .plugins = .{ .{ .file = "stamp.so", .config = "global" } },
    .rules = .{
        .{ .name = "own", .from = "http://own.test:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }},
           .plugins = .{ .{ .file = "stamp.so", .config = "own" } } },
        .{ .name = "plain", .from = "http://plain.test:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "rules", .from = "http://rules.test:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }},
           .rules_file = "$tmp/edge.zig" },
        .{ .name = "broken", .from = "http://broken.test:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }},
           .plugins = .{ .{ .file = "stamp.so", .config = "broken-early" }, .{ .file = "stamp.so", .config = "broken-late" },
                         .{ .file = "stamp.so", .config = "whole" } } },
        .{ .name = "ranged", .from = "http://ranged.test:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }},
           .range_miss = .forward },
    },
}
EOF
cat > "$tmp/edge.zig" <<'RULES'
const burrow = @import("burrow");
const stamp = burrow.plugin("stamp.so", .{"from-rules"});
const seen = burrow.state("stamp");

pub fn remap(req: burrow.ClientRequest) void {
    stamp.run();
    req.setHeader("X-Called", "yes");
}

pub fn send_response(resp: burrow.ClientResponse) void {
    resp.setHeader("X-Seen", seen);
}
RULES
"$burrow" -cfg "$tmp/burrow.zon" >> "$tmp/log" 2>&1 &
bpid=$!
for _ in $(seq 50); do
  curl -s -o /dev/null "http://127.0.0.1:$mport/" && break
  sleep 0.1
done

expect "global, then the rule's own" "$(stamps own.test)" "a/global,a/own"
expect "a rule without its own runs the global one" "$(stamps plain.test)" "a/global"
expect "a cache hit is stamped too" "$(stamps own.test)" "a/global,a/own"
expect "a rules file calls a plugin and reads its state" "$(stamps rules.test x-seen)" "from-rules"
expect "which runs only its remap hook there" "$(stamps rules.test)" "a/global"
expect "send_request and read_response ran on the miss" "$(stamps own.test x-stamp-read)" "global:a,own:a"
expect "a hook's error is a 500" \
  "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Host: own.test:$port" -H 'X-Fail: 1' "http://127.0.0.1:$port/obj/10/2")" 500
expect "a remap answer reaches the client" \
  "$(curl -s -m 5 -w ' %{http_code}' -H "Host: own.test:$port" -H 'X-Deny: 1' "http://127.0.0.1:$port/obj/10/1")" "denied by stamp
 403"
expect "one copy loaded" "$(copies)" 1

# Bodies a plugin changes. get HOST PATH [TRANSFORM]: the body in
# $tmp/body, the head in $tmp/head (lower case), curl's exit code out.
get() {
  rc=0
  curl -s -m 10 -D "$tmp/head.raw" -o "$tmp/body" -H "Host: $1:$port" ${3:+-H "X-Transform: $3"} \
    "http://127.0.0.1:$port$2" || rc=$?
  tr -d '\r' < "$tmp/head.raw" | tr A-Z a-z > "$tmp/head"
  echo $rc
}
field() { sed -n "s/^$1: //p" "$tmp/head" | paste -sd, -; }
want() { # SIZE [CHANGED]: the origin's body of SIZE bytes, as the plugin leaves it
  python3 -I -c 'import sys; n = int(sys.argv[1]); b = (b"0123456789abcdef" * (n // 16 + 1))[:n]
sys.stdout.buffer.write(b.replace(b"a", b"aa") if len(sys.argv) > 2 else b)' "$@" > "$tmp/want"
}
same() { cmp -s "$tmp/body" "$tmp/want" && echo same || echo differs; }
count() { curl -s "http://127.0.0.1:$oport/count"; }

want 1000 changed
get own.test /obj/1000/t global > /dev/null
expect "a changed body" "$(same)" same
expect "with its length" "$(field content-length)" "$(wc -c < "$tmp/want" | tr -d ' ')"
expect "and a weak ETag" "$(field etag)" 'w/"1000-t"'
expect "by the plugin that chose to" "$(field x-stamp-transformed)" global
expect "burrow asks the parent for it unencoded" "$(curl -s "http://127.0.0.1:$oport/seen" | cut -d'|' -f1)" identity
n=$(count)
get own.test /obj/1000/t global > /dev/null
expect "stored: a hit has it" "$(same)" same
expect "without asking the parent" "$(count)" "$n"
expect "nor sending its own field" "$(grep -c burrow-transformed-from "$tmp/head")" 0

want 1000
get own.test /notransform/1000/t global > /dev/null
expect "no-transform is left alone" "$(same)" same
get own.test /gzip/1000/t global > /dev/null
expect "so is a content-coded body" "$(same)" same

# Stale at once: revalidated, with the parent's ETag; its 304 keeps the
# changed body.
want 1000 changed
get own.test /reval/1000/t global > /dev/null
n=$(count)
get own.test /reval/1000/t global > /dev/null
expect "a 304 freshens a changed body" "$(same)" same
expect "which is not fetched again" "$(count)" "$n"
expect "asked for with its weak ETag" "$(curl -s "http://127.0.0.1:$oport/seen" | cut -d'|' -f2)" 'W/"1000-t"'
expect "and keeps it weak" "$(field etag)" 'w/"1000-t"'

# Past max_object_bytes: passed on as it is made, not stored.
want 100000 changed
n=$(count)
get own.test /obj/100000/big global > /dev/null
expect "a changed body past max_object_bytes" "$(same)" same
expect "is sent without a length" "$(field transfer-encoding)" chunked
expect "after send_response" "$(field x-stamp)" "a/global,a/own"
get own.test /obj/100000/big global > /dev/null
expect "and is not stored" "$(count)" "$((n + 2))"

# A transform that reads the body whole first (body.readAll).
want 1000 changed
{ printf '[200 text/plain]'; cat "$tmp/want"; } > "$tmp/want2" && mv "$tmp/want2" "$tmp/want"
get broken.test /obj/1000/whole whole > /dev/null
expect "a transform of the whole body" "$(same)" same

# A Range request on a miss is fetched whole where a plugin may change
# bodies (here range_miss = .forward would send it on): the range is of
# the changed body.
want 1000 changed
head -c 30 "$tmp/want" | tail -c 21 > "$tmp/want2" && mv "$tmp/want2" "$tmp/want"
curl -s -m 10 -D "$tmp/head.raw" -o "$tmp/body" -H "Host: ranged.test:$port" -H "X-Transform: global" \
  -H "Range: bytes=9-29" "http://127.0.0.1:$port/obj/1000/range"
expect "a range of a changed body" "$(same)" same
expect "fetched whole" "$(curl -s "http://127.0.0.1:$oport/seen" | cut -d'|' -f3)" ""

# One changed body for every Accept-Encoding: the parent's Vary on it
# does not split it per client.
n=$(count)
curl -s -m 10 -o /dev/null -H "Host: own.test:$port" -H "X-Transform: global" -H "Accept-Encoding: gzip" "http://127.0.0.1:$port/varyae/1000/v"
curl -s -m 10 -o /dev/null -H "Host: own.test:$port" -H "X-Transform: global" -H "Accept-Encoding: br" "http://127.0.0.1:$port/varyae/1000/v"
expect "one body for every Accept-Encoding" "$(count)" "$((n + 1))"

# Collapsed requests: one fetch, one change.
want 50000 changed
n=$(count)
pids=
for i in 1 2 3 4 5; do
  curl -s -m 10 -o "$tmp/col$i" -H "Host: own.test:$port" -H "X-Transform: global" "http://127.0.0.1:$port/obj/50000/col" &
  pids="$pids $!"
done
for p in $pids; do wait "$p" || true; done
expect "collapsed requests make one change" "$(count)" "$((n + 1))"
ok_bodies=0
for i in 1 2 3 4 5; do cmp -s "$tmp/col$i" "$tmp/want" && ok_bodies=$((ok_bodies + 1)); done
expect "and all get it" "$ok_bodies" 5

# A plugin that fails: before anything is sent, a 502; after, the
# connection is cut, never ended as if whole.
get broken.test /obj/100000/early broken-early > /dev/null
expect "a transform failing early is a 502" "$(head -1 "$tmp/head" | cut -d' ' -f2)" 502
rc=$(get broken.test /obj/200000/late broken-late)
expect "one failing late cuts the response" "$([ "$rc" != 0 ] && echo cut || echo "ended ($rc)")" cut
contains "and is logged" "$(cat "$tmp/log")" "changing the body of"

# A rebuilt library, and a reload: new requests run it, the old copy goes.
cp "$lib/libstamp-b.so" "$tmp/plugins/stamp.so.new"
mv "$tmp/plugins/stamp.so.new" "$tmp/plugins/stamp.so"
reload
expect "after a reload, the rebuilt library" "$(stamps own.test)" "b/global,b/own"
expect "in every hook" "$(stamps own.test x-stamp-read /obj/10/3)" "global:b,own:b"
sleep 0.2
expect "the old copy is unloaded" "$(copies)" 1

# A plugin that refuses its config: the reload is refused, the running
# config kept.
sed -i 's/"own" }/"fail" }/' "$tmp/remap.zon"
kill -HUP "$bpid"
sleep 0.5
contains "a plugin refusing its config is reported" "$(cat "$tmp/log")" "ConfigRefused"
expect "and the running config is kept" "$(stamps own.test)" "b/global,b/own"
expect "with one copy loaded" "$(copies)" 1

# plugin_dir is taken up only at a restart: a reload pointing it at
# another directory loads from the running one, and says a restart is
# needed.
sed -i 's/"fail" }/"own" }/' "$tmp/remap.zon"
mkdir "$tmp/other"
cp "$lib/libstamp.so" "$tmp/other/stamp.so"
sed -i "s|$tmp/plugins|$tmp/other|" "$tmp/burrow.zon"
reload
contains "a new plugin_dir needs a restart" "$(cat "$tmp/log")" "'plugin_dir' changed; restart to apply it"
expect "and plugins still load from the running one" "$(stamps own.test)" "b/global,b/own"

# A path outside plugin_dir, through the management port: refused.
r=$(curl -s -w '\n%{http_code}' -X PATCH -H 'Content-Type: application/json' \
  -d '{"plugins": [{"file": "../../tmp/evil.so"}]}' "http://127.0.0.1:$mport/remap")
expect "a plugin outside plugin_dir is refused" "$(echo "$r" | tail -1)" 400
contains "and says why" "$r" "without a /"

echo
if [ "$problems" -eq 0 ]; then echo "all ok"; else echo "$problems problem(s)"; exit 1; fi
