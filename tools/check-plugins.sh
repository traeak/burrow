#!/bin/sh
# End-to-end check of plugins (docs/plugins.md), with the example plugin
# (examples/plugins/stamp.zig): a global plugin and a rule's own run in
# order, in every hook; a rules file calls one (burrow.plugin) and reads
# what it set; a remap answer reaches the client, and a hook's error is a
# 500; a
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

python3 -I "$here/bench-origin.py" $oport &
opid=$!

cat > "$tmp/burrow.zon" <<EOF
.{
    .port = $port,
    .https_port = 0,
    .management_port = $mport,
    .remap_rules_file = "$tmp/remap.zon",
    .plugin_dir = "$tmp/plugins",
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
