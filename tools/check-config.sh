#!/bin/sh
# End-to-end check of burrow -check, which says whether a config would start.
#  - Each config here, good (ZON and JSON) or bad in one way, is given to
#    -check and to a start: both take it, or both refuse it with the same
#    message (a start with a disk tier: once the tier is open).
#  - It writes nothing: the directory is as it was, the access log not
#    created and a tier's noted keys untouched. Control: a start does create
#    the log.
#  - What loads but is likely a mistake is warned of, by both.
#  - The limit on open files is raised as far as it goes, by both.
#  - Beside a burrow serving from the same config and store: good, and that
#    one goes on.
#
# usage: tools/check-config.sh   (after "zig build" and "zig build plugins";
# needs python3, curl and openssl. BURROW=path picks another binary;
# BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
stamp=$here/../zig-out/lib/libstamp.so
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
[ -f "$stamp" ] || { echo "build the example plugin first (zig build plugins)" >&2; exit 1; }
tmp=$(mktemp -d)
problems=0
bpid=
cleanup() {
  if [ -n "$bpid" ]; then kill "$bpid" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  rm -rf "$tmp"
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

# Those meant for other checks (BURROW_TEST_DEVICE) would be warned of.
for v in $(env | grep -o '^BURROW_TEST_[A-Z_]*' || true); do unset "$v"; done

set -- $(python3 -I -c '
import socket
s = [socket.socket() for _ in range(3)]
for x in s: x.bind(("127.0.0.1", 0))
print(*[x.getsockname()[1] for x in s])')
port=$1 https=$2 mport=$3

mkdir "$tmp/run" "$tmp/run/plugins" "$tmp/out"
cd "$tmp/run"
cp "$stamp" plugins/stamp.so
echo "not a library" > plugins/broken.so
for n in one two; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=$n.test -keyout $n.key -out $n.pem 2>/dev/null
done
"$burrow" -format-disk store 64M > /dev/null 2>&1
"$burrow" -format-disk other 64M -cache other > /dev/null 2>&1
head -c 65536 /dev/zero > empty
echo '{ "a": 1 }' > bad-shield.json

# NAME: the config NAME.zon, from the body on stdin, on this run's ports.
config() {
  { echo ".{ .port = $port,"; cat; echo "}"; } > "$1.zon"
}
rule='.name = "r", .parent_selection = .round_robin, .retry_num = 1, .retry_codes = .{502}, .timeout_ms = 5000, .from = "http://a.test", .to = .{.{ .url = "http://127.0.0.1:9" }}'
echo ".{ .rules = .{ .{ $rule } } }" > plain.zon
echo ".{ .plugins = .{ .{ .file = \"stamp.so\", .config = \"g\" } }, .rules = .{ .{ $rule, .rules_file = \"rules.zig\", .slice = true } } }" > full-remap.zon
cat > rules.zig <<'ZIG'
const burrow = @import("burrow");
pub fn remap(req: burrow.ClientRequest) void {
    req.setHeader("X-A", "1");
}
ZIG
sed 's/req.setHeader/req.setHeadr/' rules.zig > typo.zig
sed 's/req.setHeader(.*/req.rmHeader("via");/' rules.zig > via.zig
sed 's/pub fn remap(req: burrow.ClientRequest/pub fn send_request(req: burrow.ServerRequest/; s/req.setHeader(.*/req.setHeader("Via", "1.1 x");/' rules.zig > sent-via.zig
sed 's/"X-A"/"Max-Forwards"/' rules.zig > hops.zig

config full <<ZON
  .https_port = $https, .management_port = $mport, .cert_file = "one.pem", .key_file = "one.key",
  .parent_ca_file = "two.pem", .plugin_dir = "plugins", .stats_path = "/_stats",
  .access_log = .{ .path = "logs/access.log" },
  .disk = .{ .path = "store", .state = "store.state" }, .remap_rules_file = "full-remap.zon",
ZON
mkdir logs
cat > json.json <<JSON
{ "port": $port, "https_port": $https, "cert_file": "one.pem", "key_file": "one.key",
  "disk": { "path": "store" }, "remap_rules_file": "json-remap.json" }
JSON
cat > json-remap.json <<'JSON'
{ "rules": [ { "name": "r", "parent_selection": "round_robin", "retry_num": 1, "retry_codes": [502], "timeout_ms": 5000, "from": "http://a.test", "to": [ { "url": "http://127.0.0.1:9" } ], "rules_file": "rules.zig" } ] }
JSON

plain='.remap_rules_file = "plain.zon",'
# A set of two, and one with a store that is not there: left out.
"$burrow" -format-disk p1 64M > "$tmp/out/format" 2>&1
set_id=$(grep -o 'set [0-9a-f]\{32\}' "$tmp/out/format" | head -n 1 | cut -d' ' -f2)
"$burrow" -format-disk p2 64M -set "$set_id" > /dev/null 2>&1
config pair <<ZON
  $plain .disk = .{ .paths = .{ "p1", "p2" }, .state = "pair.state" },
ZON
config left-out <<ZON
  $plain .disk = .{ .paths = .{ "p1", "p2", "nowhere" }, .state = "pair.state" },
ZON
bad() { # NAME WHY [REMAP], the config's body on stdin: refused with WHY in the message
  config "bad-$1"
  echo "$2" > "bad-$1.why"
  if [ -n "${3:-}" ]; then echo "$3" > "bad-$1-remap.zon"; fi
}
bad unknown-key "unexpected field 'cache_size'" <<ZON
  $plain .cache_size = 1,
ZON
bad syntax "expected expression" <<ZON
  $plain .stats_path = ,
ZON
bad no-remap "nowhere.zon" <<ZON
  .remap_rules_file = "nowhere.zon",
ZON
bad remap-key "unexpected field 'colour'" ".{ .rules = .{ .{ $rule, .colour = 1 } } }" <<ZON
  .remap_rules_file = "bad-remap-key-remap.zon",
ZON
bad rules-typo "typo.zig:3:" ".{ .rules = .{ .{ $rule, .rules_file = \"typo.zig\" } } }" <<ZON
  .remap_rules_file = "bad-rules-typo-remap.zon",
ZON
bad rules-via "burrow writes via itself" ".{ .rules = .{ .{ $rule, .rules_file = \"via.zig\" } } }" <<ZON
  .remap_rules_file = "bad-rules-via-remap.zon",
ZON
bad rules-sent-via "burrow writes Via itself" ".{ .rules = .{ .{ $rule, .rules_file = \"sent-via.zig\" } } }" <<ZON
  .remap_rules_file = "bad-rules-sent-via-remap.zon",
ZON
bad rules-hops "burrow writes Max-Forwards itself" ".{ .rules = .{ .{ $rule, .rules_file = \"hops.zig\" } } }" <<ZON
  .remap_rules_file = "bad-rules-hops-remap.zon",
ZON
bad rules-missing "nowhere.zig" ".{ .rules = .{ .{ $rule, .rules_file = \"nowhere.zig\" } } }" <<ZON
  .remap_rules_file = "bad-rules-missing-remap.zon",
ZON
bad cache-name "cache name 'nvme' not found" ".{ .rules = .{ .{ $rule, .cache_name = \"nvme\" } } }" <<ZON
  .remap_rules_file = "bad-cache-name-remap.zon",
ZON
bad slice-no-disk "slice needs a disk tier" ".{ .rules = .{ .{ $rule, .slice = true } } }" <<ZON
  .remap_rules_file = "bad-slice-no-disk-remap.zon",
ZON
bad plugin "broken.so" ".{ .plugins = .{ .{ .file = \"broken.so\" } }, .rules = .{ .{ $rule } } }" <<ZON
  .plugin_dir = "plugins", .remap_rules_file = "bad-plugin-remap.zon",
ZON
bad key-of-another "key 'two.key'" <<ZON
  $plain .https_port = $https, .cert_file = "one.pem", .key_file = "two.key",
ZON
bad cert-alone "go together" <<ZON
  $plain .cert_file = "one.pem",
ZON
bad parent-ca "nowhere.pem" <<ZON
  $plain .parent_ca_file = "nowhere.pem",
ZON
bad parent-cert-alone "parent_cert_file and parent_key_file go together" <<ZON
  $plain .parent_cert_file = "one.pem",
ZON
bad parent-key-of-another "key 'two.key'" <<ZON
  $plain .parent_cert_file = "one.pem", .parent_key_file = "two.key",
ZON
bad client-ca "nowhere.pem" <<ZON
  $plain .https_port = $https, .cert_file = "one.pem", .key_file = "one.key", .client_ca_file = "nowhere.pem",
ZON
bad shield "bad-shield.json" <<ZON
  $plain .abuse_shield = "bad-shield.json",
ZON
bad memory-split "ram_small_object_bytes" <<ZON
  $plain .cache_size_bytes = 1000000, .ram_small_object_bytes = 900000,
ZON
bad disk-and-disks "both given" <<ZON
  $plain .disk = .{ .path = "store" }, .disks = .{ .{ .path = "other" } },
ZON
bad disk-twice "both name the store 'store'" <<ZON
  $plain .disks = .{ .{ .path = "store" }, .{ .path = "store" } },
ZON
bad disk-unformatted "NotABurrowStore" <<ZON
  $plain .disk = .{ .path = "empty" },
ZON
bad disk-missing "FileNotFound" <<ZON
  $plain .disk = .{ .path = "nowhere" },
ZON
bad disk-label "for cache 'other'" <<ZON
  $plain .disk = .{ .path = "other", .name = "" },
ZON
cp store short
truncate -s 1M short
bad disk-short "'short' (Truncated)" <<ZON
  $plain .disk = .{ .path = "short" },
ZON
bad disk-of-a-set "give the set's .disk.state" <<ZON
  $plain .disk = .{ .path = "p1" },
ZON
bad state-dir "writing the set's state file 'nowhere/set.state': FileNotFound" <<ZON
  $plain .disk = .{ .path = "store", .state = "nowhere/set.state" },
ZON
ln -s nowhere/x.log dangling.log
bad log-dangling "'dangling.log': NOENT" <<ZON
  $plain .access_log = .{ .path = "dangling.log" },
ZON
mkfifo fifo.log
bad log-fifo "'fifo.log': NXIO" <<ZON
  $plain .access_log = .{ .path = "fifo.log" },
ZON
bad log-dir "'nowhere/access.log': NOENT" <<ZON
  $plain .access_log = .{ .path = "nowhere/access.log" },
ZON
bad log-is-dir "'logs': ISDIR" <<ZON
  $plain .access_log = .{ .path = "logs" },
ZON
bad log-sample "sample" <<ZON
  $plain .access_log = .{ .path = "a.log", .sample = 0 },
ZON
bad log-socket "needs a socket path" <<ZON
  $plain .access_log = .{ .path = "unix:" },
ZON
bad ports "port and https_port are both" <<ZON
  $plain .https_port = $port, .cert_file = "one.pem", .key_file = "one.key",
ZON
bad management-port "management_port is" <<ZON
  $plain .management_port = $port,
ZON
# Root may read and write these all the same.
if [ "$(id -u)" != 0 ]; then
  cp one.key secret.key
  touch full.log
  mkdir closed
  cp store readonly
  chmod 000 secret.key full.log
  chmod 444 readonly
  chmod 555 closed
  bad key-unreadable "secret.key" <<ZON
  $plain .https_port = $https, .cert_file = "one.pem", .key_file = "secret.key",
ZON
  bad disk-unwritable "'readonly' (AccessDenied)" <<ZON
  $plain .disk = .{ .path = "readonly" },
ZON
  bad state-dir-unwritable "writing the set's state file 'closed/set.state': AccessDenied" <<ZON
  $plain .disk = .{ .path = "store", .state = "closed/set.state" },
ZON
  bad log-unwritable "'full.log': ACCES" <<ZON
  $plain .access_log = .{ .path = "full.log" },
ZON
  bad log-dir-unwritable "'closed/access.log': ACCES" <<ZON
  $plain .access_log = .{ .path = "closed/access.log" },
ZON
fi

check() { # CONFIG: its exit status, and in $tmp/out/check what it said
  "$burrow" -check -cfg "$1" > "$tmp/out/check" 2>&1 && echo 0 || echo $?
}
start() { # CONFIG: "up", "hung" or its exit status, and in $tmp/out/start what it said
  up=hung
  # A tier opens after the ports, and may end burrow then; or while burrow
  # is still on its way to say that it listens.
  ready="burrow: listening on"
  if grep -q disk "$1"; then ready=": open after"; fi
  # Emptied before the fork: else what the last one said may be taken for
  # this one's, and a kill before the exec is lost (the shell's own trap).
  : > "$tmp/out/start"
  "$burrow" -cfg "$1" > "$tmp/out/start" 2>&1 &
  bpid=$!
  n=0
  while [ $n -lt 100 ]; do
    if grep -q "burrow: listening on" "$tmp/out/start" && grep -q "$ready" "$tmp/out/start"; then
      up=up
      return
    fi
    if ! kill -0 "$bpid" 2>/dev/null; then
      wait "$bpid" && up=0 || up=$?
      bpid=
      return
    fi
    sleep 0.1
    n=$((n + 1))
  done
}
stop() {
  if [ -n "$bpid" ]; then
    kill "$bpid"
    wait "$bpid" 2>/dev/null || true
    bpid=
  fi
}
# Every file, with its size, times and contents.
listing() { find . -type f -printf '%p %s %T@ %C@\n' | sort; find . -type f -readable -exec cksum {} + | sort; }

# The set of two has run (so p1 alone needs its state file).
start pair.zon
stop

# --- nothing written ---
echo "keys a tier noted" > store.state.noted
listing > "$tmp/out/before"
expect "a good config, in ZON" "$(check full.zon)" 0
expect "and it says so" "$(cat "$tmp/out/check")" "burrow: config 'full.zon' is good: 1 remap rule(s), 1 rules file(s), 1 disk tier(s), HTTPS on"
expect "a good config, in JSON" "$(check json.json)" 0
listing > "$tmp/out/after"
expect "nothing is written" "$(cmp "$tmp/out/before" "$tmp/out/after" && echo same)" same
rm store.state.noted

# --- the same verdict as a start ---
for c in full.zon json.json pair.zon left-out.zon; do
  got=$(check "$c")
  start "$c"
  expect "$c: good, and a start takes it too" "$got $up" "0 up"
  stop
done
expect "control: a start creates the access log" "$([ -f logs/access.log ] && echo yes || echo no)" yes
for f in bad-*.zon; do
  case $f in *-remap.zon) continue ;; esac
  got=$(check "$f")
  start "$f"
  stop
  said=$(tail -n 1 "$tmp/out/check")
  if [ "$got" = 1 ] && [ "$up" = 1 ] && [ "$said" = "$(tail -n 1 "$tmp/out/start")" ] &&
    echo "$said" | grep -qF -- "$(cat "${f%.zon}.why")"; then
    ok "refused alike: $said"
  else
    problem "$f (want: $(cat "${f%.zon}.why")): -check: $got, $said; a start: $up, $(tail -n 1 "$tmp/out/start")"
  fi
done

# --- warnings: said by -check and a start alike, and no more than that ---
cat > key.zig <<'ZIG'
const burrow = @import("burrow");
pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("static/")) {
        req.setCacheKey(.{ "http://a.test/", req.path() });
    }
}
ZIG
warned() { # NAME WANT KEYS: whether each warns of a rule with KEYS too
  echo ".{ .rules = .{ .{ $rule, $3 } } }" > "warn-remap.zon"
  config warn <<ZON
  .remap_rules_file = "warn-remap.zon",
ZON
  got=$(check warn.zon)
  start warn.zon
  stop
  for f in check start; do
    got="$got $(grep -c "^burrow: warning: rule r: query_string.remap without" "$tmp/out/$f" || true)"
  done
  expect "$1" "$got $up" "0 $2 $2 up"
}
warned "a query the key leaves out: warned of" 1 '.query_string = .{ .remap = true }'
warned "control: in the key: not" 0 '.query_string = .{ .remap = true, .cache = true }'
warned "with a rules file that sets no key: warned of" 1 '.query_string = .{ .remap = true }, .rules_file = "rules.zig"'
warned "control: with one that sets a key: not" 0 '.query_string = .{ .remap = true }, .rules_file = "key.zig"'
switches() { grep -o "^burrow: warning: BURROW_TEST_[A-Z_]* is set" "$tmp/out/$1" | cut -d' ' -f3 | sort | tr '\n' ' '; }
expect "control: no test switch, no warning" "$(switches check)$(switches start)" ""
export BURROW_TEST_NONE=1 BURROW_TEST_OTHER=
got=$(check warn.zon)
start warn.zon
unset BURROW_TEST_NONE BURROW_TEST_OTHER
stop
expect "each test switch set is named" "$got $(switches check)$(switches start)$up" "0 BURROW_TEST_NONE BURROW_TEST_OTHER BURROW_TEST_NONE BURROW_TEST_OTHER up"

# --- the limit on open files ---
# The soft one is raised to the hard one; a hard one lower than
# max_connections may need, at the default and at one set, is warned of.
# Controls: a hard one just enough; and the soft one left as it is.
cat > "$tmp/limited" <<'SH'
#!/bin/sh
ulimit -S -n "$SOFT"
ulimit -H -n "$HARD"
exec "$BURROW_LIMITED" "$@"
SH
chmod +x "$tmp/limited"
descriptors() { # NAME CONFIG SOFT HARD WARNING LIMIT: as it is once burrow serves
  unlimited=$burrow
  export SOFT="$3" HARD="$4" BURROW_LIMITED="$burrow"
  burrow=$tmp/limited
  got=$(check "$2")
  start "$2"
  now=$(sed -n 's/^Max open files *\([0-9]*\) .*/\1/p' "/proc/$bpid/limits")
  stop
  burrow=$unlimited
  for f in check start; do
    got="$got $(sed -n 's/^burrow: warning: it may open \([0-9]*\) files.* its limit is \([0-9]*\),.*/\1>\2/p' "$tmp/out/$f")"
  done
  expect "$1" "$got $up $now" "0 $5 $5 up $6"
}
config usual <<ZON
  $plain
ZON
config few <<ZON
  $plain .max_connections = 100,
ZON
descriptors "a hard limit just enough for the default: the soft one is raised to it" usual.zon 1024 2112 "" 2112
export BURROW_TEST_KEEP_LIMIT=1
descriptors "control: not raised, it is too low" usual.zon 1024 2112 "2112>1024" 1024
unset BURROW_TEST_KEEP_LIMIT
descriptors "a hard limit too low for the default: warned of" usual.zon 1024 2111 "2112>2111" 2111
descriptors "too low for max_connections = 100: warned of" few.zon 200 263 "264>263" 263
descriptors "control: just enough for it: not" few.zon 200 264 "" 264

# --- beside a burrow that serves ---
start full.zon
expect "beside a burrow serving it: good" "$up $(check full.zon)" "up 0"
# Its one parent is not there: a 502 of burrow's own.
expect "and that one goes on" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H 'Host: a.test' "http://127.0.0.1:$port/x")" 502
stop
expect "with no config, an error" "$("$burrow" -check > /dev/null 2>&1 && echo 0 || echo $?)" 1
chmod -R u+rwx .

if [ "$problems" = 0 ]; then echo "check-config: all passed"; else
  echo "check-config: $problems problem(s)"
  exit 1
fi
