#!/bin/sh
# End-to-end check of the management port (src/management.zig): it
# listens on 127.0.0.1 only; reads stats, the config and the remap rules;
# a change is written back to the file (ZON or JSON, the old one kept as
# FILE.prev), takes effect at once, and survives a restart; a change that
# changes nothing leaves the file (and its comments) alone; restart-only
# keys are reported; bad changes, bodies not marked JSON and foreign Host
# names are refused, the file untouched and no access log made; every
# answer is no-store; and
# it can be reached through burrow itself, by a remap rule. It outlives
# running out of file descriptors.
#
# usage: tools/check-management.sh   (after `zig build`; needs python3,
# curl, openssl and ss. BURROW=path picks another binary.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=18930
mport=18931
oport=18932
sport=18933 # HTTPS
problems=0
bpid=
opid=
cleanup() {
  [ -n "$bpid" ] && kill "$bpid" 2>/dev/null
  [ -n "$opid" ] && kill "$opid" 2>/dev/null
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

python3 -I "$here/bench-origin.py" $oport &
opid=$!

start() { # CONFIG
  "$burrow" -cfg "$1" >> "$tmp/log" 2>&1 &
  bpid=$!
  for _ in $(seq 50); do
    curl -s -o /dev/null "http://127.0.0.1:$mport/" && return 0
    sleep 0.1
  done
  echo "burrow did not start:"; tail -5 "$tmp/log"; exit 1
}
stop() {
  kill "$bpid"; wait "$bpid" 2>/dev/null || true; bpid=
}
m() { # METHOD PATH [CURL ARGS]: body, then the status on the last line
  method=$1 path=$2; shift 2
  curl -s -X "$method" -w '\n%{http_code}' "$@" "http://127.0.0.1:$mport$path"
}
status() { tail -1; }
body() { sed '$d'; }
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }

cat > "$tmp/burrow.zon" <<EOF
// A hand-written config: its comments stay until the port changes it.
.{
    .port = $port,
    .https_port = 0,
    .management_port = $mport,
    .remap_rules_file = "$tmp/remap.zon",
    .client_idle_timeout_ms = 5000, // idle keep-alive
}
EOF
cat > "$tmp/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_num = 0,
    .timeout_ms = 5000,
    .retry_codes = .{},
    .rules = .{
        .{ .name = "site", .from = "http://site.test:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        // Remote management: through burrow, guarded as any rule is.
        .{ .name = "mgmt", .from = "http://mgmt.test:$port", .to = .{.{ .url = "http://127.0.0.1:$mport" }} },
    },
}
EOF
start "$tmp/burrow.zon"

# One burrow per port: a second is refused, rather than handed half the
# connections (std's reuse_address would set SO_REUSEPORT).
if timeout 5 "$burrow" -cfg "$tmp/burrow.zon" > "$tmp/second" 2>&1; then
  problem "a second burrow on the same ports started"
else
  contains "a second burrow on the same ports is refused" "$(cat "$tmp/second")" "listening on port $port: AddressInUse"
fi

# Only 127.0.0.1.
bound=$(ss -ltnH "sport = :$mport" | awk '{print $4}' | sort -u | tr '\n' ' ')
expect "the management port listens on 127.0.0.1 only" "$bound" "127.0.0.1:$mport "

# Reading.
r=$(m GET /)
expect "GET / answers" "$(echo "$r" | status)" 200
contains "GET / lists the endpoints" "$(echo "$r" | body)" "PATCH /config"
headers=$(curl -s -D - -o /dev/null "http://127.0.0.1:$mport/stats" | tr -d '\r' | tr A-Z a-z)
contains "stats are JSON" "$headers" "content-type: application/json"
contains "stats are no-store" "$headers" "cache-control: no-store"
expect "GET /config is the file's keys" "$(m GET /config | body | json 'sorted(d)')" \
  "['client_idle_timeout_ms', 'https_port', 'management_port', 'port', 'remap_rules_file']"
expect "GET /config/effective has the defaults too" "$(m GET /config/effective | body | json 'd["parent_request_timeout_ms"]')" 30000
expect "GET /remap" "$(m GET /remap | body | json '[r["name"] for r in d["rules"]]')" "['site', 'mgmt']"
expect "GET /remap/rules/site" "$(m GET /remap/rules/site | body | json 'd["to"][0]["url"]')" "http://127.0.0.1:$oport"
expect "an unknown rule is 404" "$(m GET /remap/rules/nope | status)" 404
expect "an unknown path is 404" "$(m GET /nope | status)" 404
expect "a wrong method is 405" "$(m DELETE /config | status)" 405

# A change that changes nothing: the file is left alone, comments and all.
cp "$tmp/burrow.zon" "$tmp/before"
r=$(m PATCH /config -H 'Content-Type: application/merge-patch+json' -d '{"client_idle_timeout_ms": 5000}')
expect "a no-op change answers" "$(echo "$r" | status)" 200
expect "a no-op change says so" "$(echo "$r" | body | json 'd["changed"]')" False
if cmp -s "$tmp/before" "$tmp/burrow.zon"; then ok "a no-op change leaves the file as it was"; else problem "a no-op change rewrote the file"; fi

# Refused: not JSON, a foreign Host, an invalid value, an unknown key.
expect "a body not marked JSON is 415" "$(m PATCH /config -d '{"port": 1}' | status)" 415
expect "a foreign Host is 421" "$(m GET /config -H 'Host: evil.example.com' | status)" 421
# A form on any web page can POST /reload: its browser says from where.
expect "a reload from another site's page is 403" "$(m POST /reload -H 'Origin: http://evil.example.com' | status)" 403
expect "a reload from a page without an origin is 403" "$(m POST /reload -H 'Origin: null' | status)" 403
expect "a reload from another port's page is 403" "$(m POST /reload -H 'Origin: http://127.0.0.1:1' | status)" 403
expect "control: a reload from no page is 200" "$(m POST /reload | status)" 200
r=$(m PATCH /config -H 'Content-Type: application/json' -d '{"share_window_bytes": 10}')
expect "an invalid value is 400" "$(echo "$r" | status)" 400
contains "and says why" "$(echo "$r" | body)" "share_window_bytes"
r=$(m PATCH /config -H 'Content-Type: application/json' -d '{"prot": 1}')
expect "an unknown key is 400" "$(echo "$r" | status)" 400
contains "and names it" "$(echo "$r" | body)" "prot: no such key"
headers=$(curl -s -D - -o /dev/null -X PATCH -H 'Content-Type: application/json' -d '{"prot": 1}' "http://127.0.0.1:$mport/config" | tr -d '\r' | tr A-Z a-z)
contains "errors are no-store too" "$headers" "cache-control: no-store"
if cmp -s "$tmp/before" "$tmp/burrow.zon"; then ok "refused changes leave the file as it was"; else problem "a refused change changed the file"; fi

# A change: written back, in effect at once, the old file kept.
r=$(m PATCH /config -H 'Content-Type: application/merge-patch+json' -d '{"client_idle_timeout_ms": 7000}')
expect "a change answers" "$(echo "$r" | status)" 200
expect "and is in effect" "$(m GET /config/effective | body | json 'd["client_idle_timeout_ms"]')" 7000
expect "and needs no restart" "$(echo "$r" | body | json 'd["restart_required"]')" "[]"
contains "the file is rewritten" "$(cat "$tmp/burrow.zon")" ".client_idle_timeout_ms = 7000,"
if cmp -s "$tmp/before" "$tmp/burrow.zon.prev"; then ok "the old file is kept as .prev"; else problem "no .prev of the old file"; fi
r=$(m PATCH /config -H 'Content-Type: application/json' -d '{"port": 18939}')
expect "a restart-only change is reported" "$(echo "$r" | body | json 'd["restart_required"]')" "['port']"
expect "and the port in effect is still the old one" "$(m GET /config/effective | body | json 'd["port"]')" $port
m PATCH /config -H 'Content-Type: application/json' -d "{\"port\": $port}" > /dev/null

# Rules: put, used at once; deleted.
host() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $1:$port" "http://127.0.0.1:$port/obj/10/x"; }
expect "an unknown site is not served" "$(host new.test)" 404
r=$(m PUT /remap/rules/new -H 'Content-Type: application/json' -d "{\"from\": \"http://new.test:$port\", \"to\": [{\"url\": \"http://127.0.0.1:$oport\"}]}")
expect "PUT a rule" "$(echo "$r" | body | json 'd["rules"]')" 3
expect "the new rule serves" "$(host new.test)" 200
expect "the new rule is last" "$(m GET /remap | body | json '[r["name"] for r in d["rules"]]')" "['site', 'mgmt', 'new']"
warnings() { grep -c "^burrow: warning: rule new: query_string.remap without" "$tmp/log" || true; }
expect "no warning of it" "$(warnings)" 0
r=$(m PUT /remap/rules/new -H 'Content-Type: application/json' -d "{\"from\": \"http://new.test:$port\", \"to\": [{\"url\": \"http://127.0.0.1:$oport\"}], \"query_string\": {\"remap\": true}}")
expect "its parent sees a query the key leaves out: taken" "$(echo "$r" | status)" 200
expect "and warned of in the log" "$(warnings)" 1
expect "DELETE the rule" "$(m DELETE /remap/rules/new | body | json 'd["rules"]')" 2
expect "and it no longer serves" "$(host new.test)" 404
expect "deleting it again is 404" "$(m DELETE /remap/rules/new | status)" 404

# Through burrow, by the mgmt rule.
p() { # METHOD PATH [CURL ARGS]
  method=$1 path=$2; shift 2
  curl -s -X "$method" -w '\n%{http_code}' -H "Host: mgmt.test:$port" "$@" "http://127.0.0.1:$port$path"
}
r=$(p GET /stats)
expect "stats through burrow" "$(echo "$r" | status)" 200
# Each answer counts the request before it: a cached one would repeat.
one=$(p GET /stats | body | json 'd["requests"]')
two=$(p GET /stats | body | json 'd["requests"]')
if [ "$one" != "$two" ]; then ok "management answers are not cached by burrow"; else problem "a management answer was cached: $one"; fi
r=$(p PATCH /config -H 'Content-Type: application/merge-patch+json' -d '{"client_idle_timeout_ms": 8000}')
expect "a change through burrow" "$(echo "$r" | body | json 'd["changed"]')" True
contains "a change is logged" "$(cat "$tmp/log")" "management: $tmp/burrow.zon changed and written"

# A whole file put: written, the old one kept.
cp "$tmp/burrow.zon" "$tmp/before-put"
whole=$(m GET /config | body | python3 -I -c "import json,sys; d=json.load(sys.stdin); d['stats_path']='/_stats'; print(json.dumps(d))")
r=$(echo "$whole" | m PUT /config -H 'Content-Type: application/json' --data-binary @-)
expect "PUT /config with a change" "$(echo "$r" | body | json 'd["changed"]')" True
contains "the file has it" "$(cat "$tmp/burrow.zon")" '.stats_path = "/_stats",'
if cmp -s "$tmp/before-put" "$tmp/burrow.zon.prev"; then ok "and .prev is the file before"; else problem ".prev is not the file before the PUT"; fi

# remap_rules_file moved through /config: /remap follows it.
cp "$tmp/remap.zon" "$tmp/remap2.zon"
r=$(m PATCH /config -H 'Content-Type: application/json' -d "{\"remap_rules_file\": \"$tmp/remap2.zon\"}")
expect "remap_rules_file changes" "$(echo "$r" | body | json 'd["changed"]')" True
m PATCH /remap -H 'Content-Type: application/json' -d '{"timeout_ms": 6000}' > /dev/null
contains "/remap edits the new file" "$(cat "$tmp/remap2.zon")" ".timeout_ms = 6000,"
contains "and not the old one" "$(cat "$tmp/remap.zon")" ".timeout_ms = 5000,"

# Replacing the rules through the very rule that carries the request:
# the mgmt rule removes itself, and still answers.
rules=$(m GET /remap | body | python3 -I -c "import json,sys; d=json.load(sys.stdin); d['rules']=[r for r in d['rules'] if r['name']!='mgmt']; print(json.dumps(d))")
r=$(echo "$rules" | p PUT /remap -H 'Content-Type: application/json' --data-binary @-)
expect "PUT /remap through the rule it removes answers" "$(echo "$r" | status)" 200
expect "and changed it" "$(echo "$r" | body | json 'd["changed"]')" True
expect "the rule is gone" "$(p GET /stats | status)" 404

# SIGHUP still reloads; and the written files load from scratch.
kill -HUP "$bpid"; sleep 0.3
contains "SIGHUP reloads" "$(tail -1 "$tmp/log")" "reloaded: 1 remap rule(s)"
# burrow closes these first, so they linger in TIME_WAIT on its port:
# the restart must bind regardless (SO_REUSEADDR).
for _ in 1 2 3; do
  curl -s -o /dev/null -H "Host: site.test:$port" -H 'Connection: close' "http://127.0.0.1:$port/obj/10/x"
done
stop
[ -n "$(ss -tanH state time-wait "sport = :$port")" ] || echo "note: no TIME_WAIT left on port $port to restart over"
start "$tmp/burrow.zon"
expect "the written files load after a restart" "$(m GET /config/effective | body | json 'd["client_idle_timeout_ms"]')" 8000
expect "with the moved rules file" "$(m GET /remap | body | json 'd["timeout_ms"]')" 6000
expect "and serve" "$(host site.test)" 200
stop

# JSON files are written back as JSON.
cat > "$tmp/burrow.json" <<EOF
{ "port": $port, "https_port": 0, "management_port": $mport, "remap_rules_file": "$tmp/remap.json" }
EOF
m_rules=$(cat <<EOF
{ "parent_selection": "consistent_hash", "retry_num": 0, "timeout_ms": 5000, "retry_codes": [],
  "rules": [ { "name": "site", "from": "http://site.test:$port", "to": [ { "url": "http://127.0.0.1:$oport" } ] } ] }
EOF
)
echo "$m_rules" > "$tmp/remap.json"
start "$tmp/burrow.json"
r=$(m PATCH /remap -H 'Content-Type: application/merge-patch+json' -d '{"parent_selection": "round_robin"}')
expect "a JSON rules file changes" "$(echo "$r" | status)" 200
expect "and is still JSON" "$(json 'd["parent_selection"]' < "$tmp/remap.json")" round_robin

# An access log not there yet is made by the change that names it, and by
# none refused: neither one that cannot be written (FILE.prev is in the
# way) nor, below, one that would end HTTPS. Control: with the log made as
# the change is loaded, the refused ones leave it.
log_to() { m PATCH /config -H 'Content-Type: application/json' -d "{\"access_log\": {\"path\": \"$tmp/$1.log\"}$2}"; }
there() { if [ -e "$tmp/$1.log" ]; then echo yes; else echo no; fi; }
unwritten() { # NAME: a change to log to NAME.log that cannot be written
  rm -rf "$tmp/burrow.json.prev"
  mkdir "$tmp/burrow.json.prev"
  log_to "$1" "" | status
  rmdir "$tmp/burrow.json.prev"
}
lines() { # NAME: the lines for the request in NAME.log, once there are any (10 s at most)
  for _ in $(seq 100); do
    grep -q ' path=/obj/10/x ' "$tmp/$1.log" 2>/dev/null && break
    sleep 0.1
  done
  grep -c ' path=/obj/10/x ' "$tmp/$1.log" 2>/dev/null || true
}
cp "$tmp/burrow.json" "$tmp/before-log"
expect "a change that cannot be written is 500" "$(unwritten refused)" 500
expect "and leaves no access log" "$(there refused)" no
if cmp -s "$tmp/before-log" "$tmp/burrow.json"; then ok "nor changes the file"; else problem "a change not written changed the file"; fi
expect "nor leaves another beside it" "$(find "$tmp" -maxdepth 1 -newer "$tmp/before-log" -type f ! -name log | wc -l | tr -d ' ')" 0
expect "the same change, once it can be" "$(log_to taken "" | status)" 200
host site.test > /dev/null
expect "has its access log, and the request in it" "$(lines taken)" 1
# Rotated: a reload makes the file again.
mv "$tmp/taken.log" "$tmp/taken.log.1"
expect "a reload after the log is renamed" "$(m POST /reload | status)" 200
host site.test > /dev/null
expect "logs to a new file" "$(lines taken)" 1
stop
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=site.test -keyout "$tmp/s.key" -out "$tmp/s.pem" 2> /dev/null
cp "$tmp/before-log" "$tmp/burrow.json"
python3 -I -c '
import json, sys
f = sys.argv[1] + "/burrow.json"
d = json.load(open(f))
d.update(https_port=int(sys.argv[2]), cert_file=sys.argv[1] + "/s.pem", key_file=sys.argv[1] + "/s.key")
json.dump(d, open(f, "w"))' "$tmp" $sport
start "$tmp/burrow.json"
no_https=', "cert_file": null, "key_file": null'
r=$(log_to ending "$no_https")
expect "a change that would end HTTPS is 400" "$(echo "$r" | status)" 400
contains "and says so" "$(echo "$r" | body)" "HTTPS is being served"
expect "and leaves no access log" "$(there ending)" no
stop
export BURROW_TEST_LOG_EARLY=1
start "$tmp/burrow.json"
unset BURROW_TEST_LOG_EARLY
log_to ending "$no_https" > /dev/null
unwritten refused > /dev/null
expect "control: made as the change is loaded, it is left by both" "$(there ending) $(there refused)" "yes yes"
stop
cp "$tmp/before-log" "$tmp/burrow.json"
start "$tmp/burrow.json"

# Out of file descriptors, and then not: the port answers again. Control:
# with one failed accept ending it, it does not.
descriptors() { # LIMIT: burrow's soft limit from now on; those open stay
  python3 -I -c '
import resource, sys
pid, n = int(sys.argv[1]), int(sys.argv[2])
hard = resource.prlimit(pid, resource.RLIMIT_NOFILE)[1]
resource.prlimit(pid, resource.RLIMIT_NOFILE, (n, hard))' "$bpid" "$1"
}
failures() { grep -c "management port $mport: accept: ProcessFdQuotaExceeded" "$tmp/log" || true; }
run_out() { # until an accept has failed; then descriptors again
  before=$(failures)
  descriptors 3
  for _ in $(seq 100); do
    curl -s -m 0.1 -o /dev/null "http://127.0.0.1:$mport/" || true
    [ "$before" -lt "$(failures)" ] && break
  done
  sleep 0.5 # some more tries
  failed=$(($(failures) - before))
  descriptors 1024
}
answers() { # yes, once the port does (5 s at most); else no
  for _ in $(seq 10); do
    [ "$(curl -s -m 0.5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$mport/")" = 200 ] && { echo yes; return; }
    sleep 0.1
  done
  echo no
}
run_out
expect "out of descriptors: said once" "$failed" 1
expect "with some again, the port answers" "$(answers)" yes
for _ in $(seq 100); do # once none has failed for 5 s
  grep -q "management port $mport: accepting again" "$tmp/log" && break
  answers > "$tmp/null"
  sleep 0.1
done
contains "and burrow says so" "$(tail -n 3 "$tmp/log")" "management port $mport: accepting again"
stop
export BURROW_TEST_ACCEPT_ONCE=1
start "$tmp/burrow.json"
unset BURROW_TEST_ACCEPT_ONCE
run_out
expect "control: ended by the first failure ($failed), it does not" "$(answers)" no
expect "while the other port does" "$(host site.test)" 200
stop
start "$tmp/burrow.json"

# JSON nested a million deep: refused, and burrow is still there. Control:
# without the limit, it runs out of stack.
python3 -I -c "n = 1000000; print('{\"a\":' * n + '1' + '}' * n)" > "$tmp/deep"
deep() { m PATCH /config -m 60 -H 'Content-Type: application/json' --data-binary "@$tmp/deep"; }
r=$(deep)
expect "JSON nested too deep is 400" "$(echo "$r" | status)" 400
contains "and says so" "$(echo "$r" | body)" "nested more than 32 deep"
expect "and burrow goes on" "$(m GET /config | status)" 200
stop
export BURROW_TEST_ANY_DEPTH=1
start "$tmp/burrow.json"
unset BURROW_TEST_ANY_DEPTH
deep > /dev/null 2>&1 || true
for _ in $(seq 300); do kill -0 "$bpid" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$bpid" 2>/dev/null; then problem "control: without the limit, burrow still runs"; stop
else ok "control: without the limit, it ends burrow"; wait "$bpid" 2>/dev/null || true; bpid=; fi

if [ $problems -eq 0 ]; then echo "check-management: all passed"; else echo "check-management: $problems problem(s)"; exit 1; fi
