#!/usr/bin/env bash
# What a Common Access Token costs burrow: hits on one 1 KiB object in
# memory, as tools/bench.sh's hit-1k, from a rule that needs no token and
# from rules that do, by signature algorithm, and with a DPoP proof.
#
#   tools/bench-cat.sh --burrow BIN [--cores 4] [--rounds N] [--work DIR]
#                      [--quick] [--perf]
#
# BIN is a ReleaseFast build. Needs h2load, openssl, python3 and curl.
# The proxy gets N CPUs, h2load the N after those and the origin two more,
# taken a physical core at a time, as in bench.sh. Every round runs every
# case, every other round backwards; "plain" runs first and "plain-again"
# last, so that their difference is what the run's noise makes of nothing.
# Each figure is the median of the rounds. One token serves a whole case:
# burrow keeps nothing of a token it checked, so each request pays in full.
#
# Then openssl speed, on the proxy's CPUs, N at once: what a verification
# alone costs on the same CPUs, as busy as burrow keeps them. --perf
# records where burrow's CPU time goes, one case at a time, after that.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
burrow="" cores=4 rounds=1 work="" div=1 perf=""
while [ $# -gt 0 ]; do
  case $1 in
    --burrow) burrow=$2; shift 2 ;;
    --cores) cores=$2; shift 2 ;;
    --rounds) rounds=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --quick) div=10; shift ;;
    --perf) perf=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -x "$burrow" ] || { echo "--burrow needs a ReleaseFast build" >&2; exit 2; }
ncpu=$(nproc)
[ $((cores * 2 + 2)) -le "$ncpu" ] || { echo "--cores $cores needs $((cores * 2 + 2)) CPUs, have $ncpu" >&2; exit 2; }
work=${work:-$(mktemp -d "${TMPDIR:-/tmp}/burrow-bench-cat.XXXXXX")}
mkdir -p "$work"
mapfile -t order < <(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -k1,1n | cut -d, -f1)
cpus() { local IFS=,; echo "${order[*]:$1:$2}"; } # FIRST COUNT
proxy_cpus=$(cpus 0 "$cores")
origin_cpus=$(cpus "$cores" 2)
client_cpus=$(cpus $((cores + 2)) "$cores")
port=18900 origin_port=18901
for p in $port $origin_port; do
  ! ss -ltnH "sport = :$p" | grep -q . || { echo "port $p is in use" >&2; exit 1; }
done
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT

for k in ec client; do
  openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/$k.key"
done
openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/rsa.key"
for k in ec rsa; do openssl pkey -in "$work/$k.key" -pubout -out "$work/$k.pub"; done
openssl rand -base64 32 > "$work/secret"
cat > "$work/cat.zon" <<EOF
.{
    .issuers = .{.{ .iss = "bench", .keys = .{
        .{ .kid = "e", .alg = .es256, .public_key_file = "$work/ec.pub" },
        .{ .kid = "r", .alg = .ps256, .public_key_file = "$work/rsa.pub" },
        .{ .kid = "s", .alg = .hs256, .secret_file = "$work/secret" },
    } }},
    .audience = .{"cdn"},
}
EOF
to=".to = .{.{ .url = \"http://127.0.0.1:$origin_port\" }}"
cat > "$work/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash, .retry_num = 0, .timeout_ms = 30000, .retry_codes = .{},
    .rules = .{
        .{ .name = "plain", .from = "http://plain.bench", $to },
        .{ .name = "cat", .from = "http://cat.bench", .cat = "$work/cat.zon", $to },
    },
}
EOF
cat > "$work/burrow.zon" <<EOF
.{ .port = $port, .https_port = 0, .management_port = 0, .max_connections = 4096, .remap_rules_file = "$work/remap.zon" }
EOF
taskset -c "$origin_cpus" python3 -I "$here/bench-origin.py" $origin_port & pids+=($!)
taskset -c "$proxy_cpus" "$burrow" -cfg "$work/burrow.zon" > "$work/burrow.log" 2>&1 & proxy=$!; pids+=($proxy)

path=/obj/1024/0 url=http://cat.bench/obj/1024/0
get() { curl -s -o /dev/null -w '%{http_code}' "$@" "http://127.0.0.1:$port$path"; }
up=""
for _ in $(seq 100); do [ "$(get -H 'Host: plain.bench')" = 200 ] && { up=1; break; }; sleep 0.1; done
[ -n "$up" ] || { echo "burrow did not start:" >&2; cat "$work/burrow.log" >&2; exit 1; }

sign() { "$burrow" -sign-cat "$work/$1" -alg "$2" -kid "$3" -iss bench -aud cdn -for 86400 -host cat.bench -path /obj/ "${@:4}"; }
es256=$(sign ec.key es256 e) ps256=$(sign rsa.key ps256 r) hs256=$(sign secret hs256 s)
bound=$(sign ec.key es256 e -jkt "$("$burrow" -dpop-jkt "$work/client.key")" -dpop-window 86400)
proof=$("$burrow" -sign-dpop "$work/client.key" -url "$url")
field=CTA-Common-Access-Token
# NAME REQUESTS: about 2 to 4 s each.
cases=("plain 3000000" "hs256 1500000" "es256 250000" "ps256 400000" "es256-dpop 120000" "plain-again 3000000")
fields() { # NAME: sets hdrs
  case $1 in
    plain*) hdrs=("plain.bench") ;;
    hs256) hdrs=("cat.bench" -H "$field: $hs256") ;;
    es256) hdrs=("cat.bench" -H "$field: $es256") ;;
    ps256) hdrs=("cat.bench" -H "$field: $ps256") ;;
    es256-dpop) hdrs=("cat.bench" -H "$field: $bound" -H "DPoP: $proof") ;;
  esac
}
# Every case is let in, and is refused without what it is to check.
for c in "${cases[@]}"; do
  fields "${c% *}"
  got=$(get -H "Host: ${hdrs[0]}" "${hdrs[@]:1}")
  [ "$got" = 200 ] || { echo "${c% *}: $got, not 200" >&2; exit 1; }
done
[ "$(get -H 'Host: cat.bench')" = 403 ] || { echo "no token: not refused" >&2; exit 1; }
[ "$(get -H 'Host: cat.bench' -H "$field: $bound")" = 403 ] || { echo "no proof: not refused" >&2; exit 1; }

load() { # REQUESTS
  taskset -c "$client_cpus" h2load --h1 -c 64 -t "$cores" -n "$1" -H ":authority: ${hdrs[0]}" "${hdrs[@]:1}" "http://127.0.0.1:$port$path" 2>&1
}
ticks() { awk '{ print $14 + $15 }' "/proc/$proxy/stat"; }
origin_count() { curl -s "http://127.0.0.1:$origin_port/count"; }
raw=$work/rounds.tsv
: > "$raw"
asked=$(origin_count)
for round in $(seq "$rounds"); do
  list=("${cases[@]}")
  if [ $((round % 2)) = 0 ]; then
    list=(); for c in "${cases[@]}"; do list=("$c" "${list[@]}"); done
  fi
  for c in "${list[@]}"; do
    read -r name n <<< "$c"
    fields "$name"
    load 2000 > /dev/null
    t0=$(ticks)
    load $((n / div)) > "$work/h2load-$name.txt"
    t1=$(ticks)
    printf '%s\t%s\t%s\t' "$round" "$name" $((t1 - t0)) >> "$raw"
    tr '\n' ' ' < "$work/h2load-$name.txt" >> "$raw"
    echo >> "$raw"
  done
done
[ "$(origin_count)" = "$asked" ] || { echo "requests reached the origin: not hits" >&2; exit 1; }
python3 -I - "$raw" "$(getconf CLK_TCK)" <<'PY'
import collections, re, statistics, sys
rows = collections.defaultdict(list)
def ms(t):
    for u, f in ("us", 1e-3), ("ms", 1), ("s", 1e3):
        if t.endswith(u): return float(t[:-len(u)]) * f
for line in open(sys.argv[1]):
    _, name, ticks, out = line.split("\t", 3)
    rate = re.search(r"finished in \S+, (\S+) req/s", out)
    done = re.search(r"(\d+) succeeded, (\d+) failed, (\d+) errored", out)
    code = re.search(r"status codes: (\d+) 2xx", out)
    tm = re.search(r" request\s*:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", out)
    if not rate or int(done[2]) or int(done[3]) or code[1] != done[1]: sys.exit("%s failed: %s" % (name, out))
    rows[name].append((float(rate[1]), int(ticks) / int(sys.argv[2]) * 1e6 / int(done[1]), ms(tm[3]) if tm else 0, ms(tm[5]) if tm else 0))
base = statistics.median(r[1] for r in rows["plain"])
print("case\treq/s\tcpu-us\tcpu-range\tover-plain-us\tp50-ms\tp99-ms")
for name, rs in rows.items():
    rate, cpu, p50, p99 = (statistics.median(c) for c in zip(*rs))
    print("%s\t%.0f\t%.2f\t%.2f-%.2f\t%+.2f\t%.3f\t%.3f" % (name, rate, cpu, min(r[1] for r in rs), max(r[1] for r in rs), cpu - base, p50, p99))
PY
if [ -n "$perf" ]; then
  for c in es256:250000 ps256:400000 hs256:1500000; do
    fields "${c%:*}"
    load 2000 > /dev/null
    perf record -q -e cycles:u -F 999 -p "$proxy" -o "$work/perf-${c%:*}.data" 2> "$work/perf.log" & pp=$!
    load $((${c#*:} / div)) > /dev/null
    kill -INT $pp; wait $pp || true
    echo "== ${c%:*}: burrow's CPU time in user space"
    perf report -i "$work/perf-${c%:*}.data" --stdio --sort dso 2>/dev/null | grep -v '^#' | grep . || true
  done
fi
kill "$proxy"; wait "$proxy" 2>/dev/null || true
echo "== openssl speed, $cores at once on CPUs $proxy_cpus"
taskset -c "$proxy_cpus" openssl speed -seconds 3 -multi "$cores" ecdsap256 rsa2048 2>/dev/null | grep -A1 -E 'sign +verify|signs +verify' | grep -v '^--'
echo "work: $work"
