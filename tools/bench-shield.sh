#!/usr/bin/env bash
# What the abuse shield (docs/abuse-shield.md) costs a hit, and what it
# saves hits in a flood: one 1 KiB object in memory, as tools/bench.sh's
# hit-1k.
#
#   tools/bench-shield.sh --burrow BIN [--cores 4] [--rounds N] [--rate 20000]
#                         [--work DIR] [--quick]
#
# BIN is a ReleaseFast build. Needs zig (for bench-sources.zig, which has
# h2load come from several addresses, and bench-flood.zig), h2load, python3
# and curl. burrow, the origin, h2load and the flood each have CPUs of their
# own. Hits, no flood, 64 connections:
#   off, off-again   no shield (first and last of a round: the noise)
#   one              a rule on requests; from 64 addresses
#   one-address      the same, all from one address
#   four             rules on requests, connections and HTTP/2 errors, one
#                    for some addresses, and two trusted ranges
#   trusted          the same, the clients in a trusted range
# Hits from 64 addresses while a flood runs, --rate connections a second:
#   hammer-*         from 1000 addresses, 10 requests a connection, each
#                    address at ten times its limit
#   spread-*         from 4 million addresses, one request each: within the
#                    limit, but far more than the shield has slots
#   calm-*           no flood, for comparison
# each with no shield (-off), one that blocks and closes (-block) or one
# that answers 429 (-reject).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
burrow="" cores=4 rounds=1 work="" div=1 rate=20000
while [ $# -ne 0 ]; do
  case $1 in
    --burrow) burrow=$2; shift 2 ;;
    --cores) cores=$2; shift 2 ;;
    --rounds) rounds=$2; shift 2 ;;
    --rate) rate=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --quick) div=10; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -x "$burrow" ] || { echo "--burrow needs a ReleaseFast build" >&2; exit 2; }
ncpu=$(nproc)
[ $((cores * 3 + 2)) -le "$ncpu" ] || { echo "--cores $cores needs $((cores * 3 + 2)) CPUs, have $ncpu" >&2; exit 2; }
work=${work:-$(mktemp -d "${TMPDIR:-/tmp}/burrow-bench-shield.XXXXXX")}
mkdir -p "$work"
(cd "$here/.." && zig build-lib -dynamic -O ReleaseFast -lc tools/bench-sources.zig -femit-bin="$work/libsources.so" &&
  zig build-exe -O ReleaseFast -lc --dep cast -Mroot=tools/bench-flood.zig -Mcast=src/cast.zig -femit-bin="$work/bench-flood")
mapfile -t order < <(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -k1,1n | cut -d, -f1)
cpus() { local IFS=,; echo "${order[*]:$1:$2}"; } # FIRST COUNT
proxy_cpus=$(cpus 0 "$cores")
origin_cpus=$(cpus "$cores" 2)
client_cpus=$(cpus $((cores + 2)) "$cores")
flood_cpus=$(cpus $((cores * 2 + 2)) "$cores")
origin_port=18901
names=(off one four trusted block reject)
declare -A port=([off]=18900 [one]=18902 [four]=18903 [trusted]=18904 [block]=18905 [reject]=18906)
for p in $origin_port "${port[@]}"; do
  ! ss -ltnH "sport = :$p" | grep -q . || { echo "port $p is in use" >&2; exit 1; }
done
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT

four='.{ .name = "requests", .max_req_rate = 1000000, .actions = .{ .log, .reject } },
    .{ .name = "connections", .max_conn_rate = 1000000, .actions = .{ .log, .close } },
    .{ .name = "h2-errors", .max_h2_error_rate = 1000000, .actions = .{ .log, .block, .close } },
    .{ .name = "partner", .max_req_rate = 1000000, .addresses = .{"192.0.2.0/24"}, .actions = .{.reject} },'
flooded='.{ .name = "good", .max_req_rate = 1000000, .addresses = .{"127.1.0.0/16"}, .actions = .{.close} },
    .{ .name = "requests", .max_req_rate = 20, .req_burst = 2'
shield() { # NAME TRUSTED RULES
  printf '.{ .trusted = .{ %s }, .rules = .{\n    %s\n} }\n' "$2" "$3" > "$work/$1-shield.zon"
}
shield one "" '.{ .name = "requests", .max_req_rate = 1000000, .actions = .{ .log, .reject } },'
shield four '"10.0.0.0/8", "2001:db8::1"' "$four"
shield trusted '"10.0.0.0/8", "127.0.0.0/8"' "$four"
shield block "" "$flooded, .actions = .{ .block, .close } },"
shield reject "" "$flooded, .actions = .{.reject} },"
for n in "${names[@]}"; do
  cat > "$work/$n-remap.zon" <<EOF
.{ .parent_selection = .consistent_hash, .retry_num = 0, .timeout_ms = 30000, .retry_codes = .{},
   .rules = .{ .{ .name = "p", .from = "http://bench.test", .to = .{.{ .url = "http://127.0.0.1:$origin_port" }} } } }
EOF
  file=$work/$n-shield.zon
  [ $n != off ] || file=
  cat > "$work/$n.zon" <<EOF
.{ .port = ${port[$n]}, .https_port = 0, .management_port = 0, .max_connections = 4096, .stats_path = "/_stats",
   .remap_rules_file = "$work/$n-remap.zon", .abuse_shield = "$file" }
EOF
done

taskset -c "$origin_cpus" python3 -I "$here/bench-origin.py" $origin_port & pids+=($!)
declare -A pid
for n in "${names[@]}"; do
  taskset -c "$proxy_cpus" "$burrow" -cfg "$work/$n.zon" > "$work/$n.log" 2>&1 & pid[$n]=$!
  pids+=($!)
done
path=/obj/1024/0
for n in "${names[@]}"; do
  curl -s -o /dev/null --retry 50 --retry-connrefused --retry-delay 1 --interface 127.1.0.1 -H "Host: bench.test" "http://127.0.0.1:${port[$n]}$path"
done

# NAME REQUESTS BURROW FLOOD ADDRESSES
cases=(
  "off 3000000 off - 64" "one 3000000 one - 64" "one-address 3000000 one - 1" "four 3000000 four - 64" "trusted 3000000 trusted - 64"
  "calm-off 2000000 off - 64" "calm-block 2000000 block - 64" "calm-reject 2000000 reject - 64"
  "hammer-off 1000000 off hammer 64" "hammer-block 2000000 block hammer 64" "hammer-reject 1000000 reject hammer 64"
  "spread-off 1000000 off spread 64" "spread-block 1000000 block spread 64"
  "off-again 3000000 off - 64"
)
load() { # REQUESTS
  LD_PRELOAD="$work/libsources.so" BENCH_SOURCES="127.1.0.0 $addresses" \
    taskset -c "$client_cpus" h2load --h1 -c 64 -t "$cores" -n "$1" -H ":authority: bench.test" "http://127.0.0.1:${port[$b]}$path" 2>&1
}
ticks() { awk '{ print $14 + $15 }' "/proc/${pid[$b]}/stat"; }
stats() { curl -s --interface 127.1.0.1 "http://127.0.0.1:${port[$b]}/_stats" | tr -d '\n'; }
raw=$work/rounds.tsv
: > "$raw"
asked=$(curl -s "http://127.0.0.1:$origin_port/count")
for round in $(seq "$rounds"); do
  list=("${cases[@]}")
  if [ $((round % 2)) = 0 ]; then
    list=(); for c in "${cases[@]}"; do list=("$c" "${list[@]}"); done
  fi
  for c in "${list[@]}"; do
    read -r name n b flood addresses <<< "$c"
    fpid=
    : > "$work/flood.json"
    case $flood in
      hammer) from="127.2.0.0 1000 $rate 10" ;;
      spread) from="127.64.0.0 4000000 $rate 1" ;;
    esac
    if [ "$flood" != - ]; then
      # shellcheck disable=SC2086
      taskset -c "$flood_cpus" "$work/bench-flood" "${port[$b]}" $path $from 64 4 2> "$work/flood.json" & fpid=$!
      pids+=("$fpid")
      # Its addresses are blocked, or the table full, by then.
      sleep 4.2
    fi
    load 2000 > /dev/null
    s0=$(stats) t0=$(ticks) w0=$EPOCHREALTIME
    load $((n / div)) > "$work/h2load-$name.txt"
    t1=$(ticks) w1=$EPOCHREALTIME s1=$(stats)
    if [ -n "$fpid" ]; then kill "$fpid"; wait "$fpid" || true; fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t' "$name" $((t1 - t0)) "$w0" "$w1" "$s0" "$s1" "$(cat "$work/flood.json")" >> "$raw"
    tr '\n' ' ' < "$work/h2load-$name.txt" >> "$raw"
    echo >> "$raw"
  done
done
[ "$(curl -s "http://127.0.0.1:$origin_port/count")" = "$asked" ] || { echo "requests reached the origin: not hits" >&2; exit 1; }
python3 -I - "$raw" "$(getconf CLK_TCK)" <<'PY'
import collections, json, re, statistics, sys
rows, floods = collections.defaultdict(list), collections.defaultdict(list)
def ms(t):
    for u, f in ("us", 1e-3), ("ms", 1), ("s", 1e3):
        if t.endswith(u): return float(t[:-len(u)]) * f
for line in open(sys.argv[1]):
    name, cpu, w0, w1, s0, s1, flood, out = line.rstrip("\n").split("\t", 7)
    rate = re.search(r"finished in \S+, (\S+) req/s", out)
    done = re.search(r"(\d+) succeeded, (\d+) failed, (\d+) errored", out)
    code = re.search(r"status codes: (\d+) 2xx", out)
    tm = re.search(r" request\s*:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", out)
    if not rate or int(done[2]) or int(done[3]) or code[1] != done[1]: sys.exit("%s failed: %s" % (name, out))
    s = int(cpu) / int(sys.argv[2])
    rows[name].append((float(rate[1]), s / int(done[1]) * 1e6, s / (float(w1) - float(w0)), ms(tm[3]) if tm else 0, ms(tm[5]) if tm else 0))
    a, b = (json.loads(x)["shield"] for x in (s0, s1))
    if a:
        used = b["requests"]
        d = {k: b[k] - a[k] for k in ("matched", "refused", "blocked", "closed", "rejected")}
        d.update(used=used["used"], blocked_now=b["blocked_now"], untracked=used["untracked"] - a["requests"]["untracked"], evicted=used["evicted"] - a["requests"]["evicted"])
        shield = " ".join("%s=%d" % x for x in d.items())
    else: shield = ""
    floods[name].append((json.loads(flood) if flood else None, shield))
base = statistics.median(r[1] for r in rows["off"])
print("case\treq/s\tcpu-us\tcpu-range\tover-off-us\tcpus-used\tp50-ms\tp99-ms")
for name, rs in rows.items():
    rate, cpu, used, p50, p99 = (statistics.median(c) for c in zip(*rs))
    calm = "-" if floods[name][0][0] else "%+.2f" % (cpu - base)
    print("%s\t%.0f\t%.2f\t%.2f-%.2f\t%s\t%.2f\t%.3f\t%.3f" % (name, rate, cpu, min(r[1] for r in rs), max(r[1] for r in rs), calm, used, p50, p99))
print("\nflood, a second (medians), and the shield's counts in the last round")
for name, fs in floods.items():
    got = [f for f, _ in fs if f]
    med = " ".join("%s=%g" % (k, statistics.median(f[k] for f in got)) for k in got[0]) if got else "none"
    if fs[-1][1] or got: print("%s\t%s\t%s" % (name, med, fs[-1][1]))
PY
echo "work: $work"
