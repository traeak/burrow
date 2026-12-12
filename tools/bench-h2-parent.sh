#!/usr/bin/env bash
# HTTP/1.1 against HTTP/2 between two burrows: h2load asks a child burrow,
# which asks a parent burrow for everything, which answers from its
# memory cache. The child is the same in each variant but for how it
# asks the parent:
#
#   h1   HTTP/1.1 (.protocol = .http1), a connection per request at once
#   h2   HTTP/2 by prior knowledge (.http2), a connection per child thread
#   h1s  HTTP/1.1 over TLS
#   h2s  HTTP/2 over TLS (ALPN)
#
#   tools/bench-h2-parent.sh [--cores 4] [--rounds 3] [--only NAME,...]
#                            [--variants h1,h2,h1s,h2s] [--work DIR]
#                            [--quick] [--rev REV | --burrow BIN]
#
# Each scenario (1k and 1m bodies at 64 connections, 1k at 1000) runs
# every variant in turn, in the other order each round, and reports each
# figure's median over the rounds: requests per second, h2load's median
# and p99 request time, the child's and the parent's CPU seconds per 10k
# requests, the most child-to-parent connections seen while measuring,
# and failed requests.
#
# Every measured request reaches the parent and none the origin: h2load
# sends Cache-Control: no-store, which the child honours (it stores
# nothing, collapses nothing) and the parent ignores
# (request_cache_control = false). A run checks both, and says so where
# they did not hold.
#
# CPUs, a physical core at a time: the child N, the parent N, the origin
# the next two, h2load the N after those. The machine is shared: use
# --rounds, and compare CPU per request more than req/s.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
cores=4
rounds=3
only=""
variants="h1 h2 h1s h2s"
work=""
div=1
build_rev=HEAD
burrow_bin=""
while [ $# -gt 0 ]; do
  case $1 in
    --cores) cores=$2; shift 2 ;;
    --rounds) rounds=$2; shift 2 ;;
    --only) only=$2; shift 2 ;;
    --variants) variants=${2//,/ }; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --quick) div=10; shift ;;
    --rev) build_rev=$2; shift 2 ;;
    --burrow) burrow_bin=$2; shift 2 ;;
    -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ $rounds =~ ^[1-9][0-9]*$ ]] || { echo "--rounds takes a count of 1 or more" >&2; exit 2; }
command -v h2load >/dev/null || { echo "h2load is needed (nghttp2)" >&2; exit 2; }
# 1000 at once over HTTP/1.1 takes a descriptor a client and one a
# connection to the parent, in the child: past a soft limit of 1024.
ulimit -n "$(ulimit -Hn)" 2>/dev/null || true
[ "$(ulimit -n)" = unlimited ] || [ "$(ulimit -n)" -ge 4096 ] || echo "warning: open files limited to $(ulimit -n): HTTP/1.1 at 1000 at once may fail" >&2
ncpu=$(nproc)
[ $((cores * 3 + 2)) -le "$ncpu" ] || { echo "--cores $cores needs $((cores * 3 + 2)) CPUs, have $ncpu" >&2; exit 2; }

work=${work:-$(mktemp -d "${TMPDIR:-/tmp}/burrow-bench-h2p.XXXXXX")}
mkdir -p "$work"
mapfile -t order < <(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -k1,1n | cut -d, -f1)
cpus() { local IFS=,; echo "${order[*]:$1:$2}"; } # FIRST COUNT
child_cpus=$(cpus 0 "$cores")
parent_cpus=$(cpus "$cores" "$cores")
origin_cpus=$(cpus $((cores * 2)) 2)
client_cpus=$(cpus $((cores * 2 + 2)) "$cores")
origin_port=18990
parent_port=18991
parent_tls_port=18992
child_port=18993

pids=()
cleanup() { for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT
say() { echo "== $*" >&2; }

if [ -n "$burrow_bin" ]; then
  [ -x "$burrow_bin" ] || { echo "no $burrow_bin" >&2; exit 2; }
  rev="$burrow_bin"; burrow=$burrow_bin
else
  rev=$(git -C "$repo" rev-parse --short "$build_rev")
  say "building burrow $rev (ReleaseFast) into $work/burrow"
  rm -rf "$work/src" && mkdir -p "$work/src"
  git -C "$repo" archive "$rev" | tar -x -C "$work/src"
  (cd "$work/src" && zig build -Doptimize=ReleaseFast -p "$work/burrow") >&2
  burrow=$work/burrow/bin/burrow
fi
for port in $origin_port $parent_port $parent_tls_port $child_port; do
  if ss -ltnH "sport = :$port" | grep -q .; then echo "port $port is in use (a run left behind?)" >&2; exit 1; fi
done

cd "$work"
# Each variant asks the parent at an address of its own (all of
# 127.0.0.0/8 is this machine; burrow listens on all), so its connections
# are told apart from the others' (idle HTTP/1.1 ones stay a while).
declare -A addr=([h1]=127.0.0.1 [h2]=127.0.0.2 [h1s]=127.0.0.3 [h2s]=127.0.0.4)
declare -A pport=([h1]=$parent_port [h2]=$parent_port [h1s]=$parent_tls_port [h2s]=$parent_tls_port)
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1,IP:127.0.0.2,IP:127.0.0.3,IP:127.0.0.4" 2>/dev/null
taskset -c "$origin_cpus" python3 -I "$here/bench-origin.py" "$origin_port" &
pids+=($!)
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$origin_port/count" && break; sleep 0.1; done
origin_count() { curl -s "http://127.0.0.1:$origin_port/count"; }

cat > premap.zon <<EOF
.{ .retry_num = 0, .timeout_ms = 30000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .name = "h1", .from = "http://127.0.0.1:$parent_port", .to = .{.{ .url = "http://127.0.0.1:$origin_port" }} },
     .{ .name = "h2", .from = "http://127.0.0.2:$parent_port", .to = .{.{ .url = "http://127.0.0.1:$origin_port" }} },
     .{ .name = "h1s", .from = "https://127.0.0.3:$parent_tls_port", .to = .{.{ .url = "http://127.0.0.1:$origin_port" }} },
     .{ .name = "h2s", .from = "https://127.0.0.4:$parent_tls_port", .to = .{.{ .url = "http://127.0.0.1:$origin_port" }} },
   } }
EOF
# The parent's memory cache holds every object; requests' no-store is
# ignored (served from it). Its stream limit is above any child's share.
cat > parent.zon <<EOF
.{ .port = $parent_port, .https_port = $parent_tls_port, .management_port = 0, .remap_rules_file = "premap.zon",
   .cert_file = "cert.pem", .key_file = "key.pem", .http2 = true, .request_cache_control = false, .stats_path = "/_stats",
   .cache_size_bytes = 1073741824, .max_connections = 4096, .http2_max_concurrent_streams = 1000 }
EOF
cat > cremap.zon <<EOF
.{ .retry_num = 0, .timeout_ms = 30000, .retry_codes = .{}, .parent_selection = .consistent_hash,
   .rules = .{
     .{ .name = "h1", .from = "http://h1.bench", .to = .{.{ .url = "http://127.0.0.1:$parent_port", .protocol = .http1 }} },
     .{ .name = "h2", .from = "http://h2.bench", .to = .{.{ .url = "http://127.0.0.2:$parent_port", .protocol = .http2 }} },
     .{ .name = "h1s", .from = "http://h1s.bench", .to = .{.{ .url = "https://127.0.0.3:$parent_tls_port", .protocol = .http1 }} },
     .{ .name = "h2s", .from = "http://h2s.bench", .to = .{.{ .url = "https://127.0.0.4:$parent_tls_port", .protocol = .http2 }} },
   } }
EOF
cat > child.zon <<EOF
.{ .port = $child_port, .https_port = 0, .management_port = 0, .remap_rules_file = "cremap.zon",
   .parent_ca_file = "cert.pem", .max_connections = 4096, .parent_request_idle_connection_timeout_ms = 1000 }
EOF

up() { # PORT PID LOG
  for _ in $(seq 100); do
    kill -0 "$2" 2>/dev/null || { echo "exited:" >&2; tail -20 "$3" >&2; exit 1; }
    curl -s -o /dev/null "http://127.0.0.1:$1/" && return 0
    sleep 0.1
  done
  echo "nothing on $1:" >&2; tail -20 "$3" >&2; exit 1
}
taskset -c "$parent_cpus" "$burrow" -cfg parent.zon > parent.log 2>&1 &
parent_pid=$!; pids+=($parent_pid)
up $parent_port $parent_pid parent.log
taskset -c "$child_cpus" "$burrow" -cfg child.zon > child.log 2>&1 &
child_pid=$!; pids+=($child_pid)
up $child_port $child_pid child.log

ticks() { awk '{ print $14 + $15 }' "/proc/$1/stat"; }
hz=$(getconf CLK_TCK)
parent_hits() {
  curl -s "http://127.0.0.1:$parent_port/_stats" | python3 -I -c "import json,sys; print(json.load(sys.stdin)['requests']['mem_hit'])"
}
conns() { ss -tnH state established "( dst = ${addr[$1]}:${pport[$1]} )" | wc -l; } # VARIANT

urls() { # FILE PORT SIZE COUNT
  : > "$1"
  for i in $(seq 0 $(($4 - 1))); do echo "http://127.0.0.1:$2/obj/$3/$i" >> "$1"; done
}
urls u-1k $child_port 1024 200
urls u-1m $child_port 1048576 20
urls w-1k $parent_port 1024 200
urls w-1m $parent_port 1048576 20

# name urls connections requests
scenarios=(
  "1k-c64 u-1k 64 200000"
  "1m-c64 u-1m 64 6000"
  "1k-c1000 u-1k 1000 200000"
)

# The parent's cache, filled once, asking it directly: the child stores
# nothing it is asked through (a stored copy would be served, no-store or
# not). Both its rules reach the same origin URL, one cache key.
for f in w-1k w-1m; do
  h2load --h1 -c 1 -t 1 -n "$(wc -l < $f)" -i $f > /dev/null 2>&1
done

raw=$work/rounds.tsv
printf 'round\tscenario\tvariant\treq/s\tp50-ms\tp99-ms\tchild-cpu/10k\tparent-cpu/10k\tconns\tfailed\tparent-hits\torigin\tsucceeded\n' > "$raw"

run_one() { # ROUND VARIANT NAME URLS C N
  local round=$1 v=$2 name=$3 file=$4 c=$5 n=$6 out
  local hdrs=(-H ":authority: $v.bench" -H "cache-control: no-store")
    # Warm: the connection count, briefly (the child's connections to the
  # parent, its threads' buffers).
  taskset -c "$client_cpus" h2load --h1 -c "$c" -t "$cores" -n $((c * 20)) "${hdrs[@]}" -i "$file" > /dev/null 2>&1 || true
  local c0 p0 h0 o0
  c0=$(ticks $child_pid); p0=$(ticks $parent_pid); h0=$(parent_hits); o0=$(origin_count)
  # The most connections to the parent while measuring.
  (m=0; while :; do k=$(conns "$v"); [ "$k" -gt "$m" ] && m=$k && echo "$m" > "$work/maxconns"; sleep 0.2; done) &
  local sampler=$!
  echo 0 > "$work/maxconns"
  out=$(taskset -c "$client_cpus" h2load --h1 -c "$c" -t "$cores" -n "$n" "${hdrs[@]}" -i "$file" 2>&1) || true
  kill $sampler 2>/dev/null; wait $sampler 2>/dev/null || true
  printf '%s\n' "$out" > "$work/h2load-$v-$name.txt"
  python3 -I - "$out" "$round" "$name" "$v" "$c0" "$(ticks $child_pid)" "$p0" "$(ticks $parent_pid)" "$hz" \
    "$(cat "$work/maxconns")" "$(( $(parent_hits) - h0 ))" "$(( $(origin_count) - o0 ))" >> "$raw" <<'PY'
import re, sys
out, rnd, name, v, c0, c1, p0, p1, hz, conns, hits, origin = sys.argv[1:]
fin = re.search(r"finished in [\d.]+[mu]?s, ([\d.]+) req/s", out)
rq = re.search(r"requests: (\d+) total, \d+ started, (\d+) done, (\d+) succeeded, (\d+) failed", out)
tm = re.search(r"\nrequest\s*:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", out)
def ms(t):
    for unit, f in (("us", 1e-3), ("ms", 1), ("s", 1e3)):
        if t.endswith(unit): return f"{float(t[:-len(unit)]) * f:.2f}"
    return t
if not fin or not rq:
    print(f"{rnd}\t{name}\t{v}\tFAILED: {out.strip().splitlines()[-1] if out.strip() else 'no output'}"); sys.exit()
done = int(rq.group(2)) or 1
cpu = lambda a, b: f"{(int(b) - int(a)) / int(hz) * 10000 / done:.3f}"
print("\t".join([rnd, name, v, f"{float(fin.group(1)):.0f}", ms(tm.group(3)) if tm else "-", ms(tm.group(5)) if tm else "-",
                 cpu(c0, c1), cpu(p0, p1), conns, rq.group(4), hits, origin, rq.group(3)]))
PY
}

selected() { [ -z "$only" ] || [[ ",$only," == *",$1,"* ]]; }
read -r -a fwd <<< "$variants"
rev_v=(); for ((i = ${#fwd[@]} - 1; i >= 0; i--)); do rev_v+=("${fwd[i]}"); done
for round in $(seq "$rounds"); do
  if [ $((round % 2)) = 1 ]; then vs=("${fwd[@]}"); else vs=("${rev_v[@]}"); fi
  for s in "${scenarios[@]}"; do
    read -r name file c n <<< "$s"
    selected "$name" || continue
    n=$((n / div))
    for v in "${vs[@]}"; do
      say "round $round/$rounds: $name $v"
      run_one "$round" "$v" "$name" "$file" "$c" "$n"
    done
  done
done

python3 -I - "$raw" "$variants" <<'PY'
import statistics, sys
raw, variants = sys.argv[1], sys.argv[2].split()
rows = {}
for line in open(raw).read().splitlines()[1:]:
    f = line.split("\t")
    rows.setdefault(f[1], {}).setdefault(f[2], []).append(f[3:])
head = ["scenario", "variant", "req/s", "p50-ms", "p99-ms", "child-cpu/10k", "parent-cpu/10k", "conns", "failed", "child-range"]
print("\t".join(head))
odd = []
for name, by in rows.items():
    for v in variants:
        runs = by.get(v)
        if not runs: continue
        ok = [r for r in runs if not r[0].startswith("FAILED")]
        if not ok:
            print(f"{name}\t{v}\t{runs[-1][0]}"); continue
        med = lambda i, fmt: fmt(statistics.median(float(r[i]) for r in ok)) if all(r[i] != "-" for r in ok) else "-"
        child = [float(r[3]) for r in ok]
        print("\t".join([name, v, med(0, lambda x: f"{x:.0f}"), med(1, lambda x: f"{x:.2f}"), med(2, lambda x: f"{x:.2f}"),
                         med(3, lambda x: f"{x:.3f}"), med(4, lambda x: f"{x:.3f}"), str(max(int(r[5]) for r in ok)),
                         str(sum(int(r[6]) for r in ok)), f"{min(child):.3f}-{max(child):.3f}"]))
        for r in ok:
            if int(r[8]) != 0: odd.append(f"{name} {v}: {r[8]} requests reached the origin")
            # Each request the child passed on, one hit at the parent (the
            # sampler's and stats requests aside, none others ask it).
            if int(r[7]) != int(r[9]): odd.append(f"{name} {v}: the parent had {r[7]} hits for {r[9]} requests")
print()
for o in sorted(set(odd)): print("NOT AS MEANT:", o)
PY
echo
echo "burrow $rev; the child, the parent and h2load had $cores CPUs each; medians of $rounds rounds"
echo "(conns: the most child-to-parent connections seen; each round's rows are in $raw)"
