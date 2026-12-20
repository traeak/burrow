#!/usr/bin/env bash
# Compares burrow with ATS under the same load: the same origin, objects,
# client (h2load, HTTP/1.1), cores and cache sizes.
#
#   tools/bench.sh --ats /tmp/ats-release [--cores 4] [--only NAME,...]
#                  [--work DIR] [--quick] [--rev REV | --burrow BIN]
#                  [--proxies ats,burrow] [--rounds N] [--stores N]
#                  [--client h1|h1s|h2s] [--sizes FILE]
#
# --rev builds that commit of burrow (default HEAD); --burrow BIN uses a
# binary already built instead (say, of uncommitted work: build it
# ReleaseFast). --proxies burrow (or ats) runs only that one; with
# burrow alone, --ats is not needed.
# --stores N splits burrow's disk cache into a set of N stores
# (.disk.paths), together the size of the one store it has otherwise.
# --quick sends a tenth of the requests, to check the setup.
# --client is how h2load asks the proxy: h1 HTTP/1.1 in the clear (the
# default), h1s HTTP/1.1 over TLS, h2s HTTP/2 over TLS (ALPN h2, one
# stream at a time on each connection, as h1's one request). Over TLS both
# proxies serve a self-signed certificate made for the run, and the
# origin is still asked in the clear; a run whose client did not get the
# protocol asked for fails.
# --sizes FILE adds mix-mem and mix-disk: hits on objects of mixed sizes,
# taken from FILE, bytes transferred, one transfer a line, as a log has
# them. See "mix-mem" below.
# --rounds N runs the whole sweep N times (default 1), the proxies in
# turn first, and reports each figure's median: anything else on the
# machine then shows in one round, not in every result.
#
# Each scenario warms the cache, and the proxy at the measured connection
# count, then measures: requests per second,
# MB/s, median, p99 and max request time, the proxy's CPU seconds per 10k
# requests, its RSS, and how many requests reached the origin while
# measuring (0 for a hit scenario, or it isn't measuring hits).
# other-cpu is how many CPUs other programs used during the scenario,
# anywhere on the machine: all CPUs' busy time less the proxy's, the
# origin's, h2load's and the helpers', and kernel threads'. Short-lived
# processes, as a test suite runs, count too. Only root can keep them
# off the benchmark's CPUs, and where they land there, the proxy's or
# h2load's threads wait a time slice for them: p99 and req/s get worse,
# CPU per request does not. A run where a round's other-cpu reaches 0.5
# says so at the end.
#
# CPUs: the proxy gets N, the origin the next two, h2load the N after
# those, taken a physical core at a time (hyperthread siblings together).
# hit-1m's and mix-*'s h2load gets up to 2N (what is left): with N, taking in 1 MiB
# responses held both proxies to the same ~24k req/s at half their CPU. burrow is built ReleaseFast into the work directory;
# ATS must be a release build (an -O0 one makes the comparison
# meaningless). Both get a disk cache: ATS a span file, burrow a store.
#
# Results, and why some scenarios vary, are in docs/benchmarks.md. With
# both proxies, a run ends by charting burrow's CPU per request against
# ATS's (tools/bench-chart.py) in the work directory's benchmarks-cpu.svg.
#
# The numbers compare the two on this machine; everything shares one
# box, so they are not capacities. Disk-hit scenarios read through the
# page cache unless it is dropped (needs root; not done here).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
ats=""
cores=4
only=""
work=""
div=1
build_rev=HEAD
burrow_bin=""
proxies="ats burrow"
rounds=1
stores=1
client_mode=h1
sizes=""
while [ $# -gt 0 ]; do
  case $1 in
    --ats) ats=$2; shift 2 ;;
    --cores) cores=$2; shift 2 ;;
    --only) only=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --quick) div=10; shift ;;
    --rev) build_rev=$2; shift 2 ;;
    --burrow) burrow_bin=$2; shift 2 ;;
    --proxies) proxies=${2//,/ }; shift 2 ;;
    --rounds) rounds=$2; shift 2 ;;
    --stores) stores=$2; shift 2 ;;
    --client) client_mode=$2; shift 2 ;;
    --sizes) sizes=$2; shift 2 ;;
    -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ $rounds =~ ^[1-9][0-9]*$ ]] || { echo "--rounds takes a count of 1 or more, not $rounds" >&2; exit 2; }
[[ $stores =~ ^[1-9][0-9]*$ ]] || { echo "--stores takes a count of 1 or more, not $stores" >&2; exit 2; }
# h2load's protocol flags, the ALPN it must get, and the scheme and port
# of the proxy's side it asks.
case $client_mode in
  h1) proto=(--h1) alpn="" ;;
  h1s) proto=(--h1) alpn=http/1.1 ;;
  h2s) proto=() alpn=h2 ;;
  *) echo "--client takes h1, h1s or h2s, not $client_mode" >&2; exit 2 ;;
esac
zig_dsl=""
if [[ " $proxies " == *" ats "* ]]; then
  [ -n "$ats" ] || { echo "usage: $0 --ats ATS_PREFIX [--cores N] [--only NAME,...] [--work DIR]" >&2; exit 2; }
  [ -x "$ats/bin/traffic_server" ] || { echo "no $ats/bin/traffic_server" >&2; exit 2; }
  zig_dsl=$(find "$ats" -name zig_dsl.so -print -quit)
fi
[ -z "$sizes" ] || [ -r "$sizes" ] || { echo "cannot read $sizes" >&2; exit 2; }
command -v h2load >/dev/null || { echo "h2load is needed (nghttp2)" >&2; exit 2; }
ncpu=$(nproc)
[ $((cores + 2 + cores)) -le "$ncpu" ] || { echo "--cores $cores needs $((cores * 2 + 2)) CPUs, have $ncpu" >&2; exit 2; }

work=${work:-$(mktemp -d "${TMPDIR:-/tmp}/burrow-bench.XXXXXX")}
mkdir -p "$work"
# CPUs in physical-core order (hyperthread siblings next to each other),
# so the proxy, origin and client each get whole cores, never sharing one.
mapfile -t order < <(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -k1,1n | cut -d, -f1)
cpus() { local IFS=,; echo "${order[*]:$1:$2}"; } # FIRST COUNT
proxy_cpus=$(cpus 0 "$cores")
origin_cpus=$(cpus "$cores" 2)
client_cpus=$(cpus $((cores + 2)) "$cores")
wide_n=$(( ncpu - cores - 2 < cores * 2 ? ncpu - cores - 2 : cores * 2 ))
wide_cpus=$(cpus $((cores + 2)) "$wide_n")
origin_port=18901
proxy_port=18900
tls_port=18943
if [ -n "$alpn" ]; then scheme=https front_port=$tls_port; else scheme=http front_port=$proxy_port; fi
disk_size=2G
disk_bytes=$((2 << 30))

pids=()
cleanup() { for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT

say() { echo "== $*" >&2; }

# --- builds and the origin ---

# From the committed HEAD, not the working tree: the numbers belong to a
# commit, and work in progress doesn't break the build.
if [ -n "$burrow_bin" ]; then
  [ -x "$burrow_bin" ] || { echo "no $burrow_bin" >&2; exit 2; }
  rev="$burrow_bin"
  burrow=$burrow_bin
else
  rev=$(git -C "$repo" rev-parse --short "$build_rev")
  say "building burrow $rev (ReleaseFast) into $work/burrow"
  rm -rf "$work/src" && mkdir -p "$work/src"
  git -C "$repo" archive "$rev" | tar -x -C "$work/src"
  # Revisions from before the ATS tier went build against ../cyclone.
  if [ -d "$repo/../cyclone" ]; then ln -sfn "$(cd "$repo/../cyclone" && pwd)" "$work/cyclone"; fi
  (cd "$work/src" && zig build -Doptimize=ReleaseFast -p "$work/burrow") >&2
  burrow=$work/burrow/bin/burrow
fi

for port in $origin_port $proxy_port $tls_port; do
  if ss -ltnH "sport = :$port" 2>/dev/null | grep -q .; then
    echo "port $port is in use (a run left behind?): $(ss -ltnpH "sport = :$port" 2>/dev/null)" >&2; exit 1
  fi
done
if [ -n "$alpn" ]; then
  mkdir -p "$work/tls"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/tls/key.pem" -out "$work/tls/cert.pem" -days 2 \
    -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:heavy.bench,DNS:heavyz.bench" 2>/dev/null
fi
taskset -c "$origin_cpus" python3 -I "$here/bench-origin.py" "$origin_port" &
pids+=($!)
origin_pid=$!
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$origin_port/count" && break; sleep 0.1; done
origin_count() { curl -s "http://127.0.0.1:$origin_port/count"; }

# --- the proxies: start NAME RAM_BYTES; stop ---

proxy_pid=""
start_burrow() { # RAM_BYTES
  local d=$work/burrow-run
  rm -rf "$d"; mkdir -p "$d"
  local disk_cfg
  if [ "$stores" = 1 ]; then
    "$burrow" -format-disk "$d/store" "$disk_size" >/dev/null
    disk_cfg=".path = \"$d/store\""
  else
    # The first store starts the set; the others join it.
    local i set paths=""
    for i in $(seq 0 $((stores - 1))); do
      if [ "$i" = 0 ]; then
        set=$("$burrow" -format-disk "$d/store0" $((disk_bytes / stores)) 2>&1 | sed -n 's/.*, set \([0-9a-f]*\)$/\1/p')
        [ -n "$set" ] || { echo "formatting $d/store0 printed no set id" >&2; exit 1; }
      else
        "$burrow" -format-disk "$d/store$i" $((disk_bytes / stores)) -set "$set" >/dev/null 2>&1
      fi
      paths+="\"$d/store$i\", "
    done
    disk_cfg=".paths = .{ $paths}, .state = \"$d/disk.state\""
  fi
  cat > "$d/burrow.zon" <<EOF
.{
    .port = $proxy_port,
$(if [ -n "$alpn" ]; then
    echo "    .https_port = $tls_port,"
    echo "    .cert_file = \"$work/tls/cert.pem\","
    echo "    .key_file = \"$work/tls/key.pem\","
    echo "    .http2 = $([ "$alpn" = h2 ] && echo true || echo false),"
  else
    echo "    .https_port = 0,"
  fi)
    .remap_rules_file = "$d/remap.zon",
    .cache_size_bytes = $1,
    .max_object_bytes = $(( $1 < 33554432 ? $1 : 33554432 )),
    .max_connections = 4096,
    .disk = .{ $disk_cfg },
}
EOF
  cat > "$d/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_num = 0,
    .timeout_ms = 30000,
    .retry_codes = .{},
    .rules = .{
        .{ .name = "bench", .from = "$scheme://127.0.0.1:$front_port", .to = .{.{ .url = "http://127.0.0.1:$origin_port" }} },
        .{ .name = "heavy", .from = "$scheme://heavy.bench", .rules_file = "$here/bench-rules/heavy.zig", .to = .{.{ .url = "http://127.0.0.1:$origin_port" }} },
        .{ .name = "heavyz", .from = "$scheme://heavyz.bench", .rules_file = "$here/bench-rules/heavy.zig", .to = .{.{ .url = "http://127.0.0.1:$origin_port" }} },
    },
}
EOF
  taskset -c "$proxy_cpus" "$burrow" -cfg "$d/burrow.zon" > "$d/burrow.log" 2>&1 &
  proxy_pid=$!
  pids+=($proxy_pid)
  wait_up "$d/burrow.log"
}

start_ats() { # RAM_BYTES
  local d=$work/ats-run rr
  rr=$d/runroot
  rm -rf "$d"; mkdir -p "$d"
  "$ats/bin/traffic_layout" init --path "$rr" --copy-style soft --absolute >/dev/null 2>&1 || true
  sed -i -e "s|^runtimedir:.*|runtimedir: $rr/var/run|" -e "s|^logdir:.*|logdir: $rr/var/log/trafficserver|" \
    -e "s|^cachedir:.*|cachedir: $rr/var/cache|" "$rr/runroot.yaml"
  mkdir -p "$rr/var/run" "$rr/var/cache" "$rr/var/log/trafficserver"
  local etc
  etc=$(sed -n 's/^sysconfdir: *//p' "$rr/runroot.yaml")
  # A soft copy links to the install's files: replace, don't edit.
  rm -f "$etc/remap.config" "$etc/storage.yaml" "$etc/plugin.config" "$etc/ssl_multicert.yaml"
  {
    echo "map $scheme://127.0.0.1:$front_port/ http://127.0.0.1:$origin_port/"
    echo "map $scheme://heavy.bench/ http://127.0.0.1:$origin_port/ @plugin=header_rewrite.so @pparam=$here/bench-rules/heavy.conf"
    if [ -n "$zig_dsl" ]; then
      echo "map $scheme://heavyz.bench/ http://127.0.0.1:$origin_port/ @plugin=zig_dsl.so @pparam=$here/bench-rules/heavy_ats.zig"
    fi
  } > "$etc/remap.config"
  : > "$etc/plugin.config"
  local ports=$proxy_port
  if [ -n "$alpn" ]; then
    ports="$proxy_port $tls_port:ssl"
    printf 'ssl_multicert:\n  - ssl_cert_name: %s\n    ssl_key_name: %s\n    dest_ip: "*"\n' \
      "$work/tls/cert.pem" "$work/tls/key.pem" > "$etc/ssl_multicert.yaml"
  fi
  truncate -s "$disk_size" "$d/span.db"
  cat > "$etc/storage.yaml" <<EOF
cache:
  spans:
    - name: span0
      path: $d/span.db
      size: $disk_size
  volumes:
    - id: 1
      size: 100%
EOF
  env \
    PROXY_CONFIG_HTTP_SERVER_PORTS="$ports" \
    PROXY_CONFIG_EXEC_THREAD_AUTOCONFIG_ENABLED=0 \
    PROXY_CONFIG_EXEC_THREAD_LIMIT="$cores" \
    PROXY_CONFIG_ACCEPT_THREADS=1 \
    PROXY_CONFIG_CACHE_RAM_CACHE_SIZE="$1" \
    PROXY_CONFIG_CACHE_RAM_CACHE_CUTOFF=33554432 \
    PROXY_CONFIG_LOG_LOGGING_ENABLED=0 \
    PROXY_CONFIG_DIAGS_DEBUG_ENABLED=0 \
    PROXY_CONFIG_HTTP_INSERT_RESPONSE_VIA_STR=0 \
    PROXY_CONFIG_HTTP_KEEP_ALIVE_NO_ACTIVITY_TIMEOUT_IN=60 \
    PROXY_CONFIG_NET_CONNECTIONS_THROTTLE=30000 \
    taskset -c "$proxy_cpus" "$ats/bin/traffic_server" --run-root="$rr/runroot.yaml" > "$d/ats.log" 2>&1 &
  proxy_pid=$!
  pids+=($proxy_pid)
  wait_up "$d/ats.log" "$rr/var/log/trafficserver/diags.log"
  # Every exec_thread.affinity value binds ATS's threads to hwloc objects
  # of the whole machine, out of the taskset: its event threads ran on all
  # CPUs (hit-1m 33-37k req/s; 22-25k on the proxy's). Bind them back.
  taskset -a -p -c "$proxy_cpus" "$proxy_pid" >/dev/null
  local t want
  want=$(taskset -c "$proxy_cpus" grep Cpus_allowed_list /proc/self/status | cut -f2)
  for t in /proc/"$proxy_pid"/task/*; do
    [ "$(grep Cpus_allowed_list "$t/status" | cut -f2)" = "$want" ] ||
      { echo "ATS thread $(cat "$t/comm") is not on CPUs $proxy_cpus" >&2; exit 1; }
  done
}

wait_up() { # LOG...
  for _ in $(seq 150); do
    if ! kill -0 "$proxy_pid" 2>/dev/null; then
      echo "the proxy exited:" >&2; tail -20 "$@" >&2 2>/dev/null; exit 1
    fi
    curl -s -o /dev/null "http://127.0.0.1:$proxy_port/obj/1/up" && return 0
    sleep 0.2
  done
  echo "the proxy did not start:" >&2; tail -20 "$@" >&2 2>/dev/null; exit 1
}

stop_proxy() {
  [ -n "$proxy_pid" ] || return 0
  kill -TERM "$proxy_pid" 2>/dev/null || true
  wait "$proxy_pid" 2>/dev/null || true
  proxy_pid=""
}

cpu_ticks() { awk '{ print $14 + $15 }' "/proc/$proxy_pid/stat"; }
# Ticks: what all CPUs spent running anything (user, nice, system), and
# what kernel threads spent, part of which is the benchmark's network.
busy_ticks() { awk '$1 == "cpu" { print $2 + $3 + $4; exit }' /proc/stat; }
# A process can end while awk reads it, which as an input file stops
# awk; getline only fails that read.
kthread_ticks() {
  awk 'BEGIN {
    for (i = 1; i < ARGC; i++) {
      if ((getline line < ARGV[i]) <= 0) continue
      close(ARGV[i]); pid = ARGV[i]; gsub(/[^0-9]/, "", pid); sub(/^.*\) /, "", line); split(line, a, " ")
      if (a[2] == 2 || pid == 2) t += a[12] + a[13]
    }
    print t + 0
  }' /proc/[0-9]*/stat
}
origin_ticks() { awk '{ print $14 + $15 }' "/proc/$origin_pid/stat"; }
rss_mb() { awk '/^VmRSS/ { printf "%d", $2 / 1024 }' "/proc/$proxy_pid/status"; }

# --- scenarios: NAME RAM URLS_FILE CONNECTIONS REQUESTS ---

urls() { # FILE KIND SIZE COUNT
  : > "$1"
  for i in $(seq 0 $(($4 - 1))); do echo "$scheme://127.0.0.1:$front_port/$2/$3/$i" >> "$1"; done
}
urls "$work/u-1k" obj 1024 1
urls "$work/u-64k" obj 65536 1
urls "$work/u-1m" obj 1048576 1
urls "$work/u-many-16k" obj 16384 2000
urls "$work/u-miss-1k" nostore 1024 1
urls "$work/u-disk-256k" obj 262144 2000
echo "$scheme://127.0.0.1:$front_port/r3/clip.ts" > "$work/u-heavy"

# name ram urls connections requests warm(0/1) client(n: N CPUs, w: 2N)
# The request counts give the faster proxy about 2 s of measuring on a
# Ryzen 7 5700X. In 0.2 s, a stall of a few tens of ms on one thread's
# connections (a worker sharing a CPU for a while) was enough to set
# p99: hit-64k's went from 0.35 to 1.2 ms in about one round in ten.
scenarios=(
  "hit-1k 268435456 u-1k 64 1200000 1 n"
  "hit-64k 268435456 u-64k 64 500000 1 n"
  "hit-1m 268435456 u-1m 32 50000 1 w"
  "hit-many-16k 268435456 u-many-16k 64 800000 1 n"
  "miss-1k 268435456 u-miss-1k 16 30000 0 n"
  "disk-256k 1048576 u-disk-256k 32 100000 1 n"
  "heavy-1k 268435456 u-heavy 64 550000 1 n"
)
# heavyz-1k: heavy-1k with ATS running the same rules in zig_dsl, the
# remap plugin burrow's rules came from; burrow runs heavy-1k's again.
# Only when the ATS installation has zig_dsl (an experimental plugin).
if [ -n "$zig_dsl" ]; then
  scenarios+=("heavyz-1k 268435456 u-heavy 64 550000 1 n")
fi
# mix-mem, mix-disk (--sizes): 2000 objects, whose sizes are FILE's at
# 2000 evenly spaced quantiles, so that asked for equally often they make
# the transfers FILE has. How popular each object is, FILE does not say.
# mix-mem's memory cache holds them all; mix-disk's 32 MiB few of them (and
# no less, as burrow stores nothing larger than its memory cache).
# Each connection is an h2load of its own that goes through the objects in
# an order of its own: a single h2load has every connection start at the
# top of one list, and they would ask for the same object together.
mix_conns=32
if [ -n "$sizes" ]; then
  mkdir -p "$work/mix"
  python3 -I - "$sizes" "$work" "$mix_conns" "$scheme://127.0.0.1:$front_port" <<'PY'
import random, sys
path, work, conns, base = sys.argv[1:]
all_ = sorted(int(l) for l in open(path) if l.strip())
n = 2000
sizes = [all_[(2 * i + 1) * len(all_) // (2 * n)] for i in range(n)]
if 1 << 30 < sum(sizes): sys.exit("the %d objects of %s take %d MiB: more than the 1 GiB that fits both caches" % (n, path, sum(sizes) >> 20))
urls = ["%s/obj/%d/m%d" % (base, s, i) for i, s in enumerate(sizes)]
def save(name, seed):
    order = urls[:]
    random.Random(seed).shuffle(order)
    with open("%s/%s" % (work, name), "w") as f: f.write("\n".join(order) + "\n")
save("u-mix", "warm")
for c in range(int(conns)): save("mix/urls-%d" % c, c)
PY
  # 4 times through the objects for each connection.
  scenarios+=(
    "mix-mem 2147483648 u-mix $mix_conns $((mix_conns * 8000)) 1 w"
    "mix-disk 33554432 u-mix $mix_conns $((mix_conns * 8000)) 1 w"
  )
fi
# The load of a mix scenario, and what h2load would print of it as one.
# The rate is over the time in which every connection was busy. Latencies
# by size go to mix.tsv: those under 128 KiB, and the others.
mix_load() { # CPUS N ROUND PROXY NAME
  local i each=$(($2 / mix_conns)) loads=()
  rm -f "$work"/mix/log-* "$work"/mix/out-*
  for i in $(seq 0 $((mix_conns - 1))); do
    taskset -c "$1" h2load "${proto[@]}" -c 1 -t 1 -n "$each" -i "$work/mix/urls-$i" --log-file "$work/mix/log-$i" > "$work/mix/out-$i" 2>&1 &
    loads+=($!)
  done
  wait "${loads[@]}" || true
  python3 -I - "$work" "$mix_conns" "$each" "${@:3}" <<'PY'
import re, sys
work, conns, each, rnd, proxy, name = sys.argv[1:]
conns, each = int(conns), int(each)
done, alpn = [], set()
for c in range(conns):
    sizes = [int(l.split("/")[-2]) for l in open("%s/mix/urls-%d" % (work, c))]
    log = [l.split("\t") for l in open("%s/mix/log-%d" % (work, c))]
    out = open("%s/mix/out-%d" % (work, c)).read()
    alpn.update(re.findall(r"^Application protocol: .*$", out, re.M))
    if len(log) != each or not re.search(r" %d succeeded, 0 failed, 0 errored" % each, out):
        ok = re.search(r" (\d+) succeeded", out)
        sys.exit("connection %d ended after %s of %d requests" % (c, ok[1] if ok else "none", each))
    # One request at a time: the log has them in the list's order.
    for i, (start, status, took, *_) in enumerate(log):
        if status != "200": sys.exit("connection %d: a %s" % (c, status))
        done.append((c, int(start), int(start) + int(took), int(took), sizes[i % len(sizes)]))
first, last = {}, {}
for c, start, end, _, _ in done:
    first[c] = min(first.get(c, start), start)
    last[c] = max(last.get(c, end), end)
a, b = max(first.values()), min(last.values())
window = [d for d in done if a <= d[2] and d[2] <= b]
secs = (b - a) / 1e6
def at(v, p): return v[min(len(v) * p // 1000, len(v) - 1)]
took = sorted(d[3] for d in done)
for l in sorted(alpn): print(l)
print("finished in %.2fs, %.2f req/s, %.2fMB/s" % (secs, len(window) / secs, sum(d[4] for d in window) / secs / (1 << 20)))
print("requests: %d total, %d started, %d done, %d succeeded, 0 failed, 0 errored, 0 timeout" % ((len(done),) * 4))
print("request     : %dus %dus %dus %dus %dus" % (took[0], took[-1], at(took, 500), at(took, 950), at(took, 990)))
if rnd != "-":
    with open(work + "/mix.tsv", "a") as f:
        for kind, v in ("under-128k", [d for d in done if d[4] < 131072]), ("128k-up", [d for d in done if 131072 <= d[4]]):
            v = sorted(d[3] for d in v)
            if v: print(rnd, name, proxy, kind, len(v), at(v, 500), at(v, 990), at(v, 999), sep="\t", file=f)
PY
}
# heavy-1k: hit-1k with rules, heavy.rw4u's 46 (tools/bench-rules), as
# burrow rules and as ATS's header_rewrite, on a host of its own. The
# request matches 8 equalities, 8 sets and one pattern, as zig_dsl's
# benchmark of it does. On a hit, send_request's 4 don't run in either.
# Its cpu-s/10k less hit-1k's is what the rules cost each proxy.
# disk-256k: a memory cache of 1 MiB holds a 256 KiB object (burrow
# stores none larger than its memory cache) but only a few, so nearly
# every request of the 2000 reads from disk. With a larger one, how many
# are memory hits depends on timing, and varies run to run.
# It is bound by memory bandwidth, not CPU: most of its CPU is the kernel
# copying bodies out of the store and into sockets. Any other program
# copying memory slows it, on whatever cores (they share the L3 cache and
# memory), so its figures move by 20% or more between runs on a busy
# machine. Use --rounds and look at cpu-range; hit-1m is the same, less so.

ticks_per_s=$(getconf CLK_TCK)
# Each round's rows; results.tsv is made from them once every round ran.
raw=$work/rounds.tsv
results=$work/results.tsv
rm -f "$work/mix.tsv"
printf 'round\tscenario\tproxy\treq/s\tMB/s\tp50-ms\tp99-ms\tmax-ms\tcpu-s/10k\trss-MB\torigin\tfailed\tother-cpu\n' > "$raw"

run_one() { # ROUND PROXY NAME URLS C N WARM CLIENT
  local round=$1; shift
  local proxy=$1 name=$2 file=$work/$3 c=$4 n=$5 warm=$6 out before after o0 o1
  local t0=$EPOCHREALTIME b0 k0 p0 g0
  b0=$(busy_ticks) k0=$(kthread_ticks) p0=$(cpu_ticks) g0=$(origin_ticks)
  # times, run here and not in a subshell, gives this shell's CPU and its
  # reaped children's: h2load and the helpers.
  times > "$work/times0"
  local client_cpus=$client_cpus t=$cores
  [ "$7" = w ] && { client_cpus=$wide_cpus; t=$wide_n; }
  # heavy-1k's host picks the rule with the rules; its headers are what
  # they test.
  local -a hdrs=()
  if [ "$name" = heavy-1k ] || [ "$name" = heavyz-1k ]; then
    hdrs=(-H ":authority: ${name%-1k}.bench")
    for i in 0 1 2 3 4 5 6 7; do hdrs+=(-H "X-H$i: v$i"); done
  fi
  if [ "$warm" = 1 ]; then
    # One connection through the whole list: h2load starts every
    # connection at the top of it, so more would warm only the first
    # part. Twice, so a store still being written on the first pass is
    # there.
    for _ in 1 2; do taskset -c "$client_cpus" h2load "${proto[@]}" -c 1 -t 1 -n "$(wc -l < "$file")" "${hdrs[@]}" -i "$file" >/dev/null 2>&1 || true; done
    sleep 1
  fi
  # Then the measured connection count, briefly, so what is measured is
  # the proxy serving that many, not its first requests on each (new
  # threads, buffers): those cost burrow's thread-per-connection serving
  # up to ~20 ms each when 32 start at once.
  local lines warm_n
  lines=$(wc -l < "$file")
  warm_n=$(( lines > c * 16 ? lines : c * 16 ))
  taskset -c "$client_cpus" h2load "${proto[@]}" -c "$c" -t "$t" -n "$warm_n" "${hdrs[@]}" -i "$file" >/dev/null 2>&1 || true
  o0=$(origin_count)
  before=$(cpu_ticks)
  if [[ $name = mix-* ]]; then
    out=$(mix_load "$client_cpus" "$n" "$round" "$proxy" "$name" 2>&1) || true
  else
    out=$(taskset -c "$client_cpus" h2load "${proto[@]}" -c "$c" -t "$t" -n "$n" "${hdrs[@]}" -i "$file" 2>&1) || true
  fi
  printf '%s\n' "$out" > "$work/h2load-$proxy-$name.txt"
  # A row is only what it says if the client got the protocol asked for.
  # A mix-* run that a connection failed says which, and not the protocol.
  if [ -n "$alpn" ] && [[ $out != "connection "* ]] && ! grep -q "^Application protocol: $alpn$" <<< "$out"; then
    out="h2load did not get $alpn: $(grep -m1 'Application protocol' <<< "$out" || echo 'no TLS')"
  fi
  after=$(cpu_ticks)
  times > "$work/times1"
  local b1 k1 p1 g1 t1=$EPOCHREALTIME
  b1=$(busy_ticks) k1=$(kthread_ticks) p1=$(cpu_ticks) g1=$(origin_ticks)
  o1=$(origin_count)
  python3 -I - "$out" "$proxy" "$name" "$before" "$after" "$ticks_per_s" "$(rss_mb)" "$((o1 - o0))" "$round" \
    "$((b1 - b0 - (k1 - k0) - (p1 - p0) - (g1 - g0)))" "$(cat "$work/times0")" "$(cat "$work/times1")" "$t0" "$t1" >> "$raw" <<'PY'
import re, sys
out, proxy, name, before, after, hz, rss, origin, rnd, busy, times0, times1, t0, t1 = sys.argv[1:]
def grab(pat, default="-"):
    m = re.search(pat, out)
    return m.groups() if m else None
fin = grab(r"finished in [\d.]+[mu]?s, ([\d.]+) req/s, ([\d.]+)([KMG]?B)/s")
rq = grab(r"requests: (\d+) total, \d+ started, (\d+) done, (\d+) succeeded, (\d+) failed")
# request : min max median p95 p99 mean sd
tm = grab(r"\nrequest\s*:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)")
def ms(t):
    for unit, f in (("us", 1e-3), ("ms", 1), ("s", 1e3)):
        if t.endswith(unit):
            v = float(t[: -len(unit)]) * f
            return f"{v:.2f}" if v < 100 else f"{v:.0f}"
    return t
if not fin or not rq:
    print(f"{rnd}\t{name}\t{proxy}\tFAILED: {out.strip().splitlines()[-1] if out.strip() else 'no output'}")
    sys.exit()
scale = {"B": 1e-6, "KB": 1e-3, "MB": 1, "GB": 1e3}[fin[2]]
done = int(rq[1]) or 1
cpu = (int(after) - int(before)) / int(hz)
# times: this shell's user and system CPU, then its reaped children's.
def ours(t):
    return sum(int(m) * 60 + float(x) for m, x in re.findall(r"(\d+)m([\d.]+)s", t))
other = max(int(busy) / int(hz) - (ours(times1) - ours(times0)), 0) / (float(t1) - float(t0))
print("\t".join([rnd, name, proxy, f"{float(fin[0]):.0f}", f"{float(fin[1]) * scale:.1f}",
                 ms(tm[2]) if tm else "-", ms(tm[4]) if tm else "-", ms(tm[1]) if tm else "-",
                 f"{cpu * 10000 / done:.3f}", rss, origin, rq[3], f"{other:.2f}"]))
PY
}

selected() { [ -z "$only" ] || [[ ",$only," == *",$1,"* ]]; }

read -r -a order_fwd <<< "$proxies"
order_rev=()
for ((i = ${#order_fwd[@]} - 1; i >= 0; i--)); do order_rev+=("${order_fwd[i]}"); done
for round in $(seq "$rounds"); do
  # Every other round the other proxy goes first, so drift over a run
  # favours neither.
  if [ $((round % 2)) = 1 ]; then order=("${order_fwd[@]}"); else order=("${order_rev[@]}"); fi
  for proxy in "${order[@]}"; do
    ram=""
    for s in "${scenarios[@]}"; do
      read -r name sram file c n warm client <<< "$s"
      n=$((n / div))
      selected "$name" || continue
      if [ "$sram" != "$ram" ]; then
        stop_proxy
        say "round $round/$rounds: starting $proxy (memory cache $((sram / 1048576)) MiB, $cores cores)"
        "start_$proxy" "$sram"
        ram=$sram
      fi
      say "round $round/$rounds: $proxy: $name"
      run_one "$round" "$proxy" "$name" "$file" "$c" "$n" "$warm" "$client"
    done
    stop_proxy
  done
done

# One row per scenario and proxy: each figure's median over the rounds,
# failed requests summed, other-cpu's highest, and with more than one
# round the range of cpu-s/10k, the figure to compare the proxies by.
python3 -I - "$raw" "$rounds" "$proxies" > "$results" <<'PY'
import statistics, sys
raw, rounds, proxies = sys.argv[1], int(sys.argv[2]), sys.argv[3].split()
rows = {}
for line in open(raw).read().splitlines()[1:]:
    f = line.split("\t")
    rows.setdefault((f[1], f[2]), []).append(f[3:])
def ms(v):
    return f"{v:.2f}" if v < 100 else f"{v:.0f}"
fmt = [lambda v: f"{v:.0f}", lambda v: f"{v:.1f}", ms, ms, ms, lambda v: f"{v:.3f}", lambda v: f"{v:.0f}", lambda v: f"{v:.0f}"]
head = ["scenario", "proxy", "req/s", "MB/s", "p50-ms", "p99-ms", "max-ms", "cpu-s/10k", "rss-MB", "origin", "failed", "other-cpu"]
print("\t".join(head + (["cpu-range"] if rounds > 1 else [])))
for proxy in proxies:
    for (name, p), runs in rows.items():
        if p != proxy:
            continue
        ok = [r for r in runs if not r[0].startswith("FAILED")]
        if not ok:
            print(f"{name}\t{proxy}\t{runs[-1][0]}")
            continue
        cols = [fmt[i](statistics.median(float(r[i]) for r in ok)) if all(r[i] != "-" for r in ok) else "-" for i in range(8)]
        failed = sum(int(r[8]) for r in ok)
        line = [name, proxy] + cols + [str(failed), f"{max(float(r[9]) for r in ok):.2f}"]
        if rounds > 1:
            cpu = [float(r[5]) for r in ok]
            line.append(f"{min(cpu):.3f}-{max(cpu):.3f}")
        if len(ok) < len(runs):
            line.append(f"FAILED in {len(runs) - len(ok)} of {len(runs)} rounds")
        print("\t".join(line))
PY

ats_version="(not run)"
[ -z "$ats" ] || ats_version=$("$ats/bin/traffic_server" -V 2>&1 | head -1)
chart=""
if [[ " $proxies " == *" ats "* && " $proxies " == *" burrow "* ]]; then
  if [ "$rounds" = 1 ]; then runs="One round"; else runs="Medians of $rounds rounds"; fi
  # A binary given with --burrow has no revision to name.
  if [ -n "$burrow_bin" ]; then which_burrow="burrow (a given binary)"; else which_burrow="burrow $rev"; fi
  read -r _ _ ats_release _ <<< "$ats_version"
  # The chart is a by-product: a run whose results it cannot draw still
  # reports them.
  if python3 -I "$here/bench-chart.py" "$results" "$work/benchmarks-cpu.svg" \
    --subtitle "$runs of tools/bench.sh --client $client_mode, $which_burrow against ATS ${ats_release%-*}"; then
    chart=$work/benchmarks-cpu.svg
  fi
fi

echo
column -t -s $'\t' "$results"
echo
if [ -s "$work/mix.tsv" ]; then
  python3 -I - "$work/mix.tsv" <<'PY' | column -t -s $'\t'
import statistics, sys
rows = {}
for line in open(sys.argv[1]):
    _, name, proxy, kind, *v = line.rstrip("\n").split("\t")
    rows.setdefault((name, proxy, kind), []).append([int(x) for x in v])
print("\t".join(["scenario", "proxy", "size", "requests", "p50-ms", "p99-ms", "p99.9-ms"]))
for (name, proxy, kind), runs in sorted(rows.items()):
    n, *t = (statistics.median(c) for c in zip(*runs))
    print("\t".join([name, proxy, kind, "%d" % n] + ["%.2f" % (x / 1000) for x in t]))
PY
  echo
fi
echo "burrow $rev ($stores disk store(s)); ATS $ats_version; client $client_mode"
echo "(p50, p99 and max are h2load's request times; cpu-s/10k is the proxy's"
echo " user+system CPU per 10,000 requests; origin is requests that reached"
echo " the origin while measuring. h2load had $cores CPUs, $wide_n for hit-1m and mix-*."
[ "$rounds" = 1 ] || echo " Medians of $rounds rounds; each round's rows are in $raw."
[ -z "$chart" ] || echo " Chart of CPU per request, burrow's against ATS's: $chart."
echo " Work directory: $work)"
python3 -I - "$raw" <<'PY'
import sys
rows = [l.split("\t") for l in open(sys.argv[1]).read().splitlines()[1:]]
busy = [f for f in rows if len(f) > 12 and float(f[12]) >= 0.5]
if busy:
    print("\nOther programs used CPU during these rounds; their p99 and req/s")
    print("may be worse for it, their CPU per request is not:")
    for f in busy:
        print(f"  round {f[0]} {f[1]} {f[2]}: other-cpu {f[12]}")
PY
