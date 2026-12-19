#!/usr/bin/env bash
# What revalidation rules (docs/revalidate.md) cost a hit: one 1 KiB object
# in memory, as tools/bench.sh's hit-1k. No rule is for its URL, so every
# request stays a hit.
#
#   tools/bench-revalidate.sh --burrow BIN [--cores 4] [--rounds N]
#                             [--work DIR] [--quick] [--perf]
#
# BIN is a ReleaseFast build. Needs h2load, openssl, python3 and curl. CPUs
# are given out and rounds run as in tools/bench-cat.sh. The cases:
#   none, none-again   no rules (first and last of a round: the noise)
#   newer-N            N rules in the file, all older than the object
#   older-N            N rules, newer than the object: all are matched
#   loose-1000         as older-1000, the patterns not anchored
#   mid-newer          a mid that remembers 1000 rules, older than the object
#   mid-carry-1, -8    the same, and each request carries 1 or 8 of them
#   field-8            no rules, the request's field as in mid-carry-8
#   mid-older          a mid that remembers 1000 rules newer than the object
# --perf then records where the CPU time of some of them goes.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
burrow="" cores=4 rounds=1 work="" div=1 perf=""
while [ $# -ne 0 ]; do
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
work=${work:-$(mktemp -d "${TMPDIR:-/tmp}/burrow-bench-revalidate.XXXXXX")}
mkdir -p "$work"
mapfile -t order < <(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -k1,1n | cut -d, -f1)
cpus() { local IFS=,; echo "${order[*]:$1:$2}"; } # FIRST COUNT
proxy_cpus=$(cpus 0 "$cores")
origin_cpus=$(cpus "$cores" 2)
client_cpus=$(cpus $((cores + 2)) "$cores")
origin_port=18901
edge=18900 mid_newer=18902 mid_older=18904
for p in $origin_port $edge $mid_newer $mid_older; do
  ! ss -ltnH "sport = :$p" | grep -q . || { echo "port $p is in use" >&2; exit 1; }
done
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT

openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/r.key"
openssl pkey -in "$work/r.key" -pubout -out "$work/r.pub"
# The rules, signed; the configs; and the fields that carry rules.
python3 -I - "$burrow" "$work" $origin_port $edge $mid_newer $mid_older <<'PY'
import concurrent.futures, json, subprocess, sys, time, urllib.parse
burrow, work, origin, *ports = sys.argv[1:]
now = int(time.time())
def sign(pattern, at):
    out = subprocess.run([burrow, "-sign-revalidate", work + "/r.key", "-alg", "es256", "-json", "-for", "86400",
        "-at", str(at), "-regex", pattern], check=True, capture_output=True, text=True).stdout
    return json.loads(out)
host = r"^http://127\.0\.0\.1:%s/obj/1024/" % origin
kinds = {
    "newer": (host + r"ch%04d/.*\.m3u8(\?|$)", now - 3600),
    "older": (host + r"ch%04d/.*\.m3u8(\?|$)", now + 240),
    "loose": (r"/ch%04d/.*\.m3u8", now + 240),
    "match": (host + r"match$", now + 240),
}
with concurrent.futures.ThreadPoolExecutor(8) as pool:
    rules = {k: list(pool.map(lambda i: sign(p % i if "%" in p else p, t), range(1 if k == "match" else 1000))) for k, (p, t) in kinds.items()}
keys = [{"alg": "es256", "public_key_file": work + "/r.pub"}]
def save(name, what):
    with open("%s/%s" % (work, name), "w") as f: f.write(what if isinstance(what, str) else json.dumps(what))
files = {"none": None, "match": rules["match"]}
for k, n in ("newer", 10), ("newer", 1000), ("older", 10), ("older", 100), ("older", 1000), ("loose", 1000):
    files["%s-%d" % (k, n)] = rules[k][:n]
def remap(hosts):
    out = []
    for h, f in hosts.items():
        r = {"name": h, "from": "http://%s.bench" % h, "to": [{"url": "http://127.0.0.1:" + origin}]}
        if f is not None:
            save(h + "-rules.json", f)
            r["revalidate"] = "%s/%s-rules.json" % (work, h)
        out.append(r)
    return {"parent_selection": "consistent_hash", "retry_num": 0, "timeout_ms": 30000, "retry_codes": [], "rules": out}
edge = {h: None if f is None else {"keys": keys, "rules": f} for h, f in files.items()}
for name, port, rs in zip(("edge", "mid-newer", "mid-older"), ports, (edge, {"mid-newer": {"keys": keys, "accept": True}}, {"mid-older": {"keys": keys, "accept": True}})):
    save(name + "-remap.json", remap(rs))
    save(name + ".json", {"port": int(port), "https_port": 0, "management_port": 0, "max_connections": 4096,
        "stats_path": "/_stats", "remap_rules_file": "%s/%s-remap.json" % (work, name)})
def wire(r): return "%s %d %d %s" % (urllib.parse.quote(r["regex"], safe="-._~/:"), r["expires"], r["time"], r["signature"])
for k in "newer", "older":
    save("wire-" + k, "\n".join(map(wire, rules[k])))
# Spread over those remembered, which are looked through in turn.
save("carry-1", wire(rules["newer"][500]))
save("carry-8", ", ".join(wire(rules["newer"][62 + 125 * i]) for i in range(8)))
PY

taskset -c "$origin_cpus" python3 -I "$here/bench-origin.py" $origin_port & pids+=($!)
declare -A pid port=([edge]=$edge [mid-newer]=$mid_newer [mid-older]=$mid_older)
for b in edge mid-newer mid-older; do
  taskset -c "$proxy_cpus" "$burrow" -cfg "$work/$b.json" > "$work/$b.log" 2>&1 &
  pid[$b]=$!; pids+=($!)
done

# NAME REQUESTS BURROW HOST CARRIED
cases=(
  "none 3000000 edge none" "newer-10 3000000 edge newer-10" "newer-1000 3000000 edge newer-1000"
  "older-10 2000000 edge older-10" "older-100 1000000 edge older-100" "older-1000 200000 edge older-1000"
  "loose-1000 200000 edge loose-1000" "mid-newer 3000000 mid-newer mid-newer"
  "mid-carry-1 2000000 mid-newer mid-newer carry-1" "mid-carry-8 1000000 mid-newer mid-newer carry-8"
  "field-8 2000000 edge none carry-8" "mid-older 200000 mid-older mid-older" "none-again 3000000 edge none"
)
path=/obj/1024/0
fields() { # CASE: sets name, n, b, url, hdrs
  local host carried
  read -r name n b host carried <<< "$1"
  url=http://127.0.0.1:${port[$b]}$path
  hdrs=(":authority: $host.bench")
  if [ -n "$carried" ]; then hdrs+=(-H "X-Revalidate-Rule: $(cat "$work/$carried")"); fi
}

# The object is fetched now, before the time of the newer rules; the mids
# are sent theirs; and a rule for a URL does make burrow ask the origin.
python3 -I - "$work" $origin_port $edge $mid_newer $mid_older <<'PY'
import http.client, json, sys, time
work = sys.argv[1]
origin, edge, newer, older = map(int, sys.argv[2:])
def get(port, host, path, field=None):
    h = {"Host": host + ".bench"}
    if field: h["X-Revalidate-Rule"] = field
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("GET", path, headers=h)
    r = c.getresponse()
    body = r.read()
    c.close()
    if r.status != 200: sys.exit("%s%s: %d" % (host, path, r.status))
    return body
for port in origin, edge, newer, older:
    for _ in range(100):
        try: get(port, "none", "/count" if port == origin else "/_stats"); break
        except OSError: time.sleep(0.1)
    else: sys.exit("no answer on port %d: see the logs in %s" % (port, work))
def count(): return int(get(origin, "none", "/count"))
for port, host in (edge, "none"), (newer, "mid-newer"), (older, "mid-older"): get(port, host, "/obj/1024/0")
for port, kind in (newer, "newer"), (older, "older"):
    wires = open("%s/wire-%s" % (work, kind)).read().split("\n")
    for i in range(0, 1000, 8): get(port, "mid-" + kind, "/obj/1024/learn", ", ".join(wires[i:i + 8]))
    got = json.loads(get(port, "mid-" + kind, "/_stats"))["revalidate"]
    if got["learned"] != 1000 or got["refused"] != 0: sys.exit("mid-%s: %s" % (kind, got))
for host, asks in ("none", 1), ("older-1000", 0), ("match", 1):
    before = count()
    get(edge, host, "/obj/1024/match")
    if count() - before != asks: sys.exit("%s: the origin was asked %d times, not %d" % (host, count() - before, asks))
PY

load() { # REQUESTS
  taskset -c "$client_cpus" h2load --h1 -c 64 -t "$cores" -n "$1" -H "${hdrs[@]}" "$url" 2>&1
}
ticks() { awk '{ print $14, $15 }' "/proc/${pid[$b]}/stat"; }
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
    fields "$c"
    load 2000 > /dev/null
    read -r u0 s0 <<< "$(ticks)"
    load $((n / div)) > "$work/h2load-$name.txt"
    read -r u1 s1 <<< "$(ticks)"
    printf '%s\t%s\t%s\t%s\t' "$round" "$name" $((u1 - u0)) $((s1 - s0)) >> "$raw"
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
    _, name, user, kernel, out = line.split("\t", 4)
    rate = re.search(r"finished in \S+, (\S+) req/s", out)
    done = re.search(r"(\d+) succeeded, (\d+) failed, (\d+) errored", out)
    code = re.search(r"status codes: (\d+) 2xx", out)
    tm = re.search(r" request\s*:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", out)
    if not rate or int(done[2]) or int(done[3]) or code[1] != done[1]: sys.exit("%s failed: %s" % (name, out))
    us = 1e6 / int(sys.argv[2]) / int(done[1])
    rows[name].append((float(rate[1]), (int(user) + int(kernel)) * us, int(kernel) * us, ms(tm[3]) if tm else 0, ms(tm[5]) if tm else 0))
base = statistics.median(r[1] for r in rows["none"])
print("case\treq/s\tcpu-us\tcpu-range\tkernel-us\tover-none-us\tp50-ms\tp99-ms")
for name, rs in rows.items():
    rate, cpu, kernel, p50, p99 = (statistics.median(c) for c in zip(*rs))
    print("%s\t%.0f\t%.2f\t%.2f-%.2f\t%.2f\t%+.2f\t%.3f\t%.3f" % (name, rate, cpu, min(r[1] for r in rs), max(r[1] for r in rs), kernel, cpu - base, p50, p99))
PY
if [ -n "$perf" ]; then
  for c in "${cases[@]}"; do
    case $c in older-1000*|mid-*) ;; *) continue ;; esac
    fields "$c"
    load 2000 > /dev/null
    perf record -q -e cycles:u -F 999 -p "${pid[$b]}" -o "$work/perf-$name.data" 2> "$work/perf.log" & pp=$!
    load $((n / div)) > /dev/null
    kill -INT $pp; wait $pp || true
    echo "== $name: burrow's CPU time in user space"
    perf report -i "$work/perf-$name.data" --stdio --sort dso,symbol 2>/dev/null | grep -v '^#' | grep . | head -12 || true
  done
fi
echo "work: $work"
