#!/bin/sh
# A disk set to time opens on (tools/time-open.sh): four 7 GiB store
# files in DIR (s0 to s3, one set; any there before are replaced) filled with N
# objects of 512 bytes through burrow (h2load, four tools/bench-origin.py
# behind it), then a clean stop. DIR/disk.spec holds the set's .disk
# value. 6 million objects take about 5 minutes on strix-agent.
#
# usage: tools/fill-set.sh DIR N   (needs h2load; RPS: each of the 32
#   clients' rate, 1250 by default)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
B=$here/../zig-out/bin/burrow
D=$1
n=$2
mkdir -p "$D"
rm -f "$D/s0" "$D/s1" "$D/s2" "$D/s3" "$D/state"
"$B" -format-disk "$D/s0" 7G -avg-object 4K > "$D/fmt.out" 2>&1
id=$(grep -o 'set [0-9a-f]\{32\}' "$D/fmt.out" | head -1 | cut -d' ' -f2)
for s in 1 2 3; do "$B" -format-disk "$D/s$s" 7G -avg-object 4K -set "$id" > /dev/null; done
fp() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
urls= ops=
for i in 0 1 2 3; do
    p=$(fp)
    python3 "$here/bench-origin.py" $p > /dev/null 2>&1 &
    ops="$ops $!"
    urls="$urls .{ .url = \"http://127.0.0.1:$p\" },"
done
port=$(fp)
cat > "$D/remap.zon" <<ZON
.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000,
   .rules = .{ .{ .name = "o", .from = "http://127.0.0.1:$port", .to = .{$urls } } } }
ZON
disk=".{ .paths = .{ \"$D/s0\", \"$D/s1\", \"$D/s2\", \"$D/s3\" }, .state = \"$D/state\" }"
echo "$disk" > "$D/disk.spec"
cat > "$D/burrow.zon" <<ZON
.{ .port = $port, .https_port = 0, .management_port = 0, .stats_path = "/_stats",
   .remap_rules_file = "$D/remap.zon", .cache_size_bytes = 67108864, .disk = $disk }
ZON
"$B" -cfg "$D/burrow.zon" > "$D/fill.out" 2>&1 &
bp=$!
until grep -q 'open after' "$D/fill.out"; do sleep 0.05; done
# h2load starts each client at the top of its URI list: one client a
# process, each with its own slice of the keys.
per=$((n / 32))
for k in $(seq 0 31); do seq $((k * per + 1)) $(((k + 1) * per)) | sed "s|^|http://127.0.0.1:$port/obj/512/|" > "$D/uris.$k"; done
t0=$(date +%s)
hs=
for k in $(seq 0 31); do h2load --h1 -c 1 -t 1 --rps=${RPS:-1250} -n "$per" -i "$D/uris.$k" > "$D/h2load.$k" 2>&1 & hs="$hs $!"; done
wait $hs
cat "$D"/h2load.* | grep -E "^requests:" | awk '{t+=$2; ok+=$8} END {print "requests " t ", succeeded " ok}'
echo "fill took $(( $(date +%s) - t0 )) s"
rm -f "$D"/uris.* "$D"/h2load.*
sleep 3
curl -s "http://127.0.0.1:$port/_stats" > "$D/stats.txt"
kill -TERM "$bp"; wait "$bp" || true
kill $ops
tail -3 "$D/fill.out"
