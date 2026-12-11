# Benchmarks

`tools/bench.sh` compares burrow with Traffic Server (ATS) under the same
load: the same origin, objects, client (h2load, HTTP/1.1), cores and cache
sizes. Its header says what each scenario does and how it is measured.
These are its results on one machine. They compare the two proxies there;
everything shares one box, so they are not capacities.

## Setup

- AMD Ryzen 7 5700X (8 cores, 16 threads), 64 GB, Linux; everything over
  loopback, the stores on tmpfs.
- burrow c63c525, ReleaseFast. ATS 11.0.0 (master 761e97caf), a Release
  build, with header_rewrite.
- 4 CPUs (2 physical cores) for the proxy, 4 others for h2load (8 for
  hit-1m), 2 for the origin.
- `tools/bench.sh --ats <prefix> --rounds 5`: each figure is the median of
  5 rounds, the proxies taking turns going first.

## Results

![burrow's CPU per request as a share of ATS's, by scenario: 0.35× for hit-1k, 0.50× hit-64k, 0.89× hit-1m, 0.40× hit-many-16k, 0.65× miss-1k, 0.96× disk-256k, 0.37× heavy-1k](benchmarks-cpu.svg)

`tools/bench-chart.py` draws the chart from a run's `results.tsv`.

CPU is the proxy's user and system time per request; p99 is h2load's
request time.

| Scenario | req/s ATS | req/s burrow | CPU ATS | CPU burrow | p99 ATS | p99 burrow | RSS ATS | RSS burrow |
|---|---|---|---|---|---|---|---|---|
| hit-1k | 234k | 578k | 15.0 µs | 5.2 µs | 0.64 ms | 0.17 ms | 60 MB | 13 MB |
| hit-64k | 138k | 239k | 24.6 µs | 12.2 µs | 0.90 ms | 0.43 ms | 61 MB | 13 MB |
| hit-1m | 23.3k | 26.9k | 126 µs | 112 µs | 2.38 ms | 1.76 ms | 63 MB | 15 MB |
| hit-many-16k | 177k | 415k | 19.1 µs | 7.6 µs | 0.91 ms | 0.23 ms | 94 MB | 66 MB |
| miss-1k | 7.8k | 15.6k | 40 µs | 26 µs | 55.0 ms | 2.50 ms | 94 MB | 67 MB |
| disk-256k | 42.7k | 48.2k | 74 µs | 71 µs | 10.8 ms | 1.43 ms | 69 MB | 32 MB |
| heavy-1k | 109k | 274k | 34.8 µs | 13.0 µs | 1.34 ms | 0.36 ms | 60 MB | 15 MB |

- **Hits and misses:** burrow serves 1.15 to 2.5 times the requests per
  second, at a third to nine tenths of the CPU per request, with a lower
  p99 and less memory.
- **disk-256k:** burrow uses about 4% less CPU per request, within the
  rounds' range, serves 13% more requests per second, and its p99 is a
  seventh of ATS's.
- No round was flagged for other programs' CPU: `other-cpu` was at
  most 0.18 (see below).

## Rules: heavy-1k

heavy-1k is hit-1k with 46 rules over three hooks (`tools/bench-rules`):
header equalities, path prefixes, patterns with a capture, set memberships
and headers built from the request. burrow runs them as burrow rules, and
ATS as header_rewrite rules, the hrw4u output of the same source. On a hit
`send_request` runs in neither, so 42 of them run.

What the rules cost is heavy-1k's CPU per request less hit-1k's:

| Proxy | hit-1k | heavy-1k | The rules |
|---|---|---|---|
| ATS, header_rewrite | 15.0 µs | 34.8 µs | 19.8 µs |
| burrow | 5.2 µs | 13.0 µs | 7.8 µs |

The same rules cost burrow 2.5 times less. Before timing, both proxies'
results were checked against an echo origin with three requests: they set
the same headers.

## Variation between runs

Most scenarios repeat within a few percent. disk-256k, and to a lesser
degree hit-1m, can move by 20% or more between rounds on a machine where
other programs run: in some 5-round runs burrow's disk-256k split into two
levels, about 72 and 87 µs per request.

Those two scenarios are limited by memory bandwidth, not by CPU: most of
burrow's CPU in disk-256k is the kernel copying 256 KiB bodies out of the
store and into sockets. The cores share one L3 cache and the memory, so
pinning CPUs does not isolate it. With four memory-copy loops on cores the
benchmark does not use, over 3 rounds:

| | disk-256k CPU | disk-256k req/s | hit-1k CPU |
|---|---|---|---|
| Quiet | 85.5 µs | 40.9k | 6.1 µs |
| With 4 copy loops | 238.5 µs | 14.5k | 10.2 µs |
| Quiet again | 76.0 µs | 44.5k | 5.9 µs |

Ruled out on the way: memory pressure (no reclaim during the runs),
tmpfs huge pages (off), the share of requests served from memory (7% to
17%), the order of the proxies, and heat (a fast round ran at 3.65 GHz,
a slow one at 4.3 GHz).

So compare these scenarios with `--rounds`, and check `cpu-range`: a wide
range means another program took memory bandwidth during some rounds.

### Other programs and p99

Other programs disturb p99 and requests per second, not CPU per request.
Only root can keep them off the benchmark's CPUs, and a thread of the
proxy or of h2load that shares a CPU with one waits a time slice, a few
milliseconds. In hit-64k, burrow's p99 went from 0.36 ms to 2.5-3 ms
with four busy loops on any CPUs, or two loops of 50 ms processes (as a
test suite runs), and stayed put with four busy loops pinned to CPUs the
benchmark does not use. ATS's p99 rose the same way.

So each row has `other-cpu`, the CPUs other programs used during the
scenario, and a run lists the rounds where it reached 0.5. It cannot
tell which CPUs that work ran on, so a flagged round's p99 may be fine.
On a quiet machine, too, burrow's hit-64k p99 is 0.6-1.2 ms in about
one round in five to ten, against 0.35 in the rest; compare medians.
