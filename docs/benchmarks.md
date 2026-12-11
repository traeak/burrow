# Benchmarks

`tools/bench.sh` compares burrow with Traffic Server (ATS) under the same
load: the same origin, objects, client (h2load, HTTP/1.1), cores and cache
sizes. Its header says what each scenario does and how it is measured.
These are its results on one machine. They compare the two proxies there;
everything shares one box, so they are not capacities.

## Setup

- AMD Ryzen 7 5700X (8 cores, 16 threads), 64 GB, Linux; everything over
  loopback, the stores on tmpfs.
- burrow 1b3fd24, ReleaseFast. ATS 11.0.0 (master 761e97caf), a Release
  build, with header_rewrite.
- 4 CPUs (2 physical cores) for the proxy, 4 others for h2load (8 for
  hit-1m), 2 for the origin.
- `tools/bench.sh --ats <prefix> --rounds 5`: each figure is the median of
  5 rounds, the proxies taking turns going first.

## Results

![burrow's CPU per request as a share of ATS's, by scenario: 0.35× for hit-1k, 0.51× hit-64k, 0.81× hit-1m, 0.39× hit-many-16k, 0.70× miss-1k, 1.11× disk-256k, 0.38× heavy-1k](benchmarks-cpu.svg)

`tools/bench-chart.py` draws the chart from a run's `results.tsv`.

CPU is the proxy's user and system time per request; p99 is h2load's
request time.

| Scenario | req/s ATS | req/s burrow | CPU ATS | CPU burrow | p99 ATS | p99 burrow | RSS ATS | RSS burrow |
|---|---|---|---|---|---|---|---|---|
| hit-1k | 231k | 568k | 15.2 µs | 5.3 µs | 0.65 ms | 0.17 ms | 60 MB | 13 MB |
| hit-64k | 138k | 239k | 24.4 µs | 12.4 µs | 0.91 ms | 0.42 ms | 61 MB | 13 MB |
| hit-1m | 22.3k | 26.0k | 144 µs | 116 µs | 2.18 ms | 1.73 ms | 63 MB | 15 MB |
| hit-many-16k | 174k | 415k | 19.3 µs | 7.6 µs | 0.92 ms | 0.23 ms | 95 MB | 66 MB |
| miss-1k | 7.2k | 15.5k | 40 µs | 28 µs | 55.3 ms | 2.57 ms | 95 MB | 67 MB |
| disk-256k | 41.0k | 39.1k | 78 µs | 86.5 µs | 10.8 ms | 1.72 ms | 70 MB | 31 MB |
| heavy-1k | 108k | 269k | 34.8 µs | 13.2 µs | 1.33 ms | 0.37 ms | 61 MB | 16 MB |

- **Hits and misses:** burrow serves 1.2 to 2.5 times the requests per
  second, at a third to four fifths of the CPU per request, with a lower
  p99 and less memory.
- **disk-256k** is the one scenario where ATS uses less CPU per request,
  about 10% less, and serves slightly more requests per second. burrow's
  p99 is a sixth of ATS's.

## Rules: heavy-1k

heavy-1k is hit-1k with 46 rules over three hooks (`tools/bench-rules`):
header equalities, path prefixes, patterns with a capture, set memberships
and headers built from the request. burrow runs them as burrow rules, and
ATS as header_rewrite rules, the hrw4u output of the same source. On a hit
`send_request` runs in neither, so 42 of them run.

What the rules cost is heavy-1k's CPU per request less hit-1k's:

| Proxy | hit-1k | heavy-1k | The rules |
|---|---|---|---|
| ATS, header_rewrite | 15.2 µs | 34.8 µs | 19.6 µs |
| burrow | 5.3 µs | 13.2 µs | 7.9 µs |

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
