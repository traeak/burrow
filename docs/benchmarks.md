# Benchmarks

`tools/bench.sh` compares burrow with Traffic Server (ATS) under the same
load: the same origin, objects, client (h2load, HTTP/1.1), cores and cache
sizes. Its header says what each scenario does and how it is measured.
These are its results on one machine. They compare the two proxies there;
everything shares one box, so they are not capacities.

## Setup

- AMD Ryzen 7 5700X (8 cores, 16 threads), 64 GB, Linux; everything over
  loopback, the stores on tmpfs.
- burrow 11b936b, ReleaseFast. ATS 11.0.0 (master 761e97caf), a Release
  build, with header_rewrite.
- 4 CPUs (2 physical cores) for the proxy, 4 others for h2load (8 for
  hit-1m), 2 for the origin.
- `tools/bench.sh --ats <prefix> --rounds 5`: each figure is the median of
  5 rounds, the proxies taking turns going first.

## Results

![burrow's CPU per request as a share of ATS's, by scenario: 0.35× for hit-1k, 0.51× hit-64k, 0.86× hit-1m, 0.39× hit-many-16k, 0.64× miss-1k, 1.01× disk-256k, 0.38× heavy-1k](benchmarks-cpu.svg)

`tools/bench-chart.py` draws the chart from a run's `results.tsv`.

CPU is the proxy's user and system time per request; p99 is h2load's
request time.

| Scenario | req/s ATS | req/s burrow | CPU ATS | CPU burrow | p99 ATS | p99 burrow | RSS ATS | RSS burrow |
|---|---|---|---|---|---|---|---|---|
| hit-1k | 226k | 561k | 15.3 µs | 5.4 µs | 0.66 ms | 0.17 ms | 60 MB | 13 MB |
| hit-64k | 131k | 209k | 25.0 µs | 12.8 µs | 0.96 ms | 2.15 ms | 61 MB | 13 MB |
| hit-1m | 23.7k | 27.0k | 132 µs | 114 µs | 2.16 ms | 1.92 ms | 63 MB | 15 MB |
| hit-many-16k | 175k | 371k | 19.8 µs | 7.8 µs | 0.92 ms | 0.59 ms | 94 MB | 66 MB |
| miss-1k | 6.9k | 15.5k | 44 µs | 28 µs | 55.4 ms | 2.53 ms | 94 MB | 67 MB |
| disk-256k | 41.5k | 45.7k | 76 µs | 76.5 µs | 10.9 ms | 1.56 ms | 69 MB | 31 MB |
| heavy-1k | 107k | 268k | 35.2 µs | 13.2 µs | 1.35 ms | 0.37 ms | 60 MB | 15 MB |

- **Hits and misses:** burrow serves 1.1 to 2.5 times the requests per
  second, at a third to nine tenths of the CPU per request, with less
  memory and, but for hit-64k, a lower p99.
- **hit-64k:** burrow's p99 ranged from 0.36 to 2.84 ms over the five
  rounds, and its requests per second from 191k to 247k, while its CPU
  per request stayed within 12.2-14.2 µs. The run before, at 1b3fd24,
  gave 0.42 ms. Other programs were running (load average up to 3.7);
  whether the spread is theirs, as with disk-256k below, or comes from
  the commits since has not been checked.
- **disk-256k:** the two use the same CPU per request; burrow serves
  about 10% more requests per second, and its p99 is a seventh of
  ATS's.

## Rules: heavy-1k

heavy-1k is hit-1k with 46 rules over three hooks (`tools/bench-rules`):
header equalities, path prefixes, patterns with a capture, set memberships
and headers built from the request. burrow runs them as burrow rules, and
ATS as header_rewrite rules, the hrw4u output of the same source. On a hit
`send_request` runs in neither, so 42 of them run.

What the rules cost is heavy-1k's CPU per request less hit-1k's:

| Proxy | hit-1k | heavy-1k | The rules |
|---|---|---|---|
| ATS, header_rewrite | 15.3 µs | 35.2 µs | 19.9 µs |
| burrow | 5.4 µs | 13.2 µs | 7.8 µs |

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
