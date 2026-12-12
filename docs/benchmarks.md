# Benchmarks

`tools/bench.sh` compares burrow with Traffic Server (ATS) under the same
load: the same origin, objects, client (h2load, HTTP/1.1), cores and cache
sizes. Its header says what each scenario does and how it is measured.
These are its results on one machine. They compare the two proxies there;
everything shares one box, so they are not capacities.

## Setup

- AMD Ryzen 7 5700X (8 cores, 16 threads), 64 GB, Linux; everything over
  loopback, the stores on tmpfs.
- burrow 380232c, ReleaseFast. ATS 11.0.0 (master 761e97caf), a Release
  build, with header_rewrite.
- 4 CPUs (2 physical cores) for the proxy, 4 others for h2load (8 for
  hit-1m), 2 for the origin.
- `tools/bench.sh --ats <prefix> --rounds 7`: each figure is the median of
  7 rounds, the proxies taking turns going first.

## Results

![burrow's CPU per request as a share of ATS's, by scenario: 0.36× for hit-1k, 0.52× hit-64k, 0.85× hit-1m, 0.45× hit-many-16k, 0.67× miss-1k, 1.09× disk-256k, 0.39× heavy-1k](benchmarks-cpu.svg)

`tools/bench-chart.py` draws the chart from a run's `results.tsv`.

CPU is the proxy's user and system time per request; p99 is h2load's
request time.

| Scenario | req/s ATS | req/s burrow | CPU ATS | CPU burrow | p99 ATS | p99 burrow | RSS ATS | RSS burrow |
|---|---|---|---|---|---|---|---|---|
| hit-1k | 237k | 574k | 14.9 µs | 5.4 µs | 0.64 ms | 0.17 ms | 60 MB | 13 MB |
| hit-64k | 139k | 245k | 24.5 µs | 12.8 µs | 0.89 ms | 0.37 ms | 61 MB | 13 MB |
| hit-1m | 23.8k | 27.4k | 132 µs | 112 µs | 2.02 ms | 1.70 ms | 63 MB | 15 MB |
| hit-many-16k | 200k | 410k | 17.5 µs | 7.9 µs | 0.79 ms | 0.24 ms | 101 MB | 66 MB |
| miss-1k | 9.5k | 15.6k | 40 µs | 27 µs | 52.4 ms | 2.49 ms | 101 MB | 67 MB |
| disk-256k | 42.5k | 41.8k | 76 µs | 82 µs | 10.9 ms | 1.59 ms | 69 MB | 32 MB |
| heavy-1k | 109k | 268k | 34.5 µs | 13.3 µs | 1.33 ms | 0.37 ms | 61 MB | 15 MB |

- **Hits and misses:** burrow serves 1.15 to 2.4 times the requests per
  second, at 0.36 to 0.85 times the CPU per request, with a lower p99
  and less memory.
- **disk-256k:** burrow uses about 9% more CPU per request (its rounds
  76-87 µs, ATS's 74-77 µs), serves about as many requests per second,
  and its p99 is a seventh of ATS's.
- No round was flagged for other programs' CPU: `other-cpu` was at
  most 0.20 (see below).

## Rules: heavy-1k

heavy-1k is hit-1k with 46 rules over three hooks (`tools/bench-rules`):
header equalities, path prefixes, patterns with a capture, set memberships
and headers built from the request. burrow runs them as burrow rules, and
ATS as header_rewrite rules, the hrw4u output of the same source. On a hit
`send_request` runs in neither, so 42 of them run.

What the rules cost is heavy-1k's CPU per request less hit-1k's:

| Proxy | hit-1k | heavy-1k | The rules |
|---|---|---|---|
| ATS, header_rewrite | 14.9 µs | 34.5 µs | 19.6 µs |
| burrow | 5.4 µs | 13.3 µs | 7.9 µs |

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
Each scenario measures the faster proxy for about 2 s. In a window a
tenth as long, one stall of a few tens of milliseconds set p99: on a
quiet machine, burrow's hit-64k p99 was 0.6-1.2 ms in about one round in
five to ten. Here it was 0.36-0.38 ms in all 7 rounds.

## HTTP/1.1 against HTTP/2 between burrows

`tools/bench-h2-parent.sh`: h2load (HTTP/1.1, `Cache-Control: no-store`)
asks a child burrow, which stores nothing and asks a parent burrow for
everything; the parent answers from its memory cache. Only how the child
asks the parent changes: `h1` HTTP/1.1, `h2` HTTP/2 by prior knowledge,
`h1s` and `h2s` the same over TLS. Every measured request was a hit at
the parent and none reached the origin; none failed. conns is the most
child-to-parent connections seen while measuring (for HTTP/1.1, idle ones
from before count too).

Measured on a quieter machine than the sections above: an AMD Ryzen AI
Max+ 395 (16 cores, 32 threads), Linux 7.3. The child, the parent and
h2load had 4 CPUs (2 physical cores) each; burrow with this section's last
revision, ReleaseFast, io_uring; `--rounds 3`, medians.

| scenario | variant | req/s | p50 ms | p99 ms | child cpu-s/10k | parent cpu-s/10k | conns |
|---|---|---:|---:|---:|---:|---:|---:|
| 1k, 64 at once | h1 | 260203 | 0.23 | 0.41 | 0.129 | 0.033 | 100 |
|  | h2 | 205146 | 0.24 | 0.50 | 0.146 | 0.049 | 4 |
|  | h1s | 231420 | 0.26 | 0.45 | 0.149 | 0.050 | 64 |
|  | h2s | 190042 | 0.27 | 0.56 | 0.162 | 0.059 | 4 |
| 1m, 64 at once | h1 | 6930 | 8.78 | 17.16 | 5.117 | 1.817 | 63 |
|  | h2 | 5620 | 8.46 | 48.51 | 4.833 | 3.367 | 4 |
|  | h1s | 5283 | 11.74 | 14.64 | 6.783 | 3.400 | 64 |
|  | h2s | 4794 | 7.78 | 58.79 | 6.867 | 4.300 | 4 |
| 1k, 1000 at once | h1 | 89600 | 9.04 | 38.71 | 0.344 | 0.061 | 662 |
|  | h2 | 129532 | 6.98 | 14.35 | 0.253 | 0.075 | 4 |
|  | h1s | 33333 | 20.00 | 119.57 | 1.028 | 1.007 | 797 |
|  | h2s | 120959 | 6.28 | 45.64 | 0.280 | 0.071 | 4 |

HTTP/2 holds one connection per child thread (4) however many requests
are in progress, where HTTP/1.1 needs one each. With 1000 at once that
wins: HTTP/2 answers 1.45 times as many requests in the clear, with a
p99 of 14 ms against 39, and 3.6 times as many over TLS, where HTTP/1.1
keeps making TLS connections (its parent spends 14 times the CPU). With
64 at once HTTP/1.1 is still about 25% faster, at a little less CPU.
1 MiB bodies cost the child about the same either way; over HTTP/2 the
parent spends more, and the p99 is worse, likely because each body goes
as DATA frames of 16 KiB at most (burrow asks for no larger), each
taken on its own by the one reader of a connection all the streams
share.

What brought HTTP/2 there, `h2` on this machine, the builds taking turns
in each of 3 rounds (a run apart from the table above), medians:

| | 1k, 64 at once: req/s, p99 ms, child cpu-s/10k | 1k, 1000 at once: req/s, p99 ms, child | 1m, 64 at once: child cpu-s/10k |
|---|---|---|---:|
| one write per small response, faster HPACK, dynamic table (a66be3d) | 151752, 1.48, 0.169 | 84720, 54.07, 0.391 | 6.18 |
| the child: a wake per stream | 145109, 1.38, 0.167 | 83081, 53.74, 0.402 | 4.70 |
| the child: requests flushed together | 204779, 0.48, 0.140 | 126756, 19.78, 0.253 | 4.02 |

1 MiB throughput and p99 moved between runs more than between these
builds (p99 from about 17 to 53 ms for each), so only the child's CPU is
given for them.

- The parent writes a small response in one write: HEADERS wait in the
  buffer for the body's first DATA (unless that DATA must wait for a
  window), and the DATA frame that completes a body of known length
  carries END_STREAM, where it took three writes before (HEADERS, DATA,
  an empty DATA to end the stream). HPACK decodes Huffman a nibble at a
  time from a table and finds static entries by name; the encoder keeps a
  dynamic table (RFC 7541 §2.3.2), so a parent's response HEADERS of 98
  bytes are 22 on a connection's later responses: fewer bytes, about the
  same CPU, on loopback.
- Each of the child's streams waits on its own condition, woken by frames
  for it, not by every frame on the connection; on io_uring each futex
  wait and wake is a ring operation. It shows with 1 MiB bodies, many
  frames each: in every round, the child spent about a quarter less.
- The child no longer flushes each request's HEADERS (and each frame) on
  its own: leaving the connection's writer flushes, unless another task
  is waiting for it, whose frames then go in the same write. The last to
  leave flushes. Requests that come together go to the parent together,
  and the parent reads them together.
