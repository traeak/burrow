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
`h1s` and `h2s` the same over TLS. The child, the parent and h2load had
4 CPUs (2 physical cores) each; burrow with this section's last
revision (HTTP/2 tuned, below), ReleaseFast, io_uring; `--rounds 2`,
medians. Every measured request was a hit at the parent and
none reached the origin; none failed. conns is the most child-to-parent
connections seen while measuring (for HTTP/1.1, idle ones from before
count too).

| scenario | variant | req/s | p50 ms | p99 ms | child cpu-s/10k | parent cpu-s/10k | conns |
|---|---|---:|---:|---:|---:|---:|---:|
| 1k, 64 at once | h1 | 146910 | 0.41 | 0.74 | 0.231 | 0.062 | 64 |
|  | h2 | 95424 | 0.37 | 2.68 | 0.309 | 0.086 | 4 |
|  | h1s | 118342 | 0.52 | 0.85 | 0.293 | 0.098 | 64 |
|  | h2s | 79048 | 0.58 | 2.19 | 0.374 | 0.146 | 4 |
| 1m, 64 at once | h1 | 3952 | 15.52 | 30.20 | 9.242 | 3.817 | 63 |
|  | h2 | 4037 | 14.38 | 39.69 | 8.408 | 4.508 | 4 |
|  | h1s | 3272 | 19.38 | 22.39 | 11.267 | 5.609 | 64 |
|  | h2s | 2621 | 13.86 | 99.64 | 14.117 | 7.600 | 4 |
| 1k, 1000 at once | h1 | 66532 | 12.48 | 49.25 | 0.466 | 0.111 | 646 |
|  | h2 | 59138 | 13.69 | 60.60 | 0.573 | 0.108 | 4 |
|  | h1s | 23500 | 14.84 | 311.69 | 1.246 | 1.560 | 974 |
|  | h2s | 54658 | 14.96 | 62.75 | 0.613 | 0.177 | 4 |

HTTP/2 holds one connection per child thread (4) however many requests
are in progress, where HTTP/1.1 needs one each. Over TLS with 1000 at
once, that is the difference: HTTP/1.1 kept making TLS connections (p99
312 ms, the parent's CPU per request 9 times HTTP/2's). With 1000 at once
in the clear the parent spends no more on HTTP/2 than on HTTP/1.1.

Before the tuning (ee4cc5b, `--rounds 3`), small bodies at 64 at once cost
the parent 0.144 (h2) and 0.231 (h2s) cpu-s/10k, and the child 0.340 and
0.429, at 86684 and 73324 req/s. Three changes brought those down:
- the parent writes a small response in one write: HEADERS wait in the
  buffer for the body's first DATA (unless that DATA must wait for a
  window), and the DATA frame that completes a body of known length
  carries END_STREAM, where it took three before (HEADERS, DATA, an empty
  DATA to end the stream). Its kernel time per request halved;
- HPACK's Huffman decoding a nibble at a time from a table, not a bit at
  a time, and the static table looked up by name, not scanned;
- the encoder keeps a dynamic table (RFC 7541 §2.3.2), so fields that
  repeat go as one byte: a parent's response HEADERS of 98 bytes, 22 on a
  connection's later responses. It saves bytes more than CPU here, on
  loopback.

HTTP/2 still costs more per request than HTTP/1.1 at the child (about 1.35
times at 1 KiB), likely because each request's HEADERS are flushed on
their own and every stream waiting on a connection is woken by any frame
for it: on io_uring the child makes about four more futex operations a
request over HTTP/2. 1 MiB bodies over TLS are slower, and their
p99 worse: each body goes through the connection's reader as DATA frames
of 16 KiB at most, each written and flushed on its own.
