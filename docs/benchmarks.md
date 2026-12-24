# Benchmarks

`tools/bench.sh` compares burrow with Traffic Server (ATS) under the same
load: the same origin, objects, client (h2load, HTTP/1.1), cores and cache
sizes. Its header says what each scenario does and how it is measured.
These are its results on one machine. They compare the two proxies there;
everything shares one box, so they are not capacities.

## Setup

- AMD Ryzen AI Max+ 395 (16 cores, 32 threads), 128 GB, Void Linux 7.3;
  everything over loopback, the stores on tmpfs.
- burrow a8f9e28, ReleaseFast.
  ATS 11.0.0 (master 22df42960 with the zig_dsl plugin, 130de8dbf), a
  Release build, with header_rewrite and zig_dsl.
- 4 CPUs (2 physical cores) for the proxy, 4 others for h2load (8 for
  hit-1m), 2 for the origin.
- `tools/bench.sh --ats <prefix> --rounds 7`: each figure is the median of
  7 rounds, the proxies taking turns going first, started with the GPU idle.

## Results

![burrow's CPU per request as a share of ATS's, by scenario: 0.45× for hit-1k, 0.61× hit-64k, 0.92× hit-1m, 0.56× hit-many-16k, 1.06× miss-1k, 1.03× disk-256k, 0.39× heavy-1k, 0.43× heavyz-1k](benchmarks-cpu.svg)

`tools/bench-chart.py` draws the chart from a run's `results.tsv`.

CPU is the proxy's user and system time per request; p99 is h2load's
request time.

| Scenario | req/s ATS | req/s burrow | CPU ATS | CPU burrow | p99 ATS | p99 burrow | RSS ATS | RSS burrow |
|---|---|---|---|---|---|---|---|---|
| hit-1k | 504k | 1001k | 6.9 µs | 3.1 µs | 0.28 ms | 0.11 ms | 61 MB | 15 MB |
| hit-64k | 260k | 370k | 11.9 µs | 7.3 µs | 0.43 ms | 0.24 ms | 62 MB | 16 MB |
| hit-1m | 27.2k | 28.5k | 124 µs | 114 µs | 1.36 ms | 1.34 ms | 64 MB | 18 MB |
| hit-many-16k | 388k | 662k | 8.7 µs | 4.9 µs | 0.37 ms | 0.15 ms | 102 MB | 61 MB |
| miss-1k | 24.6k | 40.7k | 11.0 µs | 11.7 µs | 0.11 ms | 0.98 ms | 102 MB | 62 MB |
| disk-256k | 52.5k | 55.8k | 59 µs | 61 µs | 10.7 ms | 1.24 ms | 71 MB | 34 MB |
| heavy-1k | 195k | 467k | 19.3 µs | 7.5 µs | 0.70 ms | 0.21 ms | 61 MB | 18 MB |
| heavyz-1k | 218k | 472k | 17.2 µs | 7.4 µs | 0.53 ms | 0.21 ms | 63 MB | 19 MB |

- **Hits:** burrow serves 1.05 to 2.0 times the requests per second, at
  0.45 to 0.92 times the CPU per request, with a lower p99 (level on
  hit-1m) and a quarter to three fifths of the memory.
- **miss-1k:** burrow serves 1.65 times the requests per second at about
  the same CPU per request (6% more). Its p99 is higher, 0.98 ms against
  0.11 ms; ATS's max is 88 ms against burrow's 1.9 ms (85-91 ms in every
  round). These are 16 connections asking for one URL that may not be
  stored, from an origin in Python that is the limit: [below](#misses) is
  what a miss itself costs.
- **disk-256k:** burrow uses about 3% more CPU per request (its rounds
  59.2-63.0 µs, ATS's 57.3-61.8 µs), serves 6% more requests per second,
  and its p99 is a ninth of ATS's.
- Other programs used at most 0.1 of a CPU in any round (`other-cpu`).

## Over TLS

`tools/bench.sh --client h1s` asks each proxy over HTTP/1.1 over TLS, and
`--client h2s` over HTTP/2 over TLS (one stream at a time on each
connection, as HTTP/1.1's one request). Both proxies serve the same
self-signed RSA certificate, and both negotiated TLS 1.3 with
TLS_AES_256_GCM_SHA384. The machine above had no kTLS (the `tls` module
was not loaded), so OpenSSL encrypts everything for both; with it, both
are slower ([below](#kernel-tls)). Both are
the builds above; burrow sends without the ring (since 3f44a0a), over
HTTP/1.1 four TLS records at a time. Over HTTP/2 that build still sent
each 16 KiB DATA frame alone: large objects have got faster since
([below](#how-much-a-thread-sends-at-once)).
`--rounds 7`, medians; every response was a 2xx and none failed.

| Scenario | h1s req/s ATS | h1s req/s burrow | h1s CPU ATS | h1s CPU burrow | h2s req/s ATS | h2s req/s burrow | h2s CPU ATS | h2s CPU burrow |
|---|---|---|---|---|---|---|---|---|
| hit-1k | 358k | 684k | 10.1 µs | 4.9 µs | 274k | 517k | 13.6 µs | 6.8 µs |
| hit-64k | 123k | 174k | 27.2 µs | 19.0 µs | 88.6k | 121k | 39.0 µs | 27.2 µs |
| hit-1m | 10.3k | 14.0k | 301 µs | 228 µs | 7.5k | 9.3k | 427 µs | 339 µs |
| hit-many-16k | 240k | 391k | 14.3 µs | 9.1 µs | 175k | 329k | 20.5 µs | 11.0 µs |
| miss-1k | 22.3k | 40.2k | 13.3 µs | 13.7 µs | 20.7k | 39.9k | 16.3 µs | 14.7 µs |
| disk-256k | 30.7k | 36.0k | 99.1 µs | 94.9 µs | 21.7k | 27.2k | 147 µs | 124 µs |
| heavy-1k | 168k | 385k | 22.6 µs | 9.3 µs | 135k | 300k | 28.6 µs | 12.3 µs |
| heavyz-1k | 183k | 385k | 20.7 µs | 9.4 µs | 145k | 302k | 26.5 µs | 12.3 µs |

burrow's CPU per request as a share of ATS's, in the clear and over TLS:

| Scenario | h1 | h1s | h2s |
|---|---|---|---|
| hit-1k | 0.45× | 0.49× | 0.50× |
| hit-64k | 0.61× | 0.70× | 0.70× |
| hit-1m | 0.92× | 0.76× | 0.79× |
| hit-many-16k | 0.56× | 0.64× | 0.54× |
| miss-1k | 1.06× | 1.03× | 0.90× |
| disk-256k | 1.03× | 0.96× | 0.84× |
| heavy-1k | 0.39× | 0.41× | 0.43× |
| heavyz-1k | 0.43× | 0.45× | 0.46× |

- **Small objects and rules:** burrow keeps most of its lead: 0.41 to
  0.50 times ATS's CPU per request on hit-1k and heavy-1k, serving 1.9 to
  2.3 times the requests.
- **Large objects:** the lead narrows as encrypting the body becomes most
  of the work. On hit-64k and hit-1m burrow uses 0.70 to 0.79 times ATS's
  CPU, on disk-256k 0.96 times over HTTP/1.1 and 0.84 over HTTP/2.
- **What sending without the ring did:** cafede4, from before it, run beside
  this one for 3 rounds, used 1.00 and 0.91 times ATS's CPU on hit-1m,
  over HTTP/1.1 and HTTP/2, and 1.08 and 0.88 times on disk-256k.
- **p99** is lower for burrow but in two cases: miss-1k (0.99 against
  0.19 ms over HTTP/1.1, 1.00 against 0.43 ms over HTTP/2), and hit-1m
  over HTTP/2, 5.7 against 4.4 ms, where cafede4 had 3.9: a thread sent up
  to 1 MiB before its other connections ran, a whole response. Mended
  since ([below](#how-much-a-thread-sends-at-once)).
- Other programs used at most 0.18 of a CPU in any round.

## How much a thread sends at once

A thread sends without the ring while its client's socket has room, up to
a limit, and then lets its other connections run. That limit was 1 MiB,
so 1 MiB hits went out one whole response after another. Over HTTP/2 each
16 KiB DATA frame was also a send of its own. Now the limit is 256 KiB,
and a stream no other is waiting behind puts up to four DATA frames in a
send, within its window (RFC 9113 §5.2) and the frame size the client
takes (§4.2).

Before is 686ee50. `tools/bench.sh --client h2s` and `h1s`, 9 rounds, the
builds in turn, medians; on another machine than the tables above (Ryzen 5
3600, 12 threads, the store on tmpfs), so only the two columns of a pair
compare. The mixes are made-up sizes, log-uniform; "small" is under
128 KiB. No request failed.

| Scenario | h2s CPU before | h2s CPU now | h2s p99 before | h2s p99 now | h1s CPU before | h1s CPU now | h1s p99 before | h1s p99 now |
|---|---|---|---|---|---|---|---|---|
| hit-1k | 18.2 µs | 18.3 µs | 0.35 ms | 0.36 ms | 16.1 µs | 16.1 µs | 0.40 ms | 0.40 ms |
| hit-64k | 89.4 µs | 79.1 µs | 2.55 ms | 2.66 ms | 66.2 µs | 66.1 µs | 1.57 ms | 1.56 ms |
| hit-1m | 1107 µs | 982 µs | 16.0 ms | 10.9 ms | 863 µs | 868 µs | 9.26 ms | 8.51 ms |
| disk-256k | 389 µs | 362 µs | 6.01 ms | 5.03 ms | 311 µs | 312 µs | 4.42 ms | 4.35 ms |
| mix-mem | 401 µs | 348 µs | 11.4 ms | 13.2 ms | 309 µs | 309 µs | 7.95 ms | 9.80 ms |
| mix-mem, small | | | 8.51 ms | 3.90 ms | | | 5.47 ms | 3.85 ms |
| mix-mem, large | | | 12.5 ms | 14.2 ms | | | 8.64 ms | 10.6 ms |
| mix-disk | 522 µs | 488 µs | 12.8 ms | 13.0 ms | 440 µs | 443 µs | 10.1 ms | 11.1 ms |
| mix-disk, small | | | 10.9 ms | 7.38 ms | | | 7.97 ms | 6.89 ms |
| mix-disk, large | | | 13.9 ms | 14.3 ms | | | 11.1 ms | 12.3 ms |

- **Over HTTP/1.1** the limit saves no CPU, and the mixes' p99 over all
  sizes is 10 to 23% higher: what it buys is small objects sooner, and
  1 MiB hits with an 8% lower p99.
- **Over HTTP/2** large objects take 7 to 13% less CPU, and 1 MiB hits
  have two thirds of the p99.
- **Mixed sizes: large objects pay for small ones.** A small one no longer
  waits for whole large ones, so its p99 is 14 to 54% lower; a large one
  gives way more often, and its p99 is 3 to 22% higher.
- **Against ATS** there, 5 rounds over HTTP/2: hit-1m has a p99 of 10.0 ms
  against 25.5, and 0.71 times the CPU per request.
- **Other programs** used half a CPU or more in 111 of the 162 h2s runs,
  all in the first seven rounds (none in the h1s ones). The last two
  rounds, without them, agree: hit-1m's p99 is 16.0 ms before and 10.1
  now, its CPU 1111 and 974 µs.
- **In the clear** HTTP/1.1 is as it was: only TLS connections send
  without the ring. HTTP/2's DATA frames go four to a send there too;
  that is not measured here.
- **Which limit:** on the machine of the tables above, HTTP/2 hit-1m took
  350 µs with a p99 of 5.87 ms at 1 MiB, and 352 µs and 4.23 ms at
  256 KiB; four frames a send as well, 300 µs and 3.42 ms (10 rounds). In
  another 8 rounds, 128 KiB served small objects of a mix sooner still
  (p99 0.93 ms against 1.33) and large ones later (5.24 against 4.76), and
  over HTTP/1.1 cost 1 to 2% more CPU than 256 KiB on mixes and hit-1m.

## Kernel TLS

With kTLS (burrow's `.ktls = true`, ATS's `proxy.config.ssl.ktls.enabled`)
the kernel encrypts responses, not OpenSSL. **It is slower for both
proxies**, but for burrow's 1 KiB hits, where it makes no difference; so
burrow leaves it off.

`tools/bench.sh` at 9d11c6f, hits in memory, TLS 1.3 with
TLS_AES_256_GCM_SHA384, off and on taking turns, medians. That the kernel
took the connections was read from `/proc/net/tls_stat`: for ATS both
ways, for burrow only sending (it leaves decrypting to OpenSSL). No
request failed.

Against ATS 11.0.0 on the Ryzen AI Max+ 395 (Linux 7.3), 6 rounds:

| Scenario | client | req/s ATS off | on | req/s burrow off | on | CPU ATS off | on | CPU burrow off | on |
|---|---|---|---|---|---|---|---|---|---|
| hit-1k | h1s | 308k | 278k | 596k | 615k | 11.8 µs | 13.1 µs | 5.6 µs | 5.5 µs |
| hit-64k | h1s | 110k | 88.3k | 152k | 124k | 30.2 µs | 38.0 µs | 21.9 µs | 26.1 µs |
| hit-1m | h1s | 8.97k | 7.40k | 12.2k | 8.61k | 346 µs | 435 µs | 264 µs | 390 µs |
| hit-1k | h2s | 224k | 214k | 460k | 428k | 16.6 µs | 17.5 µs | 7.4 µs | 7.6 µs |
| hit-64k | h2s | 76.0k | 64.6k | 127k | 97.9k | 45.2 µs | 53.9 µs | 26.4 µs | 33.2 µs |
| hit-1m | h2s | 6.41k | 5.30k | 9.90k | 7.34k | 502 µs | 626 µs | 330 µs | 441 µs |

Other programs used that machine's GPU and some of its CPUs for part of
this run, so differences of a few percent mean nothing; on hit-64k and
hit-1m kTLS took more CPU in every round. burrow alone, 8 rounds, on that
machine when it was quiet, and on a Ryzen 5 3600 (burrow on 2 CPUs):

| Scenario | client | CPU off, 395 | on | | CPU off, 3600 | on | |
|---|---|---|---|---|---|---|---|
| hit-1k | h1s | 4.9 µs | 4.9 µs | 0% | 14.3 µs | 14.4 µs | +1% |
| hit-64k | h1s | 19.4 µs | 23.8 µs | +23% | 61.1 µs | 74.5 µs | +22% |
| hit-1m | h1s | 237 µs | 350 µs | +48% | 806 µs | 1069 µs | +33% |
| hit-1k | h2s | 6.8 µs | 6.9 µs | +1% | 16.8 µs | 16.6 µs | -1% |
| hit-64k | h2s | 24.6 µs | 30.5 µs | +24% | 74.4 µs | 89.5 µs | +20% |
| hit-1m | h2s | 298 µs | 382 µs | +28% | 909 µs | 1103 µs | +21% |

- **Why** was not found: the kernel could not be profiled there. kTLS
  saves no encryption, only moves it. It is not a slow cipher (the 395's
  kernel has AES-GCM with AVX-512), nor io_uring, which burrow's sends go
  through with kTLS and not without: on `BURROW_IO=threaded`, hit-64k and
  hit-1m took 22 to 67% more CPU with it.
- **Where it could win** was not measured: a network card that encrypts,
  which Linux uses through kTLS; and files sent with no copy through the
  program, which neither proxy does over TLS.

## Misses

What a miss costs beyond its parent's time, with an origin that is not the
limit (a Go one, over 300k requests a second), 1 KiB `no-store`
responses, HTTP/1.1 in the clear. A single connection's miss takes about
25 µs more through burrow than from the origin.

Two things made misses wait on each other, both mended after 04b2a06.
Requests for one URL waited for the first one's response, and when that
could not be shared, each only then sent its own; now a URL is known not
to be shareable for a minute ([caching](caching.md), "Collapsed requests"); later, nor
does a request wait for one that asked for `no-store` itself ([measured
between burrows](#in-the-clear-again-after-two-more-changes)). And every
fetch that ended woke all the requests waiting, for whatever URL. On a
Ryzen 7 5700X, burrow on 2 cores, builds in turn, medians of 3 rounds of
2 s, each connection with URLs of its own but for "one URL":

| Case | req/s before | req/s now | CPU before | CPU now | p50 before | p50 now | p99 before | p99 now |
|---|---|---|---|---|---|---|---|---|
| one URL, origin takes 20 ms, 16 connections | 416 | 776 | | | 40.7 ms | 20.5 ms | 41.2 ms | 21.2 ms |
| one URL, origin takes 20 ms, 512 connections | 12.2k | 24.6k | 59 µs | 40 µs | 43.3 ms | 20.6 ms | 55.6 ms | 22.8 ms |
| many URLs, origin takes 20 ms, 512 connections | 24.5k | 24.7k | 45 µs | 46 µs | 20.7 ms | 20.6 ms | 23.4 ms | 23.1 ms |
| many URLs, while 400 requests wait for one other | 33.7k | 86.0k | 107 µs | 32 µs | 0.39 ms | 0.15 ms | 1.56 ms | 1.08 ms |

The last is a hold: a crowd waiting for one object must not slow the rest.

Against ATS, `tools/bench.sh` with that origin on the machine of the
tables above, 16 connections, 3 rounds, medians. "Many URLs" is one list
of 100,000 that every connection starts at the top of. Other programs were
using that machine's GPU and up to 5 CPUs, so small differences mean
nothing.

| Case | req/s ATS | req/s burrow | p50 ATS | p50 burrow | p99 ATS | p99 burrow | max ATS | max burrow |
|---|---|---|---|---|---|---|---|---|
| one URL | 47.5k | 173k | 0.02 ms | 0.08 ms | 0.04 ms | 0.27 ms | 91 ms | 3.2 ms |
| many URLs | 155k | 171k | 0.09 ms | 0.08 ms | 0.28 ms | 0.28 ms | 60 ms | 3.6 ms |
| one URL, origin takes 20 ms | 225 | 773 | 75.7 ms | 20.7 ms | 91.1 ms | 21.1 ms | 102 ms | 21.9 ms |
| many URLs, origin takes 20 ms | 669 | 758 | 20.9 ms | 20.6 ms | 76.5 ms | 21.8 ms | 92 ms | 41.2 ms |

- **ATS's low p50 and p99 for one URL** are of the requests it serves
  quickly: it answers a quarter as many, and some take up to 91 ms.
  Requests for many URLs take the two about the same time.

## Rules: heavy-1k

heavy-1k is hit-1k with 46 rules over three hooks (`tools/bench-rules`):
header equalities, path prefixes, patterns with a capture, set memberships
(`oneOf`) and headers built from the request. burrow runs them as burrow rules, and
ATS as header_rewrite rules, the hrw4u output of the same source. On a hit
`send_request` runs in neither, so 42 of them run.

heavyz-1k is heavy-1k with ATS running the same rules in zig_dsl, the ATS
remap plugin burrow's rules came from (`heavy_ats.zig`, `heavy.zig`
importing `ats`); burrow runs heavy-1k's rules again. bench.sh runs it only
when the ATS installation has zig_dsl.

What the rules cost is the scenario's CPU per request less hit-1k's:

| Proxy | hit-1k | with the rules | The rules |
|---|---|---|---|
| ATS, header_rewrite (heavy-1k) | 6.9 µs | 19.3 µs | 12.4 µs |
| ATS, zig_dsl (heavyz-1k) | 6.9 µs | 17.2 µs | 10.3 µs |
| burrow (heavy-1k) | 3.1 µs | 7.5 µs | 4.4 µs |

The same rules cost burrow 2.8 times less than header_rewrite and 2.3
times less than zig_dsl. zig_dsl runs them as burrow does, from the same
kind of plan, and costs ATS 2.1 µs less than header_rewrite, yet still 2.3
times burrow: in ATS most of the rules' cost is its plugin API and header
calls, not the engine. With `oneOf`, each set membership reads its header
once rather than once per string; that took 0.6 µs off burrow's rules
(4.7 µs before, in a run of b983c18) and 1.5 µs off zig_dsl's (11.8 µs).
Both engines now also read a header or URL part once while nothing
changes it, however many rules test it, which saves heavy's set tests the
8 headers its equality tests read. That took 0.6 µs off zig_dsl's rules
(10.3 µs in a run of 932e127, with header_rewrite at 12.0 µs), where each
read is a call into ATS, and nothing measurable off burrow's (4.1 µs),
where a read is a scan of the request's own header list (see [The read
cache alone](#the-read-cache-alone)). Before timing, the rules were checked against an echo origin: in
zig_dsl's benchmark, `heavy_ats.zig` sets the same headers as header_rewrite
on three requests, and burrow's `heavy.zig` is the same rules.

## The read cache alone

`tools/bench-rules/reads.zig` runs rules on burrow's own rules host, with
no serving: a fresh copy of a request, then remap and send_response, as on
a hit. It times each case twice from one loaded plan, once as loaded and
once with its cache flags emptied, so every read is a host call. It first
checks that both leave the same request and response.

```sh
zig build bench-reads -Doptimize=ReleaseFast && taskset -c 2 zig-out/bin/bench-reads
```

On the machine above, pinned to one CPU, with the request's copy (about
40 ns) taken out; each figure is the median of 5 runs of the binary, each
the best of 7 timings:

| Rules, request | With the cache | Without | Saved |
|---|---|---|---|
| 40-branch table on X-Tenant, 4 headers | 341 ns | 643 ns | 302 ns (47%) |
| the same, 12 headers | 354 ns | 752 ns | 397 ns (53%) |
| the same, 30 headers | 361 ns | 956 ns | 596 ns (62%) |
| heavy-1k's rules, its 11-header request | 1,918 ns | 2,014 ns | 100 ns (5%) |
| heavy-1k's rules, 30 headers | 2,103 ns | 2,229 ns | 130 ns (6%) |

A read costs burrow 8-15 ns, a scan of the request's header list that
grows with it, far less than a call into ATS; but a table that tests one
header 40 times reads it 40 times without the cache. heavy-1k repeats 8
reads, which saves about 0.1 µs, under what bench.sh's CPU per request
resolves.

## Loading rules

`tools/bench-rules/load.zig` times loading rules: a file alone, as a
reload loads each file (`File.load`: parsing, checking and lowering to
plans), then whole config generations (`Live.loadFrom`) of 500 remap
rules that each name their own copy of a file, or all name one copy. The
files are those of zig_dsl's load benchmark, `ats` written `burrow`:
the doc example's remap rules (3 rules), a 40-branch table on X-Tenant
(route40) and 400 independent ifs (flat400).

```sh
zig build bench-load -Doptimize=ReleaseFast && taskset -c 2 zig-out/bin/bench-load
```

On the Ryzen AI Max+ 395 above, burrow 835475a with `load.zig`, pinned to
one CPU. The file alone is the best of 200 loads; a config, the best of 7.
In 5 rounds, burrow's harness took turns with zig_dsl's `bench.zig` (ATS
130de8dbf), which times zig_dsl's loader on the same files; medians:

| File | burrow, file alone | zig_dsl's loader | burrow, per file in a config |
|---|---|---|---|
| example | 6.6 µs | 7.4 µs | 8.4 µs |
| route40 | 40.7 µs | 46.5 µs | 43.5 µs |
| flat400 | 387-431 µs | 491 µs | 408 µs |

- **Per rule:** about 1.0 µs, on route40 and flat400. On example and
  route40 burrow's loader takes 11-12% less than zig_dsl's, in every
  round; each program uses its own allocator.
- **flat400 alone** depends on the memory the allocator already holds:
  431 µs timed first thing, 387 µs after the harness's second of untimed
  loads (two runs). The smaller files don't move.
- **A config:** 500 rules each naming its own route40 file load in 22 ms,
  each its own flat400 file in 204 ms; per file, reading it included,
  that is about what the file costs alone. A file named by several rules
  is loaded once: 500 rules naming one flat400 file load in 0.8 ms, and
  500 naming no rules file in 0.3 ms.
- **ATS**, in a run a day earlier on this machine, loads 500 remap
  instances of zig_dsl at 98 µs each for route40 and 622 µs for flat400
  (header_rewrite 80 and 610 µs), since each instance loads its own copy.

## Variation between runs

Keep `--work` on tmpfs (the default is under `$TMPDIR` or `/tmp`). With it
on an NVMe disk, ATS's disk-256k served 6.1k requests a second rather than
49k, at a p50 of 5.2 ms, and `other-cpu` read 1 to 3.5 CPUs in every round
of every scenario, for both proxies.

On the Ryzen AI Max+ 395 above, two things to allow for:

- **hit-1m** moves by a tenth either way between rounds. A 3-round run of
  an older burrow (cafede4) once came out 11% below a 7-round one of
  a8f9e28, 101 against 114 µs. Taking turns for 10 rounds each, the two
  were level: 111 µs (101-121) and 110 µs (102-116). Take turns, and more
  than 3 rounds, before believing a difference of 10% here.
- **A language model server on the GPU**, with a CPU of its own, raised the
  CPU per request of both proxies by 6-44%, which `other-cpu` cannot
  correct for. Their ratios moved less, but moved: miss-1k in the clear
  from 1.06× to 1.27×. Wait for `gpu_busy_percent` to be 0.

The rest of this section was measured on an AMD Ryzen 7 5700X (8 cores,
16 threads), where earlier results were taken.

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
five to ten. Here it was 0.23-0.24 ms in all 7 rounds.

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
| 1k, 64 at once | h1 | 254938 | 0.23 | 0.44 | 0.133 | 0.033 | 100 |
|  | h2 | 236739 | 0.26 | 0.49 | 0.148 | 0.047 | 4 |
|  | h1s | 226998 | 0.26 | 0.45 | 0.150 | 0.049 | 64 |
|  | h2s | 213121 | 0.28 | 0.54 | 0.165 | 0.060 | 4 |
| 1m, 64 at once | h1 | 7122 | 8.51 | 16.73 | 4.967 | 1.800 | 64 |
|  | h2 | 6319 | 9.71 | 13.81 | 5.533 | 2.417 | 4 |
|  | h1s | 5334 | 11.85 | 13.94 | 6.850 | 3.383 | 64 |
|  | h2s | 4733 | 13.18 | 18.78 | 7.583 | 4.200 | 4 |
| 1k, 1000 at once | h1 | 92932 | 8.92 | 36.81 | 0.340 | 0.059 | 640 |
|  | h2 | 127927 | 7.39 | 13.55 | 0.247 | 0.076 | 4 |
|  | h1s | 34757 | 21.10 | 100.82 | 1.008 | 0.975 | 728 |
|  | h2s | 127638 | 7.05 | 15.45 | 0.269 | 0.077 | 4 |

HTTP/2 holds one connection per child thread (4) however many requests
are in progress, where HTTP/1.1 needs one each. With 1000 at once that
wins: HTTP/2 answers 1.4 times as many requests in the clear, with a p99
of 14 ms against 37, and 3.7 times as many over TLS (p99 15 ms against
101), where HTTP/1.1 keeps making TLS connections (its parent spends 13
times the CPU). With 64 at once HTTP/1.1 is still about 7% faster, at a
little less CPU. (Part of HTTP/1.1's deficit
at 1000 was these `no-store` requests waiting for each other, since
mended: [below](#in-the-clear-again-after-two-more-changes).) With 1 MiB
bodies HTTP/2 answers about 11% fewer requests, the child spending about 11% more CPU and the parent more
than for HTTP/1.1; its p99 is about HTTP/1.1's (14 ms against 17 in the
clear, 19 against 14 over TLS). The machine had no kTLS (the tls module
was not loaded), so OpenSSL encrypts every TLS record here.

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

What took away the 1 MiB tail: the build before against the one with
both changes below, run one after the other (all scenarios, `--rounds
3`, medians):

| | 1m h2: req/s, p99 ms, child, parent cpu-s/10k | 1m h2s: req/s, p99 ms, child, parent | 1k, 64 at once: h2, h2s req/s | 1k, 1000 at once: h2s p99 ms |
|---|---|---|---|---:|
| before | 6559, 41.24, 4.900, 3.283 | 4563, 57.01, 7.000, 4.400 | 212555, 185531 | 47.77 |
| TCP_NODELAY, the writer in turn | 6319, 13.81, 5.533, 2.417 | 4733, 18.78, 7.583, 4.200 | 236739, 213121 | 15.45 |

- The child's connections to a parent set TCP_NODELAY (the parent's
  accepted ones always had). Without it a small frame (a WINDOW_UPDATE,
  a request's HEADERS) could wait for the ACK of an earlier one, which
  the parent delays up to 40 ms: a connection's window update held that
  long stalled every stream on it, and they ended together. In the clear,
  1 MiB at 64 at once had 9 to 271 requests in 6000 over 25 ms (probe
  runs of the build before); with it, none in three.
- The parent's streams take turns at the connection's writer, a frame
  each, in the order they asked. A mutex let the stream that had just
  written take it straight back (likely because its waiters' wakes are
  ring operations, seen no sooner than its own write's completion), so
  each body went whole, 64 frames in a row, while the others waited. Asked directly with 16
  streams on each of 4 connections, the parent's p99 over TLS was 194 to
  427 ms (some streams waited over a second); now 15 ms, and in the
  clear it answers twice as many (12490 req/s against 6028; one run
  each). The child's CPU for 1 MiB rises (its reader wakes a different
  stream for each frame, not one for 64). So does the p50: streams now
  end together rather than one after another (1 MiB h2s 13.2 ms against
  7.7; h2 9.7 against 8.6).

### In the clear again, after two more changes

The same tool with other cases (its scenarios edited, and h2load's
threads never more than its connections) on a smaller machine with 12
threads, 2 CPUs each for the child, the parent and h2load; 12 rounds, the
builds and the protocols taking turns, medians. A is 686ee50; B is
f547f2f, with large HTTP/2 bodies written without holding up other streams
(27a86c8) and misses that do not wait for what cannot be shared; C is B
and requests with `no-store` that wait for none of their kind. None
failed.

HTTP/2, the three builds:

| scenario | req/s A | B | C | p99 ms A | B | C | parent µs/request A | B | C |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1m, 2 at once | 1658 | 1998 | 2000 | 1.35 | 1.13 | 1.19 | 588 | 388 | 397 |
| 1m, 4 at once | 2377 | 2360 | 2372 | 2.50 | 2.00 | 1.92 | 499 | 341 | 344 |
| 1m, 16 at once | 1787 | 1790 | 1786 | 12.55 | 12.55 | 10.34 | 560 | 557 | 548 |
| 1m, 64 at once | 1708 | 1706 | 1704 | 51.34 | 53.34 | 48.13 | 552 | 551 | 517 |
| 256k, 4 at once | 8550 | 8506 | 8560 | 0.57 | 0.60 | 0.53 | 139 | 94 | 91 |
| 256k, 16 at once | 7412 | 7394 | 7682 | 2.75 | 2.95 | 2.24 | 102 | 85 | 76 |
| 1k, 64 at once | 46110 | 45106 | 47600 | 2.52 | 2.73 | 1.65 | 13.2 | 13.3 | 12.1 |
| 1k, 1000 at once | 30270 | 30290 | 33554 | 47.09 | 47.55 | 41.79 | 21.2 | 21.5 | 17.9 |

HTTP/1.1 against HTTP/2, build C:

| scenario | req/s h1 | h2 | p99 ms h1 | h2 | child µs/request h1 | h2 | parent h1 | h2 | conns h1 | h2 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1m, 2 at once | 2382 | 2000 | 0.96 | 1.19 | 513 | 717 | 272 | 397 | 2 | 2 |
| 1m, 4 at once | 3104 | 2372 | 1.79 | 1.92 | 524 | 736 | 296 | 344 | 4 | 2 |
| 1m, 16 at once | 2455 | 1786 | 7.12 | 10.34 | 732 | 983 | 336 | 548 | 16 | 2 |
| 1m, 64 at once | 2180 | 1704 | 42.63 | 48.13 | 818 | 1035 | 371 | 517 | 64 | 2 |
| 256k, 4 at once | 10449 | 8560 | 0.48 | 0.53 | 156 | 205 | 79 | 91 | 4 | 2 |
| 256k, 16 at once | 11132 | 7682 | 1.57 | 2.24 | 154 | 222 | 76 | 76 | 16 | 2 |
| 1k, 64 at once | 46774 | 47600 | 1.53 | 1.65 | 34.9 | 33.7 | 11.5 | 12.1 | 64 | 2 |
| 1k, 1000 at once | 30327 | 33554 | 176.52 | 41.79 | 54.3 | 45.1 | 14.6 | 17.9 | 791 | 2 |

- **Between tiers in the clear, HTTP/1.1 suits large objects and HTTP/2
  many small requests at once.** With 256 KiB and 1 MiB bodies HTTP/2
  serves 16 to 31% fewer requests per second, and costs the child more
  CPU. With 1 KiB and 64 at once they are about equal; with 1000 at once
  HTTP/2 serves 11% more, its p99 a quarter of HTTP/1.1's.
- **27a86c8 was for TLS**, and in the clear helps where few large requests
  are in progress: the parent spends about a third less CPU, and with 2 at
  once answers 21% more. With 16 or 64 of 1 MiB nothing changes.
- **B's 1k, 64 at once is 2% slower than A's** over HTTP/2: each fetch
  now wakes its own waiters, not all there are ([Misses](#misses)). Over
  HTTP/1.1 with 1000 at once B is 26% faster than A (20185 to 25357),
  likely for the same reason: the child's CPU fell from 81 to 58 µs.
- **C gains because every request here carries `no-store`**, which other
  traffic seldom does: h2load's connections go through one list together,
  and each waited for another's response, which it could not use. Over
  HTTP/1.1 with 1000 at once the p50 fell from 32 to 21 ms, but the p99
  rose from 126 to 177: more requests go to the parent at a time.

## Common Access Tokens

What checking a token ([docs/cat.md](cat.md)) adds to a hit on 1 KiB in
memory: `tools/bench-cat.sh --rounds 7 --perf`, on 4 CPUs (2 cores) of
the machine above, burrow at ccbc047, medians.

| Case | req/s | CPU per request | Over no token | p50 | p99 |
|---|---|---|---|---|---|
| no token | 758k | 4.0 µs | | 0.08 ms | 0.13 ms |
| `hs256` | 546k | 6.1 µs | 2.1 µs | 0.11 ms | 0.19 ms |
| `ps256`, RSA of 2048 bits | 116k | 33 µs | 29 µs | 0.54 ms | 0.85 ms |
| `es256` | 50k | 78 µs | 74 µs | 1.27 ms | 1.91 ms |
| `es256`, and a DPoP proof | 23k | 173 µs | 169 µs | 2.79 ms | 4.53 ms |

- **It is the signature.** libcrypto has 93% of burrow's own CPU time
  with `es256` and 82% with `ps256`. `openssl speed`, on the same CPUs
  as busy, verifies 57k `es256` and 189k RSA signatures a second: 70 µs
  and 21 µs of CPU each. The rest of the check is 2 µs, as `hs256` has
  it.
- **`ps256` is checked in two fifths of the time `es256` takes**, with
  a longer token. An issuer that can choose, for a busy site, has that or
  `hs256`.
- **The latencies are of a saturated burrow** (64 connections, no pause
  between requests); they are mostly waiting for a CPU.
- The same case first and last in each round differs by 0.04 µs. Another
  program kept one of the 32 CPUs busy throughout.
- **Compare within this table only.** hit-1k, the same request, took
  2.8 µs on 17 December (2e8a3e5). The machine was slower this time, not
  burrow: that day 2e8a3e5 took 3.6-4.3 µs for it, and ccbc047
  3.4-4.1 µs, in turns, six rounds each.

## Revalidation rules

What revalidation rules ([docs/revalidate.md](revalidate.md)) add to a hit
on 1 KiB in memory, when none is for its URL: `tools/bench-revalidate.sh
--rounds 7`, on 4 CPUs (2 cores) of the machine above, medians.

| Case | req/s | CPU per request | p99 |
|---|---|---|---|
| no rules | 753k | 4.1 µs | 0.13 ms |
| **The response is newer than the rules** | | | |
| 10 rules | 729k | 4.2 µs | 0.13 ms |
| 1000 rules | 741k | 4.2 µs | 0.13 ms |
| **It is older than the newest rule** | | | |
| 10 rules | 674k | 4.6 µs | 0.15 ms |
| 100 rules | 417k | 8.2 µs | 0.24 ms |
| 1000 rules | 79k | 49 µs | 1.22 ms |
| 1000 rules, patterns not anchored | 67k | 57 µs | 1.49 ms |
| **At a mid that remembers 1000 rules** | | | |
| response newer | 744k | 4.1 µs | 0.13 ms |
| response newer, the request carries 1 rule | 631k | 5.2 µs | 0.25 ms |
| response newer, the request carries 8 rules | 323k | 11.0 µs | 0.30 ms |
| response older | 67k | 58 µs | 1.49 ms |

- **A response newer than every rule** costs a comparison, however many
  rules there are.
- **A new rule makes all that is stored older than it.** Until a response is
  fetched or validated again, each hit on it tries every pattern, 45 to 55
  ns each. Up to a hundred or so that is little.
- **Carried rules**: 2.3 of the 6.9 µs for 8 rules are for receiving the
  field, 1.6 KB or so, which a burrow without rules spends as well.
- **Remembered rules are found by hash.** Before, each was compared in turn
  under a lock all requests share: 33k req/s with 1 carried rule and 4.6k
  with 8, and no more than 35k and 4.8k on 12 CPUs. Now 12 CPUs do 652k and
  573k, where h2load, not burrow, sets the limit (646k without rules).
- The same case first and last in each round differs by 0.04 µs. Another
  program kept one of the 32 CPUs busy throughout.

## The abuse shield

What the abuse shield ([docs/abuse-shield.md](abuse-shield.md)) adds to a
hit on 1 KiB in memory, and what it does for hits in a flood:
`tools/bench-shield.sh --rounds 7`, on 4 CPUs (2 cores) of the machine
above, burrow at 4ebdf5d, medians. 64 connections, from 64 addresses unless
it says otherwise.

| Case | req/s | CPU per request | Over no shield | p99 |
|---|---|---|---|---|
| no shield | 686k | 4.36 µs | | 0.14 ms |
| a rule on requests | 686k | 4.44 µs | 0.08 µs | 0.15 ms |
| the same, all clients at one address | 681k | 4.52 µs | 0.16 µs | 0.14 ms |
| four rules, on all three rates | 660k | 4.63 µs | 0.26 µs | 0.15 ms |
| the same, the clients trusted | 644k | 4.55 µs | 0.18 µs | 0.23 ms |

- **At most about 0.3 µs a hit**, 6%, and that is hardly more than the
  noise: no shield first and last in a round differ by 0.03 µs, but in the
  middle of one, before the floods, it took 4.58 µs. Counting an event
  alone takes about 0.07 µs (docs/abuse-shield.md); four rules look an
  address up in three tables.
- **One address for all clients**, which has every thread take one lock, is
  not much worse.

With a flood of 20,000 connections a second beside the hits. The CPU is
all burrow used, the flood's part included, for each good hit. The shield
lets the good clients do as they like, and others 20 requests a second.

| Flood | Shield | good hits/s | CPU per good hit | p99 | what the flood got |
|---|---|---|---|---|---|
| none | none | 647k | 4.58 µs | 0.30 ms | |
| 1000 addresses, 10 requests a connection | none | 476k | 6.43 µs | 0.20 ms | 186k answers a second |
| | block and close | 628k | 4.83 µs | 0.16 ms | nothing: every connection refused |
| | reject | 485k | 6.23 µs | 0.20 ms | 184k 429s a second |
| 4 million addresses, 1 request each | none | 600k | 5.18 µs | 0.45 ms | 20k answers a second |
| | block and close | 582k | 5.11 µs | 0.36 ms | the same |

- **Blocking takes the flood's cost away**, nearly: hits are back within
  3% of a calm burrow.
- **Rejecting does not:** a 429 costs burrow about what a hit does. It saves
  the parents and the disk, not burrow's CPU. Block what is far over a
  limit.
- **A flood from more addresses than can be told apart**, each within its
  limit, gets through, as it must. The full table (50,000 slots) costs
  hits nothing that shows. With every slot in debt a new address costs more,
  0.9 µs (docs/abuse-shield.md); that is not measured here.
- **h2load sets the pace**: burrow used about 3 of its 4 CPUs in every case,
  so hits a second say less than CPU. Another program kept one of the 32
  CPUs busy throughout.

## Table lookups in shared memory

A store's table lives in a memfd (docs/index-size.md, step 6), in 4 KiB
pages unless the system gives shared memory huge ones. What that costs a
lookup, measured on strix-agent (2026-12-18, `tools/bench-table.zig`,
src/disk/table.zig as at dcbae6e): the table alone, filled to the load it
is sized for, random keys, each chosen by the result before it, on one
thread. "After other work" is one lookup after 64 MiB of other memory has
been read, so that the caches and the TLB hold none of the table. Medians
of three runs, in ns; 3.3 GB is a 14 TB store's table at the default 64K.

| Table | Memory | Hit | Miss | Put | Hit, after other work |
| --- | --- | --- | --- | --- | --- |
| 0.2 GB | memfd, 4 KiB pages | 185 | 191 | 247 | 570 |
| | memfd, 2 MiB | 175 | 182 | 231 | 540 |
| | anonymous, 4 KiB | 185 | 195 | 248 | 570 |
| | anonymous, 2 MiB | 175 | 173 | 228 | 540 |
| 0.8 GB | memfd, 4 KiB pages | 200 | 203 | 274 | 610 |
| | memfd, 2 MiB | 188 | 187 | 266 | 570 |
| | anonymous, 4 KiB | 207 | 204 | 267 | 580 |
| | anonymous, 2 MiB | 198 | 199 | 263 | 600 |
| 3.3 GB | memfd, 4 KiB pages | 214 | 219 | 281 | 590 |
| | memfd, 2 MiB | 231 | 213 | 254 | 490 |
| | anonymous, 4 KiB | 205 | 210 | 274 | 610 |
| | anonymous, 2 MiB | 187 | 189 | 245 | 590 |
| 8 GB | memfd, 4 KiB pages | 230 | 253 | 276 | 620 |
| | memfd, 2 MiB | 216 | 221 | 278 | 500 |
| | anonymous, 4 KiB | 220 | 256 | 291 | 640 |
| | anonymous, 2 MiB | 191 | 191 | 255 | 530 |

- **Shared memory itself costs nothing to speak of:** in 4 KiB pages the
  memfd and anonymous memory differ by no more than runs of one do.
- **Huge pages save tens of nanoseconds**, at most about 120 in any row,
  where a hit's read from the drive takes tens of microseconds or more.
  Nothing here calls for changing `shmem_enabled`.
- **A bigger table is little slower:** 40 times the size, a quarter more.

Not a quiet machine: another program used about one of its 32 CPUs in
most runs, and runs of one row differ by up to 55 ns in the hit column
(3.3 GB in 2 MiB pages: 182 to 237), so a gap of 10 to 20 ns in one row
means little. Not measured: a table of 13 GB or more (too little memory
free), a server with more than one memory node, and burrow itself with
huge pages.

`shmem_enabled` is `never` there and changing it needs root, so the
2 MiB memfd was made with `MADV_COLLAPSE`, which works under `never` but
only on a mapping aligned to 2 MiB. The address burrow's own `mmap` got
was not, and the same call on it failed (`EINVAL`, both times tried).
Whether `advise` would give burrow's mapping huge pages was not tried.

## Checkpoints under a fill

`tools/bench-ckpt-fill.sh`: how much of the index's table a checkpoint
writes while burrow is filled at a steady rate (docs/index-size.md, "The
checkpoint is the table"). A checkpoint writes only the table's 4 KiB
blocks changed since its area last had them, and the areas A and B take
turns, so an area's blocks gather the changes of two intervals. Each
checkpoint is a step of `checkpoint_blocks` in `/_stats`, read every
second; the two the open writes whole are left out.

On an AMD Ryzen AI Max+ 395 (16 cores, 32 threads), Linux 7.3, burrow
687fe30, ReleaseFast: a 1 GiB store file formatted for 4K objects (a
table of 976 blocks), checkpoints every 10 s, filled for 200 s at each
rate with 128 KiB objects under keys of their own (h2load, four
`tools/bench-origin.py` behind it), every request a write; the log comes
round after about 8,000. `tools/bench-ckpt-fill.sh W 1G 4K 131072 10 200
10 25 50 100 200`. Each row is the mean of its checkpoints (97 in all);
w₂ the writes in the two intervals before one (h2load gives each of its
4 clients a whole rate, so 10 a second is 8). The fits are 1 − e^(−x/B):
x the writes of one interval (what docs/index-size.md's figures assumed
before), or of two.

| fill /s | log round | checkpoints | w₂ | table written | one interval | two intervals | changes a write |
|---:|---|---:|---:|---:|---:|---:|---:|
| 10 | no | 23 | 152 | 15.2% | 7.1% | 14.5% | 1.05 |
| 25 | no | 19 | 455 | 38.9% | 19.7% | 37.3% | 1.05 |
| 50 | no | 15 | 915 | 62.5% | 35.8% | 60.8% | 1.05 |
| 50 | yes | 4 | 899 | 64.3% | 34.6% | 60.2% | 1.12 |
| 100 | no | 6 | 1918 | 87.4% | 60.6% | 86.0% | 1.05 |
| 100 | yes | 12 | 1908 | 90.6% | 60.2% | 85.8% | 1.21 |
| 200 | no | 2 | 3833 | 98.6% | 84.4% | 98.0% | 1.08 |
| 200 | yes | 16 | 3825 | 99.2% | 84.3% | 98.0% | 1.23 |

"Changes a write" is c in 1 − e^(−c·w₂/B), from what was written. A
write's own entry is one change, in a bucket of its own; the few beyond
are entries cleared besides. Once the log has come round some writes also
drop an entry (the sweep), but far from every one: an entry the write
limit has passed stays in the table, dead by its position, until a later
put or sweep takes its slot. Checkpoints at one rate wrote within 1 to 3%
of each other.

Scaled by writes per block, a 14 TB store at 64K (795,000 blocks) with
60 s intervals writes, each checkpoint:

| writes /s | before the log comes round | after |
|---:|---:|---:|
| 1,000 | 15% | 17% |
| 10,000 | 80% | 84% |
| 40,000 | 99.8% | 99.9% |

How long they take, on the same machine with the store a file on its
NVMe drive (a YMTC PC41Q 2 TB, ext4): a plain 6 GB write and fsync runs
at 2.9 GB/s, the next at 0.8 GB/s, the drive's write cache full. 4 KiB
objects from 8 h2load clients (`CLIENTS=8`), before the log comes round,
burrow with this section's last revision (`checkpoint_last_us` in
`/_stats`); ms is each checkpoint's start to its header synced, and in
brackets its two syncs' share. The first sync takes the records written
since the last checkpoint with it: at 12,000 a second and 60 s, some
3 GB beside the table's.

| store, interval | fill /s | table written | checkpoint ms (syncs) |
|---|---:|---:|---:|
| 64 GiB, 10 s (62,416 blocks, 244 MiB) | 1,000 | 26 to 28% | 144 to 160 (53 to 65) |
|  | 4,000 | 67 to 73% | 307 to 363 (128 to 157) |
|  | 12,000 | 95 to 98% | 325 to 599 (62 to 329) |
| 800 GiB, 60 s (780,191 blocks, 3.0 GiB) | 1,000 | 14 to 14.5% | 817 to 1,143 (36 to 428) |
|  | 5,000 | 50 to 55% | 2,172 to 2,499 (36 to 227) |
|  | 12,000 | 86 to 92% | 3,256 to 24,181 (911 to 22,126) |

The last checkpoint of each rate came after the fill had ended (the
lowest shares). The 800 GiB store's table is about a 14 TB store's at 64K, and its 1,000
a second wrote what the two-interval fit says with one change a write
(14.5%). With 4 KiB objects a write changed 1.00 blocks, not the 1.05
above. At 12,000 a second the syncs took up to 22 s of a 24 s
checkpoint, the drive writing some 6 GB of table and records at a few
hundred MB/s; the fill kept its rate meanwhile, and the next checkpoint
waits its interval from the end of this one. The whole-table checkpoint
the first after the open writes into the other area is not in the
table.

### Latency during a checkpoint

`tools/bench-ckpt-latency.py`: the same fill (4 KiB objects, 8 h2load
clients, the 800 GiB store of 780,191 table blocks, 60 s intervals, the
log not round), with a probe asking beside it for 200 hits in memory, 200
disk hits from the page cache, 200 disk hits read from the drive and 100
misses a second, and 20 POSTs a second to stored objects (each answered
once the store's record of the invalidation is written). Every request is
due at a set time and timed from it, so a stall counts in all it held up.
The same machine and drive, burrow 95b63fe, ReleaseFast. The control is
the fill at 12,000 a second with no checkpoint (an interval of 3600 s).
"Sync" is a checkpoint's two syncs, "between" all but the checkpoints;
the first checkpoint, which writes the area whole, is left out.

`tools/bench-ckpt-latency.py W 800G 4K 60 270 12000`, and with
`3600 150 12000`, `60 200 5000` and `60 200 1000`. p50 / p99 / max, ms:

| fill /s, phase | memory | page cache | drive | miss | POST |
|---|---:|---:|---:|---:|---:|
| 12,000, no checkpoint | 0.11 / 0.91 / 15 | 0.13 / 0.90 / 65 | 0.18 / 1.95 / 118 | 0.20 / 1.21 / 8 | 0.23 / 1.29 / 8 |
| 12,000, between | 0.11 / 0.17 / 42 | 0.13 / 0.33 / 119 | 0.20 / 95 / 198 | 0.21 / 0.39 / 87 | 0.24 / 0.46 / 87 |
| 12,000, sync (1.4, 4.2, 2.7 s) | 0.11 / 0.16 / 1 | 0.12 / 74 / 123 | 3.0 / 114 / 129 | 0.20 / 0.40 / 1 | 0.23 / 0.42 / 10 |
| 5,000, between | 0.11 / 0.45 / 1 | 0.13 / 0.21 / 1 | 0.19 / 94 / 195 | 0.19 / 0.33 / 6 | 0.21 / 0.46 / 1 |
| 5,000, sync (5.3, 11.2 s) | 0.11 / 0.39 / 25 | 0.13 / 0.20 / 120 | 54 / 127 / 182 | 0.19 / 0.28 / 70 | 0.21 / 15 / 100 |
| 1,000, between | 0.12 / 0.20 / 1 | 0.14 / 0.22 / 36 | 0.21 / 0.40 / 103 | 0.34 / 0.49 / 7 | 0.37 / 0.59 / 2 |
| 1,000, sync (0.5, 0.3 s) | 0.11 / 0.30 / 1 | 0.13 / 0.21 / 1 | 0.47 / 2.6 / 4 | 0.33 / 0.57 / 1 | 0.36 / 0.45 / 1 |

While a checkpoint copied and wrote its blocks, before its syncs, every
kind's p99 was under 1.2 ms. No request failed, and none took over 0.2 s.

What a long sync slows is reading the drive: in the 11.2 s one, half of
the disk hits read from it took over 56 ms. It is the drive rather than
the checkpoint: those are the seconds it writes at about 280 MB/s (its
fast write cache used up, it seems), and the kernel's own writing of the
log between checkpoints does the same (p50 49 to 54 ms, at that speed).
The control, with no table to write beside the log, never fell to it.

The checkpoint left out did more harm, to the store: writing its area
whole, it slowed the writer to about 2,000 records a second while it
wrote (1,600 at the 5,000 fill). At 12,000 a second the queue reached its
64 MiB (`queue_bytes`) and 5,923 objects were dropped, not kept on disk;
at 5,000 it reached 29 MiB. The checkpoint wrote a run of changed blocks
in one call, up to 1 MiB, and the kernel runs an io_uring ring's buffered
writes to one regular file one after another: a record waited for each.
Later checkpoints have short runs. The same checkpoint with its calls
capped, 22 s at 12,000 a second, two rounds each
(`tools/bench-ckpt-latency.py W 800G 4K 12 22 12000`):

| a call, at most | io_uring: dropped | most queued, MiB | threaded: dropped | most queued, MiB |
|---|---:|---:|---:|---:|
| 1 MiB | 5,588, 5,587 | 64, 64 | 0, 0 | 0, 0.1 |
| 256 KiB | 0, 0 | 54, 56 | 0, 0 | 0, 2.2 |
| 64 KiB | 0, 0 | 0.3, 5.0 | 0, 0 | 0, 0 |
| 16 KiB | 0, 0 | 0.1, 0 | 0, 0 | 0.9, 9.3 |

It is capped at 64 KiB now (`ckpt_run_blocks`), which took the whole
checkpoint from 3.0 to 3.3 s there. The 270 s run again, capped: none
dropped, at most 6.9 MiB queued. Its syncs (1.2, 1.3 and 3.0 s) slowed
hits read from the drive more than the table's (p99 345 ms, the slowest
399), in one run. Not measured: a store on a block device, whose writes
the kernel should not put in turn so.

Spreading the write-out was tried, and not kept. Two changes to burrow
dcbae6e: "early", a thread that every 100 ms starts the write-out of the
records and table blocks written since (`sync_file_range`), not leaving
them to the sync; and "paced", the table copied and written over 30 s of
the 60, the next checkpoint 60 s from this one's start. The run above for
270 s, twice each, the order turned round the second time; all requests
from 60 s on, whatever the checkpoint was doing. A slow second is one
whose median hit read from the drive took over 10 ms, of 210:

| fill /s | version | slow seconds | drive hits p99, ms | p99.9, ms | longest sync, s |
|---:|---|---:|---:|---:|---:|
| 12,000 | as it is | 19, 74 | 91, 117 | 272, 519 | 5.7, 22.5 |
|  | early | 94, 64 | 120, 116 | 171, 149 | 50.4, 61.7 |
|  | paced | 90, 76 | 116, 118 | 160, 165 | 13.9, 31.3 |
|  | both | 93, 44 | 115, 117 | 158, 156 | 0.0, 0.1 |
| 5,000 | as it is | 0, 74 | 1.4, 242 | 51, 374 | 0.9, 49.8 |
|  | both | 97, 50 | 263, 244 | 513, 427 | 50.7, 16.3 |

Two runs of one version differ more than the versions do: the drive has
slow spells, whenever it is written to, and the write-out's timing does
not avoid them. At 12,000 a second both together did away with the long
syncs and cut the slowest reads, but at 5,000 they did neither. Pacing
also makes a checkpoint's head up to 30 s older when it is done, so a
crash replays that much more. Fewer bytes written, or another drive, may
do what spreading them did not; neither was tried.

Not a quiet machine: another program used about one CPU and read the
drive now and then (399 to 712 reads a second in all between
checkpoints, the probe's 200 disk hits a second among them). The
control's p99s of about 1 ms for hits in memory are likely its doing. No sync here was as long as
the 22 s above.


## Hits while filling

`tools/bench-hit-fill.py`: how much a fill being written to the stores
slows the hits served from them. Each arm formats the devices as one set,
preloads the hit objects, drops the devices' page cache, then times hits
of four kinds while a fill runs. Each hit is due at a set time and timed
from it. The kinds, per second:
- 200 in memory (4 KiB);
- 200 disk hits from the page cache (32 KiB);
- 200 disk hits read from the drive (32 KiB, each asked once);
- 25 such hits of 1 MiB.

The hit objects go through a 4 MiB memory cache and are written through
from it as whole records, as small objects are with the defaults; nearly
every hit is a disk hit.

The arms:
- none, the control;
- nostore: the same fill's traffic answered with `Cache-Control:
  no-store`, burrow's and the origin's work without the writes;
- whole: the fill stored, each object streamed whole to one store;
- slice: the fill stored in 4 MiB blocks spread over the stores.

After the timed hits, h2load reads the page-cache hits closed loop, 16
connections, for hits a second.

Burrow writes through the page cache, and a machine with memory to spare
holds a short fill there and never writes it in the run. The bench
therefore starts the devices' writeback every second
(`sync_file_range`), as the kernel does once a sustained fill reaches its
dirty limits. The fill is four clients reading 256 MiB objects steadily,
419 MB/s in all, measured over the timed window; the devices took about
435 MB/s.

The same machine as above, burrow 34909f9, ReleaseFast. The devices are
three 8 GiB loop devices (direct I/O) on files on its one NVMe drive.
`tools/bench-hit-fill.py --burrow BIN --devices "/dev/loop0 /dev/loop1
/dev/loop2" --rounds 3` (15 s of timed hits, 8 s closed loop); medians of
3 rounds, arms interleaved. In ms, p50 / p99:

| arm | memory | page cache | drive 32 KiB | drive 1 MiB | closed loop hits/s | its p99 | burrow CPU s / 10k |
|---|---:|---:|---:|---:|---:|---:|---:|
| none | 0.18 / 0.61 | 0.21 / 0.39 | 0.44 / 1.45 | 1.62 / 3.77 | 190,676 | 0.15 | 0.18 |
| nostore | 0.18 / 0.63 | 0.21 / 0.56 | 0.40 / 1.10 | 1.44 / 4.04 | 184,490 | 0.17 | 0.19 |
| whole | 0.17 / 0.69 | 0.20 / 0.77 | 0.40 / 3.89 | 1.50 / 5.91 | 154,596 | 0.41 | 0.23 |
| slice | 0.17 / 0.71 | 0.20 / 0.67 | 0.40 / 3.50 | 1.54 / 5.73 | 146,335 | 0.45 | 0.25 |

The rounds agreed: drive 32 KiB p99 was 3.6–4.2 ms with the fill stored
(whole or slice), against 0.6–1.5 ms with none and 1.0–1.4 ms with
nostore. The 1 MiB kind has 375 hits a round, so its p99 is the fourth
slowest; take it as rough.

What the fill costs hits:
- **Typical hits: nothing.** Every kind's p50 is the same in all four
  arms, and memory hits are unchanged at p99 too.
- **Hits read from the drive, at the tail: the writes.** The p99 of hits
  read from the drive was about 3 times the control's with the fill
  stored. The no-store fill, the same traffic through burrow without the
  writes, changed nothing. So the cost is the drive shared with the
  writes, not burrow's work for the fill.
- **Throughput: CPU.** The closed-loop hits are page-cache hits and do
  not wait on the drive. burrow used about 3.5 of its 4 CPUs in every
  arm (hits a second times CPU a hit). Storing the fill takes some of
  them: the hits fell 3% with the no-store traffic and 19–23% with the
  fill stored, their p99 0.15 to 0.41–0.45 ms. The CPU a hit includes
  the fill's.

Starting the writeback every 0.1 s, not 1 s, made the drive reads' tail
slightly worse, not better (2 rounds, none, whole and slice): drive
32 KiB p99 5.3 and 6.0 ms against 1.35, 1 MiB 8.6 and 9.8 against 3.7.
So the cost is not the bench's writeback coming in pulses.

A slice fill spreads its writes over the three devices, but here they
are files on one drive, so this says nothing about separate drives.

Every arm, the control too, had one stall of 50–65 ms in which every
drive read waited, every 17.16 s of the machine's time (the gaps between
them are exact multiples of that). It is the machine's drive path, not
burrow, and it is all of the p99.9 and max of the drive kinds, so they
are not in the table.

What the fill did to itself:
- **Steady, none lost.** No stream waited for room
  (`stream_waits`, `.stream_wait_ms`) and none was cut.
- **Bursty, some lost.** Read with curl `--limit-rate` (as
  `tools/bench-slice.sh` does), the same fill came in bursts, with
  hundreds of waits a round. In three of four such runs one or two
  streams were cut short, which the slicing measurements, without this
  writeback, never saw.
- **Unpaced, one lost.** A preload of 32 KiB and 1 MiB objects stored as
  streams, unpaced at several GB/s, lost one of 34,000, after 360 waits.

With this writeback, 50 ms is not always enough room for a burst. The
bench paces its preload.

### Fills that wait for the drive

So a full queue no longer drops: a write waits for room up to
`queue_wait_ms` (30 s by default; it was `stream_wait_ms`, 50 ms, for
stream pieces only), whole objects too. The fill, the parent, and the
clients the fill feeds go at the drive's speed instead.

To show it, the fill outruns the drive: 800 MB/s, read in 1 s bursts
(`--fill-rate 800M --fill-burst 1 --secs 5 --h2load-secs 2`), against
the old wait (`--queue-wait-ms 50`) and the new default. Each round
"lost" is streams cut short and blocks and objects dropped:

| wait | arm | lost, each round | waits a round | hits/s | closed-loop p99 |
|---|---|---|---:|---:|---:|
| 50 ms | whole | 2, 2, 0 | 609 | 120,812 | 0.87 |
| 50 ms | slice | 0, 2, 0 | 250 | 118,436 | 0.96 |
| 30 s | whole | 0, 0, 0, then 0, 0, 0, 0, 0 | 678, 865 | 127,892, 162,976 | 0.86, 0.59 |
| 30 s | slice | 0, 0, 0, then 0, 0, 0, 0, 0 | 228, 163 | 119,795, 167,292 | 1.01, 0.58 |

(the 30 s rows are two runs, 3 and 5 rounds.) The old wait lost in 3 of
6 rounds, the new one in none of 16. The waits were short: under a
second a round in all. Hits were as before: memory and page-cache p50
0.18–0.22 ms in every run. At 400 MB/s in 1 s bursts, under the drive's
speed, neither lost anything; at 400 MB/s in 0.25 s bursts nothing even
waited.
