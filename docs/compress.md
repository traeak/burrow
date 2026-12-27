# Compression

Compressing responses at burrow, as Apache Traffic Server's compress
plugin does (plugins/compress in ATS), ported to burrow's way of doing
things: src/plugins/compress, checked by tools/check-compress.sh.

## What ATS's plugin does

For each request it normalizes Accept-Encoding, and on a response it may
compress (by content type, status, URL pattern and minimum length), it
compresses with zstd, brotli, gzip or deflate, whichever the client
accepts, in that order. It adds `Content-Encoding` and
`Vary: Accept-Encoding`, weakens a strong ETag (the bytes are no longer
the origin's), and keeps ETags right across 304s. Options:

| ATS option | what it does |
|---|---|
| `enabled` | on or off (per host) |
| `cache` | true: store the compressed copies (one a normalized Accept-Encoding); false: store the identity body and compress on every hit |
| `remove-accept-encoding` | ask the origin for identity |
| `compressible-content-type` | wildcard patterns, `!` to exclude |
| `compressible-status-code` | statuses compressed (default 200) |
| `allow` | URL wildcard patterns, `!` to exclude |
| `minimum-content-length` | smaller bodies (by Content-Length) left alone |
| `supported-algorithms` | which of br, gzip, zstd, deflate |
| `gzip-compression-level`, `brotli-compression-level`, `brotli-lgwin`, `zstd-compression-level` | effort |
| `range-request` | a request with Range and Accept-Encoding: no compression, remove the Range, remove the Accept-Encoding, or nothing |
| `flush` | flush the compressor as data arrives |
| `[host]` sections | a configuration per host, inheriting nothing |

## What burrow has already

- **Body transforms** (docs/plugins.md, "Changing bodies"): a plugin
  chooses in `readResponse` to make a 200's body. burrow drops
  Content-Length and digests, weakens a strong ETag and keeps the
  parent's beside it (`http.transformed_from`), stores the new body,
  serves ranges of it, and freshens it with the parent's 304. That is
  most of ATS's header work, done once in burrow.
- **Built-in plugins** (url_sig, cat, revalidate): a rule names a ZON or
  JSON file (`.url_sig = "…"`), loaded with the rules.
- **Vary**: stored responses are matched per RFC 9111 §4.1, one stored
  variant a value of the fields Vary names.

What it lacks, and why a plugin cannot simply be dropped in: where a rule
can change bodies, burrow sets the request's Accept-Encoding to
`identity` before the cache lookup (handler.zig, "A plugin may change
bodies"), so that one changed body serves every client. Compression is
the one transform whose output depends on what the client accepts, so
compression needs its own handling of Accept-Encoding.

## Design

Built in, as url_sig and cat are: `.compress = "compress.zon"` on a
rule. It needs burrow's request path, not only the plugin hooks. A rule
whose plugins can change bodies keeps its `identity` requests, and is
not compressed.

1. **Store compressed copies (ATS's `cache true`), never compress on a
   hit.** A hit stays a read of stored bytes, as fast as any other
   (docs: hits on cached objects must be fast). The CPU goes into misses
   only. ATS's `cache false` (compress every hit) is left out.
2. **Normalize Accept-Encoding to one token before the lookup.** The
   client's field becomes the single encoding it will get: of the rule's
   `algorithms` (default zstd, gzip, br), the one it gives the highest q
   (above 0, RFC 9110 §12.5.3; `*` counts, x-gzip is gzip), ties going
   to the rule's order; `identity` if none. So an object has at
   most four stored copies, not one per spelling of the field. (ATS keeps
   every accepted name, so "gzip, br" and "br" are different copies, and
   it ignores `q=0`.) The original field is not sent on.
3. **The parent is asked for identity** (ATS's `remove-accept-encoding`,
   always): burrow compresses, so it needs the plain body, and the
   parent's own compression would bypass the rule's settings.
4. **The response**: compressed when it is a 200 burrow may transform
   (not `no-transform`, no Content-Encoding already), its Content-Type
   matches, its URL is allowed, and its length is at least
   `min_bytes` and at most `max_object_bytes` (bigger bodies are
   streamed or sliced, and are not compressed). burrow adds
   `Content-Encoding` and `Vary: Accept-Encoding` (to the identity copy
   too, so that downstream caches split the same way). The ETag handling
   is the transform's: weak, with the parent's strong one kept for
   revalidation.
5. **Range requests are answered from the identity copy** (ATS's
   `no-compression`, its safe choice): a Range request is normalized to
   `identity`. Byte ranges of a compressed body are legal (RFC 9110
   §14.1.2: of the selected representation) but no client can use them
   and they would store yet more copies. Sliced objects are never
   compressed.
6. **Encoders**: gzip from Zig's std (`std.compress.flate`, no
   library); zstd from libzstd.so.1 and br from libbrotlienc.so.1,
   loaded (dlopen) when a rule's file lists them, so building burrow
   needs neither, and a file listing one the machine lacks is refused.
   deflate (raw, rarely asked for alone) is left out.
7. **Encoders run on threads of their own** (encoders.zig): at most half
   the CPUs, at a lower priority (nice 10) than those that serve,
   started with the first body compressed. A request hands over 64 KiB at
   a time and waits; its reads and writes stay on its own thread or
   fiber. An encoder on an io_uring thread would hold up every hit there
   (see [Measured](#measured)).

Config, in ZON or JSON (AGENTS.md):

```zig
.{
    .algorithms = .{ "zstd", "gzip", "br" },
    .content_types = .{ "text/*", "*javascript*", "application/json", "*+json", "application/xml", "*+xml", "!text/event-stream" },
    .allow = .{ "!/no-compress/*" },
    .min_bytes = 1024,
    .gzip_level = 6,
    .brotli_level = 6,
    .brotli_lgwin = 16,
    .zstd_level = 12,
}
```

These are the defaults, but for `allow` (none: every URL) and the
`!text/event-stream`.

Not carried over: `cache` (always stored), `remove-accept-encoding`
(always), `compressible-status-code` (only 200s can be transformed),
`range-request` (always identity), `flush` (bodies are compressed 64 KiB
at a time, so a slow stream is held back: exclude its type),
`enabled` and `[host]` sections (a rule has the file or not, a file a
rule), deflate.

## Things to know

- **A client that likes several codings as much gets the rule's first.**
  So with the default order, one that takes zstd (as browsers that offer
  it do, giving it the same q as the others) gets zstd; one that does not
  gets gzip; br goes to clients that take neither, or give them a lower q.
  List another first to prefer it.
- **Each coding's copy is fetched from the parent on its own miss**, as
  ATS's alternates are. Making it from a stored identity copy would save
  those fetches, and is not built.
- **A body of unknown length** (chunked) is compressed whatever its size;
  `min_bytes` and `max_object_bytes` cannot be applied beforehand. If
  what is made is past `max_object_bytes` it is sent as it is
  compressed, not stored, and so compressed again for the next request; so is
  one there is no room for (`response_body_memory_bytes`, [caching.md](caching.md#memory-for-responses-being-sent)).

## Measured

A 32-CPU machine, burrow on 4 of them (io_uring), text of random words
and links, the default levels; two runs, 2026-12-22. One miss alone, from
the request to the last byte, and the size made:

| Body | identity | gzip | zstd | br |
|---|---|---|---|---|
| 100 KiB | 0.5 ms | 3 ms, 40% | 4 ms, 38% | 3 ms, 39% |
| 1 MiB | 0.9 ms | 32 ms, 40% | 20 ms, 32% | 26 ms, 38% |
| 8 MiB | 9 ms | 188 ms, 40% | 307 ms, 28% | 173 ms, 38% |

Hits on a 4 KiB object in memory (800 a second, 32 connections) while ten
1 MiB misses a second are compressed, p99:

| | no misses | identity | gzip | zstd | br |
|---|---|---|---|---|---|
| encoders on their own threads | 1.3-1.4 ms | 1.4 ms | 1.4 ms | 1.4 ms | 1.4 ms |
| on the threads that serve (`BURROW_TEST_COMPRESS_INLINE`) | 1.4 ms | 1.2-1.3 ms | 4.4-4.5 ms | 2.5-2.7 ms | 3.6-3.7 ms |

## Decided

- zstd, gzip and br, preferred in that order (2026-12-22): on the text
  measured, zstd at its default level made the smallest copies.
- No compressing on every hit (ATS's `cache false`).
- NOTICE credits ATS's compress plugin, as it does url_sig.
