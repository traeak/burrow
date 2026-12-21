# Slicing: large objects as blocks across the stores (design draft)

A remap rule can have burrow **slice** what it caches: an object larger
than one block is kept as fixed-size blocks, each found, stored,
evicted and fetched on its own, and spread over every store of the
cache's disk tier. It is for clients whose large assets are not cut up
by the origin (HLS or DASH segments): a long download or progressive
video is then cached in the parts that are asked for, read from several
devices at once, and fetched from the parent only where it is missing.

This draft succeeds [blocks.md](blocks.md) (2026-12-09), whose design it
keeps (a head record and block records, generations, placement over the
stores, filling in runs with `If-Range`). Decided 2026-12-20, and
different from that draft:

- **Per rule, off unless asked:** `.slice = true` in a remap rule.
- **Blocks of 4 MiB** (`.slice_bytes`), not 1 MiB.
- **Sliced: anything larger than one block**, decided when the response
  head comes back, not anything larger than `max_object_bytes`. An
  object of one block or less is kept whole, exactly as now, so slicing
  costs nothing for it.
- **Built in**, not a plugin: it needs several cache lookups and stores
  a request, the shared fill, the range code, validator checks and
  revalidation, none of which plugins reach (docs/plugins.md).

## What is there today

- **Several stores** ([disk.md](disk.md), "Several stores", built): a
  key's record goes to one store by weighted rendezvous hashing of its
  key. blocks.md's step 1.
- **Large objects in fragments** ([index-size.md](index-size.md), steps
  7A to 7C, built): with `.disk.max_streamed_bytes` (0, off, by
  default), a response too large for memory, shared through a window, is
  written as it arrives as 1 MiB `fragment` records and a `manifest`,
  and served from the store a checked fragment at a time, ranges
  included.

What slicing adds to that:

- **One object over many devices.** A streamed object's fragments all go
  to its key's store; a sliced object's blocks are placed one by one.
- **Partial objects.** A stream is the whole body or nothing, and a
  Range miss stores nothing (`range_miss`). A sliced object is kept in
  the blocks asked for, and a missing block is fetched alone.
- **No size limit.** A stream is at most half a store's log; a sliced
  object is limited by nothing but the stores together.

In a sliced rule, slicing takes the place of streaming: an object larger
than one block is sliced, never streamed. Streaming stays for rules
that do not slice.

## Which responses are sliced

Decided when the response head arrives, from the head alone. A
storable (RFC 9111 §3) 200 to a GET, or 206 to burrow's own
block-aligned Range request ([Filling](#filling)), is sliced when its
representation:

- is longer than one block, by its Content-Length, or for a 206 the
  complete length in its Content-Range (RFC 9110 §14.4);
- has a strong validator: a strong ETag, or without any ETag a strong
  Last-Modified (RFC 9110 §8.8.2.2), as shared responses need now.

Without a strong validator, blocks fetched at different times cannot be
shown to be of one representation (RFC 9111 §3.4): such a response is
handled as now (passed on, or streamed). So is one of unknown length
(chunked), and one of one block or less (kept whole).

The rule's cache must have a disk tier: a sliced rule on a cache without
one is refused when the rules load.

## Records

A sliced object is a **head** and its **blocks**, records of the store
format beside `object`, `update`, `fragment`, `manifest` and
`tombstone`:

```
head    key:  the cache key (rule.cacheKey; a variant's key with Vary)
        meta: the stored fields, as an object's, and the complete
              length (u64), block size (u32) and generation (u64)
        body: none
block   key:  the cache key, the generation and the block's index
        body: the block's bytes, written as 1 MiB fragments under a
              manifest (step 7A); every block is a whole block long
              but the last
```

- **Generation:** a random 64-bit id chosen when a head is first written
  for a representation (a validator). Every block's key carries it, so
  blocks of two representations are never combined: a new
  representation gets a new head and generation, and the old blocks
  are unreachable and age out with the ring. This is also how an
  invalidation reaches the blocks: it drops the head (below).
- **A block in fragments** keeps reads as they are for streamed objects:
  each 1 MiB fragment is read whole and its CRC checked before any of it
  is sent, so a request holds a 1 MiB buffer, not 4 MiB. A block's
  index entry is its manifest's: one entry a block. The writer path is
  7B's `Stream`, one a block.
- **Index:** a head under the key's hash, as an object (a key has a head
  or an object, never both: filing one drops the other); a block under
  the hash of (key, generation, index). At 4 MiB a block, a 14 TB store
  holds about 3.3 M blocks.
- **Checks:** a block read checks what any record read does (store id,
  seq, CRCs, the write limit after each read) and its key's generation
  and index. A block that fails is a miss, refetched, never other bytes.

### Where blocks are kept: on disk only

Two ways were weighed:

- **Blocks as ordinary cache entries**, through the memory cache. The
  disk tier writes what `MemCache.add` keeps, so every block of a large
  object would pass through memory, and a few long downloads would
  evict the small hot objects; and a `CacheObj` is a whole response
  (fields, status, freshness), which a block is not.
- **Head and block records, served from disk** (blocks.md's choice). The
  head is small and kept in memory like any object; blocks go straight
  to the stores and are read from them.

Recommended: on disk only, as blocks.md. What it costs: an object
between one block and `max_object_bytes` (32 MiB), kept whole in memory
today, has its body read from disk in a sliced rule. Hot blocks in
memory stay open (below) until a measurement shows the devices, not the
network, are the limit.

## Placement

Unchanged code: a record goes to the store whose rendezvous score for
its key is highest. A block's key includes its index, so one object's
blocks spread over every store in proportion to their sizes, and
consecutive blocks mostly land on different devices.

- **A store missing at start** is left out, as now: an object loses the
  blocks that store held, fetched again when asked for.
- **A store added** takes only its own share of blocks.
- **Writing:** one writer and queue per store, as now. A full queue
  drops a block (fetched again when next asked for), never delaying a
  response.

## Serving

A lookup finds the key's head (memory, then its store). The head
answers freshness as an object's fields do (`rfc.reuse`); a stale head
is revalidated (below). The client's ranges (the whole representation
for a GET without Range) become block indexes, and each block is:

- **on disk:** read from its store a fragment at a time, each checked
  before it is sent (7C);
- **missing:** fetched with the missing blocks next to it.

Blocks are sent in order. While one is sent, the next is read from its
own device, so a client reading in order sees several devices' speed;
read-ahead is one block a client, bounded so a full load does not
flood the devices.

If-Range, multipart ranges, 416 and the rest are answered as now
([Range requests](../README.md#range-requests), RFC 9110 §14), from the
head's fields and complete length. HEAD and a conditional need the head
only.

A block that fails after the response head is sent ends the response as
incomplete (RFC 9112 §8: the connection closed; in h2 the stream reset,
RFC 9113 §8.1), as a damaged fragment does now; the first block an
answer needs is read before the head is sent, and if it fails it is
fetched.

## Filling

Missing blocks are fetched in **runs**: each run of adjacent missing
blocks a client needs is one request to the parent, with
`Range: bytes=<first block's start>-<last block's end>` and
`If-Range: <the head's validator>` (RFC 9110 §13.1.5). A run is at most
4 blocks (16 MiB): a client reading a whole large object fetches it
16 MiB at a time, each run stored as it passes.

- **206 for that range:** each block is sent to the client as it
  completes (or the part it asked for), and queued for its store.
- **200:** the parent ignored Range, or the representation changed. With
  the head's validator it is read from the run's start and used as a
  206 would be. With another, it is a new representation: a new head and
  generation, and a client response already begun is cut short (closed,
  never mixed), as a shared response that falls behind is now.
- **Anything else** fails like a parent failure (retries as now).

**The first request** for a key with no head:

- **Without Range:** sent as now. If its head shows a sliced response,
  the head is written, and the body is cut into blocks as it comes
  through the shared window, each block queued; every client of that
  fetch is served from the window as now. One block or less: kept whole.
- **With Range:** the parent is asked for the block-aligned run around
  the client's ranges, without If-Range. Its 206 carries the
  representation's fields (RFC 9110 §15.3.7) and the complete length:
  - longer than one block: the head is written (RFC 9111 §3.3 lets a
    stored 206 stand for an incomplete 200) and the blocks queued;
  - one block or less, and the 206 covers all of it: kept whole, as a
    200 would be;
  - otherwise (a 200, no strong validator): handled as now,
    `range_miss` included.

In a sliced rule this replaces `range_miss` for responses that are
sliced; it still applies to those that cannot be.

## Revalidation and invalidation

- **A stale head** is revalidated with the request that found it: its
  block-aligned Range, and `If-None-Match` or `If-Modified-Since` from
  the head (RFC 9111 §4.3.1). A 304 freshens the head (an `update`, as
  now; RFC 9111 §4.3.4); the blocks are untouched. A 206 or 200 with
  another validator is a new representation: a new head and generation.
- **Revalidation rules** ([revalidate.md](revalidate.md)) act when a
  lookup finds an entry: for a sliced object, the head. The blocks
  follow it.
- **An unsafe request** (RFC 9111 §4.4) drops its target's key, so the
  head; the blocks, unreachable, age out. No block is dropped one by
  one, and there is no prefix scan: the index is keyed by hashes.
- **Vary** (RFC 9111 §4.1): each variant has its own head, under the
  variant's key, and its own blocks.

## Eviction and crashes

- **Eviction:** unchanged, per store: oldest written first, and a record
  read within `rewrite_window_pct` of the writer is written again. A
  popular block stays, and the rest of a large object ages out block by
  block. A partial object is the normal state: the head stays while the
  parts that are watched stay. The head, read on every request for its
  object, is the record most often rewritten.
- **Crashes:** a head and its blocks are in different stores, each
  checkpointed on its own. After a crash a head can outlive some of its
  blocks (misses, fetched again) and blocks their head (unreachable,
  aged out). Neither serves wrong bytes.

## Decisions to take

- **A client that leaves mid-block.** 7B gives up a stream when its last
  client leaves. Here the fill could finish the block it is in (at most
  4 MiB more from the parent) so that the block is not lost, then stop.
  Recommended: finish the block.
- **Hot blocks in memory:** left out at first (above).

## Open

- **Collapsing block fetches.** Two clients missing the same block both
  fetch it (the second store replaces the first's). A per-run wait, as
  the memory cache's collapsing, would make one wait for the other.
- **Read-ahead from the parent:** whether a client reading in order
  should have the next run fetched before it asks for it.
- **Block size per rule** is in the head, so a change applies to new
  representations only.

## Stats

Per cache: sliced objects (heads), blocks written, blocks hit, blocks
fetched, runs fetched, and representations replaced mid-response; per
store (`disk_stores`): blocks held, to show the spread.

## Steps

Each check has its control: the same check run with the behaviour off,
shown failing. End-to-end checks run on both backends.

1. **Head and block records.** The two kinds, generations, index keys,
   replay and checkpoints, the block checks. Checked with the store's
   crash tests, extended to heads and blocks (control: replay skipping
   heads, the twins disagree).
2. **Slicing a full fetch.** `.slice` and `.slice_bytes` (ZON and JSON,
   a test each; a sliced rule without a disk tier refused); a response
   longer than one block writes its head and blocks as it streams; a
   later GET and Range request are served from the blocks, the origin not
   asked (control: `.slice = false`, the object streamed or fetched
   again); one of one block or less kept whole (control: its record is
   an object, not a head); blocks spread over the stores of a set
   (control: one store holds them all).
3. **Missing blocks.** Runs with Range and If-Range; a first request
   with Range stores only its run (control: `range_miss` behaviour, the
   whole object or nothing); a block damaged or missing is fetched alone
   (control: the whole object fetched); a changed representation (a new
   generation; a client cut short, never mixed).
4. **Revalidation** of heads with Range; a revalidation rule and an
   unsafe request reach the blocks through the head (control: the old
   blocks served).
5. **Measurements:** a sequential read from 1, 2 and 3 devices; random
   ranges; index size; CPU a byte against a streamed object.
