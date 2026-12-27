# Slicing: large objects as blocks across the stores (design draft)

A remap rule can have burrow **slice** what it caches: an object larger
than one block is kept as fixed-size blocks, each found, stored,
evicted and fetched on its own, and spread over every store of the
cache's disk tier. It is for clients whose large assets are not cut up
by the origin (HLS or DASH segments): a long download or progressive
video is then cached in the parts that are asked for, read from several
devices at once, and fetched from the parent only where it is missing.

This draft succeeds [blocks.md](blocks.md) (2026-12-09), whose design it
keeps (a head record and block records, representation ids, placement over the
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

A sliced object is a **head** and its **blocks** (built, step 1):

```
head    a record of its own kind (`head`), indexed as an object is:
        key:  the cache key (rule.cacheKey; a variant's key with Vary)
        meta: the stored fields, as an object's
        body: its shape (`SliceInfo`, 24 bytes, under the body CRC): the
              complete length (u64), the block size (u32) and the
              representation's id (u64)
block   a manifest (step 7A) under the block's key, its body written as
        1 MiB fragments before it; every block is a whole block long
        but the last
        key:  0x01, the cache key, 0x00, the id (16 hex digits), "/",
              the block's index (`format.blockKey`)
        meta: none of its own (`Store.block_meta`): the head's are the
              object's
```

- **The representation's id:** a random 64-bit number chosen when a head
  is first written for a representation (a validator); the tier picks
  it, the store is given it. Every block's key carries it, so blocks of
  two representations are never combined: a new representation gets a
  new head and id, and the old blocks are unreachable and age out with
  the ring. This is also how an invalidation reaches the blocks: it
  drops the head (below). (blocks.md called it the generation; in the
  code that word is the disk set's.)
- **A block key** starts with a byte no cache key starts with (they
  start with the method), and ends with the id and index, fixed in
  place: no cache key, and no other block's key, is equal to it.
- **A block in fragments** keeps reads as they are for streamed objects:
  each 1 MiB fragment is read whole and its CRC checked before any of it
  is sent, so a request holds a 1 MiB buffer, not 4 MiB (64 KiB with no
  room for that: docs/caching.md). A block's
  index entry is its manifest's: one entry a block. The writer path is
  7B's `Stream`, one a block.
- **Index:** a head under the key's hash, as an object (a key has a head
  or an object, the newest: filing one replaces the other); a block
  under its block key's. At 4 MiB a block, a 14 TB store holds about
  3.3 M blocks.
- **Checks:** a head's shape is read whole and checked by its CRC, and a
  block size of 0 is damage. A block read checks what any manifest read
  does (store id, seq, CRCs, the write limit after each read, the key
  string, so the id and the index), and its length against what the
  head's shape makes it (`Store.getBlock`); `Store.putBlock` refuses a
  block of the wrong length. A record that fails is a miss, refetched,
  never other bytes.
- **Not an object:** a lookup that finds a head gives a sliced object,
  with no body, never an empty body (`CacheObj.sliced`); a head has no
  body an update could freshen (a 304 writes the head again).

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
  holds the fill back until the writer makes room (`queue_wait_ms`, 30 s
  at most), and so the parent and the clients the fill feeds, to the
  drive's speed: a cache should not lose what it fetched. Only past the
  limit (a drive that stopped) is a block dropped, fetched again when
  next asked for.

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
([Range requests](caching.md#range-requests), RFC 9110 §14), from the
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
  id, and a client response already begun is cut short (closed,
  never mixed), as a shared response that falls behind is now.
- **Anything else** fails like a parent failure (retries as now).
- **A run the parent breaks off** goes on from the next one ([Broken
  downloads](connections.md#broken-downloads)).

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
  another validator is a new representation: a new head and id.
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
  *As built (step 3):* a head read near eviction is queued again as a
  head (its entry kept until the new record is filed), as any hit is; a
  block read near eviction is written again as it is served: read whole
  from its store, the client given its part, the whole fed to a new
  block stream. That stream replaces the block's entry when it begins,
  so a rewrite cut short loses the block, which the next request then
  fetches in a run.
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

1. **Head and block records** (built). The `head` kind, block keys,
   `Store.putHead`, `putBlock` and `getBlock`, replay. Tests in
   `disk/store.zig` and `disk/format.zig`, each with its control: a head
   and its blocks read back after a clean restart and after a crash
   (control, `replay_skip_heads`: the head is gone); a block of an older
   representation is a miss under a new head (control,
   `block_key_without_id`: it passes for the new one's); a block of the
   wrong length is refused when written and a miss when read (control,
   `skip_block_length_check`: served); a head whose shape fails its CRC
   is a miss (control, `skip_header_check`: taken); a head and an object
   of one key replace each other; crash runs with heads (seeds 41 to 46,
   racing checkpoints in two), every hit a head where the twin has one,
   its shape the newest (control, `replay_skip_heads`: they disagree).
   In `disk_tier.zig`: a head is not read as an object (control,
   `heads_as_objects`: its 24 bytes served as a body); since step 2 it is
   read as a sliced object. Blocks are
   manifests, so the crash runs with objects in fragments cover their
   replay.
2. **Slicing a full fetch** (built). `.slice` and `.slice_bytes` (at
   least 64 KiB) in a rule or at the top level, ZON and JSON
   (`remap.zig`); a sliced rule on a cache without a disk tier refused
   (`live.zig`, control: not checked, loaded). As built:
   - **Writing:** a response sliced (above) is shared through a window,
     as one too large to keep is, and cut into blocks as it arrives
     (`DiskSet.Slicer`), each a 7B stream to its own store
     (`DiskTier.beginBlock`), not limited by `max_streamed_bytes`.
   - **The head last:** it is written once every block is filed (the
     fill waits for them, up to 30 s, after its clients have it); a block
     lost (a full queue, the fill failing or given up, as in 7B) means
     no head. A key has one slicer at a time (`DiskTier.claimSlice`): a
     second fill of it meanwhile is shared, not kept. A newer object of
     the key, or a drop of it, cancels the claim, so no head is written
     after an invalidation.
   - **Serving:** a lookup that finds a head gives an object with no
     body (`CacheObj.sliced`); before its head is sent, every block the
     answer needs is looked for in its store's index and the first
     fragment sent is read and checked. A block missing drops the head:
     a miss, fetched whole and sliced again (until step 3 fetches the
     missing blocks alone). One gone after the head was sent cuts the
     response short, and drops the head. A 304 writes the head again,
     with its new fields, over the same blocks.
   - **Not yet:** a first request with Range (handled as before), a
     revalidation's 200 (sliced only if it can be shared), heads in
     memory (read from the store at every hit), read-ahead of the next
     block. A rule that stops slicing still serves the heads it has.
   - **Stats:** per store `heads_written`, `sliced_hits`, `blocks`,
     `blocks_written`, `blocks_lost`, `block_reads`,
     `blocks_missing`.

   Tests: in `disk_set.zig`, a sliced object read back through its head
   and blocks, after a restart too, its blocks on every store (control,
   `blocks_with_head`: all on the head's); no head after a drop while
   the blocks are written (control, `no_stream_cancel`: written); one
   slicer a key (control, `no_slice_claims`: a second begins), and none
   whole if a byte is short. In `disk_tier.zig`:
   a head is read as a sliced object (control, `heads_as_objects`); a
   head kept or freshened is written as a head, never promoted to memory (control, `heads_queued_as_objects`: written as
   an empty object). `tools/check-slice.sh`, both backends: a GET, a
   Range across blocks and a variant (Vary) served from the blocks,
   after a restart too, the origin asked once (control: `.slice =
   false`, asked every time); a stale one revalidated with a 304, served
   from its blocks and its head written again, after a restart too
   (control, `BURROW_TEST_FRESHEN_UNSLICED`: the answers wrong); one block or less kept whole (control,
   `BURROW_TEST_SLICE_SMALL`: a head written); 49 blocks spread over
   three stores (control, `BURROW_TEST_BLOCKS_WITH_HEAD`: all on one);
   a store with blocks left out at start: a miss, fetched whole, never
   cut short (control, `BURROW_TEST_NO_FIRST_READ`: cut short; replaced
   in step 3); a sliced
   rule without a disk tier refuses to start.
3. **Missing blocks** (built). As built:
   - **Runs:** a hit whose first needed block is missing fetches it
     before the response head is sent, with the next missing ones (up to
     4), with Range and If-Range (`Request.fetchRun`). Its answer is
     taken if it is a 206 of exactly that range and the head's length,
     or a 200 of that length (the run read past its start, up to 64 MiB
     in), and has the head's strong validator. Blocks missing further on
     are fetched the same way as they are reached. Each block is written
     to its store as it passes (`DiskSet.beginRun`). An answer of
     another representation: before the response head, the head is
     dropped and the request is a miss, fetched whole and sliced again;
     after it, the response is cut short (never mixed) and the head
     dropped.
   - **The head when the fill can no longer be joined:** a sliced fill
     writes its head when no newcomer can join it any more (its window
     moved on, or its hold ended), or as it ends, however it ends, if a
     block was begun. It does not wait for the blocks: those missing then
     are fetched in runs. Requests that come while the fill can be
     joined share it, as before.
   - **A client that leaves:** a sliced fill given up for want of clients
     reads the block under way to its end, at most one block more, so it
     is written.
   - **A first request with Range** (`Request.sliceRangeMiss`): one
     range (`bytes=A-B` or `bytes=A-`), no transforms. The parent is asked
     for the block-aligned run around it (up to 4 blocks), without
     If-Range. A 206 of a representation longer than one block, with a
     strong validator, no Vary, and storable as its 200 would be
     (Content-Range dropped, the complete length), is sliced: its head
     written at once, or, if one of the same representation is there,
     its id taken. Anything else, one block or less and a 200 (a parent
     that ignores Range) included, goes on as in any rule (`range_miss`),
     with a second parent request: only a collapsed fetch can keep or
     share a response that size, and this one is not (designed: kept
     whole as a 200; not built).
   - **Eviction:** heads and blocks read near eviction are written again
     (above, "Eviction and crashes").
   - **Stats:** per store `runs_fetched` and `blocks_rewritten`.
   - **Left for step 4:** a stale head is revalidated as before (the
     whole object asked for, conditionally); built there.

   Tests: `disk_tier.zig`, a head read near eviction is written again as
   a head and never promoted (control, `no_slice_rewrite`). In
   `tools/check-slice.sh`, both backends: the blocks on a store left out
   at start fetched alone, in runs, the response whole (control,
   `BURROW_TEST_REFETCH_WHOLE`: the whole object); a representation
   changed at the origin: the run refused, never mixed, a new head
   written (control, `BURROW_TEST_RUN_ANY_VALIDATOR`: taken, no new
   head); a client that leaves mid-download: no block lost, the head
   written, the rest fetched later (control,
   `BURROW_TEST_SLICE_GIVE_UP`: the block under way lost); a first
   request with Range: one run fetched, a head written, then the whole
   served without a whole fetch (control, `BURROW_TEST_NO_RANGE_SLICE`:
   forwarded, no head); a sliced object read often over three laps of
   its store's log never fetched again (control,
   `BURROW_TEST_NO_SLICE_REWRITE`: fetched again). The step-2 section
   "a store left out" now expects runs, not a whole miss.
4. **Revalidation** (built). As built:
   - **A stale head and a Range request:** validated with the run around
     the client's range (`Request.runAsked`), `Range` with the head's
     `If-None-Match` or `If-Modified-Since` and no If-Range: the
     condition is evaluated before Range (RFC 9110 §13.2.2), so a 304
     freshens the head (its blocks untouched), and a 206 is of the new
     representation, made a new head with a new id (`headFrom206`, shared
     with step 3's first request with Range), only its run fetched; the
     rest is fetched in runs when asked for. It runs in the collapsed
     fetch, so requests waiting on it get the head (and fetch their own
     runs). The run is in the rule's `slice_bytes`, and only while the
     rule slices. A 200 (Range ignored) or an error is taken as the
     answer to a whole validation would be (the parent asked once); a 206
     that cannot be sliced: validated again, whole. A 206 of the head's
     own representation (a parent that ignored the condition) freshens
     the head, as a 304 would.
   - **Without Range:** as before, validated whole; a 200 is sliced anew.
   - **Revalidation rules** act on the head as on any stored response;
     **an unsafe request** drops the head, and cancels a fill's head not
     yet written (as since step 2).
   - **Sending:** a sliced object sent after a validation, or stale in
     place of a failing parent, has its first block read or fetched
     before its head is sent (`slicedReady`); if that fails, the error,
     not a response cut short at once. A validation in the background
     (stale-while-revalidate) drops the client's Range: it validates
     whole.
   - **Still open:** an access-log result for a hit partly fetched in
     runs (it is logged a hit); collapsing two clients' fetches of one
     missing run.

   Checks in `tools/check-slice.sh`, both backends: a stale head changed
   at the origin, asked for a range, has the new bytes, the origin asked
   for runs only, never the whole (controls: `BURROW_TEST_NO_RANGE_REVAL`,
   the whole fetched; `BURROW_TEST_KEEP_SLICE_ID`, the new head keeping
   the old id, so the whole mixes old blocks in); the same asked for
   whole, a new head; a revalidation rule makes a long-fresh head stale
   (control: no rule, the old bytes); a POST during a sliced fill leaves
   no head (control, `BURROW_TEST_NO_STREAM_CANCEL`: written, served); a
   stale head unchanged, asked for a range: one 304, the head written
   again (control, `BURROW_TEST_FRESHEN_UNSLICED`: the answer wrong); a
   206 of the head's own representation freshens it (control,
   `BURROW_TEST_NO_RUN_FRESHEN`: the origin asked again); stale with a
   failing parent, the whole an error and never cut short, a stored range
   served stale with the parent asked once (control,
   `BURROW_TEST_STALE_UNCHECKED`: cut short).
5. **Measurements** (measured 2026-12-21, `tools/bench-slice.sh` on strix:
   a ReleaseFast build of c53a3ca; three 8 GiB loop devices with
   direct I/O, all on one NVMe; burrow on 4 CPUs (2 cores), the origin
   on 2 and the clients on 4, a physical core at a time; 4 objects of 1
   GiB in 4 MiB blocks; medians of 5 rounds, the cases interleaved).
   "Whole" is the same objects not sliced, streamed in fragments to one
   store (`max_streamed_bytes`). Cold reads had the devices' page cache
   dropped first (`tools/drop-cache.py`, `posix_fadvise`, no root; a run
   fails unless `Buffers` fell under 1 GiB). Every run passed its gates:
   every block (or object) written, none lost; while measuring the origin
   not asked, no block missing, nothing rewritten.

   | case | seq MB/s cold | CPU s/GiB cold (min-max) | 4 clients MB/s cold | seq MB/s warm | CPU s/GiB warm | 256 KiB ranges p50 / p99 ms, cold | the same, warm | index entries |
   |---|---|---|---|---|---|---|---|---|
   | whole, 1 store | 3437 | 0.268 (0.265-0.275) | 4648 | 5117 | 0.198 | 2.75 / 5.62 | 0.57 / 2.61 | 4 |
   | sliced, 1 store | 3051 | 0.287 (0.282-0.292) | 4196 | 4996 | 0.203 | 2.87 / 6.01 | 0.59 / 2.90 | 1028 |
   | sliced, 2 stores | 3048 | 0.295 (0.282-0.302) | 4038 | 5082 | 0.198 | 3.05 / 6.41 | 0.55 / 3.43 | 1028 |
   | sliced, 3 stores | 3095 | 0.287 (0.280-0.287) | 3970 | 5123 | 0.193 | 3.21 / 6.73 | 0.57 / 3.00 | 1028 |

   - **Spreading:** blocks spread evenly (3 stores: 1672, 1525 and 1535
     block reads in a round). On one NVMe that cannot add bandwidth, and
     it did not: these figures say what spreading costs burrow, not what
     separate drives give. That needs a machine with several.
   - **Sequential, cold:** sliced is about 10% slower than whole with
     one client (no round overlaps), and 10 to 15% with four. Likely
     cause, not confirmed: each block's manifest is read from the store
     before its first fragment, a small synchronous read every 4 MiB that
     a whole object does once; the read-ahead of the next block (not
     built) would hide it.
   - **Warm:** level (about 5 GB/s, the client and loopback the limit),
     so the path itself costs about the same.
   - **CPU per byte:** sliced 7 to 10% more cold, the rounds' ranges
     apart (0.280 at least, against 0.275 at most); level warm. burrow's
     user and system time only: the loop devices' I/O runs in kernel
     threads, not charged to it.
   - **Random ranges:** warm, level (p50 0.55 to 0.59 ms): the client and
     path cost the same. Cold, p50 rises with every store added (2.75
     whole, 2.87, 3.05, 3.21 ms), in every round, and p99 with it (5.62
     to 6.73 ms): the device's share. Why more stores on one device cost
     more is not known.
   - **Index:** a sliced object is 1 entry for its head plus 1 a block:
     257 for 1 GiB in 4 MiB blocks, measured, against 1 for a whole one.
     The table's memory is set when a store is formatted (15 B for each
     entry it can hold, `-avg-object`), so slicing uses slots, not
     memory: a 14 TB store filled only with sliced objects holds about
     3.3 M block entries, 1.6% of the 214 M slots the default
     `-avg-object` (64 KiB) gives it.
   - **Filling:** with the then default `queue_bytes` (64 MiB, half of
     it for streams), fills at 400 MB/s into one store lost pieces: sliced
     fills lost blocks in 5 runs of 5 (4 to 39 of 1024), whole ones an
     object in 2 of 5 (each loss a whole 1 GiB object); the threaded
     backend lost about 300 blocks a run. The store was not behind: its
     writer took 2 GB/s, and no write or wait in it took 20 ms. The
     parent's bytes come in bursts: when a piece was cut the queue held
     its 32 MiB, the oldest of it 7 to 9 ms old (`tcp_rmem` lets a socket
     buffer 32 MiB). Fixed two ways, each enough alone here: a piece waits
     up to `stream_wait_ms` (50) for room before its stream is cut short,
     and `queue_bytes` is 256 MiB by default. Measured again: nothing
     lost in 9 fills with both (whole, 1 and 3 stores), 6 with the wait
     alone, 6 with the queue alone, 6 on the threaded backend; both off,
     sliced fills lost 49 and 25 blocks.

     These fills left their writes in the page cache (strix has 124 GB of
     memory), so little of them reached the devices while the fill ran.
     With writeback started every second (tools/bench-hit-fill.py), bursty
     fills still lost a stream now and then: the 50 ms made a loss rare,
     not impossible. So a piece now waits until there is room, up to
     `queue_wait_ms` (30 s), whole objects too: a fill goes at the drive's
     speed rather than lose what it fetched. Measured (benchmarks.md,
     "Hits while filling"): fills at 800 MB/s in 1 s bursts, faster than
     the drive takes them, lost streams in 3 of 6 runs with a 50 ms wait,
     none in 16 with the new one.
   - **Not measured here:** separate devices.
