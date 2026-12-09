# Blocks: partial objects across several stores (design draft)

burrow's disk tier ([disk.md](disk.md)) keeps an object whole, as one
record of one store, and only if its body fits in `max_object_bytes`
(32 MiB by default). A larger response is streamed to its clients
([Large responses](../README.md#large-responses)) and kept nowhere, so
every request for a large video or download goes back to the parent.
And the tier has one store, so one device.

This draft keeps a large object as **blocks**: fixed-size pieces of its
body, each stored, found, evicted and fetched on its own, and spread over
**several stores**, one per device. A Range request then needs only the
blocks it covers, from whichever devices hold them; a missing block is
fetched from the parent with a Range request of its own.

The idea is ATS's slice plugin (block-aligned Range requests, each
cached as an object of its own), done inside burrow's tier instead of
as one cache object per block.

Recommended 2026-12-09 (all open to change before step 1):

- Blocks of **1 MiB**, ATS's fragment size.
- An object gets blocks when it is **larger than `max_object_bytes`**:
  exactly what is not cached today. Objects that fit stay whole records.
- **Every** object is placed over all the stores, whole ones too.
- Blocks are served **from disk only**; they don't enter the memory cache.

## Which responses get blocks

A storable 200 to a GET (or a 206 to a block-aligned Range request, see
[Filling](#filling)) whose representation:

- is larger than `max_object_bytes`;
- has a known complete length (a Content-Length, or a Content-Range's
  `/length`);
- has a strong validator: a strong ETag, or without any ETag a strong
  Last-Modified (RFC 9110 §8.8.2.2, as shared responses need now).

Without a strong validator, blocks fetched at different times could not
be shown to be of one representation (RFC 9111 §3.4), so such a response
is streamed and not stored, as now. A chunked response of unknown length
is too.

## Records

Two new record kinds beside `object`, `update` and `tombstone`, in the
same log format (a 4 KiB-aligned header, key, metadata, body, CRCs):

```
head    key:  the cache key (rule.cacheKey), as an object's
        meta: the stored fields (as an object's), and
              complete length (u64), block size (u32), generation (u64)
        body: none
block   key:  the cache key, generation and block index
        meta: none
        body: the block's bytes; every block is block-size long but the
              last
```

- **Generation:** a random 64-bit id chosen when a head is first written
  for a representation, i.e. for a validator. Every block's key carries
  it, so blocks of two representations are never combined: a new
  representation gets a new generation, and the old blocks become
  unreachable and age out with the ring.
- **Index:** a head is filed under the key's hash, as an object is (a key
  has a head or an object, never both: filing one drops the other). A
  block is filed under the hash of (key, generation, index). At 1 MiB a
  block, a 1 TB store holds about 1 M blocks, about 60 MB of index.
- **Checks:** a block read checks what any record read checks (store id,
  seq, CRCs, `oldest_live` after each read) and also its key's
  generation and index. A block that fails is a miss, never other bytes.

## Several stores

`.disk` takes a list of stores in place of `path`:

```zon
.disk = .{
    .stores = .{ "/dev/nvme0n1", "/dev/nvme1n1", "/var/cache/burrow/c" },
},
```

Each is formatted on its own (`burrow -format-disk`) and is a whole
store as now: its own log, index, write order, checkpoints, writer task
and queue. Nothing in a store refers to another.

- **Placement:** rendezvous hashing. Of the stores open, a record goes to
  the one with the highest hash of (store id, record key). For a block,
  the record key is (cache key, generation, index), so one object's
  blocks spread over every store, and consecutive blocks over different
  devices. For a head or a whole object it is the cache key.
- **A store missing or failing at start** is left out, logged: only what
  it held moves (rendezvous's property), and is fetched again. A store
  added later takes only its own share from the others.
- **Writing:** one writer per store, so the devices write in parallel. A
  full queue drops what it would have stored (a block is fetched again
  when next asked for), never delaying a response, as now.
- **Checkpoints:** each store's own, as now. A head and its blocks may be
  checkpointed at different moments: after a crash a head can outlive
  some of its blocks (they are misses) or blocks their head (they are
  unreachable). Neither serves wrong bytes.

## Serving

A lookup finds the key's head (memory, then its store). The head
answers freshness as an object's fields do (`rfc.reuse`): a stale head
is revalidated, below. Then the client's ranges (the whole
representation for a GET without Range) become block indexes, and each
block is either:

- **on disk:** read from its store, its CRC checked before anything of
  it is sent;
- **missing:** fetched, together with the missing blocks next to it.

Blocks are sent in order. While one is sent, the next one or two are
read, from their own devices, so a sequential client sees the devices'
combined speed. A block read is one record read: the body is at most
1 MiB, read whole into a buffer of the request's.

If-Range, multipart ranges, 416 and the rest are answered as now
([Range requests](../README.md#range-requests)), from the head's fields
and complete length.

## Filling

Missing blocks are fetched in runs: each run of adjacent missing blocks
a client needs is one request to the parent, with
`Range: bytes=<first block's start>-<last block's end>` and
`If-Range: <the head's validator>` (RFC 9110 §13.1.5).

- **206 for that range:** each block is sent to the client as it
  completes (or the part of it the client asked for), and queued for its
  store.
- **200** (the representation changed, or the parent ignores Range): if
  its validator is the head's, it is read from the run's start and used
  as a 206 would be; otherwise it is a new representation: a new head
  and generation, and the client's response, if already begun, is cut
  short (closed, never mixed, as a shared response falling behind is).
- **Anything else** fails like a parent failure.

A run is at most 16 blocks (16 MiB): a client asking for a whole 10 GB
object fetches it 16 MiB at a time, each run stored as it passes. Runs
for one object are not collapsed across clients at first (two clients
asking for one missing block both fetch it; the second store replaces
the first's): see [Open](#open).

**The first request** for a key with no head:

- **without Range:** fetched as now. If the response gets blocks (above),
  its head is written and its body is cut into blocks as it streams
  through the shared window, every block queued; every client of that
  fetch is served from the window as now.
- **with Range:** the parent is asked for the block-aligned run around it
  (without If-Range). A 206 carries every representation field (RFC 9110
  §15.3.7: required without If-Range) and the complete length, so it
  writes the head (RFC 9111 §3.3 lets a 206 be stored as an incomplete
  200). Its blocks are queued.

This replaces `range_miss` for objects that get blocks: a Range miss
fetches only its blocks, and fills the cache with them. `range_miss`
still applies to responses that can't get blocks.

**Revalidation:** a stale head is revalidated with the request that
found it: its (block-aligned) Range, and `If-None-Match` or
`If-Modified-Since` from the head. A 304 freshens the head (an
`update`, written as now); the blocks are untouched. A 206 or 200 with
another validator is a new representation: new head and generation.

## Eviction

Unchanged, per store: oldest written first, and a block read within
`rewrite_window_pct` of the writer is written again. So a popular block
stays, and the rest of a large object ages out block by block. A
partial object is the normal state, not a failure: the head stays while
the parts that are watched stay.

A head is small and read on every request for its object, so it is the
record most often rewritten.

## Not changing

- Objects within `max_object_bytes`: whole records, as now (placed over
  the stores).
- The memory cache: it never holds blocks.
- The cyclone (ATS) tier: read-only, as now.
- Responses that can't get blocks: streamed and not stored, or
  `range_miss`, as now.

## Steps

1. **Several stores.** `.disk.stores`, rendezvous placement of whole
   objects, one writer and queue per store, a missing store left out.
   Checked: objects spread over the stores; removing one store loses
   only its share; stats per store.
2. **Head and block records.** The two kinds, generations, the index
   keys, replay and checkpoints; the block-checks above. Checked with the
   store's crash tests, extended to heads and blocks.
3. **Blocks from a full fetch.** A response that gets blocks writes its
   head and its blocks as it streams through the shared window; a later
   GET or Range request is served from the blocks.
4. **Missing blocks.** Runs fetched with Range and If-Range; a first
   request with Range; a changed representation (new generation, a
   client cut short rather than mixed).
5. **Revalidation** of heads, with Range.
6. **Measurements:** a sequential read across 2 and 3 devices against
   one; seeks for random ranges; index size.

## Open

- **Collapsing block fetches:** two clients missing the same block both
  fetch it. A per-run lock (as the memory cache's collapsing) would make
  one wait for the other.
- **Read-ahead:** whether a client reading in order should have the next
  run fetched before it asks (a video player's next ranges).
- **Block size per store:** 1 MiB for all now; a device of large objects
  might want 4 MiB. A head records its block size, so a change applies
  to new representations only.
- **Hot blocks in memory:** left out; worth it only if the devices,
  not the network, turn out to be the limit.
- **Placement by size:** spreading suits large objects; whether small
  whole objects would do better on one fast device.
