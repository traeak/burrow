# burrow's disk tier (design draft)

A disk cache of burrow's own, written and read in-process. It is a fork of
cyclone's ideas, not of ATS's format: nothing here is meant to be read by
ATS, and burrow's ATS tier (`cyclone_tier.zig`, read-only, through
`../cyclone`) stays as it is.

Decided 2026-12-09:

- burrow writes it, in-process; no daemon, no shared page.
- A fork for burrow, living in burrow's tree (`src/disk/`); the
  ATS-compatible cyclone is frozen as it is.
- Full keys (no 12-bit tags), burrow's own object metadata (not ATS's
  marshalled alternates), a checkpoint plus the records written since it
  (not ATS's phases, serials and recovery walk), and contiguous bodies (not
  ~1 MB fragments chained by key).

- Tombstones are queued like stores (never dropped): a crash can lose the
  last few, and those objects come back after a restart, still subject to
  freshness and revalidation.
- Eviction is oldest written first (a ring); rewriting hot hits may come
  later as an option.

- Write-through: every object the memory cache keeps is also queued for
  disk. A crash loses only what was still queued (victim writes would
  lose everything only in memory; neither risks corruption).

## What is stored

Exactly what the memory cache stores: an object passed to `MemCache.add`,
with its whole body in memory (at most `max_object_bytes`). A response too
large to keep (`windowed`) is never stored, here as in memory. So a
record's length is known before its first byte is written, and one writer
writes one record at a time.

Stores go through a bounded queue (bytes) to one writer task
(`io.concurrent`). When the queue is full the store is dropped and counted:
a store never delays or fails a response.

Lookup order: memory, then this tier, then the ATS tier if one is
configured, then the parents. A hit here is promoted to memory under the
memory cache's admission rules, as ATS tier hits are now.

## On disk

One file or block device per store, of fixed size, formatted only by an
explicit command (`burrow -format-disk PATH SIZE`). burrow refuses to
format, or to open, anything it does not recognise: an ATS span (cyclone's
span header), a filesystem signature, or any non-zero byte in the first
1 MiB, unless told `-force`.

```
superblock (4 KiB)   magic "BURROWD1", version, store id (128 bits, random
                     at format), block size (4096), region offsets, the
                     avg object size the checkpoints were sized for
checkpoint A, B      the index as of a moment (below), each with a CRC
log                  records, appended at the head, wrapping at the end
```

A record starts on a 4 KiB boundary:

```
header   magic, version, kind (object | update | tombstone | pad),
         store id, seq (u64, +1 per record, never reused),
         key length, metadata length, body length,
         body reference (update only: the seq and offset of the record
         whose body it uses), header CRC (CRC-32C of header, key and
         metadata), body CRC
key      the cache key string (burrow's `rule.cacheKey`)
metadata burrow's stored fields: code, origin code, request and response
         times, storable, the request fields (for Vary), the stored
         response fields, the parent's proxy; length-prefixed, versioned
body     contiguous
pad      to 4 KiB
```

Every record proves itself: the store id rules out an old store's bytes,
the seq the previous lap's, the CRCs a torn write, and the key string a
hash collision. A hit compares the key string anyway (the header is read
to serve the response), so the index holds only a hash.

## In memory

- **Index:** key hash (128 bits) to {offset in 4 KiB blocks, seq, record
  length, body reference}: about 40 bytes an entry, 60 with the hash
  map's overhead. A 1 TB store of 64 KiB objects holds 16 M records, about
  1 GB of index. The superblock's avg object size bounds it, as ATS sizes
  its directory: past that, the writer evicts the oldest early.
- **Write order:** the live records' (seq, offset), oldest first. As the
  head moves over `[p, p + n)`, the records starting there leave the front
  of the queue and the index, and `oldest_live` (the oldest live seq)
  moves on.

## Writing

The writer takes a record off the queue and lays it out in an aligned
buffer. Then, as cyclone-d's writer does (its slice D):

1. Under the index lock: the records in `[head, head + n)` leave the
   queue and the index, and `oldest_live` moves past them. This is the
   write limit: it is published before the write.
2. Without the lock: the write.
3. Under the lock: the new record enters the index (replacing the key's
   older entry) and the queue, and the head moves on.

## Reading

A lookup copies the entry under the lock. The first read takes the
header, key and metadata, and checks magic, store id, seq, header CRC and
the key string. The body is read in pieces as it is sent. After every read
the reader checks `seq >= oldest_live` again (an atomic load), as cyclone's
`stillValid` does after each read. A record the writer reached in the
meantime is a miss if nothing was sent yet. Otherwise the response is cut
short and the connection closed (`cutShort`): a client never gets other
bytes than the object's. A slow client reading a large body as the writer
laps it is cut short too. Nothing pins a record in v1.

The body CRC is checked as the body is sent. A mismatch at the end can
only cut the response short, and the record is dropped from the index.

## Updates and invalidations

- **A 304 that freshens a stored object** writes an `update` record: the
  key, the new metadata, and a reference to the record holding the body.
  It is valid while that record is live. The body is not rewritten.
- **An invalidation** (an unsafe request's target, a superseded or
  no-longer-storable object: today's `cache.mem.remove`) drops the index
  entry at once and queues a `tombstone` record. Tombstones are never
  dropped from the queue. One lost in a crash brings the object back
  after a restart (see the open questions).

## Checkpoints and recovery

A checkpoint is the index, in write order (seq, offset, key hash, length,
body reference), plus the head, the next seq and a CRC. It is written to
A and B alternately, copied under the lock and written without it (the
order cyclone-d's periodic sync uses): every `checkpoint_interval` seconds
(60 by default), on shutdown, and before the head would pass the last
checkpoint's head, because a checkpoint a lap old has had its replay start
overwritten.

On start: the newest checkpoint whose CRC and store id check, then the
records after its head, each accepted only if its magic, store id and CRCs
check (the body's too, which replay reads) and its seq is the next one
expected. Each applies as the writer applies it: insert, update or
tombstone, the space it covers evicting what it overwrites. Replay stops
at the first record that fails, which is where the previous lap's records
begin. With no usable checkpoint, every record header in the log is read
(slow, but correct), and the longest unbroken run of seqs ending at the
highest is replayed.

## Eviction

Oldest written first (the log is a ring), as in ATS. That is not least
recently used: an object read often is overwritten as soon as one read
once. Rewriting a hit that lies in the oldest part of the log keeps it, at
the cost of writes (see the open questions).

## How it is verified

ATS is no longer an oracle. The tier is checked against an in-memory
reference model: a map with the same capacity, FIFO eviction, updates and
tombstones. Random sequences of stores, updates, invalidations, lookups,
checkpoints, clean restarts, and kills at fault points (in a record's
header, mid-body, between copying a checkpoint and writing it, mid
checkpoint) must leave the tier and the model agreeing on every key, and
bodies are compared byte for byte. Each check has a negative control:
- without the header CRC, a torn record is served;
- without the re-check, overwritten bytes are sent;
- without the seq check on replay, the previous lap's records come back.

End to end, burrow runs in front of the test origin, is killed, and is
restarted; what it serves must match the model.

## Taken from cyclone

The order of a write (the write limit first, then the write, then the
index), the check after every read, checkpoints copied under the lock and
written outside it with cyclone-d's lock order, the fault hooks
(`*_FAULT`, `*_PAUSE`), and the check-script habits (negative controls, no
leaked temporary directories). Not taken: the ATS decoders, key
derivation, directory layout and the port of ATS's recovery.

## Steps

1. ~~Format, superblock, record encoding, index, writer and reader~~
   done, in `src/disk/` (`format.zig`, `meta.zig`, `store.zig`); no burrow
   integration yet, and a store opened again starts empty until step 2.
   Unit tests:
   - formatting refuses a file with anything in its first 1 MiB (file
     systems keep superblocks there: btrfs's is at 64 KiB), and a
     store, unless forced; opening refuses what is not a store;
   - 3000 random stores of 60 keys against the model: every hit is the
     key's newest body, byte for byte, and every key whose newest store
     fits in the last lap (less the largest record) and the index is a
     hit, and nothing was written past the store;
   - an index entry pointing at another key's record, at the right record
     with another seq (as an earlier lap's), or with the wrong length is a
     miss: the index is only a hint;
   - a body read the writer laps is cut short (`Overwritten`), and one
     read during the write over it (after the bytes, before filing) fails
     too: the write limit comes first;
   - a damaged metadata byte makes a miss and a damaged body byte ends
     the read with `BodyCorrupt`, both counted and dropped.

   Negative controls in the same tests: without the check after reading,
   the lapped read is sent the writer's bytes; with the write limit moved
   after the write, the read during it passes; without the header and body
   checks, the damage is served, and so is each planted index entry.
   Mutations run by hand, each alone: not dropping overwritten records
   fails the model test and both read tests; not comparing a record's seq
   fails the planted-entry test; writing the wrap's pad block when the
   last record ended at the log's end (a bug found that way) writes past
   the store and fails the model test.
2. Checkpoints and recovery, with the crash faults.
3. burrow integration: config (`[disk]`), lookup order, promotion, stats,
   the queue.
4. Updates and tombstones.
5. Rewriting hot hits, if wanted.
