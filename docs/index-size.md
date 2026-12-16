# A smaller index for large stores

Status: plan, nothing built. Written for the target hardware: 64- or
128-core EPYC, 512 GB to 1 TB of RAM, 12 or more 14 TB NVMe drives,
400 Gb/s Ethernet. A lost index entry (a miss, never a wrong object) is
acceptable; the average object size there is still to be measured on
production (count and bytes by size), and larger objects are preferred.

## What the index costs today

Measured on fast-restart (dfebd23) with `@sizeOf` and `capacity()`:

- **Index** (`Index` in src/disk/store.zig): a std hash map slot is a
  16-byte key hash, a 40-byte `Entry` and a control byte, 57 B. The map
  grows by powers of two and keeps 40-80% of its slots in use: 71-143 B
  an object.
- **Write order** (`Live`): 32 B a record, in a list that keeps up to
  twice what it holds, and an update adds a second record for its body:
  32-64 B or more.
- **Open:** the decoded checkpoint and its entry array sit beside the
  index while it is built.
- **Handover:** both burrows hold an index while the successor opens,
  so the peak is twice the index.
- **On disk:** a checkpoint entry is 56 B; each of the two checkpoint
  areas holds `max_entries` of them, and every checkpoint rewrites the
  whole index.

That is 103-207 B an object, and at 3.4 billion objects (a 14 TB store
formatted for 4 KiB) each checkpoint area is 190 GB. The std map also
rehashes a map to clear its tombstones: about 5 ms at a 16 million
entry store, about 1 s at 53 million entries a map (14 TB at 4 KiB),
with the store's lock held.

**RAM for twelve 14 TB stores (168 TB):**

| Average object | Objects | Today, 103-207 B | Flat table, about 14 B |
| --- | --- | --- | --- |
| 4 KiB | 41 billion | 4.2-8.5 TB | 574 GB |
| 16 KiB | 10 billion | 1.1-2.1 TB | 144 GB |
| 64 KiB | 2.6 billion | 264-530 GB | 36 GB |
| 1 MiB | 160 million | 17-33 GB | 2.2 GB |

Records start on 4 KiB blocks, so a store never holds more objects than
blocks. The doubling at handover comes on top (removed below).

## How ATS keeps its directory small

Read from ~/master/trafficserver (src/iocore/cache), for comparison:

- **A 10-byte entry** (`Dir`, P_CacheDir.h): offset (40 bits, 512 B
  units), approximate size (2 bits of scale, 6 of steps; the exact size
  is in the fragment header), a 12-bit tag, a phase bit, head and pinned
  bits, and a 16-bit index of the next entry in its bucket's chain.
- **Most of the key is never stored.** `Directory::probe` picks the
  segment and the bucket from two 32-bit slices of the key and keeps 12
  bits of a third as the tag. A tag match is confirmed by reading the
  fragment and comparing the whole key; a collision moves on to the
  next match.
- **No sequence number, no write-order list.** `Stripe::dir_valid`
  says whether an entry is live from its phase bit and its offset
  against the write position. A stale entry stays (cleaning it in a
  lookup would make every lookup a writer) until `Directory::cleanup`
  at each wrap of the stripe, or until a segment's free list runs out
  and `freelist_clean` drops every tenth head entry in it.
- **Fixed size.** Entries are the stripe's size over
  `min_average_object_size` (8000 B by default), in buckets of 4 with
  segments of at most 64K entries (so the chain links fit 16 bits). The
  directory never grows or rehashes; it uses huge pages when it can.
- **The memory image is the checkpoint.** `CacheSync` skips a stripe
  whose directory has not changed, waits for its write buffer, copies
  the directory under the stripe's lock, and writes the copy to its A
  or B area in chunks (`dir_sync_max_write`) with pauses. Recovery
  reads the newer copy and replays the log from there.
- **Shared memory across restarts** (`CacheShm`, experimental, off by
  default): the directory lives in POSIX shared memory, and the next
  process maps it instead of reading the disk; anything that does not
  check out drops it and rebuilds.
- **Large objects in fragments** (`target_fragment_size`, 1 MiB by
  default), one directory entry each, so a large object costs an entry
  a MiB and is never in memory whole.

At twelve 14 TB drives and 8000 B, ATS's directory is about 21 billion
entries, 210 GB of RAM and twice that on disk. What it gives up: a tag
match costs a read to confirm (1 in 4096 an entry compared), sizes are
approximate, an overflow purges arbitrary entries, and a sync writes the
whole directory of a changed stripe.

## The plan

### A fixed table of 12-byte entries

| Field | Bits | In place of |
| --- | --- | --- |
| block | 34 | `off`: 4 KiB blocks, up to 64 TiB a store |
| size | 8 | `len`: approximate, as ATS's (the header has the exact length) |
| tag | 32 | the hash bits the bucket does not give |
| lap | 2 | with the block, the record's position in the log |
| seq | 16 | the low bits of the record's seq, checked against its header |
| spare | 4 | |

- **Buckets, no pointers:** the table is sized when the store is
  formatted, from `max_entries`, and never grows: no rehash, no
  tombstones. A bucket is a cache line or two of entries; a full bucket
  takes its oldest entry's slot (the writer evicting the oldest early,
  as today past `max_entries`, and as ATS does on overflow).
- **Hash bits:** the bucket gives about 30 bits, the tag 32 more.
  `disk_set.nodeOf` reads the hash's top 64 bits, so `retain` needs
  them from the bucket and the tag together, or a store set keeps the
  keys' owner by other means.
- **A key that does not match is a miss**, not damage: today a
  mismatch drops the entry and counts it corrupt
  (`Store.damaged`). With a 32-bit tag a false match is rare, so the
  read it costs is too.
- **Updates:** `body_seq` and `body_off` go. An update's entry points
  at the update record, whose header gives its body's place; the read a
  lookup makes anyway checks that the body is still live. Replay's
  check of whether an update is already known (it compares the entry's
  body reference) reads the header instead.

### Liveness from position, not seq

- A record's position (lap times the log's length, plus its offset)
  only grows, as seq does. `oldest_live` becomes the oldest live
  position; `stillValid`, the reads and the successor's write limit
  compare positions.
- No `Live` list. An entry behind the oldest live position is dead: a
  lookup treats it as a miss, an insert takes its slot.
- A sweep drops the dead entries: once at each wrap, as ATS, or a share
  of the table at a time (eight passes a lap at 4 GB/s of writes is
  about 20 MB/s of memory a store), so that buckets keep free slots.
- The full seq stays on disk, in record headers, replay and the crash
  logic.

### The checkpoint is the table

- Format version 2: the checkpoint area holds the table as it is in
  memory (12 B an entry, in table order), with the head, the next seq
  and the lap in its header. A store whose checkpoints have another
  version starts over, empty (`recover`: neither loads), so existing
  stores lose their objects, strix-agent's ~/restart-bench/st64 too,
  unless an open reads version 1 once. To be decided before step 4.
- Written a chunk at a time while the writer runs, not copied whole: a
  chunk is copied under the lock and written, then the next. Replay
  from the checkpoint's head restores everything written since it
  began; an entry that moved into a chunk already written is lost, a
  miss. The crash tests, which compare with a twin store exactly, allow
  for such losses.
- Written only when changed, and throttled, as ATS's sync. Even at 12 B
  a full table is about 40 GB a 14 TB store at 4 KiB: the interval and
  the replay it costs are set by the store's size, not a fixed 60 s;
  writing only the chunks changed since the last checkpoint is a later
  step if that is not enough.

### The table in a memfd

- The table has no pointers, so it can live in a memfd the old burrow
  passes to its successor with the stores (docs/fast-restart.md, step
  4). The successor maps it instead of loading a checkpoint: no
  doubled index at handover, and a planned restart's open is the replay
  only. ATS's `CacheShm` does the same for a restart of one process.
- After a crash, or if anything does not check out, the open reads the
  checkpoint and replays, as now.

### Larger objects on disk

The disk tier writes only what the memory cache holds whole, up to
`max_object_bytes` (docs/disk.md, "What it stores"), as one record of at
most half a lap. Storing larger objects needs:

- **Streaming writes:** an object's records written as its bytes
  arrive, not after it is whole in memory.
- **Fragments**, as ATS's, but with one index entry an object: the
  first record's header lists the fragments' places, so a large object
  costs about 14 B of index where ATS spends 10 B a MiB.

This is its own step, after the table, and it decides what average
object size the stores are formatted for.

## Steps

Each check is shown failing with the behaviour it tests switched off,
and the end-to-end checks run with `BURROW_IO=uring` and
`BURROW_IO=threaded`.

1. **Baseline** (built): `Store.memory` gives what the index and the
   write order take (`index_bytes` and `order_bytes` in each store's
   stats). Its test fills a store through an allocator that counts what
   is live, and the two agree to the maps' headers (2 KiB); the control,
   the write order left out, falls 750 KB short. At 20,000 objects:
   131 B an object, 93 of index (its maps 61% full) and 37 of write
   order. In burrow, a 4 GiB store filled with 2 million objects (1.02
   million kept): 180 B, 117 of index and 63 of write order (its list
   at almost twice its records).
2. **Position beside seq** (built): a record's position is how far the
   head had moved when it was written. It is worked out from the
   record's offset under the index lock, when an entry is copied
   (`get`, `lookup`, `take`), and goes with the copy (`Found`,
   `BodyReader`, `BodyRef`); nothing is added to `Entry` or `Live`.
   `limit` moves a position limit beside `oldest_live`, and every
   check of a record compares the two (`checkPos`): written over by its
   seq and not by its position, or by its position and live by its seq,
   is counted (`pos_mismatches`, in each store's stats). Seq still
   decides. In tests every store's `close` fails on a count above 0,
   except with replay's seq check removed (a control that takes the
   lap before's records as new). Its test checks objects found before
   the writer reached them, over 7 laps with 3 pads and 51 updates
   whose bodies were a lap back, reopened after a checkpoint and after
   a close without one (replayed): 58,604 checks of records written
   over, no mismatch; the control, the position limit left where it
   is, has 58,604. A second test holds records the writer evicts early
   (past `max_entries`, a store formatted for 64 KiB objects filled
   with one-block ones): dead by their seqs, not written over by their
   positions, no mismatch; its control, `written_over` following
   `oldest_live`, has mismatches. Through burrow (ReleaseFast, a 4 GiB
   store, 2 million new keys, then 500 thousand of the oldest kept asked
   again while 500 thousand new ones wrote over them): 250 thousand
   disk hits on each I/O backend, no mismatch.
   Positions are each process's own: the two burrows of a hand-over
   share seqs. Before step 3 drops the seq from entries, they need a
   lap count both agree on (in the shared page, or the checkpoint's
   header in step 4).
3. **The table** behind `Index`'s functions, with the sweep. Tests:
   lookups stay fast under churn (as the churn tests now); a full bucket
   gives up its oldest; a tag that matches a different key is a miss.
   Controls: no sweep; the key comparison skipped.
4. **Checkpoint version 2**, a chunk at a time; the crash tests allow
   for lost entries.
5. **The table in a memfd**, passed at handover.
6. **Streaming writes and fragments** for large objects.

Then docs/disk.md, "In memory", gets the new figures (it says 60 B an
entry today, about half the real cost).
