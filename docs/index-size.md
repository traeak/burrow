# A smaller index for large stores

Status: steps 1 to 6 built (the table is the index and the checkpoint,
and a hand-over passes it), and step 7: objects in fragments (7A),
written as they arrive (7B) and served from the store (7C). Written for the target hardware: 64- or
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

- The checkpoint area holds the table as it is in memory (12 B an
  entry, in table order), with the head, the next seq and the head's
  position (`head_pos`, step 3) in its header. No upgrade path and no
  version numbers to move: burrow is in its first development and has
  never been deployed, so stores of an older format (strix-agent's
  ~/restart-bench ones too) are formatted again, `-format-disk ...
  -force`.
- Written a chunk at a time while the writer runs, not copied whole: a
  chunk is copied under the lock and written, then the next. Replay
  from the checkpoint's head restores everything written since it
  began, but an update whose key's earlier entry was gone from a chunk
  copied after it (the chunk held the update's own entry, which the load
  clears as written after the head) is not filed again: a miss (step
  5C). The crash tests allow for such losses only where a write raced
  the copy.
- Written only where changed (built after step 7, below "What
  `-avg-object` costs"). Each area, A and B, has a bit a table block (4
  KiB, 16 buckets) for a block changed since that area last had it
  written: every change of a slot (a put, a take, the sweep, a dead
  entry cleared by a find) sets the block's bit for both, under the
  lock. A checkpoint copies only its area's blocks with the bit set,
  clearing the bit in the same hold of the lock, and writes them in
  runs. Every block written carries the generation of the checkpoint
  that wrote it (in its second and third buckets' spare words), under
  its CRC: an area's blocks are of its header's generation or older,
  and one newer is of a later checkpoint torn over it, so the area is
  refused and the open takes the other. After an open, and in a
  successor that took the table, both areas are all to be written: what
  they hold is not known until a checkpoint has written all of one. A
  checkpoint that fails leaves its whole area to be written again. One
  with nothing changed since the last (no change of a slot, the head
  and next seq where they were) is not written at all. What this does
  not catch: a block write the drive acknowledged and lost leaves the
  block an older checkpoint wrote, whose generation and CRC check; a
  whole-table checkpoint rewrote it a minute later.
- The interval is still the store's choice, not a fixed 60 s: a block
  changed is written, however little changed in it, so a checkpoint
  writes about 1 − e^(−n/B) of the table's B blocks after n changes.
  The areas take turns, so n is the changes of two intervals, not one:
  an area's bits gather from its last checkpoint, two back. Measured
  (docs/benchmarks.md, "Checkpoints under a fill"), a write changes 1.00
  to 1.05 blocks before the log has come round and about 1.2 after (an
  entry dropped now and then besides its own). At 64K, a 14 TB store's
  table is 795,000 blocks: with 60 s intervals, 1,000 writes a second
  writes 14 to 17% of it, 10,000 a second 78 to 84%, 40,000 a second all
  of it but 0.2%. On a table that size a checkpoint took about 1 s at
  1,000 writes a second and up to 24 s at 12,000, most of it the sync
  that takes the records with it (a consumer NVMe drive). Meanwhile hits
  in memory are as fast as ever, but disk hits read from that drive took
  some 50 ms (docs/benchmarks.md, "Latency during a checkpoint").

### The table in a memfd

- The table has no pointers, so it can live in a memfd the old burrow
  passes to its successor with the stores (docs/fast-restart.md, step
  4). The successor maps it instead of loading a checkpoint: no
  doubled index at handover, and a planned restart's open is the replay
  only. ATS's `CacheShm` does the same for a restart of one process.
- After a crash, or if anything does not check out, the open reads the
  checkpoint and replays, as now.
- (Built as step 6, below. The old burrow writes no checkpoint at the
  freeze either: the seal is the checkpoint, in memory. Its finds miss
  from the freeze on, as a second view of the table would need it
  unchanged.)

### Larger objects on disk

The disk tier writes only what the memory cache holds whole, up to
`max_object_bytes` (docs/disk.md, "What it stores"), as one record of at
most half a lap. Storing larger objects needs:

- **Streaming writes:** an object's records written as its bytes
  arrive, not after it is whole in memory.
- **Fragments**, as ATS's, but with one index entry an object: a
  record lists the fragments' places, so a large object costs about
  14 B of index where ATS spends 10 B a MiB. Not the first record, as
  first planned: with one log and other records written between a
  stream's pieces, their places are known only once they are written.
  The list is a **manifest** written after the fragments (step 7A).

This is its own step, after the table, and it decides what average
object size the stores are formatted for (measured below, "What
`-avg-object` costs").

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
   Positions were each process's own then: the two burrows of a
   hand-over shared seqs only.
3. **Positions both burrows of a hand-over agree on** (built): `pos`
   counts from the store's format, not its open, so a position (and
   its lap, `pos / logLen`) is the store's. Each checkpoint keeps the
   head's (`head_pos`, in a header grown to 128 bytes: checkpoint
   version 2, superblock version 3: an older store is refused by name,
   `UnknownVersion`, and formatted again with `-format-disk ... -force`;
   burrow does not start on one, and a hand-over to this build from an
   older one stops before the successor serves, the old burrow going
   on), a checkpoint whose head does not sit
   where its position says is not loaded, and an open goes on from it,
   replay included. The successor of a hand-over opens the store from
   the old burrow's last checkpoint, so it counts from where the old
   one stopped; it publishes its position limit and `written_over`
   beside `oldest_live` in the shared page (`WriteLimits`, a slot of
   24 bytes), and the old burrow checks each record it reads against
   them as against its own (`checkPos`). Tests, each with the control
   `pos_from_open` (positions counted from each open, as before):
   reopened after a checkpoint whose head is the log's end, and again
   by replay after pads, the position goes on exactly (the control
   starts again at 0); a first burrow whose store had two laps before
   its own open and one after hands it over, and checks the 266
   records it holds 70,884 times as the successor writes a lap and a
   half over them: no mismatch (the control: 71,150). The step 2 test
   now keeps what it holds across its reopens.
4. **The table**, in three parts. The checkpoint today writes each
   entry's whole hash, seq and body, and `limit` and the checkpoint walk
   go by the write order: the table can decide only once the checkpoint
   is the table (step 5), so it is built alone, then run beside the
   maps, then put in their place with step 5.
   - **Alone** (built, src/disk/table.zig): buckets of 256 bytes, 21
     entries each, sized for live entries at 4/5 of the slots (15 B an
     object); a key's bucket from its hash's top 64 bits
     (multiply-shift: any number of buckets), its tag the bottom 32. An
     entry as in "A fixed table" above, its length rounded up to 8 bits
     (at most a sixteenth more, up to 2 GiB); a position rebuilt from
     the offset and the lap modulo 4, the latest before the head; dead
     behind the write limit, its slot free. An insert takes the slot of
     its tag, else an empty one, else a dead one, else the bucket's
     oldest (given up). `sweepTo` clears the dead, the whole table once a
     lap, so that none is old enough (four laps) to pass for live. The
     table is mapped, not allocated: zero until written. A bucket keeps
     the newest 21 of its keys, so what it misses at a time is what a
     Poisson count over 21 would be:

     | Bucket | Entries | Missed at load 0.7 | 0.8 | 0.9 | 1.0 |
     | --- | --- | --- | --- | --- | --- |
     | 64 B | 5 | 7.1% | 10.3% | 13.8% | 17.5% |
     | 128 B | 10 | 2.9% | 5.3% | 8.6% | 12.5% |
     | 256 B | 21 | 0.7% | 2.1% | 4.8% | 8.7% |
     | 512 B | 42 | 0.1% | 0.7% | 2.5% | 6.1% |

     The entries given up are more (about 13% at 0.8), each its bucket's
     oldest, near the end of its lap: what the misses cost is the hits
     an object would have had then. Both fall where objects are larger
     than the store was formatted for. Tests: a length rounds up by at
     most a sixteenth; entries come back as put over 40 laps; a full
     bucket gives up its oldest (control: its newest); a dead entry's
     slot is taken before a live one's; a shared tag is one entry, the
     later key's; over 8 laps of churn no lookup gives a dead record as
     live (control, no sweep: 22 do); churned at its load the table
     misses 2.14% of the live records (control, a fifth fewer buckets:
     8.69%).
   - **Beside the maps** (built): the store puts in the table what it
     files in the maps (objects, updates, as written and as replayed),
     clears what they drop, fills it from them at open, and sweeps it as
     the write limit moves; the maps still decide. Every lookup
     compares the two (`Store.TableCounts`, in each store's stats as
     `table_agree`, `table_lost`, `table_extra`, `table_wrong`,
     `table_refused`): a hit both have at the same record, position,
     seq and length agrees; one only the maps have is lost; one only the
     table has is extra (a record the maps dropped early that is not yet
     written over); any other is wrong. A wrong lookup, or an entry the
     table refused, fails a test's `close`: the whole suite runs with
     the table, and none does. Test: puts, updates, removes and
     tombstones over 10 laps, reopened after a checkpoint and by replay,
     1498 lookups agree, none lost, extra or wrong (control, updates not
     put in the table: 236 wrong). tools/check-disk.sh reads the stats:
     120 lookups agree, none wrong (control, BURROW_TEST_TABLE_WRONG,
     entries a block off: 120 wrong). Not yet exercised in the store: a
     full bucket (lost and extra stay 0 with its few keys); the table's
     own tests cover it. The table is on in every build meanwhile: 15 B
     an object beside the maps, a fill at open, and a probe under the
     lock at each lookup.
   - **In their place**: steps 5A to 5C.
5. **The checkpoint is the table**, in three steps, each whole on its
   own:
   - **5A. Position decides** (built): a 16-bit seq cannot name a
     record, so position takes seq's place outside the store. Whether a
     record may be read is its position against the write limit
     (`stillValid(pos)`, the reads, `refOf`, an update's body when it is
     filed); a hit is the record's position (`Found.pos`, the tier's
     `Hit.from.pos`, `entryPos`, `nearEviction`); a put returns the
     position. `oldest_live`, `written_over`, `checkPos` and
     `pos_mismatches` are gone, and `WriteLimits` is the position limit
     alone (8 bytes). A record evicted early (past `max_entries`) leaves
     the index but is not written over, so a read of it already begun
     goes on. Seq stays inside the store (headers, replay, the
     checkpoint). Tests: objects held over 7 laps, with pads, updates a
     lap back and reopens after a checkpoint and by replay, are valid
     exactly until the head is a lap past them, and their headers on
     disk unchanged while valid: 104,935 checks of records written over,
     none wrong (control, the limit left where it is: 70,896 wrong and
     as many headers changed under a valid record); across a hand-over,
     266 records checked 70,884 times as the successor writes over them,
     none wrong (control, the successor counting positions from its
     open: 70,884 wrong). The step 2 test of records evicted early (dead
     by seq, not by position) goes: nothing decides by seq now.
   - **5B. The table decides** (built), the maps beside it as the
     answer to check it against (the shadow, turned round: `indexGet`
     answers from the table and counts it against the maps, the same
     `table_*` stats). The table is no longer optional: a store whose
     table cannot be mapped does not open. A lookup gives the table's
     entry (`Placed` is `table.Entry`: offset, rounded length,
     position, seq's low 16 bits). A record of another key, whole, is a
     miss and its entry stays; one that does not check (seq bits,
     rounded length, kind) is dropped, from the table and the maps, if
     still at that position (`dropAt`). An update's body comes from
     its header, placed behind the update's own position
     (`bodyPos`), not by the head: read outside the lock, the head may
     have written over the body since. A read sized from the rounded
     length stops at the log's end. Replay files an update only if the
     key's entry in the table leads to that body (its record, or an
     update naming the same body, read from its header): a body live by
     position is not enough (a tombstone between the body and a canceled
     update). `nearEviction` takes the body's position from the read
     (`Hit.from.pos.body_pos`). `disk_set.nodeOf` goes by the tag
     (`nodeOfTag`), and `retain` walks the table's slots (`Table.retain`)
     and drops the maps' entries by the same test, which moves which
     store of a set owns a key. Tests: planted table entries for a key,
     another key's record, a seq a lap off and a length too long, are
     never served (control, the header checks skipped: all 3 served),
     the first a miss that keeps its entry and the others dropped; the
     other key's record leaves the entry and counts nothing damaged
     (control, `drop_other_key`: the entry gone); an update kept past
     its body (`keep_orphan_updates`) is a miss once the body is written
     over (control, `body_pos_from_head`: served); keys of the same tag
     and different hashes go to the same store, 1000 of 1000 (control,
     the top 64 bits as before: they part). The step 4 and recovery
     controls (`table_skips_updates`, `replay_trust_updates`,
     `keep_orphan_updates`, the crash twins) fail as before.
     `Table.retain` clears the live entries of the tags refused and the
     dead, counting only the live (control, a keep that refuses nothing:
     none cleared). A test's `close` now fails on `extra` too (the
     table would serve it), and tools/check-disk.sh requires
     `table_extra` 0. `put` refuses a record longer than an entry can
     say (2 GiB), which would otherwise be written and never found. Not
     shown by a control: the read stopping at the log's end, which only
     bounds a buffer (past it, a file read is only short). On
     strix, `zig build test` and all 15 checks pass on both backends;
     tools/check-disk.sh's control (entries a block off) now counts 41
     lookups wrong and 39 lost, where step 4 counted 120 wrong: deciding,
     the table drops such an entry as damaged at a read, while the maps'
     entry, at another position, stays: a later lookup of the key is
     lost.
   - **5C. The checkpoint is the table** (built): a checkpoint area is a
     block for the header, then the table's buckets as they are in
     memory (`Superblock.layout`: 15 B an entry the store can hold, where
     a checkpoint entry took 56). The table is a whole number of blocks
     of 16 buckets, and each block's CRC, of the generation and the
     block, sits in its first bucket's spare word (`table.seal`,
     `Table.loadPart`): a block of another checkpoint is refused. The
     header (head, next seq, `head_pos`, the bucket count; 0 for the
     empty one formatting writes) is taken under the lock before the
     first part is copied and written last: the table copied 1 MiB per
     hold of the lock and written without it, the file synced (the
     records before the head with it), the header, synced. At load the blocks are checked and swept at the
     checkpoint's head, in parts on `threads` threads; an entry copied
     after a later write of its key decodes as a lap or more behind and
     goes, and replay files it again. The maps, `Entry`, the write order
     and its walk, `TableCounts` and their hooks are gone; `count` is
     the table's slots in use (`Table.used`, a dead one among them
     until it is cleared); `limit` only moves the write limit and
     sweeps. An update outlives its body in the table until a read finds
     the body written over (a miss). `startOver` now clears the set's
     state in memory too: it rewrites block 0, which erased it on disk,
     and the store, under a new id, was refused by its set. Format
     versions: superblock 4, checkpoint 3; older stores are formatted
     again (strix-agent's ~/restart-bench ones too). Tests: the crash
     twins compare each key's lookup and read, exact (none lost) except
     with checkpoints copied a bucket per hold and operations between
     the holds, where an entry may be lost only to an update a copy
     raced: over four seeds, 5,033 racing operations, 1,335 racing
     updates, 601 entries lost and no hit stale (control,
     `ckpt_head_at_end`, the header's head taken after the copy: all 4
     seeds serve a stale entry); a checkpoint torn between generations 2
     and 4, the other gone, is refused and the store starts over
     (control, `skip_checkpoint_check`: generation 2 loaded); a record
     written during the copy, in a bucket copied after it, and lost to
     the crash: after the load every slot in use is live and the key a
     miss once another record takes its place (control, `no_load_sweep`:
     a dead slot, and the key found at the other record); writer and
     checkpoints on two threads, reopened: every entry as it was or lost
     (at most a tenth; 0 of 170 in 20 runs); an open on 4 threads loads the table byte for
     byte as one does (control: a slot changed is seen); a block of
     buckets checks only in its generation, unchanged (control, unchecked:
     passes); the index allocates nothing a record and takes at most 16 B
     an entry (control: a checkpoint buffer allocated again is counted);
     an update is a miss once its body is written over (control,
     `skip_recheck`: served, and in the crash twins, which replaces
     `keep_orphan_updates`). tools/check-disk.sh drops the table-against-
     maps section and its control (`BURROW_TEST_TABLE_WRONG`) for one
     that damages the newest checkpoint's first block of table (interval
     0: the open's and the stop's checkpoints, a record between them):
     the open takes the older generation and replays to all 40 objects (control:
     both damaged, the store starts over and all 40 come from the
     origin). The open's log line gives its parts as load, replay and
     checkpoint (no index or sort).
6. **The table in a memfd**, passed at handover (built). Each table
   is a memfd (`Table.initBuckets`, `MAP_SHARED`, `MADV_HUGEPAGE`;
   anonymous memory if none can be made), a page for a seal, then the
   buckets. At SIGUSR2 the old burrow passes each store's memfd beside
   its file (`BURROW_HANDOVER_STORES` lines are `FD\tSLOT\tTABLE\tPATH`;
   the fds start at 256, out of the way of the 149 a child can be
   given). Its freeze then seals the table (`Store.passTable`: head,
   next seq, position, write limit, the newest checkpoint's generation
   and position, slots used, the sweep's place, a CRC, a layout version
   for the next build) and swaps in an empty table of its own, instead of
   writing a checkpoint: from then on it never reads or writes the table
   passed, and its finds miss (reads begun go on, behind the successor's
   limits); its checkpoints and records are refused (`TablePassed`). A
   find that misses there goes to the parent, and what it keeps is
   forwarded to the successor as a drop (step 4), which drops its copy:
   requests in flight at the freeze cost a fetch each. The successor maps the memfd (`Table.adopt`: its size must
   be the store's table) and takes the seal if it checks and is for the
   store; it clears the seal (taken once) and goes on from it
   (`Store.goOn`): nothing loaded, replay from the seal's head (nothing,
   after a freeze), no checkpoint and no seq gap, so that a crash before
   its first checkpoint replays from the newest on disk through both
   burrows' records (until the successor's first periodic checkpoint, a
   crash replays from the old burrow's last one: up to about two
   intervals of records). A table without a seal that checks is closed
   untouched, and the checkpoint loaded, as before; so are stores past
   the 64 passed, and `BURROW_TEST_HANDOVER_NO_TABLE` (a test switch)
   passes none. The open's log line ends "table passed". The env line
   changed shape: a burrow built before this step cannot hand over to
   one after it, or back (the successor refuses the line and exits, and
   the old burrow goes on; burrow has no upgrade paths).
   Tests, in `store.zig`: a table passed opens with nothing loaded or
   replayed and no checkpoint written, every entry as the old store had
   it, and a crash before the successor's first checkpoint recovers what
   it wrote (control, `seq_gap_on_pass`: a gap as `recover` leaves, and
   what the successor wrote is lost); the store that passed its table
   finds nothing, refuses checkpoints and records, and its lookups,
   takes, removes and `retain` leave the memfd's bytes as they were
   (control, `keep_passed_table`: found, and changed); a crash after
   keeps the first burrow's entries too; a seal is taken once (control,
   `keep_seal`: a later open takes it again); a table with no seal,
   another store's, one whose seal fails its CRC, or one of another size
   is not taken, and neither the open nor what it writes changes it
   (control, `no_seal_check`: changed, but for the size, checked
   either way). tools/check-handover.sh: objects stored,
   a hand-over, the successor's open line says "table passed" (load 0,
   replay 0, checkpoint 0) and it serves all 8 from disk without the
   origin (control, `BURROW_TEST_HANDOVER_NO_TABLE`: it loads the
   freeze's checkpoint). Its overlap section, which has the old burrow
   asked for 48 keys on connections opened before the hand-over, runs
   twice: tables passed, all 48 right and none from its disk (0 hits,
   48 misses, fetched again); and not passed, as for a store past the 64
   passed, its control: 30 from its frozen store, 18 missed where the
   successor wrote over them, none wrong.
   Measured on this machine (ReleaseFast, a 200 GiB store file formatted
   for 4 KiB objects: 52 million entries, an 800 MB table, empty), SIGUSR2
   to the successor's tier open: 111 and 123 ms with the table passed,
   1668 and 1670 ms without (the freeze's checkpoint, then the
   successor's load, 350 ms, and its checkpoint, 600 ms). A table's size
   is fixed by the format, so a full one costs the same; at a 40 GB table
   (14 TB at 4 KiB) that would be about 80 s without (extrapolated, not
   measured), and no more than the mapping with. Lookups in shared
   memory cost about what they do in anonymous memory, and huge pages,
   which shared memory gets only where `shmem_enabled` allows them,
   save little (docs/benchmarks.md, "Table lookups in shared memory").
7. **Streaming writes and fragments** for large objects, in three:
   - **7A, in the store** (built). Two record kinds (record version 2,
     superblock version 5: stores are formatted again). A `fragment`
     is a piece of an object's body, with no key, metadata or index
     entry (`Store.putFragment`, written at the head as the piece
     arrives, other records between). A `manifest`, written after
     them (`Store.putManifest`), holds the key, the metadata and as its
     body the fragments' list (offset, seq, length and CRC each, 24 B),
     and takes the object's one index entry. Built on `update`: the
     manifest names its first fragment as an update names its body
     (`body_seq`, `body_off`; `body_at` is the object's length), and
     the object lives while that fragment does (the oldest: the others
     with it), a miss after, its entry left to the sweep. A manifest is
     filed only if its first fragment is live, and through the same
     cancel flag as `putUnless`; a passed table refuses fragments too.
     A stream whose next piece would write over its first fragment is
     refused (`TooLarge`) before a byte of it is written. A lookup reads
     the list (its CRC checked) and checks it: every fragment placed
     behind the manifest, in order of seq and position, their lengths
     the object's (`Found.frags`). `BodyReader` reads across them,
     each fragment's header (kind, seq, length, CRC against the list's)
     checked before its body is read and its CRC as its last byte is,
     and `pieceLeft` says how much of the current fragment is left, so
     that a caller can check a piece whole before sending it. Replay
     takes a fragment whole (its CRC) and files nothing; a manifest
     whole, filed if its first fragment is live (one before the
     checkpoint's head included). A stream cut short by a crash has no
     manifest: a miss.
     Tests, in `store.zig`: an object in fragments, other records
     between them and a checkpoint in their middle, reads back whole, a
     fragment at a time, after a clean restart and after a crash
     (control, `replay_skip_manifests`: the one written since the
     checkpoint is gone); one whose first fragments are before the
     checkpoint's head is replayed after a crash (control: gone); a
     damaged fragment fails the read at that piece, the pieces before it
     whole, and the object is dropped (control, `verify_bodies` off: the
     damaged byte is read); a manifest whose list fails its CRC is a
     miss, counted corrupt (control, `skip_header_check`: found); a
     manifest canceled is not filed (replay files it: the tier must
     write a tombstone or a newer record after any write it cancels, as
     it does for an object; an obligation for 7B); an object is
     a miss once its first fragment is written over, its manifest still
     live (control, `manifest_live_by_own_pos`: found, and its read
     fails on the first fragment's header); a stream that would write
     over its own first fragment is refused and the fragment stays
     (control, `no_stream_lap_check`: written over); crash runs with
     objects in fragments (a fragment an operation, others between them,
     crashes armed in fragments and manifests): the crashing store and
     its twin agree after every restart, every hit read back whole
     (seeds 31 to 34: 215 objects written whole, 178 streams cut short),
     control `replay_skip_manifests`: every seed disagrees; and with
     checkpoints raced (seeds 21 to 24), no disagreement, and no entry
     lost but to an update, as in step 5C.
   - **7B, streaming writes** (built). A response too large for memory
     and shared through a window (a storable 200 to a GET, of known
     length, with a strong validator: `Request.shareable`) is written
     to disk as it arrives, if `.disk.max_streamed_bytes` (off by
     default; at most half the store's log) takes its length.
     `DiskTier.beginStream` takes the key's place (as `keep` does,
     under the variant's key for one with Vary, RFC 9111 §4.1); the fill
     feeds the `Stream` every byte as it reads it, copied out into
     pieces (`stream_piece_bytes`, 1 MiB) queued for the writer, each
     a fragment, and its end queues the manifest. A store never delays a
     response: a piece that would take the queue past half its bytes
     cuts the stream short (counted `dropped`), as does the tier
     stopping or freezing, the fill failing, or no client left to read
     it (the fill is given up). A stream cut short writes nothing more,
     files no manifest, and queues a tombstone if it took an older
     object's place; a `keep` or `drop` of the key cancels it as a
     pending write (and writes the tombstone a canceled manifest needs,
     replay filing it). One stream a key: a second fill of the object
     (one started when the first is no longer joinable) does not stream,
     and the first is kept. What a windowed revalidation supersedes is
     dropped before the stream begins, not after (`dropSuperseded`,
     which would cancel it). Until 7C a lookup that found such an object
     was a miss: it is not read whole into memory.
     Not streamed: a response of unknown length (no fill), and one not
     shared through a window (passed on to its one client). Counters:
     `streams`, `streams_written`, `streams_abandoned`,
     `streams_refused`.
     Tests, in `disk_tier.zig`, each with its control: a stream written
     in fragments reads back byte for byte after a restart, and a lookup
     of it misses (control: streams off, none begins); fed short or
     abandoned, no manifest, and the key's older object stays gone after
     a crash (control, `no_tombstones`: it comes back); canceled by a
     newer object or a drop, gone after a crash (control,
     `no_stream_cancel`: the manifest is filed); a second stream of a
     key refused (control, `stream_replaces`: the first is never
     filed); a piece past half the queue cuts it short (control,
     `stream_whole_queue`); a stream under way when the tier freezes
     writes nothing more and the successor finds nothing (control: not
     frozen, found). `tools/check-disk.sh`, both backends: a 3 MiB
     object, over memory's limit, is streamed, counted on disk, and found
     in fragments after a restart (control: `max_streamed_bytes` 0,
     nothing streamed or found); a revalidation that brings a large 200
     streams it (control, `BURROW_TEST_STREAM_DROP_AFTER`: the
     superseded copy dropped after the stream began cancels it); a fill
     that fails mid-body abandons its stream and leaves nothing; a
     response with Vary is kept as a variant (its record and itself),
     found after a restart.
   - **7C, serving large hits** (built). A hit in fragments is not
     read whole or promoted to memory: `DiskTier.find` returns its
     metadata with an `OnDisk` (`CacheObj.on_disk`: the manifest's
     place and the fragments' list, in the object's arena), and the
     handler sends the body from the store (`Content.disk`), each
     fragment a range touches read whole into a buffer (`longestFragment`,
     1 MiB as streamed) and checked (`Store.fragmentReader`: its header,
     and its CRC with `verify_bodies`) before any of it goes out. A
     failure after the head is sent ends the response as incomplete
     (RFC 9112 §8: the connection closed; in h2 the stream is reset,
     RFC 9113 §8.1), the fragments before it sent, the failure counted
     (`read_failures`) and a damaged object dropped; it changes what
     docs/fast-restart.md, step 4, says of disk reads. Range (RFC 9110
     §14, multipart included), HEAD and a conditional need the manifest
     only, and read no fragment they do not send. A 304 from the parent
     (RFC 9111 §4.3.4) answers the request from the same fragments, and
     the freshened object has its manifest written again with the new
     fields over them (`remanifest`, `Store.Stream.ofFrags` into
     `putManifest`: filed only if the first fragment is still live,
     replayed after a crash as any manifest), not a drop. `rewriteIfOld`
     does not hold such a body: it goes when its first fragment is
     written over. Counters: `fragmented_hits` (in `hits`) and
     `fragmented_updates` (in `updates`).
     The first fragment an answer needs (a range's own) is read before
     the head is sent, and before a stale object is validated
     (`Request.readFirst`): if it fails, the hit is a miss, fetched
     whole from the parent as after a small object's failed read.
     What this leaves: a later fragment that fails cuts the response; a
     hit being sent when the writer reaches its first fragment is cut
     there (every fragment's read checks that one, and such hits are not
     written again); and each large hit being sent holds one fragment's
     buffer (1 MiB), a small range included, while there is room under
     `response_body_memory_bytes`, and 64 KiB past it (docs/caching.md).
     Tests, in `disk_tier.zig`, each with its control: a stream read
     back after a restart is a hit read a fragment at a time, byte for
     byte (control: streams off, none begins), not promoted to memory,
     and not written again near eviction (contrast: a small object in
     the same tier is both); freshened and then dropped, gone after a
     crash (the drop's tombstone after the manifest); a damaged fragment fails its
     read, the fragment before it whole, and the object is dropped
     (control, `verify_bodies` off: the damaged byte is read, the
     object stays); a hit freshened by a 304 has its manifest written
     again, replayed after a crash with the new fields over the same
     body (control, `no_remanifest`: dropped, gone after the crash).
     `tools/check-disk.sh`, both backends: a 3 MiB object streamed is
     served from disk after a restart, the origin not asked again, whole,
     a range across the first fragment's end, two ranges (multipart),
     HEAD, If-None-Match (304) and over h2 (control: streams off, the
     origin asked again); a fragment damaged on disk sends the first
     fragment and then cuts the response short, curl's 18 in HTTP/1.1
     and 92 (stream reset) in h2 (control: `verify_bodies` false, each
     sent whole with its one damaged byte); the first fragment needed
     damaged (whole, over h2, for a range, and stale), each is fetched
     again and kept again, and a range past the damage still comes from
     disk (control, `BURROW_TEST_NO_FIRST_READ`: each ends with
     nothing sent); a large object revalidated
     is answered from its fragments and stays on disk, revalidated again
     after a restart and never fetched whole twice (control,
     `BURROW_TEST_NO_REMANIFEST`: dropped, fetched whole again); a Vary
     variant streamed is served from disk after a restart.
   Decided in 7B: the largest object streamed is `.disk.max_streamed_bytes`
   (0, off, by default); a body of unknown length is not streamed; a fill
   given up when its last client leaves gives up its stream. Decided in
   7C: a 304 for an object in fragments writes a new manifest over the
   same fragments (not a drop), and `max_streamed_bytes` stays 0, off,
   by default.

## What `-avg-object` costs

Measured on strix-agent (2026-12-17; burrow 5476a6e, ReleaseFast, one
NVMe drive, `tools/bench-avg-object.sh`). The table is a store's size
divided by `-avg-object` entries at 15.2 B each (21 slots of 12 B in a
256 B bucket, at most 80% full), held in memory and written whole at
every checkpoint. A 14 TB store, a sparse file (the log empty: only the
checkpoints are written), its table empty; medians of three runs:

| `-avg-object` | table | checkpoint | load, warm | load, cold | cold start |
|---|---|---|---|---|---|
| 1M | 0.20 GB | 0.30 s | 0.11 s | 0.13 s | 0.33 s |
| 256K | 0.81 GB | 1.06 s | 0.34 s | 0.55 s | 1.6 s |
| 64K | 3.3 GB | 4.0 s | 1.45 s | 2.0 s | 5.3 s |
| 16K | 13 GB | 9.1 s | 4.0 s | 6.2 s | 14.5 s |
| 4K (16K's × 4, not run) | 52 GB | ~37 s | ~16 s | ~25 s | ~58 s |

Checkpoint is a stop's time, SIGTERM to exit, nearly all of it the
closing checkpoint. Load is the open's own (warm from the page cache,
cold with the store's pages dropped), and cold start burrow's start to
its tier open: the load, then the whole-table checkpoint every open
wrote (2.1 s of 64K's 5.3; since, an open after a clean stop writes
none, and 64K's cold start is 1.4 s: docs/fast-restart.md, step 3). 4K was not run: 52 GB of table and 104 GB
of checkpoint areas did not fit beside what the host had running. The
host was not idle (load 1 to 4; 16K's warm loads ranged from 3.6 to
5.9 s).

Measured again, with 128K (2026-12-18; burrow a142739, the same host,
tool and store size, load 2.5 to 3.7; medians of three runs). An open
after a clean stop no longer ends with a checkpoint, hence the shorter
cold starts:

| `-avg-object` | table | checkpoint | load, warm | load, cold | cold start |
|---|---|---|---|---|---|
| 256K | 0.89 GB | 0.79 s | 0.28 s | 0.32 s | 0.33 s |
| 128K | 1.8 GB | 1.5 s | 0.57 s | 0.66 s | 0.67 s |
| 64K | 3.6 GB | 3.1 s | 1.15 s | 1.35 s | 1.36 s |

- **Full tables load slower, checkpoint the same.** A 128 GB store at
  16K, 6 million objects in it (72% of its entries): load 65 ms
  against 49 ms empty, checkpoint unchanged. The loads above are low
  by about a third for a full store.
- **Too large an `-avg-object` keeps fewer objects.** A store holds at
  most its table's slots, 1.25 × size / `-avg-object` objects, however
  much log is free. 400,000 objects of 4 KiB (8 KiB of log each: a
  record is whole 4 KiB blocks) into 4 GB stores: formatted for 4K, all
  kept (80% of the store); for 64K, 82,000 (16%); for 256K, 20,000
  (4%). Checked with mixed sizes too (4 GiB stores, each written 2.2
  times over, every key or a sample asked for with `only-if-cached`): the
  share of a store that can be served is 1.25 × the objects' mean size
  on disk / `-avg-object`, up to 98-99%. Where that comes to about 1, it is
  4 to 8 points less, buckets filling unevenly. So the mean size on disk
  should be well over `-avg-object` / 1.25. It is the mean of the objects
  stored, not of the responses sent, which counts popular ones often.
- **`objects` in `/_stats` does not say how full a store is.** It counts
  the table's slots in use, those of records already written over among
  them until the sweep clears them, within a lap of the log: it can
  come to more objects than the log has room for.
- **On the target hardware** (12 drives of 14 TB, 512 GB to 1 TB of
  RAM): the tables take 20 GB at 128K, 39 GB at 64K, 156 GB at 16K, about 625 GB at
  4K. And a checkpoint writes the whole table every
  `checkpoint_interval_s` (60 s), changed or not: 4.7 TB a day a drive
  at 64K (0.33 of a 14 TB drive's writes a day), 18.7 TB at 16K (more
  than a drive rated for one write a day).

So 64K stays the default, and writing the table at every checkpoint
whole ("The checkpoint is the table": "a later step if that is not
enough") is not enough at 64K or below: a checkpoint should write only
the blocks that changed, or the interval grow with the table.

Built since: a checkpoint writes only the blocks changed since its area
last had them, and none at all if nothing changed ("The checkpoint is
the table"). An idle store's checkpoints write nothing; a loaded one's
write the share of blocks its writes reached, which at a full store's
write rate is most of the table still: there the interval is what
bounds the cost. The first checkpoint after an open, and the first into the other
area, are still whole.

docs/disk.md, "In memory" and "Checkpoints and recovery", describe the
table.
