# burrow's disk tier (design draft)

A disk cache of burrow's own, written and read in-process. It is a fork of
cyclone's ideas, not of ATS's format: nothing here is meant to be read by
ATS. (burrow's read-only ATS tier, through `../cyclone`, was removed on
2026-12-10.)

Decided 2026-12-09:

- burrow writes it, in-process; no daemon, no shared page.
- A fork for burrow, living in burrow's tree (`src/disk/`); the
  ATS-compatible cyclone is frozen as it is.
- Full keys (no 12-bit tags), burrow's own object metadata (not ATS's
  marshalled alternates), a checkpoint plus the records written since it
  (not ATS's phases, serials and recovery walk), and contiguous bodies (not
  ~1 MB fragments chained by key).

- Tombstones are queued ahead of stores (never dropped), and the request
  that invalidated a key is answered only once its tombstone is written:
  a process crash does not bring back an invalidation a client saw done.
  A power cut can, until the next checkpoint's sync (as it loses any
  record written since).
- Eviction is oldest written first (a ring); a disk hit about to be
  overwritten is written again (`rewrite_window_pct`, step 5).

- Write-through: every object the memory cache keeps is also queued for
  disk. A crash loses only what was still queued (victim writes would
  lose everything only in memory; neither risks corruption).

## What is stored

Exactly what the memory cache stores: an object passed to `MemCache.add`
(through `NamedCache.keep`), with its whole body in memory (at most
`max_object_bytes`). An object memory does not keep whole is not
written, and the key's older copy here is dropped. A response too
large to keep (`windowed`) is not stored in memory, and here only as it
arrives, if `.disk.max_streamed_bytes` takes it (off by default;
docs/index-size.md, step 7B): copied out of the fill a piece at a time,
each piece written as a `fragment` record, then a `manifest`. A hit on
such an object is not read into memory: it is sent from the store a
fragment at a time, each read whole and checked before any of it goes
out (step 7C), and a 304 for it writes its manifest again over the same
fragments. With no room for a body, or for a fragment
(`response_body_memory_bytes`), it is sent in pieces of 64 KiB, the last
once the CRC has matched ([caching.md](caching.md#memory-for-responses-being-sent));
a 304 for a whole object so sent is written as an update. A response not
shared through a window (no strong validator, or a range) is passed on
and not stored. Otherwise a record's length is known before its first
byte is written, and one writer writes one record at a time.

Stores go through a bounded queue (bytes) to one writer task
(`io.concurrent`). When the queue is full the store is dropped and counted:
a store never delays or fails a response. What this tier has for a key is
never older than what memory had: queuing a key, dropping it for a full
queue, or invalidating it takes its entry out of the index at once and
cancels its writes still pending (a flag `Store.putUnless` reads under the
index lock when it files the record), and until the new one is written a
lookup is answered from the queue.

The request fields written with an object are only those its Vary names
(all a later request is matched on), and an empty Authorization if one
was sent (its presence decides whether the response may be stored, RFC
9111 §3.5). Cookies and credentials stay off disk unless Vary names them.

Lookup order: memory, then this tier, then the parents. A hit here is
promoted to memory under the memory cache's admission rules, and only if the
key has not changed since it was read (`DiskTier.promote`, checked under
the tier's lock, which `keep` and `drop` take before they change memory).
With an admission table, an object memory refuses is not written here
either: this tier holds what memory kept. A read error is a miss.

## On disk

One file or block device per store, of fixed size, formatted only by an
explicit command (`burrow -format-disk PATH [SIZE]`; a device's whole
length if SIZE is left out). burrow refuses to format, or to open,
anything it does not recognise: an ATS span (cyclone's span header), a
filesystem signature, or any non-zero byte in the first 1 MiB, unless
told `-force`.

A block device is opened with `O_EXCL`. The kernel then refuses a device
that is mounted or part of a RAID or LVM volume (`DeviceBusy`, never
waited for), and holds the claim against them while burrow has it open.
burrow locks it with `flock`, as it locks a file; both belong to the
open file description. When the exclusive open is refused, the lock
tells the two cases apart: held means a burrow has the store (`InUse`);
free means something else has claimed the device. A lock held after the exclusive open succeeded
is not a burrow's: it is udev's, which holds a shared lock while it
probes a device after any process closes it from writing (a format,
burrow's own close as it stops). That is waited for, up to a second;
without the wait, 7 of 20 formats right after a write were refused as
in use. A device's length comes from `BLKGETSIZE64`. A
store may be smaller than its device; I/O is buffered, as for files.

```
superblock (4 KiB)   magic "BURROWD1", version (5), store id (128 bits,
                     random at format), block size (4096), region
                     offsets, the avg object size the checkpoints were
                     sized for, set id (128 bits), label (the cache
                     name, up to 64 bytes), CRC
checkpoint A, B      the index as of a moment (below), each with a CRC
log                  records, appended at the head, wrapping at the end
```

A record starts on a 4 KiB boundary:

```
header   magic, version (2), kind (object | update | tombstone | pad |
         fragment | manifest | head),
         store id, seq (u64, +1 per record, never reused),
         key length, metadata length, body length,
         body reference (update only: the seq and offset of the record
         whose body it uses, and where that body starts; its body
         length and CRC are the body's), header CRC (CRC-32C of header,
         key and metadata), body CRC
key      the cache key string (burrow's `rule.cacheKey`)
metadata burrow's stored fields: code, origin code, request and response
         times, storable, the request fields (for Vary), the stored
         response fields, the parent's proxy; length-prefixed, versioned
body     contiguous
pad      to 4 KiB
```

An object written in pieces (docs/index-size.md, step 7A) is
`fragment` records, each a piece of its body with no key or metadata,
then a `manifest`: the key, the metadata, and as its body the
fragments' list (offset, seq, length, CRC). Only the manifest has an
index entry; the object lives while its first fragment does.

A sliced object ([slicing.md](slicing.md)) is a `head` record, indexed
as an object, whose body is its shape (complete length, block size, the
representation's id), and its blocks: each a manifest under a key of
its own made from the cache key, the id and the block's index. A
lookup that finds a head gives an object with no body, served from the
blocks.

The label says which cache the store is for (`-format-disk -cache NAME`;
none, the default cache). The config's `.disk.name` may leave it to the
label; if it names a cache, burrow refuses to start on a store labelled
for another, so a disk moved or renamed can't serve the wrong cache. The set id is random at format, or another store's
(`-set`): stores serving one cache from several disks share it, and a set
refuses a store of another (see "Several stores"). Records carry the store id,
not the label or the set id, so either could be rewritten without the
data.

Every record proves itself: the store id rules out an old store's bytes,
the seq the previous lap's, the CRCs a torn write, and the key string a
hash collision. A hit compares the key string anyway (the header is read
to serve the response), so the index holds only a hash.

## In memory

- **Index:** a table of 12-byte entries in 256-byte buckets of 21
  (`src/disk/table.zig`; docs/index-size.md): a key's bucket from the top
  of its hash, a 32-bit tag from the bottom, and the record's block,
  rounded length, lap and the low 16 bits of its seq. Sized when the store
  is formatted, from the superblock's avg object size (as ATS sizes its
  directory), for 4/5 of its slots used: 15 bytes an entry the store can
  hold, mapped and so taking memory only as it fills. A 1 TB store of
  64 KiB objects holds 16 M records, about 240 MB of table. A full bucket
  gives up its oldest entry, a miss. The table is a memfd, which a
  hand-over passes to the successor with the store (docs/index-size.md,
  step 6): it maps it instead of loading a checkpoint.
- **Positions:** a record's position is how far the head had moved since
  the store was formatted when it was written; it only grows, and names
  the record (docs/index-size.md). The write limit `pos_limit` is the
  position below which records may be overwritten: a lap behind the end
  of what the writer is about to write.

## Writing

The writer takes a record off the queue and lays it out in an aligned
buffer. Then, as cyclone-d's writer does (its slice D):

1. Under the index lock: `pos_limit` moves past the records in `[head,
   head + n)`, whose entries are dead from then (a lookup is a miss, and
   the sweep clears them, the whole table once a lap). This is the write
   limit: it is published before the write.
2. Without the lock: the write.
3. Under the lock: the new record enters the index (replacing the key's
   older entry), and the head moves on.

## Reading

A lookup copies the entry under the lock. The first read takes the
header, key and metadata, and checks magic, store id, seq, header CRC and
the key string. Then the whole body is read (it is at most
`max_object_bytes`, and a hit becomes an object in memory anyway), and
after every read the reader checks `pos_limit <= pos` again (an atomic
load, the record's position against the write limit), as cyclone's
`stillValid` does after each read. Its CRC is checked
before anything is sent. A record the writer reached, or that fails a
check, is a miss (and a damaged one is dropped from the index), so a
client never gets other bytes than the object's, after a power cut too.

A CRC that fits shows a write was whole, not that burrow made it: whoever
can write the store can make one. So the values burrow does arithmetic
with are bounded as well, and one no store has is damage, never an
overflow (which would end burrow):

- a checkpoint's generation, next seq and head position, an open mark's
  next seq and serial, and a set state's generation and serial are at most
  2^62; one past it is not taken, as if its CRC had failed;
- an index entry that leads outside the log is dead;
- a record's lengths and offsets, and a sliced object's length, are at most
  2^56 (as a parent's, [connections.md](connections.md)); a response's
  status is one that can be sent, and its times within 2^40 seconds of
  1970. One that is not is a miss.

That keeps burrow running, not its content right: a store someone else can
write can hold any response they like. burrow makes its stores readable
and writable by their owner alone. `tools/check-damage.sh` damages a
store in each of these ways.

`verify_bodies = false` skips the body's CRC (it was about two thirds of
the CPU a 256 KiB disk hit spends outside the kernel). The header, key,
metadata and the write-limit check stay, so a lapped or torn record is
still a miss; what gets through is damage inside a body whose header
checks, including the power-cut case below.

## Updates and invalidations

- **A 304 that freshens a stored object** writes an `update` record: the
  key, the new metadata, and a reference to the record holding the body.
  It is valid while that record is live: the entry is the update's, and
  a read of it finds the body's place in its header and checks the
  body's position against the write limit, a miss once the writer has
  reached it. The body is not rewritten. An update of an update refers to
  the same body. The writer checks the reference is still live and the
  body's length and CRC are the freshened object's; otherwise it writes
  the object whole. Replay files an update only over the body the key's
  entry has at that point (from the checkpoint or a replayed record): a
  checkpoint taken between the freshen, which takes the key's entry,
  and the update's write knows nothing of the body's record, and an
  update filed over it would outlive its body. The key is then a miss
  after the crash.
- **An invalidation** (an unsafe request's target, a superseded or
  no-longer-storable object, a store dropped for a full queue) drops the
  index entry at once and queues a `tombstone` record when the store
  could bring the key back: it had an entry, or a write of the key was
  canceled (which may already be on disk). Tombstones are queued
  whatever the queue holds (a block each), in a queue of their own the
  writer empties first, and not after shutdown began, whose checkpoint
  records the key gone. Replay applies them. `NamedCache.drop` takes the
  key out of memory, then waits for its tombstone to be written
  (`awaitTombstone`), so the response to the request that dropped it (a
  POST's, say) goes out only after: behind at most the one write in
  progress. Only a store dropped for a full queue does not wait: its
  tombstone keeps the key's older object from coming back, which, should
  it be lost, is served subject to freshness and revalidation like any
  stored response. Written is not synced: records are synced at each
  checkpoint (`checkpoint_interval_s`), so a power cut before it can
  lose a tombstone, as it can any record.

## Checkpoints and recovery

A checkpoint is the index's table as it is in memory (docs/index-size.md,
step 5C), after a block holding its header: the head, the next seq and
the head's position when the copy began, a generation, and the header's
CRC. Each block of buckets (16) carries the generation of the
checkpoint that wrote it (its second and third buckets' spare words) and
a CRC of the block, kept in its first bucket's spare word. Formatting
writes an empty one (generation 1, no buckets) in A. Each one after goes
to the area the newest is not in, so a torn checkpoint leaves the one
before it. A checkpoint writes only the blocks changed since its area
last had them (docs/index-size.md, "The checkpoint is the table"), so an
area's blocks are of its header's generation or older: a block newer
than its header is of a checkpoint torn over it, and the area is
refused. Under writes it is still most of the table: about 1 −
e^(−n/B) of its B blocks after n writes over the two intervals since the
area's last (docs/benchmarks.md, "Checkpoints under a fill"). The
order: the table's changed blocks copied 1 MiB at a time
under the lock and written without it, at most 64 KiB a call (on
io_uring the writer's records wait for each), the file synced
(the records before the head with it: they are on disk before a
checkpoint is), then the header, synced (the order cyclone-d's periodic
sync uses). The writer runs meanwhile: an entry copied after its key was
written again decodes as dead at the checkpoint's head (its lap is
ahead), and replay files it again; an entry a later write took out of a
part copied before is in the checkpoint, and replay takes it out again;
an update whose earlier entry was gone from a part copied late is not
filed by replay, a miss. A checkpoint the writer forces still holds the
writer for the whole copy (stores queue meanwhile); lookups wait at most
one part. It is written every
`checkpoint_interval` seconds (60 by default; step 3), at shutdown, and
by the writer before its head would reach the last whole checkpoint's
head a lap on: replay starts there, so what was written there must still
be.

On start: the newest checkpoint whose header, store id and blocks
check, its table read whole and swept at its head (an entry of a record
written after the head, dead there, is cleared before the head passes
it again), then the records after its head. The header keeps the write
limit too, where it was past a lap behind the head (`limit_ahead`):
the records a torn write may have reached, dropped at a recovery, stay
dead at the opens after it until the head passes them. Without it an
open after a clean stop took them for live again; a record's header
check caught most, but an object in fragments was served from a first
fragment written over, and cut short at its CRC. A record is taken only if its magic, store id and
CRCs check (the body's too, which replay reads) and its seq is the next
one; it applies as the writer applied it, evicting what it overwrote.
A header's lengths are not trusted before its CRC is checked: key and
metadata together are at most 1 MiB (`max_prefix`; the writer refuses
more), the body is read only for the record replay expects next.
Replay stops at the first record that is not taken, which is where the
log ends (a record of the previous lap, zeros on the first), or at a
torn write. A torn record whose header checks has its length dropped from
the index; one whose header does not, its first block. Records past it
may still be on disk (a power cut keeps writes out of order), so their
seqs are never used again: recovery moves the next seq on by a lap's
worth of records (a record is at least a block) and makes that durable
before anything else is written: with a checkpoint, or, when nothing was
replayed, with a mark (`format.OpenMark`, two slots in block 0) that
amends the checkpoint loaded: the next seq and the write limit to replay
from it with (docs/fast-restart.md, step 3). Without that, a record written later in
the lost record's place could be followed, at the next replay, by one
kept from before, which would pass for the next.

With neither checkpoint usable (outside damage: a torn checkpoint always
leaves the other), the store starts over, empty, under a new store id, so
nothing in its log passes for its own again. That replaces the scan of
every record header the draft had: this is a cache.

What this does not catch: after a power cut, a write lost at the stop
point may have left later blocks of itself on disk, over the bodies of
records past the stop that are still indexed. Their headers check, so
they are dropped only when a read reaches the end of the body and its
CRC: a response already started is cut short after some wrong bytes.
Reading the whole body and checking it before sending (bodies are at most
`max_object_bytes`, and a hit is promoted to memory anyway) closes that;
step 3 decides. With `verify_bodies` off it stays open: such a body is
served.

## Eviction

Oldest written first (the log is a ring), as in ATS. That is not least
recently used: an object read often is overwritten as soon as one read
once. A hit read from the store whose body's record lies within
`rewrite_window_pct` (default 25) of the log ahead of the writer is
queued to be written again: a new record, filed as a store of the key
would be, while the entry it was read from serves until then. It costs a
write per such hit, and is skipped when the queue is half full, so it
never makes room by dropping new objects.

An object hot enough to stay in memory is never read from the store, so
hits in memory ask too (`DiskTier.renew`): one whose record is in the
window is written again the same way. Such a hit costs two loads and a
comparison, with no lock or hash: the object carries the position its
record is due at (`CacheObj.in_store`). Rewrites from memory are at most
half of what is written, so that a store small beside memory does not
write its hot objects over and over with nothing new to store. Before
this, 200 objects of 20 KB asked for all along while a 256 MB store was
written 2.5 times over were all missing from it after a restart; now all
200 are there, written three times each. An object that memory kept
but the store never took (dropped for a full queue) is still not written
later.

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

## Several stores

Decided 2026-12-12: one cache can be kept on several stores (files or
devices, each formatted on its own), and stores can be added and
removed between runs.

- **Placement.** Each key goes to one store, by consistent hashing:
  weighted rendezvous (highest random weight). Each store scores the key
  `w / -ln(u)`, `u` a uniform hash of the key and the store's id in
  (0, 1), `w` the size of its log; the highest score has it. A store's
  score depends on nothing but the key and itself, so adding a store
  moves to it only the keys it wins, removing one moves only its keys,
  and each gets keys in proportion to its size. (A ring of points was
  tried first: its points per store were scaled to the set's total size,
  so adding a store moved keys between the others too, and points scaled
  to absolute size would run to hundreds of thousands a store.) A key is
  placed by its tag, the low 32 bits of its `KeyHash` (SHA-256), which
  the store's index table keeps (docs/index-size.md, step 5B): who owns
  an entry can be told from the table alone. Keys that move are misses until fetched again; the copies left
  behind are dropped (below).
- **Configuration.** `.disk.paths` lists the stores (`.disk.path` stays
  for one). Every store must have the same set id (`-format-disk -set`)
  and label: one of another set or cache refuses startup, as it would
  otherwise be emptied. Changes take effect on restart; a reload reports
  them pending.
- **A store that won't open** (missing, unreadable, damaged) is left out,
  logged, and its keys go to the others. If none opens, burrow refuses
  to start.
- **Stale copies.** When a key's store changes, its old copy stays in
  the old store; if the change is undone later (a store removed comes
  back, or one added is taken away), that copy would be served again,
  even if the key was invalidated or replaced meanwhile in the store
  that held it then. So the set has a *generation*, +1 at each change of
  members, kept in a state file (`.disk.state`, required with
  `.disk.paths`) and in every store, and at start:
  - if the members are the state file's and every store is at its
    generation, nothing changes;
  - otherwise the generation goes up by one. A store at the state
    file's generation and members (it ran in the set's last run) keeps
    only the entries it owns under the new members; any other (it missed
    a run, while its keys were served by others, or is new) is emptied. Each
    is checkpointed, then its new generation written; then the state
    file; only then is anything served.

  So at any generation a store holds only keys it owns under that
  generation's members, and everything written for those keys went to
  it: the copies it keeps are the newest.
  - **Why a file, not only the stores.** The stores that know of the
    newest generation may all be missing: run A and B, then A alone (B
    down), then B alone (A down). B, at the newest generation of the
    stores opened, would keep entries A invalidated in between. (The
    model test found this before the file existed.) The file belongs
    on a disk that is not one of the stores'.
  - **Crashes.** A crash after some stores took the new generation, but
    before the state file did, leaves them past the file's generation:
    the next start empties them. A generation alone is not enough to
    keep a store: a crashed change can leave a store at a generation a
    later change of other members reaches too (A alone crashes at G+1;
    B alone commits G+1 and invalidates a key A holds), so a store must
    match the file's members as well. Any later change with the same
    members opened that store, and so went past its generation. (Keeping
    stores one past the file's generation was tried, and a directed test
    showed two crashed changes in a row bring stale copies back.) A
    crash before a store's checkpoint leaves it at the old generation
    with its old index, which the next start filters or empties again.
    The file is replaced by a rename and its directory synced; a rename
    lost to a power cut leaves the file a generation behind, and the
    stores past it are emptied.
  - **A lost state file** (with stores that ran in a set) empties every
    store once: none can tell what it missed. A file that doesn't parse,
    or is for another set, refuses startup.
  - **Stores from before sets** (generation 0, no state file yet) keep
    their entries only if one alone has any.
- **Where a store's generation lives.** In the superblock's block, past
  the superblock (which its CRC covers, and which is never rewritten):
  two 512-byte slots, at 2048 and 3072, each with its own counter and
  CRC, written in turn; the valid one with the higher counter wins, so a
  write torn by a crash loses only the change it was making. A store
  formatted before has both slots zero: generation 0.
- **One store** (`.disk.path`) needs no state file; given one, it uses it
  as a set does. A store that has run in a set of several refuses to
  start without the set's state file: the others may have run without
  it.
- **Each store keeps its own** writer, queue (`queue_bytes` each),
  checkpoints and recovery. Tombstones go to the key's store, and a
  request waits for that store's.
- **Stats.** `caches[].disk` is the sum over the stores; `disk_stores`
  has each store's own, with its path and id.

## Several disk tiers

A burrow may have several disk tiers (`.disks`), each a set of stores of
its own behind a cache of its own: say, NVMe stores behind the default
cache and a RAM disk behind cache `live`. Remap rules choose the cache,
and so the tier, with `cache_name`. Nothing is shared between tiers:
each has its own queue, writer and checkpoints, its own set id and state
file, and its own memory in front (`file_mem_bytes` for a named cache;
the default cache keeps `cache_size_bytes`). A key is kept by the tier
of the cache its rule names; a rule moved to another cache finds its
objects there missing, and the other tier's copies age out.

`.disk` is shorthand for one entry. Refused at start, before any store is
opened: `.disk` and `.disks` together; two tiers with the same `.name`;
a store or a state file named by two tiers. Two tiers whose stores' labels name the same
cache are refused as the second opens; the first is stopped
(checkpointed) first. Paths are compared as written: the same store
under two spellings is caught by its lock instead (the second open is
refused as in use).

Checked by `tools/check-disk-tiers.sh`: each
rule's objects are written to its own tier's store and none to the
other's, and all come back from disk after a restart. Control: with both
rules on one cache, its store takes them all and the other none. The
refusals above are checked too.

## Steps

1. ~~Format, superblock, record encoding, index, writer and reader~~
   done, in `src/disk/` (`format.zig`, `meta.zig`, `store.zig`); no burrow
   integration yet.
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
2. ~~Checkpoints and recovery, with the crash faults~~ done, in
   `store.zig` (`checkpoint`, `recover`, `replay`); the crash faults are
   hooks (`Hooks.crash`): a torn record header (its first 40 bytes), a
   torn body (header, key, metadata and half the body), a checkpoint
   copied but not written, half a checkpoint written, and a record filed
   but never written (a lost write). Unit tests:
   - a store that crashes and a twin that never does are given the same
     stores (1200 steps, four seeds, at least ten crashes each), with
     checkpoints, clean restarts, crashes between operations and crashes
     armed at random at each fault point. After every restart the two
     have the same head and the same records for the same keys (less
     those dropped where replay stopped at a torn record; a clean restart
     drops nothing new), and every entry kept reads back whole as the
     key's newest body;
   - with nothing else checkpointing and crashes a lap or more apart
     (two seeds, 2000 steps), the writer's own checkpoints keep the two
     agreeing: at least ten forced, and replays longer than half a lap;
   - a lost write followed by a kept one, then the lost record's place
     written again by a newer store of the key and a second crash: the
     newer store is what is read, not the kept one;
   - with neither checkpoint usable, the store starts over, empty, under
     a new id, and opens again from the checkpoint it wrote.

   Negative controls, each failing the twin comparison: without the CRCs
   on replay, a torn record is taken; without the seq check, replay runs
   on into the previous lap; without the checkpoint's checks, a torn one
   is loaded; without the checkpoint before the head passes the last
   one's, replay finds its start overwritten; without the seq gap, the
   kept record comes back over the newer store. Mutations run by hand,
   each alone, failing the twin test: replay not evicting what a record
   overwrote; nothing dropped where replay stops at a torn record; every
   checkpoint written to the same slot; no forced checkpoint (the
   forced-checkpoint test).

   Not covered by these tests: the syncs. A crash here is a process
   dying, so what was written stays in the page cache; a power cut, which
   the syncs are for, is not simulated.
3. ~~burrow integration~~ done: the `disk` field in burrow.zon,
   `burrow -format-disk`, `src/disk_tier.zig` (the queue, the writer and
   checkpoint tasks, lookups read whole), `NamedCache.keep`, `drop` and
   `lookup` in the handler (memory, then disk; a
   disk hit is promoted to memory if admitted), the `disk_*` results and
   each cache's `disk` stats. The store is locked against a second
   process, refuses anything but a regular file or a block device, and
   must be as long as it was formatted.
   Tests:
   - in `store.zig`: a put canceled during its write is never filed
     (control: without the flag, filing undoes the drop); a second open
     or format of a store in use is refused, and a short file or a
     device; a reader and the writer on two threads (4000 stores into a
     2 MiB store), every whole read a body that was stored for its key
     (control: without the check after reading and the CRCs, the writer's
     bytes are read);
   - in `disk_tier.zig`: objects kept are written and read back after a
     restart, with only the Vary-named request fields; a store dropped
     for a full queue leaves no older version to be read (control:
     keeping the old entry serves it); a newer store is answered from the
     queue, and a drop is a miss at once; the request fields written
     match and decide storability as all of them did; a hit read before
     a drop or a newer store is not promoted into memory after it
     (control: promoted anyway, the older version is back in memory);
   - `tools/check-disk.sh`, end to end with a test origin
     (`tools/disk-origin.py`): 40 objects through burrow, burrow killed
     with SIGKILL and restarted, all 40 from disk byte for byte without
     the origin; a POST invalidates one; again after a clean stop; a
     stale object read from disk after a restart is revalidated with a
     304, and its freshened copy (written again) read back after another;
     formatting a store again, or one in use, is refused. Control: on an
     empty store all 40 come from the origin.

   Block devices (2026-12-13), checked on two loop devices on strix-agent
   (8 GiB each, `--direct-io=on`, over NVMe):
   - in `store.zig`, run with `BURROW_TEST_DEVICE`: format the whole
     device; a size past its end refused; a device claimed by another
     exclusive open refused as `DeviceBusy` (control: without `O_EXCL`,
     burrow formats over it); a second open and a format refused as
     `InUse` while burrow has it; objects back after a reopen, from the
     checkpoint and replayed;
   - `tools/check-disk.sh` with `BURROW_TEST_DEVICE`, and
     `tools/check-disk-set.sh` with `BURROW_TEST_DEVICES` (two stores on
     the devices, reached through symlinks): all pass.
4. Updates and tombstones. Done: `Store.putUpdate` (with `refOf`, which
   finds the body an entry has) and `Store.putTombstone`; replay files
   updates as the writer does (only while their body's record is live)
   and applies tombstones; `DiskTier.freshen` (from the handler's
   `storeFreshened`) and tombstones queued by `drop` and by a store
   dropped for a full queue.
   Tests:
   - in `store.zig`: the crash test now mixes updates (12 in 100 steps)
     and tombstones (8 in 100) into its stores, and its twin checks each
     key's status code as well as its body (100 seeds were run once);
     an update serves new metadata over the old body, takes one block,
     and goes when the body's record is evicted (control: kept, the
     entry outlives its body); an update replayed over a body no
     checkpoint knows (a checkpoint between the freshen and the write)
     is not filed (control: filed anyway, it outlives its body); a tombstone keeps a key gone after a crash
     (control: replay passing over tombstones brings it back). Controls
     in the crash test: without tombstones on replay, or keeping orphaned
     updates, the twin disagrees. An index entry claiming an update over
     an object's record is refused.
   - in `disk_tier.zig`: a drop lasts through a crash (no checkpoint
     after it), and a drop of a key never stored writes nothing (control:
     no tombstone, the object is served again); a drop is not answered
     until its tombstone is written, even with the writer held mid-write
     and objects queued, so a crash that loses the queue keeps it
     (control: tombstones queued last and not waited for, the drop is
     answered and the object comes back); a freshened object is
     written as an update of one block and read back after a crash, and
     one whose body is not the stored one is written whole (control:
     without the body check, the old body is served under the new
     fields).
   - `tools/check-disk.sh`: a POST's invalidation outlasts a SIGKILL
     with no checkpoint after it; the freshened stale object is written
     as an update. Control (by mutation: tombstones counted, not
     written): the invalidated object comes back from disk after the
     SIGKILL.
   The two-thread test's control now tries up to 20 runs (was 5): 24
   runs under load never read a wrong body, but its control needs a
   second or third run now and then to catch the writer's bytes.
   The crash test's twin needed two allowances, both the store being
   right: a write that crashed after wrapping leaves its pad, which
   replay keeps; and a head at the log's end is its start.
5. Rewriting hits about to be overwritten. Done: `DiskTier.find` checks a
   hit read from the store with `Store.nearEviction` (the body's record,
   which for an update is the older one, within the window ahead of the
   head) and queues the object again under `mutex`, without taking the
   entry, unless the key has a pending write or the queue is half full.
   The hit is then returned as a queue hit, so `promote` takes it. A
   freshen that cancels a pending write (a rewrite, or any store) is now
   written whole, not as an update: the canceled record may be on disk,
   replay would file it, and an update over the entry before it would be
   refused, bringing back the old fields after a crash.
   Tests, in `disk_tier.zig`:
   - a hit in the oldest quarter is written again and still served after
     the writer passes its old record (control: window 0, it is gone);
   - the hit that queued a rewrite is promoted to memory (control:
     returned as a store hit, `promote` refuses it);
   - a freshen while the rewrite's record is written but not filed
     serves the new fields after a crash (control: written as an update
     over the old entry, replay refuses it and the old fields come back);
     a drop at the same point stays dropped after a crash (control: no
     tombstone, the rewrite's record brings it back).
   Objects hot in memory, never read from the store, were left out at
   first; `renew` has them written again too (see Eviction). Tests, in
   `disk_tier.zig`: one served from memory is written again and outlasts
   its record, freshened by a 304 or not (control: no hit asks, it is
   gone), but not with nothing else written (control: not limited, it
   is), nor once dropped; in `tools/check-disk.sh`, two outlast a restart,
   one a variant (control: window 0, both gone).
6. The checkpoint pause. A checkpoint held the lock lookups take for its
   whole copy of the index (a fresh allocation, then the index walked);
   it now walks the write order a chunk at a time and keeps aside what
   leaves the index ahead of the walk (`Store.checkpoint`, `noteOld`,
   with every index change through `setEntry` and `removeEntry`). With
   no sort and no allocation per checkpoint, checkpoints are faster
   too. Measured on the store (ReleaseFast, entries planted in the index,
   a second thread looking keys up through a checkpoint; the earlier
   18 ms and 280 ms came from a standalone copy of the old loop):

   | entries | longest lookup wait, before | after | checkpoint, before | after |
   |---|---|---|---|---|
   | 100 K | 1.9 ms | 0.10 ms | 76 ms | 4 ms |
   | 1 M | 22 ms | 0.26 ms | 1221 ms | 70 ms |
   | 4 M | 88 ms | 0.27 ms | 6642 ms | 295 ms |

   The stats report `checkpoint_longest_hold_us`. (Since
   docs/index-size.md, step 5C, a checkpoint copies the table instead,
   1 MiB per hold of the lock: no walk, no notes.)
   Tests, in `store.zig`:
   - the crash test with checkpoints walking three records at a time and
     random stores, updates and tombstones between chunks (an update
     half the time, for keys the walk has not reached), then a crash:
     the twins agree (four seeds, 45 to 81 such updates each). Control:
     without the entries kept aside, every seed disagrees, at its first
     or second such update (the key is left out, and replay refuses its
     update);
   - a writer thread (stores, updates, tombstones) and a thread
     checkpointing over and over: reopened without a last checkpoint,
     the index is the same.
