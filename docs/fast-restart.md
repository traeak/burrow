# Fast restart (steps 1 to 4 built, with one gap; 5 and 6 not built)

A restart should refuse no connections and lose no disk hits, whether it
is planned (a new binary, or a config key a reload cannot change) or a
crash. This page covers what a restart costs today, what to change, and
in which order.

Restarts are started in two ways, and both are kept: by systemd, and by
hand or a deploy script.

## What a restart costs today (main, 16d5b05)

**One store, its open timed alone** (strix-agent, NVMe ext4, a 64 GiB
store file of 16 million objects, ReleaseFast; a temporary
timing subcommand, not kept):

| | Time |
| --- | --- |
| Open after a clean stop, right after the fill (writeback still running) | 6.7 s |
| Open after a clean stop, quiet disk | 4.1 s |
| ... of which: load the checkpoint (780 MB, CRC, checks) | 1.25 s |
| ... build the index and the write order | 1.25 s |
| ... sort | 0.05 s |
| ... the checkpoint every open writes at its end | 1.5 s |
| ... replay after a crash, quiet disk: 500,000 records of 512 B | 1.5 s (3 µs a record) |
| ... 100,000 records of 16 KiB | 0.5 s (5 µs a record) |

The replays read records the fill had just written, from the page cache.
A replay after a host crash reads them from the device. That is not
measured; 500,000 records of 16 KiB is 8 GB, about 3 s at this NVMe's
sequential rate. The page cache was never dropped (no root on
strix-agent), so "cold" opens are not measured either. A first replay
right after the fill, with writeback still running, took 18.6 µs a
record: a busy disk triples it.

On this machine (tmpfs), 765,000 objects opened in 107 ms, and SIGTERM
to exit (the stop's checkpoint) took 245 ms. Both grow with the
entries.

**Under load, across a restart** (strix-agent, tools/bench-restart.sh:
a 1 GiB memory cache, a 16 GiB store holding 306,000 objects, 400,000
keys of 16 KiB in a Zipf distribution with s=0.9, about 13,000
requests a second):

- the old process exited 434 ms after SIGTERM, and the new one answered
  84 ms after it started. **781 requests failed** in that half second:
  every connection was refused while the port was closed;
- memory hits fell from 70% to 31% of requests in the first second
  back, and recovered within about 10 s. The disk took the difference:
  disk hits rose from 26% to 64%, and **origin fetches did not rise**.

So, measured:

1. **The closed port is the main cost.** `Server.drain` stops listening
   before anything else, then waits up to `shutdown_timeout_ms` (60 s)
   for requests in progress. Every new connection is refused through
   the drain, the stop, the exec and the store's open. With a store of
   16 million objects, the open alone is 4 to 7 s: at 13,000 requests a
   second that is 50,000 to 90,000 failures. A slow download in
   progress adds up to 60 s.
2. **The store's open is the second cost**, and the only one that grows
   with the store. It decides how long the port stays closed (today),
   or how long the disk is missing (once burrow serves without it,
   step 2).
3. **A crash adds the replay**, 3 to 5 µs a record from the page cache.
   Assuming 8,000 writes a second (not measured) and the default 60 s
   checkpoint interval, that is up to 480,000 records: 1.5 to 2.5 s,
   more from the device after a host crash, or with the disk busy.
4. **The empty memory cache costs little** here. With a warm page cache
   the disk refills it in about 10 s, without the origin. A memory cache
   much larger than the page cache would take longer. Measure that
   before building anything for it.

## The plan

Steps 1 to 3 help both kinds of restart; 4 and 5 are for planned
restarts; 6 is for crashes.

### Step 1: the port never closes

- **Under systemd: socket activation.** systemd opens the listening
  sockets (`burrow.socket`) and passes them to burrow (`LISTEN_FDS`).
  They stay open while burrow is down, crashed or restarting: a
  connection waits in the listen backlog instead of being refused. This
  is the one measure that keeps the port open across a crash. burrow
  takes the sockets it is given in place of `listen.exclusive` for
  `.port`, `.https_port` and `.management_port`, matched by address.
- **For planned restarts, by hand or under systemd: SIGUSR2.** The
  running burrow starts its successor itself (src/handover.zig): the
  binary at the path it was started by (`argv[0]` made absolute, links
  not followed, so a binary or a `current` link replaced since is the
  one run), with its arguments and environment, its listening sockets
  passed as systemd passes them (`LISTEN_FDS`), and a channel (a socket
  pair, `BURROW_HANDOVER_FD`). Over the channel:
  1. the successor, set up but not accepting, says `ready`;
  2. from then on the old burrow sends it every invalidation it makes
     and answers the request only once the successor has dropped the
     key too, then says `go`;
  3. the successor accepts and says `serving`; the old burrow tells
     systemd the successor is the main process now (`MAINPID=`), stops
     accepting (cancelling its accept, never `shutdown()` on the shared
     socket) and drains; meanwhile it freezes its stores and says
     `stores`, and the successor's tiers open them (step 4).

  A successor that cannot start, or does not get to `serving` within
  30 s, is killed, and the old burrow goes on: it has frozen nothing
  yet. The successor starts with no file but those passed: the
  listening sockets, the channel, and the stores (step 4).
  "By hand" is `kill -USR2 PID`; there is no `-take-over` option.
- **Under systemd:** `Type=notify` (burrow sends `READY=1` as it
  serves), `ExecReload=/bin/kill -USR2 $MAINPID` for a planned restart,
  after one that runs `burrow -check` and fails the reload if it does
  (SIGHUP stays the config reload), `burrow.socket` for the ports
  (conf/systemd). `NotifyAccess=all`: a burrow that takes over again from
  a successor that died is not the main process when it says so. Checked
  against a stand-in for systemd's notify socket
  (tools/check-handover.sh), and against systemd 257 in a virtual machine
  (tools/vm-systemd.sh).

### Step 2: serve before the disk is open

**A trade, for you to choose.** With step 1 alone, connections wait in
the listen backlog (4,096; the host's somaxconn is 4,096 too) while
the stores open, 4 s or more at 16 million entries. Each waits that
long, and past 4,096 pending connections the kernel drops SYNs, which
clients retry after 1 s, then 3 s. The alternative:

burrow accepts as soon as the config and rules are loaded. Each disk
tier opens in the background and answers "miss" until it has (and
takes no keeps). Requests are served from memory and the parents
meanwhile, as they would be without a disk tier. That is what the
parents pay: after a crash memory is empty, so every request goes to
them for the open's seconds. After a planned restart, step 4 makes
this window nearly empty.

Two things must not be lost while a tier opens:

- a drop (an invalidation, RFC 9111 §4.4): the open would bring the
  object back. Drops are kept in a list and applied as the tier
  finishes opening, before its first find;
- a refetch: an object fetched again from a parent meanwhile is newer
  than the store's copy. Its key goes in the same list, so the store's
  copy is dropped.

The list is bounded (1 million keys). Past that the tier opens
empty (each store emptied and checkpointed before its first find), as
when the set's state file is lost, rather than serving what it may have
missed.

Built (src/disk_slot.zig, `openTier` in src/main.zig):

- What can be checked without the stores' locks (each store's cache
  and set, the state file's set) is checked before burrow serves, so a
  successor whose stores would be refused fails while the old burrow
  still serves. A store that fails later, as it opens, is fatal, as at
  any start: that happens after the old burrow stopped accepting.
- A store another process holds (a burrow handing over that could not
  pass it, step 4) is waited for, not left out: leaving it out would
  move its keys to the others and empty it when it came back.
- Each key noted is also written to a file, before the request that
  changed it is answered: the state file's name and `.noted`, or
  without a state file the store's. A burrow that crashes (or is killed,
  -9) while a tier opens leaves it there. The next start notes those keys
  from it, and drops them as the tier opens. The file goes once
  each key has its tombstone (or the tier is emptied), so there is none
  while a tier serves. Each record has a CRC. One torn at the end is cut
  off before the next is written. A file of another set's is ignored.
  The cost, on strix-agent: 64,000 misses of 1 KiB, each a new key, on 32
  connections while the tier waited: 271,000 a second with the file,
  274,000 without (means of 5 runs each). Written through the Io (a trip
  through the ring with the slot's mutex held) it was 106,000.
- Stopped while a tier waits with keys noted, burrow waits for it to
  open and drop them before it ends; a second stop gives up, and leaves
  them to the next start, in the file.
- A hand-over (SIGUSR2) while a tier is still opening is refused: the
  successor would not get the noted keys. Send it again once open.
- A burrow that has handed over gives up a tier still opening, so it
  never takes a store from under its successor.
- **Not covered:** the next start may serve the stores' older copies of
  keys changed while a tier opened, if
  - the host goes down, not only burrow: the file is written, not
    synced (tombstones are not either);
  - the store is a block device and `.state` is not set: there is nowhere
    to put the file. burrow says so as it starts; set `.state`;
  - the file cannot be written (said once in the log; no request fails);
  - they changed after the open failed or was given up, while burrow
    finished its last requests;
  - the config's `.state` changed with the hand-over, and the old burrow
    takes over again (step 4): it looks beside its own.

### Step 3: a faster open

**Built: a set's stores open at once, off the serving threads.** Each
store opens on a thread of its own, with std's threaded Io (any thread
may call it), and the set's opener waits in 2 ms sleeps. On io_uring the
open had run on the ring thread its fiber started on (a fiber's
children stay on its thread), and its seconds of reading, checking and
indexing held up every connection served there: step 2's background
open was not in the background there. Measured on strix-agent
(ReleaseFast, `tools/latency-probe.py`: 64 kept-alive connections
asking for `/_stats` through the open):

| | Before | After |
| --- | --- | --- |
| 4 stores, 6 million objects: the set's open | 1.5-1.6 s | 0.57-0.59 s |
| ... the slowest request meanwhile, io_uring | 244-297 ms | 31-34 ms |
| 1 store, 15.3 million objects, io_uring: the open | 5.3 s | 4.0 s |
| ... the slowest request meanwhile | 1,593 ms | 18 ms |

On threads (`BURROW_IO=threaded`) the slowest request was 13-15 ms
before, 33-38 ms after (four opens now take the CPU at once), and 18 ms
through the single store's open. Four stores open 2.6 times faster, not
4: they share the memory bandwidth and the page cache. They also hold
their checkpoints in memory at once: an open reads one whole (780 MB at
16 million entries) and decodes its entries, so the peak is now the sum
over the set's stores, where it was the largest one's. Not capped. The open now logs its parts
(`opened in ms: load, index, sort, replay, checkpoint`): at 15.3
million entries 1.2 s, 1.2 s, 0.06 s, 0, 1.4 s.

**Built: the checkpoint loaded once, and decoded and indexed on several
threads.** The load was both checkpoint slots read, checked and decoded
whole (about 0.56 s each: read 0.24 s, CRC 0.03 s, decode and checks
0.2 s), then the newer kept. Now the slots' headers are read first and
only the newer is loaded; the older only if the newer does not check (a
torn one), which the crash tests in `store.zig` exercise. Its entries
are decoded and checked in parts on several threads (each part reads
the entry before its first again, for the order check). The index is
64 maps by the key hash's top bits (`Index`); the open counts and
places the entries in parts, then fills each map on one thread, in the
entries' order, as one thread would (a test opens one store both ways
and compares the index and the write order). The threads are plain
ones, CPU work only, with no Io: half the CPUs (`std.Thread.getCpuCount`),
shared out among the set's stores, at most 16 a store
(`disk_tier.Options.open_threads`). On strix-agent (32 CPUs: 16 threads
for the one store, 4 each for the set's four; ReleaseFast; the same
probe, two runs each), against the build before:

| | Before | After |
| --- | --- | --- |
| 1 store, 15.3 million objects: load | 1.11-1.13 s | 0.31-0.41 s |
| ... index | 1.13-1.15 s | 0.17 s |
| ... the open | 3.74-3.84 s | 2.05-2.16 s |
| ... the slowest request meanwhile (both backends) | 16-17 ms | 13-22 ms |
| 4 stores, 6 million objects: the set's open | 0.50-0.55 s | 0.35-0.39 s |
| ... the slowest request meanwhile (both backends) | 30-38 ms | 30-43 ms |

The set gains less: its stores have 4 threads each, and four opens at
once share the memory bandwidth (as the parallel open found). The read of the
checkpoint (0.24 s, from the page cache) stays on the open's thread.
At 15.3 million entries the checkpoint at the end of the open is now
1.4 s of 2.1.

The same under load, across a SIGTERM restart, with a variant of
`tools/bench-restart.sh` (kept on strix-agent as
~/restart-bench/bench-restart-big.sh, not here): four origins, a 32 GiB
store file formatted for 4 KiB objects, filled through burrow with 6
million objects of 512 B (h2load, as `tools/fill-set.sh` does); then
`restart-load.py` with a Zipf 0.9 spread over the same keys, 30 s, a
stop and a start, 60 s. One run each on strix-agent, with its GPU model
running, so only the larger differences count:

| 6 million objects | Before | After |
| --- | --- | --- |
| exit (with the closing checkpoint) | 1931 ms | 1772 ms |
| the new burrow answering | 14 ms | 19 ms |
| open: load | 503 ms | 186 ms |
| ... index | 369 ms | 74 ms |
| ... checkpoint | 530 ms | 546 ms |
| the disk open | 1531 ms | 909 ms |
| disk hits, each second from the first answered | 0, 730, 1331 | 0, 298, 1062 |
| connections refused across the restart | 2954 | 2795 |
| from 10 s on, 51 s: disk hits / misses | 36.6k / 208k | 34.3k / 210k |

The disk opens 0.6 s sooner, and the checkpoint at the end of the open
is now most of what is left; counted by the second, the disk hits after
the restart do not show the difference. The refused connections are
the gap while the old burrow exits (1.8-1.9 s either way): it closes
its listeners first, so a connect meets a reset from the kernel until
the new one listens, and the load's 16 threads try again every 10 ms
(about 1,400 a second). A planned restart that passes the listeners
(step 1) is what closes that gap. Past the first seconds the two
behave alike.

The fill ran at about 800 objects a second (about 2 hours, about 40 ms
a miss on each of its 32 connections), and the load before the restart
at about 500 requests a second (again about 40 ms a miss); after the
restart the same store and origins took near 10 thousand a second, in
both builds. The memory cache's key map was why: a
`std.StringHashMapUnmanaged`, which leaves a tombstone where a key is
removed and clears them only in a rehash it never does on its own. A
full cache evicts one key for each it adds, so the map's free slots ran
out, and a lookup of a missing key (every miss) walked the whole map,
about a million slots for this 512 MiB cache, under the cache's lock.
The new burrow began with a fresh map. In a benchmark of that pattern
(750 thousand keys kept), a miss's lookup went from 52 ns to 344 us
over 4.2 million adds, and stayed at 78 ns with a rehash every 100
thousand. Through burrow itself (memory only, a 128 MiB cache, new
keys from 32 clients asking 40 thousand a second in all, four rounds of
500 thousand): before, 39.8, 4.6, 0.97 and 1.1 thousand a second; with
the fix, 39.8 thousand in each. The cache now uses an array hash map, which leaves no
tombstones; the store's index, the same kind of map, rehashes a map in
place once its tombstones could crowd it (`Index.fetchRemove`), as a
full store's log, wrapping, drops one entry for each it writes. That
rehash, at a 16 million entry store's map size (250 thousand entries in
524 thousand slots), takes about 4.5-4.9 ms under the store's lock,
once in about 209 thousand removes from that map (about 13 million
writes across the store). The index's slowdown is shown on its maps
only: no store here has wrapped long enough to show it. A unit test for
each runs the churn: the cache's fails with the old map, the index's
with the rehash switched off. The disk tier's map of queued writes
(`Pending`) had the same map and now the array one: there a lookup of a
key not queued could walk as many slots as the deepest queue left
(its unit test, with the old map, took about 1600 times as long).

Most requests miss even with every key filled: the origin gives its
objects an hour (`max-age=3600`) and the fill took two, so most were
stale by the time the load asked.

**Built: no checkpoint at the end of an open with nothing to replay**
(after a clean stop). That checkpoint was not only a copy of what had
just been loaded: before it, the open moves `next_seq` past every seq a
torn tail could hold (records a power cut wrote out of order after the
one replay stopped at), and the checkpoint made that durable. Writing
the new `next_seq` alone would not do: a replay from the old checkpoint
would stop at the jump, and lose what was written after the open. So the
open writes a **mark** (`format.OpenMark`, 512 bytes in block 0, synced,
in two slots written in turn): an amendment to the checkpoint it loaded,
by generation, with the next seq and the write limit (records a torn
write reached stay dead). A replay from that checkpoint starts with
both, and so follows what was written since the open. The table is
written by the first periodic checkpoint after something changes. With
records replayed (after a crash), the open still writes a checkpoint: the
next crash would replay them again.

Measured on strix-agent (ReleaseFast, `tools/bench-avg-object.sh`: a
14 TB store, a sparse file, its table all but empty, its pages dropped
first; the two builds in turn):

| `-avg-object` (table) | | Before | After |
| --- | --- | --- | --- |
| 64K (3.3 GB), medians of 3 | start to the tier open | 4.4 s | 1.4 s |
| | ... its end: the checkpoint, or the mark | 3.0 s | 1 ms |

The whole-table write is moved, not gone: each area is still written
whole once after an open, so the first two checkpoints under load are
whole, where it was the open's and the first.

Checked in `store.zig`: crash runs that crash in opens too (the mark
torn, the checkpoint half written), compared with a twin after every
open; what is stored and invalidated after a mark outlasts a crash
(control: the mark not read, the one is lost and the other back);
records a torn write reached stay dead (control: the mark without the
limit); the marked checkpoint damaged, no seq is used again. And in
`tools/check-disk.sh`, with a SIGKILL and the first control.

**Not built: replay with reads ahead.** It was to be built only if a
replay from the device measured slow. Measured on strix-agent (one
store, killed, its pages dropped, two runs each):

| Records | From the page cache | From the drive |
| --- | --- | --- |
| 200,000 of 4 KiB (1.6 GB of log) | 0.61 s | 0.97-1.0 s |
| 13,556 of 64 KiB (0.9 GB) | 0.10-0.12 s | 0.42 s |

That is 1.6 to 2.2 GB/s, the kernel reading ahead on its own, where the
drive reads 3.4 GB/s at best: reads of our own could halve it at most. A
replay covers one checkpoint interval of writes (60 s by default), so a
store writing 400 MB/s has 24 GB to replay, 11 to 15 s from the drive. A
shorter `checkpoint_interval_s` cuts that for less.

### Step 4: a planned restart passes the stores (built)

Built (src/handover.zig, `freeze` in src/disk_tier.zig and
src/disk_set.zig, `openFile` and the limits in src/disk/store.zig):

- At SIGUSR2 the old burrow passes its stores' files to the successor
  as it starts it (inherited, as the listening sockets are; up to 64,
  the rest opened by path once it ends), with a page of memory both
  map (a memfd): one slot a store, the successor's write limit for it.
  A file passed keeps its lock and, for a device, its exclusive open:
  both belong to the open file description, which both now hold.
- The freeze comes **after** the successor says `serving`, not before
  it starts: until then the hand-over can fail back with nothing to undo.
  A set once frozen is never written again: taking over, the old burrow
  opens the stores anew (below). The freeze runs beside the drain: what is queued is written,
  a checkpoint, then nothing (no periodic checkpoint, none at exit).
  Since docs/index-size.md, step 6, the table is passed instead of the
  checkpoint (its memfd passed with the store, sealed at the freeze):
  the successor maps it and loads nothing, and the old burrow's finds
  miss from the freeze on (reads begun go on, as below).
  Then it says `stores`, and the successor's tiers open them (until
  then they serve from memory and the parents, as in step 2).
- The successor publishes each store's write limit (`pos_limit`: the
  position below which records may be overwritten; positions are the
  store's, so both burrows count them alike, docs/index-size.md step 3)
  in the page before it writes over a record, as the writer moves it
  before writing within one burrow. The old burrow's `stillValid` checks
  its own limit and the successor's: a read the successor reaches is a
  miss (a find) or `Overwritten` (a body being read), never the
  successor's bytes. A successor that starts a store over (no checkpoint
  checks) publishes "everything", as its positions start again.
- A disk hit is read whole and checked before it is sent, so what the
  old burrow sends from its stores is never cut midway by this: a read
  overwritten is a miss, fetched from the parent. Not a hit in fragments
  (docs/index-size.md, step 7C): it is sent a fragment at a time, and a
  fragment the successor overwrites (`Overwritten`) cuts the response
  short after the fragments before it, as a damaged one does; only the
  first one the answer needs, read before the head, is a miss.
- From `ready` on, what the old burrow stores (a keep, or the drop of
  an object no longer storable) is sent to the successor as a drop, as
  its invalidations are (step 1): after the freeze it no longer reaches
  the stores, and the successor would serve their older copy. The
  successor drops it and fetches the key again.
- A burrow refuses SIGUSR2 while the one that handed over to it still
  drains (its channel open): that one reads the stores behind this
  one's limits, in a page a further successor would not write.
- Test switches, read from the environment (and so passed on to
  successors): `BURROW_TEST_HANDOVER_NO_FORWARD` (nothing forwarded),
  `BURROW_TEST_HANDOVER_NO_STORES` (no store passed: the successor
  waits for them by path, as when there are more than 64) and
  `BURROW_TEST_FREEZE_DELAY_MS` (the freeze delayed);
  `BURROW_TEST_NO_TAKE_OVER` and `BURROW_TEST_TAKE_OVER_KEEP_MEMORY`
  (the controls of taking over again).
- **Taking over again.** If the successor dies (the channel ends, and it
  had not said `stopping`, as it does when told to stop) while the old
  burrow still drains or freezes, the old one accepts again:
  - Its listening sockets stayed open, so connections made meanwhile
    wait in the backlog, and are answered. Those on the successor are
    lost with it. Connections from before still close after their
    request.
  - It empties its memory caches: the successor does not say what it
    invalidated or fetched anew, and they could serve the older copy
    (RFC 9111 §4.4).
  - It makes sure the successor is dead, finishes the freeze, and opens
    the stores anew from its own descriptors, by checkpoint and replay
    as after a crash (the table passed may have been half changed). The
    frozen sets stay for the reads already begun, behind the write
    limits, and are freed when burrow ends. Until a tier is open it
    serves without it, noting keys as at a start (step 2): with them
    what the successor had noted (its file), and what it did not confirm.
  - A store that fails to open now ends no burrow, as it would at a
    start: the tier stays off, changes are noted, the log says so.
  - It keeps its own config, not the successor's.
  - It refuses SIGUSR2 until the connections from before have ended.
  - A successor that hangs but does not end is not taken over from.
- Changed from the plan: the successor publishes its write limit, not
  its head. The limit is what readers within one burrow already check
  against, so the old burrow's check is the same one.

Measured on this machine: the successor's tier opened 70 to 85 ms after
it started, with the old burrow still draining; before, it waited for
the old burrow to end (its drain and its closing checkpoint).

The plan, as written before it was built:

The successor (step 1) also takes the stores, so it opens nothing from
cold. As in step 9 of the shared cache (87e074f), the old process
**freezes** them: the writers stop, the queue is written, a checkpoint
is taken, and the files stay open for its draining requests' reads. It
passes them; the successor opens them from the fds (`Store.openFile`,
`DiskSet.openFiles`) and is then the only writer.

Order: freeze, pass the stores, the successor opens them, pass the
listening sockets, the old process stops accepting and drains.

While draining, the old process:

- gets no new requests: each kept-alive connection is closed after its
  current request (h2 gets GOAWAY). Only requests already in progress
  read the disk;
- reads its frozen stores only behind the successor's write head. The
  successor publishes each store's head in a memfd passed back to the
  old process (step 9's limits memfd did this). A read checks it before
  and after, and a body being sent stops (the connection is reset)
  once the head reaches it. A failed CRC is not enough: with
  `verify_bodies` off, bodies are sent as read;
- writes nothing more. A keep from a request draining there is dropped,
  and the successor fetches it again;
- **forwards every invalidation** to the successor on the hand-over
  socket, and answers only once the successor has applied it.
  Otherwise the successor's disk would serve what the old process
  invalidated. Step 9 found this the hardest part. It gets its own
  check: an invalidation through a connection still on the old process,
  then a GET through the successor, must go to the parent.

With step 2 the successor could also simply open the stores itself
after the old one stops. Passing them is the faster path: it skips the
stop's checkpoint and the open's load.

### Step 5 (not built): warm memory from a key list

Not built, by argument and not by a measurement: since step 4 the successor
has the stores within about 0.1 s of starting, so what the old burrow's
memory held is read from disk, not from the origin. It would save the
origin something only for a cache with no disk tier, which has nowhere
to read the keys' objects from. The plan:

The old process sends its memory cache's keys, most recently used
first, up to its byte size. The successor reads them from its stores,
in that order, in the background, at a bounded rate. That isn't a
shared-memory arena: objects hold pointers, references and allocator
memory, and an arena would fix their layout across versions, which is
the opposite of what an upgrade needs. Built only if a large memory
cache's refill (point 4 above) costs the origin.

### Step 6: crash restarts (nothing more to build)

With steps 1 to 3, a crash costs a few seconds without the disk
(served from memory, which is empty, and the parents), then the replay.
To shorten the replay:

- At 3 to 5 µs a record, the replay is a second or two, less than the
  open itself. Steps 1 to 3 come first.
- If it still matters: **checkpoints written as deltas.** (Built
  otherwise, docs/index-size.md, "The checkpoint is the table": the
  table's checkpoint writes only the blocks changed since its area last
  had them, in place, and no deltas to replay. What follows was the
  plan for the old index.) A checkpoint
  writes the whole index (780 MB at 16 million entries), so it cannot
  run every few seconds. A delta records only the entries added and
  removed since the last checkpoint, so it is small and can be written
  every 1 to 5 s. The open loads the full checkpoint, then the deltas,
  and replays only what follows the last one. Records are synced
  before a delta names them, as before a checkpoint. This changes the
  store format (a new format version: an older burrow refuses such a
  store, and a store of the old format is read as today), and adds a
  sync every few seconds, whose cost on the writer needs measuring.

### Shared memory: considered, not proposed

- **For a planned restart**, the old process is alive and can pass
  whatever it has: the stores' fds (step 4) and, if the open is still
  too slow after step 3, the index in a memfd (the shared index of
  b18c4a8 was such a table). The index layout would then have to match
  across versions, so it waits for a measurement.
- **For a crash**, a memfd dies with the process. A named segment
  (`/dev/shm`, or a file mapped shared) survives a crash of the
  process, but not of the host. It would have to be checked against
  the store before use (its checkpoint generation, the head). It would
  save the open's load and index, which steps 2 and 3 shrink. Worth it
  only if process crashes (not host crashes) are common and steps 2
  and 3 are not enough.
- **For the memory cache**, objects hold pointers, references and
  allocator memory: an arena would fix their layout across versions,
  the opposite of what an upgrade needs. Step 5's key list does the
  same job across any versions.

## Rules carried over from step 9

- One writer per store, always. The old process freezes before the
  successor opens.
- If the successor dies before it says `serving`, the old process goes on
  as if nothing happened: it has frozen nothing. After that, while it
  still drains, it takes over again (step 4). **What is left of the
  gap:** the old process ends with its last request, often within
  milliseconds, and a successor that dies after that is any burrow's
  crash, for whatever restarts burrow to handle (systemd's `Restart=`,
  with socket activation to keep the port open). Started by hand with
  neither, nothing serves until burrow is started again. The stores lose
  nothing: the next start replays what both wrote.
- Two processes hold two indexes (about 4.3 GB at 16 million entries)
  and two memory caches while the old one drains, up to
  `shutdown_timeout_ms`. The host needs that headroom, or the old
  process drops its memory cache at hand-over.
- Everything passed carries a version (the hand-over protocol, the key
  list). On a mismatch the successor starts cold.
- The successor refuses stores its config does not name, or names in
  another order. A second successor during a hand-over is refused.

## Checks

Built so far: tools/check-socket-activation.sh (passed sockets across
a kill -9 and a SIGTERM, kept-alive and a connection a request) and
tools/check-handover.sh (a hand-over under load on kept-alive and new
connections, HTTPS, h2 over TLS and cleartext, a kept h2 connection;
connections the old burrow accepted whose first request (and TLS
handshake) comes only as it drains; invalidations forwarded; a failed
successor; the successor's files; a successor stopped while its tier
waits, or killed (-9) there, after a key was fetched again and after one
was invalidated, its stores passed and not; several stores and tiers; the
notifications to systemd; the old burrow's hits from its frozen store
while the successor writes over part of it; a hand-over refused while
the burrow before still drains; a keep on the old burrow after the
freeze; the successor killed (-9) before it says `ready`, before it says
`serving`, once it serves with the stores not yet frozen, and once its
tier is open: the old burrow serves on, or takes over again (the next
request answered, what the successor invalidated not served, the rest
from disk, and it hands over again); and once the old burrow has ended: a
burrow started then has every object from disk), each with its controls
where one can fail, on both backends. Unit tests: a read the successor
laps is cut short (control: without its limit, the successor's bytes
are read); a successor starting a store over makes every record stale;
a frozen tier writes nothing more, its stop included (control: an
unfrozen one does).

From the plan, and where each stands:

- Under load (tools/bench-restart.sh), a restart of each kind (by hand,
  SIGUSR2 under systemd, a crash under systemd socket activation), no
  request failed; control: a stop and start, which fails some. **In
  part:** the hand-over by SIGUSR2 and the control are in
  check-handover.sh, a kill -9 under passed sockets in
  check-socket-activation.sh; under systemd itself, both, in
  tools/vm-systemd.sh (a virtual machine, not part of check-all.sh).
- A take-over: every body the origin's, no disk hit turned into an origin
  fetch. **In part:** bodies from the stores are checked while both
  burrows have them; from the freeze on the old burrow's finds miss (step
  4), so its last requests may go to the origin.
- An invalidation through the old process while it drains, then a GET
  through the successor: the GET goes to the origin. **Built.** An
  invalidation while a tier is still opening (step 2), and a key fetched
  again then: **built**, a kill -9 before the tier opens included
  (control: without the file of noted keys, the older copy is served).
- The successor killed (-9) at each stage: the old process keeps serving.
  **Built,** as long as the old process has not ended; after that, the
  gap above.
- The open's phases, before and after each change. **Built:** the open
  logs them.

## Order

1. Socket activation and the take-over of listening sockets (step 1):
   the most failures, removed for both kinds of restart.
2. Serve before the disk is open (step 2).
3. Open a set's stores in parallel, load on several threads, and write a
   mark, not a checkpoint, after a clean stop (step 3).
4. Pass the stores on a planned restart (step 4).
5. Not built, for the reasons given in each: replay with reads ahead
   (step 3), the key list (step 5), delta checkpoints (step 6; a
   checkpoint writes only the blocks changed instead).

## Measuring

- The single-store open times at the top came from a temporary
  subcommand, not kept. The open now logs its parts (`opened in ms:
  load, replay, checkpoint`, or `mark`; load, index and sort before the
  checkpoint was the table, docs/index-size.md step 5C), and `tools/time-open.sh`
  times it with `tools/latency-probe.py` running through it.
  `tools/fill-set.sh` makes a set of four stores to time.
  strix-agent keeps such a set of 6 million objects
  (~/restart-bench/set4), in an older store format: fill it again first.
- `tools/bench-restart.sh WORKDIR [...]`: the load across a restart,
  with tools/restart-load.py.
- strix-agent keeps the 16 million object store
  (~/restart-bench/st64, 64 GiB), of an older format too.
