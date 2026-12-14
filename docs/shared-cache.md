# A disk cache shared between burrows (design draft)

The disk tier (docs/disk.md) moves out of burrow into a process of its
own, which several burrows use at once. The aim is upgrades nobody
notices: a new burrow starts beside the old one, with the disk cache
already warm. A BPF program moves new connections over a percentage at
a time, the old burrow asks its clients to reconnect, and it stops once
it is idle. A `burrow migrate` subcommand drives all of it, and runs
only while a migration does: before and after one, a single burrow
serves on its own, with no orchestrator and no BPF program.

This lives on the `shared-cache` branch. The in-process tier stays on
main, so the two can be benchmarked against each other before either
is chosen.

A burrow run alone keeps the in-process tier either way: `.disk.path`
(or `.disk.paths`) has it open the stores itself, as today, with no
cache process; only a burrow given a cache process's socket uses one.
Step 2's interface is what keeps both: the in-process set and the
client of a cache process are two implementations of the same calls.

A burrow with several disk tiers (`.disks`, docs/disk.md, "Several disk
tiers") may have each in process or on a cache process; a cache process
serves one tier (`burrow cache -socket PATH` picks it).

It reverses one of docs/disk.md's decisions of 2026-12-09: "burrow
writes it, in-process; no daemon, no shared page". Everything else
there (the record format, the checkpoint and recovery, eviction,
tombstones) carries over unchanged, moved into the cache process.

Decided 2026-12-12:

- Disk access moves to a separate process shared by burrow instances,
  on a branch of its own, to compare against the in-process tier.
- Steering: a BPF program sends a percentage of new connections to
  each instance, changed as a migration goes.
- The burrows have to know when to start telling clients to close and
  reconnect, so those clients are steered to the other instance.
- A separate program owns the BPF program and runs the migration, as a
  subcommand of the burrow binary: `burrow migrate` for now, names to be
  fixed as it is built.
- It has to know when the old instance is idle, so it can stop it
  gracefully.
- Upgrading the cache process itself must not lose the disk tier.
- Several instances may run in production, not only during an upgrade:
  keeping customers apart that way may be explored later, but is not
  built here.
- If a cache process dies, the instance still alive gets all new
  connections.
- The migration subcommand takes its commands through a management
  port, not as one-shot command lines.
- Instances do not share a management port.
- The front door (`burrow migrate`'s management port) owns config
  writes: it writes the files once, then has every instance reload.
- Management as proposed below: one TCP management port on `burrow
  migrate`, which dispatches to a Unix socket per instance.
- `burrow migrate` may run only during a migration, not all the time.
  What follows from that is in "Outside a migration" below (proposed).

## The pieces

- **The cache process** (`burrow cache`, say) owns the stores: their
  index, the writer, checkpoints, recovery, eviction and tombstones,
  all of `src/disk/` and the writing half of `src/disk_tier.zig`. It
  outlives any one burrow.
- **burrows** keep their memory cache and do everything else. In place
  of a `DiskTier` they hold a client of the cache process, with the
  same operations: `keep`, `freshen`, `drop` and `awaitTombstone`,
  `find` and `promote`, `stats`.
- **`burrow migrate`** loads the BPF program, moves the percentage,
  tells the old burrow to drain, watches for it to be idle, and has it
  stopped. It can also move the percentage back. It runs for the
  migration only, and takes its commands on a management port (below)
  meanwhile.
- **The service manager** (systemd units such as `burrow@blue` and
  `burrow-cache`, or whatever runs burrow today) starts and supervises
  the burrows and the cache process, and restarts a cache process that
  dies. `burrow migrate` asks it to start the new instance and stop the
  old one; it does not start them itself, since a process it started
  would be left without a supervisor when it exits.

An *instance* is a burrow and the cache process it uses. Two run side
by side during an upgrade; nothing assumes there are only two.

## Outside a migration

Most of the time there is one instance and no `burrow migrate`. Then:

- The burrow holds the TCP management port, as today, and writes its
  own config files back, as today. It has its Unix socket as well.
- Its listeners are in a reuseport group of one, with no BPF program
  attached: the kernel sends every new connection to the only socket,
  as for any listener.
- If its cache process dies, it serves from its parents (its memory
  cache emptied: "What a stop costs") until the service manager has
  restarted the cache process, then reconnects. Taking the stores itself
  meanwhile is designed, not built ("A burrow taking its stores back").
- Nothing about a migration is kept running: `burrow migrate` starts
  from the instances' sockets and the pinned BPF map (below) each time.

## Management ports

Instances must not share a management port, and the operator should
not have to know which port each one got. Agreed 2026-12-12:

- **During a migration, `burrow migrate` holds the one TCP management
  port** (9900 by default, on 127.0.0.1, as today). It is the front door
  for people and automation: its own commands (add an instance, move
  the percentage, retire, roll back, list instances), and each
  instance's endpoints passed through under `/instances/NAME/...`
  (`GET /instances/blue/stats`, `PATCH /instances/blue/config`). When
  it starts, it asks the serving burrow (on its Unix socket) to let go
  of the TCP port and takes it; at the end it hands the port to the
  burrow left serving. If that hand-over proves fussy, the fallback is
  for the port to stay with a serving burrow throughout, and `burrow
  migrate` to take commands on a socket of its own.
- **Each instance listens on a Unix socket of its own**, named by the
  instance: `/run/burrow/NAME/manage.sock`, say. The same HTTP API as
  today, so nothing in the endpoints changes. No port to allocate, two
  instances can't collide, and the socket's file permissions decide who
  may use it (better than today's TCP port, which anything on the
  machine can reach). The cache process does the same for its own
  stats and commands.
- **An instance's name** comes from its command line (`-instance blue`),
  which its service unit sets. It appears in the socket's path, the
  stats, and the access log.
- **Liveness without polling:** `burrow migrate` opens a pidfd for each
  instance's processes (`pidfd_open`, the pid from the instance's
  socket) and learns at once when one dies (and the instance's socket
  stops answering).
- **Remote management** goes to `burrow migrate`'s port, through a remap
  rule as today. A rule pointing at an instance's port would reach
  whichever instance BPF picked for the connection.
- **A burrow run alone**, with no `burrow migrate` (which is most of
  the time), keeps today's TCP management port, so nothing changes for
  one that is not part of a migration.

### How the front door dispatches

`burrow migrate` builds the table of instances when it starts, from
the sockets under `/run/burrow/` (each answers with its name, pid,
version and state) and the pinned BPF map (each one's share), and adds
an instance the service manager starts for it: name, pid and pidfd,
binary version, management socket, state (serving, retiring, idle),
and share of new connections. The table is the truth while it runs,
and the pidfds keep it so when a process dies.

A request for an instance, `PATCH /instances/blue/config` say:

1. The path splits into the instance (`/instances/blue`) and the
   endpoint on it (`/config`).
2. The name is looked up in the table: an unknown name is a 404, a
   dead instance a 503 that says so.
3. The request goes to `/run/burrow/blue/manage.sock` with the same
   method, the endpoint's path, the headers that matter
   (`Content-Type`) and the body.
4. The instance's answer comes back as it is: status, headers, body.

The requests are small JSON, so each is buffered whole over a fresh
connection: no streaming, no pool. burrow has the HTTP server (the
management port's) and an HTTP client (its parents'); what is new is
the client connecting to a Unix socket, the table, and the split.

What the front door answers itself:

| Method and path | What |
| --- | --- |
| `GET /instances` | the table |
| `POST /instances` | add an instance: have the service manager start it (by name), wait for its socket, put its listeners in the BPF map at 0% |
| `PUT /steering` | each instance's share of new connections, `{"blue": 90, "green": 10}`, set in the BPF map |
| `POST /instances/NAME/retire` | `POST /retire` to that instance, then watch it for idle |
| `POST /rollback` | the shares back, retiring cleared |
| `GET /config`, `PUT /config`, `PATCH /config`, and the `/remap` endpoints | as today's management port, for every instance at once (below) |

For a look at one instance alone, its socket answers directly:
`curl --unix-socket /run/burrow/green/manage.sock http://localhost/stats`.

Client traffic is not dispatched here: the BPF program picks a listener
for each new connection in the kernel. The front door only sets the
shares.

Considered: instances connecting out to `burrow migrate` and holding
the connection, rather than listening. Registration and liveness come
free, and it works for instances `burrow migrate` did not start; but
no one can reach one instance on its own when something is wrong. The
pidfd already gives liveness, so instances listen.

### Config writes

Today a change through the management port is written back to the
config file or remap rules file it changes, and that burrow reloads.
Instances started from the same files share them, so a change through
one would rewrite the other's files without reloading it: the other
would take the change at some later reload, unasked.

So during a migration the front door owns config writes (outside one,
the single burrow writes its own, as today):

- `PUT` and `PATCH` of `/config` and `/remap` (and the `/remap/rules/`
  endpoints) go to the front door, which checks the change as today,
  writes the file once, then sends `POST /reload` to every instance.
  Its answer lists each instance's result, and the keys only a restart
  takes (`restart_required`, as today).
- While a migration runs, an instance's own socket refuses config
  writes (409, saying to use the front door): `burrow migrate` turns
  that on when it starts and off when it ends. Reads still work, so
  each instance's `GET /config/effective` shows what it runs.
- If an instance fails to reload (it refuses the new file), it keeps
  the config it had, as a SIGHUP's failed reload does now. The answer
  says which instance, and why. The file is already written, so the
  other instances run the new config, and the operator fixes it or puts
  the old one back.
- During an upgrade, two versions read the same files, so a new version
  must accept the file the old one ran with. It must do so anyway, to
  start from an existing config.
- `burrow migrate` is the only writer, so two changes never race on a
  file. It applies them one at a time, as the management port does
  today.

## The data path (open)

How bodies move between a burrow and the cache process is the choice
that decides most of the performance, so it is what the branch
measures. Two ways, the plainer first:

1. **Through the socket.** A burrow sends a whole object to store, and
   receives a whole object on a hit, over a Unix socket. The cache
   process reads and writes the disk itself, as the tier does now. It
   is simple, and the cache process stays the only one touching the
   files. The cost is a copy each way on top of today's read, and the
   cache process's CPU becomes a shared bottleneck (today each burrow
   checks the body CRC on its own threads; 2/3 of a 256 KiB disk hit's
   user CPU).
2. **burrows read and write the files themselves.** The cache process
   passes each store's descriptor once (SCM_RIGHTS) and answers
   lookups with an offset, a length and a seq. The burrow `pread`s the
   record and checks it as today, then checks the seq is still live
   against a counter on a page shared with the cache process (today's
   `oldest_live`). To store, a burrow asks for space, writes the
   record there, then commits it. That keeps today's copies and CPU in
   the burrows, but puts the record format and the eviction race in
   every burrow that maps the page.

Proposed: step 3 builds the first, and the second only if the first
costs too much (step 5 measures it).

## Two memory caches over one store

Today's tier keeps "what the store has for a key is never older than
what memory had" within one process. With two burrows running at once,
each has its own memory cache in front of the same store:

- A store through one burrow replaces the key in the shared store. The
  other burrow may still hold the older object in memory, and serve it
  while it is fresh. That is what two caches in front of one origin do
  anyway, so it breaks nothing RFC 9111 promises.
- An invalidation is a choice. RFC 9111 §4.4 has a cache invalidate
  the target URI after an unsafe request's non-error response, but only
  in "the caches it travels through", and says this "does not guarantee
  that all appropriate responses are invalidated globally". Two burrows
  are two caches, so the RFC does not require the other burrow to drop
  its copy. But a client steered between instances mid-migration could
  POST through one and then GET the old object through the other.
  Proposed: the cache process, which knows every connected burrow,
  passes each tombstone on to all of them, and `awaitTombstone` waits
  until every burrow has dropped the key as well as for the
  tombstone's write.
- That wait needs a bound, or one slow or hung burrow (a retiring one,
  say) stalls the other's answers to unsafe requests. Proposed: a
  burrow that has not confirmed a drop within a timeout (100 ms, say)
  is disconnected by the cache process. A burrow whose connection to
  the cache process ends empties its memory cache before it serves
  from it again: it can no longer know what was invalidated.
- Each burrow's own `drop` already waits for the tombstone's write
  before answering. That stays.

## When a cache process dies

During a migration, the instance still alive gets all new
connections. `burrow migrate` sees the death (pidfd), sets the percentage to send every new
connection to the instances whose cache process lives, and retires the
burrow that lost its cache. That burrow's open connections close after
their next response, as in a migration.

Until it is retired, a burrow whose cache process has gone answers from
its memory cache and parents, without a disk tier: it must not fail
requests because its disk went away. After a restart, a cache process
recovers its store from the checkpoint and the records after it, as the
tier does today.

Outside a migration there is only one instance, so there is nowhere to
move connections: its burrow serves without the disk tier until the
service manager has restarted the cache process ("Outside a
migration").

### What a stop costs (measured 2026-12-13)

What a burrow does when its cache process goes away, as built:

- Nothing it serves fails. A find waiting on the cache process is a
  miss as the connection ends (or after `request_timeout_ms`, 2 s, if
  the process is stalled, not gone), so the request goes to the parent;
  a drop waiting returns. While it is down, every disk hit is a miss.
- Each connection (4 by default) tries again 100 ms after it ended,
  then doubling, up to every 5 s, until one answers.
- A keep, freshen or drop not confirmed, or asked for while down,
  leaves its key in the connection's dirty list, sent as drops before
  anything else once it is back. Past `dirty_max` (65,536 keys) the
  disk tier is off until burrow restarts.
- **The memory cache is emptied** as each connection ends and again as
  each comes back (`Peer.lost`, `src/cache_client.zig`): another burrow's
  drop may have been missed meanwhile. So after a stop, memory hits are
  gone too, not only disk hits, until memory fills again from the
  parents.

What the cache process takes, measured with `tools/bench-cache-stop.sh`
on this machine (a 4 GiB file store on tmpfs, 100,000 objects of 16 KiB,
one burrow through the cache process; a disk will be slower; not yet
measured on strix-agent):

| | |
| --- | --- |
| SIGTERM, the queue empty, to exit | 133 ms: the checkpoint written at stop |
| SIGTERM with 56 MiB queued | 502 ms: the queue written first, then the checkpoint |
| start after a clean stop, to serving | 132 ms: the store opened, the checkpoint read |
| start after `kill -9`, 100,000 records since the checkpoint | 5.0 s: each record replayed (about 20,000 a second, 320 MB/s of records; not profiled) |
| the burrow's first disk hit, after a restart within a second | 137 ms after the cache process serves |
| the same, down 5 s (a `kill -9` and its replay) | 1.3 s after: the backoff had reached 1.6 s |
| the same, down 10 s | 5.0 s after: the backoff at its 5 s cap |

So a planned restart (SIGTERM, then start) costs the disk tier for well
under a second plus up to the burrow's backoff (5 s at most), and the
memory cache in every case. A crash costs the replay of what was written
since the last checkpoint: `checkpoint_interval_s` (60 s by default)
bounds it, at this fill rate (about 5,000 objects a second) some 300,000
records, some 15 s here. Requests are not delayed by any of this beyond
going to the parent: during the outage a request costs a parent fetch
(about 1 ms from a local origin in the bench) in place of a disk read.

Ways to cut it, none built:

- **The backoff:** the cache process could say it is back (a burrow
  watching the socket's directory with inotify, say) so a burrow does
  not wait up to 5 s.
- **The memory cache:** a burrow alone on its cache process has no other
  burrow whose drops it could miss. The cache process could say, at
  reconnect, whether any other burrow wrote to the store while this one
  was away (or whether it restarted, with nothing written while down),
  and memory kept when not.
- **Replay:** a shorter `checkpoint_interval_s`, or a replay that checks
  only each record's header (the bodies' CRCs are checked as they are
  read anyway, `verify_bodies`), if profiling shows the CRCs are the
  cost.

### What a round trip costs (measured 2026-12-14)

Since step 6 only small frames cross the socket for a disk hit: a
`locate` and its answer; the burrow reads the record from the store
itself. `tools/bench-cache-rtt.sh` measures what that round trip costs.
strix-agent, the branch at 7f6a7ca, ReleaseFast, the stores on ext4
(NVMe, the records in the page cache), 3 rounds, medians (the rounds
agree to a few percent, but for the first round of misses, slower while
the box warmed up). Not on tmpfs: see the end of this section.

**Part A, the round trip alone** (`burrow cache-rtt`: the burrow's own
client, no memory cache in front, the cache process on 4 CPUs and the
client on 4 others). A miss is the round trip and nothing else; a hit
adds the record's read and check in the client. 1 KiB objects (16 KiB
differ only in the hit's read: p50 10.3 µs one at a time):

| finds in flight | miss p50 / p99 | misses/s | hit p50 / p99 | hits/s | client CPU, switches per miss | per hit | cache process per find |
|---|---|---|---|---|---|---|---|
| 1 | 6.0 / 8.3 µs | 169k | 9.2 / 11.8 µs | 111k | 4.7 µs, 2.5 | 7.8 µs, 2.5 | 1.9 to 2.1 µs, 1.0 |
| 8 | 8.8 / 15.3 µs | 876k | 15.0 / 23.0 µs | 519k | 3.6 µs, 0.5 | 6.9 µs, 0.4 | 1.8 to 1.9 µs, 0.6 to 0.7 |
| 64 | 32.8 / 63.5 µs | 1.84M | 80.0 / 110.5 µs | 782k | 2.2 µs, 0.01 | 5.1 µs, 0.00 | 1.2 to 1.3 µs, 0.2 to 0.3 |

**Part B, in a burrow** (tools/bench-two-burrows.sh with `OBJ`, `COUNT`
20000 and `MODES="local1 cp1"`: every request a disk hit, 32
connections, the burrow on 4 CPUs, the cache process on 4 of its own):

| | in-process | through the cache process |
|---|---|---|
| 1 KiB: req/s, p50, p99 | 413.6k, 47 µs, 413 µs | 302.5k, 62 µs, 394 µs |
| 1 KiB: CPU per request | 6.5 µs | 9.1 µs, and 0.5 µs in the cache process |
| 16 KiB: req/s, p50, p99 | 328.0k, 85 µs, 285 µs | 281.5k, 126 µs, 245 µs |
| 16 KiB: CPU per request | 8.8 µs | 10.2 µs, and 0.5 µs in the cache process |

What it says:

- Through the cache process a burrow serves 73% of the in-process tier's
  1 KiB disk hits and 86% of its 16 KiB ones: 2.6 and 1.4 µs of the
  burrow's CPU a request more, the cache process's own share 0.5 µs
  (busy, its frames come in batches). Its p99 is lower at both sizes.
- The round trip's time is not the wire: the cache process spends about
  2 µs a locate, the client about 5 µs one at a time, most of it waking
  fibers (2.5 context switches a find). With many in flight the
  client's cost falls to 2.2 µs and the switches to almost none: the
  connections' readers and writers batch already.
- The burrow's profile (perf, user space only) changes little between
  the two: the body's CRC is about a third of its user CPU either way.
  What moves to the cache process is the index (`DiskSet.find`, the
  key's SHA-256, `wouldRewrite`, about 0.7 µs a request); what comes in
  is the client's waits (`cache_client` hash map, `Conn.send`, futex
  waits).

So of the ways to a faster path ("The data path", and the shared-index
option discussed 2026-12-14), the one that pays is taking the locate off
the socket: an index the cache process publishes in shared memory, read
by the burrows under a seqlock, would remove the round trip from a hit,
which is what the burrow pays more. More batching on the socket would
gain little: under load it is batched already. Built since: "Status
(the shared index, 2026-12-14)".

**Not on tmpfs.** A first run with the stores in tmpfs had the cache
process ahead at 16 KiB (7% more requests). Profiled, that was tmpfs
and io_uring, not the tier: io_uring handed the reads of tmpfs to its
`iou-wrk` kernel threads (on ext4 it handed off none), and the
in-process tier paid about twice as much for that (3.0 to 3.6 µs of
system CPU a request, 0.85 switches, against 1.8 to 2.0 µs and 0.5).
Why twice is not settled (one guess: the in-process tier reads the
store through one open file from all four ring threads, the client
through one per connection). On tmpfs with std's threads the in-process
tier is ahead (222k against 211k); on ext4 no read is handed off at all
and it is ahead by 16%. Every rate is lower on tmpfs (16 KiB in-process:
223.7k against 328.0k), so tmpfs measures io_uring's hand-off more than
burrow.

### A burrow taking its stores back (design, not built)

Asked 2026-12-13: when the cache process is stopped, can a burrow go
back to writing its stores itself? Today it cannot: it serves without a
disk tier until the cache process is back. It could, and what makes it
safe is already there: a store is opened exclusively (a file with an
exclusive lock; a block device with O_EXCL and the lock udev also takes,
`src/disk/store.zig`), so whoever has the store open is its only writer,
and the kernel says so. A burrow trying to take a store the cache process
still has is refused; a cache process starting while a burrow has them
is refused.

What it would take:

1. **The stores in the burrow's config.** A burrow on a cache process
   may give only `.disk.socket`; it would need the same `.disk` (`path`
   or `paths` and `state`) as the cache process, which is the config
   both are usually started from anyway.
2. **Taking over.** Once its connections have been down for a while
   (longer than a planned restart takes: a few seconds), the burrow
   closes every store file the cache process passed it (the store's
   lock lives as long as any of them is open), and opens the stores
   in-process, as `DiskSet` does at start. If the open is refused, the
   cache process (or another burrow) has them: it goes on waiting. If
   it succeeds, it replays what was written since the last checkpoint
   (the table above: well under a second after a clean stop, seconds
   after a crash), applies its dirty list as drops, and then has its
   disk tier again, with no backoff.
3. **Handing back.** A cache process started while a burrow has the
   stores cannot open them. Something must tell the burrow to write its
   queue, checkpoint, close the stores and connect: a management
   endpoint, say `POST /disk/release` on the instance's socket, called by
   the service manager before it starts the cache process, or by the
   cache process itself (it knows the instance sockets under
   `instance_dir`). The cache process waits for the stores rather than
   fail at once.
4. **One burrow only.** A burrow writing the stores itself sends no
   evicts: another burrow's memory cache would keep what it dropped. So
   take-over only when the burrow is alone: outside a migration. During
   one, the plan stands ("When a cache process dies"): the other
   instance gets the new connections and the burrow that lost its cache
   is retired; neither takes the stores.

The delay a take-over imposes is the store's open and replay (as the
cache process's own start), but none of the backoff, and the memory
cache can be kept (alone, nothing was missed). Against restarting the
cache process, it is worth it outside a migration when the cache process
stays down: a crash loop, a bad binary, a store it refuses. For a
planned restart, the restart itself is shorter.

### A running burrow made shareable (design, not built)

Asked 2026-12-13: can a burrow started alone (its ports exclusive, its
stores in-process) be turned into one a migration can use, without a
restart? Yes, both halves, neither yet built.

**Its ports.** Verified on this kernel (Linux 7.3, as an ordinary user,
with Python probes): a socket bound and listening *without*
SO_REUSEPORT may set it while it listens, and a socket with SO_REUSEPORT
can then join the port. It is a reuseport group like any other: with no
program the kernel hashes new connections over both (17 and 23 of 40);
the classic program attaches through either socket and the running one
is index 0 ("ret 0" sent all 40 to it, "ret 1" all 40 to the joiner); a
socket without SO_REUSEPORT is still kept out; and when the joiner
closes, every new connection goes to the old socket again. Nothing is
closed or bound again, so no connection is refused or reset.

So a running burrow could become an instance:

1. An endpoint on its TCP management port (the only one it has),
   `POST /instance {"name": "blue"}` say, binds its instance socket
   (`INSTANCE_DIR/blue/manage.sock`, as `-instance` does) and sets
   SO_REUSEPORT on its HTTP and HTTPS listeners.
2. It is then an instance as any other: its `listened_ms` is when it
   started, so `burrow migrate` gives it index 0, and a new instance (the
   same user, as reuseport requires) joins after it.
3. Exclusive stays the default, so a port is never shared by accident:
   sharing is a step someone takes. What changes in the code: today
   `listen.exclusive` or `listen.reusePort` and the instance socket are
   chosen once at start (`src/main.zig`); the listeners and the steering
   state would have to be reachable from the management side while it
   runs.

With this, a burrow need not be started with `-instance` to be migrated
later.

**Its stores.** The reverse of "A burrow taking its stores back", with
the same pieces (let go of the stores, open them, switch the disk tier),
so one mechanism serves both ways:

1. `POST /disk/share` on the running burrow: it writes its queue, writes
   a checkpoint, closes its stores (`DiskTier.stop` does all three), and
   puts a cache process's client in the tier's place, connecting (and
   trying again, as the client does today) to the `.disk.socket` the
   request or the config names.
2. The service manager starts `burrow cache`, which opens the stores now
   the burrow has let them go (~130 ms after a clean stop, "What a stop
   costs"). So the order does not matter, a cache process should wait
   for a store's lock rather than fail at once.
3. The burrow connects and has its disk tier again.

The cost: about 0.3 s of disk misses (the stop, the open, the connect),
plus the client's backoff if the burrow lets go well before the cache
process is up. Its memory cache can stay: it was the stores' only writer,
so there was no other burrow's drop to miss. Keeps and drops during the
gap go on the dirty list, sent as drops once connected, as when a
connection is down today. The harder part is in burrow: `.disk` is
restart-only, so the handler's disk tier would have to change from the
in-process one to the client while requests use it.

Together the two make a burrow that was started alone migratable as it
runs: shareable ports, then its stores handed to a cache process, then
`burrow migrate` and a second instance as for any other.

## Upgrading the cache process without losing the disk tier

The disk tier keeps answering throughout: a new cache process takes
the stores over from the running one. (First written as a read-only
open of the stores, following the log, with an fcntl lock deciding the
writer. Revised 2026-12-14, below: the store's own lock cannot change
hands that way, as a block device is opened exclusively, and following
the log cannot rebuild an index whose removals are partly in memory.)

**The stores' files are passed, not opened.** The new process
(`burrow cache -cfg FILE -take-over`) connects to the running one's
socket and says it is its successor; the old one passes its stores'
files (SCM_RIGHTS) once it has stopped writing. The lock and a
device's exclusive claim belong to the open file, so they pass with
it: no other process can open the stores meanwhile. As the kernel no
longer tells the two apart, burrow does: the old process's `frozen`
message is the only thing that lets the new one write, and it is
irrevocable. Until it, any failure ends the new process (it never
promotes itself); after it, the old one writes nothing.

**Steps** (first slice: a final checkpoint, not yet following the log):

1. The new process connects and asks (`successor`, a version of its
   own: the two are different versions by definition). The old one
   checks the new one's stores are its own (store ids).
2. The old one tells every burrow `hold`: a burrow stops sending keeps,
   freshens and drops (held, in order, as while a connection is down:
   past its bounds a keep is dropped into the dirty list), and answers
   `holding`. Finds go on. A find of a key with a change held is a
   miss here (the change is not in the store yet).
3. The old one drains: its queue and tombstones written, open
   reservations settled (or, after a bound, forgotten as at a stop:
   their space stays passed by the writer).
4. `frozen`: the old one stops its writers, writes a checkpoint, and
   passes the stores' files and the limits' memfd with the store ids
   and the head and seq it froze at. From here it writes nothing, and
   still answers finds from its frozen index (located records are
   checked as ever, against the limits the new one now writes).
5. The new one opens the stores from the files (the checkpoint, no
   replay to speak of), mirrors the limits into the memfd it was given
   (its own shared index, a new memfd), and listens on a new socket
   path it renames over the old one (atomic: a burrow connecting finds
   one or the other). It says `serving`.
6. The old one tells every burrow `moved`. A burrow sends nothing more
   on that connection; once everything it sent there is answered, it
   ends it without failing or forgetting anything, connects to the path
   (the new process) at once, and sends what it held there, in order.
   A find made meanwhile waits for the new connection rather than
   missing, and the shared index is not read meanwhile (the old
   process's is frozen, and may still hold a key the new one has
   dropped since).
7. Once no burrow is left on it, or after a bound (then it ends the
   ones left, which reconnect as after any end), the old one closes the
   stores' files and exits.

**What is not lost.** A hit from the disk tier, except a key a burrow
changed during the hand-over (a miss, the object usually in its memory
cache). A drop: held, then sent to the new process, its tombstone
waited for as ever (so an invalidation waits out the hand-over). A
keep may be dropped if held past the burrow's queue bound (then its key
is dropped, as when a connection is down). A drop through one burrow
on the new process while another is still on the old one: the new
process answers drops only once the old one says every burrow has left
it (or after 1.5 s: the old one disconnects burrows still there after
1 s), and a burrow's memory cache forgets everything as each of its
connections ends, a find read before not promoted after (the
connection's end bumps an epoch the hit's generation carries); so a
drop answered is in no burrow's memory, nor put back.

**The pause** is steps 2 to 5 for writes (the drain, the checkpoint,
the new process loading it), none for reads. To measure: a checkpoint
and its load for a large store. If it is long, the new process follows
the log before step 4 (through files the old one passes early, read
only until `frozen`), and `frozen` then
carries the old index's count and a digest, checked against what it
followed, the checkpoint as the fallback.

Kills: the old one killed before `frozen` leaves the new one without
stores (it exits; burrows reconnect to a cache process the service
manager starts, which opens the stores as after any crash). After
`frozen`, the new one is the writer; the old one killed only ends its
connections early. The new one killed after `frozen` is a crash of the
cache process, as today.

## Status (step 9, upgrading the cache process, first slice, 2026-12-14)

Built as "Upgrading the cache process" says, with a final checkpoint
(not yet following the log): `burrow cache -cfg FILE -take-over`.

- **The old process** (`Server.handOver`, on the successor's
  connection): checks the successor's stores are its own in its order
  (the limits are by that order), tells burrows `hold` and waits for
  `holding` (1 s; one that does not answer is disconnected), drains its
  queue (5 s), forgets reservations still open (as at a stop), freezes
  its stores (`DiskSet.freeze`: writers stopped, a checkpoint, the
  files kept open for reads) and passes them with the limits' memfd in
  `frozen`. From `frozen` a change ends its connection (the burrow
  replays it as a drop on the new process); one that saw the phase
  before is waited for (`Server.applying`) so it is written and in the
  checkpoint; from `moved` a find of a
  whole body misses (the new process writes over what it would read)
  while locates still answer (their reads are checked against the
  limits the new process writes, in the same memfd). It waits for
  `serving` (30 s), tells burrows `moved`, waits for them to leave
  (1 s, then disconnects the rest), tells the successor, and exits 0
  without removing the socket's path. Frozen but not taken, it exits 1,
  writing nothing.
- **The new process** (`takeOverStores` in main.zig): asks, receives
  the files, opens the set from them (`DiskSet.openFiles`, then
  `Store.openFile`: the checkpoint, no replay), adopts the limits'
  memfd, makes its own shared index, listens on PATH.take-over and
  renames it over PATH, then says `serving`. It answers drops only once
  the old process says its burrows have left (`predecessor_gone`).
- **Burrows** (protocol 6: `hold`, `holding`, `moved`): `Conn.holding`
  keeps changes in `out`, in order, while finds go on; `holding` is
  sent after what the writer had taken already. `Conn.moving`: nothing
  more is sent, the connection ends cleanly once all it sent is
  answered (`clean_end`: nothing failed, the dirty list untouched),
  and the next connects at once. Held or moving, a request waits up to
  40 s (`handover_timeout_ms`) instead of 2: the pause is a checkpoint
  and the successor's start.
  Burrows speaking 4 or 5 are disconnected at `moved` (they reconnect
  after their backoff, replaying their changes as drops).

**Measured** (tools/check-cache-upgrade.sh, this machine, a 256 MiB
store with 100 objects, two burrows under load): the old process held
its burrows in 0.1 to 0.2 ms, drained in 0.1 to 0.2, froze (the
checkpoint) at 8 to 35 ms, the new one served 3 ms later, and every
burrow had moved 10 ms after that (20 to 50 ms in all). About 14,000
requests during it: none failed, every body the origin's, no disk hit
became an origin fetch, and 47 or 48 invalidations through one burrow,
each fetched at once through the other, all came from the origin. The
control (stop, then start) cost 64 to 184 origin fetches. To measure: a
large store's checkpoint and its load, which are the pause for writes.

**Found on the way:**

- io_uring's `futexWake` asked the kernel to wake -1 waiters (the
  count is an int; `Event.set` and `Condition.broadcast` pass
  maxInt(u32)), which wakes only the first. Every set or broadcast
  with several waiters woke one, the others sleeping to their timeout
  or forever. Seen as drops waiting on the successor's gate past the
  burrows' 2 s timeout. Fixed (clamped to maxInt(i32)), with a test.
  burrow's io_uring.zig is a copy of std's: std's Io/Uring.zig (0.17.1) has it too.
- A burrow moving read the shared index through the old process's
  views, frozen: a key the new process had dropped meanwhile, its
  record still whole, was served. Moving, it no longer reads it.

**Checks:** tools/check-cache-upgrade.sh (above; passes 12 runs out of
12 on io_uring, and on std's threads). With STORES=2, two stores of a
set (`.paths`, `.state`) are handed over in their order, each opened
with its objects. With TAKEOVER_PAUSE=3000 the successor sleeps 3 s
between taking the stores and serving: burrows held past their 2 s
request timeout fail nothing. Its last part kills the successor (-9)
once it holds the stores: the old process ends with 1, and a cache
process started then opens the stores with every object (the freeze's
checkpoint). Unit tests: a successor without these stores, or with
them in another order, is refused and the cache process goes on
writing; one gone after `frozen` ends the cache process (`failed`),
which then writes nothing, and a second successor meanwhile is
refused.

**Limits:** a successor that fails after `frozen` leaves no cache
process running (the old one ends, as it must not write what the
successor may have); a cache process started then opens the stores.
Each burrow's memory cache forgets everything as it moves. Burrows
speaking 4 or 5 are disconnected. A reservation the old process forgot
(a burrow writing a body into it) is unknown to the new one, as at a
stop: its space was passed by the write head, so only a body written
a whole store's wrap late could land on another's.

**Not yet:** following the log, to make the pause shorter than a
checkpoint and its load; the first upgrade from b18c4a8 is still a
stop and a start (its burrows speak 5).

## Customer separation (not built)

Running an instance per customer group may be explored later. Nothing
here builds it. What the design keeps possible: instances are named,
each with its own stores (a label each, docs/disk.md) and cache
process, and nothing assumes there are only two. How a connection would
reach its customer's instance (an address or port per group, or BPF
choosing by destination) is left until it is explored.

## Compatibility between versions

During a migration two burrow versions share one cache, and the cache
process may be a third. What has to agree:

- the protocol between a burrow and the cache process, versioned in
  its first message, with the cache process refusing a version it
  doesn't speak (it speaks 4 and 5, answering in the burrow's; a burrow
  refuses a cache process older than its own oldest, so the cache
  process is upgraded first);
- the shared index's layout (`shared_index.layout`, in its header): a
  burrow that does not know it locates every find through the socket;
- the record format and `meta.zig`'s metadata version (with the data
  path that has burrows reading records, every burrow must read the
  cache process's format);
- the key, and how it is hashed (`keyHash`): a burrow that keys
  differently misses every time, which is safe but defeats the point;
- the superblock's label and set id (docs/disk.md), which the cache
  process checks for every burrow as the tier does now.

How the cache process itself is upgraded is open (below).

## Draining without stopping

Today's `Server.drain` is one way. It closes the listeners, marks the
server draining (HTTP/1.1 responses then close their connection, and
HTTP/2 sends GOAWAY), and waits for the connections to end. A migration
needs the middle part on its own, and reversible:

- **Retiring:** the listeners stay open (BPF may still send connections
  while the percentage moves, and must be able to send them back on a
  rollback). Requests on existing connections are answered. Each one
  closes its connection after its response: `Connection: close` for
  HTTP/1.1, GOAWAY for HTTP/2. A rate limit spreads the reconnects, so
  thousands of clients don't all arrive at once.
- Idle connections are closed too, or idle waits for each client's own
  idle timeout. Today a draining burrow closes idle HTTP/1.1
  connections (the watchdog), but an HTTP/2 connection gets GOAWAY only
  when a stream arrives or ends (src/h2/conn.zig): retiring has to send
  it on idle ones as well. Closing an idle HTTP/1.1 connection races a
  request the client may be sending on it at that moment. Clients retry
  an idempotent request that fails that way (RFC 9112 §9.3.1), but not
  a POST, so idle HTTP/1.1 connections are closed only after a short
  quiet spell, and the rest close after their next response.
- **Back to normal:** clearing retiring stops the closes.
- **Idle**, reported to `burrow migrate`: no client connections, no
  requests waiting on a parent, nothing left in this burrow's disk
  queue, no tombstone waiting. Only then is it stopped (SIGTERM, which
  drains what is left as today).

The instance's management socket is where `burrow migrate` asks for
these: `POST /retire`, `DELETE /retire`, and the idle state in
`GET /stats` or a `GET /retire`.

Children connect to a parent over long-lived HTTP/2 connections. A
retiring parent sends GOAWAY. Streams above its last stream id come back
to the child as `error.Refused` (src/h2/client.zig), which may be sent
again. To check: that the child retries those on a new connection and
fails none, with a test.

## Two burrows from one config

Both instances bind the same client ports, but other things are per
instance: the management socket (by the instance's name, above), and the
access log if it is a file both would append to (a socket sink, being
built on main, avoids that). Each instance's service unit passes its
name on the command line.

## Steering with BPF (to verify)

The plan as understood. Each point is to verify before building on it.

- Both burrows bind the client ports with SO_REUSEPORT, as one reuseport
  group per port (same user). A socket can only join a group if it was
  bound with SO_REUSEPORT itself, so a burrow that may ever be migrated
  binds that way from the start: an instance (`-instance NAME`, or a
  config key) binds with reuseport, a plain burrow keeps
  `src/listen.zig`'s exclusive bind, which stops a second burrow
  splitting a port by accident.
- An `SK_REUSEPORT` program, attached to the group, picks the socket for
  each new connection from a `REUSEPORT_SOCKARRAY` map: the new
  instance's for a hash of the connection under the percentage, the old
  one's otherwise. `burrow migrate` sets the percentage in a map.
- **Lifetime.** BPF runs only for a migration:
  1. `burrow migrate` attaches the program while the old instance is
     alone, with its sockets in the map at 100%, and pins the map in
     bpffs (`/sys/fs/bpf/burrow/`, say). An attached program stays
     attached after its loader exits, so a `burrow migrate` that
     crashes leaves the split as it was, and a rerun finds it in the
     pinned map and can go on or roll back.
  2. The new instance starts, binds into the group, its sockets go in
     the map at 0%, and the percentage moves.
  3. At 0% for the old instance, it retires. Its listener's accept
     queue is not lost when it closes: with `net.ipv4.tcp_migrate_req`
     set (Linux 5.14+), the kernel moves connections still queued on a
     closing listener to another in the group. Without it, the old
     burrow goes on accepting until its share has been 0% long enough
     for its queue to empty, then closes.
  4. Once the old instance has closed its listeners and stopped,
     `burrow migrate` detaches the program and unpins the map, then
     exits. Not before: with two sockets in the group and no program,
     the kernel hashes new connections over both, half of them to the
     retiring burrow.

  Detaching changes nothing for the burrow left serving: the program
  only picks a listener for each new connection; without it the kernel
  hashes over the group, which has one socket. Connections already
  open are not touched. Its socket keeps SO_REUSEPORT, ready for the
  next migration.
- **Verified (2026-12-13, Linux 7.3, as an ordinary user):**
  - Loading eBPF needs privilege that burrow does not have here or on
    strix-agent (`unprivileged_bpf_disabled` 1, no CAP_BPF, `/sys/fs/bpf`
    root's). Classic BPF on the group (`SO_ATTACH_REUSEPORT_CBPF`, a
    setsockopt) needs none: decided (user, 2026-12-13) to steer with it
    now, behind `src/steering.zig`, and add eBPF as a second backend
    where it may be loaded.
  - A classic program returns an index into the group's sockets: the
    order they called `listen()` (not `bind()`); when one closes, the
    last moves into its place. So with two instances the old is 0 and
    the new 1, and once the old closes the new is 0.
  - An index past the end, or no program, and the kernel hashes over
    the group; nothing is dropped. `SO_DETACH_REUSEPORT_BPF` (68) takes
    the program away, unprivileged.
  - The program is the group's, attached through any member, and
    outlives the socket that attached it.
  - Attached while the old socket is alone, sending everything to index
    0, a socket that joins after gets nothing: no connection is hashed
    to the new instance before its share is set.
  - Replacing the program 200 times under connect load: 17,242
    connections, none failed.
  - With `tcp_migrate_req` 0 (as here), connections queued on a listener
    that closes are reset. The old instance must keep accepting at 0%
    until its queue has emptied, as retiring does, before it is stopped.
  - `pidfd_getfd` on another process needs ptrace rights (`ptrace_scope`
    1 here), so each instance attaches the program itself, asked on its
    management socket (`PUT /steering`): no listener is passed around.
- Still to verify:
  - what the kernel does when the program selects no socket, or the
    one it selects has closed: as understood, it falls back to hashing
    across the group (unless the program drops the connection), which
    would leak connections to an instance that is retiring, so the map
    is kept current;
  - that `tcp_migrate_req` moves an io_uring burrow's queued
    connections as it does an epoll server's;
  - whether the program must be attached before the second burrow
    binds, so no connection is spread by the default hash meanwhile;
  - what loading and attaching need (CAP_BPF, CAP_NET_ADMIN), and so
    what user `burrow migrate` runs as;
  - how io_uring accepts behave on a socket in a reuseport group.

## Comparing it with the in-process tier

The branch exists to measure this, so the comparison is part of the
design:

- Scenarios: a disk hit (tools/bench.sh's disk-256k, memory too small
  to hold the object), a miss that stores, and a memory hit as a
  control, which must not change.
- CPU: the cache process's CPU is added to the burrow's, per request,
  and given apart too. The in-process tier spends the same work inside
  burrow, so only the sum compares.
- The same CPUs for both: the burrow and the cache process together
  get what the in-process burrow gets alone, pinned by physical core
  as bench.sh pins now.
- The store on ext4, not tmpfs (io_uring punts buffered reads from
  tmpfs to worker threads).
- Rounds interleaved, in-process and shared taking turns, medians.
- bench.sh requires `--ats` and counts one process's CPU, so it needs a
  burrow-only mode and a second process to count; or a script of its
  own, as tools/bench-h2-parent.sh is.

## RDMA (later)

On one machine RDMA adds nothing: a burrow and the cache process can
already share memory and descriptors, which is what the second data
path does. It fits between machines, in three places:

- **A cache shared across hosts.** burrows on several hosts use one
  cache process's store. The second data path's shape carries over:
  a small message asks for a key, the answer gives a location, a
  length and a seq, a one-sided RDMA READ copies the body with no CPU
  on the cache's host, and the seq is checked again after the read.
  But RDMA reads memory, not disk. Bodies would have to be in
  registered memory on the cache's host (a RAM tier there), or the
  store on NVMe over Fabrics, where burrows read blocks and only the
  cache process writes.
- **Between tiers.** A child and its parent burrow move bodies over
  TCP and HTTP/2 now. Most of the child's and parent's CPU for 1 MiB
  bodies goes to moving bytes, which RDMA would take off the CPU.
- **Not to clients:** they speak HTTP over TCP.

What it costs: RoCE or InfiniBand NICs; libibverbs beside io_uring,
which has no RDMA operations (its completion channel is a descriptor
io_uring can poll); no TLS, so the rack network is the trust boundary.

What to do now: make the protocol between a burrow and the cache
process ask for a location and check a seq after reading, so a
transport other than a Unix socket could be put under it later. Build
nothing RDMA until a cache shared across hosts, or bulk transfer
between tiers, is a goal.

## Open

- **The data path:** through the socket, or burrows reading the files
  (above); decided by step 5's numbers.
- **Naming:** `burrow migrate` and `burrow cache` for now; the existing
  command line's `-format-disk` style may be brought in line as it is
  built.

## Status (step 3, 2026-12-12)

Built: `burrow cache`, the protocol (`src/cache_proto.zig`), its server
(`src/cache_server.zig`) and burrow's client (`src/cache_client.zig`),
behind `DiskCache` (`src/disk_cache.zig`). What the client keeps that
the in-process tier gets from its lock:

- **Order for each key:** a key always goes on the same connection, sent
  from one queue in order; the cache process applies keeps, freshens and
  drops in arrival order, only a find's read and a drop's wait for its
  tombstone apart.
- **Promote:** every keep, freshen and drop bumps a generation (by the
  key's hash) as it takes its place in the connection's queue, under the
  connection's lock; a find notes it as it takes its place, and promote
  adds to memory only if it is unchanged, under that lock. A drop queued
  after a find so always stops its promote; one queued before is seen by
  the find.
- **A full send queue** sends a drop of the key in the keep's place.
- **A lost connection:** finds waiting miss and drops waiting return; a
  request not answered in 2 s (a cache process stalled) ends its
  connection the same way. The keys of keeps, freshens and drops not
  confirmed, or asked for while it is down, are kept and sent as drops
  when it is back, before anything else, round after round until none
  is left. Past `dirty_max` (65536) keys, the disk tier is off until
  burrow restarts. Interim: emptying the stores instead is open; and a
  burrow that crashes while disconnected loses its list.
- **The cache name:** without `.disk.name`, burrow takes the stores'
  label from the first answer, or `""` if none comes in 2 s, and refuses
  a cache process that later says another.

Step 4 (two burrows on one cache process), as "Two memory caches over
one store" proposes:

- **Drops passed on:** each burrow's hello carries an instance id
  (random, shared by its connections; protocol version 2). Once a
  drop's tombstone is written, the cache process sends `evict` (the
  key) on one connection of every other instance, and answers the drop
  when each has answered `evicted` or, after 100 ms, been disconnected.
  The 100 ms counts from before the evicts are written, each on a fiber
  of its own (a burrow not reading its socket may hold the writer), and
  a burrow writes its answers ahead of the keeps it has queued.
  A burrow applies an evict by bumping the key's generation (a find of
  it under way is not promoted) and taking it out of memory, then
  answers. A drop canceled because its own burrow left disconnects no
  one.
- **Memory emptied when evicts may have been missed:** as a connection's
  hello is answered (evicts come from then on) and as it ends. So a
  restart of the cache process empties every burrow's memory cache in
  front of the disk, a burrow run alone on it too: the price of not
  knowing whether another burrow was there. Connections on the cache
  process's side are counted references, so a drop's fiber can still
  write an evict to a connection that is ending.
- **Keeps are not passed on:** another burrow may serve its older copy
  while it is fresh, as two caches in front of one origin do.

Checked: a drop through one burrow is out of the other's memory when it
returns (control: not passed on, it stays); a find before the other's
drop is not promoted after it (control: unchecked, it is); a burrow slow
to evict is disconnected within the bound, its memory emptied, and back
after; the bound holds while another burrow's connection is stuffed with
hits it does not read (failed before the evicts were written apart); a
burrow with a backlog of keeps is not disconnected (passed before
answers went ahead of the queue as well: a guard); drops passed on under finds on io_uring; and in
tools/check-disk.sh --remote, two burrows on their own ports, a POST
through either making the other go to the origin, after checking both
served it from memory (control, a one-off build without passing drops
on: fails).

Checked: the interface's tests over both kinds; the remote cases above
with negative controls (promote unchecked; dirty list not replayed; the
generation bumped apart from queueing, with a find forced into the gap:
the dropped object comes back); a stalled server; the calls and a cache
process stopped under load on io_uring; and tools/check-disk.sh --remote
on both backends (SIGKILL of each process and of both, SIGSTOP, SIGTERM
under load, a file at the socket's path left alone).

Measured on strix-agent (tools/bench.sh --cache-process, the cache
process on burrow's 4 CPUs, CPU counted together, 3-5 rounds):

| scenario | in-process | cache process |
| --- | --- | --- |
| hit-1k | 1.06M req/s | 1.07M req/s |
| miss-1k | 41.5k req/s, 0.113 cpu-s/10k | 41.0k, 0.20 |
| disk-256k | 65-70k req/s, p99 0.9 ms, 0.50 cpu-s/10k | 29k, p99 5.4 ms, 1.14 |

The CPU per disk hit doubles, and with the CPUs shared that caps it.
Split per process (/proc/PID/stat), per 1000 hits: in-process burrow
user 10-12 ms, system 32-38 ms; through the cache process, burrow 14 and
47, the cache process 6-8 and 48. Most of the extra is system time, about
what two more 256 KiB copies cost (the cache process's write to the
socket, burrow's read from it). Cheap fixes tried: socket buffers of
4 MiB on both ends, kept (31.4k req/s, p99 3.1 ms, from 28.7k and 5.5
ms); the body read straight into the object, no change; 2 or 3 ring
threads rather than one per CPU, a little worse. Header and body already
go out as one vector. What is left is the copies: the second data path's
case, for step 5 to weigh. The
cache process's fibers had to be spread over its io_uring threads (at
first every find ran on one: 21k req/s, p99 14 ms).

## Measured (step 5, 2026-12-12, strix-agent)

The branch at 91bbad8, ReleaseFast, the store on ext4. Rounds taking
turns between the in-process tier and the cache process; medians.

**tools/bench.sh**, 3 rounds; the cache process shares burrow's 4 CPUs
(2 cores), and its CPU is added to burrow's:

| scenario | in-process | through the cache process |
|---|---|---|
| hit-1k (control) | 1.04M req/s, 0.029 cpu-s/10k | 1.05M, 0.029 |
| miss-1k | 40.1k, p99 0.98 ms, 0.113 | 41.4k, 0.94 ms, 0.210 |
| disk-256k | 67.6k, p99 0.93 ms, 0.50 | 31.8k, 3.06 ms, 1.11 |

The control is unchanged. A miss that stores costs 86% more CPU (its
body crosses the socket to be written) at the same rate.

**A fill** (tools/bench-fill.sh, `CPS="0 1"`): 16384 objects of 256 KiB, each asked
for once from a warmed fast origin, one store, 3 rounds:

| | in-process | through the cache process |
|---|---|---|
| req/s | 33.2k | 16.6k |
| p99 | 1.48 ms | 4.81 ms |
| written / 16384 | 2052 | 6924 |
| cpu-s/10k | 0.88 | 2.06 |

Half the rate, but more than three times as much written: the store's
writer no longer competes with serving inside one process, and the
slower fill leaves the queue more time.

**Two burrows at once** (tools/bench-two-burrows.sh): disk-256k's reads, each
burrow on 4 CPUs with 32 connections of its own, the cache process on 4
CPUs of its own, 4 rounds (no origin request in any of them):

| | req/s (all) | p99 | cpu-s/10k: burrows + cache |
|---|---|---|---|
| one burrow, in-process | 47.0k | 1.54 ms | 0.65 |
| one burrow, cache process | 41.6k | 1.69 ms | 0.70 + 0.64 |
| two burrows, cache process | 45.1k | 9.7 ms | 0.67 + 0.84 |

With CPUs of its own, the cache process costs one burrow 12%. Two
burrows together get barely more than one: the cache process is the
bottleneck (about 3.8 of its 4 CPUs busy, 0.84 cpu-s/10k at 45k req/s),
and p99 goes to 9.7 ms. Its CPU per hit is the store's read and CRC
check plus writing the body to the socket; the per-process split in
the step 3 status puts most of the added cost in the kernel. So for disk
hits the numbers ask for the second data path (step 6): burrows reading
the store's records themselves, the cache process only placing and
locating them.

## Status (step 6, reads, 2026-12-13)

Disk hits are now read by the burrow: right after `hello_ok` the cache
process passes, as SCM_RIGHTS, its stores' files and a memfd holding
each store's write limit (`Store.mirrorLimit`: written with
`oldest_live`, before the writer overwrites anything). A find is a
`locate`: the cache process answers with the store and the key's entry
(or the object itself while it waits in the queue, or a miss), and the
burrow reads the record and checks it as the store's own readers do
(`disk/store.zig`'s `View`: header, key, CRCs, and the limit after every
read). A read that fails (overwritten meanwhile, damaged) is retried
once through the socket, which also lets the cache process drop a
damaged record. A record near eviction is sent back with `rewrite`,
written again only if still the key's (no drop or newer keep since).
Writes still go through the socket.

Checked: hits counted as read here (control: through the socket); a
hit near eviction sent back and rewritten; the limit's mirror follows
it, and a view over it takes an overwritten record for one (control: a
mirror left behind takes the bytes for the record, only its checks
catching it); the earlier tests and tools/check-disk.sh --remote on both
backends.

Measured on strix-agent (same layout as step 5, rounds taking turns):

| | in-process | cache process, step 5 | cache process, step 6 |
|---|---|---|---|
| disk-256k, shared CPUs | 65.6k req/s, p99 0.97 ms, 0.51 cpu-s/10k | 31.8k, 3.06 ms, 1.11 | 56.7k, 1.37 ms, 0.57 |
| miss-1k (cpu-s/10k) | 0.113 | 0.210 | 0.183 |
| hit-1k (control) | 1.04M | 1.05M | 1.05M |
| one burrow, own CPUs | 48.7k | 41.6k | 48.6k, p99 1.10 ms |
| two burrows, own CPUs | | 45.1k, p99 9.7 ms | 85.1k, p99 1.28 ms |

Per 1000 disk hits (/proc/PID/stat): in-process burrow user 10.9 ms,
system 34.7; through the cache process, burrow 12.7 and 43.4, the cache
process 0.7 and 1.5. The cache process is no longer the bottleneck: two
burrows get 1.75 times one. What is left, about a quarter more CPU per
hit in the burrow on shared CPUs, is the locate's round trip.

## Writes through the store's pages (step 6, design)

A burrow writes a large body into the store itself, through the fd it
was passed, and the cache process keeps the log's order and the index:

1. The burrow sends `put`: the object without its body, plus the
   body's length and CRC. It keeps the body until step 3. Bodies under a
   threshold (64 KiB to begin with) still go whole through the socket:
   `put` costs two round trips against one send, so it pays only for
   large bodies.
2. The cache process queues it as a job, as now. When the writer reaches
   it, it does what `putUnless` does before a write (`wrap`, `room`,
   `limit`), then writes the record's prefix itself (header with the
   body's CRC, key, metadata), files the record in the write order (its
   space is used), and moves the head and seq on: a reservation. It
   answers `write_at` (store, offset, seq) and goes on to the next job
   without waiting.
3. The burrow pwrites the body there and answers `written` (or
   `abandon`). The cache process files the entry only if the job was
   not canceled since (a drop, a newer keep) and the seq is still at or
   past `oldest_live`. A reservation is the key's pending job: a drop
   cancels it and still writes a tombstone, since the body may land and
   replay would file it, and no update is written over it.

While a body is with its burrow, the cache process has no copy: a locate
for the key is a miss, and other burrows go to the origin. A queued
`put` is still the key's job for `cancelLocked`, and a rewrite of the
key waits behind it as one would behind a keep.

Both new kinds (`reserved`, `skip`) are additions to the store's format:
a binary from before them stops replay at the first one, losing what
was written after it since the last checkpoint, and does not misread it.

### A hole at replay

A reservation is a record whose body may never be written, followed by
whole records. Replay stops at the first record that is not whole, so a
cache process killed with a reservation open would lose everything
written after it since the last checkpoint. That includes a tombstone
already acked, whose key would come back from the checkpoint. Today
only the last record can be torn by a process crash.

Policy: a reservation is written as a record kind of its own,
`reserved` (an object whose body another process writes), and the cache
process writes its prefix before answering, so replay can always find
its length. Replay takes a `reserved` record whose prefix checks but
whose body does not as a hole (a plain object's bad body still stops
it, as now): it
evicts what the record covers, as the writer did, files nothing for it,
and goes on to the next record. Every record it files is still whole
and has the next seq. After a power cut, which can keep writes out of
order, it stops where it stops now, at the first record that is not
there.

### A late write

A burrow may pwrite after its reservation has stopped mattering. For
example, it was stopped (SIGSTOP), the cache process ended the
connection, and the writer has since lapped the space.
`oldest_live` does not catch that, and with `verify_bodies` off a
record overwritten that way would be served.

- **Across a restart:** the passed fds share the cache process's open
  file, and with it its `flock`. A new cache process cannot open the
  store while any burrow still holds one: it is refused (`InUse`)
  until they are closed. A burrow closes them when its session ends,
  after its reads and writes on them.
- **Within one cache process:** a reservation stays open until the
  burrow answers, or until it cannot write any more. A burrow closes a
  connection's socket only after that connection's writes are done, on
  every path (its request timeout and `failAll` included), so an end of
  file read from that connection settles its reservations. A hello on
  another connection settles nothing: the burrow's connections come and
  go one by one. When the cache process gives up on a connection that
  has reservations open, it shuts down only its own side and keeps
  reading until the end of file. Open reservations are bounded per
  connection and in all, since `queue_bytes` no longer counts them.
- **The writer laps an open reservation:** it rewrites the
  reservation's header as a `skip` record (a new record kind: its
  length, the next seq, no body) and goes on past it. A late body then
  lands inside the skip record, which replay passes over. The
  reservation is rewritten the same way at every lap until it is
  settled. When the next record does not fit before an open
  reservation, a skip record fills the space up to it.

### Checks

- A drop acked after an open reservation, then the cache process
  killed: the key stays gone. Control: replay stopping at the hole
  brings it back.
- A reservation held open across a checkpoint, committed after it, then
  a crash: the key is the old object or a miss, never a body that was
  not written.
- A stopped burrow's reservation lapped: a body written late corrupts
  no other record. Control: without the skip record, a record read with
  `verify_bodies` off comes back with the late bytes.
- A canceled reservation is never filed. A drop over it still writes
  its tombstone.
- A burrow whose pwrite is slow (a hook) and whose request times out:
  its socket closes only after the pwrite.
- A burrow stopped (SIGSTOP), the cache process killed and started
  again: the new one waits on the store (`InUse`) instead of skipping
  it, and opens it with its contents once the burrow is gone.

## Status (step 6, writes, 2026-12-13)

Built as "Writes through the store's pages" says, with these
particulars:
- The cache process writes a `reserved` record's prefix before
  answering. The writer passes an open reservation with `skip` records
  (`Store.passReservation`), and replay takes a `reserved` record whose
  body does not check as a hole.
- The burrow's bodies are written by a body writer per connection, not
  the reader, so an evict is still answered in its bound. The reader's
  end waits for the body writer before the socket is shut down for
  sending; every other shutdown on the burrow's side is of the reading
  side only.
- The cache process's `kill` shuts down only its sending side, and a
  connection that ends with reservations open is read to its end of
  file. A put refused for a connection's bound (by default the disk
  set's queues' bytes) drops the key's older copy, counted as dropped.
- The cache process waits for a store a burrow still holds
  (`wait_in_use`): before this, a restart racing a burrow's sessions with
  the last cache process could start without the store, which per
  `.disk.state` would then rejoin empty.
- A cache process stopping forgets its open reservations without
  settling them, so its final writes still pass their space; a burrow
  stopping waits (up to its usual second) for its body writes and their
  `written`.
- Protocol version 4 (`put`, `written`, `write_at`).

Checked, each with a control that fails:
- the store: a reservation committed, canceled, settled; a hole at
  replay keeps a later drop (control: stopping there brings the key
  back); a reservation lapped takes a late body harmlessly (control:
  written over, a record is served with the late bytes); a reservation
  across a checkpoint; random puts, reservations, late writes,
  tombstones, checkpoints and crashes, a hit always a body the key had
  (control: the writer ignoring reservations serves junk);
- the tier: a reserved body found once settled, and a drop meanwhile
  not filed but its tombstone written;
- the client and the cache process: large bodies written here (control:
  through the socket); a connection ending during a write keeps the
  space until the write is done (control: the socket shut at once); a
  burrow writing a body slower than the evict bound still answers in
  time (control: the write on the reader, and it is disconnected); a
  refused put drops the older copy (control: left, it is found); the
  io_uring test with large bodies;
- tools/check-disk.sh --remote on both backends: 29 of 40 bodies written
  by burrow; the cache process and then burrow killed (SIGKILL) mid-fill,
  every object read back whole, and again from disk after a restart
  (a reservation open at the kill is rarely caught there: the unit
  tests make the holes); the cache process restarted under a stopped
  burrow waits for the store, goes on SIGTERM while waiting, and keeps
  the store (control: without the wait it starts without it);
- a cache process stopping with a body being written keeps its space
  reserved (control: settled); a burrow stopping right after its keeps
  has every body written (control: not waiting for its body writer, none
  is).

Measured on strix-agent, fill of 8192 objects of 256 KiB (one store,
rounds taking turns, the cache process's CPU added in):

| | in-process | cache process, step 6 reads | cache process, writes here |
|---|---|---|---|
| default queue: req/s | 29.2k | 16.2k | 18.6k |
| default queue: p99, cpu-s/10k | 1.7 ms, 1.00 | 5.2 ms, 2.08 | 4.2 ms, 1.82 |
| default queue: written of 8192 | 1250 | 3640 | 3620 |
| 2 GiB queue: req/s | 18.3k | 12.8k | 14.6k |
| 2 GiB queue: p99, cpu-s/10k | 2.4 ms, 2.16 | 7.6 ms, 2.98 | 5.0 ms, 3.12 |
| 2 GiB queue: drain, fill MB/s | 1.0 s, 2140 | 1.18 s, 1820 | 0.99 s, 2170 |

With everything written (2 GiB queue) the store fills as fast as
in-process and the cache process no longer lags it. Requests are still
slower than in-process: a miss is a locate, a put and a write here, two
round trips more than in-process. The controls are unchanged from step
6: miss-1k 0.187 cpu-s/10k (small bodies still go through the socket),
disk-256k 57.1k req/s, two burrows on disk hits 83.2k.

With the default queue, CPU per request fell 13%; with everything
written it did not fall (2.98 to 3.12 cpu-s/10k): the gain there is in
requests a second and the queue's drain.

Two burrows filling at once (`CPS="0 1 2" tools/bench-fill.sh`,
strix-agent, 8192 x 256 KiB, means of 3 rounds). In `1cp2` each burrow
fills its own half with 16 of the 32 clients; burrow B has 4 CPUs of
its own, while burrow A and the cache process share 4. CPU is in
cpu-s per 10k requests of all burrows together, split burrow
[+ burrow B] + cache process:

| queue | mode | binary | req/s | p99 ms | cpu-s/10k | fill MB/s | written |
|---|---|---|---|---|---|---|---|
| default | 1 (in-process) | new | 27.8k | 1.7 | 1.06 | | 1327 |
| default | 1cp | old | 16.0k | 5.2 | 2.12 (1.38+0.74) | | 3455 |
| default | 1cp | new | 19.7k | 4.0 | 1.71 (1.51+0.20) | | 3214 |
| default | 1cp2 | old | 22.7k | 3.3 | 2.13 (0.74+0.72+0.67) | | 1926 |
| default | 1cp2 | new | 30.9k | 1.9 | 1.78 (0.80+0.78+0.20) | | 1958 |
| 2 GiB | 1 (in-process) | new | 18.5k | 2.6 | 2.24 | 2080 | 8192 |
| 2 GiB | 1cp | old | 12.8k | 7.6 | 2.99 (1.25+1.74) | 1770 | 8192 |
| 2 GiB | 1cp | new | 15.0k | 4.8 | 3.04 (2.61+0.42) | 2270 | 8192 |
| 2 GiB | 1cp2 | old | 15.2k | 8.1 | 3.21 (0.66+0.71+1.84) | 1930 | 8192 |
| 2 GiB | 1cp2 | new | 24.7k | 2.5 | 3.75 (1.50+1.58+0.65) | 2440 | 8192 |

- The writes help two burrows more than one: +36% req/s at the default
  queue and +62% with everything written, and p99 is a third. The old
  cache process spent 1.84 cpu-s/10k taking bodies over the socket, on
  the 4 CPUs it shares with burrow A; the new one spends 0.65.
- With everything written, two burrows on the new binary use 23% more
  CPU per request than one (3.75 against 3.04). That comes from
  the fill running on more CPUs, not from having two burrows (below).
- At the default queue, two burrows fill faster than the queue drains,
  so fewer bodies are written (about 1950 of 8192, against 3200 for one).

Why the CPU grows (2026-12-13, strix-agent, 2 GiB queue, means of
3 rounds, cpu-s/10k):

| layout | req/s | cpu-s/10k |
|---|---|---|
| 1 burrow, 4 CPUs (shared with the cache process) | 14.8k | 3.06 |
| 2 burrows, 4 CPUs each | 24.3k | 3.93 |
| 1 burrow, 8 CPUs | 23.7k | 4.11 |
| 2 burrows sharing 4 CPUs | 14.1k | 3.17 |

- The cost follows how many CPUs the fill spreads over, not the number
  of burrows. It is all kernel time.
- Most of it is in io_uring's `iou-wrk` workers, which run the buffered
  writes into the store file:
  - the cache process's worker does the same work everywhere (one
    prefix write a body), yet its CPU doubles (0.26 to 0.54 cpu-s/10k,
    about 54 µs a prefix write) once the burrows have CPUs of their own;
  - the burrows' workers grow from 0.83–0.92 to 1.14–1.24.
- **Cause:** ext4 lets one buffered write into a file run at a time,
  and a waiter spins while the holder runs on another CPU. A 256 KiB
  body copy holds that lock for about 31 µs.
- **Shown in isolation** (a C program writing 256 KiB `pwrite`s into
  one ext4 file, on both machines):
  - two writers on different CPUs cost 63–66 µs of kernel time a write,
    against 31 µs for one writer;
  - two writers on the same CPU cost 32 µs;
  - throughput was the same in all three, about 7.6–8.0 GB/s.
- **Throughput is not hurt:** the store fills at about 2.2 GB/s in
  every layout. The spinning burns CPUs that are otherwise idle, and
  under CPU pressure it mostly turns into sleeping (the shared layout
  costs 3.17).
- **What did not help:**
  - two stores: 3.89 against 3.91; the cache process's share fell, the
    burrows' rose;
  - one body write a store at a time per burrow (a scratch patch):
    3.83, and one burrow's fill got slower.
  Writes from different processes, and from each burrow's 4 rings,
  still overlap in each file.
- **The glibc malloc thresholds don't matter here** (3.80 tuned against
  3.82); burrow already sets them.

On a block device the spinning is gone (2026-12-13, strix-agent, the
store on a loop device: 8 GiB, `--direct-io=on`, over NVMe; same fill,
same layouts; `DEVICE=/dev/loop0 tools/bench-fill.sh`). Means of 3 rounds,
the ext4 file's from 4 rounds the same day:

| cpu-s/10k | file, 1 burrow | file, 2 burrows | device, 1 burrow | device, 2 burrows |
|---|---|---|---|---|
| total | 2.88 | 3.76 | 2.47 | 2.91 |
| cache process: its write worker | 0.23 | 0.49 | 0.06 | 0.06 |
| burrows: their write workers | 0.90 | 1.04 | 0.57 | 0.59 |
| burrows: their request threads | 1.63 | 1.97 | 1.59 | 1.96 |
| req/s | 15.6k | 25.0k | 16.5k | 26.6k |
| p99 ms | 4.6 | 2.4 | 4.0 | 2.2 |

- The write workers cost the same with one burrow or two, and less than
  on the file even with one. Through the cache process a fill costs 14%
  less CPU than on the file with one burrow, 23% less with two.
- What still grows with two burrows (+0.37) is in the burrows' request
  threads, the same on file and device: the fill spread over 8 CPUs, as
  one burrow on 8 CPUs costs too. Not the store's.
- In-process (one writer) costs 2.15 on both.

Burrow is meant to run on devices (block devices, and RAM disks for some
content), so the ext4 workarounds above are not pursued.
- A stopped burrow pins what it has reserved: open bytes count against
  `queue_bytes`, with no timeout, and a connection may take all of it,
  so other burrows' keeps are dropped meanwhile. A smaller share per
  connection is open.
- A request waiting as its connection ends now also waits for that
  connection's body writes, so it can wait past `request_timeout_ms` by
  as long as a write takes.
- An older binary stops replay at a `reserved` or `skip` record, and
  takes a filed `reserved` entry for a damaged one (a miss, dropped).

## Status (management sockets, 2026-12-13)

The first piece of the management side: each instance's own socket,
as "Management ports" describes. Built:

- `-instance NAME`: the burrow answers its management API on
  `INSTANCE_DIR/NAME/manage.sock` as well (`instance_dir`, default
  `/run/burrow`), the directory 0750 and the socket 0660. The socket is
  bound before anything else is opened, so a second burrow with the
  same name is refused first. A stale one is replaced, a file that is
  not a socket is left alone, and the socket is removed at stop.
  `src/listen.zig`'s `clearStaleUnix` does the stale check for the
  cache process's socket too.
- `GET /instance`, on the socket and the port: name, pid, the socket's
  path, the port, and the cache protocol's version. This is what `burrow
  migrate` will build its table from. A version of the binary is not
  there yet: burrow has none to report (build.zig.zon says 0.0.0).
- `-management-port PORT` overrides the config's port (0 for none):
  the instance a migration starts holds no port, since the TCP port
  moves only through `burrow migrate`.
- `tools/check-instances.sh`: two instances, their identities on the
  socket and the port, the modes, the API on the socket, a config change
  through it, the refusals (the same name, the same port, a bad name or
  port, a file in the way, a missing `instance_dir`, a path too long for
  a socket), a killed instance's socket replaced, and the sockets gone
  at stop, with clients holding connections to it. It passes on
  io_uring and on std's threads.
- The socket is bound at the very start, so connections queue until the
  burrow serves (after its stores are opened and replayed): `burrow
  migrate` waits for an answer, not for the file.

Not yet: two burrows from one config (they share the client ports:
reuseport and BPF, step 8); the TCP port's hand-over to `burrow
migrate`; config writes refused on an instance's socket during a
migration (409); `POST /retire` and idle (step 7); the instance's name
in the stats and the access log; the cache process's own socket for
its stats and commands. Two burrows started at the same moment under
one name can each take the other's socket for stale and remove it (the
cache process's socket has the same gap); a lock file in `DIR/NAME`
would close it.

## Status (step 7, retiring and idle, 2026-12-13)

Built (`src/retire.zig`), on the management socket and port:
`POST /retire`, `DELETE /retire` and `GET /retire`, and the state in
`GET /instance`. docs/management.md has the API.

- **Retiring is not draining.** `Handler.retiring` is its own flag. A
  response closes its connection under either (`closesConnections`, as
  each response starts, so clearing it never closes a connection that
  was told to stay). New connections are served (draining closes them),
  and HTTP/2 streams are answered (draining refuses them).
- **HTTP/2:** RFC 9113 §6.8's graceful shutdown. When a stream arrives
  or ends, a GOAWAY naming 2^31-1 and a PING; at the PING's ACK, the
  GOAWAY naming the last stream; once no stream is left, the connection
  ends at the watchdog's next tick (a retire cleared meanwhile included).
  Streams on their way are served: none is refused. A client that never
  answers the PING gets the last GOAWAY at a stream a second after the
  first. (A first version named the stream just served as the
  last at once; it served one stream a connection and refused the rest,
  each costing a child one of its two retries.)
- **Idle connections:** the watchdog closes one waiting in `idle` once a
  scan has seen it waiting `quiet_ms` (default 2000) unchanged since
  the retire started, by shutting its read side only. HTTP/1.1 then
  closes, and HTTP/2 sends its last GOAWAY first (`h2.Conn.run`).
  `first` is never closed while retiring.
- **One budget for closes** (`Watchdog.takeRetireClose`), refilled each
  tick at `closes_per_second` (default 1000), holding a second's worth:
  an idle connection's close, an HTTP/1.1 response's `Connection:
  close`, and an HTTP/2 connection's first GOAWAY each take one, so the
  reconnects are spread as the doc above asks. Without one, the
  connection stays open for now. An HTTP/1.1 response asks once, as it
  is written, so a later look never closes what it said stays open.
- **Idle:** client connections, background fills (`Handler.background`,
  counted around `FillJob` and `Revalidation`), and the disk's unwritten
  work (`DiskCache.unwritten`: an in-process tier's pending jobs, or a
  cache process client's own queues and waits, not the cache process's
  queue, which other burrows share) all 0.
- **Children:** a child already sends again what a parent did not
  process (refused, or past its GOAWAY: `src/parent.zig`, twice). The
  check confirms it under load.

`tools/check-retire.sh` (io_uring and std's threads; `--disk` and
`--remote` add a disk tier, in-process or on a cache process):

- HTTP/1.1: kept alive, then closed after its next answer; a new
  connection served and closed; an idle connection closed after the
  quiet spell; one not yet asking left alone, and answered.
- HTTP/2: GOAWAY on an idle connection; around a stream, GOAWAY
  2^31-1, then, after the PING, one naming it, and the end; five
  streams at once on a new connection all answered, none refused.
- Idle: withheld while a request waits on its parent, and while a body
  is read in the background. With a disk tier, a burst of 300 objects:
  the unwritten count seen rising during it (up to ~200 in-process, ~60
  on a cache process; client connections were open meanwhile, so the
  disk was not what held idle off), and idle reached once all were
  written, the cache process's client keeping no standing wait.
- The budget: at two closes a second, 20 kept-alive clients asking every
  50 ms: 7 closed in about 4 s, every one told `Connection: close` first.
- An HTTP/2 client that never answers the PING: the second GOAWAY about
  a second after the first, and the connection ends.
- `DELETE /retire` keeps alive again; the refusals; SIGTERM while
  retiring stops cleanly.
- A child over HTTP/2 under h2load (128 clients) while its parent
  retires: none failed, none errored, the child opening new connections
  to the parent meanwhile. Requests in 4 s, retiring against a control
  run with no retire: 5708 and 5580 on io_uring; 1236 and 1912 on std's
  threads (why fewer while retiring there is not measured). With the
  two-step GOAWAY nothing is refused, so this does not exercise the
  child's retry of refused streams.

Unit tests: the watchdog's quiet spell (restarted by activity and by a
new retire), its one close a scan at the budget's rate, `first` left
alone, and the read side shut with the write side open; a disk tier's
unwritten count.

Not yet: the child's retry of refused streams is not exercised by a
retire (nothing is refused now); a connection that never asks holds
idle off until the header timeout; the instance's name in
the stats and the access log; the TCP port's hand-over and `burrow
migrate` (step 8).

## Status (step 8, steering, first slice, 2026-12-13)

Built: an instance (`-instance NAME`) binds its client ports with
SO_REUSEPORT (`listen.reusePort`), so instances started from one config
share them; a burrow run alone keeps `listen.exclusive`, and neither can
join a port the other holds. `src/steering.zig` builds the classic
program (random % 100 against the shares, by group index) and attaches
or detaches it; an instance's management socket has `GET`, `PUT` and
`DELETE /steering`, and `GET /instance` gives `listened_ms`, the
listening time that orders the indexes.

`tools/check-steering.sh` (io_uring and std's threads): two instances
from one config on one port; with no program the kernel's hash (about
half each); [100, 0] all to the first; [70, 30] about 30% (116 and 114
of 400); [0, 100], set through the other instance's socket, all to it;
`DELETE` the hash again; refusals (shares not adding to 100, out of
range, `/steering` on the TCP port); a burrow run alone kept off the
instances' port; and, the first instance stopped, the second taking
index 0. Unit tests: the program's shares, run as the kernel would, and
attached to a real group (70/30 of 400, all to one, detached).

Next (since built, the next section): `burrow migrate`, the flow (shares moved, the old instance
retired, stopped at idle, a rollback), with the classic backend limited
to two instances; then the front door (dispatch, the TCP port's
hand-over, config writes). Starting and stopping instances is the
service manager's (the check scripts play it). Not checked yet: HTTPS
listeners in a group (attached to both, as built), and io_uring accepts
on a socket whose share is 0.

## Status (step 8, burrow migrate on classic BPF, 2026-12-13)

Built: `burrow migrate -cfg FILE` (`src/migrate.zig`), run for a
migration only, with commands on its own socket
(`INSTANCE_DIR/migrate.sock`); docs/management.md has the API. It finds
the instances from their sockets under `instance_dir`, orders them by
`listened_ms` (their index in the groups), and refuses more than two
(the classic program names sockets by index). `PUT /steering` takes
shares by name. `POST /move` steps the shares from one instance to the
other, retires the old one, waits for idle, stops it with SIGTERM
through a pidfd, waits for it to exit, and detaches the program, so the
new one is left alone with no program, as a burrow outside a migration.
The instances are watched through pidfds: the new one dying sends
everything back to the old (and clears its retire); the old one dying
ends the steps early, and the move ends with the new one alone.
`POST /rollback` stops a move, all to the old instance, its retire
cleared, talking to the old instance only (the new one may be the sick
one). Each call to an instance has 5 s (`call_timeout_ms`): a socket
takes connections before its burrow serves. The index order is
`listened_ms` only while no third instance has joined and left (the
kernel moves the last into a leaver's place), so `from` must have
listened first and a third is never started during a migration. The old instance keeps accepting at 0%
until it is stopped: connections queued on a closing listener are reset
(`tcp_migrate_req` 0).

`tools/check-migrate.sh` (io_uring and std's threads):

- Under load, `tools/load-client.py`: 32 HTTP/1.1 clients kept alive,
  each a request every 5 ms, reconnecting when told `Connection: close`,
  counting a request failed if it got no whole 2xx answer. A move blue
  → green (25, 50, 100, 1.5 s each, quiet 300 ms): ~50,000
  requests, none failed, blue exiting 0, green then alone with no
  program, new connections all to it. The clients' connections stay on
  blue through the steps (64 connections: the first 32, and 32 opened
  again after the retire's `Connection: close`); 40 new connections at
  50% split 17 to 28 of 40 to green. Blue and green together served
  ~44,000 of the client's requests from the move's start.
- The same through a child burrow asking over HTTP/2 (its parent
  configured `.http2`; no-store, so each request reaches the
  instances), green → cyan: ~37,000 requests, none failed, ~33,000 of
  them counted by the instances. The child sends again what a GOAWAY
  says was not processed.
- A rollback mid-move: shares back to [100, 0], the retire cleared, no
  new connection to the new instance. The new instance killed mid-move:
  phase failed, saying so, all to the old one, no program. The old
  instance killed mid-step: the move done, the new one alone with no
  program, answering every new connection.
- A third instance: `PUT /steering` refused, 409.
- The negative control: the instance holding every share killed under
  load with no move: 32 requests failed (one per client), so the check
  sees failures.

h2load is not the client for this: over HTTP/1.1 it does not reconnect
after `Connection: close` (with `-n` the rest of that client's requests
count as failed), over HTTP/2 it does not send again what a GOAWAY says
was not processed, and with `-D` the requests in flight at the end are
counted neither done nor failed. Killing an instance under h2load `-D`
showed 0 failed for that reason; `tools/load-client.py` counts it.

Not yet: the front door (dispatch to the instances' sockets, the TCP
management port's hand-over, config writes refused on instances during a
migration); a move's state survives only in `burrow migrate` (a rerun
finds the instances again but not a move in progress); the commands
are served one at a time; eBPF (more than
two instances, a readable map). Not checked yet: HTTPS listeners in a
move, and strix-agent.

## Status (step 8, the front door, passthrough, 2026-12-13)

The front door's first slice, on `burrow migrate`'s socket: any
`/instances/NAME/ENDPOINT` is passed to `INSTANCE_DIR/NAME/manage.sock`
as "How the front door dispatches" says (the method, the endpoint and
its query, the body and its media type; the answer's status, media type
and body back as they are), over a connection of its own, whole bodies
up to the management API's 16 MiB. NAME is checked as `-instance`
checks it before it touches a path (`..` is a 400); a name with no
directory is a 404, an instance that does not answer within 5 s a 503
saying so. Each connection to the front door is served on its own, so a
slow instance holds up no other command.

`tools/check-front-door.sh` (io_uring and std's threads): answers equal
to the instance socket's own, media type included; a merge patch through
to one instance, applied there; a 415 and a 404 passed back as the
instance gave them; a query kept apart from the endpoint; a bad name
(`..`, a space) 400, an unknown one 404, a killed instance 503; a socket
that takes connections and says nothing 503 after ~5 s, `GET /move`
answering meanwhile in a few ms.

Next (since built, below): config writes through the front door; then
the TCP management port's hand-over. Not planned:
`POST /instances` (starting an instance stays the service manager's).

## Status (step 8, the front door, config writes, 2026-12-13)

Built, as "Config writes" says, with one change: the front door does not
check a change itself. It asks the oldest instance, `?check`: that
instance edits the file as for a write, loads the result in full (its
caches, its plugins, the HTTPS it serves: what only an instance knows,
and nothing `burrow migrate` should load itself, the access log and the
plugins being opened as they are) and answers the file's absolute path
and bytes, writing and changing nothing (`Control.Mode.check`). The
front door then writes the file once (`control.writeAtomic`, the old one
as FILE.prev) and sends `POST /reload` to every instance, each one's
result in its answer. An instance started from another config file makes
it refuse (409): it would write one file for both. During an upgrade, the
old instance checks, and a new one that refuses the file says so in its
reload's result, keeping its config, as the doc says.

Instances refuse writes of their own meanwhile: `burrow migrate` sets
itself as each one's front door (`PUT /migration {"pid": N}`, on the
socket only), every 250 ms for instances started later. An instance
watches that pid through a pidfd, looked at as a write comes, so a
`burrow migrate` killed by -9 leaves nothing stuck. At SIGTERM it clears
them. `GET /instance` gives `front_door_pid` and `config_file`.

`tools/check-front-door.sh` (io_uring and std's threads): the front door
set on each instance; their writes refused on the socket and the TCP port
(409, saying why), a reload still taken, `?check` answering and writing
nothing; a merge patch through the front door written once (FILE.prev
kept), reloaded by both, both running it; the same patch again "no
change", the file untouched; an invalid change 400 from the check, the
file untouched; a restart-only key reported; a remap rule added (both
serve it) and removed; an instance started later set and reloaded with
the others; another config file refused; and once `burrow migrate` is
stopped, or killed by -9, writes taken by the instance again.

An instance that is alive but not answering (stopped with SIGSTOP in
the check) is reported in `reload_failed`, `status` null, the others
reloaded; a dead instance's socket left behind is skipped. A write with
a failed reload still answers 200 (docs/management.md says why).

Gaps, as built:

- An instance started during a migration takes writes of its own until
  the 250 ms loop reaches it, and longer if an instance is not answering
  (the loop waits each call's 5 s).
- A relative `remap_rules_file` is resolved against the checking
  instance's working directory (its `path` is absolute), so instances
  started from different directories would reload different remap
  files. Only the config file itself is compared.
- How long a reload takes against the 5 s a call has is not measured
  (a large rules file, many certificates).

Not yet: the TCP management port's hand-over (done since: below); an instance
refusing a reload is not exercised (it needs a config one version
accepts and another refuses); strix-agent.

## Status (step 8, the TCP management port's hand-over, 2026-12-14)

`burrow migrate` holds the TCP management port while it runs, as
"Management ports" has it, by close and bind again (not passing the
listener):

- At start it makes itself every instance's front door, then asks the
  oldest instance holding a port to let go of it (`DELETE
  /management-port` on its socket, refused without a front door set).
  The instance's main loop closes the port's listener (a handler does
  not: it would race the burrow's own stop; the ask wakes the loop, which
  otherwise looks every 50 ms) and answers once it is closed; `burrow migrate` binds it (tried for about a second) and
  serves the same commands there as on its socket. If it cannot bind,
  it hands the port back and serves the socket only; if no instance
  holds a port, likewise, and it says so. Another instance holding a
  port of its own keeps it.
- One heir, named every 250 ms (`PUT /migration {"pid", "port"}`, said
  again only when it changes): the instance the port came from while it
  is serving, else the oldest serving, never a retiring one. After a
  move that is the instance moved to.
- At SIGTERM it closes the port, then hands it to the heir (`PUT
  /management-port`; the next serving instance if the heir cannot take
  it), then clears the front doors.
- Killed by -9, it hands nothing: the heir's main loop looks at the
  front door's pidfd every 50 ms and, finding it gone, binds the port
  (tried for a second). In the check, blue answered the port again 87
  ms after the kill.
- On its port and socket, `burrow migrate` checks what the instances
  check: the Host is localhost (421), and a POST, PUT or PATCH says it is
  JSON, with a body or without (415): `POST /rollback` and a
  passed-through `POST /instances/NAME/reload` could otherwise be sent
  by any web page as a form. Each connection has 30 s, and one past 64
  at once is answered 503.

`tools/check-port-handover.sh` (io_uring and std's threads): the port
answered by the instance, then the front door (its own endpoints and the
passthrough), then the instance again after a SIGTERM; the heir told,
and told once (the port let go once over a second of registers); after
a kill -9 the heir binds it again; after a move the instance moved to is
the heir and gets the port at stop, and after a move and a kill -9 it
takes it itself; no port held at start (the socket only); a port held
by another process refused (409) and taken once free; no hand-over
without a front door; the Host and media type refusals.

Gaps, as built:

- Between the instance closing the port and `burrow migrate` binding it,
  and the other way at the end, nothing listens: a connection then is
  refused, and connections queued on the closed listener are reset.
  Measured with a loop connecting as fast as it can (about 55 µs apart),
  five starts and stops of `burrow migrate` on io_uring: refused for
  0.7 to 1.3 ms each way, and in some rounds not at all (on std's
  threads about 0.1 ms). Before the ask
  woke the main loop, handing the port back took 47 ms (the loop's
  tick) and taking it 2 to 5 ms (the ask's poll).
- Requests in flight on the instance's port when it lets go are cut
  (its connections are ended with the listener).
- Taken back after a kill -9, the port is held by the heir only: a
  third process binding it first (in the 50 ms) keeps it, and the heir
  says it could not take it back.
- Passing the listener itself (SCM_RIGHTS, as the stores' files are)
  would close the window and keep the queue; not built.

An instance's own `POST /reload` on its port takes no body and no media
type, so a web page could ask for a reload (it only reads the files
again); unchanged here.

## Status (the shared index, 2026-12-14)

A disk hit no longer needs a round trip: the cache process mirrors its
stores' indexes into shared memory, and a burrow finds the record
there, reads it from the store as before (step 6), and asks nothing.
src/shared_index.zig.

- **The table.** One memfd for the cache process
  ("burrow-cache-index"), all its stores' entries in it: open
  addressing (linear probing, deletion by moving the cluster back, no
  tombstones), sized for the stores' "up to N objects" under 3/4 full,
  64 bytes a slot (the key's hash, the entry, the store). 20,000
  objects take 2 MiB; a 1 TiB store of 64 KiB objects about 2 GiB (on
  top of the index's own hash map). A header page says the layout
  (magic, version, slot size, slots) and, for each store, its head,
  its log's bounds and the rewrite window.
- **Mirrored, not moved.** `Store.mirrorIndex` copies what the index
  holds under the store's lock, then `setEntry` and `removeEntry`
  write every change, and the head is written where it moves. The
  table holds exactly what a `locate` would read, for the store that
  owns the key (rendezvous hashing: a store that lost a key to a new
  member is not mirrored for it). A key with a write queued has no
  entry: queueing it took the entry (`cancelLocked`), so the table
  never shows an object older than the queue's.
- **One writer, a seqlock.** Stores change the table under a spin lock
  of its own (a leaf, under each store's lock); one sequence word for
  the table, odd while it changes; every word read and written
  atomically. A reader tries four times, then asks the socket. What it
  finds is checked as a located record is: header, key, seq, and the
  write limit after the read.
- **What still asks the socket.** A key not in the table (a miss, or
  queued: the cache process answers from the queue), a record that
  fails its checks, and a key with a keep, freshen or drop of this
  burrow's not yet answered (`Client.changing`, counted by slot): its
  find goes after the change on the connection, as before, so a burrow
  sees its own writes. The miss is still a round trip by design: only
  the cache process knows the queue.
- **Rewrites.** The burrow tells a record about to be written over
  from the published head and window (`StoreInfo.near`, as
  `Store.nearEviction`) and sends a `rewrite`, as after a locate; the
  cache process checks again. It does not know the cache process's
  queue (no rewrite with a write pending, or with the queue over half
  full), so it may send a body the cache process then declines: once
  for each record (`Client.rewrote`, the last seq sent by slot), not
  with every find. Not measured: neither bench's stores wrapped.
- **The protocol.** Version 5: after `stores`, an `index` frame passing
  the memfd (or none). The cache process still speaks 4, without it,
  so burrows of either version share one during a migration; a
  version-5 burrow refuses a version-4 cache process: the cache
  process is upgraded first.
- **A full probe.** A key with no free slot within 64 of its home is
  not mirrored (`Table.unplaced`, logged once): it is located through
  the socket. Under 3/4 full this is rare; not seen in the tests.
- **Counts.** `Client.shared_hits` (by store too) is added to the hits
  the cache process reports, in the burrow's stats: each burrow sees
  its own shared hits and everyone's socket hits.
- **Switches.** `skip_index` (the cache process) and `skip_shared_index`
  (the client) turn it off; `burrow cache-rtt -index 0` measures the
  locate.

Checks: shared_index.zig's tests (put, replace, remove, a cluster
moved back with wrap-around, a full probe, another layout refused,
only the owning store's entries, a reader during changes seeing whole
entries), and disk_cache.zig's: hits found in the shared index, or
located, or (control) through the socket; a find right after a keep or
drop sees it (control, `skip_change_check`: it sees the older entry);
keeps, drops and evictions while finds read (every hit is its key's);
a version-4 burrow served without the index frame, a version 3
refused; and after the keep and drop test and the churn (the stores
wrapped), the table equals the stores' owned entries, field for field.
With real binaries: 6e383ef's `cache-rtt` filled and found through
this cache process (once it found 1953 of 2000, not seen again in
twelve runs, nor with 6e383ef on both sides); this `cache-rtt` against
6e383ef's cache process is refused ("protocol version not spoken
here") and finds nothing on disk. tools/check-disk.sh --remote, check-disk-set, check-disk-tiers,
check-retire, check-steering, check-migrate, check-instances,
check-front-door, check-port-handover pass on io_uring and std's
threads.

### Measured (2026-12-14, strix-agent)

tools/bench-cache-rtt.sh as in "What a round trip costs": the stores on
ext4, ReleaseFast, 3 rounds, medians (the first round of part A slower
while the box warmed). "Located" is `cache-rtt -index 0`, the same
binary finding every record through the socket.

**Part A, a find in the client** (1 KiB; 16 KiB in brackets):

| finds in flight | shared index p50 / p99 | finds/s | client CPU, switches | cache process | located p50 / p99 | finds/s | client CPU, switches |
|---|---|---|---|---|---|---|---|
| 1 | 2.8 / 3.2 µs (4.1 / 5.0) | 345k (236k) | 2.9 µs, 0 (4.2) | 0.01 µs | 8.8 / 13.3 µs (10.3 / 17.9) | 112k (96k) | 7.5 µs, 2.5 (8.9) |
| 8 | 6.7 / 8.4 µs (10.4 / 12.7) | 1.16M (740k) | 3.4 µs, 0 (5.3) | 0.01 µs | 15.0 / 23.4 µs (19.0 / 28.7) | 518k (409k) | 6.9 µs, 0.4 (8.9) |
| 64 | 51.8 / 59.3 µs (90.9 / 111.9) | 1.19M (680k) | 3.3 µs, 0 (5.8) | 0.01 µs | 80.1 / 109.0 µs (115.8 / 159.1) | 785k (534k) | 5.1 µs, 0 (7.4) |

Misses are still a round trip (p50 6.1 µs one at a time), and cost the
client a little more: 4.9 to 5.0 µs of CPU against 4.7, the key's
SHA-256 and the probe done before asking.

**Part B, in a burrow**, the old binary (7f6a7ca) run right after on
the same box:

| | in-process | through the cache process | before (7f6a7ca): in-process, through it |
|---|---|---|---|
| 1 KiB: req/s | 424.0k | 448.8k | 414.5k, 304.3k |
| 1 KiB: p50, p99 | 47, 398 µs | 50, 380 µs | 47, 419 µs; 62, 386 µs |
| 1 KiB: burrow CPU per request | 6.4 µs | 6.1 µs, the cache process 0.0 | 6.5 µs; 9.1 µs and 0.4 |
| 16 KiB: req/s | 340.7k | 342.6k | 338.7k, 282.8k |
| 16 KiB: p50, p99 | 87, 267 µs | 93, 253 µs | 85, 267 µs; 125, 245 µs |
| 16 KiB: burrow CPU per request | 8.5 µs | 8.7 µs, the cache process 0.0 | 8.6 µs; 10.2 µs and 0.5 |

What it says:

- A disk hit through the cache process now costs the burrow what an
  in-process hit does: 1 KiB 6.1 against 6.4 µs (it was 9.1), 16 KiB
  8.7 against 8.5 (it was 10.2). The cache process does nothing for it.
- At 1 KiB it serves 6% more than the in-process tier (448.8k against
  424.0k; it served 73% of it), and at 16 KiB the same (it served 84%).
  Why it is ahead at 1 KiB is not profiled; one difference is that the
  in-process tier finds under the store's lock and the shared index
  reads with no lock.
- In the client a hit takes no context switch and 2.8 µs one at a time
  (8.8 located), and the rate with 8 in flight more than doubles.

## Steps

Decided 2026-12-12: the cache process first, shared by burrows that
listen on ports of their own (no reuseport, no BPF), and measured
against the in-process tier; the management side and migration after
that. The cache process is a process of its own, run from the burrow
binary (`burrow cache -cfg FILE`), not a separate executable.

1. **What the transport needs.** Unix-socket listen, connect and accept
   under both backends (std 0.17.1's io_uring stubs them; Io.Threaded
   has them). `sendmsg` with SCM_RIGHTS waits for the second data path.
2. **The boundary in-process.** Put the disk set's operations
   (`DiskSet`: `keep`, `freshen`, `drop` and `awaitTombstone`, `find`
   and `promote`, `lookup`, `stats`) behind an interface burrow calls,
   still in-process, with no change in behaviour. Benchmark it against
   main to show it costs nothing.
3. **The cache process, first data path.** `burrow cache` owns the disk
   set, `.disk.state` included, and a burrow given its socket (a
   `.disk` key) uses a client speaking to it in place of the
   in-process tier: framed messages with an id, whole bodies through
   the socket. tools/check-disk.sh and the disk tier's tests pass
   against it.
4. **Two burrows on one cache,** on ports of their own. Tombstones
   passed on to every burrow, with the bound; a test that an
   invalidation through one is seen through the other.
5. **Measure** against the in-process tier, as "Comparing it with the
   in-process tier" says: disk hits (disk-256k), a fill (misses that
   store), a memory hit as the control, and both burrows loaded at
   once, to see whether the cache process becomes the bottleneck.
6. **The second data path**, if step 5's numbers ask for it.

Then the management side and migration:

7. **Retiring and idle** on the management socket, with tests: retiring
   closes connections after their responses (HTTP/1.1 and HTTP/2),
   can be cleared, and idle is reported only once everything is done.
   Children retry what a retiring parent refused.
8. **Steering.** The BPF program and `burrow migrate`, run for a
   migration only, with its TCP management port taken over from the
   serving burrow (dispatch to instances, config writes and reloads
   for all of them) and the instances' Unix sockets: have the new
   instance started, move the percentage, retire the old one, have it
   stopped at idle, move back on a rollback, move everything to the
   live instance when a cache process dies, then detach the program
   and hand the port back. A rerun after `burrow migrate` is killed
   midway goes on from the pinned map. A check script that upgrades a
   burrow under load (h2load) and counts failed requests: none, and
   that the burrow left serving takes connections normally once
   `burrow migrate` has exited.
9. **Upgrading the cache process:** following the log, the hand-over,
   the writer's lock. A check that upgrades it under load and counts
   disk misses that should have been hits: none.
