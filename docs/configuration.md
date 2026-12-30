# Configuration

Configuration is ZON (Zig Object Notation, the syntax of `build.zig.zon`):
`conf/burrow.zon` and `conf/remap.zon` are examples, with the rules
files `conf/rules/` holds. Each file is one `.{ ... }` with a field for each
setting; one left out takes its default. Lists are `.{ a, b }`, choices
are enum literals such as `.consistent_hash`, and `//` starts a comment.
A field burrow doesn't know, or a value of the wrong type, is an error
with its line and column:

    burrow: config conf/burrow.zon:12:6: unexpected field 'prot'

Either file may be JSON instead, picked by its name: one ending in
`.json` is read as JSON, any other as ZON. The keys and values are the
same; enum literals are strings (`"parent_selection": "round_robin"`),
lists are arrays, and JSON has no comments. Errors give the line and
column too, and name the key:

    burrow: config conf/burrow.json:3:9: unknown field 'prot'

## Checking a config

`burrow -check -cfg FILE` reads the config and all it names, as a start
does, and exits: with 0 and a line that says so if it is good, or with 1
and the message a start would end with. It stops at the first thing wrong.

- **Checked:** burrow.zon, the remap rules, rules files, the files of
  `url_sig`, `cat`, `revalidate`, `compress` and `abuse_shield`,
  certificates and keys, `client_ca_file`, `parent_ca_file`,
  `parent_cert_file` and its key, plugins (which are loaded, and so run
  their set-up), the stores' labels and sizes, and whether the stores,
  their state file and the access log can be written.
- **Not checked:** whether the ports are free, whether another program has
  a store, what the stores hold, and whether parents answer.
- **It writes nothing** and takes no port, so it can run beside a burrow
  that serves.
- **As burrow's user, in its directory.** What can be read depends on the
  user, and relative paths on the directory. With conf/systemd's units:

```sh
cd /etc/burrow && runuser -u burrow -- burrow -check -cfg burrow.zon
```

With stores on block devices, add `-G burrow -G disk` to `runuser` for
the group the unit gives burrow.

A line starting `burrow: warning:` is of something that loads but is
likely a mistake, and leaves the exit status as it is. A start logs the
same lines, and so does a reload for the rules. They are of:

- a rule whose parent sees a query the cache key leaves out
  ([caching.md](caching.md#the-cache-key));
- a `BURROW_TEST_` environment variable, which is for burrow's own checks
  and may turn a protection off;
- a hard limit on open files (`ulimit -Hn`, systemd's `LimitNOFILE`) lower
  than burrow may need: twice `max_connections`, as each client's
  connection can take one to a parent, and 64 of its own. That is 2112 by
  default. Over HTTP/2 a client can have several requests at once, and
  need more. A lower soft limit (`ulimit -Sn`, often 1024) does not
  matter: burrow raises its own to the hard one when it starts.

Checking a config sees the variables and the limit of the shell it runs
in, not the service's.

## Disk stores

burrow's own disk tier is the `disk` field, on a store made by
`burrow -format-disk PATH [SIZE] [-avg-object BYTES] [-cache NAME] [-set SET_ID]
[-force]`: a block device (the whole device if SIZE is left out) or a
regular file (SIZE takes K, M, G or T). Formatting refuses anything with
data in its first MiB, or a store, unless `-force`; a store a running
burrow has open; and a device that is mounted or otherwise claimed. `-cache` labels the store with the cache
it serves (without it, the default cache); `-set` gives it another
store's set id, printed when that one was formatted, for a cache on
several disks ([docs/disk.md](disk.md#on-disk)):

```zig
.disk = .{ .path = "/var/cache/burrow/store" },
```

Or several stores for the one cache, each key kept on one of them:

```zig
.disk = .{
    .paths = .{ "/srv/disk1/burrow", "/srv/disk2/burrow", "/srv/disk3/burrow" },
    .state = "/var/lib/burrow/disk.state",
},
```

Keys are placed by consistent hashing (weighted rendezvous), in
proportion to each store's size, so adding a store moves to it only its
share of keys and removing one moves only its own; keys that move are
fetched again. Format each store with the first one's set id (`-set`).
Changes to the list take effect on restart. A store that won't open is
left out (logged) and its keys go to the others. A store that comes back
after the others ran without it rejoins empty, so it can't serve copies
the others replaced or invalidated meanwhile: the state file (keep it on
a disk that is not one of the stores') records which run each store was
last part of, and if it is lost, every store starts empty once. See
[docs/disk.md](disk.md#several-stores).

Or several disk tiers, each its own stores behind its own cache, which
remap rules choose with `cache_name`: say, NVMe for most objects and a
RAM disk for live ones:

```zig
.disks = .{
    .{ .paths = .{ "/dev/nvme0n1", "/dev/nvme1n1" }, .state = "/var/lib/burrow/nvme.state" },
    .{ .name = "live", .path = "/dev/ram0" },
},
```

and in the remap rules, `.cache_name = "live"` on the rules for live
objects. Each entry takes the keys below; `.disk` is shorthand for one
entry, and both together are refused. Each named cache gets
`file_mem_bytes` of memory in front of its tier (the default cache keeps
`cache_size_bytes`). burrow refuses to start on two tiers for one cache
(given by `name`, or by their stores' labels), and on a store or state
file named by two tiers. See
[docs/disk.md](disk.md#several-disk-tiers).

| Key | Description |
| --- | --- |
| `path` | The store. |
| `paths` | Several stores, instead of `path`: one set (same set id and label). |
| `state` | The set's state file; needed with `paths`. |
| `name` | The `cache_name` remap rules use for this tier: `""` puts it behind the default memory cache; another name gets a memory cache of its own (`file_mem_bytes`). Not given, it is the store's label (`-format-disk -cache`); given, burrow refuses to start on a store labelled otherwise. |
| `queue_bytes` | Objects waiting to be written, for each store (default 256 MiB); past it, a new object waits for room (`queue_wait_ms`). Responses written as they arrive (`max_streamed_bytes`, sliced blocks) take at most half. |
| `queue_wait_ms` | How long a write may wait for room in the queue (an object kept, or a piece of a response written as it arrives) before it is dropped or cut short (default 30000; 0: not at all). Meanwhile the fill, and the clients it feeds, go at the drive's speed rather than lose the object. The limit is for a drive that stopped, not one that is slow. |
| `checkpoint_interval_s` | Seconds between checkpoints of the index (default 60): what was written since the last one is replayed at start. |
| `rewrite_window_pct` | A disk hit whose object is within this percentage of the store ahead of the writer, soon overwritten, is written again, and so is an object served from memory (default 25; 0: never). Those from memory are at most half of what is written. |
| `max_streamed_bytes` | The largest response written to disk as it arrives, in fragments (docs/index-size.md, step 7B): a storable 200 to a GET, of known length, too large for memory and shared through a window. 0 (the default): none. At most half the store. A hit on such an object is sent from the store a fragment at a time (step 7C), each checked before it is sent, and never kept in memory. |
| `verify_bodies` | Check every body read from the store against its CRC before sending it (default true). Off, a disk hit costs less CPU (256 KiB disk hits went from about 35k to 43k requests/s), but a body damaged on disk, or overwritten by a write torn in a power cut, is served as it reads. Record headers, keys and metadata are checked either way. |

Lookups go to memory, then this tier, then the parents; a hit here is
read whole and checked before it is sent, and kept in memory if
admission allows (sent in pieces if there is [no room for
it](caching.md#memory-for-responses-being-sent)); one stored in fragments (`max_streamed_bytes`) is
sent a fragment (1 MiB) at a time, each read whole and checked first,
and a fragment that fails its check cuts the response short (the
connection closed, or the h2 stream reset), unless it is the first one
needed: then nothing has been sent, and the request is a miss. `-avg-object` (default 64K) sizes the
index: a store holds at most SIZE / BYTES objects, oldest written going
first. A request that invalidates a key (a POST, say) is answered once
the store's record of that is written, so a crash does not undo it; a
power cut can, until the next checkpoint. See
[docs/disk.md](disk.md).
