<!--
    Licensed to the Apache Software Foundation (ASF) under one
    or more contributor license agreements.  See the NOTICE file
    distributed with this work for additional information
    regarding copyright ownership.  The ASF licenses this file
    to you under the Apache License, Version 2.0 (the
    "License"); you may not use this file except in compliance
    with the License.  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing,
    software distributed under the License is distributed on an
    "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
    KIND, either express or implied.  See the License for the
    specific language governing permissions and limitations
    under the License.
-->

# burrow

burrow is an HTTP caching proxy (RFC 9111): Apache Traffic Control's grove
rewritten in Zig (0.17.1), in progress. It is not compatible with Go grove,
whose source (`~/master/grove`, branch `zig-port` for this history) is the
reference for the port. burrow has a disk tier of its own
([docs/disk.md](docs/disk.md)): every object the memory cache keeps is
written through to a store burrow formats, and read back from it after
memory lets it go or burrow restarts.

burrow links the system OpenSSL 3 (libssl and libcrypto) for HTTPS, and
the system PCRE2 (libpcre2-8, with JIT) for the patterns in
[rules files](#rules).

```bash
zig build                          # zig-out/bin/burrow
zig build -Doptimize=ReleaseFast
zig build test                     # unit tests
./zig-out/bin/burrow -cfg conf/burrow.zon
./zig-out/bin/burrow -check -cfg conf/burrow.zon   # only says whether it would start
./zig-out/bin/burrow -format-disk /var/cache/burrow/store 100G
tools/check-config.sh              # burrow -check, against what a start says
tools/check-disk.sh                # the disk tier, end to end
tools/check-cache.sh               # stale-while-revalidate and Vary, end to end
tools/check-compress.sh            # compression: codings, copies, ranges, revalidation
tools/check-hold.sh                # a parent that holds its answer back, through two tiers
tools/check-targets.sh             # request targets and Host: no client picks the parent
tools/check-rules-keys.sh          # rules' cache keys without some parameters, and parent keys
tools/check-management.sh          # the management port, end to end
tools/check-https.sh               # HTTPS: certificates, kTLS, parents over TLS
tools/check-fingerprints.sh        # JA3 and JA4 of TLS clients: log, rules, reload
tools/check-shield.sh              # limits on client addresses: 429, close, block, reload
tools/check-h2-parent.sh           # HTTP/2 to parents: ALPN, prior knowledge, mismatches
tools/check-h2-origins.sh          # HTTP/2 to a misbehaving parent, and to nghttpd
zig build plugins && tools/check-plugins.sh   # plugins, end to end
tools/check-rules-conn.sh          # rules' reads of connections and the remap rule
tools/vm-systemd.sh                # conf/systemd's units, in a virtual machine (qemu)
```

The checks run burrow as it would run (io_uring); `BURROW_IO=threaded`
in their environment checks the threaded way.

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

burrow's own disk tier is the `disk` field, on a store made by
`burrow -format-disk PATH [SIZE] [-avg-object BYTES] [-cache NAME] [-set SET_ID]
[-force]`: a block device (the whole device if SIZE is left out) or a
regular file (SIZE takes K, M, G or T). Formatting refuses anything with
data in its first MiB, or a store, unless `-force`; a store a running
burrow has open; and a device that is mounted or otherwise claimed. `-cache` labels the store with the cache
it serves (without it, the default cache); `-set` gives it another
store's set id, printed when that one was formatted, for a cache on
several disks ([docs/disk.md](docs/disk.md#on-disk)):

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
[docs/disk.md](docs/disk.md#several-stores).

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
[docs/disk.md](docs/disk.md#several-disk-tiers).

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
admission allows; one stored in fragments (`max_streamed_bytes`) is
sent a fragment (1 MiB) at a time, each read whole and checked first,
and a fragment that fails its check cuts the response short (the
connection closed, or the h2 stream reset), unless it is the first one
needed: then nothing has been sent, and the request is a miss. `-avg-object` (default 64K) sizes the
index: a store holds at most SIZE / BYTES objects, oldest written going
first. A request that invalidates a key (a POST, say) is answered once
the store's record of that is written, so a crash does not undo it; a
power cut can, until the next checkpoint. See
[docs/disk.md](docs/disk.md).

The cache key is the remapped URL (the first parent's URL plus the request
path, with the query string if `query_string.cache` is set), as ATS keys
on the URL after its own remap.

## Rules

A rules file (burrow rules) changes requests and responses on their way
through: headers to the parent and to the client, the path and query asked
for, the cache key, and answers burrow gives itself, such as redirects.
`rules_file` in remap.zon attaches one, at the top level for every rule,
or in a rule for that rule (run after the top-level one):

```zig
.rules_file = "rules/edge.zig",
.rules = .{
    .{
        .name = "www",
        .from = "http://www.example.com",
        .rules_file = "rules/www.zig",
        .to = .{.{ .url = "http://10.0.0.5" }},
    },
},
```

```zig
const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().eql("health")) {
        req.respond(200, "ok\n", "text/plain");
    }
}

pub fn send_response(resp: burrow.ClientResponse) void {
    resp.setHeader("X-Cache", burrow.cacheStatus());
}
```

Files are checked whole when they load: one with an error stops burrow at
startup, and a reload keeps the running rules. Hooks run before the cache
lookup (`remap`), on each request to a parent (`send_request`), on the
parent's response before it is stored (`read_response`), and on every
response to a client (`send_response`). The language, its limits, and
what burrow leaves out of it are in [docs/rules.md](docs/rules.md).

## Plugins

A plugin does what a rules file does, in Zig compiled to a shared library:
for what the rules language cannot express. `plugins` in remap.zon lists
them, at the top level for every rule or in a rule for that rule, each a
file in burrow.zon's `plugin_dir` with a config string for its instance:

```zig
.plugins = .{.{ .file = "auth.so", .config = "keys=/etc/burrow/keys" }},
```

A reload loads a fresh copy of each library, so a rebuilt one takes effect
for new requests; requests already running finish on the old copy, which
is unloaded when the last of them ends. A rules file can also run one
where its rules choose, with `burrow.plugin`. A plugin can also change
response bodies, as they arrive, before burrow stores them. Writing one,
the hooks and what they can do are in [docs/plugins.md](docs/plugins.md).

## HTTPS

With `cert_file` and `key_file` in burrow.zon (PEM; both or neither),
burrow also serves HTTPS on `https_port` (default 443; 0 turns it off),
with the same rules: a rule's `from` names the scheme it matches
(`https://host:port`). TLS 1.2 and 1.3; no renegotiation. ALPN (RFC
7301) picks `h2` when [HTTP/2](#http2) is on and the client offers it,
else `http/1.1`; a client offering only protocols burrow doesn't serve
(say, only `h2` with HTTP/2 off) is refused with a
`no_application_protocol` alert, and one offering none gets HTTP/1.1.

```zig
.https_port = 443,
.cert_file = "/etc/burrow/default.pem", // the chain: certificate, then intermediates
.key_file = "/etc/burrow/default.key",
```

Keys must not be encrypted (burrow does not ask for a passphrase).

OpenSSL encrypts responses. With `.ktls = true` the kernel does (kTLS),
where it can: with Linux's `tls` module loaded (`modprobe tls`; burrow
can't load it) and a cipher the kernel has (AES-GCM, ChaCha20-Poly1305);
otherwise OpenSSL still does. OpenSSL makes the handshake; after it, a
response's head and body go to the socket in one write, as for plain
HTTP, and the kernel makes the records. Requests are still decrypted by
OpenSSL. It is off because it took more CPU where it was measured (a
Ryzen AI Max+ 395, Linux 7.3, AES-256-GCM, HTTP/1.1 on io_uring): 48%
more for a 1 MiB response and 23% more for a 64 KiB one, and the same for
1 KiB. Over HTTP/2 that was 28% and 24%. A Ryzen 5 3600 was much the
same, and ATS takes more CPU with it too
([docs/benchmarks.md](docs/benchmarks.md#kernel-tls)). A network card that
encrypts may differ, so measure there before turning it on. A reload
applies it to new connections.
`/proc/net/tls_stat`'s `TlsTxSw` counts the connections the kernel took.

A rule can have its own certificate, chosen by the name the client asks
for (SNI): the first rule's certificate that covers the name (as
`X509_check_host` decides: its subject alternative names, wildcards
included) is used, else the default one, also for a client that sends
no name.

```zig
.{
    .name = "media",
    .from = "https://media.example.com",
    .certificate_file = "/etc/burrow/media.pem",
    .certificate_key_file = "/etc/burrow/media.key",
    .to = .{.{ .url = "http://10.0.0.6" }},
},
```

The handshake counts against `client_header_timeout_ms`, from the
accept. A connection ends with close_notify (RFC 9112 §9.8), except
after an error, such as a response cut short: its absence then tells the
client so. A reload reads every
certificate again, so a renewed one takes effect on SIGHUP; a certificate
that does not load, or a key that does not match, keeps the running
config. Connections keep the certificate they started with. Turning
HTTPS on or off, or changing `https_port`, takes a restart.

## Signed URLs

`.url_sig = "conf/vod-keys.zon"` in a remap rule refuses URLs not signed
with a key in that file, or whose time is past. The signatures are those
of Apache Traffic Server's `url_sig` plugin; `burrow -sign-url` makes them
and `burrow -new-url-keys` makes the keys. See
[docs/url-sig.md](docs/url-sig.md).

## Common Access Tokens

`.cat = "conf/vod-cat.zon"` in a remap rule lets a request through only
with a Common Access Token (CTA-5007-B) signed by an issuer in that file,
whose claims (time, URL, method, network, country) allow the request. A
token can be bound to its client's key (DPoP, RFC 9449). `burrow -sign-cat`
makes tokens. See [docs/cat.md](docs/cat.md).

`.revalidate = "conf/www-revalidate.zon"` in a remap rule has stored
responses validated before their time, by regular expression. The rules go
to the edge tier, which passes them up, signed, with its requests;
`burrow -sign-revalidate` makes them. See
[docs/revalidate.md](docs/revalidate.md).

## TLS fingerprints

`.tls_fingerprints = .{ .ja3, .ja4 }` names each HTTPS client's TLS
software by the ClientHello it sends (a port of Traffic Server's
jax_fingerprint plugin): JA4 stays the same when a client shuffles its
extensions, as browsers do; JA3, the older one, does not. They go in the
[access log](#access-log), and to rules files (`burrow.ja3()`,
`burrow.ja4()`) and plugins (`txn.tlsFingerprint("ja4")`), which can pass
them to the parent in a header, or refuse a client by one. Off by default.
See [docs/abuse-shield.md](docs/abuse-shield.md).

## Abuse shield

`.abuse_shield = "conf/shield.zon"` (or `.json`) limits each client address's
rate of requests, connections and HTTP/2 errors, and can refuse TLS clients
by fingerprint: a port of Traffic Server's abuse_shield plugin. Clients over
a limit are logged, answered 429, closed or blocked for a time, as its rules
say; tiers below this one belong in `trusted`. Off by default. The file and
what it does: [docs/abuse-shield.md](docs/abuse-shield.md).

## Compression

`.compress = "conf/www-compress.zon"` in a remap rule compresses its
text responses (a port of Traffic Server's compress plugin): each client
gets zstd, gzip or br, whichever it accepts best, from a stored copy for
that coding, so a hit costs no compression. The parent is asked for the
plain body. A Range request gets the plain copy. zstd and br need the
system's libzstd and libbrotlienc. See [docs/compress.md](docs/compress.md).

## HTTP/2

`.http2 = true` serves HTTP/2 (RFC 9113) to clients: over HTTPS to those
that ask for it (ALPN `h2`), and over plain HTTP to those that start with
its preface (prior knowledge, §3.3; there is no `Upgrade: h2c`). It is
off by default; a reload turns it on or off for new connections.
Requests go through the same rules and cache as HTTP/1.1's; a parent
asked over HTTP/1.1 gets `Host` from `:authority` and cookies joined
into one field (§8.2.3). Parents can be asked over HTTP/2 too: see
[HTTP/2 to parents](#http2-to-parents).

Each request (stream) is served on a task of its own, at most
`http2_max_concurrent_streams` (default 100) at once per connection
(more are refused, `REFUSED_STREAM`, for the client to retry; a reload
takes up a change for new connections). Malformed requests (§8.1.1: upper-case names, connection
fields, a body unlike its `content-length` and the rest) are reset, and
broken frames end the connection with RFC 9113's error codes. Header
lists over 64 KiB are answered 431. The client timeouts apply per
stream (`client_body_timeout_ms`, `client_write_timeout_ms`: a response
stalled on the client's flow-control window is reset) and per connection
(`client_idle_timeout_ms` while no stream is open,
`client_header_timeout_ms` for the preface). A shutdown sends GOAWAY
once the streams in progress finish, and at once on an idle connection, as
the idle timeout does; the connection is closed when the client closes it,
or 1 s later (sooner if `shutdown_timeout_ms` would pass). A request that
crossed the GOAWAY is refused for the client to retry (§6.8). DSCP and
SO_MARK are the connection's: the last stream to set them wins. `tools/check-h2.sh`
checks it end to end, with curl, nghttp, h2load and frames of its own.

## HTTP/2 to parents

Each `to` in remap.zon says how its parent is asked, with `protocol`:

```zon
.to = .{
    .{ .url = "https://mid.example", .protocol = .http2 },
},
```

| `protocol` | `https://` parent | `http://` parent |
|---|---|---|
| `.auto` (the default) | ALPN offers `h2` and `http/1.1`; the parent chooses (RFC 7301) | HTTP/1.1 |
| `.http2` | ALPN offers `h2` alone | HTTP/2 by prior knowledge (RFC 9113 §3.3) |
| `.http1` | HTTP/1.1, no ALPN | HTTP/1.1 |

Over HTTP/2, each io_uring thread has a connection of its own to each
parent, which carries that thread's requests to it, each on a stream of
its own (with `BURROW_IO=threaded`, there are as many connections as
cores, at most 64, taken in turn). The first request to need one makes
it, and the thread's others wait for it; past the parent's
`SETTINGS_MAX_CONCURRENT_STREAMS`, requests wait for a stream to end. Both
waits count against the connect timeout; no extra connection is made. A
parent that chose HTTP/1.1 under `.auto` is asked over HTTP/1.1 for the
next 5 minutes without waiting, then asked again.

A connection is closed (GOAWAY first) once no stream has been open on it
for `parent_request_idle_connection_timeout_ms`; once the parent sent
GOAWAY and its last stream ended (the next request makes a new one); or
once the parent has been silent for 10 s and then leaves a PING
unanswered for 5 s (its streams fail, and are retried as their method
allows). Idle connections are pinged too, every 10 s until they close. A shutdown sends GOAWAY on each. A reload changes nothing here:
a rule's new `protocol` applies to its next requests, and connections to
parents no longer named close when idle.

- **A parent that doesn't speak HTTP/2** under `.http2` (ALPN chose
  nothing, or refused `h2` alone; or its answer to the preface wasn't
  HTTP/2) fails that attempt before anything is sent, like an unreachable
  parent: the retry goes to the next parent, whatever the method, and the
  client gets 502 when none answer. The stats count it as
  `protocol_mismatch`, and stderr says which parent.
- **Requests the parent refuses unprocessed** (`REFUSED_STREAM`, or
  streams above a GOAWAY's last) are sent again, up to twice, whatever
  the method (RFC 9113 §8.7): on the same connection, or on a new one
  if the parent is going away; then on the next parent (`unprocessed` in
  the stats).
- **Fields.** Those of the connection only (`Connection` and what it
  names, `Keep-Alive`, `Transfer-Encoding`, `TE` but `trailers`,
  `Upgrade`) are not sent; `Host` goes as `:authority` (a rules file's
  `Host` too); names are lower-cased. Responses with fields HTTP/2 has no
  place for, or a body unlike their `content-length`, fail as malformed.
- **Timeouts** are as for HTTP/1.1, per request: a timed-out request ends
  its stream (`RST_STREAM`), not the connection. A connection whose
  parent stops reading what burrow sends ends after 60 s without
  progress.
- **Through a proxy**, an `https://` parent's tunnel carries HTTP/2 as it
  would directly; an `http://` parent's proxy gets HTTP/1.1, so
  `.http2` there is refused when the rules load.
- Server push is never taken (`SETTINGS_ENABLE_PUSH` 0).

`tools/check-h2-parent.sh` checks it end to end, burrow asking burrow;
`tools/check-h2-origins.sh` asks `tools/h2-bad-origin.py`, a parent
that breaks the rules on purpose (refused streams, GOAWAY, resets and
closes mid-body, malformed responses, DATA past the window, one stream at
a time), and nghttpd. `tools/bench-h2-parent.sh` measures HTTP/1.1
against HTTP/2 between two burrows (docs/benchmarks.md).

## Checking a config

`burrow -check -cfg FILE` reads the config and all it names, as a start
does, and exits: with 0 and a line that says so if it is good, or with 1
and the message a start would end with. It stops at the first thing wrong.

- **Checked:** burrow.zon, the remap rules, rules files, the files of
  `url_sig`, `cat`, `revalidate`, `compress` and `abuse_shield`,
  certificates and keys, `parent_ca_file`, plugins (which are loaded, and
  so run their set-up), the stores' labels and sizes, and whether the
  stores, their state file and the access log can be written.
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

## Reload and shutdown

`SIGHUP` reads burrow.zon and the remap rules again. If either fails to
parse, or a rule names a cache that does not exist, burrow logs why and
keeps running with what it had. Requests already in progress finish with
the rules and settings they started with; new ones use the new ones.

A reload takes up the remap rules (and the `stats` lists, and the
rules files, `url_sig`, `cat`, `revalidate` and `compress` files they name), plus these
burrow.zon keys: `remap_rules_file`, `access_log` (its file is opened
again), `request_cache_control`,
`heuristic_*`, `stats_path`, `concurrent_rule_requests`,
`connection_close`, `http2`, `tls_fingerprints`, `abuse_shield` (its file is read again; counts and blocks are kept), `http2_max_concurrent_streams`,
`parent_request_timeout_ms`,
`parent_response_header_timeout_ms`, `client_*_timeout_ms`,
`shutdown_timeout_ms`, `max_object_bytes`, `share_window_bytes`, and
`cert_file` and
`key_file` (with the certificates themselves). The management port's
`POST /reload` does the same. Any other key that
changed (the port, cache sizes,
admission, `disk`, `max_connections`, `cat_replay_tokens`, the parent connection pool) is
named in the log as needing a restart, and keeps its running value. The
caches are kept across a reload, and so are the stats: a parent's counts
carry over while a rule of the same name still has it (the stats list
only the current rules' parents). A per-rule concurrency limit starts
again from the new rules, so for a moment both old and new limits count.

`SIGTERM` or `SIGINT` shuts down gracefully:

1. The listener closes, so new connections are refused.
2. Connections waiting for a request (kept alive, or just accepted with
   nothing sent) are closed within about 0.1 s (RFC 9112 §9.5). So are
   connections still in the kernel's accept queue.
3. Requests in progress finish; their responses carry `Connection:
   close` (RFC 9112 §9.6) and their connections then close.
4. burrow exits 0 once every connection is closed.

`shutdown_timeout_ms` (default 60000; 0 for no limit) bounds step 3.
When it passes, or on a second `SIGTERM` or `SIGINT`, every client
connection is shut down; if requests are still waiting on a parent a
second later, burrow exits 1 without waiting for them.

### Restarting without closing the port

`SIGUSR2` restarts burrow in place (docs/fast-restart.md): it starts a
new burrow, the binary at the path it was started by (a new one, if it
was replaced) with the same arguments, and hands it the listening
sockets. Once the new one accepts, the old one stops accepting and
drains as above, and no connection is refused. Invalidations made by
requests still running on the old one reach the new one before they
are answered. The new burrow serves at once, from memory and the
parents. The old burrow passes it its stores too: once the new one
accepts, the old one writes what it has queued and a checkpoint, then
writes nothing more, and the new one's disk tiers open them while the
old one still drains (its hits from them are checked against what the
new one writes over, and are misses where it did). Keys changed
meanwhile are dropped from a tier before it serves. Until then they are
kept in a file too (`.state`'s name and `.noted`, or the store file's
without `.state`), so that a crash does not lose them. A store on a
block device has no such file unless `.state` is set. If the new burrow cannot start (a config that no longer parses,
a store of another set), it is stopped, the old one goes on, and the
log says why. If it dies while the old one still drains, the old one
takes over again, with its own config, an empty memory cache and the
stores; once the old one has ended, it is for a supervisor (systemd's
`Restart=`) to start burrow again. While a disk tier is still opening, or while the burrow
that handed over to this one still drains, `SIGUSR2` is refused (the
log says so; send it again).

Sockets may also be passed in, as systemd's socket activation does
(`LISTEN_FDS`, `LISTEN_PID`): a listening TCP socket on the port of
`port`, `https_port` or `management_port` is used rather than a new
one (the management port's must be bound to loopback). Then the port
stays open across any restart, a crash included: connections wait in
the backlog. For systemd, burrow sends `READY=1` as it serves (`Type=notify`), and
at a `SIGUSR2` the old burrow names the new one as the main process
(`MAINPID=`), so `ExecReload=/bin/kill -USR2 $MAINPID` restarts it in
place.

### Under systemd

`conf/systemd` has the units: `burrow.socket` holds the ports, and
`burrow.service` runs `/usr/local/bin/burrow` with
`/etc/burrow/burrow.zon` as the user `burrow`. As root:

```sh
install -D -m 644 conf/systemd/burrow.sysusers /etc/sysusers.d/burrow.conf
systemd-sysusers                       # the user
install -m 644 conf/systemd/burrow.service conf/systemd/burrow.socket /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now burrow.service  # and burrow.socket with it
```

The ports in `burrow.socket` (80, as it comes; 443 is there, commented
out) must be those of `burrow.zon`, whose key files the group `burrow`
must be able to read. Stores go in `/var/cache/burrow`, made as that user
(`runuser -u burrow -- burrow -format-disk /var/cache/burrow/store 100G`),
`.state` files in `/var/lib/burrow` and logs in `/var/log/burrow`: the
rest of the system is read-only to burrow. For a store on a block device,
format it as root, name it by a path that stays
(`/dev/disk/by-id/...`), set `.state`, and uncomment
`SupplementaryGroups=disk` in `burrow.service`: without it burrow does
not start, and the log says `AccessDenied`.

| | |
|---|---|
| `systemctl reload burrow` | A new burrow takes over in place (`SIGUSR2`, above): for a new binary, or a config key that needs a restart. No request fails. |
| `systemctl kill -s HUP --kill-whom=main burrow` | The config, rules and certificates are read again by the same burrow. |
| `systemctl restart burrow` | Requests in progress finish, then burrow starts again. New connections wait meanwhile, up to `shutdown_timeout_ms`: prefer `reload`. |
| `systemctl stop burrow.socket burrow.service` | Both: with the socket alone, the next connection starts burrow. |

The [management port](#management-port) can't save a change under these
units: `/etc/burrow` is read-only to burrow, and a `PUT` or `PATCH` of the
config or the rules is a 500. To allow it, give burrow the directory
(`chown burrow: /etc/burrow`), and the unit a drop-in
(`systemctl edit burrow.service`), then restart. A burrow that is broken
into could then change its config too.

```ini
[Service]
ReadWritePaths=/etc/burrow
```

`systemctl reload` runs [`burrow -check`](#checking-a-config) first: with a
config burrow refuses, or a binary that does not run, it fails, the log
(`journalctl -u burrow`) says why, and the old burrow goes on. Past the
check it returns before the new burrow has taken over. Should that one
still not start, say because a new port is taken, the old one goes on too,
and only the log says so: `handed over to PID`, or why not.

After a crash systemd starts burrow again, for as long as it takes, and new
connections wait; only requests in progress are lost.

`tools/vm-systemd.sh` checks all this under systemd 257, in a virtual
machine (Debian 13): over HTTP and HTTPS, with the store a file and a
block device.

Each port is burrow's alone. A second burrow started on a port another
process listens on (`port`, `https_port` or `management_port`) exits
with `AddressInUse` rather than silently taking half the connections. A
restart binds at once, even while the old process's connections linger
in TIME_WAIT. So a restart is stop, then start: there is no overlap
where both serve.

burrow serves connections on io_uring fibers (src/io_uring.zig): one
worker thread per CPU it may run on, each with its own ring, switching
between connections as their I/O completes. Responses that OpenSSL
encrypts (all, without `.ktls`) go to the socket without the ring while
it has room, about 64 KiB at a time, and at most 256 KiB before the
thread's other connections run. New connections go to the threads in
turn and each stays on its thread, the origin fetches it makes too;
nothing moves a connection later, so a few heavy ones on one thread
leave it busier than the rest. Host names (parents, proxies) are looked up with the system's resolver on a thread of their
own, so a slow lookup holds up no other connection. A disk store on
tmpfs is slower this way, since io_uring passes buffered reads of tmpfs
files to kernel workers: keep it on a disk filesystem.

`BURROW_IO=threaded` in burrow's environment serves each connection on a
thread of its own instead, and so does burrow where io_uring is
unavailable (an old kernel, `kernel.io_uring_disabled`, a container's
seccomp filter), saying so in the log; `BURROW_IO=uring` makes that an
error instead. The threaded way costs more kernel time per request
(about 1 µs per 1 KiB memory hit, 2 µs per 64 KiB; misses about 30% more
CPU) and has a longer tail with many connections per CPU. Its threads
are kept for reuse once started, and burrow starts `start_threads` of
them (default 64, at most `max_connections`) when it starts: starting
many at once, as a burst of new connections would, costs their first
requests several milliseconds each.

## Timeouts

Parent timeouts:

| Key | Where | Description |
| --- | --- | --- |
| `parent_request_timeout_ms` | burrow.zon (default 30000) | Time to connect to a parent, TLS handshake included. |
| `timeout_ms` | remap.zon: the top level, a rule, or a `to` | Time for one parent request, from connecting to the last byte of a body read whole before it is sent (up to 256 KiB, or chunked). A body sent as it arrives ([Large responses](#large-responses)) has `timeout_ms` to its response head and then for each read to make progress, with no bound on the whole (a slow parent that keeps sending, or slow clients, may make it take longer). The most specific level wins. |
| `parent_response_header_timeout_ms` | burrow.zon (default 0: none beyond `timeout_ms`) | Time from having a connection, new or taken from the pool, to the parent's whole response head; sending the request is included. |
| `header_timeout_ms` | remap.zon: the top level, a rule, or a `to` | Overrides `parent_response_header_timeout_ms` (0 turns it off there); the most specific level wins. |
| `parent_request_idle_connection_timeout_ms` | burrow.zon (default 30000) | How long an idle pooled connection to a parent is kept for reuse (0 for no limit). Keep it below the parents' own keep-alive time. |

Before a pooled connection is reused, burrow checks that the parent has
not closed it meanwhile (a non-blocking peek at the socket, on Linux), so
a parent with a short keep-alive does not cost a failed request. A parent
that closes a connection at the very moment it is reused (or any closed
connection, on other systems) still fails the request: GET and HEAD are
sent again, but a POST gets 502, since it is never sent twice. Expired idle connections are closed within
about a second of the next request finishing.
`parent_request_max_idle_connections` (default 100) caps idle connections
across all parents.

The header clock stops only at the final response head: 1xx interim
responses do not stop it. If a GET or HEAD is re-sent because a pooled
connection turned out dead, the clock keeps running from the first
connection.

When a connect, header or request timeout passes, the request is canceled, its
connection dropped, and the next parent is tried (up to `retry_num` retries). If every parent
timed out the client gets 504 (502 when they refused or failed), or a stale
cached copy where RFC 9111 allows serving stale.

`retry_num` and `retry_codes` are set at the top level of remap.zon or in
a rule, the rule's winning. A retry moves on to another parent, so they
belong to the rule, not to a parent: one set in a `to` is refused when
the rules load.

Client timeouts, all in burrow.zon (0 for none):

| Key | Default | Description |
| --- | --- | --- |
| `client_idle_timeout_ms` | 60000 | Waiting for the next request on a kept-alive connection. The connection is closed; over HTTP/2, a GOAWAY goes first, up to 1 s before. |
| `client_header_timeout_ms` | 30000 | Receiving a request head, from its first byte (from the accept for a connection's first request). An absolute limit, so a head trickled a byte at a time still ends. The client gets 408. |
| `client_body_timeout_ms` | 60000 | Receiving a request body: the longest time without progress. The client gets 408, and nothing is sent to the parent. |
| `client_write_timeout_ms` | 60000 | Sending a response: the longest time without progress (bytes the client acknowledges, from the kernel), so a slow client that keeps reading is not cut off, however large the response. |

While a request waits on a parent (or on another request's fetch of the
same URL), no client timeout runs; the parent timeouts bound it. One
watchdog task checks every connection's deadline about ten times a second
and shuts the socket down when one passes, which wakes the connection's
blocked read or write. Connections close in stages (RFC 9112 §9.6): the
send side first, then up to 2 s of draining, to make it less likely that
a TCP reset loses the last response (after a 408, whose receive side is
already shut, a client still sending may see a reset anyway). A
connection that sends nothing before the head timeout is closed without a
response. A body shorter than its Content-Length is refused
with 400, never forwarded.

`CONNECT` gets 501 and the connection is closed: burrow is a reverse proxy
and does not tunnel.

burrow asks only the parents its rules name, whatever a client sends. A
request target may be a path (`/a?b`) or a whole URL (`http://host/a?b`,
whose host then counts in place of the Host field's, RFC 9112 §3.2.2).
Anything else, a Host field that is not a host and port, two of them, or
none in HTTP/1.1 gets 400 and the connection is closed; a whole URL of
another scheme than the connection's gets 421. A rule's `from` must be
`http://` or `https://` and a host, with a port and path if any, and
matches that host and port whole: `http://www.example.com` is not a match
for `www.example.com.other.test`, nor for `www.example.com:8080` (a port
that is the scheme's own may be given or left out, on either side). Past
the host, `from` is a literal prefix. What follows it goes after the
parent's URL, always as a path: a `/` is put between where neither has
one.

## HTTPS parents

A parent whose `url` is `https://` is asked over TLS (1.2 or 1.3), on
OpenSSL as for clients. Its certificate must be trusted by the system's
CAs (OpenSSL's default locations; `SSL_CERT_FILE` or `SSL_CERT_DIR` in
burrow's environment replace them) or by a CA in burrow.zon's
`parent_ca_file` (PEM, trusted as well; a restart takes up a change), must name the parent's host, and is
checked against the clock at every handshake. A parent named by an IP
address must have it in its certificate; a name is also sent as SNI.
TLS connections are kept open and reused, as plain ones are, up to
`parent_request_max_idle_connections` idle and for
`parent_request_idle_connection_timeout_ms`.

A handshake that fails, such as for an untrusted certificate, fails that
attempt like an unreachable parent, and burrow's stderr says why
(`burrow: TLS with parent host:443: self-signed certificate`).

## Parents through a proxy

A parent in `remap.zon` can be asked through a forward proxy:

```zon
.to = .{
    .{ .url = "http://origin.example", .proxy_url = "http://user:secret@proxy.example:3128" },
},
```

- **How it's sent to an `http://` parent.** burrow connects to the proxy
  and sends the request with the parent's URL as its target (`GET
  http://origin.example/a HTTP/1.1`, RFC 9112 §3.2.2). Connections to the
  proxy are kept open and reused like a parent's.
- **To an `https://` parent**, through a tunnel: burrow asks the proxy for
  one with `CONNECT origin.example:443` (RFC 9110 §9.3.6), then speaks TLS
  with the parent inside it, as it would directly. The proxy sees only the
  CONNECT. Each tunnel is kept open and reused for that parent.
- **Credentials.** A user and password in the URL, percent-decoded, become
  `Proxy-Authorization: Basic ...`, on each request to an `http://` parent
  and on the CONNECT for an `https://` one. A client's own `Proxy-Authorization`
  is never passed on. Only `host:port` of the proxy is kept with a cached
  object.
- **Host.** For an `http://` parent it is the parent's, as RFC 9112 §3.2
  requires and the proxy enforces, so a `Host` a rules file sets in
  `send_request` doesn't apply. Inside a tunnel it does, as without a
  proxy.
- **Failures.** A 407 from the proxy, a CONNECT it refuses, or no
  connection to it, fails that attempt like an unreachable parent: the
  retry goes to the next parent, and the client gets 502 when none answer. For an `http://` parent, any other status the proxy
  sends, such as its own 502 or 503, is the parent's answer, and
  `retry_codes` applies to it.
- **Limits.** The proxy is `http://`, with a name or an IPv4 address;
  anything else is refused when the rules load. `proxy_url` still also
  names the parent for `consistent_hash`, as in Go grove.

## Caching

burrow is a shared cache following RFC 9111, with RFC 9110 for conditional
requests. Each rule in `src/rfc.zig` cites its section, and is tested.

- **Storing (§3):** GET and HEAD only; never `no-store` or `private`
  responses, 206 (ranges are not cached) or unknown statuses; a response to
  a request with `Authorization` only with `public`, `s-maxage` or
  `must-revalidate` (§3.5). `no-store` always wins, beside
  `must-understand` too, where §5.2.2.3 would let a cache ignore it; 428,
  429, 431 and 511 are never stored (RFC 6585). Without explicit
  freshness, only the heuristically cacheable statuses are stored (200, 203,
  204, 206, 300, 301, 308, 404, 405, 410, 414, 501), or `public` ones.
- **Freshness (§4.2):** `s-maxage`, then `max-age`, then `Expires` (an
  invalid one, such as `0`, is already expired). Otherwise a heuristic:
  `heuristic_lm_factor` (10%) of the time since Last-Modified, at most
  `heuristic_max_s` (a day); `heuristic_no_last_modified_s` (0, so always
  validate) without Last-Modified. Age counts the `Age` field and the
  response delay (§4.2.3), and every response served from the cache
  carries a fresh `Age`.
- **Validation (§4.3):** with `If-None-Match` from the stored ETag and
  `If-Modified-Since` from Last-Modified (or Date). A 304 updates the
  stored fields (§3.2) only if its entity tag matches; otherwise burrow
  fetches the full response. `no-cache` responses are stored and validated
  on every use. Client `If-None-Match` and `If-Modified-Since` are
  answered by burrow with a 304 when the response satisfies them.
- **Stale (§4.2.4):** served when the parent cannot be reached or
  answers 5xx while validating, and never with `no-cache`,
  `must-revalidate`, `proxy-revalidate` or `s-maxage` (the 5xx is passed on
  instead). A client's `max-stale` is honoured.
- **stale-while-revalidate (RFC 5861 §3):** within its window, a stale
  response is served at once while a task of its own validates it with
  the parent; one validation at a time per response, however many
  clients are served it meanwhile. Not where serving stale is forbidden
  (above, `s-maxage` included), nor to a client that asked for a fresher
  response, or for `no-store`. Where a rules file or plugin acts on the
  parent's request or response (`send_request`, `read_response`), the
  stale response is validated first instead, as any other.
- **CDN-Cache-Control (RFC 9213):** when a response has a valid, non-empty
  `CDN-Cache-Control` (a Structured Fields Dictionary), burrow follows its
  directives in place of `Cache-Control`'s, and ignores `Expires`: say,
  `CDN-Cache-Control: max-age=600` with `Cache-Control: no-store` is kept
  for ten minutes. One that does not parse, or gives `max-age` (or
  another delta-seconds directive) anything but a non-negative Integer,
  is ignored, and `Cache-Control` applies. The field is passed on to
  clients as received, for CDN caches further on; `Age` is still sent.
- **Request directives (§5.2.1):** `no-cache`, `no-store`, `max-age`,
  `min-fresh`, `max-stale` and `only-if-cached` (504 when nothing stored
  will do), unless `request_cache_control = false`. `Pragma` is deprecated
  (§5.4) and ignored.
- **Vary (§4.1):** field values compare with whitespace and line splits
  normalised, an absent field matches only an absent one, and `Vary: *`
  never matches. A response is kept for each combination of values of the fields Vary names, so `Foo: 1` and `Foo: 2`
  are both served from the cache. The URL's own key holds a record of
  those field names and a random generation, and each variant is stored
  under the URL's key, that generation and its values: invalidating the
  URL (an unsafe method, a superseded response) drops the record and so
  every variant, and a response varying on other fields replaces them.
- **Collapsed requests (§4):** concurrent misses for a URL make one parent
  request, but its response is shared only if it may be stored (so a
  `private` or authenticated response is never handed to another client).
  A URL whose response said it may not be stored (`no-store`, `private`;
  not an error, which may pass, as a 404 for a live segment not yet there)
  is remembered for a minute after the last such response: requests for
  it go to the parent at once, each its own, rather than wait for one
  another first. The first response that may be stored ends that. Nor
  does a request wait for one that asked for `no-store` itself (but for a
  validation, or where the rule shares errors), though that one may use
  the response to another already under way.
  A rule can share errors too: [Held requests](#held-requests).
- **Unsafe methods (§4.4):** POST, PUT, DELETE and unknown methods are sent
  straight to the parent with their bodies (up to 64 MiB). A 2xx or 3xx
  answer removes the URL, every variant of it, from memory and the disk
  tier.
- **Memory accounting** counts response fields as well as bodies.
- **Retries (RFC 9110 §9.2.2):** each retry goes to the next *distinct*
  parent on the ring. POST, PATCH and unknown methods are tried again
  only when the connection could not be made (nothing was sent), and never
  on a retry code.
- **Date (RFC 9110 §6.6.1):** a response without one gets the time it was
  received, before it is stored or forwarded.
- **Superseded responses:** when validation gets a response that may not
  be stored (now `private`, say), the stored copy is dropped, so it is
  never served stale later.

### Range requests

burrow answers Range requests (RFC 9110 §14) from the whole
representation it has: from memory, from the disk tier, or from a
parent's response it fetched whole.

What a Range request does on a miss is the rule's `range_miss`
(remap.zon, at the top level or in a rule):

- **`.full`** (the default): fetch the whole object, filling the cache
  as usual, and send the client its ranges of it. If the response head
  shows an object larger than `max_object_bytes` (see
  [Large responses](#large-responses)), that request is dropped and the
  parent is asked again with the client's Range, whose answer is passed
  on; a Range request that joins a shared fetch of such an object gets
  its ranges from that instead. A chunked response that grows past the
  limit has no length to take ranges of: the client gets all of it, as
  a 200.
- **`.forward`**: send the client's Range, If-Range and conditionals to
  the parent and pass its answer (206, multipart, 416, 304 or 200) on as
  it arrives, never stored. A later request without Range fills the
  cache as usual.

- **When (§14.2):** GET only (HEAD ignores Range), and only of a 200.
  The client's `If-None-Match` and `If-Modified-Since` are evaluated
  first, so a 304 takes precedence. Empty content is sent whole.
- **If-Range (§13.1.5):** an entity tag must match the stored ETag by
  strong comparison; a date must equal Last-Modified exactly, and
  Last-Modified must be strong (§8.8.2.2: the stored Date at least a
  second later). Otherwise the whole representation is sent, as a 200.
- **Ignored, with a 200 (§14.2):** another unit, an invalid
  ranges-specifier, more than 16 ranges, or more than two overlapping
  ranges.
- **206 (§15.3.7):** one range gets `Content-Range`; several get
  `multipart/byteranges`, each part with the representation's
  `Content-Type` and its own `Content-Range`, in the order asked for.
  Overlapping ranges, and those less than 80 bytes apart, are sent as
  one.
- **416 (§15.5.17):** when no range starts inside the representation,
  with `Content-Range: bytes */length`.
- Every 200 to a GET or HEAD carries `Accept-Ranges: bytes` (§14.3),
  whatever the parent sent. Responses to other methods are passed on
  with the parent's own range fields.
- A 206 answering an If-Range request carries all the stored fields;
  §15.3.7 says it SHOULD NOT carry representation fields beyond those
  required, since the client has them already.

206 responses from a parent are never stored (RFC 9111 §3.3 allows it;
burrow does not).

### Large responses

A GET or HEAD response that fits in `max_object_bytes` (burrow.zon,
default 32 MiB; never more than the memory cache) is kept whole, and
stored if it may be. A storable 200 with a Content-Length over 256 KiB
is sent as it arrives, while it is read: one task reads it from the
parent, at the parent's pace, and every client that asked for it
(collapsed requests, and any that ask while it is still arriving) is
sent what has come, each at its own pace, ranges included. Once it has
all come it is stored. Nothing is sent to a client before the first
byte of the body, so a parent that stops after its head still gives a
504 (or the stale response, where that is allowed). Smaller, chunked
and non-storable responses are read whole first, then sent.

A larger one (by its Content-Length, or a chunked one that grows past
the limit) is not stored, so memory use does not grow with it. If it is
a storable 200 with a Content-Length, to a GET without Range, and has a
strong validator (a strong ETag; or, without any ETag, a Last-Modified
at least a second before its Date), it is **shared**: one task reads
it from the parent, and the request that fetched it, those collapsed
onto that fetch, and any that come while its first byte is still held,
are sent it from a window holding the last `share_window_bytes`
(burrow.zon, default 4 MiB) read. Memory use is one window per such
response, however large it is and however many clients it has.

- **Pace:** the reading keeps at most an eighth of the window ahead of
  the client furthest on, so the rest of the window holds what that one
  has been sent, for the others. Before it overwrites what a slower
  client has still to be sent, it waits up to 100 ms for it: a client
  as fast as the rest that falls back for a moment keeps up.
- **Falling behind:** a client further behind than the window, or one
  asking for a range neither in it nor next to come, gets the rest from
  the parent, asked for with `Range` and `If-Range` (RFC 9110 §13.1.5).
  The answer is used only if it has the same strong validator
  (§15.3.7.3): a 206 for exactly those bytes, or a 200 (a parent that
  ignores Range) read from that point on. Anything else means the
  representation has changed, and the client's response is cut short
  (its connection closed), never mixed.
- **Joining:** requests collapsed onto the fetch all start from the
  window: its first byte is kept until each has started (at most
  200 ms). Once the window has moved past the first byte, a new request
  starts a fetch of its own, shared in turn.
- **Stopping:** when every client has gone and no new one can join, the
  reading stops (as it does if no client reads it for 10 s). There is
  no limit on the whole read, only on each read making progress.

Otherwise (no strong validator, a HEAD or Range request first, a
chunked body, a response that may not be stored) it is passed to the
client as it arrives. Requests collapsed onto its fetch are let go at
the response head (or when it grows past the limit) and each fetches
for itself; so are those collapsed onto a response that may not be
stored (`private`, say), and for a minute no others wait for that URL.

If the parent fails partway through a body being sent, every client
being sent it has its connection closed with the response short (RFC
9112 §8: a Content-Length not reached, or no last chunk), never ended
as if complete, and nothing is stored; the next request fetches again.
A response read whole that is cut short is a 502, or a 504 if it took
longer than `timeout_ms`; a client sent nothing yet of a body sent as it
arrives gets the same if the parent stops sending for `timeout_ms`. Without a Content-Length, an
HTTP/1.0 client gets the body delimited by the connection's close.

### Sliced objects

A rule with `slice = true` (remap.zon, at the top level or in a rule;
default false) keeps a response longer than one block as blocks of
`slice_bytes` (default 4 MiB, at least 64 KiB) spread over the stores
of its cache's disk tier, not whole: a long download or progressive
video is read from several devices, and never takes the memory cache.
Design and steps in [docs/slicing.md](docs/slicing.md). A sliced rule's
cache must have a disk tier, or burrow refuses the rules.

- **Which:** a storable 200 to a GET without Range, with a
  Content-Length over one block and a strong validator, as a shared
  response needs (above). It is shared through a window while it
  arrives, and each block is written to its store as it completes. The
  object's head (its fields, length and block size) is written under the
  object's key once no newcomer can join the fetch any more, or when it
  ends. A response of one block or less is kept whole, as it would be
  without slicing. A client that leaves mid-download lets the fetch
  finish the block under way, then it stops.
- **A first request with Range** (one range) asks the parent for the
  blocks around it (up to four); a 206 of an object longer than one block
  is kept as them and the head, and the rest of the object comes when it
  is asked for. Anything else (a 200, a shorter object) goes on as in a
  rule that does not slice.
- **Hits:** a request finds the head and is answered from the blocks,
  ranges included, a 1 MiB fragment at a time, each checked before it is
  sent. Missing blocks (their store left out, written over, not written
  yet) are fetched from the parent, up to four at a time, with Range and
  If-Range, and stored as they pass. If the parent has another
  representation now, the head is dropped: the request is a miss, or, if
  the response was begun, cut short, never mixed.
- **Eviction:** a head or block read near eviction is written again, as
  a whole object is.
- **Stale:** a stale head asked for with a range is validated with the
  blocks around it: a 304 freshens the head, and a new representation's
  206 becomes a new head, the rest fetched when asked for. Without Range,
  it is validated whole, as any object.
- **Memory:** heads and blocks stay on disk; a hit reads its head from
  its store.

### Held requests

[docs/live.md](docs/live.md) has an edge and a mid set up for this.

A parent may accept a request and hold its answer back: a live video
segment asked for before it exists, say. Every request for the URL
waits on one parent request, at each tier, and all are answered when it
is. The stats endpoint's `waiting` says how many wait. For such a rule:

- **`timeout_ms`** longer than the longest hold, and longer at each
  tier towards the clients, so that the tier nearest the parent gives up
  first. `header_timeout_ms` must not cut it short. When time runs out,
  every request waiting gets the one 504.
- **No 504 in `retry_codes`**, or a hold that runs out is asked for
  again; and `retry_num = 0` where there is no other parent to ask.
- **A Content-Length** on the answer, for a body over 256 KiB to be sent
  on as it arrives; a chunked one is read whole first.
- **`share_errors = true`** (remap.zon, the top level or a rule; default
  false), at every tier. An error (400 and up) that may not be stored, as
  a `no-store` 404 or a 503, otherwise sends every request that waited
  on to the parent, all at once. With it they all get that error. It is
  not stored: the next request asks the parent again.

RFC 9111 §4 lets waiting requests share only a response that may be
stored, so `share_errors` departs from it: set it only where an error
does not depend on who asks (by Cookie, say). An error marked
`private`, setting a cookie, or with an `Authorization` in either
request is never shared, nor is one whose `Vary` fields differ.

### Memory admission

With `ram_admission_slots` set, a memory cache keeps a new response only
once its key has missed `ram_admission_threshold` times (default 2), so a
burst of one-off requests (a crawler, a scan) does not push popular
objects out. This applies to responses fetched from a parent and to
objects read back from the disk tier. A response that revalidates an
object already in memory replaces it without being counted.

"Misses before kept" is a minimum: while the table is full, a key that
loses its contest is not counted, so it may take more misses (and
`ram_admission_threshold = 1` still filters). Requests sharing one
fetch count once, and all get the response either way.

The counts are kept in a fixed table, after ATS's `UdiTable` ("King of
the Hill"): a new key contests one slot, the next under a pointer that
cycles through the table, and takes it if the slot is empty, idle longer
than `ram_admission_window_s` (default 3600), or has a score of 0;
otherwise the slot's score drops by one. Frequently missed keys keep
their slots, one-off keys wear each other out, and a key unseen for the
window starts counting again. Each slot costs about 24 bytes, plus the
lookup index, in each memory cache.

| Key | Default | Description |
| --- | --- | --- |
| `ram_admission_slots` | 0 (off: everything storable is kept) | Keys tracked, per memory cache. A few times the number of objects the cache holds is a good start. |
| `ram_admission_threshold` | 2 | Misses before a key's response is kept. |
| `ram_admission_window_s` | 3600 | Seconds unseen before a key's count is forgotten (0: never). |

### Memory split by size

With `ram_small_object_bytes` set, each memory cache keeps objects
smaller than that in a part of its own, `ram_small_share_pct` of its
memory (default 20), with a least-recently-used list of its own; larger
objects have the rest. A large object then never pushes out small ones,
nor they large ones. Where most requests are for small objects but most
bytes for large ones, one list lets a single large object push out
dozens of small ones: the split keeps more requests in memory, at the
cost of fewer large objects there. An object's size here is what it is
counted as: its body and response fields. It is kept in the part of its
size, moving if it is kept again at another, and only if that part holds
it (`max_object_bytes` applies too). The stats report the small part's
bytes, objects and limit (`small`, null when not split). Both keys take a
restart. burrow refuses to start on a share outside 1 to 99, or on a
small part (of `cache_size_bytes`, or of `file_mem_bytes` for a named
cache) smaller than `ram_small_object_bytes`: objects of some sizes
would then fit in neither part.

| Key | Default | Description |
| --- | --- | --- |
| `ram_small_object_bytes` | 0 (off: one list) | Objects smaller than this have their own part of each memory cache. |
| `ram_small_share_pct` | 20 | That part's share of each memory cache, in percent. |

`tools/cache-sim.zig` simulates the split against one list, under
assumed popularity, for sizes taken from a log.

With glibc, burrow fixes malloc's mmap threshold at 32 MiB and its trim
threshold at 64 MiB, so a cached object comes from the heap and the
space it frees is kept for the next, rather than mapped, faulted in and
given back each time: a 256 KiB disk hit took 9 to 60 page faults
without this. Memory freed by evictions is kept (tens of MiB) rather
than returned. `GLIBC_TUNABLES` naming any `glibc.malloc.` setting
leaves glibc's own choices.

## Access log

With `access_log` in burrow.zon, burrow writes one line per request, once
its response has ended (a request refused before its head was read whole,
with a 400, 408 or 431, has none), in [logfmt](https://brandur.org/logfmt): `key=value`
pairs, in a fixed order.

```zig
.access_log = .{
    .path = "/var/log/burrow/access.log", // or "stdout" or "stderr", or a socket (below); "" (the default) for none
    .query = true, // log the query (it can hold tokens)
    .headers = .{ "User-Agent", "Referer" }, // request fields to log
    .response_headers = .{ "Content-Type", "Age" }, // response fields to log
    .sample = 1, // log one request in this many (below); 1 for all
},
```

`path` can name a Unix domain socket instead of a file, for a log
collector on the same host (Vector, Fluent Bit, rsyslog, syslog-ng):

| `path` | Sends |
| --- | --- |
| `unix:/run/vector/burrow.sock` | lines over a Unix stream socket, each ending in a newline |
| `unixgram:/run/vector/burrow.sock` | a Unix datagram per line, without the newline |

```zig
.access_log = .{ .path = "unix:/run/vector/burrow.sock", .buffer_bytes = 4194304 },
```

```
ts=2026-12-09T19:30:11.731Z id=4061130600000001 client=[::1]:37990 tls=false proto=HTTP/1.1 method=GET host=www.example.com path=/a query="x=1" status=200 result=miss rule=www parent=http://10.0.0.5:8080 parent_status=200 attempts=1 bytes=5388 dscp=10 parent_ms=1.145 head_ms=1.302 ms=1.825 user_agent=curl/8.9 resp_content_type=text/html
```

| Key | Value |
| --- | --- |
| `ts` | When the request arrived, UTC (RFC 3339, milliseconds). |
| `id` | The request's id, also sent to the parent as `X-Request-Id` (see below). |
| `client` | The client's address and port; IPv4 clients show as `[::ffff:a.b.c.d]`. |
| `effective` | The address a rules file's `setEffectiveAddress` gave the request, without a port; left out when none did. |
| `tls` | Whether it came over HTTPS. |
| `ja3`, `ja4` | The client's [TLS fingerprints](#tls-fingerprints), those `tls_fingerprints` or a rule of the abuse shield asks for; left out over plain HTTP. |
| `proto` | The HTTP version the request came in: `HTTP/1.0`, `HTTP/1.1` or `HTTP/2`. |
| `method`, `host`, `path`, `query` | As the client sent them; `query` is left out without one, or with `.query = false`. |
| `status` | The status sent; left out if no response was. |
| `result` | How it was answered, as in the [stats](#stats) `requests`: `mem_hit`, `miss`, `disk_revalidated`, `answered` (by a rules file), `error_response`, ... |
| `rule` | The remap rule; left out when none matched. |
| `refused` | Why the URL's [signature](docs/url-sig.md#what-burrow-does-with-it) or the request's [token](docs/cat.md#on-requests) was refused; left out when it was not. |
| `parent`, `parent_status`, `attempts`, `parent_ms` | The last parent asked, its status (left out if it didn't answer), the attempts made (retries included, and revalidations or catch-up requests), and the milliseconds from asking it to its response head (or its whole response, for a body read whole). Left out when no parent was asked, as for a hit or a request that shared another's fetch. |
| `bytes` | Everything written to the client for the request, the head included (before TLS). |
| `range` | `single`, `multipart` or `not_satisfiable`, for a Range request answered with ranges. |
| `dscp` | The [DSCP](docs/rules.md#marking-packets) the response carried, if not 0. |
| `mark` | The [socket mark](docs/rules.md#marking-packets) the client connection carried for the response, in hex, if not 0. |
| `debug` | `true` when a rules file [flagged the request](docs/rules.md#debugging-a-request); the line is written to stderr as well. |
| `head_ms` | Milliseconds from the request's arrival until its response's head was ready to send; left out if no response was. The time burrow took, with reading the request's body and asking its parent: a client that reads the response slowly adds to `ms`, not to this. |
| `ms` | Milliseconds from the request's arrival to its response's end. |
| `error` | Why the response ended early, such as `WriteFailed` when the client stopped reading. |
| `sample` | How many requests the line stands for, with `sample` set (below); left out when that is one. |
| others | The `headers` asked for, under their names in lower case with `-` as `_` (`user_agent`), then the `response_headers`, the same with `resp_` before (`resp_content_type`); left out when the request or response has none. A name whose key the line already has (`Host`) is refused. |

- **Response fields** are logged as they went to the client, after any
  rules. `Content-Length`, `Connection` and `Transfer-Encoding` are
  refused: they are written later, with the response's framing. `bytes`
  has the size.
- **Sampling.** With `sample = 100`, one request in 100 is logged,
  picked at random, and its line ends its fixed keys with `sample=100`:
  add those up (1 where there is none) to count requests. A request that
  went wrong always has its line: a 4xx or 5xx status, no response, or
  one that ended early. So has one a rules file
  [flagged](docs/rules.md#debugging-a-request). A request left out costs no formatting and no
  write. Sizing the caches from a log (`tools/cache-sim.zig`) needs one
  with every request: a sample hides how often an object is asked for
  again.

- **Values** with a space, `=`, `"`, a backslash, a control character or
  a byte over 0x7e are quoted, with `\"`, `\\`, `\n`, `\r`, `\t` and
  `\xNN` escapes, so a client can't forge a line. A value over 512 bytes
  is cut, ending in `...`, so the other keys always fit.
- **Writing to a file.** Each line is one appending write, so lines from
  requests in parallel never interleave. A failed write is reported once
  on stderr, and those lines are lost.
- **Writing to a socket.** A request never waits on the collector. Lines
  queue in a buffer of `buffer_bytes` (4 MiB by default; there are two,
  one filling while the other is sent), which a thread of its own sends
  from. When the buffer is full, a line is dropped. The [stats](#stats)
  count lines sent and dropped, and connections made.
  - A collector that isn't listening is no error at startup or on a
    reload: burrow connects when it can, trying again from 100 ms up to
    every 5 s.
  - A stream that fails is connected again, and sending resumes at the
    start of the line it failed in, so the collector may see that line
    cut short and then again whole. Lines the kernel had taken before
    the collector went away are lost and not counted: a socket is not
    guaranteed delivery.
  - A datagram receiver that restarts (binds a new socket at the path)
    gets the lines after it.
  - A datagram that can't be sent is dropped and counted: no one is at
    the path, the receiver's queue stays full for 100 ms, or the line
    is too big for one.
  - At shutdown, what is queued is sent, for about a second per sink
    (at most two). A crash loses what was queued.
- **Rotation.** A reload (`SIGHUP`) opens the file again: rename it, then
  send `SIGHUP` (logrotate's `postrotate`). Requests already running
  finish their lines in the old file. A socket is connected again the
  same way; the old one sends what was queued for it, then closes.
- **Request ids.** A request keeps the client's `X-Request-Id` when it is
  1-128 visible ASCII characters without quotes or backslashes; otherwise
  burrow makes one (a random prefix chosen at startup, then a count). The
  parent gets it as `X-Request-Id`, and rules files see it on the client
  request.

burrow's own messages (startup, reloads, errors) go to stderr.

## Management port

burrow listens on 127.0.0.1 at `management_port` (burrow.zon; default
9900, 0 for none) for its management API: stats, and
the config and remap rules read and changed over HTTP in JSON. A change
is checked as a reload would load it, written back to the file in its
own format (ZON or JSON; the old one kept as `FILE.prev`), and then takes
effect, so the files and the running config agree. See
[docs/management.md](docs/management.md).

```sh
curl -s localhost:9900/stats
curl -s -X PATCH -H 'Content-Type: application/merge-patch+json' \
  -d '{"client_idle_timeout_ms": 10000}' localhost:9900/config
```

The port has no credential: anything on the machine that can reach
127.0.0.1 can change the config. From elsewhere, it is reached through
burrow itself, by a remap rule that forwards to it, guarded as any rule
is (`allow`/`deny`, rules files).

## Stats

With `stats_path` set in burrow.zon (say `"/_stats"`; default `""`,
none), a GET or HEAD for that path, on any Host and with any query,
answers JSON instead of being proxied. remap.zon's `stats` lists say
who may read it (403 otherwise); with no `allow` list, anyone may, so set
one:

```zig
.stats = .{ .allow = .{ "127.0.0.1/32", "10.0.0.0/8" } },
```

```json
{
  "uptime_s": 3600,
  "requests": {
    "mem_hit": 2, "mem_revalidated": 0, "mem_stale": 0,
    "disk_hit": 0, "disk_revalidated": 0, "disk_stale": 0,
    "miss": 6, "write_through": 1, "not_cached": 1, "error_response": 1,
    "answered": 0
  },
  "status": { "1xx": 0, "2xx": 7, "3xx": 0, "4xx": 1, "5xx": 3 },
  "ranges": { "single": 0, "multipart": 0, "not_satisfiable": 0 },
  "hit_ratio": 0.25,
  "parent_errors": {
    "connect_failed": 1, "connect_timeout": 0, "header_timeout": 1,
    "timeout": 0, "body_too_long": 0, "bad_response": 0,
    "protocol_mismatch": 0, "unprocessed": 0, "failed": 0
  },
  "parents": [
    { "rule": "lab", "url": "http://127.0.0.1:18082", "attempts": 7,
      "responses_5xx": 2, "errors": { "header_timeout": 1, ... } }
  ],
  "counters": [ { "name": "rules.denied", "value": 3 } ],
  "access_log": { "sent": 0, "dropped": 0, "connects": 0 },
  "waiting": 0,
  "cat_replay": { "used": 0, "refused": 0, "forgotten": 0 },
  "shield": {
    "matched": 12, "refused": 40, "blocked": 1, "block_failed": 0,
    "closed": 1, "rejected": 11, "logged": 2, "log_dropped": 0,
    "blocked_now": 1,
    "rules": [ { "name": "requests", "matched": 12 } ],
    "requests": { "slots": 50000, "used": 310, "events": 9000,
                  "untracked": 0, "no_candidate": 0, "evicted": 0 },
    "connections": null, "h2_errors": null
  },
  "caches": [
    { "name": "", "bytes": 148, "objects": 1,
      "admission": { "slots": 1024, "used": 2, "threshold": 2,
                     "window_s": 3600, "admitted": 1, "refused": 2 },
      "disk": { "objects": 1, "hits": 0, "queued_hits": 0, "misses": 0,
                "read_failures": 0, "queued": 1, "queued_bytes": 0,
                "written": 1, "dropped": 0, "canceled": 0,
                "write_errors": 0, "checkpoint_errors": 0,
                "forced_checkpoints": 0, "checkpoint_longest_hold_us": 0,
                "checkpoint_blocks": 0, "checkpoints_skipped": 0,
                "checkpoints_written": 0, "checkpoint_last_us": 0,
                "checkpoint_last_sync_us": 0, "checkpoint_longest_us": 0,
                "removed": 0, "rewrites": 0, "memory_rewrites": 0, "updates": 0,
                "updates_whole": 0, "tombstones": 0, "streams": 0,
                "streams_written": 0, "streams_abandoned": 0,
                "streams_refused": 0, "queue_waits": 0, "queue_wait_ms": 0, "fragmented_hits": 0,
                "fragmented_updates": 0, "heads_written": 0,
                "sliced_hits": 0, "blocks": 0, "blocks_written": 0,
                "blocks_lost": 0, "block_reads": 0, "blocks_missing": 0,
                "runs_fetched": 0, "blocks_rewritten": 0,
                "recovery": { "gen": 3, "replayed": 0, "replayed_bytes": 0,
                              "stop": "older_record", ... } },
      "disk_stores": [
        { "path": "/var/cache/burrow/store",
          "store_id": "9f0c...", "stats": { "objects": 1, ... } } ] }
  ]
}
```

Everything but `waiting` and what is there now (a cache's `bytes` and
`objects`, the shield's `blocked_now` and `used`) counts since start; for rates, read twice and divide the
differences by the difference in `uptime_s`. The stats endpoint's own
requests are not counted.

- **`requests`**: every request that got a response, by how it was
  answered (the access log's `result`): from memory or the disk tier,
  fresh (`*_hit`), after a 304 (`*_revalidated`), stale because the
  parents failed or under `stale-while-revalidate` (`*_stale`); `miss` when a parent was asked with
  nothing usable stored (its failures included); `write_through` for
  unsafe methods, `not_cached` for methods never cached (OPTIONS,
  TRACE), `error_response` for burrow's own errors (no rule, refused,
  bad request), `answered` for a rules file's own answer (a redirect or
  `respond`).
- **`hit_ratio`**: of the requests a cache lookup answered (hits,
  revalidations, stale and misses), the share answered
  from a stored response; null before any.
- **`status`**: responses sent to clients, by status class.
- **`ranges`**: 206 responses with one part or `multipart/byteranges`,
  and 416s.
- **`parent_errors`**: failed parent attempts, by kind, all parents
  together; a retry that then succeeds still counts its failure.
  `failed` is a connection lost after the request was sent, or any other
  failure.
- **`parents`**: per rule and parent (its `url`, and the `proxy` it is
  asked through): attempts (retries included),
  responses with a 5xx status (not errors: the parent answered), and
  errors by kind.
- **`counters`**: the counters rules files declare, by name
  ([docs/rules.md](docs/rules.md#counters)).
- **`access_log`**: for an access log sent to a socket, lines sent and
  dropped, and connections made (more than one: it reconnected); all 0
  for a file.
- **`waiting`**: requests waiting, now, for another's fetch of the same
  URL.
- **`cat_replay`**: tokens good for one request
  ([docs/cat.md](docs/cat.md#tokens-good-for-one-request)).
- **`revalidate`**: hits validated because of a revalidation rule (`forced`),
  rules other tiers passed up (`learned`), and requests with one that was
  not good (`refused`) ([docs/revalidate.md](docs/revalidate.md)).
- **`shield`**: the abuse shield's; null without one
  ([docs/abuse-shield.md](docs/abuse-shield.md#seeing-it)).
- **`caches`**: per memory cache (`name` is `""` for the default one,
  else the disk tier's name); `small` is the small objects' part of
  its `bytes` and `objects`, with its limit (`max_bytes`), null when it
  is not split by size; `admission` is null without an
  admission table, `disk` without a disk tier: `hits` and `misses` are
  lookups that reached the store (`queued_hits` were answered from the
  queue), `read_failures` records that failed a check or were
  overwritten while read, `dropped` objects not written for a full
  queue, `canceled` writes a newer store or an invalidation made
  pointless, `checkpoint_longest_hold_us` the longest a checkpoint kept
  lookups waiting, `checkpoint_blocks` the table blocks (4 KiB)
  checkpoints wrote (only those changed since the area last had them),
  `checkpoints_skipped` checkpoints not written for nothing changed,
  `checkpoints_written` those written, `checkpoint_last_us` how long
  the last one took (`checkpoint_last_sync_us` of it in its two syncs,
  the first taking the records written since the one before with it)
  and `checkpoint_longest_us` the longest, `rewrites` hits written again before the writer reached
  them (`memory_rewrites` of them served from memory), `updates` freshened objects written as new metadata over
  the stored body (`updates_whole` written whole instead, their body
  gone), `tombstones` invalidations written to last through a crash,
  `streams` responses too large for memory begun as streams to disk
  (`max_streamed_bytes`), of them `streams_written` whole,
  `streams_abandoned` cut short and `streams_refused` refused for
  another of the key under way, `queue_waits` writes (pieces of them, sliced
  blocks and whole objects) that waited for room in the queue (`queue_wait_ms`), `queue_wait_ms` how long in all, `fragmented_hits` hits on such objects
  (in `hits` too), `fragmented_updates` their manifests written again
  with a 304's fields (in `updates` too), for sliced objects
  ([Sliced objects](#sliced-objects)) `heads_written` heads (in
  `written` too) and `sliced_hits` hits on them (in `hits` too),
  `blocks` blocks begun, `blocks_written` written whole (in `written`
  too), `blocks_lost` cut short or refused, `block_reads` read to be
  sent and `blocks_missing` needed but not there, `runs_fetched` runs of
  missing blocks fetched from the parent and `blocks_rewritten` blocks
  written again near eviction, and
  `recovery` what opening the store found. `objects` counts the index's
  entries, those already written over among them until they are cleared
  (within one pass over the store), so it can be more than the store
  holds. With several stores,
  `disk` adds them up (`checkpoint_longest_hold_us` the longest of
  them, `recovery` the first store's), and `disk_stores` has each
  store's own, with its path and store id. `admitted` and `refused` count the new responses that
  were and were not kept in memory; `used` is the slots holding a key. A
  high `refused` with a low hit rate means the threshold is too strict,
  or the table too small to remember keys between their misses.

The response is `no-store`; other methods get 405.

## Where it differs from Go grove

- **The caching rules follow RFC 9111** (above), not go-rfc's.
- **HEAD misses are fetched as GET**, and the client's own conditionals and
  Range are not sent to the parent for GET or HEAD (unless
  `.range_miss = .forward`).
- **Large bodies are streamed**, not held in memory whole (Go grove reads
  every body whole), and shared through a window by the requests for
  them; a body cut short is never stored.
- **Parent timeouts are enforced**, and request bodies are forwarded.
- **Retries go to another parent.** Go grove takes the next point on the
  ring, which with 1024 points per parent is usually the same parent. The
  first choice is unchanged (checked against Go's own chash).
- **`round_robin` takes turns.** Each request of a rule goes to the next
  of its parents, and a retry to the one after; Go grove always asked the
  first. Weights are for the hashing policies only.
- **`rendezvous` hashes without the ring.** `.parent_selection =
  .rendezvous` picks the parent whose score for the URL is highest
  (weighted rendezvous hashing over Wyhash), a retry the next highest.
  Keys spread by weight with no points to tune, and a parent added or
  removed moves only its own share. It is not ATS's choice:
  `consistent_hash` stays for running beside ATS, or to compare with it.
- **Config is ZON or JSON**, not grove's JSON layout. `rfc_compliant` is now `request_cache_control`;
  remap keys with hyphens use underscores (`query_string`,
  `certificate_file`, `certificate_key_file`, `connection_close`), and
  `parent_selection` and `range_miss` are enum literals
  (`.consistent_hash`, `.rendezvous`, `.round_robin`; `.full`, `.forward`). Unknown keys
  are errors.
- Memory eviction happens as objects are added, not in a background task.
- **HTTPS without a matching name gets the default certificate**
  (`cert_file`); Go grove serves the first rule's. TLS 1.2 is the
  minimum, and `cert_file` without `key_file` (or a rule's
  `certificate_file` without its key) is an error, not ignored.
- **A reload never changes caches or listeners**; Go grove rebinds a
  changed port. A restart applies those. SIGTERM drains connections
  instead of exiting at once.
- **A rule's `dscp` is a DSCP, 0-63**, put in the upper six bits of the
  TOS byte or Traffic Class (RFC 2474): Go grove writes the value as the
  whole byte, so its 10 marks AF11's packets as 0x0a, not 0x28. Every
  response takes its own rule's mark, 0 included, where Go grove left a
  kept-alive connection marked; and rules files can change it per
  request ([docs/rules.md](docs/rules.md#marking-packets)).

## Not ported yet

- **HTTP/2 server push**, either way.
- **WebSocket** and other `Upgrade` pass-through.
- **Go grove's cache inspector** (`http_cacheinspector`), a page listing
  what the cache holds.

None of Go grove's plugins is a burrow [plugin](#plugins); what they do is
built in:

- `http_stats` and `record_stats`: the [stats endpoint](#stats), smaller
  than `/_astats`.
- `ats_log`: the [access log](#access-log).
- `modify_headers`, `modify_parent_request_headers` and
  `modify_response_headers_global`: [rules files](#rules).
- `if_modified_since` and `range_req_handler`: conditional and Range
  requests are answered from the cache.

`http_memstats` and `http_callgc` are about Go's runtime, and
`grovetccfg` (Go) does not apply to burrow. Go grove's `plugins` and
`disable_http2` keys (its main config) are not in burrow.zon, so a
burrow.zon with them doesn't load; burrow's own plugins are listed in
remap.zon.

