# Running burrow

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
`connection_close`, `log_burst`, `http2`, `tls_fingerprints`, `abuse_shield` (its file is read again; counts and blocks are kept), `http2_max_concurrent_streams`,
`http2_control_frames_per_second`, `http2_canceled_requests_per_second`,
`parent_request_timeout_ms`,
`parent_response_header_timeout_ms`, `parent_down_failures`,
`parent_down_ms`, `client_*_timeout_ms`,
`shutdown_timeout_ms`, `max_object_bytes`, `request_body_memory_bytes`,
`response_body_memory_bytes`, `share_window_bytes`, and
`cert_file`,
`key_file`, `client_ca_file`, `parent_ca_file`, `parent_cert_file` and
`parent_key_file` (with the certificates themselves). The management port's
`POST /reload` does the same. Any other key that
changed (the port, cache sizes,
admission, `disk`, `max_connections`, `cat_replay_tokens`, the parent connection pool,
`parent_response_header_bytes`) is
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

### burrow's own messages

Messages go to stderr. What requests, connections and objects can cause (a
parent that doesn't answer, a disk that can't be written, a rules file that
fails, a plugin's messages, the line of a request flagged with `setDebug`)
is limited, so that a fault met by every request does not flood the log: 10
lines of each kind in 10 s (`log_burst`; 0 for no limit). One line then says
how many more there were:

```
burrow: 48211 more in 10 s, not logged, like: parent error for ... ...: ...
```

A kind is the message without what is in it: a parent that fails for every
request can hide another's errors of the same kind. The [stats](stats.md)
count them by parent, and the [access log](access-log.md), which is not
limited, has every request's. Starts, reloads and parents that go down or
come up again are always logged.

### When connections cannot be accepted

With no file descriptors left (or another reason a connection can't be
accepted), new ones wait in the kernel's queue and burrow tries again ten
times a second. Each port logs a line when this starts, and one when it is
over (with `log_burst = 0`, one for each failure too):

```
burrow: port 80: accept: ProcessFdQuotaExceeded; trying again until it works
burrow: port 80: accepting again, after 212 failed tries in 31480 ms
```

It is over when a connection is accepted and none has failed for 5 s, so
that one let in now and then, as others close, does not fill the log.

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

The [management port](management.md) can't save a change under these
units: `/etc/burrow` is read-only to burrow, and a `PUT` or `PATCH` of the
config or the rules is a 500. To allow it, give burrow the directory
(`chown burrow: /etc/burrow`), and the unit a drop-in
(`systemctl edit burrow.service`), then restart. A burrow that is broken
into could then change its config too.

```ini
[Service]
ReadWritePaths=/etc/burrow
```

`systemctl reload` runs [`burrow -check`](configuration.md#checking-a-config) first: with a
config burrow refuses, or a binary that does not run, it fails, the log
(`journalctl -u burrow`) says why, and the old burrow goes on. Past the
check it returns before the new burrow has taken over. Should that one
still not start, say because a new port is taken, the old one goes on too,
and only the log says so: `handed over to PID`, or why not.

After a crash systemd starts burrow again, for as long as it takes, and new
connections wait; only requests in progress are lost.

A burrow started by a reload is not systemd's own child, and systemd does not
wait for such a one to stop: it sends `SIGKILL` at once. So the unit's
`ExecStop` asks burrow to stop and waits until it has. Keep it in a unit of
your own.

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
