# The management port

On `management_port` (burrow.zon; default 9900, 0 for none), burrow
answers a small HTTP/1.1 API on `127.0.0.1` at that port: stats, and the
config and remap rules, read and changed in JSON. The files stay the
source of truth: a change through the port is written back to the file
it changes, so a restart, or a `SIGHUP`, keeps it.

```zig
.management_port = 9900, // the default; 0 turns it off
```

Each burrow on a machine needs its own port: a second one started with
the default fails to start, saying the port is in use. The command line's
`-management-port PORT` overrides the config's (0 for none), for a
second burrow run from the same config.

## An instance's socket

A burrow started with `-instance NAME` answers the same API on a Unix
socket as well, `INSTANCE_DIR/NAME/manage.sock`, with `instance_dir` in
burrow.zon (`/run/burrow` by default; taken up at a restart). This is
how `burrow migrate` will reach each instance (docs/shared-cache.md,
"Management ports"), and how the operator reaches one alone:

```sh
burrow -cfg conf/burrow.zon -instance blue
curl -s --unix-socket /run/burrow/blue/manage.sock http://localhost/instance
```

```json
{
  "name": "blue",
  "pid": 4242,
  "management_socket": "/run/burrow/blue/manage.sock",
  "management_port": 9900,
  "cache_protocol": 4
}
```

- burrow makes the `NAME` directory (mode 0750) if it is missing;
  `instance_dir` itself must be there (systemd's `RuntimeDirectory=burrow`
  makes `/run/burrow`). The socket is mode 0660: the file's owner and
  group may use it, no one else.
- A name is 1 to 64 letters, digits, `-`, `_` or `.`.
- A socket another burrow answers on is refused at start, before
  anything else is opened. One left by a burrow that was killed is
  replaced, and anything at the path that is not a socket is left alone
  (burrow refuses to start). The socket is removed when burrow stops
  cleanly; one left by a crash, or by a start that failed later on, is
  replaced at the next start.
- The socket is bound at the very start, but answers only once burrow is
  serving (after its disk stores are opened): wait for an answer, not
  for the file.
- The socket checks the Host as the port does: `curl --unix-socket`
  sends `localhost`.
- `GET /instance` answers on the port too: `name` is null for a burrow
  run without `-instance`, and `management_port` null for one without a
  port (it changes as the port is handed to `burrow migrate` and back:
  `heir_port` is the port this instance is to take if `burrow migrate`
  dies holding it). `cache_protocol` is the version of the protocol it speaks to a
  cache process (docs/shared-cache.md). `GET /config/effective` shows
  the port the burrow holds, `-management-port` included.

For now two burrows can't run from one config: they would share the
client ports, which waits for reuseport and BPF steering.

## Steering

An instance binds its client ports with SO_REUSEPORT, so instances
started from one config share them (a burrow run alone does not, and
keeps others out). `PUT /steering`, on an instance's socket only,
attaches a classic BPF program to each port's group giving the socket
at index *i* `shares[i]` percent of new connections; the index is the
order the instances started listening (`listened_ms` in `GET
/instance`), and when one stops the last moves into its place. The
program is the group's, whichever instance set it. `burrow migrate`
(below) sets it by name; by hand:

```sh
curl -s --unix-socket /run/burrow/blue/manage.sock -X PUT \
  -H 'Content-Type: application/json' -d '{"shares": [90, 10]}' http://localhost/steering
```

With no program, two instances on a port split new connections by the
kernel's hash.

## burrow migrate

`burrow migrate -cfg FILE [-socket PATH]` runs for a migration only. It
finds the instances under FILE's `instance_dir` (each one's `GET
/instance`), orders them by `listened_ms`, and takes commands on its own
socket (`INSTANCE_DIR/migrate.sock` by default), in JSON:

| | |
|---|---|
| `GET /instances` | the instances, in group order |
| any `/instances/NAME/ENDPOINT` | passed to NAME's socket as it is (method, `ENDPOINT` with its query, the body and its `Content-Type`), and its answer passed back as it is: `GET /instances/blue/stats`, `PATCH /instances/green/config`. A bad name is 400, no such instance 404, one that does not answer within 5 s 503 |
| `PUT /steering` | `{"blue": 90, "green": 10}`: shares by name, an instance not named getting 0; 409 with more than two instances (classic BPF) |
| `POST /move` | `{"from": "blue", "to": "green"}`, and optionally `steps` (default `[10, 25, 50, 100]`, the last 100), `step_ms` (5000), `quiet_ms` (2000) and `closes_per_second` (1000) for the retire, `idle_timeout_ms` (600000). 202, the move running |
| `GET /config`, `GET /remap`, `GET /remap/rules/NAME` | the oldest instance's answer |
| `PUT`, `PATCH /config`; `PUT`, `PATCH /remap`; `PUT`, `DELETE /remap/rules/NAME` | the change checked by the oldest instance (`?check`), written to the file once, then `POST /reload` to every instance: the answer has `written`, `restart_required`, `rules`, each instance's `status` and `message` (`status` null: no answer within 5 s, it may have reloaded), and `reload_failed`. 409 if the instances run from different config files |
| `GET /move` | `phase` (moving, retiring, stopping, done, rolled_back, failed), `share`, `message` |
| `POST /rollback` | stops the move: all to `from`, its retire cleared |
| `GET /management-port` | the TCP management port it holds (null for none), the instance it was `taken_from`, and its `heir` |

It holds the TCP management port while it runs. At start it takes the
port from the instance holding it (`DELETE /management-port` on that
instance's socket) and listens there itself; every endpoint above is
answered on the port as on the socket. At SIGTERM it closes the port and
hands it to the heir (`PUT /management-port`): the instance it came from
while that one serves, else the oldest serving instance (after a move,
the one moved to), else the next serving one. The heir is told so all
along (`PUT /migration {"pid": N, "port": P}`, never a retiring
instance), and if `burrow migrate` is killed holding the port, the heir
takes it back itself within about 100 ms (its pidfd, looked at every
50 ms). If no instance holds a port when it starts, or the port cannot
be had, it takes commands on its socket only, and says so.

On the port and the socket alike, as on the instances' port: the Host
must be localhost, `127.0.0.1` or `[::1]` (421 otherwise), and a POST,
PUT or PATCH must say `Content-Type: application/json` (or
`application/merge-patch+json`), even with no body (415 otherwise):
`POST /rollback` and a passed-through `POST /instances/NAME/reload`
included. A web page can send a form or `text/plain` to 127.0.0.1
without the browser asking first; JSON it cannot.

While it runs, `burrow migrate` is every instance's front door: it sets
`PUT /migration` on each (looking every 250 ms, so an instance started
later gets it too), and each instance then refuses config writes of its
own (409, on its socket and its port, if it still has one; reads, `?check` and `POST /reload`
still work). At SIGTERM it clears them; if it is killed, each instance
sees it gone through its pidfd and takes writes again at the next one.

A config write through the front door that is written answers 200 even
if some instance did not reload it: the write was made, and RFC 9110 has
no status for "partly". `reload_failed` names those that did not (and
each one's `status` and `message` say why), so read it, not only the
status. The reload goes to every instance socket under `instance_dir`:
one no one listens on (an instance gone, its socket left) is skipped;
one that takes the connection and does not answer in 5 s is reported,
`status` null.

A move sets each step's shares and holds it `step_ms`; then retires
`from` (`POST /retire`), waits for `GET /retire` to say idle, sends it
SIGTERM through a pidfd, waits for it to exit, and takes the program
away (`DELETE /steering` on `to`), leaving `to` alone on the ports. If
`to` dies during the move, `from` gets everything again and its retire
is cleared (phase failed); if `from` dies, the move goes on to the end,
`to` left alone. Each call to an instance has 5 s to be answered (an
instance's socket takes connections before it serves).

Starting the new instance is the service manager's. Give the old one
everything first (`PUT /steering`, while it is alone): with no program a
joiner takes about half the new connections by the kernel's hash at
once. Then start the new one (with `-instance` and, during a migration,
`-management-port 0`), wait for it to answer, and `POST /move`:

```sh
m() { curl -s --unix-socket /run/burrow/migrate.sock -H 'Content-Type: application/json' "$@"; }
m -X PUT -d '{"blue": 100}' http://localhost/steering
burrow -cfg burrow.zon -instance green -management-port 0 &
until curl -s -o /dev/null --unix-socket /run/burrow/green/manage.sock http://localhost/instance; do sleep 0.1; done
m -X POST -d '{"from": "blue", "to": "green"}' http://localhost/move
m http://localhost/move
```

The classic program names sockets by their index in the group, which
`burrow migrate` takes from the order the instances listened. That holds
only while no third instance has joined the group and left: when one
leaves, the kernel moves the last into its place. So a move is between
the instance that was alone and the one started after it (`from` must
have listened first), and a third instance is never started on the
ports during a migration.

## Retiring and idle

What `burrow migrate` will ask of the burrow it moves traffic away from
(docs/shared-cache.md, "Draining without stopping"); it can be asked by
hand too, on the socket or the port:

```sh
curl -s --unix-socket /run/burrow/blue/manage.sock -X POST \
  -H 'Content-Type: application/json' -d '{"quiet_ms": 2000}' http://localhost/retire
```

```json
{
  "state": "retiring",
  "retiring_ms": 0,
  "client_connections": 812,
  "background_fills": 3,
  "disk_unwritten": 40,
  "quiet_ms": 2000,
  "closes_per_second": 1000
}
```

Retiring, burrow keeps listening and serves what comes, but closes
each connection gracefully:

- HTTP/1.1: a response says `Connection: close` and closes it.
- HTTP/2, as RFC 9113 §6.8 has it: at a stream, a GOAWAY (`NO_ERROR`)
  naming 2^31-1, so the client opens no more streams here while those on
  their way are still served, and a PING; at its answer, a round trip
  later, a GOAWAY naming the last stream, and the connection ends once
  its streams are done. Nothing is refused. A client that never answers
  the PING gets the last GOAWAY a second after the first.
- A connection waiting for its next request is closed once it has
  waited `quiet_ms` (default 2000); an HTTP/2 one gets a GOAWAY first.
  The quiet spell is so a close doesn't race a request the client is
  just sending, which it could not safely retry unless idempotent (RFC
  9112 §9.3.1).

All three share one budget, `closes_per_second` (default 1000, at most a
second's worth at once), so clients don't all reconnect at once: a
connection over the budget stays open for now, and is closed at a later
response or once idle. A connection that has not yet sent its first
request is left alone, as new connections are served: it counts in
`client_connections` until it asks, or until the header timeout
(`client_header_timeout_ms`) closes it. The two values belong to the
request that starts the retire, not the config.

`DELETE /retire` stops the closes; a connection already told to close
still closes. Asked again, `POST /retire` takes the new values.

`state` is `serving`, `retiring`, `idle` or `stopping` (SIGTERM).
`idle` is retiring with all three of `client_connections`,
`background_fills` (bodies still read from parents, their clients gone)
and `disk_unwritten` (objects and tombstones this burrow asked of its
disk tier, or its cache process, not yet written or answered) at 0:
then the burrow can be stopped without losing anything. It is a moment's
state: a new connection makes it `retiring` again, so stop sending it
connections first. SIGTERM while retiring drains as ever.

## Endpoints

| Method and path | What |
| --- | --- |
| `GET /` | the endpoints |
| `GET /stats` | the stats report ([README](../README.md#stats)) |
| `GET /config` | the config file, as JSON: the keys it sets |
| `GET /config/effective` | every setting in effect, defaults included; restart-only keys as burrow started |
| `PUT /config` | replace the config file |
| `PATCH /config` | change it: a JSON merge patch (RFC 7396) |
| `GET /remap` | the remap rules file, as JSON |
| `PUT /remap` | replace it |
| `PATCH /remap` | change it (merge patch; a list, `rules` included, is replaced whole) |
| `GET /remap/rules/NAME` | the rule named NAME |
| `PUT /remap/rules/NAME` | replace it in place, or add it after the others |
| `DELETE /remap/rules/NAME` | remove it |
| `POST /reload` | read the files again, as `SIGHUP` does |
| `GET /instance` | which burrow this is: name, pid, socket, port and state ([below](#an-instances-socket)) |
| `POST /retire` | start retiring ([below](#retiring-and-idle)); the body `{}` or `{"quiet_ms": N, "closes_per_second": N}` |
| `DELETE /retire` | stop retiring |
| `GET /retire` | retiring or idle, and what idle waits for |
| `GET /steering` | an instance's steering: the shares it last set, and when it listened |
| `PUT /steering` | `{"shares": [P0, P1, ...]}`: each socket of its client ports' groups, by the order they listened, that percent of new connections |
| `DELETE /steering` | no program: the kernel hashes new connections over the group |
| `GET /migration` | the front door set here (`burrow migrate`'s pid), or null |
| `PUT /migration` | `{"pid": N}`, on an instance's socket only: config writes refused here, on the socket and the port (409), while that process runs (watched through a pidfd); `burrow migrate` sets it on every instance. With `"port": P` this instance is the TCP management port's heir: it listens on P itself if that process dies without handing the port back |
| `DELETE /migration` | config writes taken here again; no longer the heir |
| `GET /management-port` | the TCP management port this burrow holds, or null |
| `DELETE /management-port` | on an instance's socket only, with a front door set: closes the TCP port and answers `{"port": P}`, for the front door to listen on; this instance P's heir until told otherwise. 409 if it holds none |
| `PUT /management-port` | `{"port": P}`, on an instance's socket only: listen on 127.0.0.1:P (409 if another process holds it, or this burrow holds another) |

A write to the config or the remap rules with `?check` (`PATCH
/config?check`) is checked exactly as it would be made (loaded in full,
the caches and HTTPS this burrow serves included) and answered with the
file's absolute `path` and the `bytes` that would be written; nothing is
written and nothing changes. It is taken while a migration runs: it is
how the front door checks a change.

`GET /config` and `GET /remap` return what `PUT` takes, so a whole
file can be read, edited and put back. In a merge patch, a key set to
`null` is removed from the file, which puts it back to its default:

```sh
curl -s -X PATCH -H 'Content-Type: application/merge-patch+json' \
  -d '{"stats_path": "/_stats", "client_idle_timeout_ms": null}' \
  localhost:9900/config
```

```json
{
  "changed": true,
  "message": "applied and written",
  "written": "conf/burrow.zon",
  "restart_required": [],
  "rules": 3
}
```

A rule is added after the others; rule order matters (the first that
matches a request is used), so to put one elsewhere, `PUT /remap` with
the list in the order wanted. `PUT /remap/rules/NAME` sets the rule's
`name` to NAME if the body has none, and refuses one that differs. When
two rules share a name, the by-name endpoints refuse it (409): change
those with `PUT /remap`.

## How a change is made

Changes are made one at a time, and a `SIGHUP` reload waits its turn
too. For each:

1. The file is read now, not remembered: a hand edit not yet reloaded is
   the starting point, and is kept.
2. The change is applied to it as a document: its keys, in its order.
3. The result is written out in the file's own format (ZON, with enum
   literals, or JSON), with only the keys the document has: defaults
   stay defaults. A key burrow doesn't know, or a value of the wrong type,
   is refused (400) naming its path (`rules[2].to[0].weight: a number
   expected, not a string`).
4. If those bytes are what the file would be unchanged, nothing more is
   done (`"changed": false`): the file, comments and all, is left alone.
5. They are loaded exactly as a reload would load them: rules checked,
   rules files compiled, certificates read. Any failure is a 400 with
   the reason, and nothing changes.
6. They replace the file atomically (a temporary file in the same
   directory, renamed over it; through a symlink, the file it names),
   keeping its permissions, with the old contents kept as `FILE.prev`.
7. Only then does the new config take effect, for new requests; requests
   in progress finish with the old one.

Comments in a ZON file are lost when the port rewrites it (step 4 aside).

Keys a reload can't change (the ports, cache sizes, the disk store,
`management_port`, ...) are written to the file but take
effect at the next restart; the answer lists them in
`restart_required`, and `GET /config/effective` goes on showing the
values in use.

Which remap rules file `/remap` changes is the one the config file names
(the file a change is loaded with): after `remap_rules_file` changes
through `/config`, `/remap` follows it.

Each change applied, or refused, is logged on stderr, as a reload is.

## Answers

Every answer is JSON, with `Cache-Control: no-store`. A refusal is
`{"error": "..."}` with its status: 400 for a change that is not valid,
404 for no such rule or endpoint, 405 for a method a path doesn't take
(with `Allow`), 409 for a rule name used twice, 413 for a body over
16 MiB, 415 for a body not marked JSON, 421 for a Host that isn't local,
500 when a file can't be read or written.

## Who can use it

The port listens on 127.0.0.1 only, and has no credential of its own:
anything on the machine that can connect to it can change the config.

Two checks keep web pages out. A request with a body must be marked
JSON (`Content-Type: application/json`, or
`application/merge-patch+json` for `PATCH`): a browser won't send that to
another site without asking first, and the port never agrees. And the
Host must be `localhost`, `127.0.0.1` or `[::1]` (any port), so a name
pointed at 127.0.0.1 (DNS rebinding) is refused (421).

To manage burrow from elsewhere, forward to the port through burrow
itself, with a remap rule on the public port, guarded as any rule is:

```zig
.{
    .name = "manage",
    .from = "https://manage.example.com",
    .allow = .{"10.0.0.0/8"},
    .rules_file = "conf/rules/manage.zig", // say, a token check
    .to = .{.{ .url = "http://127.0.0.1:9900" }},
},
```

burrow sends the parent's authority as the Host (`127.0.0.1:9900`), so
the Host check passes, and never caches the answers (`no-store`). To the
port, a request forwarded this way comes from 127.0.0.1 like any other:
the rule is the only gate, so don't map it from a rule anyone can reach.
burrow never sends a `POST` or `PATCH` to a parent twice unless the
first was never sent (RFC 9110 §9.2.2); a `PUT` or `DELETE` may be sent
again on a retry code, which is safe, since applying it twice leaves the
same result.

A change made through that rule may replace the rule itself: the request
finishes with the rules it started with, and gets its answer.

## Not managed here yet

The rules files a rule runs (`rules_file`), plugin libraries,
certificates and keys, and the access log's file are files of their own:
change them on disk and `POST /reload`. A change to remap rules can list
plugins (docs/plugins.md), but only files in burrow.zon's `plugin_dir`,
which this port can change only for the next restart: it cannot load code
from anywhere else. There is no history beyond the one `FILE.prev`.
