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
the default fails to start, saying the port is in use.

## Endpoints

| Method and path | What |
| --- | --- |
| `GET /` | the endpoints |
| `GET /stats` | the stats report ([stats](stats.md)) |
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
| `GET /cache?url=URL` | what a request for URL would find cached ([below](#what-is-cached)) |
| `DELETE /cache?url=URL` | drop it from the cache ([below](#purging-a-url)) |
| `GET /shield/blocks` | the addresses the [abuse shield](abuse-shield.md#seeing-it) blocks now; `?limit=N` of them, 1000 unless given |
| `DELETE /shield/blocks/ADDRESS` | unblock one |
| `DELETE /shield/blocks` | unblock all |

A `DELETE` of these last three changes no file, only what burrow holds.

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

## From the command line

`burrow -ctl` asks a burrow on the same machine through this port, so
nothing more has to be set up, and whoever can reach the port may use it:

```sh
burrow -ctl status                  # one screen: requests, hits, 5xx, parents down, caches
burrow -ctl status -every 5         # rates, a line every 5 seconds
burrow -ctl parents                 # each parent by rule: up or down, and why
burrow -ctl stats                   # the whole report, as GET /stats
burrow -ctl reload                  # as SIGHUP, and says what came of it
burrow -ctl leave on                # have clients leave; off, or nothing to see which
burrow -ctl blocks                  # what the abuse shield blocks (-limit N of them)
burrow -ctl unblock 192.0.2.1       # or -all
burrow -ctl lookup http://www.example.com/a.jpg   # is it cached, where, how old
burrow -ctl purge http://www.example.com/a.jpg    # drop it from the cache
```

```
burrow on 127.0.0.1:9900, up 3d 4h
requests   81230411, hit ratio 93.1%, 12 waiting
responses  2xx 80114020 3xx 1101377 4xx 14998 5xx 16 (0.00% 5xx)
parents    4, 1 down, 211 failed attempts
  down: http://origin2.example.net
cache      default: memory 7.9 GiB of 8.0 GiB, 27011 objects; disk 40118220 objects
```

- **Which burrow:** the one on port 9900, unless `-port PORT` names
  another or `-cfg FILE` a config file to read `management_port` from.
- **For scripts:** `-json` answers in JSON. The exit status is 0 only if
  the command did what it says; why it did not goes to stderr.
- **`status`** counts from burrow's start, as the [stats](stats.md) do;
  `-every` shows what happened since the line before, and goes on when
  burrow is started again.
- **`leave`** sets `connection_close`
  ([ending clients' connections](connections.md#ending-clients-connections))
  as a `PATCH /config` does: it is written to the config file, whose
  comments are lost, and lasts through a restart. If the file says so
  already it is left alone. A rule's own `connection_close` is another
  matter. Under conf/systemd's units burrow cannot write there until allowed
  ([systemd](operations.md#under-systemd)).

## What is cached

`burrow -ctl lookup URL`, or `GET /cache?url=URL` with the URL
percent-encoded, says what a `GET` for the URL would find, as a client asks
for it:

```
http://www.example.com/a.jpg
  rule     www
  key      GET:http://origin.example.net/a.jpg
  cached   fresh
  age      4m 10s, fresh for 55m 50s
  in       memory and on disk
  status   200, 24.6 KiB
  | Content-Type: image/jpeg
  | Cache-Control: max-age=3600
```

- **It goes the way a request does**, through the same remap rule and rules
  file, so the key is the one a request gets. What a client sends can count
  too: `-H 'Accept-Encoding: br'` gives the request a header (`&header=` in
  the query), for a rules file, for `compress`, and to choose among the
  copies of a response with `Vary`. Without the right headers it says there
  may be other copies, but not which: they are not listed anywhere.
- **It changes nothing.** No parent is asked, no count in the stats changes,
  nor a rules file's; and the object is no more recently used than before.
  (A plugin's `remap` runs, and counts what it counts.)
- **Who may ask is not looked at:** addresses, client certificates,
  signatures and tokens. A signature or token in the URL is cut out, and may
  have expired. To a rules file the client is 127.0.0.1.
- `cached` is one of: fresh; stale, to be validated before or while it is
  served; validated each time (`no-cache`), or once stale never served without
  it (`must-revalidate`, `s-maxage`); or stale by a
  [revalidation rule](revalidate.md).
- **A sliced object** also has how many of its [blocks](slicing.md) are stored:
  the others are fetched when they are asked for. A `?` for one of over
  262144 blocks.
- A URL that is not cached is an answer like any other, with exit status 0:
  a script reads `cached` in the `-json` answer. One no rule is for, or that
  no request could have, is an error (404, 400).

## Purging a URL

`burrow -ctl purge URL`, or `DELETE /cache?url=URL`, drops what is cached
for a URL, so that the next request for it goes to the parent:

```
http://www.example.com/a.jpg
  rule     www
  key      GET:http://origin.example.net/a.jpg
  purged   from memory and the disk tier
```

- **The URL is found as `lookup` finds it**, signature and token cut out.
  `-H` matters only where a rules file makes the key from a header.
- **Every copy goes**: all those of a response with `Vary`, or compressed, and
  a [sliced](slicing.md) object whole.
- **Once it says so, it is done.** No request that comes after gets the old
  one, and a crash does not bring it back. A response being sent, or fetched, at
  that moment goes on to its client, but is not stored.
- **Purge the parents first.** Only this burrow's copy goes: where the parent is
  a cache too, it answers with its own. Browsers keep theirs. To reach every
  tier at once, or many URLs, use a [revalidation rule](revalidate.md); it also
  costs less, as what has not changed is not sent again.
- The space on disk is used again as the store comes round to it; until then
  the bytes are there, though nothing finds them.
- A URL that was not cached is no error: `purged` is false in the `-json`
  answer. One no rule is for, or that no request could have, is (404, 400).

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
   So burrow must be able to write in that directory, or the change is a
   500 and nothing changes: with conf/systemd's units it can't, until
   allowed ([systemd](operations.md#under-systemd)). An `access_log` file
   that isn't there is made just before the rename, so a refused change
   leaves none behind (unless it is the rename that fails).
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
or JSON nested more than 32 deep, 404 for no such rule or endpoint, 405 for a method a path doesn't take
(with `Allow`), 409 for a rule name used twice, 413 for a body over
16 MiB, 403 for a change asked by a web page of another origin (its
`Origin` field), 415 for a body not marked JSON, 421 for a Host that
isn't local, 500 when a file can't be read or written.

With no file descriptors left (or another reason a connection can't be
accepted), burrow tries again ten times a second: the port answers again
once there are some. What it logs is in
[operations.md](operations.md#when-connections-cannot-be-accepted).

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
    .client_certs = .{"ops.example.com"}, // needs client_ca_file (connections.md)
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

The rules files a rule runs (`rules_file`), the keys its URLs are signed
with (`url_sig`), the issuers of its tokens (`cat`), its revalidation
rules (`revalidate`), plugin libraries,
certificates and keys, and the access log's file are files of their own:
change them on disk and `POST /reload`. A change to remap rules can list
plugins (docs/plugins.md), but only files in burrow.zon's `plugin_dir`,
which this port can change only for the next restart: it cannot load code
from anywhere else. There is no history beyond the one `FILE.prev`.
