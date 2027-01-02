# Clients and parents

HTTPS, HTTP/2, proxies and timeouts, on both sides of burrow.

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
([docs/benchmarks.md](benchmarks.md#kernel-tls)). A network card that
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

### Client certificates

A remap rule, or the stats endpoint, can be for clients with a certificate
only. burrow.zon names the CAs that sign them (PEM, one or more):

```zig
.client_ca_file = "/etc/burrow/clients-ca.pem",
```

and remap.zon says what needs one, and whose:

```zig
.stats = .{ .client_certs = .{ "ops.example.com", "monitor.example.com" } },
.rules = .{
    .{
        .name = "admin",
        .from = "https://admin.example.com",
        .client_certs = .{"ops.example.com"},
        .to = .{.{ .url = "http://127.0.0.1:9900" }},
    },
},
```

- **Names** are the certificate's DNS names (its subject alternative
  names) or, if it has none, its common name (`"Ops Laptop"`). They match
  whole, in any case; a wildcard in a certificate matches nothing.
  `.{"*"}` takes any certificate those CAs signed.
- **Anyone else gets a 403** there: without a certificate, or with one
  that has another name, another CA, or has run out, or is for servers only
  (its extended key usage). They are served as before everywhere else.
- **Over plain HTTP** there are no certificates: the stats answer 403, and
  a rule with `client_certs` must have an `https://` `from`. A second rule
  for the same place over `http://` is a way around it.
- **`allow` and `deny`** count too: a client must pass both.
- **Every HTTPS client is asked** for a certificate once a rule, the
  stats or a [rules file](rules.md#client-certificates) needs one, as the
  stats answer on any host. One without connects all
  the same. A browser may ask its user, if it has a certificate of those
  CAs.
- **Who came** is in the [access log](access-log.md), as `cert`, and a
  rules file can read the certificate's fields, to decide on them or to
  pass them to a parent.
- **Every certificate in the file is trusted as it is**: an intermediate CA
  does not need its root there, and without the root only its own
  certificates count. A client's own certificate there lets that client in
  by itself.
- **To shut a client out**, take its name off the list and reload: that
  counts at once, on open connections too. burrow reads no revocation
  lists. After a change to `client_ca_file`, or the first `client_certs`,
  a connection opened before it gets a 421 where a certificate is needed,
  and is closed (over HTTP/2, told GOAWAY), for the client to ask again on
  a new one (RFC 9110 §15.5.20).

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
takes up a change for new connections). Malformed requests (§8.1.1: names in upper
case or with characters HTTP does not allow, connection fields, a body unlike its `content-length` and the rest) are reset, and
broken frames end the connection with RFC 9113's error codes. Header
lists over 24 KiB are answered 431: HTTP/1.1's 16 KiB of head, and room for
the 32 bytes that §6.5.2 counts for each field. So are requests that repeat
large fields by naming them in the connection's header table (HPACK, RFC
7541) again and again, a byte each: what a request takes from the table may
come to no more than the table holds, 4 KiB, which one naming each field
once never passes.

Frames that carry no request and no body (PING, SETTINGS, PRIORITY,
WINDOW_UPDATE, unknown types, empty DATA, resets and small frames for a stream that is
over) take work to read and often to answer, so a client may not send them
without end (§10.5): `http2_control_frames_per_second` (default 100; 0 for
no limit; a reload takes up a change for new connections), and two seconds'
worth at once. Each request, and what burrow sends in answer, allows more
of them, so a client that downloads much may give its windows back as often
as it likes; one that opens them a byte at a time may not. Past the limit
the connection ends with `ENHANCE_YOUR_CALM`, counted in the
[stats](stats.md) (`http2.floods`). A client that
then connects again may send as many again: the
[abuse shield](abuse-shield.md) counts each such end as an HTTP/2 error, and
can block the address.

Nor may a client open requests and give them up without end, by canceling
them or by a fault that has burrow reset them: each may be work for a
parent, and costs the client next to nothing. It may give up
`http2_canceled_requests_per_second` (default 20; 0 for no limit; a reload
takes up a change for new connections), and at once twice
`http2_max_concurrent_streams`, so that a page may be left with all it had
open. Past that the connection gets a GOAWAY with
`NO_ERROR`: requests in progress finish, and further ones take a new
connection. It is no harder than that because the connection may be a
proxy's, where it carries others' requests too: a burrow below cancels the
downloads over `max_object_bytes` that its own clients leave. The stats count it (`http2.cancel_goaways`).
The shield counts each as an HTTP/2 error, and so limits them for an address
(`max_h2_error_rate`).

The client timeouts apply per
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

## HTTPS parents

A parent whose `url` is `https://` is asked over TLS (1.2 or 1.3), on
OpenSSL as for clients. Its certificate must be trusted by the system's
CAs (OpenSSL's default locations; `SSL_CERT_FILE` or `SSL_CERT_DIR` in
burrow's environment replace them) or by a CA in burrow.zon's
`parent_ca_file` (PEM, trusted as well), must name the parent's host, and
is checked against the clock at every handshake. A parent named by an IP
address must have it in its certificate; a name is also sent as SNI.
TLS connections are kept open and reused, as plain ones are, up to
`parent_request_max_idle_connections` idle and for
`parent_request_idle_connection_timeout_ms`.

A handshake that fails, such as for an untrusted certificate, fails that
attempt like an unreachable parent, and burrow's stderr says why
(`burrow: TLS with parent host:443: self-signed certificate`).

### burrow's own certificate

A parent may ask burrow for a certificate, so that only your edges can
reach it. burrow.zon names the one to show, and its key (PEM; the
certificate, then intermediates; the key not encrypted):

```zig
.parent_cert_file = "/etc/burrow/edge.pem",
.parent_key_file = "/etc/burrow/edge.key",
```

- **Every https parent that asks** is shown it, for requests and health
  checks alike. One that doesn't ask never sees it.
- **It must be for clients** (`clientAuth`, if it has an extended key usage):
  most servers, burrow among them, refuse one that is for servers only.
- **Where the parent is a burrow**, its rule lists the certificate's name
  in [`client_certs`](#client-certificates), and answers 403 to any other.
- **A parent that ends the connection** for want of a good certificate fails
  that attempt, and stderr has its reason (`burrow: TLS with parent
  host:443: tlsv13 alert certificate required`).
- **A reload takes up a renewed one**, and a changed `parent_ca_file`.
  Connections made with the old files finish what they carry and take
  nothing more.

A 421 from an https parent, on a connection that has carried requests
before, is asked again on a new one (RFC 9110 §15.5.20): burrow gives one
after its own `client_ca_file` changes.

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
allows). Idle connections are pinged too, every 10 s until they close. A shutdown sends GOAWAY on each. A reload changes little here:
`http2_control_frames_per_second` is for new connections,
a rule's new `protocol` applies to its next requests, and connections to
parents no longer named close when idle.

- **Control frames without end** end a parent's connection as they do
  [a client's](#http2), under the same `http2_control_frames_per_second`;
  interim responses (1xx) count as well. All its requests in progress fail,
  as with any connection lost: a GET is retried, a POST is not, and it counts
  toward `parent_down_failures`. The stats have it (`http2.parent_floods`),
  and stderr says which parent.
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
  the stats). One still waiting for a free stream when the connection is to
  end moves to a new one, which is not counted as a try.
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
  `retry_codes` and `down_codes` apply to it.
- **Limits.** The proxy is `http://`, with a name or an IPv4 address;
  anything else is refused when the rules load. `proxy_url` still also
  names the parent for `consistent_hash`, as in Go grove.

## Timeouts

Parent timeouts:

| Key | Where | Description |
| --- | --- | --- |
| `parent_request_timeout_ms` | burrow.zon (default 30000) | Time to connect to a parent, TLS handshake included. |
| `timeout_ms` | remap.zon: the top level, a rule, or a `to` | Time for one parent request, from connecting to the last byte of a body read whole before it is sent (up to 256 KiB, or chunked). A body sent as it arrives ([Large responses](caching.md#large-responses)) has `timeout_ms` to its response head and then for each read to make progress, with no bound on the whole (a slow parent that keeps sending, or slow clients, may make it take longer). The most specific level wins. |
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

`parent_response_header_bytes` (default 8192, 1024 to 65536) is the most a
response head from a parent may take, over HTTP, HTTPS and HTTP/2 alike.
Over HTTP/2 parents are told it, and each field counts 32 bytes more than
its name and value (RFC 9113 §6.5.2). A longer head is a 502, logged as
`HeadTooLong` and counted in the [stats](stats.md) as `head_too_long`; it
does not count towards marking the parent down. Each plain HTTP/1.1
connection, idle ones included, holds a buffer of that size. Changing it
takes a restart.

An answer from a parent that gives its length as more than 2^56 bytes is a
502 too: no such file is real, and sums with such numbers could overflow.

The header clock stops only at the final response head: 1xx interim
responses do not stop it. If a GET or HEAD is re-sent because a pooled
connection turned out dead, the clock keeps running from the first
connection.

When a connect, header or request timeout passes, the request is canceled, its
connection dropped, and the next parent is tried (up to `retry_num` retries). If every parent
timed out the client gets 504 (502 when they refused or failed), or a stale
cached copy where RFC 9111 allows serving stale.

`retry_num`, `retry_codes` and `down_codes` are set at the top level of
remap.zon or in a rule, the rule's winning. A retry moves on to another parent,
so they belong to the rule, not to a parent: one set in a `to` is refused
when the rules load.

| What a parent does | Another is asked | It counts towards [marking it down](#parents-that-are-down) |
| --- | --- | --- |
| No connection, or no answer in time | yes | yes |
| Answers with one of `down_codes` | yes | yes |
| Answers with one of `retry_codes` | yes | no: the count starts again |
| Answers with any other status | no | no: the count starts again |
| Answers with a longer head than burrow takes | yes | no |

`retry_num` is for all of them together. A request that must not be sent
twice, such as a POST, is sent again only if the parent never got it, so never
for a status. With no parent left to ask, the client gets the last answer.

### Groups of parents

A rule's parents can be in groups, asked in order: the caches of this site,
say, then those of another, then the origin. `groups` takes the place of
`to`:

```zon
.retry_num = 4,
.retry_group = .same,
.groups = .{
    .{ .to = .{ .{ .url = "http://10.0.0.5" }, .{ .url = "http://10.0.0.6" } } },
    .{ .parent_selection = .round_robin, .to = .{ .{ .url = "http://10.8.0.5" }, .{ .url = "http://10.8.0.6" } } },
    .{ .to = .{.{ .url = "https://origin.example.com" }} },
},
```

- **The first group has every request** while its parents answer. The others
  get only what it failed.
- **Each group chooses among its own**, by its `parent_selection`, or the
  rule's if it has none, and by its parents' weights.
- **`retry_group`** (a rule's, or the top level's) says where a retry goes:
  - `.same` (the default): to the group's other parents, then to the next
    group. For caches that share the load, so that a URL stays on few of
    them.
  - `.next`: straight to the next group, and after the last to what is left
    of the first. For groups whose parents fail together, such as one site's.
- **`retry_num` counts them all.** With `.same`, the origin above is asked
  after four failures, so `retry_num` must be at least 4 (with `.next`, 2).
  Where it is too low for the last group ever to be asked, the rules are
  refused, unless `parent_down_failures` is on or the rule has a
  `health_check`.
- **Parents that are down** ([below](#parents-that-are-down)) are passed over,
  and that uses up no retries. A group with some up still has its requests,
  with `.next` too; one with none up is passed over whole, until one of its
  parents answers again. With `.same`, turn this on: each request otherwise
  goes through all of a dead group first. A parent of a later group that was
  marked down stays so until a request comes to its group again, unless it has
  [health checks](#health-checks).
- **The cache key** has the first group's first parent, as it has the first
  of a plain `to`. An object is the same one whichever group it came from, so
  every group must serve the same content.
- **A parent is in one group** of a rule; the same one in two is refused.

The [stats](stats.md) say which group each parent is in.
`tools/check-groups.sh` checks it end to end.

### Parents that are down

A dead parent costs every request sent to it a failed attempt, and one that
no longer answers at all costs it the whole timeout. burrow can remember
such a parent (burrow.zon; a reload takes both up):

| Key | Default | Description |
| --- | --- | --- |
| `parent_down_failures` | 0 (off) | Failures in a row that mark a parent down. 3 is a good start. |
| `parent_down_ms` | 10000 | How long it is then left alone, before one request tries it. |

- **What counts.** No connection (refused, timed out, or its TLS handshake
  failed), no answer in time, a connection lost before the answer, or an answer
  with one of the rule's `down_codes`. Any other answer starts the count again.
  A failed request that was sent before the parent's latest answer
  does not count, so slow URLs do not mark down a parent that answers others.
- **`down_codes`** (`.{503}`, say; none by default, and only 5xx) are for what a
  parent answers when it is itself in trouble. A status it also gives for one
  bad URL lets whoever asks for that URL again and again mark it down. So does
  one that a cache passes on from an origin of its own: for such parents leave
  them to `retry_codes`. Set them alike in the rules that share a parent: in
  one without them, the same 503 starts the count again.
- **While it is down** its requests go to the parents they would have gone to
  after a failed attempt, by the same `parent_selection`, and that does not
  use up `retry_num`. The other parents' URLs stay where they are.
- **When its time is up** one request tries it. If it answers, it has its
  share again at once. If not, it stays down as long again, and that request
  goes on to another parent if the rule has one, even with `retry_num = 0`. The client only waits
  longer. A request that must not be sent twice, such as a POST, tries it only
  when no other has for another `parent_down_ms`, and gets the error if the
  parent took it and did not answer.
- **It is never ruled out.** Parents that are down are asked last, after every
  group's others. With every one of a rule's down, they are asked as if none
  were.
- **A parent is a scheme, host and port**, and the proxy it is asked through.
  Every rule that names it shares what is known, so a rule with a very short
  timeout can mark it down for the others. A forward proxy's own 502 or 504 for
  an `http://` parent is an answer like any other: it counts only where it is
  one of `down_codes`.

burrow says on stderr when a parent goes down and when it is up again, and the
[stats](stats.md) have `down` and `marked_down` for each. A restart starts
with all of them up.

Finding out takes as long as the timeouts allow: with
`parent_request_timeout_ms` at its default, 30 s for a host that is gone. A
second or two is enough for most networks.

### Health checks

Marking parents down by what requests find costs some requests a wait, and says
nothing of a parent none come to. burrow can ask them itself: with a
`health_check`, a rule's or the top level's of remap.zon, it sends each parent a
GET every few seconds.

```zon
.health_check = .{ .path = "/health", .interval_ms = 5000 },
```

| Key | Default | Description |
| --- | --- | --- |
| `path` | | The path, and query if any, to ask for: at the parent's root, whatever path its `url` has. `""` in a rule: none for it. |
| `interval_ms` | 5000 | From one check of a parent to the next. |
| `timeout_ms` | 2000 | For the whole answer. |
| `failures` | 3 | Failed checks in a row that mark it down. |
| `passes` | 2 | Passed checks in a row that have it up again. |
| `codes` | 200 to 399 | The statuses that pass, as a list: `.{ 200, 204 }`. |

- **A check fails** with any other status, with no whole answer in time, or with
  one over 1 MiB. A redirect is not followed.
- **A parent that fails them is down** as [above](#parents-that-are-down): asked
  last, and with every one down asked all the same. No request is used to try
  it: the checks go on, and bring it back.
- **Only the checks bring it back.** It stays down though it answers requests, so
  a parent can be taken out of service by having it answer its health URL
  with a 503.
- **They work with `parent_down_failures` or without.** With both on, a parent is
  down while either says so. One that requests marked down is left alone for
  `parent_down_ms`; then a check that passes brings it back, and the next
  request that fails marks it down again. So use both: a parent can be fine at its
  health URL and fail at the rest, and requests find a dead one sooner.
- **A parent has one check**, however many rules name it, and all of them know
  what it says. Rules that ask for different ones of the same parent are refused.
- **It is asked as requests are**: by the first such rule's `protocol` and
  `proxy_url`, on pooled connections, with `User-Agent: burrow-health-check`.
  Rules files and plugins do not see it.
- **Ask for something the parent answers itself.** A cache that has to pass it on
  fails with its origin, and all of a site's caches with it.

burrow says when a parent goes down and is up again, and the
[stats](stats.md) count each one's checks (`health_checks`,
`health_checks_failed`). At a start, or for a parent a reload adds, it is up
until its checks fail. `tools/check-health.sh` checks it end to end.

### Broken downloads

A parent may fail partway through a file: its connection is lost, or it sends
nothing for `timeout_ms`. burrow then asks the next parent for the bytes still
missing and carries on, so the client sees a pause, not a broken download.
What it stores is whole.

- **Only the same file.** The first answer must have a strong `ETag`, and the
  next parent's must have the same one (`Range` and `If-Range`, RFC 9110
  §13.1.5, §15.3.7.3). A parent with another version is passed over. So the
  parents must give a file the same `ETag`: servers that make it from local
  file details, such as an inode number, do not.
- **Each parent asked is one of the `retry_num`**, along with those tried
  before the download began. They are asked in the usual order; one
  parent on its own is asked again. With `retry_num = 0` nothing is resumed.
- **A parent that ignores `Range`** is read from the start, up to 64 MiB, to get
  to the missing part.
- **Not resumed:** an answer without a `Content-Length`, one with only a weak
  `ETag` or none, and, where a rule has a `send_request` hook, a response that
  is sent to clients as it is fetched for the cache (those hooks need the
  client's request, which may be gone).
- **It does not count** towards [marking the parent
  down](#parents-that-are-down): it had answered.

When no parent can go on, the download ends as [Large
responses](caching.md#large-responses) says: cut short, and not stored. burrow
says on stderr where a download was resumed, or why not, and the
[stats](stats.md) count those each parent went on with (`resumed`).
`tools/check-resume.sh` checks it end to end.

Client timeouts, all in burrow.zon (0 for none):

| Key | Default | Description |
| --- | --- | --- |
| `client_idle_timeout_ms` | 60000 | Waiting for the next request on a kept-alive connection, from when the client has all of the last response (Linux; until then `client_write_timeout_ms` applies). The connection is closed; over HTTP/2, a GOAWAY goes first, up to 1 s before. |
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

### Ending clients' connections

`.connection_close = true`, in burrow.zon or in a rule, ends clients'
connections as they are used, to move clients elsewhere, say: DNS or a load
balancer may send them to another cache, but only for a new connection. A
reload takes it up, for open connections too.

- **HTTP/1.1:** the next response has `Connection: close` (RFC 9112 §9.6), and
  the connection ends with it.
- **HTTP/2:** the client is told after a response, once the connection has been
  open for a second, and told twice (RFC 9113 §6.8). The first GOAWAY refuses
  nothing, so that no request on its way is lost. The second, a second later,
  names the last request taken. Those in progress finish, and the connection
  closes.
- **A rule's** ends an HTTP/2 connection for the other rules' requests on it
  too.
- **A connection idle since before the reload** is told nothing: it ends with
  its next request, or after `client_idle_timeout_ms`.
- **It costs** new connections and TLS handshakes: over HTTP/1.1 one a request,
  over HTTP/2 about one a second for a busy client. Turn it off again
  afterwards.

### Loops

A rule whose parent is burrow itself, or another cache that asks this one
again, would send a request round until something times out. So burrow adds
itself to the `Via` field of each request it sends to a parent (RFC 9110
§7.6.3), after what the client sent, as in `Via: 1.1 burrow-8f0e7a525d1c4a8e`:
the HTTP version the request came with, and a name made at random at each
start. A request that has this burrow's own name is refused with `508 Loop
Detected`, before the cache is looked at, and counted in the
[stats](stats.md) (`loops`).

- Every burrow has another name, so tiers need no setting. But a request
  may not pass the same burrow twice, by two of its rules either.
- Rules files and plugins can't change a request's `Via` or `Max-Forwards`. A cache between
  that takes it off hides the loop.
- Some servers answer otherwise when a request has `Via`. nginx does not
  compress for one unless `gzip_proxied` says so (`gzip_proxied any;`).
- Responses to clients get no `Via` of burrow's: a gateway need not add it.

To see the way a request takes, send a `TRACE` with `Max-Forwards` 0, then
1, and so on (RFC 9110 §7.6.2): each hop takes one off, and the one that gets
a 0 answers.

```
curl -X TRACE -H 'Max-Forwards: 1' http://www.example.com/a
```

burrow does so for `TRACE` and `OPTIONS`, for clients the rule lets in. Its
answer to a `TRACE` is the request as it came, `Via` included, without
cookies, credentials, signatures and tokens; to an `OPTIONS`, an empty 200.
One that has come round a loop is answered too, where any other gets the
508. A `Max-Forwards` that is no number gets 400. Other methods' goes on as it
came.

### Request bodies

A request body is held in memory until the parent has it, so that nothing
is sent for one that is cut short.

- **It is read last.** A request refused for its host, its client's
  address, its signature or token, or by a rules file, is answered without
  its body, and without the `100 Continue` a client may wait for (RFC 9110
  §10.1.1). Its HTTP/1.1 connection then closes; a client that sends on
  regardless has up to 2 s, and may see a reset. A body with a
  `Content-Length` of up to 16 KiB is read at once instead, and the
  connection stays open.
- **`Expect`** stays with burrow: a parent is asked once the body is here,
  and gets no such field, nor do rules files see it. Anything but
  `100-continue` in it gets `417 Expectation Failed`, stored response or
  not.
- **One body** may have 64 MiB; a larger one gets 413, before any of it is
  read where its `Content-Length` says so.
- **All together** may take `request_body_memory_bytes` (burrow.zon, default
  256 MiB; 0 for no limit), counted as they arrive. One there is no room for
  gets 503 with `Retry-After: 1`. Those of up to 16 KiB are not counted. A
  limit under 64 MiB is also the limit for one.

A few clients the rules let in can fill that memory and keep others'
bodies out. The [abuse shield](abuse-shield.md) limits what one address may
ask for.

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
that is the scheme's own may be given or left out, on either side). Case
does not matter in the host, on either side (RFC 9110 §4.2.3): burrow
takes both in lower case. Past the host, `from` is a literal prefix, its
case included. What follows it goes after the
parent's URL, always as a path: a `/` is put between where neither has
one.

Servers differ in how they read a path, so one that could be read as
another gets 400 (403 where the rule has `url_sig` or `cat`):

- One with `#`, which no request target has.
- One with a dot segment (`/a/../b`, `/./b`), also as `%2e`, `..;x`, or
  with an encoded slash or a backslash beside it. Browsers and curl
  resolve the plain ones before they ask.
- One that would match another rule once decoded, with `//` read as `/`,
  `\` as `/` and `;x` left out. With a rule for `/admin/`, these are
  `//admin/x` and `/%61dmin/x`, also from a client the rule allows.

Any other path goes to the parent as it came, and `/a//b` and `/a/b` are
two cached objects. Upper and lower case differ: for a parent that takes
`/Admin/` for `/admin/`, write a rule for each.
