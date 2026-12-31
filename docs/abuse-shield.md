# Abuse shield and TLS fingerprints

Ports of two Apache Traffic Server plugins (Apache License 2.0, credited in
NOTICE). Built into burrow (src/plugins/abuse_shield,
src/plugins/jax_fingerprint), as its other ports of ATS plugins are. A plugin
it loads ([plugins.md](plugins.md)) could not do this: it is first called
for a request, and these act as a connection is accepted and in the TLS
handshake. Measured ([Steps](#steps)).

- **abuse_shield** (plugins/experimental/abuse_shield): limits each client
  address's rate of requests, connections and HTTP/2 errors, and logs,
  closes or blocks those over it. Here it also limits the connections an
  address holds open, which ATS does outside the plugin
  (`proxy.config.net.per_client.max_connections_in`).
- **jax_fingerprint** (plugins/experimental/jax_fingerprint): names the
  client's TLS software by its ClientHello, as JA3 and JA4. abuse_shield
  matches these against lists.

## Fingerprints

| | what it is | here |
|---|---|---|
| JA3 | MD5 of the hello's version, ciphers, extensions, groups and point formats, in the order sent. A browser that shuffles its extensions has a new one each time. | yes: lists of known bad clients use it |
| JA4 | the same facts sorted, then hashed, after a readable part (`t13d1516h2_...`): unmoved by shuffling | yes |
| JA4H | of the HTTP request, not the hello | no: patent-pending, under the FoxIO License 1.1, which does not permit monetization. JA4 is BSD 3-Clause. |

- **Computed once a connection**, during the handshake, from the hello's
  own bytes (src/plugins/jax_fingerprint), in about 1.5 µs for both. Not from
  OpenSSL's list of its extensions, which leaves out those OpenSSL does not
  know (Chrome's ALPS, for one) and would give fingerprints no other tool
  agrees with; ATS parses the bytes too. Tested against the JA4 Wireshark
  gives for Chrome's hello, and end to end against another implementation
  (tools/fingerprint-client.py).
- **Off unless asked for**, in burrow.zon:
  `.tls_fingerprints = .{ .ja3, .ja4 }`. They go in the access log
  (`ja3=`, `ja4=`), and to rules files and plugins, which can put them in
  a header for the parent. Those a shield rule needs are computed too, and
  seen in the same places. A plain HTTP connection has none.
- ATS's `servernames`, `via_header`, modes and separate log file are left
  out: a rules file does the first three, the access log the last.

## The shield

`.abuse_shield = "conf/shield.zon"` (or .json) in burrow.zon: one for the
whole burrow, as the ATS plugin is global. Read again on reload; counts
and blocks are kept.

```zig
.{
    .slots = 50000,
    .block_s = 300,
    .log_interval_s = 10,
    .trusted = .{ "10.0.0.0/8", "2001:db8::1" },
    .rules = .{
        .{ .name = "requests", .max_req_rate = 100, .req_burst = 2, .actions = .{ .log, .reject } },
        .{ .name = "connections", .max_conn_rate = 20, .actions = .{ .log, .close } },
        .{ .name = "held", .max_connections = 100, .actions = .{ .log, .close } },
        .{ .name = "h2-errors", .max_h2_error_rate = 10, .actions = .{ .log, .block, .close } },
        .{ .name = "bad-tls", .ja4 = .{"t13d1516h2_8daaf6152771_02713d6af862"}, .actions = .{ .log, .close } },
        .{ .name = "partner", .max_req_rate = 1000, .addresses = .{"192.0.2.0/24"}, .actions = .{.reject} },
    },
}
```

| key | default | |
|---|---|---|
| `slots` | 50000 | addresses counted for each kind of rate, and blocked, at most (to 1000000) |
| `block_s` | 300 | how long `block` lasts |
| `log_interval_s` | 10 | `log` writes a line an address no more often; and 100 a second in all |
| `ipv6_prefix` | 64 | how much of an IPv6 address tells clients apart |
| `trusted` | none | addresses and ranges never counted nor refused |

Each rule has a `name` of its own, `actions`, and at least one of:

| key | |
|---|---|
| `max_req_rate`, `max_conn_rate`, `max_h2_error_rate` | requests, connections and HTTP/2 errors a second |
| `req_burst`, `conn_burst`, `h2_error_burst` | how many seconds' worth may come at once: 1 unless given, never less |
| `max_connections` | connections open at once. One more is refused; those open go on, and one that ends makes room. |
| `ja3`, `ja4` | TLS fingerprints: a client with any of them |
| `addresses` | the addresses and ranges it is for, instead of all. Other rules on the same limit then leave those alone: "partner" above has 1000 requests a second, not 100. |

| action | |
|---|---|
| `log` | a line on stderr: `burrow: shield: client=192.0.2.1 actions=log,reject rule=requests` |
| `reject` | requests get a 429 with Retry-After, the seconds until one would be served. Not with `close`, nor in a rule with fingerprints or with `max_connections` alone, which are looked at before there is a request. |
| `close` | the connection is reset, without an answer; at accept or in the TLS handshake, before it began. Such requests are not in the access log, but in the shield's counts. |
| `block` | connections from the address are refused at accept for `block_s`. Those it has go on, so mostly with `close`. |

A rule is over its rate until the debt is paid, and what is refused counts
too: a client that keeps asking stays refused; one that waits as told is
served.

Kept from ATS: rules in order, the first that matches wins; within a rule
the rates are ANDed, the fingerprints ORed, the two ANDed; a token bucket
a rule a rate, whose excess is debt paid off over time; a rule for some
addresses only; an unknown key refuses the file, and the running one
stays; if something cannot be told (no room to track an address), the
client is served.

Where each is decided:

| | when |
|---|---|
| a blocked address; connection rate; connections open | at accept, before TLS |
| fingerprints | on the ClientHello, before burrow answers it |
| request rate | when a request's head is read, before the cache |
| HTTP/2 errors | as each is received, or sent for a fault of the client's (ATS counts at the stream's or connection's end), so a flood of resets ends while it runs |

Of a client's resets, those with NO_ERROR count too where the request was
still in progress: it gives it up all the same.
Of the errors burrow sends, only those for a client's fault count.
ATS counts all but NO_ERROR; but burrow also resets streams for reasons of
its own (REFUSED_STREAM while shutting down, INTERNAL_ERROR when a parent
fails, CANCEL on its own timeout), and a restart or a failing parent must
not get good clients blocked. A stream opened past the limit burrow gave, and
a header list too large (431), count too, as does a connection ended for
[control frames without end](connections.md#http2): they never become requests, and
would else be free. A stream opened as another ends is not past the limit,
even if burrow is not done with the one before and refuses it.

A rule with `.ja3` or `.ja4` has them computed, whatever
`.tls_fingerprints` says.

**Memory is bounded.** Each of the three counts has a table of `slots`
addresses. When it is full, a new address contests an old one's slot:
losing weakens the holder, so the busiest stay (the "Udi" table; the ATS
docs cite US patent 7,533,414 and note that it has expired). An address in
debt is never put out; one whose buckets are all full gives way at once,
since an address never seen has full buckets too. Blocks have a table of
their own, and none is put out before its time. A reload that changes the
rules makes new tables, which take over the balances by rule name; one that
changes `ipv6_prefix` keeps the IPv4 addresses only. A restart, or a
reload without `abuse_shield`, forgets everything (but the stats' counts,
other than the tables'). A file has at most 64 rules.

**Cost on a hit.** Every request looks its address up. ATS has one lock a
table; burrow splits each by address into 64, so that threads seldom meet.
Counting an event takes about 70 ns, 160 to 190 with 8 threads doing
nothing else, and 0.9 µs with every slot in debt under a flood of new
addresses (a new address looks at 64 slots at most; with ATS's 1024, and
16 shards, it was 13 µs). Without a shield file, one null check. A hit on
1 KiB in memory takes at most about 0.3 µs more with a shield, of 4.4
([benchmarks](benchmarks.md#the-abuse-shield)).

## Seeing it

The stats have a `shield` object, null without a shield:

| | |
|---|---|
| `matched` | events a rule matched; `rules` has it for each |
| `refused` | connections refused because their address is blocked |
| `blocked`, `block_failed` | blocks made, a block made longer included, and those there was no room for |
| `closed`, `rejected` | connections closed (or refused by a rule, at accept or in the handshake), and requests answered 429 |
| `logged`, `log_dropped` | lines written, and left out as more than 100 a second |
| `blocked_now` | addresses blocked at this moment |
| `requests`, `connections`, `h2_errors` | the table of each rate, null if no rule limits it: its `slots`, those `used`, the `events` counted, those `untracked` because their address got no slot (`no_candidate` of them with every slot looked at in debt), and addresses `evicted` for others |
| `open` | the `connections` open now, from how many `addresses`, and the `most` one has; null if no rule has `max_connections` |

To try a rule before it refuses anyone, give it `.log` alone and watch its
`matched`. Many `untracked` or `evicted`: more `slots` would help.

With `burrow -ctl blocks` and `burrow -ctl unblock ADDRESS` (or `-all`), or on
the [management port](management.md) itself:

```sh
curl -s localhost:9900/shield/blocks
curl -s -X DELETE localhost:9900/shield/blocks/192.0.2.1
curl -s -X DELETE localhost:9900/shield/blocks # all
```

```json
{
  "total": 2,
  "blocked": [
    { "address": "192.0.2.1", "for_s": 281 },
    { "address": "2001:db8::/64", "for_s": 12 }
  ]
}
```

The last to end come first, 1000 unless `?limit=N` asks for another number.
An IPv6 address is unblocked by the range listed or by any address in it.
Unblocking also forgets what was counted of the address (as ATS's
`abuse_shield.clear` does for all): still in debt, it would be blocked
again by its next request. So `DELETE` also helps one that is not blocked but
gets 429s; `unblocked` in the answer is then 0. An address that goes on as
before is blocked again; if it should not be, put it in `trusted`.

## Things to know

- **`reject` is kind, not cheap:** a 429 costs burrow about what a hit in
  memory does. In the flood measured, `block` with `close` gave hits nearly
  all of burrow back, and `reject` almost nothing. Reject at a limit good
  clients may meet, and block at one, several times higher, that they won't:
  put the `block` rule first, as the first rule that matches wins.
- **A rate of connections does not limit how many are held.** At 20 a
  second an address has all of burrow's `max_connections` (1024 by default)
  within a minute, and keeps them by asking for something now and then; no
  other client is then served. `max_connections` in a rule is for that.
  Many clients behind one NAT share it, and an HTTP/1.1 browser opens about
  six: look at `most` in the stats, or start with `log` alone. During a
  [fast restart](fast-restart.md) the new burrow counts from none.
- **The address is the connection's.** Behind another tier, every client
  has that tier's address: list the tiers in `trusted`, and run the shield
  at the edge. The same for many clients behind one NAT: choose rates with
  them in mind, and start with `log` alone.
- **A client that cancels requests counts as sending HTTP/2 errors**
  (RST_STREAM with CANCEL), as in ATS. Players that seek do it too.
- Fingerprints name software, not people, and can be imitated.

## Decided (2026-12-22), both unlike ATS

1. **IPv6 is counted and blocked by /64** (`.ipv6_prefix = 64`; 128 is
   ATS's way): one client commonly has a whole /64 to pick from, and would
   escape every limit by changing address.
2. **An action `reject`** beside ATS's: a request over its rate gets a 429
   (RFC 6585 §4) with Retry-After, which a well-meant client understands.
   ATS can only close the connection.

## Steps

1. **JA3 and JA4**: computed in the handshake, tested against published
   ones; the config key, the access log, rules files and plugins. Done:
   tools/check-fingerprints.sh.
2. **The tables**: buckets, contests, debt, blocks; unit tests with a
   given clock. Done: src/plugins/abuse_shield/table.zig.
3. **The shield**: the file (ZON and JSON), the four places above, reload.
   Done: src/plugins/abuse_shield, tools/check-shield.sh.
4. **Seeing it**: counts in the stats; on the management port, the blocked
   addresses, and a way to unblock one or clear all. Done.
5. **Measured**: hits with the shield off, on, and under a flood. Done:
   tools/bench-shield.sh, [benchmarks](benchmarks.md#the-abuse-shield).
