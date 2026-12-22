# Abuse shield and TLS fingerprints

Ports of two Apache Traffic Server plugins (Apache License 2.0, credited in
NOTICE). The fingerprints (step 1) and the shield's tables (step 2) are built; the
rest of the shield is a plan.

- **abuse_shield** (plugins/experimental/abuse_shield): limits each client
  address's rate of requests, connections and HTTP/2 errors, and logs,
  closes or blocks those over it.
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
  own bytes (src/tls_fingerprint.zig), in about 1.5 µs for both. Not from
  OpenSSL's list of its extensions, which leaves out those OpenSSL does not
  know (Chrome's ALPS, for one) and would give fingerprints no other tool
  agrees with; ATS parses the bytes too. Tested against the JA4 Wireshark
  gives for Chrome's hello, and end to end against another implementation
  (tools/fingerprint-client.py).
- **Off unless asked for**, in burrow.zon:
  `.tls_fingerprints = .{ .ja3, .ja4 }`. They go in the access log
  (`ja3=`, `ja4=`), and to rules files and plugins, which can put them in
  a header for the parent. A plain HTTP connection has none.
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
    .trusted = .{ "10.0.0.0/8" },
    .rules = .{
        .{ .name = "requests", .max_req_rate = 100, .req_burst = 2.0, .actions = .{ "log", "block", "close" } },
        .{ .name = "connections", .max_conn_rate = 20, .actions = .{ "log", "close" } },
        .{ .name = "h2-errors", .max_h2_error_rate = 10, .actions = .{ "log", "block", "close" } },
        .{ .name = "bad-tls", .ja4 = .{ "t13d1516h2_8daaf6152771_02713d6af862" }, .actions = .{ "log", "close" } },
    },
}
```

Kept from ATS: rules in order, the first that matches wins; within a rule
the rates are ANDed, the fingerprints ORed, the two ANDed; a token bucket
a rule a rate, whose excess is debt paid off over time; a rule for some
addresses only; an unknown key refuses the file, and the running one
stays; if something cannot be told (no room to track an address), the
client is served.

Where each is decided:

| | when |
|---|---|
| a blocked address; connection rate | at accept, before TLS |
| fingerprints | on the ClientHello, before burrow answers it |
| request rate | when a request's head is read, before the cache |
| HTTP/2 errors | as each is received, or sent for a fault of the client's (ATS counts at the stream's or connection's end), so a flood of resets ends while it runs |

Of the errors burrow sends, only those for a client's fault count.
ATS counts all but NO_ERROR; but burrow also resets streams for reasons of
its own (REFUSED_STREAM while shutting down, INTERNAL_ERROR when a parent
fails, CANCEL on its own timeout), and a restart or a failing parent must
not get good clients blocked.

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
changes `ipv6_prefix` starts them empty. A file has at most 64 rules.

**Cost on a hit.** Every request looks its address up. ATS has one lock a
table; burrow splits each by address into 64, so that threads seldom meet.
Counting an event takes about 70 ns, 160 to 190 with 8 threads doing
nothing else, and 0.9 µs with every slot in debt under a flood of new
addresses (a new address looks at 64 slots at most; with ATS's 1024, and
16 shards, it was 13 µs). Without a shield file, one null check. Hits are measured before it
is done (step 5).

## Things to know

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
   given clock. Done: src/shield_table.zig.
3. **The shield**: the file (ZON and JSON), the four places above, reload.
4. **Seeing it**: counts in the stats; on the management port, the blocked
   addresses, and a way to unblock one or clear all.
5. **tools/check-shield.sh**, each section with its control, on both
   backends; then hits measured on strix with the shield off, on, and
   under a flood from many addresses.
