# burrow and Go grove

burrow began as a port of Apache Traffic Control's grove, whose source
(`~/master/grove`, branch `zig-port` for this history) was its reference.
It is not compatible with it.

## Where it differs from Go grove

- **The caching rules follow RFC 9111** ([caching](caching.md)), not go-rfc's.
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
- **Parents can be in groups**, asked in order
  ([docs/connections.md](connections.md#groups-of-parents)); Go grove had
  one list.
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
  request ([docs/rules.md](rules.md#marking-packets)).

## Not ported yet

- **HTTP/2 server push**, either way.
- **WebSocket** and other `Upgrade` pass-through.
- **Go grove's cache inspector** (`http_cacheinspector`), a page listing
  what the cache holds.

None of Go grove's plugins is a burrow [plugin](plugins.md); what they do is
built in:

- `http_stats` and `record_stats`: the [stats endpoint](stats.md), smaller
  than `/_astats`.
- `ats_log`: the [access log](access-log.md).
- `modify_headers`, `modify_parent_request_headers` and
  `modify_response_headers_global`: [rules files](rules.md).
- `if_modified_since` and `range_req_handler`: conditional and Range
  requests are answered from the cache.

`http_memstats` and `http_callgc` are about Go's runtime, and
`grovetccfg` (Go) does not apply to burrow. Go grove's `plugins` and
`disable_http2` keys (its main config) are not in burrow.zon, so a
burrow.zon with them doesn't load; burrow's own plugins are listed in
remap.zon.
