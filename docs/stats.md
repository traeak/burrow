# Stats

With `stats_path` set in burrow.zon (say `"/_stats"`; default `""`,
none), a GET or HEAD for that path, on any Host and with any query,
answers JSON instead of being proxied. remap.zon's `stats` lists say
who may read it (403 otherwise); with no `allow` list, anyone may, so set
one:

```zig
.stats = .{ .allow = .{ "127.0.0.1/32", "10.0.0.0/8" } },
```

`client_certs` there asks for a certificate as well
([client certificates](connections.md#client-certificates)).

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
    "timeout": 0, "head_too_long": 0, "body_too_long": 0,
    "bad_response": 0, "protocol_mismatch": 0, "unprocessed": 0, "failed": 0
  },
  "parents": [
    { "rule": "lab", "group": 0, "url": "http://127.0.0.1:18082",
      "attempts": 7, "responses_5xx": 2, "down": false, "marked_down": 0,
      "errors": { "header_timeout": 1, ... } }
  ],
  "counters": [ { "name": "rules.denied", "value": 3 } ],
  "access_log": { "sent": 0, "dropped": 0, "connects": 0 },
  "waiting": 0,
  "request_bodies": { "bytes": 0, "refused": 0 },
  "response_bodies": { "bytes": 0, "passed_on": 0, "in_pieces": 0 },
  "http2": { "floods": 0, "parent_floods": 0, "cancel_goaways": 0 },
  "loops": 0,
  "cat_replay": { "used": 0, "refused": 0, "forgotten": 0 },
  "shield": {
    "matched": 12, "refused": 40, "blocked": 1, "block_failed": 0,
    "closed": 1, "rejected": 11, "logged": 2, "log_dropped": 0,
    "blocked_now": 1,
    "rules": [ { "name": "requests", "matched": 12 } ],
    "requests": { "slots": 50000, "used": 310, "events": 9000,
                  "untracked": 0, "no_candidate": 0, "evicted": 0 },
    "connections": null, "h2_errors": null,
    "open": { "connections": 52, "addresses": 9, "most": 12 }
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
`objects`, a parent's `down`, the shield's `blocked_now` and `used`) counts since start; for rates, read twice and divide the
differences by the difference in `uptime_s`. The stats endpoint's own
requests are not counted.

- **`requests`**: every request that got a response, by how it was
  answered (the access log's `result`): from memory or the disk tier,
  fresh (`*_hit`), after a 304 (`*_revalidated`), stale because the
  parents failed or under `stale-while-revalidate` (`*_stale`); `miss` when a parent was asked with
  nothing usable stored (its failures included); `write_through` for
  unsafe methods, `not_cached` for a GET or HEAD with a body and methods never cached (OPTIONS,
  TRACE), `error_response` for burrow's own errors (no rule, refused,
  bad request), `answered` for a rules file's own answer (a redirect or
  `respond`), and burrow's to a request that may go
  [no further](connections.md#loops).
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
  asked through): its `group` ([Groups of
  parents](connections.md#groups-of-parents), 0 the first), attempts (retries included),
  responses with a 5xx status (not errors: the parent answered), downloads
  another parent broke off that it went on with (`resumed`,
  [Broken downloads](connections.md#broken-downloads)), whether it
  is marked down now and how often it was (`down`, `marked_down`: of its host
  and port, so the same in every rule;
  [Parents that are down](connections.md#parents-that-are-down)), its
  [health checks](connections.md#health-checks) and those that failed
  (`health_checks`, `health_checks_failed`: the same), and errors by kind.
- **`counters`**: the counters rules files declare, by name
  ([docs/rules.md](rules.md#counters)).
- **`access_log`**: for an access log sent to a socket, lines sent and
  dropped, and connections made (more than one: it reconnected); all 0
  for a file.
- **`waiting`**: requests waiting, now, for another's fetch of the same
  URL.
- **`response_bodies`**: the memory response bodies take now outside the
  caches, and, because there was no room, the responses passed on as they
  came and the hits sent from disk in pieces
  ([caching.md](caching.md#memory-for-responses-being-sent)).
- **`http2`**: connections ended for control frames without end: clients'
  (`floods`, [HTTP/2](connections.md#http2)) and parents'
  (`parent_floods`). Clients' told GOAWAY for requests opened and given up
  (`cancel_goaways`).
- **`loops`**: requests refused for having passed this burrow before
  ([Loops](connections.md#loops)).
- **`request_bodies`**: the memory request bodies take now, and those that
  got 503 for want of it ([Request bodies](connections.md#request-bodies)).
- **`cat_replay`**: tokens good for one request
  ([docs/cat.md](cat.md#tokens-good-for-one-request)).
- **`revalidate`**: hits validated because of a revalidation rule (`forced`),
  rules other tiers passed up (`learned`), and requests with one that was
  not good (`refused`) ([docs/revalidate.md](revalidate.md)).
- **`shield`**: the abuse shield's; null without one
  ([docs/abuse-shield.md](abuse-shield.md#seeing-it)).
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
  ([Sliced objects](caching.md#sliced-objects)) `heads_written` heads (in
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
