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

# burrow: the Zig port (in progress)

burrow is grove rewritten in Zig (0.17.1), in `src/`. It is not compatible
with Go grove, which stays in this tree as a reference. burrow reads an Apache
Traffic Server disk cache in-process through cyclone (a sibling checkout,
`../cyclone`), as a read-only tier behind the memory cache: an object ATS
stored is served from the spans, chosen among its alternates as ATS would,
and revalidated with the parent when stale. ATS must not be running on
those spans. Nothing is written to them; new objects go to memory only.

```bash
zig build                          # zig-out/bin/burrow
zig build -Doptimize=ReleaseFast
zig build test                     # unit tests
./zig-out/bin/burrow -cfg conf/burrow.toml [--access-log]
```

Configuration is TOML: `conf/burrow.toml` and `remap.toml` are examples
(the JSON files beside them are Go grove's). The ATS tier is the
`cyclone` table:

```toml
[cyclone]
avg_obj_size = 8000
volumes = [1]
records = ["proxy.config.http.cache.ignore_accept_encoding_mismatch=2"]
promote_max_bytes = 1048576

[[cyclone.spans]]
path = "/dev/sdb"

[[cyclone.spans]]
path = "/dev/sdc"
seed = "/dev/disk/by-id/ata-EXAMPLE"
```

| Key | Description |
| --- | --- |
| `spans` | Every span, in ATS storage.yaml order. `seed` is storage.yaml `hash_seed`, or the path exactly as ATS was configured with it, if `path` differs: it decides which stripe each key lives in. `skip` is the span header offset, if probing does not find it. |
| `avg_obj_size` | records.yaml `min_average_object_size`, which sized the directories. |
| `volumes` | The volumes the host record uses; all of them if absent. |
| `hash` | `md5`, the only layout cyclone reads (it refuses the FIPS Doc layout). |
| `records` | records.yaml settings alternate selection follows: the `ignore_accept_*_mismatch` settings, `normalize_ae`, `global_user_agent_header`. |
| `name` | The `cache_name` remap rules use for this tier; the default, `""`, puts it behind the default memory cache. |
| `promote_max_bytes` | Bodies up to this size are copied into memory on a hit; larger ones are streamed from disk each time. |
| `load_directories` | Keep stripe directories in memory (default true). |

The cache key is the remapped URL (the first parent's URL plus the request
path, with the query string if `query-string.cache` is set), which is what
ATS keys on after its own remap.

## Timeouts

| Key | Where | Description |
| --- | --- | --- |
| `parent_request_timeout_ms` | burrow.toml (default 30000) | Time to connect to a parent, TLS handshake included. |
| `timeout_ms` | remap.toml: the top level, a rule, or a `to` | Time for one parent request, from connecting to the last body byte. The most specific level wins. |

When either passes, the request is canceled, its connection dropped, and
the next parent is tried (up to `retry_num` retries). If every parent
timed out the client gets 504 (502 when they refused or failed), or a stale
cached copy where RFC 9111 allows serving stale.

## Caching

burrow is a shared cache following RFC 9111, with RFC 9110 for conditional
requests. Each rule in `src/rfc.zig` cites its section, and is tested.

- **Storing (§3):** GET and HEAD only; never `no-store` or `private`
  responses, 206 (ranges are not cached) or unknown statuses; a response to
  a request with `Authorization` only with `public`, `s-maxage` or
  `must-revalidate` (§3.5). `must-understand` is honoured. Without explicit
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
- **Stale (§4.2.4):** served only when the parent cannot be reached or
  answers 5xx while validating, and never with `no-cache`,
  `must-revalidate`, `proxy-revalidate` or `s-maxage` (the 5xx is passed on
  instead). A client's `max-stale` is honoured.
- **Request directives (§5.2.1):** `no-cache`, `no-store`, `max-age`,
  `min-fresh`, `max-stale` and `only-if-cached` (504 when nothing stored
  will do), unless `request_cache_control = false`. `Pragma` is deprecated
  (§5.4) and ignored.
- **Vary (§4.1):** field values compare with whitespace and line splits
  normalised; `Vary: *` never matches.
- **Collapsed requests (§4):** concurrent misses for a URL make one parent
  request, but its response is shared only if it may be stored (so a
  `private` or authenticated response is never handed to another client).
- **Unsafe methods (§4.4):** POST, PUT, DELETE and unknown methods are sent
  straight to the parent with their bodies (up to 64 MiB). A 2xx or 3xx
  answer removes the URL from memory; ATS tier copies of it, which burrow
  cannot delete, are validated before their next use. That list is kept in
  memory (lost on restart, at most 65536 URLs).
- **Memory accounting** counts response fields as well as bodies.
- **Retries (RFC 9110 §9.2.2):** each retry goes to the next *distinct*
  parent on the ring. POST, PATCH and unknown methods are tried again
  only when the connection could not be made (nothing was sent), and never
  on a retry code.
- **Date (RFC 9110 §6.6.1):** a response without one gets the time it was
  received, before it is stored or forwarded.
- **Superseded responses:** when validation gets a response that may not
  be stored (now `private`, say), the stored copy is dropped (and a tier
  copy marked), so it is never served stale later.
- **Tier objects** stored by ATS that these rules would not store (for an
  authenticated request, or `private`) are treated as misses.
- **Tier objects** freshened by a 304 are kept in memory with their new
  fields (the body too, up to `promote_max_bytes`), so they are not
  validated again on every request.

## Where it differs from Go grove

- **The caching rules follow RFC 9111** (above), not go-rfc's.
- **HEAD misses are fetched as GET**, and the client's own conditionals and
  Range are not sent to the parent for GET or HEAD.
- **Parent timeouts are enforced**, and request bodies are forwarded.
- **Retries go to another parent.** Go grove takes the next point on the
  ring, which with 1024 points per parent is usually the same parent. The
  first choice is unchanged (checked against Go's own chash).
- **Config is TOML only.** `rfc_compliant` is now `request_cache_control`.
- Memory eviction happens as objects are added, not in a background task.

## Not ported yet

HTTPS serving, HTTP/2, plugins (so no event log or stats endpoints),
`log_location_*` (messages go to stderr), client-side timeouts (a client
that stalls holds its connection's thread), per-parent `proxy_url`, DSCP,
config reload on SIGHUP, graceful shutdown, Range requests (burrow sends
the whole representation). `grovetccfg` (Go) does not apply to burrow.

