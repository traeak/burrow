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

# Zig port (in progress)

grove is being ported to Zig (0.17.1), in `src/`, with the Go tree kept as
the reference until the port is complete. The Zig grove reads an Apache
Traffic Server disk cache in-process through cyclone (a sibling checkout,
`../cyclone`), as a read-only tier behind the memory cache: an object ATS
stored is served from the spans, chosen among its alternates as ATS would,
and revalidated with the parent when stale. ATS must not be running on
those spans. Nothing is written to them; new objects go to memory only.

```bash
zig build                          # zig-out/bin/grove
zig build -Doptimize=ReleaseFast
zig build test                     # unit tests, and replays of Go golden data
./zig-out/bin/grove -cfg conf/grove.toml [--access-log]
```

Configuration is TOML: `conf/grove.toml` and `remap.toml` are examples
(the JSON files beside them are the Go grove's). The ATS tier is the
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
| `parent_request_timeout_ms` | grove.toml (default 30000) | Time to connect to a parent, TLS handshake included. |
| `timeout_ms` | remap.toml: the top level, a rule, or a `to` | Time for one parent request, from connecting to the last body byte. The most specific level wins. |

When either passes, the request is canceled, its connection dropped, and
the next parent is tried (up to `retry_num` retries). If every parent
timed out the client gets 504 (502 when they refused or failed), or a stale
cached copy where RFC 7234 allows serving stale.

## Where it differs from Go grove

- **Vary is honoured for memory objects.** go-rfc's Vary check never
  rejects (it looks the field up by a lower-case key Go never stores), so
  Go grove serves a body stored for one Accept-Encoding to every client.
- **HEAD misses are fetched as GET**, and the client's own conditionals and
  Range are not sent to the parent for GET or HEAD. In Go grove a HEAD or a
  conditional request can store an empty body or a 304 under the GET key.
- **Stale is served when no parent answers**, where RFC 7234 §4.2.4 allows
  it (go-rfc's `ReuseMustRevalidateCanStale`). Go grove means to, but its
  retry loop turns a connection failure into a 502 first.
- **Parent timeouts are enforced.** Go grove's `timeout_ms` is required but
  never used; only its connect timeout applies.
- **Config is TOML only**, with the same key names.
- Memory eviction happens as objects are added, not in a background task.

Everything else in go-rfc's storing and reuse rules, quirks included, is
kept, and checked against Go's own code: `src/testdata/go_golden.tsv`
(see `src/golden_test.zig` for how to regenerate it).

## Not ported yet

HTTPS serving, HTTP/2, plugins (so no event log or stats endpoints),
`log_location_*` (messages go to stderr), client-side timeouts (a client
that stalls holds its connection's thread), per-parent `proxy_url`, DSCP,
config reload on SIGHUP, graceful shutdown. Request bodies are not forwarded, as
in Go grove. `grovetccfg` stays in Go.

