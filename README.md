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

# burrow

burrow is an HTTP caching reverse proxy (RFC 9111), written in Zig: a
memory cache with a disk tier of its own, HTTP/1.1 and HTTP/2 on both
sides, and rules files to change requests and responses on their way
through. It began as a port of Apache Traffic Control's grove
([how it differs](docs/from-grove.md)).

## Build

It needs Zig 0.17.1, OpenSSL 3 and PCRE2 (with their headers), on Linux
or macOS.

```sh
zig build -Doptimize=ReleaseFast   # zig-out/bin/burrow
zig build test                     # the unit tests
```

On Rocky Linux 8 (EL8), install `openssl3`, `openssl3-libs`,
`openssl3-devel`, `pcre2-devel` and `pkgconf-pkg-config`. OpenSSL 1.1
remains the system default; native builds detect `openssl3.pc` and link
OpenSSL 3 from `/usr/lib64/openssl3` instead.

For Linux/glibc targets before 2.34, the build uses LLVM and LLD to avoid
Zig 0.17.1's unresolved `__libc_csu_init`/`__libc_csu_fini` errors with
EL8's startup archive. `-Duse-lld=true` forces this workaround;
`-Duse-lld=false` selects Zig's native linker. This applies to the main
binary, tests, plugins and benchmarks.

On macOS, install the libraries with Homebrew (`brew install openssl@3
pcre2`, and `zstd brotli` for compression). The build links Homebrew's
`openssl@3`, not a newer OpenSSL; `-Dopenssl-prefix=PATH` names another
OpenSSL 3. burrow runs there on threads, one per connection
(`BURROW_IO=uring` is Linux only). These are Linux only, and refused or
off on macOS: hand-over to a successor (SIGUSR2), systemd socket
activation and notification, block devices as disk stores (files work),
passing the disk table in memory, `SO_MARK`, the TCP congestion
algorithm, and the rules' `tcpInfo` values. Plugins build as `.dylib`.

## Run

burrow.zon says how burrow listens and caches; it names a second file with
the remap rules, which say which parent (origin) answers which URLs.

```zig
// burrow.zon
.{
    .port = 8080,
    .cache_size_bytes = 1_000_000_000,
    .remap_rules_file = "remap.zon",
}
```

```zig
// remap.zon
.{
    .parent_selection = .consistent_hash,
    .retry_num = 1,
    .retry_codes = .{ 502, 503, 504 },
    .timeout_ms = 5000,
    .rules = .{
        .{
            .name = "www",
            .from = "http://www.example.com",
            .to = .{.{ .url = "http://10.0.0.5:8080" }},
        },
    },
}
```

```sh
burrow -check -cfg burrow.zon      # would it start?
burrow -cfg burrow.zon
kill -HUP PID                      # read the config again
```

[conf/](conf/) has fuller examples, and systemd units. Either file may be
JSON instead.

For a cache on disk, format a file or a block device, and name it in
burrow.zon as `.disk = .{ .path = "/var/cache/burrow/store" }`:

```sh
burrow -format-disk /var/cache/burrow/store 100G
```

By default a management API listens on 127.0.0.1:9900, with no password:
anything on the machine can change the config there
(`.management_port = 0` turns it off). `burrow -ctl status` shows how burrow
does, and there are [more such commands](docs/management.md#from-the-command-line).

## Documentation

| Running it | |
| --- | --- |
| [Configuration](docs/configuration.md) | the files' format, `-check`, disk stores |
| [Running](docs/operations.md) | reload, shutdown, restart in place, systemd |
| [A first run on production traffic](docs/production-test.md) | a checklist, with a config to start from |
| [Clients and parents](docs/connections.md) | HTTPS, client certificates, HTTP/2, proxies, timeouts |
| [Management port](docs/management.md) | stats, and changing the config, over HTTP or with `burrow -ctl` |
| [Access log](docs/access-log.md), [stats](docs/stats.md) | what was served, and how |

| Caching | |
| --- | --- |
| [Caching](docs/caching.md) | what is stored and for how long, ranges, large files |
| [Compression](docs/compress.md) | zstd, gzip and br copies |
| [Revalidation rules](docs/revalidate.md) | making stored responses stale early |
| [Live video](docs/live.md) | holding requests for segments to come |

| Changing and refusing requests | |
| --- | --- |
| [Rules files](docs/rules.md) | headers, paths, cache keys, redirects |
| [Plugins](docs/plugins.md) | the same, in compiled Zig |
| [Signed URLs](docs/url-sig.md), [access tokens](docs/cat.md) | who may fetch what |
| [Abuse shield](docs/abuse-shield.md) | limits on each client address, TLS fingerprints |

| How it works | |
| --- | --- |
| [Disk tier](docs/disk.md), [its index](docs/index-size.md) | the store's format and design |
| [Slicing](docs/slicing.md), [fast restart](docs/fast-restart.md) | designs |
| [Benchmarks](docs/benchmarks.md) | against Apache Traffic Server |

## Working on it

[AGENTS.md](AGENTS.md) has the rules. `tools/check-all.sh uring` (or
`threaded`) runs the end-to-end checks against a built burrow; it needs
`zig build` and `zig build plugins` first.
