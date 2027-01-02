# A first run on production traffic

A checklist for trying burrow on a copy of production, or on a small share
of it, and for getting out again. [conf/production/](../conf/production)
has a config to start from.

First, know which of these it is. Much below depends on it:

- **A copy:** something sends burrow each request a second time and throws
  its answers away. Clients never see burrow. The parents do.
- **A share:** some real clients are sent to burrow. What it gets wrong,
  they see.

Start with a copy if you can.

## 1. What could do harm

- [ ] **The parents get more load.** burrow starts empty, so at first nearly
  every request is a miss, on top of what the parents have now. Begin with a
  few percent of the traffic. `concurrent_rule_requests` limits each rule's
  requests to its parents; more wait, with no time limit. Over HTTP/1.1 each
  that waits holds its connection, which counts towards `max_connections`.
- [ ] **A copied POST is done twice.** So is a PUT or a DELETE.
  `copy-only.zig`, which the starting config runs, refuses all but GET and
  HEAD. Have what makes the copy leave them out too. A GET that changes
  something at the origin is still done twice.
- [ ] **The origin's own counts** (analytics, billing, rate limits) see the
  copy as well. Tell whoever reads them.
- [ ] **With a share, take `copy-only.zig` out** of remap.zon, or real
  clients' POSTs get a 403.
- [ ] **Drives.** Formatting one ends what was on it. If it was another
  cache's, going back means that cache starts empty.

## 2. The machine

- [ ] Build with `zig build -Doptimize=ReleaseFast`, and put
  `zig-out/bin/burrow` in `/usr/local/bin`. The machine needs OpenSSL 3 and
  PCRE2, and libzstd and libbrotlienc for a rule that
  [compresses](compress.md) with them.
- [ ] Are the ports free? `-check` does not look. burrow wants `port`,
  `https_port` and 9900 on loopback:

  ```sh
  ss -ltnp | grep -E ':(80|443|9900) '
  ```

  Beside another proxy, give burrow others, in burrow.zon **and**
  `burrow.socket`.
- [ ] Is io_uring allowed? `sysctl kernel.io_uring_disabled` should say 0.
  Without it burrow runs on threads, at more CPU a request, and says so as it
  starts: `io_uring unavailable`.
- [ ] Install the units and make the user
  ([Under systemd](operations.md#under-systemd)), but don't start burrow yet.
  Uncomment 443 in `burrow.socket`, and for stores on drives
  `SupplementaryGroups=disk` in `burrow.service`.
- [ ] Make the directories for `.state` and the log. The unit makes them too,
  but only as burrow starts, and `-check` wants them before:

  ```sh
  install -d -o burrow -g burrow /var/lib/burrow /var/log/burrow
  ```

- [ ] Is the clock right (`timedatectl`)? What is fresh, and which
  certificates are good, depend on it.

## 3. Drives

- [ ] Name each by `/dev/disk/by-id/...`: `/dev/nvme0n1` can be another
  drive after a boot. Compare `lsblk -o NAME,SIZE,SERIAL,MOUNTPOINTS` with
  what you mean to use.
- [ ] Choose `-avg-object`. A store holds at most 1.25 × its size /
  `-avg-object` objects, so it fills only if the objects **stored** average
  more than `-avg-object` / 1.25. The average of the responses **sent** is
  something else: popular objects are in it many times. Too small costs
  memory (next section); if unsure, go smaller. The default is 64K. Changing it
  empties the store.
- [ ] Format the first, then the others with the set id it prints:

  ```sh
  burrow -format-disk /dev/disk/by-id/FIRST -avg-object 64K
  burrow -format-disk /dev/disk/by-id/SECOND -avg-object 64K -set SET_ID
  ```

  burrow refuses a drive that is mounted or has data in its first MiB.
  **Don't answer that with `-force`** before you know what the data is: it
  may be the running cache's.
- [ ] `.state` is on a disk that is not one of the stores. If it is lost,
  every store starts empty.

## 4. Memory

Add these up, and leave the kernel some for its page cache:

| | |
| --- | --- |
| `cache_size_bytes` | the memory cache |
| `response_body_memory_bytes` | responses being sent that are not in it: a quarter of the cache, and at least 1 GiB, unless set |
| `request_body_memory_bytes` | 256 MiB unless set |
| each store's index | 15.2 bytes × size / `-avg-object`: 0.24 GB for each TB at 64K, half that at 128K |
| each store's `queue_bytes` | 256 MiB unless set, when the drive is behind |
| connections | 230 KB for each one open, 300 KB while it also waits on a parent: 4.6 and 6.2 GB at 20,000, not in any limit, and kept by malloc when they close. Measured with most over HTTPS |
| responses on their way | in the kernel (`sock` in the cgroup's `memory.stat`), up to 4 MiB for each slow client (`net.ipv4.tcp_wmem`). Measured: 6 GB with 20,000 clients each reading 1 MB slowly |
| what malloc keeps | freed memory, held for the next objects and not given back: more with more CPUs and a larger cache. It grows for an hour or more after the cache is full. Measured beyond the cache: 2.7 GB at most with a cache of 8 GiB on 12 CPUs, level after 80 minutes of 4 hours; 5.5 GB with 16 GiB on 32 CPUs after 2 hours and still growing, so allow more than that. See [caching.md](caching.md#memory-split-by-size) |

- [ ] `sysctl net.ipv4.tcp_mem`: the most memory all TCP connections may
  take, in pages of 4 KiB. The kernel sets it from the machine's memory, to
  9% or so; past it sending slows down, and a connection closed with part
  of a response still to send may lose it (`dmesg` says `TCP: out of
  memory`). Raise it if your clients' responses on their
  way can be more.
- [ ] `systemctl reload` starts a second burrow while the first finishes its
  requests, so for up to `shutdown_timeout_ms` there can be two. The new one's
  memory cache starts empty; the stores are kept.

## 5. The config

- [ ] Copy the files, and go through the lines marked `FILL-IN`:

  ```sh
  mkdir -p /etc/burrow
  cp conf/production/*.zon conf/production/*.zig /etc/burrow/
  cp conf/production/logrotate /etc/logrotate.d/burrow
  grep -n FILL-IN /etc/burrow/*
  ```

- [ ] **Every host has a rule**, for each scheme it is served on. A request
  no rule matches is burrow's own error, and counts as `error_response`.
- [ ] **The query.** A rule drops it unless `query_string` says otherwise.
  With `cache = false` every query gets the same answer.
- [ ] **What the present cache is told beyond the standard:** lifetimes set by
  URL, headers removed, cache keys changed, query parameters left out. burrow
  has none of it until a [rules file](rules.md) does it. Go through the present
  config line by line.
- [ ] **Cookies.** burrow doesn't store a response with `Set-Cookie` unless
  told to ([caching.md](caching.md)). If many of yours have one, few hits
  will come.
- [ ] **Timeouts.** `timeout_ms` is over the slowest answer you expect. For
  live video where the origin holds requests, start from
  [live.md](live.md) instead.
- [ ] **Parents that share their load or stand for different sites** need
  different settings: see [groups](connections.md#groups-of-parents).
- [ ] **The abuse shield stays off** for a copy: all of it can come from one
  address, which the shield would block. For a share, start its rules with
  `.log` alone ([abuse-shield.md](abuse-shield.md)).

### Certificates

- [ ] `cert_file` has the certificate, then the intermediates. The group
  `burrow` can read the keys, and others can't.
- [ ] A site with its own certificate has `certificate_file` and
  `certificate_key_file` in its rule.
- [ ] Https parents with a private CA: `parent_ca_file`. Those that ask who
  is calling: `parent_cert_file` and `parent_key_file`.
- [ ] Stats from other machines: widen `.stats.allow`, or ask for a
  [client certificate](connections.md#client-certificates).

## 6. Before any traffic

- [ ] Check the config as burrow's user, in its directory (without
  `-G disk` for stores in files):

  ```sh
  cd /etc/burrow && runuser -u burrow -G burrow -G disk -- burrow -check -cfg burrow.zon
  ```

  Read the lines that start `burrow: warning:` too. One of too few open files
  is about this shell: the unit has a higher limit.
- [ ] Start it, and read what it says. There is a line for each store:

  ```sh
  systemctl enable --now burrow.service
  journalctl -u burrow -n 50
  ```

- [ ] Ask for a few real URLs, twice each, and compare them with the present
  cache's answers: status, headers and body.

  ```sh
  curl -sv -o /tmp/a --connect-to ::BURROW_HOST:443 https://www.example.com/some/file
  ```

  Take one of each kind: a small file, a large one, a range, one with a
  query, a redirect, a 404, one that must not be cached.
- [ ] The access log says `result=miss`, then `result=mem_hit`. If the second
  is a miss too, look at the response's `Cache-Control`, `Set-Cookie` and
  `Vary`.
- [ ] Practise the way out (section 9) now, with nothing at stake.
- [ ] Write down the present cache's hit ratio, CPU, parent traffic and
  response times, to compare with.

## 7. Traffic, a little at a time

- [ ] 1%, then 5, 20, 50 and all, or as your tools allow. Stay at each until
  the hit ratio no longer climbs and the parents are at ease. With large
  drives that can take days.
- [ ] Judge hits only when the cache has filled. A memory cache fills in
  minutes, the stores in as long as it takes to write them.
- [ ] Try these while it is quiet, not first in an emergency:
  - [ ] `systemctl reload burrow`: no request fails.
  - [ ] `burrow -ctl reload` after a change to remap.zon: it says whether the
    change was taken.
  - [ ] Take one parent away. Its requests go to the others, and the log says
    it is down.
  - [ ] `systemctl restart burrow`: the stores come back with what they had.

## 8. What to watch

`burrow -ctl status` has the main ones on a screen, `burrow -ctl status -every 5`
as rates, and `burrow -ctl parents` each parent's
([from the command line](management.md#from-the-command-line)). All of them:
`burrow -ctl stats` ([stats.md](stats.md)). Most count from the start: read twice,
and take the difference.

| Watch | It means |
| --- | --- |
| `hit_ratio`, `requests` | How much is served without a parent. Compare with the present cache's only once burrow has filled. |
| `status` `5xx`, `requests.error_response` | Compare with the present cache's. The access log has each, with `error=` where a response was cut short. |
| `parent_errors` | `connect_timeout` and `timeout`: parents too slow, or limits too tight. `head_too_long`: parents that send over 8 KB of headers; raise `parent_response_header_bytes`. |
| `parents[].down`, `marked_down` | Which are left alone now, and how often each was. |
| `waiting` | Requests waiting for another's fetch of the same URL. |
| `response_bodies.passed_on`, `in_pieces` | Growing in normal traffic: raise `response_body_memory_bytes`. |
| `caches[].disk.queue_waits`, `dropped` | The drives are behind the writes. Waits slow the fills; an object dropped is not on disk. |
| `caches[].disk.read_failures` | A few are records overwritten while read. Many, with errors in `dmesg`: a drive. |
| `caches[].disk.write_errors`, `checkpoint_errors` | Should stay 0. |
| `caches[].disk_stores` | A store missing here did not open; the log says why (`started without it`). |
| `loops` | Should be 0: a parent asks burrow again. |

- [ ] For one URL that is not cached, or too old: `burrow -ctl lookup URL`
  ([what is cached](management.md#what-is-cached)). To have it fetched again:
  `burrow -ctl purge URL`.
- [ ] `journalctl -u burrow -f`. Look for `accept:` (no descriptors left),
  `HeadTooLong`, `TLS with parent`, and parents going down. Repeats are
  summed up: `N more in 10 s, not logged`.
- [ ] Response times, from the access log: `head_ms` is burrow's part, with
  the parent's (`parent_ms`) in it. `ms` also has the client's. Misses with a
  `head_ms` far over their `parent_ms` waited for `concurrent_rule_requests`:
  raise it if the parents have room.
- [ ] The machine: memory of the process (it should level off), CPU,
  `ss -s`, `iostat -x 5`, and room for the log in `/var/log`.
- [ ] The parents' own load, on their side.

## 9. The way out

Decide **beforehand** what ends the test: say, more 5xx than now, parents
over a given load, memory that keeps growing, or one wrong answer.

- [ ] **A copy:** stop the copy, then burrow. No client notices.
- [ ] **A share:** send the clients back to the present cache first. Then put
  `.connection_close = true` in burrow.zon and `burrow -ctl reload` (or, where
  burrow may write its config, `burrow -ctl leave on` does both): each client
  leaves [when it next asks for
  something](connections.md#ending-clients-connections). Wait until few
  connections are left
  (`ss -Htn state established '( sport = :443 )' | wc -l`): a DNS name takes its
  time to live, and some clients longer. Then stop burrow. Requests in
  progress have `shutdown_timeout_ms`, a minute, to finish.
- [ ] **Stop both units.** With the socket alone still up, the next
  connection starts burrow again:

  ```sh
  systemctl disable --now burrow.socket burrow.service
  ```

- [ ] Keep the present cache **running, and with some traffic,** throughout: one
  that was off is empty, and the way back would then load the parents.
- [ ] **Keep for afterwards:** `journalctl -u burrow`, the access log, the last
  `/stats`, and the config. For something wrong with one URL, also its request
  id (`id=`, sent to the parent as `X-Request-Id`).
