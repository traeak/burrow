# Access log

With `access_log` in burrow.zon, burrow writes one line per request, once
its response has ended (a request refused before its head was read whole,
with a 400, 408 or 431, has none), in [logfmt](https://brandur.org/logfmt): `key=value`
pairs, in a fixed order.

```zig
.access_log = .{
    .path = "/var/log/burrow/access.log", // or "stdout" or "stderr", or a socket (below); "" (the default) for none
    .query = true, // log the query (it can hold tokens)
    .headers = .{ "User-Agent", "Referer" }, // request fields to log
    .response_headers = .{ "Content-Type", "Age" }, // response fields to log
    .sample = 1, // log one request in this many (below); 1 for all
},
```

`path` can name a Unix domain socket instead of a file, for a log
collector on the same host (Vector, Fluent Bit, rsyslog, syslog-ng):

| `path` | Sends |
| --- | --- |
| `unix:/run/vector/burrow.sock` | lines over a Unix stream socket, each ending in a newline |
| `unixgram:/run/vector/burrow.sock` | a Unix datagram per line, without the newline |

```zig
.access_log = .{ .path = "unix:/run/vector/burrow.sock", .buffer_bytes = 4194304 },
```

```
ts=2026-12-09T19:30:11.731Z id=4061130600000001 client=[::1]:37990 tls=false proto=HTTP/1.1 method=GET host=www.example.com path=/a query="x=1" status=200 result=miss rule=www parent=http://10.0.0.5:8080 parent_status=200 attempts=1 bytes=5388 dscp=10 parent_ms=1.145 head_ms=1.302 ms=1.825 user_agent=curl/8.9 resp_content_type=text/html
```

| Key | Value |
| --- | --- |
| `ts` | When the request arrived, UTC (RFC 3339, milliseconds). |
| `id` | The request's id, also sent to the parent as `X-Request-Id` (see below). |
| `client` | The client's address and port; IPv4 clients show as `[::ffff:a.b.c.d]`. |
| `effective` | The address a rules file's `setEffectiveAddress` gave the request, without a port; left out when none did. |
| `tls` | Whether it came over HTTPS. |
| `ja3`, `ja4` | The client's [TLS fingerprints](abuse-shield.md), those `tls_fingerprints` or a rule of the abuse shield asks for; left out over plain HTTP. |
| `cert` | The names of the client's certificate, those [`client_certs`](connections.md#client-certificates) goes by: its DNS names, joined by `;` (one with a `;`, a space or anything but visible ASCII is left out), or if it has none, its common name. With neither, its subject. Left out without a certificate that counts: none shown, or one of another CA or that has run out, or no one is asked for one. |
| `proto` | The HTTP version the request came in: `HTTP/1.0`, `HTTP/1.1` or `HTTP/2`. |
| `method`, `host`, `path`, `query` | As the client sent them; `query` is left out without one, or with `.query = false`. |
| `status` | The status sent; left out if no response was. |
| `result` | How it was answered, as in the [stats](stats.md) `requests`: `mem_hit`, `miss`, `disk_revalidated`, `answered` (by a rules file, or by burrow as its [last hop](connections.md#loops)), `error_response`, ... |
| `rule` | The remap rule; left out when none matched. |
| `refused` | Why the URL's [signature](url-sig.md#what-burrow-does-with-it) or the request's [token](cat.md#on-requests) was refused; left out when it was not. |
| `parent`, `parent_status`, `attempts`, `parent_ms` | The last parent asked, its status (left out if it didn't answer), the attempts made (retries included, and revalidations or catch-up requests), and the milliseconds from asking it to its response head (or its whole response, for a body read whole). Left out when no parent was asked, as for a hit or a request that shared another's fetch. |
| `bytes` | Everything written to the client for the request, the head included (before TLS). |
| `range` | `single`, `multipart` or `not_satisfiable`, for a Range request answered with ranges. |
| `dscp` | The [DSCP](rules.md#marking-packets) the response carried, if not 0. |
| `mark` | The [socket mark](rules.md#marking-packets) the client connection carried for the response, in hex, if not 0. |
| `debug` | `true` when a rules file [flagged the request](rules.md#debugging-a-request); the line is written to stderr as well. |
| `head_ms` | Milliseconds from the request's arrival until its response's head was ready to send; left out if no response was. The time burrow took, with reading the request's body and asking its parent: a client that reads the response slowly adds to `ms`, not to this. |
| `ms` | Milliseconds from the request's arrival to its response's end. |
| `error` | Why the response ended early, such as `WriteFailed` when the client stopped reading. |
| `sample` | How many requests the line stands for, with `sample` set (below); left out when that is one. |
| others | The `headers` asked for, under their names in lower case with `-` as `_` (`user_agent`), then the `response_headers`, the same with `resp_` before (`resp_content_type`); left out when the request or response has none. A name whose key the line already has (`Host`) is refused. |

- **Response fields** are logged as they went to the client, after any
  rules. `Content-Length`, `Connection` and `Transfer-Encoding` are
  refused: they are written later, with the response's framing. `bytes`
  has the size.
- **Sampling.** With `sample = 100`, one request in 100 is logged,
  picked at random, and its line ends its fixed keys with `sample=100`:
  add those up (1 where there is none) to count requests. A request that
  went wrong always has its line: a 4xx or 5xx status, no response, or
  one that ended early. So has one a rules file
  [flagged](rules.md#debugging-a-request). A request left out costs no formatting and no
  write. Sizing the caches from a log (`tools/cache-sim.zig`) needs one
  with every request: a sample hides how often an object is asked for
  again.

- **Values** with a space, `=`, `"`, a backslash, a control character or
  a byte over 0x7e are quoted, with `\"`, `\\`, `\n`, `\r`, `\t` and
  `\xNN` escapes, so a client can't forge a line. A value over 512 bytes
  is cut, ending in `...`, so the other keys always fit.
- **Writing to a file.** Each line is one appending write, so lines from
  requests in parallel never interleave. A failed write is logged
  on stderr, and its line is lost.
- **Writing to a socket.** A request never waits on the collector. Lines
  queue in a buffer of `buffer_bytes` (4 MiB by default; there are two,
  one filling while the other is sent), which a thread of its own sends
  from. When the buffer is full, a line is dropped. The [stats](stats.md)
  count lines sent and dropped, and connections made.
  - A collector that isn't listening is no error at startup or on a
    reload: burrow connects when it can, trying again from 100 ms up to
    every 5 s.
  - A stream that fails is connected again, and sending resumes at the
    start of the line it failed in, so the collector may see that line
    cut short and then again whole. Lines the kernel had taken before
    the collector went away are lost and not counted: a socket is not
    guaranteed delivery.
  - A datagram receiver that restarts (binds a new socket at the path)
    gets the lines after it.
  - A datagram that can't be sent is dropped and counted: no one is at
    the path, the receiver's queue stays full for 100 ms, or the line
    is too big for one.
  - At shutdown, what is queued is sent, for about a second per sink
    (at most two). A crash loses what was queued.
- **Rotation.** A reload (`SIGHUP`) opens the file again: rename it, then
  send `SIGHUP` (logrotate's `postrotate`). Requests already running
  finish their lines in the old file. A socket is connected again the
  same way; the old one sends what was queued for it, then closes.
- **Request ids.** A request keeps the client's `X-Request-Id` when it is
  1-128 visible ASCII characters without quotes or backslashes; otherwise
  burrow makes one (a random prefix chosen at startup, then a count). The
  parent gets it as `X-Request-Id`, and rules files see it on the client
  request.

burrow's own messages (startup, reloads, errors) go to stderr, and are
[limited](operations.md#burrows-own-messages).
