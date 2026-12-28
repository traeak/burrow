# Signed URLs

A rule with `url_sig` answers only URLs signed with a key burrow shares
with whoever hands them out, say a portal that has checked who is asking.
A signature says until when the URL is good and, if you like, for which
client address. This is a port of Apache Traffic Server's `url_sig`
plugin: URLs signed for it are good here, with the same keys.

```zig
// remap.zon
.{
    .name = "vod",
    .from = "https://vod.example.com",
    .url_sig = "conf/vod-keys.zon",
    .to = .{.{ .url = "http://10.0.0.5" }},
},
```

`burrow -new-url-keys > conf/vod-keys.zon` makes a file of 16 random keys.
Keep it readable by burrow and the signer only. ZON or JSON, by its
extension:

| Key | Default | |
|---|---|---|
| `keys` | | Up to 16 keys of at most 255 bytes, by number from 0. `""` leaves a number unused: what is signed with it is refused. |
| `error_url` | `""` | Where a request refused is sent, with a 302. Without it: a 403. |
| `sig_anchor` | `""` | The path parameter that holds a signature in the path (below). |
| `excl_regex` | `""` | A PCRE2 pattern. URLs it matches, up to their `?`, need no signature. It is not anchored: begin with `^`, end with `$`. They go on as they are, a signature included. |
| `url_type` | `pristine` | Which URL was signed: the client's, or (`remap`) the one at the rule's first `to`. |
| `ignore_expiry` | `false` | For tests: expired signatures are good. |

A reload reads the file again. To change keys without refusing URLs
already handed out: add the new key under another number, reload, sign
with that number, and take the old one out once its URLs have expired.
If the file is bad, the running config stays; the log says where it is
bad, but quotes nothing from it.

## Signing

```
$ burrow -sign-url conf/vod-keys.zon -key 2 -for 3600 'https://vod.example.com/movie/index.m3u8'
https://vod.example.com/movie/index.m3u8?E=1797656223&A=1&K=2&P=1&S=237fee38...
```

| Option | Default | |
|---|---|---|
| `-key N` | 0 | The key's number. |
| `-for SECONDS`, `-expires TIME` | 300 s | How long it is good, or until when (seconds since 1970). |
| `-client IP` | any | Only for the client at this address. |
| `-parts BITS` | `1` | Which parts are signed (below). |
| `-md5` | HMAC-SHA1 | HMAC-MD5 instead. |
| `-in-path` | in the query | Put it in the path. |

A URL burrow would not take once signed is not printed: the command says
why, and fails.

A portal makes them itself. Append these to the query, in this order:

| | |
|---|---|
| `C=` | The client's address. Optional. |
| `E=` | When it expires, in seconds since 1970. |
| `A=` | 1: HMAC-SHA1; 2: HMAC-MD5. |
| `K=` | The key's number. |
| `P=` | The parts signed. |
| `S=` | The signature, in hex. |

`S` is the HMAC of the parts signed, joined by `/`, and then the query
from its `?` up to and including `S=`, the application's own parameters
before them included. So with the key `YicZbmr6KlxfxPTJ3p9vYhARdPQ9WJYZ`,

```
foo.com/downloads/expensive-app.exe?C=1.2.3.4&E=1453846938&A=1&K=2&P=1&S=
```

gives `8c5cfa440458233452ee9b5b570063a0e71827f2`.

**The parts** are the host (in lower case, with its port, if not the
scheme's own) and each segment of the path. `P` has a 1 for each one signed and a 0 for each
that is not, and its last digit stands for all the rest. `1` signs
everything; `01` all but the host; `110` the host and the first
directory, so one signature is good for all of that directory.

**In the path**, for players that ask for a playlist's segments relative
to its URL and drop the query: the same parameters with `;` before each
(`;E=...;A=1;K=0;P=1;S=...`), base64url-encoded, as a segment of their own
before the last one, or, with `sig_anchor`, at the end of one:

```
https://vod.example.com/movie;urlsig=O0U9MTc5.../index.m3u8
```

Then only what is before the signature is signed: one for a playlist is
good for everything below its directory, and the query is not signed at
all. The rule's `from` must end before the signature.

## What burrow does with it

- The check runs before the cache, rules files and plugins. A stored
  response needs a signature as much as a fetch does.
- A good signature is then cut from the URL, with any parameters after
  it in the query (they are not signed). The cache key, the parent,
  rules files and the access log have the URL without it, so clients
  with signatures of their own share one stored response.
- One refused is logged with the reason, as `refused` in the
  [access log](access-log.md), and there the URL is as sent:

| `refused` | |
|---|---|
| `url_sig_missing` | No signature, or not a whole one. |
| `url_sig_malformed` | A parameter has no meaning. |
| `url_sig_expired` | Its time is past. |
| `url_sig_client` | For another address. |
| `url_sig_key` | No key of that number. |
| `url_sig_mismatch` | Not signed with that key, or changed since. |
| `url_sig_path` | The path has a `.` or `..` segment, or is another rule's without its signature. |

`C` is compared with the address the connection comes from. Behind a load
balancer or another proxy that is the proxy's, so leave `C` out there.

A signature can be passed on until it expires: keep `-for` short, and use
HTTPS.

## Differences from the plugin

- The keys are a ZON or JSON file, a list in place of `key0` to `key15`;
  `error_url` is the URL alone, and leaving it out is the plugin's `403`.
- `url_type` is `pristine` by default, not `remap`.
- The signature's parameters are found by their whole names and must be
  together, as every signer puts them. The plugin looks for `E=` or `S=`
  anywhere, and cuts the application's query at the first parameter whose
  name starts with one of its letters.
- A path with `.` or `..` segments is refused even when signed, also
  percent-encoded: with `P=110`, `/free/../paid` has a good signature for
  `/free`.
- An unused key number is refused.
- Empty segments (`//`) are skipped in what is signed, as the plugin
  does. Its `sign.pl` signs them, so a URL it makes with one is refused
  by both; `burrow -sign-url` makes one that is good.
