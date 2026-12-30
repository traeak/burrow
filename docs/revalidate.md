# Revalidation rules

A revalidation rule makes stored responses stale before their time: a
regular expression and a time. A response whose URL it matches, and that
the origin last vouched for at that time or before, is validated with the
parent before it is served again. Unchanged, that costs a 304; changed, the
new one is stored. Nothing is deleted.

Rules go to the edge tier only. An edge sends those for a URL along with
its request, signed, so the next tier validates its own copy as well, and
so on up to the origin. There is no need to roll rules out from the top
tier down.

This is after Apache Traffic Server's `regex_revalidate`, and a successor
of it that passes rules up in a header.

At an edge, client URLs are mapped to the origin's, which is asked for
through the tier above:

```zig
// remap.zon, at an edge
.{
    .name = "www",
    .from = "https://www.example.com",
    .revalidate = "conf/www-revalidate.zon",
    .to = .{
        .{ .url = "http://origin.example.net", .proxy_url = "http://mid1.example.net" },
        .{ .url = "http://origin.example.net", .proxy_url = "http://mid2.example.net" },
    },
},

// remap.zon, at the tier above: the same URL in and out
.{
    .name = "origin",
    .from = "http://origin.example.net",
    .revalidate = "conf/origin-revalidate.zon",
    .to = .{.{ .url = "http://origin.example.net" }},
},
```

```zig
// conf/www-revalidate.zon, at an edge
.{
    .keys = .{.{ .alg = .es256, .public_key_file = "conf/revalidate.pub" }},
    .rules = .{
        .{ .regex = "^http://origin\\.example\\.net/live/.*\\.m3u8(\\?|$)", .time = 1797690000, .expires = 1798294800, .signature = "..." },
    },
}
```

```zig
// conf/origin-revalidate.zon, at the tier above
.{
    .keys = .{.{ .alg = .es256, .public_key_file = "conf/revalidate.pub" }},
    .accept = true,
}
```

ZON or JSON, by the file's extension:

| Key | Default | |
|---|---|---|
| `keys` | none | Who signs rules: `alg` (`es256`, on P-256, or `ps256`) and `public_key_file`, in PEM. With keys, every rule must be signed. Without, the rules are for this burrow only and are not passed up. |
| `accept` | `false` | Whether rules that come with requests are used. For tiers whose clients are burrows. It needs `keys`. |
| `url_type` | `remap` | Which URL patterns are matched with: the one after remapping, or (`pristine`) the one the client asked for ([below](#the-url-matched)). |
| `rules` | none | At most 1024. |

And a rule:

| Key | |
|---|---|
| `regex` | A PCRE2 pattern of at most 1024 bytes, matched with the URL `url_type` says. It is not anchored: begin with `^`; end with `(\?\|$)` where a query may follow. |
| `time` | Responses as old as this are stale. Seconds since 1970; not in the future. |
| `expires` | When the rule ends. |
| `signature` | What `burrow -sign-revalidate` made. |

A reload (SIGHUP) reads the file again. If a rule in it is not right, or no
key made its signature, the running config stays, and the log says which.
Rules that have expired are left out without a word.

## The URL matched

Unless `url_type` says otherwise, it is the cache key: the URL after
remapping, not the one the client asked for. So a rule is for a stored response whichever of
several client URLs it is asked for by. Under the remap rule above,
`https://www.example.com/live/1.m3u8` is matched as
`http://origin.example.net/live/1.m3u8`, at both tiers.

- With several `to`, it is the first one's URL, whichever parent is asked.
- It has the query only if the cache key does (`query_string.cache`).
- If a rules file sets the key (`setCacheKey`), it is that.

With `url_type = .pristine` it is the client's URL instead, its host in
lower case, with its query and without any signature or token. A response
that several client URLs lead to is then stale only for those the pattern matches; validated for one, it
is new for all. The setting is for this burrow alone. The tiers above
need not have the same: they do not match a rule again for the request it
came with, and for other requests they match it with the URL their own
`url_type` says.

Tiers may also be parents by their own URLs (`.url =
"http://mid1.example.net/www"`, and no `proxy_url`). Then each tier has
another URL for a response, and an edge's patterns are for the edge's.

With `proxy_url`, give an edge an `http://` URL for the origin, also where
the tier above asks for it by `https://`: burrow asks for an `https://` one
through a `CONNECT` tunnel, which a burrow above refuses (501). The scheme
is then not the same at both tiers: begin patterns with `^https?://`.

Where several remap rules lead to the same parent URL, name the file in
each: a request by one that has none is answered without looking at any
rule.

## Making a rule

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out revalidate.key
openssl pkey -in revalidate.key -pubout -out revalidate.pub
burrow -sign-revalidate revalidate.key -alg es256 -for 604800 -regex '^http://origin\.example\.net/live/.*\.m3u8(\?|$)'
```

It prints an entry of `rules`, or with `-json` one for a JSON file. `-at`
gives another time than now, `-expires` a time in place of `-for`.

- **Make the rule after the origin has changed.** Its time is the cut: what
  was fetched between the two is newer than the rule, and old.
- **Let it last** as long as a response may be stored unused. A response no
  one asked for while the rule lasted is as fresh after it as before.
- **The private key stays with whoever makes rules.** Burrows have the
  public one, so none of them can make a rule. Use a key for each customer
  whose rules should not reach another's content.

## What a rule does

- **How old a response is** is the origin's last word on it: its `Date` and
  `Age` (RFC 9111 §4.2.3), not when this tier received it. An old response
  fetched a moment ago from a tier that does not know the rule stays
  stale, and is asked for again, until the rule has reached that tier.
  Every tier compares the same time, so it does not matter in which order
  they learn of it, nor whether one restarts.
- **The client waits** for the validation, also where
  `stale-while-revalidate` would let it have the stored response.
- **If the parent fails or cannot be reached**, the stored response is
  served if its own fields still allow it. A rule does not take content
  down.
- **A response newer than every rule** costs a comparison. Patterns are
  matched only for older ones, and for requests to a parent
  ([what it costs](benchmarks.md#revalidation-rules)).
- **A URL that cannot be matched**, over 4 KiB or one that takes the pattern
  too long, is taken to match.
- **Clocks matter to the second.** A response fetched in the second the rule
  was made counts as old, and is validated once more. An origin whose clock
  is slow, or that sends an old `Date` each time, is asked on every request
  until its `Date` passes the rule's time or the rule expires. So is the
  parent of a tier whose clock is behind that of whoever made the rule,
  until it has caught up. A rule more than 5 minutes ahead is refused.
- **Every tier between needs the key and `accept`.** Behind one without,
  an edge has every matching response older than the rule validated on
  every request, for as long as the rule lasts. `forced` in the stats
  shows it.

## Passing rules up

A request to a parent has, in `X-Revalidate-Rule`, the rules for its URL:
the newest first, at most 8 and some 4 KiB. Each is the pattern
(percent-encoded), when it expires, its time, and its signature. The newest
decides what is stale, so leaving the rest out loses nothing for that
request.

- **burrow takes the field out of every request it receives**, whatever its
  rule says. A client's never reaches a parent.
- **With `accept`**, the rules in it whose signature is good are used, and
  passed on. The first that is not good ends the list; the request itself
  goes on.
- **They apply to the request they came with**, without matching again: a
  URL may have another host and path at the next tier (`to`), and the edge
  has matched the one the rule was written for.
- **They are remembered** until they expire, and apply to other requests
  too, under remap rules with the same `keys`: so also to those of an edge
  that does not have the rule yet.
  There the pattern is matched with this tier's URL. Where tiers do not
  share theirs, only a pattern for the part they share will do. A reload
  keeps them, unless the keys changed. A restart forgets them, and the next
  request brings them again.
- **At most 1024 are remembered**, for all remap rules together. Past that,
  the list of `keys` with the most rules loses its oldest: customers with a
  list each push out their own, not those of one with fewer.

What a signature does not say is for which URL a rule came. Whoever can
reach a tier with `accept` directly, and has a genuine rule, can have each
stored response older than the rule validated. That is a request to the
parent for each, once. Keep such tiers to the tier below (`allow`).

The stats endpoint's `revalidate` counts the hits that were validated
because of a rule (`forced`), the rules remembered (`learned`), and the
requests with a rule that was not good (`refused`).

## Unlike the Traffic Server plugins

- A response's age is compared with the time in the rule, not with when the
  tier loaded it.
- A request carries every rule for it, not the first.
- The file has the rules as ZON or JSON, not as lines of text, and one that
  is wrong is an error, not left out.
