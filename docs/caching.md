# Caching

burrow is a shared cache following RFC 9111, with RFC 9110 for conditional
requests. Each rule in `src/rfc.zig` cites its section, and is tested.

- **Storing (§3):** GET and HEAD only; never `no-store` or `private`
  responses, 206 (ranges are not cached) or unknown statuses; a response to
  a request with `Authorization` only with `public`, `s-maxage` or
  `must-revalidate` (§3.5). `no-store` always wins, beside
  `must-understand` too, where §5.2.2.3 would let a cache ignore it; 428,
  429, 431 and 511 are never stored (RFC 6585). Without explicit
  freshness, only the heuristically cacheable statuses are stored (200, 203,
  204, 206, 300, 301, 308, 404, 405, 410, 414, 501), or `public` ones.
- **Malformed `Cache-Control`:** in a part between commas that does not
  parse, such as `private; max-age=60`, what forbids or limits still counts
  (`no-store`, `private`, `no-cache`, `no-transform`, the `-revalidate`s),
  and what allows (`public`) does not. One that names `max-age` or
  `s-maxage` makes the response stale at once (§4.2.1), so it is validated
  on each use.
- **Cookies:** a response with `Set-Cookie` is not stored, though RFC 9111
  §7.3 allows it: everyone after the first client would get that client's
  cookie. `store_set_cookie = true` (remap.zon, the top level or a rule;
  default false) stores it all the same, for a cookie that is the same for
  all. Or a rules file can take the cookie off
  (`resp.rmHeader("Set-Cookie")` in `read_response`), and the response is
  stored without it. Turned off again, what was stored with a cookie is
  still served until it is stale.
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
- **Stale (§4.2.4):** served when the parent cannot be reached or
  answers 5xx while validating, and never with `no-cache`,
  `must-revalidate`, `proxy-revalidate` or `s-maxage` (the 5xx is passed on
  instead). A client's `max-stale` is honoured.
- **stale-while-revalidate (RFC 5861 §3):** within its window, a stale
  response is served at once while a task of its own validates it with
  the parent; one validation at a time per response, however many
  clients are served it meanwhile. Not where serving stale is forbidden
  (above, `s-maxage` included), nor to a client that asked for a fresher
  response, or for `no-store`. Where a rules file or plugin acts on the
  parent's request or response (`send_request`, `read_response`), the
  stale response is validated first instead, as any other.
- **CDN-Cache-Control (RFC 9213):** when a response has a valid, non-empty
  `CDN-Cache-Control` (a Structured Fields Dictionary), burrow follows its
  directives in place of `Cache-Control`'s, and ignores `Expires`: say,
  `CDN-Cache-Control: max-age=600` with `Cache-Control: no-store` is kept
  for ten minutes. One that does not parse, or gives `max-age` (or
  another delta-seconds directive) anything but a non-negative Integer,
  is ignored, and `Cache-Control` applies. The field is passed on to
  clients as received, for CDN caches further on; `Age` is still sent.
- **Request directives (§5.2.1):** `no-cache`, `no-store`, `max-age`,
  `min-fresh`, `max-stale` and `only-if-cached` (504 when nothing stored
  will do), unless `request_cache_control = false`. `Pragma` is deprecated
  (§5.4) and ignored.
- **Vary (§4.1):** field values compare with whitespace and line splits
  normalised, an absent field matches only an absent one, and `Vary: *`
  never matches. A response is kept for each combination of values of the fields Vary names, so `Foo: 1` and `Foo: 2`
  are both served from the cache. The URL's own key holds a record of
  those field names and a random generation, and each variant is stored
  under the URL's key, that generation and its values: invalidating the
  URL (an unsafe method, a superseded response) drops the record and so
  every variant, and a response varying on other fields replaces them.
  Fields a client's `Connection` names (RFC 9110 §7.6.1) are for burrow
  alone: they are taken off, with `Connection`, as the request comes, so
  they choose no variant, and rules, plugins and the access log don't see
  them either.
  A response whose Vary names more than 32 fields is not stored: each is
  looked for among a request's fields, on every hit.
- **Collapsed requests (§4):** concurrent misses for a URL make one parent
  request, but its response is shared only if it may be stored (so a
  `private` or authenticated response is never handed to another client).
  A URL whose response said it may not be stored (`no-store`, `private`;
  or a cookie, as above; not an error, which may pass, as a 404 for a live segment not yet there)
  is remembered for a minute after the last such response: requests for
  it go to the parent at once, each its own, rather than wait for one
  another first. The first response that may be stored ends that. Nor
  does a request wait for one that asked for `no-store` itself (but for a
  validation, or where the rule shares errors), though that one may use
  the response to another already under way.
  A rule can share errors too: [Held requests](#held-requests).
- **Unsafe methods (§4.4):** POST, PUT, DELETE and unknown methods are sent
  straight to the parent with their bodies (up to 64 MiB: [Request bodies](connections.md#request-bodies)). A 2xx or 3xx
  answer removes the URL, every variant of it, from memory and the disk
  tier.
- **GET and HEAD with a body** (RFC 9110 §9.3.1) are sent to the parent with
  it, each on its own: the response is not stored, and no stored one is
  used, since a parent may answer by the body and the cache's key does not
  have it. A body of no bytes is none. The stats count them as
  `not_cached`. A HEAD goes to the parent as a GET, as on a miss.
- **Memory accounting** counts all a cached object holds against the
  cache's limit: its body, its fields, its key and burrow's own records of
  it. The last come to about 1.5 KB an object: little beside a body of
  25 KB, more than half of what one of 1 KB takes. Of the request's
  fields only those `Vary` names are kept, so cookies and credentials
  stay out of memory, as they do off disk, unless it names them.
  Responses on their way and connections' buffers are not in the limit.
- **Retries (RFC 9110 §9.2.2):** each retry goes to the next *distinct*
  parent on the ring. POST, PATCH and unknown methods are tried again
  only when the connection could not be made (nothing was sent), and never
  on a retry code.
- **Date (RFC 9110 §6.6.1):** a response without one gets the time it was
  received, before it is stored or forwarded.
- **Superseded responses:** when validation gets a response that may not
  be stored (now `private`, say), the stored copy is dropped, so it is
  never served stale later.

## Range requests

burrow answers Range requests (RFC 9110 §14) from the whole
representation it has: from memory, from the disk tier, or from a
parent's response it fetched whole.

What a Range request does on a miss is the rule's `range_miss`
(remap.zon, at the top level or in a rule):

- **`.full`** (the default): fetch the whole object, filling the cache
  as usual, and send the client its ranges of it. If the response head
  shows an object larger than `max_object_bytes` (see
  [Large responses](#large-responses)), that request is dropped and the
  parent is asked again with the client's Range, whose answer is passed
  on; a Range request that joins a shared fetch of such an object gets
  its ranges from that instead. A chunked response that grows past the
  limit has no length to take ranges of: the client gets all of it, as
  a 200.
- **`.forward`**: send the client's Range, If-Range and conditionals to
  the parent and pass its answer (206, multipart, 416, 304 or 200) on as
  it arrives, never stored. A later request without Range fills the
  cache as usual.

- **When (§14.2):** GET only (HEAD ignores Range), and only of a 200.
  The client's `If-None-Match` and `If-Modified-Since` are evaluated
  first, so a 304 takes precedence. Empty content is sent whole.
- **If-Range (§13.1.5):** an entity tag must match the stored ETag by
  strong comparison; a date must equal Last-Modified exactly, and
  Last-Modified must be strong (§8.8.2.2: the stored Date at least a
  second later). Otherwise the whole representation is sent, as a 200.
- **Ignored, with a 200 (§14.2):** another unit, an invalid
  ranges-specifier, more than 16 ranges, or more than two overlapping
  ranges.
- **206 (§15.3.7):** one range gets `Content-Range`; several get
  `multipart/byteranges`, each part with the representation's
  `Content-Type` and its own `Content-Range`, in the order asked for.
  Overlapping ranges, and those less than 80 bytes apart, are sent as
  one.
- **416 (§15.5.17):** when no range starts inside the representation,
  with `Content-Range: bytes */length`.
- Every 200 to a GET or HEAD carries `Accept-Ranges: bytes` (§14.3),
  whatever the parent sent. Responses to other methods are passed on
  with the parent's own range fields.
- A 206 answering an If-Range request carries all the stored fields;
  §15.3.7 says it SHOULD NOT carry representation fields beyond those
  required, since the client has them already.

206 responses from a parent are never stored (RFC 9111 §3.3 allows it;
burrow does not).

## Large responses

A GET or HEAD response that fits in `max_object_bytes` (burrow.zon,
default 32 MiB; never more than the memory cache) is kept whole, and
stored if it may be. A storable 200 with a Content-Length over 256 KiB
is sent as it arrives, while it is read: one task reads it from the
parent, at the parent's pace, and every client that asked for it
(collapsed requests, and any that ask while it is still arriving) is
sent what has come, each at its own pace, ranges included. Once it has
all come it is stored. Nothing is sent to a client before the first
byte of the body, so a parent that stops after its head still gives a
504 (or the stale response, where that is allowed). Smaller, chunked
and non-storable responses are read whole first, then sent.

A larger one (by its Content-Length, or a chunked one that grows past
the limit) is not stored, so memory use does not grow with it. If it is
a storable 200 with a Content-Length, to a GET without Range, and has a
strong validator (a strong ETag; or, without any ETag, a Last-Modified
at least a second before its Date), it is **shared**: one task reads
it from the parent, and the request that fetched it, those collapsed
onto that fetch, and any that come while its first byte is still held,
are sent it from a window holding the last `share_window_bytes`
(burrow.zon, default 4 MiB) read. Memory use is one window per such
response, however large it is and however many clients it has.

- **Pace:** the reading keeps at most an eighth of the window ahead of
  the client furthest on, so the rest of the window holds what that one
  has been sent, for the others. Before it overwrites what a slower
  client has still to be sent, it waits up to 100 ms for it: a client
  as fast as the rest that falls back for a moment keeps up.
- **Falling behind:** a client further behind than the window, or one
  asking for a range neither in it nor next to come, gets the rest from
  the parent, asked for with `Range` and `If-Range` (RFC 9110 §13.1.5).
  The answer is used only if it has the same strong validator
  (§15.3.7.3): a 206 for exactly those bytes, or a 200 (a parent that
  ignores Range) read from that point on. Anything else means the
  representation has changed, and the client's response is cut short
  (its connection closed), never mixed.
- **Joining:** requests collapsed onto the fetch all start from the
  window: its first byte is kept until each has started (at most
  200 ms). Once the window has moved past the first byte, a new request
  starts a fetch of its own, shared in turn.
- **Stopping:** when every client has gone and no new one can join, the
  reading stops (as it does if no client reads it for 10 s). There is
  no limit on the whole read, only on each read making progress.

Otherwise (no strong validator, a HEAD or Range request first, a
chunked body, a response that may not be stored) it is passed to the
client as it arrives. Requests collapsed onto its fetch are let go at
the response head (or when it grows past the limit) and each fetches
for itself; so are those collapsed onto a response that may not be
stored (`private`, say), and for a minute no others wait for that URL.

If the parent fails partway through a body, the rest is asked of the next
parent where that can be done safely ([Broken
downloads](connections.md#broken-downloads)). Where it cannot, every client
being sent it has its connection closed with the response short (RFC
9112 §8: a Content-Length not reached, or no last chunk), never ended
as if complete, and nothing is stored; the next request fetches again.
A response read whole that is cut short is a 502, or a 504 if it took
longer than `timeout_ms`; a client sent nothing yet of a body sent as it
arrives gets the same if the parent stops sending for `timeout_ms`. Without a Content-Length, an
HTTP/1.0 client gets the body delimited by the connection's close.

### Memory for responses being sent

A response held for a client stays in memory until the client has it,
however slowly it reads. What such bodies take outside the memory caches
(those that may not be stored, are not stored yet, or were evicted while
being sent) is limited to `response_body_memory_bytes` (burrow.zon; default a
quarter of `cache_size_bytes`, and at least 1 GiB; 0 for no limit; a reload
takes up a change).

- **Past it**, a response is passed on as it arrives, as one larger than
  `max_object_bytes` is: burrow holds a buffer of it, not the whole. It is
  not stored, requests collapsed onto its fetch each fetch their own, and
  the parent connection is busy for as long as the client reads.
- **Responses that may not be stored** get half of it, so that clients
  stalled on those never keep burrow from storing others.
- **The first 64 KiB** of each are held whatever the limit.
- **Objects on disk** are read into memory while at most half of it is
  taken. Past that a hit is sent from the store in pieces of 64 KiB, and not
  kept in memory. Its checksum is known at its end, so the last piece is sent
  only once it matches: a damaged object is cut short, never ended as if
  complete. For a range, all it is part of is read and checked first. An
  object written over while a slow client is still reading it is cut short
  too.
- **Not limited or counted:** answers to methods other than GET and HEAD.
- **The stats** have the bytes held now, the responses passed on for want
  of room, and the hits sent from disk in pieces (`response_bodies`). If the
  last two grow in normal traffic,
  raise the limit. A burst of misses counts whole from its start: 1,000 at
  once of 1 MiB are 1 GiB.

A client that takes a byte now and then keeps its response, since
`client_write_timeout_ms` is for no progress at all. The [abuse
shield](abuse-shield.md)'s `max_connections` limits how many connections one
address may have.

## Sliced objects

A rule with `slice = true` (remap.zon, at the top level or in a rule;
default false) keeps a response longer than one block as blocks of
`slice_bytes` (default 4 MiB, at least 64 KiB) spread over the stores
of its cache's disk tier, not whole: a long download or progressive
video is read from several devices, and never takes the memory cache.
Design and steps in [docs/slicing.md](slicing.md). A sliced rule's
cache must have a disk tier, or burrow refuses the rules.

- **Which:** a storable 200 to a GET without Range, with a
  Content-Length over one block and a strong validator, as a shared
  response needs (above). It is shared through a window while it
  arrives, and each block is written to its store as it completes. The
  object's head (its fields, length and block size) is written under the
  object's key once no newcomer can join the fetch any more, or when it
  ends. A response of one block or less is kept whole, as it would be
  without slicing. A client that leaves mid-download lets the fetch
  finish the block under way, then it stops.
- **A first request with Range** (one range) asks the parent for the
  blocks around it (up to four); a 206 of an object longer than one block
  is kept as them and the head, and the rest of the object comes when it
  is asked for. Anything else (a 200, a shorter object) goes on as in a
  rule that does not slice.
- **Hits:** a request finds the head and is answered from the blocks,
  ranges included, a 1 MiB fragment at a time, each checked before it is
  sent (in smaller pieces with [no room](#memory-for-responses-being-sent)). Missing blocks (their store left out, written over, not written
  yet) are fetched from the parent, up to four at a time, with Range and
  If-Range, and stored as they pass. If the parent has another
  representation now, the head is dropped: the request is a miss, or, if
  the response was begun, cut short, never mixed.
- **Eviction:** a head or block read near eviction is written again, as
  a whole object is.
- **Stale:** a stale head asked for with a range is validated with the
  blocks around it: a 304 freshens the head, and a new representation's
  206 becomes a new head, the rest fetched when asked for. Without Range,
  it is validated whole, as any object.
- **Memory:** heads and blocks stay on disk; a hit reads its head from
  its store.

## Held requests

[docs/live.md](live.md) has an edge and a mid set up for this.

A parent may accept a request and hold its answer back: a live video
segment asked for before it exists, say. Every request for the URL
waits on one parent request, at each tier, and all are answered when it
is. The stats endpoint's `waiting` says how many wait. For such a rule:

- **`timeout_ms`** longer than the longest hold, and longer at each
  tier towards the clients, so that the tier nearest the parent gives up
  first. `header_timeout_ms` must not cut it short. When time runs out,
  every request waiting gets the one 504.
- **No 504 in `retry_codes`**, or a hold that runs out is asked for
  again; and `retry_num = 0` where there is no other parent to ask.
- **A Content-Length** on the answer, for a body over 256 KiB to be sent
  on as it arrives; a chunked one is read whole first.
- **`share_errors = true`** (remap.zon, the top level or a rule; default
  false), at every tier. An error (400 and up) that may not be stored, as
  a `no-store` 404 or a 503, otherwise sends every request that waited
  on to the parent, all at once. With it they all get that error. It is
  not stored: the next request asks the parent again.

When burrow gets no answer from a parent, all who waited get its 502 or
504, on any rule. A parent's own 502 or 504 is shared too, as it is what a
tier above says when it got none; but not a `no-store` one, unless the
rule shares errors.

RFC 9111 §4 lets waiting requests share only a response that may be
stored, so `share_errors` departs from it: set it only where an error
does not depend on who asks (by Cookie, say). An error marked
`private`, setting a cookie, or with an `Authorization` in either
request is never shared, nor is one whose `Vary` fields differ.

## Memory admission

With `ram_admission_slots` set, a memory cache keeps a new response only
once its key has missed `ram_admission_threshold` times (default 2), so a
burst of one-off requests (a crawler, a scan) does not push popular
objects out. This applies to responses fetched from a parent and to
objects read back from the disk tier. A response that revalidates an
object already in memory replaces it without being counted.

"Misses before kept" is a minimum: while the table is full, a key that
loses its contest is not counted, so it may take more misses (and
`ram_admission_threshold = 1` still filters). Requests sharing one
fetch count once, and all get the response either way.

The counts are kept in a fixed table, after ATS's `UdiTable` ("King of
the Hill"): a new key contests one slot, the next under a pointer that
cycles through the table, and takes it if the slot is empty, idle longer
than `ram_admission_window_s` (default 3600), or has a score of 0;
otherwise the slot's score drops by one. Frequently missed keys keep
their slots, one-off keys wear each other out, and a key unseen for the
window starts counting again. Each slot costs about 24 bytes, plus the
lookup index, in each memory cache.

| Key | Default | Description |
| --- | --- | --- |
| `ram_admission_slots` | 0 (off: everything storable is kept) | Keys tracked, per memory cache. A few times the number of objects the cache holds is a good start. |
| `ram_admission_threshold` | 2 | Misses before a key's response is kept. |
| `ram_admission_window_s` | 3600 | Seconds unseen before a key's count is forgotten (0: never). |

## Memory split by size

With `ram_small_object_bytes` set, each memory cache keeps objects
smaller than that in a part of its own, `ram_small_share_pct` of its
memory (default 20), with a least-recently-used list of its own; larger
objects have the rest. A large object then never pushes out small ones,
nor they large ones. Where most requests are for small objects but most
bytes for large ones, one list lets a single large object push out
dozens of small ones: the split keeps more requests in memory, at the
cost of fewer large objects there. An object's size here is what it is
counted as (all it holds, about 1.5 KB more than its body). It is kept in the part of its
size, moving if it is kept again at another, and only if that part holds
it (`max_object_bytes` applies too). The stats report the small part's
bytes, objects and limit (`small`, null when not split). Both keys take a
restart. burrow refuses to start on a share outside 1 to 99, or on a
small part (of `cache_size_bytes`, or of `file_mem_bytes` for a named
cache) smaller than `ram_small_object_bytes`: objects of some sizes
would then fit in neither part.

| Key | Default | Description |
| --- | --- | --- |
| `ram_small_object_bytes` | 0 (off: one list) | Objects smaller than this have their own part of each memory cache. |
| `ram_small_share_pct` | 20 | That part's share of each memory cache, in percent. |

`tools/cache-sim.zig` simulates the split against one list, under
assumed popularity, for sizes taken from a log.

With glibc, burrow fixes malloc's mmap threshold at 32 MiB and its trim
threshold at 64 MiB, so a cached object comes from the heap and the
space it frees is kept for the next, rather than mapped, faulted in and
given back each time: a 256 KiB disk hit took 9 to 60 page faults
without this. Memory freed by evictions is kept rather than returned,
in malloc's arenas, of which each thread tends to have one of its own: the
process is larger than its caches, and grows for an hour or more after
they are full. Measured beyond the cache, without stores (sizes from 16
KiB to 1.5 MiB, 800 requests a second; what is in progress is in these
too):

| Cache | CPUs | After 20 minutes | After 1 hour | After 2 hours | After 4 hours |
| --- | --- | --- | --- | --- | --- |
| 8 GiB | 12 | 1.8 GB | 2.2 GB | 2.6 GB | 2.6 GB, level since 80 minutes (2.7 GB at most) |
| 16 GiB | 32 | 3.8 GB | 4.6 GB | 5.5 GB, still growing | not measured |

It is not a leak: over the 4 hours what burrow itself held of malloc's
arenas stayed within 130 MiB of the cache's size, and the rest was free
for the next object. Nor does it go back to the system when the cache
empties: with every object purged, the process was 2% smaller.
`GLIBC_TUNABLES` naming any `glibc.malloc.` setting leaves glibc's own
choices.

## The cache key

The cache key is the remapped URL (the first parent's URL plus the request
path, with the query string if `query_string.cache` is set), as ATS keys
on the URL after its own remap.

A rule with `query_string.remap = true` and `cache = false` asks the parent
with the query but stores the answer without it, so the answer to
`?user=1` is served for `?user=2`. burrow logs a warning for each such rule
when the rules load. It doesn't for a rule with a rules file that calls
[`setCacheKey`](rules.md#cache-key), even if only for some requests, nor
with a plugin that has a `remap` hook, which may set the key too. Where the
parent's answer doesn't depend on the query, a key without it set there
says so.
