# burrow rules

A rules file changes what happens to a request on its way through burrow:
its headers, the path and query it asks the parent for, the cache key, and
the response the client gets. It can also answer the request itself, with
a redirect or a short response. Rules are written in a small language with
Zig's syntax:

```zig
const burrow = @import("burrow");

pub fn send_response(resp: burrow.ClientResponse) void {
    resp.rmHeader("X-Powered-By");
    resp.setHeader("Strict-Transport-Security", "max-age=31536000");
}
```

- **Checked at load.** A rules file with any error is rejected whole, with
  its file, line and column. At startup burrow does not start; on a reload
  the running rules carry on (see [Errors when loading](#errors-when-loading)).
- **Bounded per request.** There are no loops, recursion, variables or
  arithmetic, so a rule's cost is known when it loads.
- **Nothing is compiled.** The file is valid Zig, so editors, `zig fmt`
  and `zig ast-check` understand it, but `@import("burrow")` names the
  language, not a Zig module.

The language is that of the `zig_dsl` Traffic Server plugin, with
`@import("burrow")` in place of `@import("dsl")`. burrow leaves out what
has no meaning outside Traffic Server (see
[What burrow leaves out](#what-burrow-leaves-out)).

## Attaching rules files

`rules_file` in `remap.zon` names a rules file, at the top level for every
rule, or in a rule for that rule alone:

```zig
.rules_file = "rules/edge.zig", // every rule runs this first
.rules = .{
    .{
        .name = "api",
        .from = "http://api.example.com",
        .rules_file = "rules/api.zig", // then this, for this rule
        .to = .{.{ .url = "http://10.0.0.5:8080" }},
    },
},
```

- **Order.** A rule runs the top-level file's rules for a hook, then its
  own. Each file keeps its own `on_error`. An answer (`respond` or a
  redirect) in `remap` ends the hook: later rules don't run.
- **Paths** are relative to the directory burrow runs in, as
  `remap_rules_file` is. A file named by several rules is loaded once.
- **Reloads.** SIGHUP reads every rules file again, with `remap.zon`.
- **No rules file, no cost.** A rule without one runs no rules.

## Rules files

A rules file contains, in any order:

- `const burrow = @import("burrow");`, which every file needs.
- Optionally, `pub const on_error = .fail_closed;` or `.fail_open`. See
  [When an operation fails](#when-an-operation-fails).
- Counter declarations, such as `const denied = burrow.counter("rules.denied");`.
  See [Counters](#counters).
- State declarations, such as `const tier = burrow.state("tier");`. See
  [Request state](#request-state).
- Session field declarations, such as `const vip = burrow.sessionFlag(3);`.
  See [Session fields](#session-fields).
- One `pub fn` for each hook the rules use, such as
  `pub fn send_response(resp: burrow.ClientResponse) void { ... }`.

Comments (`//`, `///` and `//!`) can go anywhere.

The limits are:

- a rules file of at most 1 MiB;
- at most 4,096 operations per hook;
- nesting at most 48 deep, counting brackets, `else if` chains and runs of
  `!`;
- at most 16 parts in a built value, and 8 KiB in all;
- at most 64 counter declarations;
- at most 256 query parameters for `sortedQuery()` to order;
- at most 9 capture groups in a pattern, and captures nested at most 4 deep;
- a value of at most 4 KiB matched against a pattern;
- a `Cookie` header, all its fields together, of about 16 KiB that a
  cookie change can rewrite (see [Cookies](#cookies));
- a query of at most 32 KiB after a query change (see [Query parameters](#query-parameters)).

## Hooks

Each hook function runs at one point in the request. It names its
parameters by type, in any order, with any names. A hook can always read the
client request. Apart from that it can read only the message that hook is
processing, and only that message can be changed.

| Function | Runs | Parameters |
|----|----|----|
| `remap` | Once the rule has matched and the client's address is allowed, before the cache lookup. | `burrow.ClientRequest` (can change it) |
| `send_request` | Just before each request to a parent: each retry, and burrow's own revalidations and catch-up Range requests. Not on a cache hit. | `burrow.ServerRequest` (can change it), `burrow.ClientRequest` |
| `read_response` | When the parent's response head arrives, before burrow decides whether to store it. Not on a cache hit. | `burrow.ServerResponse` (can change it), `burrow.ClientRequest` |
| `send_response` | Just before the response goes to the client: from a parent, from either cache, or made by burrow (an error, a 416, a 304, a rules answer). | `burrow.ClientResponse` (can change it), `burrow.ClientRequest` |

- **Requests that share a fetch.** Requests for the same object at the
  same time share one parent request (and one response). `send_request`
  and `read_response` run for the request that made it, with that request
  as the client request; the others see only its result. Rules in those
  hooks that depend on the client request should be safe to share, as a
  cached response is.
- **`read_response` stores what it sets.** Its changes are stored with the
  response, and every later hit sends them.
- **`send_response` sees the head burrow made.** By then burrow has
  answered the client's conditionals and chosen its ranges, against the
  stored response, and has added `Age` and `Accept-Ranges`.
- **`X-Request-Id`** is on every client request: the client's, or the id
  burrow gave the request (see [access log](access-log.md)). Requests to
  parents carry it; `send_request` can change it there.
- A request that matches no rule, or whose address the rule refuses, runs
  no rules. Neither does the stats endpoint.

`read_request` is part of the language, but in burrow nothing runs before a
rule matches: a rules file that defines it is rejected. Use `remap`.

Only declare the parameters a hook uses. burrow accepts unused parameters,
but `zig ast-check` reports them as errors.

## Reading values

| Accessor | Value |
|----|----|
| `msg.header("Name")` | The value of the first field named `Name` in that message. The name is not case sensitive. Duplicate fields after the first are ignored. A client request's `Connection`, and the fields it names, are gone before any rule runs (RFC 9110 §7.6.1). |
| `req.method()` | The client request's method, such as `GET`. |
| `req.path()` | The client request's URL path, with no leading slash (`a/b` for `/a/b`), as header_rewrite presents it. It is the path the rule maps the request to, at its first parent (see [Changing the path and query](#changing-the-path-and-query)). |
| `req.host()` | The client request's URL host. It is the host of the rule's first parent (its first `to`), not the one the client asked for. |
| `req.query()` | The URL query, without the `?`. |
| `req.queryParam("name")` | The value of the URL query parameter `name`. See [Query parameters](#query-parameters). |
| `req.querySuffix()` | The URL query with the `?` or `&` that joins it to a URL, or nothing when there is none. Only in whole URLs: redirect targets, `setCacheKey` and header values. See [Redirects](#redirects). |
| `req.sortedQuery()` | The URL query, without the `?`, with its parameters ordered by name. Only in values. See [Cache key](#cache-key). |
| `req.query().without(...)`, `.only(...)`, `.withoutMatching("re")`, `.onlyMatching("re")` | The URL query with some parameters dropped or kept, the request's own query unchanged; also after `sortedQuery()`. Only in values. See [A key's query](#a-keys-query). |
| `req.scheme()` | The URL scheme of the rule's first parent, such as `http`. |
| `req.port()` | The URL port in decimal, or the scheme's default port when the URL names none. |
| `req.cookie("name")` | The value of the cookie `name` in the request's `Cookie` header. See [Cookies](#cookies). |
| `req.clientIp()` | The address of the client's connection, such as `192.0.2.7` or `2001:db8::1`. An IPv4 client on an IPv6 socket (`::ffff:192.0.2.7`) is given as IPv4. Behind a load balancer it is the load balancer's, unless the rules give it another (see [Client address](#client-address)). |
| `req.clientIp().prefix(24, 48)` | The client's address cut to a prefix, as header_rewrite's `%{CIDR:24,48}`: the first 24 bits of an IPv4 address, or 48 of an IPv6 one, kept and the rest zeroed, so `192.0.2.7` gives `192.0.2.0` and `2001:db8:abcd:12::1` gives `2001:db8:abcd::`. It is text, written as `inet_ntop` writes addresses; test it with `eql` and the other text tests, or use it in a value. Both numbers are always given, at most 32 and 128. It follows the same address as `clientIp()`. |
| `req.clientPort()` | The port of the client's connection. `setEffectiveAddress` gives no port, so it doesn't change this. A number: values, `in` and `eql`. |
| `req.tcpInfo(.rtt)` | A field of the kernel's `TCP_INFO` for the client's connection, as header_rewrite's `%{TCP-INFO}`: `.rtt`, the smoothed round-trip time, and `.rto`, the retransmission timeout, both in microseconds; `.snd_cwnd`, the congestion window in segments; and `.retrans`, the segments sent again and not yet acknowledged. Read when the rules ask, so `send_response` sees more of the connection than `remap`. A number: see [Request ids, counts and random numbers](#request-ids-counts-and-random-numbers) for its tests. |
| `resp.status()` | The status of the response the hook is processing. Only in `read_response` and `send_response`. Usable only in conditions. |

The remap rule's URLs and the parent a request goes to have functions of
their own; see [Connections and the remap rule](#connections-and-the-remap-rule).

`method()`, `clientIp()` and the URL parts are only available on the
client request. `clientIp()` is the same in every hook, until
`setEffectiveAddress` changes it.

### Cookies

`cookie("name")` reads one cookie of a request's `Cookie` header, and
`setCookie`, `addCookie` and `rmCookie` change it. They work on the
client request and, in `send_request`, on the server request:

``` zig
if (req.cookie("beta").eql("1")) {
    req.setHeader("X-Beta", "1");
}
req.rmCookie("tracking");
req.setCookie("edge", .{ "v", req.header("X-Version") });
```

- **Names** are case sensitive, as RFC 6265 says: `cookie("Session")`
  doesn't read `session`. header_rewrite's `COOKIE` condition ignores
  case, so check converted names against what clients send.
- **Missing cookies** are like missing headers: a test on one is false,
  `exists()` tells whether it is there, and in a value it is empty.
- **Several fields.** A request may carry more than one `Cookie` field,
  as HTTP/2 clients may send. A read looks through all of them, in order,
  and a change rewrites them as one field, with the cookies separated by
  `;`. Removing the last cookie removes the field.
- **Values** must be valid cookie values: no spaces, controls, `"`,
  `,`, `;` or `\`. A literal that breaks this is an error when the
  rules load. A built value that does, for example one copied from a client
  header holding `;`, fails the operation, so a client can't add cookies
  of its own through it.
- **Size.** Reading has no limit. A change fails the operation when the
  request's `Cookie` fields total more than about 16 KiB.
- Response cookies are `Set-Cookie` fields: change their attributes with
  `setCookieAttribute`, below, and the rest with the header operations.

`resp.setCookieAttribute(cookie, attribute, value)` changes one attribute
of a response's `Set-Cookie` fields, in `read_response` and
`send_response`. `cookie` names the cookie, or is `null` for every one the
response sets:

```zig
pub fn send_response(resp: burrow.ClientResponse) void {
    resp.setCookieAttribute(null, "Secure", true);
    resp.setCookieAttribute("session", "SameSite", "Lax");
    resp.setCookieAttribute("session", "Max-Age", null);
}
```

- **Attributes**: `Expires`, `Max-Age`, `Domain`, `Path` and `SameSite`
  take a value, or `null` to remove the attribute; `Secure`, `HttpOnly`
  and `Partitioned` take `true` to add the flag and `false` to remove it.
  A name in any case matches, and is written as listed here.
- **Changes**: an attribute already in the field is replaced where it is,
  and later copies of it are dropped; a missing one is added at the end.
- **Values**: a literal is checked when the rules load (`SameSite` is
  `Strict`, `Lax` or `None`, `Max-Age` a whole number of seconds, and none
  may hold `;` or control characters). A built value that is empty changes
  nothing; one holding `;` or a control character fails the operation.
- **Hits**: changes made in `read_response` are stored with the response,
  so a hit gets them too.

### Query parameters

`queryParam("name")` reads one parameter of the client request URL's
query, and in `remap` `setQueryParam`, `rmQueryParam` and
`keepQueryParams` change the query:

``` zig
if (req.queryParam("v").eql("2")) {
    req.setPath(.{ "v2/", req.path() });
}
req.rmQueryParam(.{ "utm_source", "utm_medium" });
req.setQueryParam("lang", req.header("X-Lang"));
```

`rmQueryParam` and `keepQueryParams` take one name or a tuple of them.
`keepQueryParams` removes every parameter it doesn't name.

- **Parameters** are separated by `&`. A parameter without `=`, such as
  `debug` in `?debug&v=2`, exists and has an empty value.
- **Names** are case sensitive, and are written as in a URL: a name
  holding a space or one of `&`, `=`, `#` and `%` escapes it, as
  `req.queryParam("first%20name")` or `"100%25"`. A request's name and
  the rule's are compared once both are percent-decoded, so `%64ebug` is
  `debug` and a client can't escape a character to get past a test or a
  removal. `+` is not a space, and a name is decoded once: `%2541` is
  `%41`, not `A`. A `%` that doesn't start an escape is an error when
  the rules load. `setQueryParam` writes the name as the rule gives it.
- **Values** are as the client sent them; add `.decoded()` to decode one,
  as in `req.queryParam("next").decoded()`.
- **Duplicates.** A read gives the first parameter of a name, and
  `setQueryParam` replaces the first and removes the others, or appends
  one. Origins differ on which duplicate they use, so a rule that tests a
  parameter and passes the query on can be fooled by a second copy; remove
  or set the parameter to be sure the origin sees the value tested. Some
  origins also split parameters on `;`, which burrow doesn't: to them
  `?x=1;debug=1` holds a `debug` that `rmQueryParam("debug")` and
  `keepQueryParams` leave in place.
- **Missing parameters** are like missing headers: a test on one is false,
  `exists()` tells whether it is there, and in a value it is empty.
- **Changes** keep the other parameters' bytes and order, and drop empty
  ones between `&&`. Removing every parameter removes the `?`.
- **Values set** can't contain spaces, controls, `&` or `#`. A literal
  that does is an error when the rules load. A built value that does, for
  example one copied from a client header holding `&`, fails the
  operation, so a client can't add parameters of its own through it.
- **Size.** Reading has no limit. A change fails the operation when the
  changed query would be over 32 KiB.

### Decoded values

`.decoded()` after `header(...)`, `queryParam(...)`, `path()`,
`query()` or `host()` gives that value percent-decoded once, as
header_rewrite's `[NORM]` does. It works in conditions and in values, and
leaves the message unchanged:

``` zig
// Also catches /pr%69vate/, which the raw path doesn't.
if (req.path().decoded().startsWith("private/")) {
    req.redirect(302, "https://www.example.com/");
}
req.setHeader("X-Decoded-Path", req.path().decoded());
```

Test decoded values wherever a client could otherwise escape a character to
get past a rule.

Slashes in a row stay as they are: for `//private/x`, `req.path()` is
`/private/x`, which the test above doesn't catch and many origins serve as
`private/x`. To restrict a path, give it a rule of its own in remap.zon,
which such a request can't get around ([Connections](connections.md)), or
test for the slashes too: `req.path().decoded().matches("^/*private/")`.

The decoding follows header_rewrite's:

- Decoding happens once, as RFC 3986 section 2.4 requires, so
  `pr%2569vate` becomes `pr%69vate`, not `private`. A decoded value
  can therefore still contain `%`; test for it if that matters.
- Escaped control characters, `%00` to `%1F` and `%7F`, stay encoded,
  so a decoded value can't carry CR or LF into a header.
- `%3F` and `%23` stay encoded too, so a decoded path placed in a whole
  URL can't start its query (`?`) or fragment (`#`). Unlike
  header_rewrite's `[NORM]`, a decoded query parameter therefore keeps
  them: `next=%2Fa%3Fb%3D1` decodes to `/a%3Fb=1`.
- A malformed escape, such as `%4z` or a trailing `%`, is kept as it is.
- A decoded value used in a condition is limited to 8 KiB, the same as a
  built value; a longer one fails the operation.

- Decoding can make dot segments: `pub/%2e%2e%2fadmin` decodes to
  `pub/../admin`, which still starts with `pub/`. Passed to `setPath`,
  it reaches the origin as is, and many origins resolve it to `admin`.
  burrow refuses a client's path with dot segments, but not one with
  characters escaped twice (`%252e%252e%252f`), if the origin decodes again.

In `remap` they show any change the rules already made.

## Conditions

Conditions go in `if` statements, with `else if` and `else`. They
combine with `and`, `or`, `!` and parentheses, and are evaluated left
to right, stopping as soon as the result is known.

| Test | True when the value |
|----|----|
| `.eql("v")`, `.eqlNoCase("v")` | equals `v` |
| `.oneOf(.{ "a", "b" })`, `.oneOfNoCase(.{ "a", "b" })` | equals one of the strings. The value is read once for the whole list, where `x.eql("a") or x.eql("b")` looks a header up again for each test. |
| `.startsWith("v")`, `.startsWithNoCase("v")` | starts with `v` |
| `.endsWith("v")`, `.endsWithNoCase("v")` | ends with `v` |
| `.contains("v")`, `.containsNoCase("v")` | contains `v` |
| `.matches("re")`, `.matchesNoCase("re")` | matches the regular expression `re`. See [Regular expressions](#regular-expressions). |
| `.exists()` | is present. For a header: the message has the field, even if its value is empty; for a cookie or query parameter, the request has one of that name. Always true for `method()`, `path()` and `host()`. |
| `req.clientIp().inCidr("10.0.0.0/8")`, `.inCidr(.{ "10.0.0.0/8", "2001:db8::/32" })` | is in one of the ranges. A range without a prefix length, such as `"192.0.2.7"`, is that address alone. Ranges are checked when the rules load: bits past the prefix must be zero, so `10.1.0.0/8` is an error. An IPv4 range never matches an IPv6 client. |
| `resp.status().eql(404)` | the status is 404 |
| `resp.status().in(500, 599)` | the status is between 500 and 599, inclusive |

Any test on a missing header is false, so `!req.header("X").eql("a")` is
true when `X` is missing. The `NoCase` forms compare ASCII letters without
regard to case.

### Time of day

`burrow.now()` is the current time in UTC, in every hook. Its parts take
`.in(lo, hi)`, inclusive, and `.eql(n)` in conditions, and each can be
part of a value, written in decimal without leading zeros:

| Part                  | Values                     |
|-----------------------|----------------------------|
| `burrow.now().year()`    | 1970-9999                  |
| `burrow.now().month()`   | 1-12, 1 is January         |
| `burrow.now().day()`     | 1-31, the day of the month |
| `burrow.now().hour()`    | 0-23                       |
| `burrow.now().minute()`  | 0-59                       |
| `burrow.now().weekday()` | 0-6, 0 is Sunday           |
| `burrow.now().yearDay()` | 1-366, 1 is January 1      |
| `burrow.now().epoch()`   | Seconds since 1970-01-01 00:00 UTC, as header_rewrite's `%{NOW}`. A number: see [Request ids, counts and random numbers](#request-ids-counts-and-random-numbers) for its tests, such as `burrow.now().epoch().gt(1798761599)`. |
| `burrow.now().httpDate()` | The time as an HTTP date, RFC 9110's IMF-fixdate (§5.6.7), such as `Wed, 16 Dec 2026 15:36:38 GMT`: the form `Date`, `Expires` and `Last-Modified` take. Only in values. |

``` zig
pub fn remap(req: burrow.ClientRequest) void {
    // Monday to Friday, 09:00 to 16:59 UTC.
    if (burrow.now().weekday().in(1, 5) and burrow.now().hour().in(9, 16)) {
        req.setHeader("X-Hours", "office");
    }
    req.setHeader("X-Served-At", .{ burrow.now().hour(), ":", burrow.now().minute() });
    req.setHeader("X-Epoch", burrow.now().epoch());
    req.setHeader("X-Sent", burrow.now().httpDate());
}
```

- Times are always UTC, so rules mean the same on every server whatever its
  time zone, and never shift when daylight saving time starts or ends.
  Convert local times to UTC when writing a rule.
- A range can't wrap around: `hour().in(22, 6)` is an error. Write
  `hour().in(22, 23) or hour().in(0, 6)`.
- A value outside the part's values is an error when the rules load.
- The clock is read once per hook, at the first time test or value, so
  every test and value in one hook sees the same instant. Each hook reads
  it again.

### Cache status

`burrow.cacheStatus()` is the result of burrow's cache lookup for the
request, as header_rewrite's `%{CACHE}` names it. It works in conditions
and in values:

| Value | Meaning |
|----|----|
| `miss` | Nothing stored would do; the request goes to the parent. |
| `hit-fresh` | Served from the memory cache or the disk tier without asking the parent. |
| `hit-stale` | Stored, but it must be validated with the parent first (or is served stale when the parent fails). |
| `skipped` | The cache was not used: a method other than GET or HEAD. |
| `none` | No lookup ran, as when `remap` answered with `respond` or a redirect. |

``` zig
pub fn send_response(resp: burrow.ClientResponse) void {
    resp.setHeader("X-Cache", burrow.cacheStatus());
    if (burrow.cacheStatus().startsWith("hit")) {
        resp.setHeader("Cache-Status", "edge; hit");
    }
}
```

- **Hooks.** The lookup comes after remap, so `cacheStatus()` is an error
  in `remap`. It is available in `send_request`, `read_response` and
  `send_response`.
- **read_response stores what it sets.** A header set there from
  `cacheStatus()` is cached with the response, so later hits replay its
  `miss`. Set such headers in `send_response`.
- **Typos are errors.** `eql` takes one of the five values; anything
  else, such as `eql("hit")`, is an error when the rules load. Test a
  prefix with `startsWith("hit")`. It has no `exists()`.

### TLS fingerprints

`burrow.ja3()` and `burrow.ja4()` are the fingerprints of the client's TLS
ClientHello, in every hook, with `.tls_fingerprints = .{ .ja3, .ja4 }` in
burrow.zon. Test them as a header's value, or use them in one. Over plain
HTTP, or when burrow.zon does not ask for them, `exists()` is false, and in
a value they are empty.

``` zig
pub fn remap(req: burrow.ClientRequest) void {
    // Set always, so that a client's own X-Client-JA4 is never believed.
    req.setHeader("X-Client-JA4", burrow.ja4());
    if (burrow.ja4().eql("t13d1516h2_8daaf6152771_02713d6af862")) {
        req.respond(403, "", "text/plain");
    }
}
```

### Client certificates

`req.clientCert(.field)` is a field of the certificate the client showed, in
every hook. A rules file that reads one makes burrow ask HTTPS clients for a
certificate, so it needs burrow.zon's `client_ca_file` and HTTPS (see
[Client certificates](connections.md#client-certificates)).

| Field | Value |
|----|----|
| `.subject`, `.issuer` | On one line, as `O = Example, CN = ops`. |
| `.san_dns`, `.san_ip`, `.san_email`, `.san_uri` | Its alternative names of that kind, joined by `;`. A name with a `;`, a space or anything but visible ASCII is left out. |
| `.serial` | In hex. |
| `.not_before`, `.not_after` | As `Jun  3 22:37:00 2027 GMT`. |
| `.version` | `2` for a v3 certificate. |
| `.signature` | In hex. |
| `.pem` | The certificate, with spaces for its newlines. |

``` zig
pub fn remap(req: burrow.ClientRequest) void {
    // Set always, so that a client's own X-Client-Name is never believed.
    req.setHeader("X-Client-Name", req.clientCert(.san_dns));
    if (!req.clientCert(.san_dns).matches("(^|;)ops\\.example\\.com($|;)")) {
        req.respond(403, "", "text/plain");
    }
}
```

- **None** is there over plain HTTP, or from a client that showed no
  certificate, or one of another CA or that has run out: `exists()` is
  false, and in a value it is empty.
- **After a change to `client_ca_file`**, or the reload that first made
  burrow ask, a client on a connection opened before it has none either,
  until it connects again. With
  `.client_certs = .{"*"}` on the remap rule, burrow tells it to (421)
  before the rules run.
- **Decide in `remap`**, which runs for every request. What
  `read_response` sets from a certificate is stored, and sent to others;
  so is an answer the parent made for one client, unless the
  [cache key](#cache-key) has the client in it or the answer isn't stored.

### Request ids, counts and random numbers

These read what burrow knows about the request and its connections, and
draw random numbers. Each works in every hook unless the table says
otherwise.

| Function | Value | Use |
|----|----|----|
| `burrow.txnId()` | burrow's id for the request, counting from 0 since it started. | Values |
| `burrow.sessionId()` | burrow's id for the client connection, counting from 0 since it started. | Values |
| `burrow.processId()` | A random UUID burrow made when it started. | Values |
| `burrow.uniqueId()` | `processId()`, `-` and `txnId()`: an id no other request shares, even across restarts. It is not the `X-Request-Id` burrow sends the parent. | Values |
| `burrow.txnCount()` | How many requests the client connection has carried, this one included: 1 for the first. | Values, `in` and `eql` |
| `burrow.serverTxnCount()` | How many requests the connection to the parent carried before this one: 0 on a new connection. Only in `send_request` and `read_response`, which have one. | Values, `in` and `eql` |
| `burrow.random(n)` | A random number from 0 to `n - 1`, drawn again each time it is read. `n` is 1 to 65535. | Values, `in` and `eql` |

``` zig
pub fn remap(req: burrow.ClientRequest) void {
    req.setHeader("X-Unique-Id", burrow.uniqueId());
    // Sample 1 request in 100.
    if (burrow.random(100).eql(0)) {
        req.setHeader("X-Trace", "1");
    }
}

pub fn send_request(sreq: burrow.ServerRequest) void {
    if (burrow.serverTxnCount().in(1, 65535)) {
        sreq.setHeader("X-Reused-Connection", "1");
    }
}
```

- **Ranges** are `in(lo, hi)`, both ends included, `eql(n)`, `lt(n)` and
  `gt(n)`, with plain decimal numbers of at most 4294967295. A range
  `burrow.random(n)` can't reach, such as `burrow.random(10).in(0, 10)`, is
  an error when the rules load. So is `serverTxnCount()` in `remap` or
  `send_response`.
- **`gt` has no upper end** on a count, so `burrow.txnCount().gt(5)` holds
  for any count past 5, however large. On `burrow.random(n)` or a session
  field it stops at the largest value, and one past it is an error.
- **Each read draws again.** `burrow.random(100)` in a condition and again
  in a value are two numbers. To put one draw in several values, keep it
  in a state with `roll.set(burrow.random(100))` and use `roll`, tested
  with `roll.lt(10)` and the like, as [Request state](#request-state) says.
- **send_request runs once the connection is chosen**, so it sees that
  connection's count. A GET or HEAD that burrow sends again on another
  connection, because a reused one closed before answering, runs
  `send_request` again, with its counters and draws.
- **Ids are for values.** Ranges of ids mean nothing, so testing
  `txnId()`, `sessionId()`, `processId()` or `uniqueId()` is an error.

### Files on disk

`burrow.fileReadable("path")` is a test on its own: true while burrow can
read the file, as header_rewrite's `%{ACCESS:path}`. It takes a server out
of rotation, or puts up a maintenance page, when an operator removes or
adds a file, with no reload:

```zig
pub fn remap(req: burrow.ClientRequest) void {
    // The load balancer's health check fails once the file is gone.
    if (req.path().eql("health") and !burrow.fileReadable("/var/run/burrow/in-rotation")) {
        req.respond(503, "out of rotation", "text/plain");
    }
    // Everyone else gets the page while the file is there.
    if (burrow.fileReadable("maintenance")) {
        req.respond(503, "down for maintenance", "text/plain");
    }
}
```

- **The path** is a string literal. A relative one is from the rules
  file's directory, as for `burrow.file`.
- **Checked once a second.** The file is looked at when the rules load,
  then at most once a second, with the last answer in between, so a busy
  burrow doesn't touch the disk on every request. A change shows within
  about a second.
- **Readable** means `access(path, R_OK)` succeeds for burrow's user: a
  missing file, or one burrow may not read, is not readable.
- **Any hook.** Each path is checked once however often the rules name it,
  and every request shares the answer. A rules file may check up to 64
  files. It is a test, not a value.

### Geolocation

`burrow.geoDb("path")` declares a MaxMind database at the top level, as
header_rewrite's `--geo-db-path` names one. Its reads place the client:

```zig
const burrow = @import("burrow");
const country = burrow.geoDb("GeoLite2-Country.mmdb");
const asn = burrow.geoDb("/var/db/GeoLite2-ASN.mmdb");

pub fn remap(req: burrow.ClientRequest) void {
    if (country.country().eql("KP")) {
        req.respond(451, "unavailable here", "text/plain");
    }
    req.setHeader("X-Client-Geo", .{ country.country(), "/", country.continent(), "/", asn.asn() });
}
```

| Function | Value |
|----|----|
| `country()` | The country's ISO 3166-1 code, such as `US`. |
| `continent()` | The continent's two-letter code, such as `NA`. |
| `asnName()` | The name of the autonomous system's organization. |
| `asn()` | The autonomous system's number: a number, with the tests of [Request ids, counts and random numbers](#request-ids-counts-and-random-numbers), such as `asn.asn().eql(15169)`. |
| `isAnon()` | A test on its own: the address is on an anonymous network (a VPN, a proxy, a hosting provider, Tor). |
| `isTor()` | A test on its own: the address is a Tor exit node. |

- **The address** is the one `req.clientIp()` gives, so after
  `setEffectiveAddress` it is that one (see [Client address](#client-address)).
  An IPv4 client is looked up as IPv4, in an IPv4 database or under
  `::/96` in an IPv6 one, as MaxMind lays them out.
- **Missing, not "unknown".** A field the database has no entry or value
  for is missing: empty in a value, and matching no test, so
  `!country.country().exists()` finds a client the database can't place.
  header_rewrite gives `(unknown)` and `-1`.
- **Either layout.** Each text field is read as MaxMind lays it out
  (`country.iso_code`, `continent.code`) and then as flat databases do
  (`country_code`, `continent`). The ASN fields are
  `autonomous_system_number` and `autonomous_system_organization` in both.
  GeoLite2 has the country and the ASN in separate databases, so a rules
  file may declare up to 8.
- **Anonymous addresses.** `isAnon()` and `isTor()` read
  `is_anonymous` and `is_tor_exit_node`, which MaxMind's Anonymous IP
  database has (the country and ASN databases have neither). They are
  tests, not values: `if (anon.isTor())`. A database leaves out a flag
  that is false, so an address it has no entry for, or a database without
  the flags, is neither: a rules file that names the wrong database blocks
  no one.
- **The path** is a string literal. A relative one is from the rules
  file's directory, as for `burrow.file`.
- **Opened when the rules load.** A database that won't open, or isn't a
  MaxMind DB (format 2), rejects the rules file, with its line. Each rules
  file maps its own read-only, so a reload reads a file replaced by
  renaming a new one over it; don't rewrite one in place while burrow
  runs. burrow reads the files itself, with no libmaxminddb.

### Regular expressions

`matches` takes a Perl-compatible regular expression, as header_rewrite
does, and is true when it matches anywhere in the value; anchor it with `^`
and `$` to match the whole value. The pattern is a string literal, so a
backslash is written twice: `"^v(\\d+)/"`. Each pattern is compiled when the
rules load, and a pattern that doesn't compile is an error there, with its
position.

To use what a pattern matched, name the match after the condition. Inside
the body, `m.group(n)` is group `n`, and `m.group(0)` the whole match.
It can be any part of a value:

``` zig
if (req.path().matches("^api/v1/(.*)$")) |m| {
    req.setPath(.{ "api/v2/", m.group(1) });
}
```

- Only a single `matches` test can capture: not one under `!`, nor one
  combined with `and` or `or`. The name is only valid in the body, not
  in an `else`.
- The groups are copied when the pattern matches, so they keep what the
  client sent even after the rules change the message, as `setPath` does
  above.
- A group that took no part in the match, such as an optional one, is
  empty.
- A capture that is never used is an error, as an unused capture is in Zig.

The value being matched usually comes from the client, so each match is
bounded, and one that reaches a bound fails the operation, as `on_error`
says, instead of reading as no match:

- **Length.** A value over 4 KiB is not matched. Even with the other bounds,
  two adjacent repeats such as `(\w+)(\w+)/` take time that grows with
  the square of the value's length: a few milliseconds at 4 KiB, half a
  second at 64 KiB. A test on a value that may be longer, such as a long
  query or `Cookie` header, fails for those requests; a literal test such
  as `contains` has no such limit.
- **Backtracking.** A pattern that nests repetition, such as `^(a+)+$`
  against a long run of `a` followed by `b`, or that has three or more
  adjacent repeats, such as `^(\w*?)(\w+)(\w+)$`, can reach PCRE2's
  match limit of 10,000 steps, after about 5 ms at most on a 4 KiB value.
  Ordinary patterns, such as `^/api/(\w+)/(.*)$`, stay far below it.
- **JIT.** Every pattern is compiled to machine code with PCRE2's JIT, so a
  pattern can't contain `(*NO_JIT)`, and rules files with patterns don't
  load with a PCRE2 built without JIT.
- **Bytes.** Patterns match bytes, not UTF-8 characters, and can't switch
  with `(*UTF)` or `(*UCP)`.

With `on_error = .fail_open`, a failed match skips the rest of the hook's
rules, so a client that sends a long value gets past any rule after the
test. Keep enforcing rules ahead of patterns, or use `.fail_closed`.

## Changing messages

These are methods of the message the hook can change:

| Operation | Effect |
|----|----|
| `msg.setHeader("Name", value)` | Sets the first `Name` field to `value` and removes the others, or adds the field if there is none. |
| `msg.addHeader("Name", value)` | Adds a `Name` field, keeping any already there. |
| `msg.rmHeader("Name")` | Removes every `Name` field. |
| `req.setCookie("name", value)` | Sets the cookie `name` in the request's `Cookie` header, adding it if there is none. See [Cookies](#cookies). |
| `req.addCookie("name", value)` | Adds the cookie `name` unless the request already has one. |
| `req.rmCookie("name")` | Removes every cookie named `name`. |
| `resp.setCookieAttribute("name", "SameSite", "Lax")` | Sets an attribute of the response's `Set-Cookie` field for `name`, or every one with `null`. Only in `read_response` and `send_response`. See [Cookies](#cookies). |
| `resp.setStatus(410)` | Sets the response status and its standard reason phrase. Only in `read_response` and `send_response`, and not to or from a status burrow frames itself (see below). |
| `resp.setReason(value)` | In `send_response`, sets the reason phrase after the status, as in `HTTP/1.1 503 Down For Maintenance`. An empty value leaves the standard one; a later `setStatus` puts it back. |
| `req.respond(403, body, "text/plain")` | In `remap`, answers the client with this status and body instead of asking a parent. See [Answering without the parent](#answering-without-the-parent). |
| `resp.setBody(body, "text/plain")` | In `send_response`, replaces the body of a response burrow made itself. See [Answering without the parent](#answering-without-the-parent). |
| `burrow.file("errors/403.html")` | As the body of `respond` or `setBody`, a file's contents, read when the rules load. See [Answering without the parent](#answering-without-the-parent). |
| `sresp.setBodyFrom(url)` | In `read_response`, answers with the body fetched from `url` in place of the parent's response. See [Answering without the parent](#answering-without-the-parent). |
| `req.setDscp(34)`, `resp.setDscp(34)` | Marks the packets of the response to the client with a DSCP. See [Marking packets](#marking-packets). |
| `req.setMark(0x100)`, `resp.setMark(0x100)` | Sets the client connection's socket mark (`SO_MARK`) for the response. See [Marking packets](#marking-packets). |
| `req.setCongestionControl("bbr")`, `resp.setCongestionControl("bbr")` | Sets the client connection's TCP congestion control algorithm. See [Marking packets](#marking-packets). |

A value is a string literal, an accessor, or a tuple of them, joined in order:

``` zig
req.setHeader("X-Route", "static");
resp.setHeader("Access-Control-Allow-Origin", req.header("Origin"));
sreq.setHeader("X-Original-Request", .{ req.method(), " /", req.path() });
```

A missing header contributes nothing to a value. Header names may contain
only token characters, and values may not contain CR, LF or NUL. Both are
checked when the rules load.


### Fields burrow writes itself

Rules can't set, add or remove the fields burrow writes for a message's
framing and its connections (RFC 9112 §6, RFC 9110 §7.6.1): `Content-Length`,
`Transfer-Encoding`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`,
`Trailer` and `Upgrade`. Nor can they change a request's `Via` and
`Max-Forwards`, by which burrow sees [loops](connections.md#loops) and ends
them, a response's `Content-Range`, or,
on the response to the client, `Age` and `Accept-Ranges`. A rules file
that names one of them is rejected when it loads.

Status changes keep a response's framing too: `setStatus` can't give a
status without a body (1xx, 204, 205, 304) or a 206, which is rejected when the
rules load, and can't change a response that has one of those statuses,
which fails the operation (see [When an operation fails](#when-an-operation-fails)).

`Host` is the parent's name in `send_request`, with its port when the
parent URL has one. Setting it there sends that `Host` instead; burrow
still connects to the parent.

## Changing the path and query

In `remap`, these change the path and query the parents are asked for:

| Operation | Effect |
|----|----|
| `req.setPath(value)` | Sets the path. A leading slash is optional: `"a/b"` and `"/a/b"` both give `/a/b`. |
| `req.setQuery(value)` | Sets the query, without the `?`. `""` removes it. |
| `req.setQueryParam("name", value)` | Sets the query parameter `name`. See [Query parameters](#query-parameters). |
| `req.rmQueryParam("name")` | Removes every query parameter named `name`, or named in a tuple of names. |
| `req.keepQueryParams(.{ "a", "b" })` | Removes every query parameter not named. |

Values are built as for headers, so a path can extend the current one:

```zig
req.setPath(.{ "v3/", req.path() });
```

- **What the rules see.** The URL in `remap` is the one the rule maps the
  request to at its first parent: that parent's URL followed by what comes
  after the rule's `from`. For `from = "http://www.example.com"` and a
  first parent `http://10.0.0.5:8080/base`, a request for `/a?x=1` is
  `http://10.0.0.5:8080/base/a?x=1`: `req.path()` is `base/a`.
- **Every parent.** The changed URL is asked of every parent, each with its
  own URL in place of the first's. When the new path is no longer under
  the first parent's path (`base/` above, a whole segment at a time), each
  parent is asked for the new path as it is, on its own host.
- **The query flags still apply.** With `.query_string = .{ .remap = false }`,
  the default, no query goes to a parent, even one the rules set; with
  `cache = false`, the default, the cache key has none. Set them to `true`
  for a rule whose rules change the query. With `remap` alone,
  [one query's answer is served for another](caching.md#the-cache-key).
- **The cache key** follows the changed URL, unless the rules set one
  ([Cache key](#cache-key)). Consistent-hash parent selection hashes the
  changed path and query.
- **Only in remap.** The other hooks run after the cache lookup.
- **Checked values.** A value can't contain spaces or control characters. A
  path can't contain `?` or `#`, nor start with `//`. A query can't
  contain `#`. A literal is checked when the rules load; a value built
  from the request is checked as it is built, and a bad one fails the
  operation as `on_error` says, so a client can't use a header to add a
  query through `setPath`.
- **Where a request goes** is the rule's parents in `remap.zon`: `setUrl`,
  `setHost`, `setScheme` and `setPort` are rejected when the rules load.
  To send some requests elsewhere, write another rule.

## Connections and the remap rule

These read the rule that matched the request and the parent it goes to.

| Function | Value | Hooks |
|----|----|----|
| `burrow.fromUrl(.part)` | A part of the rule's `from`: `.scheme`, `.host`, `.port`, `.path` or `.query`. `.port` is the scheme's default when the URL names none; `.path` has no leading slash, as `req.path()`. `.url` is the whole URL, written out from its parts: a port only when the URL names one, and a `/` after the host, so `http://a.test` reads `http://a.test/`. | `remap` |
| `burrow.toUrl(.part)` | The same part of the rule's first parent (its first `to`). | `remap` |
| `burrow.nextHopHost()` | The host of the parent this attempt sends to, as `remap.zon` names it. A retry to another parent reads that one. | `send_request` |
| `burrow.nextHopPort()` | That parent's port, the scheme's default when its URL names none. A number: values, `in` and `eql`. | `send_request` |
| `burrow.serverUrl(.part)` | A part of the URL this attempt sends to the parent: its URL with the request's path, and its query when the rule passes the query on (`query_string.remap`). The parts are `fromUrl`'s. Traffic Server sends an origin the path alone, so there `.host` is empty and `.url` is the path and query; burrow gives the parent's host and the whole URL. | `send_request` |
| `burrow.isInternal()` | A test, as `if (burrow.isInternal())`: whether burrow made the request itself. Rules run only on clients' requests (a `setBodyFrom` fetch runs none), so it never holds. | any |

```zig
const parent = burrow.state("parent");

pub fn send_request(sreq: burrow.ServerRequest) void {
    parent.set(.{ burrow.nextHopHost(), ":", burrow.nextHopPort() });
}

pub fn send_response(resp: burrow.ClientResponse) void {
    resp.setHeader("X-Parent", parent);
}
```

Using one in a hook the table leaves out is an error when the rules load.
burrow gives no other addresses; see
[What burrow leaves out](#what-burrow-leaves-out).

## Client address

In `remap`, `req.setEffectiveAddress(value)` gives the request a client
address of the rules' choosing, as Traffic Server's `set-effective-address`
does. `clientIp()` gives it from then on, in that hook and the request's
later ones, and the access log shows it as `effective`:

```zig
pub fn remap(req: burrow.ClientRequest) void {
    if (req.clientIp().inCidr("10.0.0.0/8")) { // our own load balancers
        req.setEffectiveAddress(req.header("X-Real-IP"));
    }
}
```

The value is an IPv4 or IPv6 address, without a port or prefix. A built
value that is empty or not an address, such as a client's malformed header,
changes nothing; a literal that isn't one is an error when the rules load.
The address is the request's own: the next request on the connection starts
from the connection's address again. A rule's `allow` list is checked
before any rules run, so it always sees the connection's address.

## Cache key

burrow stores a response under its key: the method and the URL at the
first parent (or the changed URL above), without the query unless
`.query_string = .{ .cache = true }`.
In `remap`, `req.setCacheKey(value)` gives a request another key, so that
requests whose URLs differ in ways the parent ignores share one stored
response:

```zig
if (req.path().startsWith("static/")) {
    // The parent ignores a static file's query.
    req.setCacheKey(.{ "http://static.example/", req.path() });
} else {
    // "?a=1&b=2" and "?b=2&a=1" are one object.
    req.setCacheKey(.{ "http://www.example.com/", req.path(), "?", req.sortedQuery() });
}
```

`burrow.cacheKey()` is the URL the cache lookup used: the one `setCacheKey`
set, or the mapped URL. It is available in `send_request`, `read_response`
and `send_response`, and can be part of a value but not tested; with no
lookup (a method other than GET or HEAD, or an answer from `remap`) it is
empty.

- **The first key stays.** A later `setCacheKey`, from the same file or the
  rule's own, changes nothing.
- **The key is only a key.** It doesn't change what the parent is asked
  for; use the path and query setters for that. It must be one line with
  no spaces, and is checked as a value is.
- **Changing keys** points requests at new objects; the ones stored under
  the old keys stay until they expire or are evicted.
- `HEAD` shares `GET`'s key, as without rules.

### Encoding parts of a key

A header, a cookie or a captured group can hold characters a key can't,
such as a space, which fail the operation: a 500 by default.
`.encoded()` percent-encodes one part of a value:

```zig
if (req.header("X-Client").exists()) {
    // "X-Client: app 2" gives "http://www.example.com/PATH,client=app%202".
    req.setCacheKey(.{ "http://www.example.com/", req.path().encoded(), ",client=", req.header("X-Client").encoded() });
}
```

- **What it follows.** `header(...)`, `cookie(...)`, `queryParam(...)`,
  `path()`, `query()`, `host()` and a capture's `group(n)`, with or
  without `.decoded()` where that applies. It comes last, and works in any
  value but not in a test.
- **What it encodes.** Control characters, space, DEL and
  `` " # % , < > [ \ ] ^ ` { | } ~ ``, as Traffic Server's `cachekey`
  plugin does. A `%` is encoded too, so `a%20b` becomes `a%2520b` and
  can't share a key with `a b`. `/`, `?`, `&` and bytes outside ASCII stay
  as they are. CR, LF and NUL still fail the operation.
- **Separators.** Between parts a client writes, put a character that
  `.encoded()` encodes, such as the `,` above, and encode the parts on both
  sides. With `/`, which stays, a client could move text from one part to
  the next and have its response stored under another request's key.
- **Size.** An encoded character takes three bytes, and the whole value is
  still limited to 8 KiB.

### A key's query

A key can leave out parameters that don't change the response, such as
tracking parameters, while the parent still gets them all. After
`req.query()` or `req.sortedQuery()`:

```zig
// "?id=1&utm_source=mail" and "?utm_campaign=x&id=1" are one object.
req.setCacheKey(.{ "http://www.example.com/", req.path(), "?", req.sortedQuery().withoutMatching("^utm_") });
// Only the parameters that pick the response.
req.setCacheKey(.{ "http://www.example.com/", req.path(), "?", req.query().only(.{ "id", "v" }) });
```

| Method | Keeps |
| --- | --- |
| `.without(names)` | every parameter not named |
| `.only(names)` | only the parameters named |
| `.withoutMatching("re")` | every parameter whose name the pattern doesn't match |
| `.onlyMatching("re")` | only the parameters whose names it matches |

- **Names** are one string or a tuple of them, compared as `rmQueryParam`
  compares them: once percent-decoded, with case. A pattern is matched
  against each name percent-decoded, as [Regular
  expressions](#regular-expressions) describes; a name that reaches a
  bound (over 4 KiB) fails the operation, as `on_error` says.
- **Kept parameters** keep their bytes and, after `query()`, their order;
  after `sortedQuery()` they are ordered as it orders them. With none left
  the value is empty.
- **At most 256 parameters** are tested against a pattern, each match
  having a cost a client could multiply. A query with more fails the
  operation, as one of more than 256 does with `sortedQuery()`.
- **Values only.** These don't change the query the parent is asked for
  (`rmQueryParam` and `keepQueryParams` do), and can't be tested.
- **burrow only**: Traffic Server's language has no such methods; its
  `cachekey` plugin has `--exclude-params` and the like.

## Parent key

With `.parent_selection = .consistent_hash` or `.rendezvous`, burrow
picks a request's parent by hashing its decoded path (and its query, if
passed on). In
`remap`, `req.setParentKey(value)` gives it another key to hash, so that
requests for different URLs go to the same parent:

```zig
// Every segment of one video from the parent that has the others.
if (req.path().matches("^video/([^/]+)/")) |m| {
    req.setParentKey(.{ "video/", m.group(1) });
}
```

- **The first key stays,** as a cache key's does.
- **Hashed as it is:** not decoded, and no query added.
- **Retries** go to the key's next parent (each of a rule's
  [groups](connections.md#groups-of-parents) picks by the same key), and a background revalidation
  uses the key too.
- **Only when parents are hashed.** Under `.round_robin` it changes
  nothing.
- **The key only picks.** The parent is asked for the request's path and
  query, and the cache key is unchanged.
- It must be one line with no spaces, and is checked as a value is.
- **burrow only**: in Traffic Server, the `cachekey` plugin's
  `--key-type=parent_selection_url` does this. Plugins can't set it yet.

## Redirects

`msg.redirect(status, target)` answers with a redirect. The target is
built like any value:

```zig
req.redirect(308, .{ "https://www.example.com/", req.path(), req.querySuffix() });
```

`req.querySuffix()` keeps the client's query, as header_rewrite's `[QSA]`
does: a request for `/a?id=7` goes to `https://www.example.com/a?id=7`,
and one for `/a` to `https://www.example.com/a` with no `?`. When the
target built so far has a `?` already, it joins with `&` instead.

- **In remap,** burrow answers the client with the status (301, 302, 307
  or 308), a `Location` of the target (RFC 9110 §10.2.2), and a short
  text body, without a cache lookup or a parent. The rest of the `remap`
  rules don't run, but `send_response` runs on the answer.
- **In read_response and send_response,** it sets the status (301, 302,
  303, 307 or 308) and the `Location` field, as `setStatus` and
  `setHeader` would. The body stays the parent's. In `read_response` the
  redirect is stored like any response from the parent.
- **Targets that lead elsewhere** fail the operation as `on_error` says,
  in every hook. A target built as `.{ "/", req.queryParam("next") }`
  would otherwise send browsers to another site for a `next` of
  `/evil.com` or `\evil.com`. A target fails when it is empty, starts
  with `//`, has a scheme other than `http` or `https`, has a scheme not
  followed by `://` and a host, has a user before the host, or contains
  spaces, control characters or a backslash. `setHeader("Location", ...)`
  has none of these checks; use `redirect`.
- **The public host.** Write it out. `req.host()` is the first parent's
  host, and the `Host` header is whatever the client sent: a redirect built
  from it is an open redirect.

## Answering without the parent

`req.respond(status, body, content_type)` in `remap` answers the client
with `status` and `body`, with no cache lookup and no parent. The body is
built like any value; the content type is a string literal:

```zig
pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().eql("health")) {
        req.respond(200, "ok\n", "text/plain");
    } else if (req.path().startsWith("internal/")) {
        req.respond(403, "{\"error\": \"forbidden\"}\n", "application/json");
    }
}
```

- **The rest of the `remap` rules don't run,** as after a redirect, but
  `send_response` still runs on the answer.
- **The status** is 200-599, except 204, 205 and 304, which have no body
  (RFC 9110 §15.3.6 for 205), and the redirects, which are `redirect`'s.
- **The content type** must be written out. Taken from the request, it
  would let a client choose how its own text is shown.
- **Client text in the body,** such as the path, is shown as the content
  type says: in `text/html` it is a cross-site scripting hole. Use
  `text/plain`, or a literal body.
- **A body built from the request can fail,** for example when a client
  sends a path long enough to make it over 8 KiB. With `.fail_open` the
  `respond` is then skipped with the rest of the hook and the request goes
  on to the cache and the parent, so a `respond` that refuses access needs
  a literal body or `.fail_closed`.
- **HEAD** gets the same status and fields, without the body.

`resp.setBody(body, content_type)` in `send_response` replaces the body of
a response burrow made itself: a `respond`, a redirect, or one of its own
errors, such as the 502 when no parent could be reached, or a 416. A
response from a parent or a cache keeps its body, so the operation does
nothing there. An empty body removes the body and its `Content-Type`.

The body of `respond` or `setBody` can be a file, `burrow.file(path)`:

```zig
req.respond(403, burrow.file("errors/403.html"), "text/html");
```

- **The file is read when the rules load,** so a change to it takes a
  reload, and a request never reads it. A relative path is relative to the
  rules file's directory.
- **The rules don't load** if the file can't be read, or is larger than
  `max_object_bytes`.
- **It is the whole body:** it can't be joined with other values, and the
  8 KiB limit on a built body doesn't apply to it.

`sresp.setBodyFrom(url)` in `read_response` answers the client with the
body of another URL in place of the parent's response, for example a
custom error page kept on another server:

```zig
pub fn read_response(sresp: burrow.ServerResponse, req: burrow.ClientRequest) void {
    if (sresp.status().eql(404)) {
        sresp.setBodyFrom(.{ "http://errors.example/", req.host(), "/404.html" });
    }
}
```

- **The fetch** happens once the hook's rules finish, so the rules after
  it still run, and a later `setBodyFrom` replaces an earlier one.
- **The URL** is an absolute `http` or `https` URL that a remap rule
  matches. burrow fetches it with a `GET` from a parent of that rule,
  without the cache, the rule's rules files or its
  `concurrent_rule_requests` limit, so a page under the same rules can't
  fetch itself again. A built value that isn't such a URL fails the
  operation as `on_error` says.
- **The answer** keeps the response's status if it is 400 or more; any
  other becomes 500, since the body now stands for an error. Its
  `Content-Type` is the fetched response's, or the optional second
  argument, `sresp.setBodyFrom(url, "text/html")`, a string literal. It
  is not stored, and unlike in ATS, `setBody` in `send_response` does not
  replace its body.
- **Size:** burrow reads no more of the page than `max_object_bytes`,
  the most it holds of a response in memory.
- **When the fetch fails,** times out, answers other than 200 with a
  body, or is too large, the parent's response goes to the client
  unchanged.

## Marking packets

`setDscp(n)` marks the packets of the response to the client with the
DSCP `n` (RFC 2474), for routers that queue by class. It is set on the
client connection: the upper six bits of IPv4's TOS byte, or of IPv6's
Traffic Class (ECN's two bits stay 0).

```zig
pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("live/")) {
        req.setDscp(46); // EF: expedited forwarding
    }
}

pub fn send_response(resp: burrow.ClientResponse) void {
    if (resp.status().in(500, 599)) {
        resp.setDscp(0); // errors go best effort
    }
}
```

- **The rule's `dscp` is the default.** A rule in `remap.zon` can set
  `dscp` (default 0); every response of that rule starts with it, and
  `setDscp` changes it for one request. The last one set before the
  response goes out wins, unlike the cache key, where the first stays.
- **In `remap` and `send_response` only,** on the client request and the
  client response. `send_request` and `read_response` can serve several
  clients sharing one fetch, so they can't mark one client's connection.
- **The value** is a plain decimal 0-63, checked when the rules load.
  Common ones: 0 best effort, 8 CS1 (bulk), 10 AF11, 18 AF21, 26 AF31,
  34 AF41 (video), 46 EF.
- **Before an answer.** `respond` and redirects end the `remap` rules, so
  a `setDscp` after one in the same hook doesn't run. Put it first.
- **Each request starts again.** A connection kept open between requests
  takes each response's own mark: its rule's, or 0 for a request no rule
  matches and for the stats endpoint.
- **A failure doesn't fail the request.** If the system refuses the mark,
  burrow logs it once and responses go out unmarked.

`setMark(n)` sets the Linux socket mark (`SO_MARK`) of the client
connection to `n` while the response goes out. The mark never leaves the
host: routing rules (`ip rule add fwmark`) and netfilter match it, for
example to send some clients' responses out another interface.

```zig
pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("bulk/")) {
        req.setMark(0x100);
    }
}
```

It works as `setDscp` does: in the same hooks, from the rule's `mark`
(default 0) in `remap.zon`, starting again with each request, and before
an answer. It differs in two ways:

- **It needs a privilege.** Linux lets only a process with
  `CAP_NET_ADMIN` set a mark. Without it, burrow logs that once and the
  connections stay unmarked.
- **The value** is 0-4294967295, in decimal or in hex with `0x`, checked
  when the rules load.

`setCongestionControl(name)` sets the TCP congestion control algorithm of
the client connection, for example to send large objects with BBR:

```zig
pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("video/")) {
        req.setCongestionControl("bbr");
    }
}
```

- **In `remap` and `send_response` only,** as `setDscp` is, and before an
  answer.
- **It stays with the connection.** Unlike a mark, it has no default in
  `remap.zon` and doesn't start again with each request: later requests on
  a kept-alive connection keep it until a rule sets another.
- **The name** is a string literal of lowercase letters, digits, `_` and
  `-`, at most 15, checked when the rules load. Which algorithms there are
  depends on the kernel: `/proc/sys/net/ipv4/tcp_available_congestion_control`
  lists them, and a process without `CAP_NET_ADMIN` may only set those in
  `tcp_allowed_congestion_control`.
- **A name the kernel refuses fails the operation,** as `on_error` says
  (see [When an operation fails](#when-an-operation-fails)), so with the
  default `.fail_closed` the client gets a 500. Unlike a mark, the rules
  asked for something the system can't give.

## Counters

A counter counts what rules do. Declare it at the top of the file, then
call `increment()` in any hook:

```zig
const burrow = @import("burrow");
const denied = burrow.counter("rules.denied");

pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("internal/")) {
        denied.increment();
        req.respond(403, "forbidden\n", "text/plain");
    }
}
```

The [stats endpoint](stats.md) lists every counter under
`counters`, by name:

```json
"counters": [ { "name": "rules.denied", "value": 7 } ]
```

- **It starts at 0** when burrow starts, and isn't saved across restarts. A
  reload keeps its value.
- **Names** are letters, digits and `._-`, at most 255 of them. A name used
  in several rules files is one counter.
- **Order.** `respond` and redirects end the `remap` rules, so an
  `increment()` after one in the same hook doesn't run. Put it first.

## Request state

A state is a value a request carries from hook to hook. It is never part of
a message: nothing strips it, a client can't set it, and it reaches no
parent, client or cache. Declare it at the top of the file, then set it,
test it, and use it in values:

```zig
const burrow = @import("burrow");
const tier = burrow.state("tier");

pub fn remap(req: burrow.ClientRequest) void {
    tier.set("gold");
    if (req.path().startsWith("free/")) {
        tier.set(.{ "free-", req.header("X-Plan") });
    }
}

pub fn send_response(resp: burrow.ClientResponse) void {
    if (tier.startsWith("free")) {
        resp.setHeader("Cache-Control", "no-store");
    }
    resp.setHeader("X-Tier", tier);
}
```

| Operation | What it does |
| --- | --- |
| `tier.set(value)` | Sets the state to a value, built as a header's is. |
| `tier.clear()` | Unsets it. |
| `paid.set(true)`, `paid.set(false)`, `paid.isSet()` | The state as a flag, as Traffic Server's header_rewrite `STATE-FLAG`: `set(true)` sets it to `1`, `set(false)` unsets it as `clear()` does, and `isSet()` tests that it is set to anything, as `exists()` does. |
| `tier.exists()`, `tier.eql("gold")`, `tier.matches(...)`, ... | Tests it, as a header's value; one not set doesn't exist and matches nothing. |
| `level.eql(2)`, `level.lt(n)`, `level.gt(n)`, `level.in(lo, hi)` | Tests it as a number, as Traffic Server's header_rewrite `STATE-INT8` and `STATE-INT16`: one not set is 0, so `level.lt(1)` holds, and one that isn't plain decimal digits, such as `"-1"` or `"2a"`, is no number and passes none of them. `eql` with a number compares numbers, so `"02"` is 2; with a string, as `eql("2")`, it compares text. |
| `tier` in a value, as in `setHeader("X-Tier", tier)` | Its value, or nothing when it isn't set. |

- **It lasts one request.** Every request starts with no states set, and a
  state set in a hook can be read in the hooks after it.
- **Set what `send_response` needs in `remap`.** `send_request` and
  `read_response` run only when this request asks a parent: not on a cache
  hit, and not for a request served from another's fetch. A state set only
  there is unset in `send_response` then. A request that falls behind a
  shared body and asks the parent for the rest with Range runs
  `send_request` again, with its own states.
- **Names** are letters, digits and `._-`, at most 64 of them, and at most 64
  states per file. The name, not the constant, is what the state is: the
  top-level rules file and a rule's own share a state they both declare as
  `burrow.state("tier")`. Two declarations of one name in a file are an
  error.
- **Size.** A value is at most 8 KiB, like any value rules build.

## Session fields

A session field is a small number every request on one client connection
shares, as Traffic Server's header_rewrite `SESSION-FLAG`, `SESSION-INT8`
and `SESSION-INT16` are: set in one request, a later request on the same
kept-alive connection sees it. A connection has 16 flags, four 8-bit
numbers and one 16-bit number. Declare the ones the rules use at the top
of the file:

```zig
const burrow = @import("burrow");
const logged_in = burrow.sessionFlag(0);
const user = burrow.sessionInt16();

pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().eql("login") and req.header("X-User-Id").exists()) {
        logged_in.set(true);
        user.set(req.header("X-User-Id"));
    } else if (!logged_in.isSet() and req.path().startsWith("account/")) {
        req.respond(403, "log in first\n", "text/plain");
    }
}

pub fn send_response(resp: burrow.ClientResponse) void {
    if (logged_in.isSet()) {
        resp.setHeader("X-User-Id", user);
    }
}
```

| Declaration and operation | What it does |
| --- | --- |
| `burrow.sessionFlag(n)`, `n` 0-15 | A flag, 0 or 1. `f.set(true)` and `f.set(false)` set it, and `f.isSet()` tests it. |
| `burrow.sessionInt8(n)`, `n` 0-3 | A number, 0-255. |
| `burrow.sessionInt16()` | A number, 0-65535. |
| `f.set(value)` on a number | Sets it to a number literal, checked when the rules load, or to a value built as a header's is, which must be a plain decimal number in the field's range when it is built, or the operation fails. |
| `f.eql(n)`, `f.in(lo, hi)`, `f.lt(n)`, `f.gt(n)` | Tests it, as `burrow.txnCount()`: equal to `n`, from `lo` to `hi`, less than `n`, greater than `n`. |
| `f` in a value, as in `setHeader("X-User-Id", user)` | Its value, in decimal. |

- **It lasts the connection.** A new connection's fields are all 0, and
  burrow keeps them, in any hook, until the connection closes.
- **`send_request` and `read_response`** see and set the fields of the
  connection of the request that asks the parent, as they do its states.
- **Fields are numbered, not named.** The top-level rules file and a rule's
  own mean the same field by the same number, whatever each calls it.

## Calling plugins

A rules file can run a plugin ([plugins.md](plugins.md)) where it
chooses, in `remap`: declare it with `burrow.plugin(file, .{config})`,
and call `run()` on it.

```zig
const auth = burrow.plugin("auth.so", .{"keys=/etc/burrow/keys"});
const user = burrow.state("user");

pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("private/")) {
        auth.run();
    }
    req.setHeader("X-User", user);
}
```

- **The file** is a file name in `plugin_dir`, as in remap.zon; the one
  argument, if there is one, is the instance's config string.
- **Each declaration is an instance**, made when the rules file loads,
  and reloaded with it. A plugin that does not load, or refuses its
  config, or has no `remap` hook, rejects the file.
- **`run()` runs the plugin's `remap` hook**, on this request, then the
  rules go on. Its other hooks run only where remap.zon lists it.
- **What it sets, the rules see:** its changes to the client request,
  the cache key, and the request's states (`burrow.state`).
- **An answer ends the hook**, as a redirect does: if the plugin answers,
  nothing after `run()` runs.
- **A failure is an op that fails** ([When an operation
  fails](#when-an-operation-fails)): under `.fail_closed`, a 500.

## Transaction controls

`burrow.setHttpCntl(control, on)` sets one of a request's switches, as
Traffic Server's `set-http-cntl` does; `on` is `true` or `false`. burrow
has three:

```zig
pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("healthz")) {
        burrow.setHttpCntl(.logging, false); // keep probes out of the log
    }
}

pub fn read_response(resp: burrow.ServerResponse) void {
    if (resp.header("X-Debug").exists()) {
        burrow.setHttpCntl(.server_no_store, true);
    }
}
```

| Control | Hooks | When `true` |
|---|---|---|
| `.logging` | any | The request has an access log line; `false` leaves it out. On by default. |
| `.txn_debug` | any | As `setDebug()` (see [Debugging a request](#debugging-a-request)); `false` turns it off again. |
| `.server_no_store` | `remap`, `send_request`, `read_response` | The parent's response is treated as one marked `Cache-Control: no-store`: it isn't stored, and if it answers a revalidation, the stored copy is dropped. Traffic Server leaves that copy. |

`burrow.httpCntl(control)` tests whether one is on, as in
`if (!burrow.httpCntl(.logging))`, in any hook: it reads what the rules
set so far, or the default.

A control used in a hook after the one where it still matters is an error
when the rules load. So are the language's others, which burrow has no
use for (see [What burrow leaves out](#what-burrow-leaves-out)).

## Parent timeouts

`burrow.setOriginTimeout(timeout, ms)` sets one of the request's timeouts
toward its parents, in milliseconds, as Traffic Server's `set-timeout-out`
does. `ms` is a plain decimal from 1 to 2147483647. It is only available in
`remap`: burrow starts a parent's timers as it connects, before
`send_request` runs.

```zig
pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().startsWith("reports/")) {
        burrow.setOriginTimeout(.active, 120000); // slow reports get two minutes
    }
    burrow.setOriginTimeout(.connect, 2000);
}
```

| Timeout | In place of | Limits |
|---|---|---|
| `.active` | remap.zon's `timeout_ms` | Each parent request, as `timeout_ms` does (see [timeouts](connections.md#timeouts)). |
| `.inactive` | `timeout_ms` and `header_timeout_ms`, for the waits | The wait for the response head, and each wait for more of its body. A body read whole still has all of `.active` (or `timeout_ms`), not more. |
| `.connect` | `parent_request_timeout_ms` | Connecting, TLS handshake included. |

When every parent runs out of time, the client gets a 504.

## Debugging a request

`burrow.setDebug()` flags the request: burrow then writes its access log
line to stderr as well, with `debug=true`, whether or not `access_log` is
set. It is the language's `set-debug` from Traffic Server, where the flag
turns on core's debug messages for the transaction; burrow has no such
messages, so the line is what it logs. On stderr there are at most 10 such
lines in 10 s ([`log_burst`](operations.md#burrows-own-messages)); the access
log has them all.

```zig
pub fn remap(req: burrow.ClientRequest) void {
    if (req.header("X-Debug-Token").eql("open-sesame")) {
        burrow.setDebug();
    }
}
```

- **Any hook.** In `send_request` and `read_response`, a fetch shared by
  several clients flags the request that made it.
- **Never a failure.** A rules file that runs under Traffic Server runs
  here too.
- **Mind who can turn it on.** Each flagged request writes a line to
  stderr, so key it on something a client can't guess, or on its address.

## When an operation fails

Operations can fail while rules run, for example when a built value is
longer than 8 KiB, or a value copied from a message contains CR, LF or
NUL. `on_error` says what happens then:

`.fail_closed` (the default)
: The client gets a 500. When `send_request` or `read_response` failed,
  nothing from the parent is used; when `send_response` failed, the 500
  goes out without running `send_response` again.

`.fail_open`
: The rest of that file's rules for the hook are skipped, and the request
  continues.

A client controls much of what rules build values from, such as the path
and its own headers, so it can make an operation fail on purpose, for
example by sending a path longer than 8 KiB. With `.fail_open` that
skips every later rule in the hook, including a `setHeader` that replaces
a header the client sent, or an `rmHeader`. Use `.fail_open` only for
rules that are safe to skip.

Every failure is logged, with the rules file, line and column of the
operation that failed:

    burrow: rules rules/edge.zig:12:9: ScratchOverflow

## Errors when loading

Every error in a rules file is found when it loads, with its position, for
example:

    burrow: rules file rules/edge.zig:12:9: send_response cannot change the client request

At startup, a rules file with an error stops burrow. On a reload (SIGHUP),
the new configuration is rejected, and the running one keeps serving
requests:

    burrow: reload failed, keeping the running config: rules file rules/edge.zig:3:5: burrow writes Content-Length itself, so rules cannot change it

## What burrow leaves out

The language has these, for Traffic Server; a rules file that uses one is
rejected when it loads:

- **Changing settings** (`burrow.setConfig(...)`).
- **`setReason` in `read_response`**: burrow sends the standard reason
  for a parent's status, so only `send_response` can change it.
- **The transaction controls `.req_cacheable`, `.resp_cacheable`,
  `.intercept_retry` and `.skip_remap`**: burrow caches only GET and HEAD,
  has no plugins that intercept a request, and remaps every request.
- **`setPluginCntl`'s other sources**: burrow reads no PROXY protocol
  header, and has no plugin hook that verifies an address, so only
  `.inbound_ip_source, .peer` loads; it changes nothing. A rules file
  gives a request another address with `setEffectiveAddress` (see
  [Client address](#client-address)). `.timezone` is refused too: times are always UTC.
- **`setOriginTimeout(.dns, ...)`**: burrow looks a parent's name up as
  it connects, so `.connect` covers it. No timeout can be set in
  `send_request`.
- **Next-hop strategies** (`setNextHopStrategy`): a rule's parents are in
  `remap.zon`.
- **Changing where a request goes** (`setUrl`, `setHost`, `setScheme`,
  `setPort`): only the path and query can change.
- **A plugin with more than one argument**: a burrow plugin takes one
  config string, so `overview.zig`'s two-argument `cachekey.so` is
  refused.
- **`read_request`**: use `remap`.
- **Addresses other than the client's**: `req.localIp()`,
  `req.localPort()`, `burrow.serverIp()` and `burrow.outboundIp()`.
  burrow doesn't give rules its own address or those of its connections
  to parents; `burrow.toUrl` and `burrow.nextHopHost` name the parent.
- **`req.protocolStack()`**: burrow doesn't give rules the client's
  protocols.
- **`burrow.nextHopStrategy()`**: burrow has no next-hop strategies.
- **`burrow.nextHopHost()`, `burrow.nextHopPort()` and
  `burrow.serverUrl()` past `send_request`**: burrow knows the parent
  only while it sends to it.
- **burrow's own certificate** (`req.localCert()`): burrow doesn't give
  it to rules. The client's is there (`req.clientCert()`, see
  [Client certificates](#client-certificates)).

## Examples

`src/rules/examples` has the language's examples. burrow runs all of them
but `overview.zig` (a plugin with two arguments), `settings.zig`
(`setConfig`) and `urls.zig` (`setUrl`); a test checks which.
