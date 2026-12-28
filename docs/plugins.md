# Plugins

A plugin runs in a remap rule's hooks, as a rules file does
([rules.md](rules.md)), but is Zig compiled to a shared library: for what
the rules language cannot express, such as parsing a token, or keeping
state across requests.

## Configuring

burrow.zon names the one directory plugins load from:

```zig
.plugin_dir = "/usr/lib/burrow/plugins",
```

It is taken up only at a restart. remap.zon, which a reload and the
management port can change, names files in that directory, never paths,
so a change to the rules cannot load code from anywhere else. With no
`plugin_dir` (the default), a remap.zon that lists a plugin is refused.

remap.zon lists plugins at the top level, for every rule, and in a rule,
for that rule. Each entry is a file and a config string, which the plugin
reads as it likes:

```zig
.{
    .rules_file = "rules/edge.zig",
    .plugins = .{.{ .file = "auth.so", .config = "keys=/etc/burrow/keys" }},
    .rules = .{
        .{
            .name = "www",
            .from = "http://www.example.com",
            .rules_file = "rules/www.zig",
            .plugins = .{.{ .file = "stamp.so", .config = "www" }},
            .to = .{.{ .url = "http://10.0.0.5" }},
        },
    },
}
```

A hook runs, in order: the top-level rules file, the top-level plugins,
the rule's rules file, the rule's plugins. An answer (a redirect or a
response burrow gives itself) ends the hook there.

A rules file can also run a plugin itself, in `remap`, where its rules
choose: `burrow.plugin("auth.so", .{"config"})` and `run()` (see
[rules.md](rules.md#calling-plugins)). That runs the plugin's `remap`
hook only.

Each place a plugin is listed gets its own instance, made from its config
string when the config loads. A config whose plugin does not load, or
refuses its config, is refused as a whole: burrow does not start, or a
reload keeps the running config. burrow may also make an instance only to
check a config (a change over the management port that is then refused),
so making one should have no effect outside it.

## Reloading

Each config generation loads its own copy of each library, from a memfd.
On a reload, the new generation loads the library as the file is now, so a
rebuilt library takes effect, and new requests go to it. Requests already
running keep the generation they started with, its plugin instances, and
its copy of the library. When the last of them ends, burrow calls each old
instance's `deinit`, then unloads the old copy.

So when `deinit` returns, nothing of the plugin may be left running: stop
any thread it started, and release anything it registered elsewhere. Code
that runs after its library is unloaded crashes burrow. (A library the
system loader will not unload, one with thread-local destructors for
instance, stays loaded, and burrow says so.)

## Writing one

A plugin imports `burrow_plugin`: src/plugin_sdk.zig, with
src/plugin_abi.zig beside it. It imports only std, so a plugin's build can
make the module from those files where it has burrow's source. The plugin
exports a type with `exportPlugin`:

```zig
const std = @import("std");
const bp = @import("burrow_plugin");

const Auth = struct {
    token: []const u8,

    const gpa = std.heap.c_allocator;

    /// One instance per place remap.zon lists the plugin.
    pub fn init(config: []const u8) !*Auth {
        const a = try gpa.create(Auth);
        a.* = .{ .token = try gpa.dupe(u8, config) };
        return a;
    }

    pub fn deinit(a: *Auth) void {
        gpa.free(a.token);
        gpa.destroy(a);
    }

    pub fn remap(a: *Auth, txn: bp.Txn) !void {
        const got = txn.header(.client_request, "Authorization") orelse "";
        if (!std.mem.eql(u8, got, a.token)) try txn.respond(401, "", "text/plain");
    }
};

comptime {
    bp.exportPlugin(Auth, "auth");
}
```

Build it as a dynamic library, linked with libc:

```zig
const lib = b.addLibrary(.{
    .name = "auth",
    .linkage = .dynamic,
    .root_module = b.createModule(.{
        .root_source_file = b.path("auth.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "burrow_plugin", .module = b.createModule(.{
            .root_source_file = b.path("burrow/src/plugin_sdk.zig"),
        }) }},
        .link_libc = true,
    }),
});
```

examples/plugins/stamp.zig is a whole one; `zig build plugins` builds it
into zig-out/lib/libstamp.so.

Between burrow and a plugin there are only extern structs and C calls
(src/plugin_abi.zig), so a plugin need not be built by the same Zig, nor
in the same build mode, as burrow.

## Hooks

A hook is a method of the plugin's type, `fn (self: *T, txn: bp.Txn) !void`:

| Method | When | Messages |
| --- | --- | --- |
| `remap` | before the cache lookup | the client request |
| `sendRequest` | on each request to a parent | and that request |
| `readResponse` | on the parent's response head, before it is stored | and that response |
| `sendResponse` | on every response to a client | and that response |
| `transformBody` | for a response `readResponse` chose: its body (see [Changing bodies](#changing-bodies)) | |

burrow runs no `read_request` hook (it would come before remap picks the
rule). A hook that returns an error is logged, and the client gets a 500.

Hooks run on whichever thread serves the request, many at once: an
instance's state must be safe to share. A hook must not block; it has no
way to wait on the network, but for `transformBody`'s reads of the body.

## What a hook can do

`bp.Txn` has, much as a rules file does:

- `header`, `headerNth`, `headers` (the fields in order) of any message
  the hook has (`.client_request`, `.server_request`, `.server_response`,
  `.client_response`).
- `setHeader` (replacing every value), `addHeader`, `removeHeader` on the
  message the hook is for: the client request in `remap`, the parent
  request in `sendRequest`, and so on; a change to another would reach no
  one. A name must be a token, and a value must not hold CR, LF or another
  control but tab (RFC 9110 §5). The fields burrow writes itself, as in
  rules files, are refused: Content-Length, Transfer-Encoding,
  Connection, Keep-Alive, Proxy-Connection, TE, Trailer and Upgrade; Via and
  Max-Forwards on a request;
  Content-Range on a response; Accept-Ranges and Age on the client
  response.
- `status` of a response; `setStatus` on the one the hook is for, not to
  a status without a body (1xx, 204, 205, 304) nor 206.
- `method`; `url` (scheme, host, port, path, query) of the client
  request, and in `remap`, `setUrl` for its path and query. The path is
  without its leading slash, as in rules files.
- `clientAddr`, `cacheStatus`, `id` (the request's id, as in the access
  log).
- `tlsFingerprint("ja3")` and `("ja4")`: the client's, null without one
  (burrow.zon's `tls_fingerprints`).
- In `remap` only: `setCacheKey`, `redirect`, `respond`.
- `state`, `setState`: the request's states, which its rules files share
  (`burrow.state`).
- `bp.log(level, fmt, args)`: a line on burrow's stderr, which takes 10
  from plugins in 10 s ([`log_burst`](operations.md#burrows-own-messages)).

A call burrow refuses is `error.HostFailure`. Strings burrow gives a
hook live until the request ends. Strings a hook
gives burrow are copied, so a hook may pass its own buffers.

## Changing bodies

A plugin can make a response's body in place of the parent's: every "a"
doubled, a page rewritten, a format converted. It chooses to in
`readResponse`, for that one response, and its `transformBody` makes the
body:

```zig
pub fn readResponse(self: *T, txn: bp.Txn) !void {
    const ct = txn.header(.server_response, "Content-Type") orelse return;
    if (std.mem.startsWith(u8, ct, "text/html")) _ = txn.transformBody();
}

pub fn transformBody(self: *T, body: *bp.Body) !void {
    while (true) {
        const chunk = body.in.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => break,
            else => |e| return e,
        };
        try rewrite(chunk, &body.out);
        body.in.toss(chunk.len);
    }
}
```

`body.in` is the parent's body, as it arrives; `body.out` is the new one.
Reading waits for the parent, on the request's own thread or fiber, as
any of its reads do. A transform that needs the whole body reads it with
`body.readAll(gpa, limit)`. `body.header(name)` and `body.status()` give
the response as `readResponse` left it.

`txn.transformBody()` is false, and the body is left alone, when burrow
cannot change this response's body:

- It is not a 200 with a body (a 304, a redirect, an error, a HEAD
  answered without one).
- It is marked `Cache-Control: no-transform` (RFC 9111 §5.2.2.6).
- It has a Content-Encoding. Where a rule has a plugin that can change
  bodies, burrow asks its parents for `Accept-Encoding: identity`, so this
  is the parent's own choice. It also stores and matches responses as for
  `identity`, so a parent's `Vary: Accept-Encoding` does not keep one
  changed body per client encoding.
- It answers a Range request sent on as it came (`range_miss = .forward`).
  Where a rule has such a plugin, burrow fetches a missed Range request
  whole instead, so ranges are of the changed body.
- Another plugin already chose to change it: one per response.

burrow can still leave the body alone after `transformBody()` was true,
if a later step changes the response so that one of these holds.

A rule that has both such a plugin and `compress`
([compress.md](compress.md)) compresses nothing: its requests are for
`identity`.

What burrow then does with the changed body:

- **Its fields** lose what describes the parent's bytes: Content-Length,
  and digests (Content-MD5, Digest, Content-Digest, Repr-Digest). A strong
  ETag becomes weak (RFC 9110 §8.8.1): it no longer names these bytes.
- **Up to `max_object_bytes`**, it is kept whole, then stored and served
  as a parent's response is, with its new length; ranges are of it.
  Requests collapsed onto the fetch wait for it, and get it too.
- **Past `max_object_bytes`**, or `response_body_memory_bytes` for all
  together ([caching.md](caching.md#memory-for-responses-being-sent)), it goes to this client as it is made,
  chunked, and is not stored; collapsed requests fetch their own.
- **Revalidating** a stored changed body sends its weak ETag; the
  parent's 304 to it freshens the stored response, which stays as
  changed. burrow keeps the parent's strong ETag beside it for that, and
  never sends it.
- **If it fails** (the plugin returns an error, the parent fails), a
  body not yet sent gives the client a 502 (a 504 if the parent timed
  out) and nothing is stored; one being sent is cut off, the connection
  closed, so the client cannot take it as whole.

What a body depends on, the cache must too. A transform that depends on
the request (who asks, what they accept) adds a `Vary` naming those fields,
as examples/plugins/stamp.zig does for `X-Transform`. A stored body keeps
the change it was stored with: after a plugin or its config changes,
stored bodies are as before until they are fetched again.

A request's own `Cache-Control: no-transform` (RFC 9111 §5.2.1.6, which
asks rather than requires) is not honoured: every client gets the one
stored body. A response's is.

Listing a plugin that can change bodies changes how burrow fetches for
the rule even where the plugin leaves a body alone (`identity`, Range
requests fetched whole): list it only on the rules that need it.

## What a plugin is trusted with

A plugin runs in burrow's process, with all of its memory: a plugin that
crashes takes burrow down, and one that misbehaves can do anything burrow
can. Load only plugins you would build into burrow.
