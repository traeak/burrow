//! The interface between burrow and a plugin, version 1: extern structs
//! and the C calling convention only, so a plugin built by another Zig
//! version, or in another build mode, still fits. See `plugin_sdk.zig`.

const abi = @This();

pub const version: u32 = 1;
/// The symbol a plugin exports: `fn () callconv(.c) *const Plugin`.
pub const symbol = "burrow_plugin_v1";

pub const Str = extern struct {
    ptr: [*]const u8 = "".ptr,
    len: usize = 0,

    pub fn of(s: []const u8) Str {
        return .{ .ptr = s.ptr, .len = s.len };
    }

    pub fn slice(s: Str) []const u8 {
        return s.ptr[0..s.len];
    }
};

/// The hooks, as burrow rules have them. burrow runs no read_request
/// hook (it comes before remap); a plugin that asks for it is refused.
pub const Hook = enum(u32) {
    remap = 0,
    read_request = 1,
    send_request = 2,
    read_response = 3,
    send_response = 4,
    _,

    pub fn bit(h: Hook) u32 {
        return @as(u32, 1) << @intCast(@backingInt(h));
    }
};

/// The four messages of a request. A hook has the client request, and
/// the message it is named for.
pub const Target = enum(u32) {
    client_request = 0,
    server_request = 1,
    server_response = 2,
    client_response = 3,
    _,
};

/// URL parts of the client request (as the first parent's URL, after
/// `from` is replaced). Only the path and the query can be set. The
/// path is without its leading slash, as in burrow rules.
pub const UrlPart = enum(u32) {
    scheme = 0,
    host = 1,
    port = 2,
    path = 3,
    query = 4,
    _,
};

/// What a call into burrow did.
pub const Rc = enum(c_int) {
    ok = 0,
    /// Not there: no such field, state or address.
    absent = 1,
    /// Not possible here: a message this hook does not have, an
    /// answer outside remap, a value a field cannot carry.
    failed = -1,
    _,
};

/// How a hook ended.
pub const Result = enum(c_int) {
    proceed = 0,
    /// The client gets a 500.
    fail = 1,
    _,
};

pub const Level = enum(u32) { err = 0, warn = 1, info = 2, _ };

/// A request, as burrow hands it to a hook: valid only during the call.
pub const Handle = opaque {};

/// burrow's functions, given to `Plugin.init`.
pub const Host = extern struct {
    version: u32,
    /// `@sizeOf(Host)` as burrow has it: a later version only adds
    /// functions at the end.
    size: u32,

    log: *const fn (plugin: *const Plugin, level: Level, msg: Str) callconv(.c) void,
    /// The `nth` (from 0) value of field `name`.
    field_get: *const fn (txn: *Handle, target: Target, name: Str, nth: u32, out: *Str) callconv(.c) Rc,
    /// The `i`th field (from 0); `absent` past the last.
    field_at: *const fn (txn: *Handle, target: Target, i: u32, name: *Str, value: *Str) callconv(.c) Rc,
    /// Replaces every value of `name` with `value`, or adds it.
    field_set: *const fn (txn: *Handle, target: Target, name: Str, value: Str) callconv(.c) Rc,
    /// Adds a value of `name`, after any it has.
    field_add: *const fn (txn: *Handle, target: Target, name: Str, value: Str) callconv(.c) Rc,
    /// Removes every value of `name`.
    field_remove: *const fn (txn: *Handle, target: Target, name: Str) callconv(.c) Rc,
    status_get: *const fn (txn: *Handle, target: Target, out: *u16) callconv(.c) Rc,
    status_set: *const fn (txn: *Handle, target: Target, status: u16) callconv(.c) Rc,
    method: *const fn (txn: *Handle, out: *Str) callconv(.c) Rc,
    url_get: *const fn (txn: *Handle, part: UrlPart, out: *Str) callconv(.c) Rc,
    url_set: *const fn (txn: *Handle, part: UrlPart, value: Str) callconv(.c) Rc,
    /// The client's address, as text; with `setEffectiveAddress` in
    /// rules, the one they set.
    client_addr: *const fn (txn: *Handle, out: *Str) callconv(.c) Rc,
    /// "none", "miss", "hit-fresh", ... as burrow rules have them.
    cache_status: *const fn (txn: *Handle, out: *Str) callconv(.c) Rc,
    /// In remap: the key the cache uses for this request.
    set_cache_key: *const fn (txn: *Handle, key: Str) callconv(.c) Rc,
    /// In remap: answers with a redirect, in place of the parent.
    redirect: *const fn (txn: *Handle, status: u16, location: Str) callconv(.c) Rc,
    /// In remap: answers with this response, in place of the parent.
    respond: *const fn (txn: *Handle, status: u16, body: Str, content_type: Str) callconv(.c) Rc,
    /// The request's states, shared with its rules files
    /// (`burrow.state`).
    state_get: *const fn (txn: *Handle, name: Str, out: *Str) callconv(.c) Rc,
    /// `value` null clears the state.
    state_set: *const fn (txn: *Handle, name: Str, value: ?*const Str) callconv(.c) Rc,
    /// burrow's id for the request, as in the access log.
    txn_id: *const fn (txn: *Handle) callconv(.c) u64,
};

pub const Message = extern struct {
    buf: [256]u8 = undefined,
    len: usize = 0,
};

/// What `burrow_plugin_v1` returns: static, for the life of the library.
pub const Plugin = extern struct {
    version: u32 = abi.version,
    size: u32 = @sizeOf(Plugin),
    name: Str,
    /// `Hook.bit` of each hook the plugin runs in.
    hooks: u32,
    /// An instance for one place the plugin is listed in remap.zon,
    /// with `config` as written there; null if it cannot be made, with
    /// why in `why`. burrow may make one only to check a config, and
    /// `deinit` it at once.
    init: *const fn (host: *const Host, config: Str, why: *Message) callconv(.c) ?*anyopaque,
    deinit: *const fn (instance: ?*anyopaque) callconv(.c) void,
    run: *const fn (instance: ?*anyopaque, hook: Hook, txn: *Handle) callconv(.c) Result,
};
