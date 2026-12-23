//  Licensed to the Apache Software Foundation (ASF) under one
//  or more contributor license agreements.  See the NOTICE file
//  distributed with this work for additional information
//  regarding copyright ownership.  The ASF licenses this file
//  to you under the Apache License, Version 2.0 (the
//  "License"); you may not use this file except in compliance
//  with the License.  You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
//  Unless required by applicable law or agreed to in writing, software
//  distributed under the License is distributed on an "AS IS" BASIS,
//  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//  See the License for the specific language governing permissions and
//  limitations under the License.

//! Executes a validated plan against one transaction.
//!
//! The interpreter is generic over a Host that mirrors the ATS calls it
//! needs one for one, so handle acquisition and release stay in this file
//! where the tests can see them, and the same code runs against the mock in
//! tests and the C ABI wrappers in the plugin.
//!
//! A Host provides the handle types Hdr, Field and Url, an error set Error,
//! and these methods:
//!
//!   hdrGet(Target) Error!Hdr                 hdrRelease(Hdr) void
//!   fieldFind(Hdr, name) Error!?Field        fieldNextDup(Hdr, Field) Error!?Field
//!   fieldValue(Hdr, Field) Error![]const u8  fieldRelease(Hdr, Field) void
//!   fieldCreate(Hdr, name) Error!Field       fieldSetValue(Hdr, Field, value) Error!void
//!   fieldAppend(Hdr, Field) Error!void       fieldDestroy(Hdr, Field) Error!void
//!   urlGet(Hdr) Error!Url                    urlRelease(Hdr, Url) void
//!   urlHost(Hdr, Url) Error![]const u8       urlPath(Hdr, Url) Error![]const u8
//!   urlQuery(Hdr, Url) Error![]const u8      urlScheme(Hdr, Url) Error![]const u8
//!   urlPort(Hdr, Url) Error!u16              urlSetPort(Hdr, Url, u16) Error!void
//!     (urlPort is the effective port; urlSetPort with 0 clears the port)
//!   urlSet(Hdr, Url, UrlPart, value) Error!void
//!   redirect(status, location) Error!void
//!   setBody(status, body, content_type) Error!void
//!     (the body of the response core generates; status 0 keeps its status)
//!   setBodyFrom(url, ?content_type) Error!void
//!     (fetches url once the hook's rules finish, for the response's body;
//!     a later call replaces an earlier one)
//!   addr(plan.Addr) Error!?ConnAddr          (null when the transaction has none)
//!   txnText(plan.TxnText) Error!?[]const u8  (null when the transaction has none)
//!   now() Error!i64                          (seconds since 1970, UTC)
//!   cacheStatus() Error![]const u8           (one of plan.cache_statuses)
//!   increment(index) Error!void              (adds 1 to the indexth counter)
//!   setStrategy(?index) Error!void           (the indexth strategy, or null to clear)
//!   setCacheKey(key) Error!void              (core keeps the first key set)
//!   setParentKey(key) Error!void             (burrow: what consistent hashing hashes; the first set stays)
//!   setDscp(u6) Error!void                   (marks the response to the client)
//!   setMark(u32) Error!void                  (sets SO_MARK on the client connection)
//!   setCongestionControl([]const u8) Error!void (sets TCP_CONGESTION on the client connection)
//!   setDebug() Error!void                    (turns on the transaction's debug flag)
//!   setIpSource(plan.IpSource) Error!void   (where addr(.client) takes the address from, from then on)
//!   setEffectiveAddress(plan.Address) Error!void  (the verified address, and addr(.client)'s source)
//!   setHttpCntl(plan.HttpCntl, bool) Error!void
//!   httpCntl(plan.HttpCntl) Error!bool       (whether the control is on)
//!   fileReadable(index) Error!bool           (whether the indexth checked file is readable)
//!   geoText(plan.GeoRead) Error!?[]const u8  (null when the database has no such field for the client)
//!   geoAsn(db) Error!?u64                    (null when the database has no ASN for the client)
//!   geoFlag(plan.GeoFlagRead) Error!bool     (false when the database has no such flag for the client)
//!   setOriginTimeout(plan.OriginTimeout, u32) Error!void  (milliseconds)
//!   stateGet(index) Error!?[]const u8        stateSet(index, ?value) Error!void
//!     (the request's indexth declared state; stateSet copies the value)
//!   txnNumber(plan.TxnNumber) Error!?u64     (null when the transaction has none)
//!   sessionGet(plan.SessionField) Error!u16  (a field of the client session's word; 0 never set)
//!   sessionSet(plan.SessionField, u16) Error!void (sets it, leaving the other fields)
//!   processId() Error![]const u8             random(n) Error!u16 (0 to n - 1)
//!   cacheKey(dst) Error!?usize               (copies the lookup's key into dst; null if none)
//!   method(Hdr) Error![]const u8
//!   status(Hdr) Error!u16                    setStatus(Hdr, u16) Error!void
//!   setReason(Hdr, []const u8) Error!void
//!   callPlugin(index) Error!PluginResult      setConfig(index, ConfigArg) Error!void
//!   failTransaction() void                   recordError(anyerror, op_index) void
//!
//! Slices a Host returns stay valid only until the next call that changes
//! the same message, so the interpreter uses or copies them immediately.
//! Fields returned by fieldFind, fieldNextDup and fieldCreate, URLs and
//! headers must each be released exactly once, including after
//! fieldDestroy, as with TSHandleMLocRelease.

const std = @import("std");
const cast = @import("cast").cast;
const plan_mod = @import("plan.zig");
const regex = @import("regex.zig");
const cookie = @import("cookie.zig");
const query = @import("query.zig");

const Plan = plan_mod.Plan;
const Op = plan_mod.Op;
const Target = plan_mod.Target;
const Match = plan_mod.Match;
const Subject = plan_mod.Subject;
const Value = plan_mod.Value;

/// The value of the set_config op Plan.configs[index], for the host's
/// setConfig(index, value). A string lives as long as the plan and has a NUL
/// after it, so the host may hand core the pointer itself.
pub const ConfigArg = union(std.meta.Tag(plan_mod.ConfigValue)) {
    int: i64,
    float: f32,
    string: []const u8,
};

/// Mirrors TSRemapStatus.
pub const RemapStatus = enum(c_int) {
    no_remap = 0,
    did_remap = 1,
    no_remap_stop = 2,
    did_remap_stop = 3,
};

/// One of the transaction's addresses. An IPv4 address reached over IPv6
/// (::ffff:a.b.c.d) is given as IPv4, so IPv4 ranges match it.
pub const ConnAddr = struct {
    v4: bool,
    /// Network byte order; IPv4 uses the first 4 bytes.
    bytes: [16]u8,
    /// As Traffic Server writes it in logs. Valid until the next host call.
    text: []const u8,
};

/// The longest text of an address prefixText writes: an IPv6 address with
/// an IPv4 tail, as INET6_ADDRSTRLEN less its NUL.
pub const max_addr_text = 45;

/// addr cut to prefix p and written as inet_ntop writes it, so the text is
/// header_rewrite's %{CIDR}: the first p.v4 bits of an IPv4 address, or
/// p.v6 of an IPv6 one, kept and the rest zeroed.
pub fn prefixText(addr: ConnAddr, p: plan_mod.AddrPrefix, buf: *[max_addr_text]u8) []const u8 {
    const len: usize = if (addr.v4) 4 else 16;
    const bits: usize = @min(if (addr.v4) p.v4 else p.v6, len * 8);
    var bytes: [16]u8 = @splat(0);
    for (0..len) |i| {
        if ((i + 1) * 8 <= bits) {
            bytes[i] = addr.bytes[i];
        } else if (i * 8 < bits) {
            // 1 to 7 bits of this byte stay.
            const keep: u3 = @intCast(bits - i * 8);
            bytes[i] = addr.bytes[i] & ~(cast(u8, 0xff) >> keep);
        }
    }
    var w: std.Io.Writer = .fixed(buf);
    // buf holds the longest address, so writing can't fail.
    writeAddr(&w, addr.v4, &bytes) catch unreachable;
    return w.buffered();
}

/// Writes an address as inet_ntop does (RFC 5952): IPv6 in lowercase hex
/// without leading zeros, the first longest run of two or more zero groups
/// as "::", and the last 32 bits dotted when the first 96 are zero but for
/// a ffff before them (::a.b.c.d and ::ffff:a.b.c.d).
fn writeAddr(w: *std.Io.Writer, v4: bool, bytes: *const [16]u8) std.Io.Writer.Error!void {
    if (v4) {
        return w.print("{d}.{d}.{d}.{d}", .{ bytes[0], bytes[1], bytes[2], bytes[3] });
    }
    var words: [8]u16 = undefined;
    for (&words, 0..) |*word, i| word.* = std.mem.readInt(u16, bytes[i * 2 ..][0..2], .big);
    var best_start: usize = 0;
    var best_len: usize = 0;
    var i: usize = 0;
    while (i < 8) {
        if (words[i] != 0) {
            i += 1;
            continue;
        }
        const start = i;
        while (i < 8 and words[i] == 0) i += 1;
        if (best_len < i - start) {
            best_start = start;
            best_len = i - start;
        }
    }
    if (best_len < 2) {
        best_len = 0;
    }
    i = 0;
    while (i < 8) : (i += 1) {
        if (best_len != 0 and best_start <= i and i < best_start + best_len) {
            if (i == best_start) {
                try w.writeByte(':');
            }
            continue;
        }
        if (i != 0) {
            try w.writeByte(':');
        }
        if (i == 6 and best_start == 0 and (best_len == 6 or (best_len == 5 and words[5] == 0xffff))) {
            return w.print("{d}.{d}.{d}.{d}", .{ bytes[12], bytes[13], bytes[14], bytes[15] });
        }
        try w.print("{x}", .{words[i]});
    }
    if (best_len != 0 and best_start + best_len == 8) {
        try w.writeByte(':');
    }
}

/// What a called remap plugin reported.
pub const PluginResult = struct {
    /// The plugin's raw TSRemapStatus. It is foreign data: a plugin may
    /// return TSREMAP_ERROR or any other int.
    status: c_int,
    /// The plugin set rri->redirect.
    redirect: bool = false,
};

pub const Outcome = enum {
    completed,
    /// A failure stopped the plan; the transaction continues unchanged by
    /// the remaining ops.
    failed_open,
    /// A failure stopped the plan and the transaction was failed.
    failed_closed,
};

pub const Result = struct {
    outcome: Outcome,
    /// For the remap hook: what to return to core. It reflects plugins
    /// that already ran even when a later op failed, because their URL
    /// changes have already happened.
    remap_status: RemapStatus = .no_remap,
};

const target_count = std.meta.tags(Target).len;

/// Room for the captures in scope at once, across all slots. A value built
/// from them is bounded by the scratch buffer anyway.
const capture_buf_len = 8192;

/// Runs plan for one transaction. scratch holds values built from parts;
/// building one larger than scratch fails the plan instead of allocating.
pub fn run(comptime Host: type, host: *Host, plan: Plan, scratch: []u8) Result {
    // Only a plan with patterns can capture. The store is large enough that
    // its frame needs stack probes, so other plans never enter that frame.
    if (plan.regexes.len == 0) {
        return runWith(Host, host, plan, scratch, null);
    }
    return runWithCaptures(Host, host, plan, scratch);
}

noinline fn runWithCaptures(comptime Host: type, host: *Host, plan: Plan, scratch: []u8) Result {
    // With safety on, Zig fills the undefined store, 8 KiB, with 0xAA on
    // every run. Only bytes keepCaptures wrote are read, and runWith keeps
    // its own safety checks.
    @setRuntimeSafety(false);
    var store: CaptureStore = undefined;
    store.masks = @splat(0);
    store.ends = @splat(0);
    return runWith(Host, host, plan, scratch, &store);
}

/// Captured groups, copied out of the message when a regex matched, so a
/// change to the message can't alter them. Slot n's text follows slot
/// n - 1's in buf: slots nest, so an inner match never overwrites an outer
/// one still in scope.
const CaptureStore = struct {
    buf: [capture_buf_len]u8,
    groups: [plan_mod.max_capture_slots][plan_mod.max_groups + 1][]const u8,
    /// Which groups of each slot the last match there set.
    masks: [plan_mod.max_capture_slots]u16,
    ends: [plan_mod.max_capture_slots]usize,
};

/// Values a run has read from its messages, copied out so that a change to
/// a message can't alter them: a rule set that tests one header or the path
/// many times asks core for it once. An op that may change a message drops
/// what it may have changed (Context.forget). A value that doesn't fit, or
/// one read after the entries are full, is used without being kept.
const ReadCache = struct {
    const max_entries = 16;
    const buf_len = 1024;
    /// Keys at or above url_key are URL parts; below, a header's target in
    /// the high 16 bits and its name's StrId in the low.
    const url_key: u32 = 1 << 31;

    const Entry = struct {
        key: u32,
        /// Null for a header the message lacks.
        value: ?[]const u8,
    };

    entries: [max_entries]Entry = undefined,
    count: u8 = 0,
    used: u16 = 0,
    buf: [buf_len]u8 = undefined,

    fn headerKey(target: Target, name: plan_mod.StrId) u32 {
        return cast(u32, @backingInt(target)) << 16 | name;
    }

    fn urlKey(part: plan_mod.UrlPart) u32 {
        return url_key | @backingInt(part);
    }

    fn get(self: *const ReadCache, key: u32) ?*const Entry {
        for (self.entries[0..self.count]) |*e| {
            if (e.key == key) {
                return e;
            }
        }
        return null;
    }

    /// Keeps value under key if there is room, and returns what the caller
    /// should use: the kept copy, or value itself.
    fn put(self: *ReadCache, key: u32, value: ?[]const u8) ?[]const u8 {
        if (self.count == max_entries) {
            return value;
        }
        var kept = value;
        if (value) |v| {
            if (buf_len - self.used < v.len) {
                return value;
            }
            const dst = self.buf[self.used..][0..v.len];
            @memcpy(dst, v);
            self.used += @intCast(v.len);
            kept = dst;
        }
        self.entries[self.count] = .{ .key = key, .value = kept };
        self.count += 1;
        return kept;
    }

    /// Drops the entries for header name of target, whatever the case of
    /// the name each was read under.
    fn forgetHeader(self: *ReadCache, plan: Plan, target: Target, name: []const u8) void {
        var i: usize = 0;
        while (i < self.count) {
            const key = self.entries[i].key;
            const id: plan_mod.StrId = @truncate(key);
            if (key < url_key and key >> 16 == @backingInt(target) and id < plan.strings.len and
                std.ascii.eqlIgnoreCase(plan.strings[id], name))
            {
                self.count -= 1;
                self.entries[i] = self.entries[self.count];
            } else {
                i += 1;
            }
        }
        if (self.count == 0) {
            self.used = 0;
        }
    }

    fn clear(self: *ReadCache) void {
        self.count = 0;
        self.used = 0;
    }
};

inline fn runWith(comptime Host: type, host: *Host, plan: Plan, scratch: []u8, store: ?*CaptureStore) Result {
    // With safety on, Zig fills the read cache's undefined buffer with 0xAA
    // on every run. Only bytes the cache wrote are read, and execute keeps
    // its own safety checks.
    @setRuntimeSafety(false);
    // Apart from ctx, so a run sets up only its two counts: as a field,
    // ctx's initializer copies the whole cache in on every run.
    var reads: ReadCache = undefined;
    reads.count = 0;
    reads.used = 0;
    var ctx: Context(Host) = .{ .host = host, .plan = plan, .scratch = scratch, .store = store, .reads = &reads };
    defer ctx.releaseAll();

    ctx.execute() catch |err| {
        host.recordError(err, ctx.op_index);
        return switch (plan.on_error) {
            .fail_open => .{ .outcome = .failed_open, .remap_status = ctx.remapStatus() },
            .fail_closed => blk: {
                host.failTransaction();
                // The transaction now ends in an error, so no later remap
                // plugin may act on it.
                ctx.plugins_stopped = true;
                break :blk .{ .outcome = .failed_closed, .remap_status = ctx.remapStatus() };
            },
        };
    };
    return .{ .outcome = .completed, .remap_status = ctx.remapStatus() };
}

fn Context(comptime Host: type) type {
    return struct {
        const Self = @This();
        const Error = Host.Error || error{ ScratchOverflow, InvalidPlan, InvalidPluginStatus, InvalidUrlValue, InvalidSessionValue, InvalidHeaderValue, InvalidCookieValue, InvalidQueryValue, RegexMatchFailed };

        host: *Host,
        plan: Plan,
        scratch: []u8,
        pc: usize = 0,
        /// The op being executed, for error reports.
        op_index: usize = 0,
        flag: bool = false,
        hdrs: [target_count]?Host.Hdr = @splat(null),
        /// The client request's URL, fetched on first use like hdrs. A
        /// called plugin may replace the URL object, so a call drops it.
        url: ?Host.Url = null,
        did_remap: bool = false,
        plugins_stopped: bool = false,
        /// port() formatted in decimal; valid until the next port() read.
        port_text: [5]u8 = undefined,
        /// Null when the plan has no patterns.
        store: ?*CaptureStore,
        /// The time the first time test read, so every test in the run
        /// sees the same instant.
        utc: ?plan_mod.Utc = null,
        reads: *ReadCache,
        /// Whether the op being run reads through reads: the loader marks
        /// the ops whose reads repeat (plan.markRepeatedReads), and the
        /// changes that must drop what they read.
        cache_op: bool = false,

        fn execute(self: *Self) Error!void {
            const ops = self.plan.ops;
            while (self.pc < ops.len) {
                const pc = self.pc;
                self.op_index = pc;
                self.pc += 1;
                const cache = if (pc < self.plan.cache_flags.len) self.plan.cache_flags[pc] else plan_mod.CacheFlags{};
                self.cache_op = cache.read;
                switch (ops[pc]) {
                    .cond => |c| {
                        // Literal tests are most conditions; one compare keeps
                        // them on the fast path.
                        const hit = if (@backingInt(c.match.kind) < @backingInt(plan_mod.MatchKind.regex) and
                            @backingInt(std.meta.activeTag(c.subject)) < @backingInt(std.meta.Tag(Subject).ip))
                            try self.evalCond(c.subject, c.match)
                        else if (c.subject == .ip)
                            try self.evalIp(c.subject.ip, c.match, c.capture)
                        else
                            try self.evalSlow(c.subject, c.match, c.capture);
                        self.flag = hit != c.negate;
                    },
                    .status_in => |s| {
                        const code = try self.host.status(try self.hdr(try self.statusTarget()));
                        self.flag = (s.lo <= code and code <= s.hi) != s.negate;
                    },
                    .time_in => |t| {
                        const value = (try self.now()).get(t.field);
                        self.flag = (t.lo <= value and value <= t.hi) != t.negate;
                    },
                    .number_in => |n| {
                        const hit = if (try self.number(n.number)) |value| (if (n.greater) n.hi < value else n.lo <= value and value <= n.hi) else false;
                        self.flag = hit != n.negate;
                    },
                    .jump => |t| try self.jumpTo(pc, t),
                    .jump_if_true => |t| if (self.flag) try self.jumpTo(pc, t),
                    .jump_if_false => |t| if (!self.flag) try self.jumpTo(pc, t),
                    .set_header => |s| try self.setHeader(s.target, try self.str(s.name), s.value, true),
                    .add_header => |s| try self.setHeader(s.target, try self.str(s.name), s.value, false),
                    .rm_header => |r| try self.removeAll(try self.hdr(r.target), try self.str(r.name)),
                    .set_cookie => |c| try self.editCookie(c.target, try self.str(c.name), c.value, c.add),
                    .rm_cookie => |c| try self.editCookie(c.target, try self.str(c.name), null, false),
                    .set_cookie_attribute => |c| try self.editCookieAttribute(c.target, c.cookie, c.attr, c.on, c.value),
                    .set_status => |code| try self.host.setStatus(try self.hdr(try self.statusTarget()), code),
                    .set_reason => |v| {
                        const reason = try self.buildValue(v);
                        if (reason.len != 0) {
                            try self.host.setReason(try self.hdr(try self.statusTarget()), reason);
                        }
                    },
                    .set_config => |n| try self.setConfig(n),
                    .set_debug => try self.host.setDebug(),
                    .set_ip_source => |src| try self.host.setIpSource(src),
                    .set_http_cntl => |c| try self.host.setHttpCntl(c.cntl, c.on),
                    .set_origin_timeout => |t| try self.host.setOriginTimeout(t.kind, t.ms),
                    .increment => |n| try self.host.increment(n),
                    .set_strategy => |n| try self.host.setStrategy(n),
                    .set_dscp => |v| try self.host.setDscp(v),
                    .set_mark => |v| try self.host.setMark(v),
                    .set_congestion_control => |id| try self.host.setCongestionControl(try self.str(id)),
                    .set_session => |s| {
                        const value = plan_mod.sessionValue(s.field, try self.buildValue(s.value)) orelse return error.InvalidSessionValue;
                        try self.host.sessionSet(s.field, value);
                    },
                    .set_state => |s| try self.host.stateSet(s.index, if (s.value) |v| try self.buildValue(v) else null),
                    .set_cache_key => |v| {
                        const key = try self.buildValue(v);
                        if (!plan_mod.cacheKeyAllowed(key)) {
                            return error.InvalidUrlValue;
                        }
                        try self.host.setCacheKey(key);
                    },
                    .set_parent_key => |v| {
                        const key = try self.buildValue(v);
                        if (!plan_mod.cacheKeyAllowed(key)) {
                            return error.InvalidUrlValue;
                        }
                        try self.host.setParentKey(key);
                    },
                    .set_effective_address => |v| {
                        if (plan_mod.parseAddress(try self.buildValue(v))) |addr| {
                            try self.host.setEffectiveAddress(addr);
                        }
                    },
                    .set_url => |u| try self.setUrl(u.part, u.value),
                    .set_query_param => |q| try self.setQueryParam(q.name, q.value),
                    .rm_query_params => |q| try self.rmQueryParams(q.names, q.keep),
                    .redirect => |r| {
                        const location = try self.buildValue(r.value);
                        if (!plan_mod.redirectValueAllowed(location)) {
                            return error.InvalidUrlValue;
                        }
                        try self.host.redirect(r.status, location);
                        // As after a plugin's redirect: core answers the
                        // client, so nothing after it may run.
                        self.did_remap = true;
                        return;
                    },
                    .response_redirect => |r| try self.responseRedirect(r.target, r.status, r.value),
                    .respond, .set_body => if (try self.setBody(ops[pc])) {
                        // core answers the client itself, so nothing after
                        // it may run, as after a redirect: neither the
                        // rule's later ops nor the remap's later plugins.
                        self.plugins_stopped = true;
                        return;
                    },
                    .replace_url => |v| try self.replaceUrl(v),
                    .set_body_from => |b| try self.setBodyFrom(b.url, b.content_type),
                    .set_port => |port| {
                        const hd = try self.hdr(.client_request);
                        const url = try self.clientUrl();
                        try self.host.urlSetPort(hd, url, port);
                        self.did_remap = true;
                    },
                    .call_plugin => |n| {
                        if (self.plugins_stopped) {
                            continue;
                        }
                        self.dropUrl();
                        const result = try self.host.callPlugin(n);
                        switch (try remapStatusFrom(result.status)) {
                            .did_remap => self.did_remap = true,
                            .did_remap_stop => {
                                self.did_remap = true;
                                self.plugins_stopped = true;
                            },
                            .no_remap_stop => self.plugins_stopped = true,
                            .no_remap => {},
                        }
                        // Core only acts on a redirect when told the URL was
                        // remapped, and a redirect ends the transaction's
                        // remap processing, so nothing after it may run.
                        if (result.redirect) {
                            self.did_remap = true;
                            return;
                        }
                    },
                }
                if (cache.forget and self.reads.count != 0) {
                    self.forget(ops[pc]);
                }
            }
        }

        /// Drops the values op may have changed from the read cache. It
        /// runs after op, whose own value may have read what it changes.
        fn forget(self: *Self, op: Op) void {
            switch (plan_mod.opChange(self.plan, op)) {
                .none => {},
                .header => |h| self.reads.forgetHeader(self.plan, h.target, h.name),
                .all => self.reads.clear(),
            }
        }

        /// The value of the first field named name_id in target's message,
        /// or null when it has none. In a marked op it is read from core
        /// once a run while no op changes the field; otherwise the slice is
        /// valid only until the next call that changes the message.
        fn headerValue(self: *Self, target: Target, name_id: plan_mod.StrId) Error!?[]const u8 {
            const key = ReadCache.headerKey(target, name_id);
            if (self.cache_op) {
                if (self.reads.get(key)) |e| {
                    return e.value;
                }
            }
            const hd = try self.hdr(target);
            const field = (try self.host.fieldFind(hd, try self.str(name_id))) orelse
                return if (self.cache_op) self.reads.put(key, null) else null;
            defer self.host.fieldRelease(hd, field);
            const value = try self.host.fieldValue(hd, field);
            return if (self.cache_op) self.reads.put(key, value) else value;
        }

        /// Built and checked before the URL is fetched: the value may read
        /// the part it replaces.
        fn setUrl(self: *Self, part: plan_mod.UrlPart, value: Value) Error!void {
            var bytes = try self.buildValue(value);
            if (part == .path and std.mem.startsWith(u8, bytes, "/")) {
                bytes = bytes[1..];
            }
            if (!plan_mod.urlValueAllowed(part, bytes)) {
                return error.InvalidUrlValue;
            }
            const hd = try self.hdr(.client_request);
            const url = try self.clientUrl();
            try self.host.urlSet(hd, url, part, bytes);
            // Core reports a changed URL as a remap, as header_rewrite does.
            self.did_remap = true;
        }

        noinline fn now(self: *Self) Error!plan_mod.Utc {
            if (self.utc == null) {
                self.utc = plan_mod.utcFromEpoch(try self.host.now());
            }
            return self.utc.?;
        }

        /// The target is checked whole before the Location or the status
        /// changes, so a refused one leaves the response as it was.
        noinline fn responseRedirect(self: *Self, target: Target, code: u16, value: Value) Error!void {
            // Built once, so the Location written is the one checked.
            const location = try self.buildValue(value);
            if (!plan_mod.redirectValueAllowed(location)) {
                return error.InvalidUrlValue;
            }
            try self.setHeaderBytes(target, "Location", location, true);
            try self.host.setStatus(try self.hdr(target), code);
        }

        /// Runs a respond or set_body op; true when it ends the plan.
        noinline fn setBody(self: *Self, op: Op) Error!bool {
            const code: u16, const body: Value, const content_type = switch (op) {
                .respond => |r| .{ r.status, r.body, r.content_type },
                .set_body => |b| .{ 0, b.body, b.content_type },
                else => return error.InvalidPlan,
            };
            try self.host.setBody(code, try self.buildValue(body), try self.str(content_type));
            return code != 0;
        }

        /// The URL is checked as built, since the fetch sends it to core as
        /// a request line.
        noinline fn setBodyFrom(self: *Self, value: Value, content_type: ?plan_mod.StrId) Error!void {
            const url = try self.buildValue(value);
            if (plan_mod.splitUrl(url) == null) {
                return error.InvalidUrlValue;
            }
            try self.host.setBodyFrom(url, if (content_type) |id| try self.str(id) else null);
        }

        /// Built and checked whole before any part changes, so a bad value
        /// leaves the URL as it was.
        noinline fn replaceUrl(self: *Self, value: Value) Error!void {
            const parts = plan_mod.splitUrl(try self.buildValue(value)) orelse return error.InvalidUrlValue;
            const hd = try self.hdr(.client_request);
            const url = try self.clientUrl();
            // Before the sets: one failing partway leaves the URL partly
            // changed, which core must still be told about.
            self.did_remap = true;
            try self.host.urlSet(hd, url, .scheme, parts.scheme);
            try self.host.urlSet(hd, url, .host, parts.host);
            try self.host.urlSetPort(hd, url, parts.port);
            try self.host.urlSet(hd, url, .path, parts.path);
            try self.host.urlSet(hd, url, .query, parts.query);
        }

        fn setConfig(self: *Self, index: u16) Error!void {
            if (self.plan.configs.len <= index) {
                return error.InvalidPlan;
            }
            const arg: ConfigArg = switch (self.plan.configs[index].value) {
                .int => |v| .{ .int = v },
                .float => |v| .{ .float = v },
                .string => |id| .{ .string = try self.str(id) },
            };
            try self.host.setConfig(index, arg);
        }

        fn remapStatus(self: *const Self) RemapStatus {
            return switch (self.did_remap) {
                true => if (self.plugins_stopped) .did_remap_stop else .did_remap,
                false => if (self.plugins_stopped) .no_remap_stop else .no_remap,
            };
        }

        /// The validator guarantees forward jumps; checking again here keeps a
        /// plan that bypassed it from looping.
        fn jumpTo(self: *Self, pc: usize, target: u16) Error!void {
            if (target <= pc or self.plan.ops.len < target) {
                return error.InvalidPlan;
            }
            self.pc = target;
        }

        fn str(self: *const Self, id: plan_mod.StrId) Error![]const u8 {
            if (self.plan.strings.len <= id) {
                return error.InvalidPlan;
            }
            return self.plan.strings[id];
        }

        fn statusTarget(self: *const Self) Error!Target {
            return plan_mod.statusTarget(self.plan.hook) orelse error.InvalidPlan;
        }

        /// Message handles are fetched on first use and kept until the run
        /// ends, so a plan touching one header many times pays for one fetch.
        fn hdr(self: *Self, target: Target) Error!Host.Hdr {
            const slot = &self.hdrs[@backingInt(target)];
            if (slot.*) |h| {
                return h;
            }
            const h = try self.host.hdrGet(target);
            slot.* = h;
            return h;
        }

        /// The client request's URL handle, kept until the run ends or a
        /// plugin is called.
        fn clientUrl(self: *Self) Error!Host.Url {
            if (self.url) |u| {
                return u;
            }
            const u = try self.host.urlGet(try self.hdr(.client_request));
            self.url = u;
            return u;
        }

        fn dropUrl(self: *Self) void {
            if (self.url) |u| {
                // The URL's parent is the request, fetched before the URL.
                self.host.urlRelease(self.hdrs[@backingInt(Target.client_request)].?, u);
                self.url = null;
            }
        }

        fn releaseAll(self: *Self) void {
            self.dropUrl();
            for (&self.hdrs) |*slot| {
                if (slot.*) |h| {
                    self.host.hdrRelease(h);
                    slot.* = null;
                }
            }
        }

        fn evalCond(self: *Self, subject: Subject, match: Match) Error!bool {
            const expected = if (match.kind == .exists) "" else try self.str(match.value);
            switch (subject) {
                .header => |h| {
                    const value = (try self.headerValue(h.target, h.name)) orelse return false;
                    if (match.kind == .exists) {
                        return true;
                    }
                    return matches(match, value, expected);
                },
                .url => |part| {
                    if (match.kind == .exists) {
                        return true;
                    }
                    return matches(match, try self.urlPart(part), expected);
                },
                .method => {
                    if (match.kind == .exists) {
                        return true;
                    }
                    return matches(match, try self.host.method(try self.hdr(.client_request)), expected);
                },
                // execute sends these to evalIp and evalSlow.
                .ip, .ip_prefix, .header_decoded, .url_decoded, .cookie, .query_param, .query_param_decoded, .cache_status, .state, .txn_text, .geo => return error.InvalidPlan,
            }
        }

        /// A test of one of the transaction's addresses, apart from
        /// evalCond for the same reason as evalSlow. An address the
        /// transaction lacks matches nothing.
        noinline fn evalIp(self: *Self, which: plan_mod.Addr, match: Match, capture: plan_mod.CaptureId) Error!bool {
            const addr = (try self.host.addr(which)) orelse return false;
            switch (match.kind) {
                .cidr => {
                    if (self.plan.cidr_lists.len <= match.value) {
                        return error.InvalidPlan;
                    }
                    for (self.plan.cidr_lists[match.value]) |range| {
                        if (range.contains(addr.v4, &addr.bytes)) {
                            return true;
                        }
                    }
                    return false;
                },
                .regex => return self.testSubject(match, capture, addr.text),
                .exists => return true,
                .one_of => return self.inSet(match, addr.text),
                else => return matches(match, addr.text, try self.str(match.value)),
            }
        }

        /// A regex condition or a test of a decoded value, apart from
        /// evalCond so that the plain literal tests, which most conditions
        /// are, stay small enough to run fast.
        noinline fn evalSlow(self: *Self, subject: Subject, match: Match, capture: plan_mod.CaptureId) Error!bool {
            const decode = subject == .header_decoded or subject == .url_decoded or subject == .query_param_decoded;
            switch (subject) {
                .header, .header_decoded => |h| {
                    const value = (try self.headerValue(h.target, h.name)) orelse return false;
                    return self.testText(match, capture, decode, value);
                },
                .url, .url_decoded => |part| return self.testText(match, capture, decode, try self.urlPart(part)),
                .ip_prefix => |p| {
                    const addr = (try self.host.addr(p.addr)) orelse return false;
                    if (match.kind == .exists) {
                        return true;
                    }
                    var buf: [max_addr_text]u8 = undefined;
                    return self.testText(match, capture, false, prefixText(addr, p, &buf));
                },
                .cookie => |c| {
                    const value = (try self.findCookie(try self.hdr(c.target), try self.str(c.name))) orelse return false;
                    if (match.kind == .exists) {
                        return true;
                    }
                    return self.testText(match, capture, false, value);
                },
                .query_param, .query_param_decoded => |name| {
                    const value = query.find(try self.urlPart(.query), try self.str(name)) orelse return false;
                    if (match.kind == .exists) {
                        return true;
                    }
                    return self.testText(match, capture, decode, value);
                },
                .method => return self.testText(match, capture, decode, try self.host.method(try self.hdr(.client_request))),
                .cache_status => return self.testText(match, capture, false, try self.host.cacheStatus()),
                .state => |i| {
                    const value = (try self.host.stateGet(i)) orelse return false;
                    if (match.kind == .exists) {
                        return true;
                    }
                    return self.testText(match, capture, false, value);
                },
                .txn_text => |which| {
                    const value = (try self.host.txnText(which)) orelse return false;
                    if (match.kind == .exists) {
                        return true;
                    }
                    return self.testText(match, capture, false, value);
                },
                .geo => |g| {
                    const value = (try self.host.geoText(g)) orelse return false;
                    if (match.kind == .exists) {
                        return true;
                    }
                    return self.testText(match, capture, false, value);
                },
                .ip => return error.InvalidPlan,
            }
        }

        /// Tests text, percent-decoding it first if decode is set.
        fn testText(self: *Self, match: Match, capture: plan_mod.CaptureId, decode: bool, text: []const u8) Error!bool {
            var subject = text;
            if (decode) {
                // No value is being built while a condition runs, so the
                // scratch buffer is free.
                if (self.scratch.len < text.len) {
                    return error.ScratchOverflow;
                }
                subject = plan_mod.percentDecode(self.scratch, text);
            }
            if (match.kind == .regex) {
                return self.testSubject(match, capture, subject);
            }
            if (match.kind == .one_of) {
                return self.inSet(match, subject);
            }
            if (match.kind == .exists or match.kind == .cidr) {
                return error.InvalidPlan;
            }
            return matches(match, subject, try self.str(match.value));
        }

        /// Whether subject equals one of the strings of a oneOf test. The
        /// subject is read once for the whole set, where an or of eql
        /// tests would look a header up again for each.
        fn inSet(self: *Self, match: Match, subject: []const u8) Error!bool {
            if (self.plan.string_sets.len <= match.value) {
                return error.InvalidPlan;
            }
            for (self.plan.string_sets[match.value]) |id| {
                const expected = try self.str(id);
                if (if (match.nocase) std.ascii.eqlIgnoreCase(subject, expected) else std.mem.eql(u8, subject, expected)) {
                    return true;
                }
            }
            return false;
        }

        /// subject is valid only until the next host call, so a match's
        /// captures are copied before returning.
        fn testSubject(self: *Self, match: Match, capture: plan_mod.CaptureId, subject: []const u8) Error!bool {
            if (self.plan.regexes.len <= match.value) {
                return error.InvalidPlan;
            }
            const groups = (regex.match(self.plan.regexes[match.value], subject) catch return error.RegexMatchFailed) orelse return false;
            if (capture != plan_mod.no_capture) {
                if (self.plan.captures.len <= capture) {
                    return error.InvalidPlan;
                }
                try self.keepCaptures(self.plan.captures[capture], groups, subject);
            }
            return true;
        }

        fn keepCaptures(self: *Self, c: plan_mod.Capture, groups: regex.Groups, subject: []const u8) Error!void {
            const store = self.store orelse return error.InvalidPlan;
            if (plan_mod.max_capture_slots <= c.slot) {
                return error.InvalidPlan;
            }
            var end = if (c.slot == 0) 0 else store.ends[c.slot - 1];
            var group: u8 = 0;
            while (group <= plan_mod.max_groups) : (group += 1) {
                if (c.groups & (cast(u16, 1) << @intCast(group)) == 0) {
                    continue;
                }
                // A group that took no part in the match captures "".
                const text = groups.get(subject, group) orelse "";
                if (store.buf.len - end < text.len) {
                    return error.ScratchOverflow;
                }
                @memcpy(store.buf[end..][0..text.len], text);
                store.groups[c.slot][group] = store.buf[end..][0..text.len];
                end += text.len;
            }
            store.ends[c.slot] = end;
            store.masks[c.slot] = c.groups;
        }

        /// A part of the client request's URL; in a marked op, read from
        /// core once a run while no op changes the URL. The slice is valid
        /// only until the next call that changes the client request, so
        /// callers compare or copy it immediately.
        fn urlPart(self: *Self, part: plan_mod.UrlPart) Error![]const u8 {
            const key = ReadCache.urlKey(part);
            const cache = self.cache_op and part != .port;
            if (cache) {
                if (self.reads.get(key)) |e| {
                    return e.value.?;
                }
            }
            const hd = try self.hdr(.client_request);
            const url = try self.clientUrl();
            const value = switch (part) {
                .host => try self.host.urlHost(hd, url),
                .path => try self.host.urlPath(hd, url),
                .query => try self.host.urlQuery(hd, url),
                .scheme => try self.host.urlScheme(hd, url),
                .port => return std.fmt.bufPrint(&self.port_text, "{d}", .{try self.host.urlPort(hd, url)}) catch unreachable,
            };
            return if (cache) self.reads.put(key, value).? else value;
        }

        /// Concatenates the value's parts into scratch. Host slices are copied
        /// as soon as they are read, before the next host call can invalidate
        /// them.
        fn buildValue(self: *Self, value: Value) Error![]const u8 {
            const end = cast(usize, value.start) + value.len;
            if (self.plan.parts.len < end) {
                return error.InvalidPlan;
            }
            // A literal outlives the run, so it needs no copy, and isn't
            // held to the scratch buffer's size: a body from burrow.file can
            // be larger.
            if (value.len == 1) {
                switch (self.plan.parts[value.start]) {
                    .literal => |id| return self.str(id),
                    else => {},
                }
            }
            var len: usize = 0;
            // Where the part before this one began.
            var last: usize = 0;
            for (self.plan.parts[value.start..end]) |part| {
                const begin = len;
                defer last = begin;
                switch (part) {
                    .literal => |id| try self.append(&len, try self.str(id)),
                    .header => |h| if (try self.headerValue(h.target, h.name)) |v| {
                        try self.appendFromMessage(&len, v);
                    },
                    .url => |p| try self.appendFromMessage(&len, try self.urlPart(p)),
                    .header_decoded => |h| if (try self.headerValue(h.target, h.name)) |v| {
                        try self.appendDecoded(&len, v);
                    },
                    .url_decoded => |p| try self.appendDecoded(&len, try self.urlPart(p)),
                    .cookie => |c| if (try self.findCookie(try self.hdr(c.target), try self.str(c.name))) |found| {
                        try self.appendFromMessage(&len, found);
                    },
                    .query_param => |name| if (query.find(try self.urlPart(.query), try self.str(name))) |found| {
                        try self.appendFromMessage(&len, found);
                    },
                    .query_param_decoded => |name| if (query.find(try self.urlPart(.query), try self.str(name))) |found| {
                        try self.appendDecoded(&len, found);
                    },
                    .method => try self.appendFromMessage(&len, try self.host.method(try self.hdr(.client_request))),
                    .capture => |c| {
                        const store = self.store orelse return error.InvalidPlan;
                        if (plan_mod.max_capture_slots <= c.slot or plan_mod.max_groups < c.group or
                            store.masks[c.slot] & (cast(u16, 1) << @intCast(c.group)) == 0)
                        {
                            return error.InvalidPlan;
                        }
                        try self.appendFromMessage(&len, store.groups[c.slot][c.group]);
                    },
                    .query_suffix => {
                        const q = try self.urlPart(.query);
                        if (q.len != 0) {
                            const sep: []const u8 = if (std.mem.indexOfScalar(u8, self.scratch[0..len], '?') == null) "?" else "&";
                            try self.append(&len, sep);
                            try self.appendFromMessage(&len, q);
                        }
                    },
                    .cache_status => try self.append(&len, try self.host.cacheStatus()),
                    .sorted_query => try self.appendSortedQuery(&len),
                    .query_filter => |i| try self.appendFilteredQuery(i, &len),
                    .cache_key => if (try self.host.cacheKey(self.scratch[len..])) |n| {
                        if (std.mem.indexOfAny(u8, self.scratch[len..][0..n], "\r\n\x00") != null) {
                            return error.InvalidHeaderValue;
                        }
                        len += n;
                    },
                    .ip => |which| if (try self.host.addr(which)) |addr| {
                        try self.appendFromMessage(&len, addr.text);
                    },
                    .ip_prefix => |p| if (try self.host.addr(p.addr)) |addr| {
                        var buf: [max_addr_text]u8 = undefined;
                        try self.append(&len, prefixText(addr, p, &buf));
                    },
                    .txn_text => |which| if (try self.host.txnText(which)) |text| {
                        try self.appendFromMessage(&len, text);
                    },
                    .geo => |g| if (try self.host.geoText(g)) |text| {
                        try self.appendFromMessage(&len, text);
                    },
                    .state => |i| if (try self.host.stateGet(i)) |stored| {
                        try self.appendFromMessage(&len, stored);
                    },
                    .number => |n| if (try self.number(n)) |got| {
                        try self.appendDecimal(&len, got);
                    },
                    .encode_last => len = plan_mod.percentEncodeTail(self.scratch, last, len) orelse return error.ScratchOverflow,
                    .process_id => try self.append(&len, try self.host.processId()),
                    .http_date => {
                        var date: [plan_mod.http_date_len]u8 = undefined;
                        try self.append(&len, plan_mod.httpDate(try self.now(), &date));
                    },
                    .unique_id => {
                        try self.append(&len, try self.host.processId());
                        try self.append(&len, "-");
                        try self.appendDecimal(&len, (try self.host.txnNumber(.txn_id)) orelse return error.HostFailure);
                    },
                }
            }
            return self.scratch[0..len];
        }

        /// A number's value now, or null when the transaction has none.
        fn number(self: *Self, n: plan_mod.Number) Error!?u64 {
            return switch (n) {
                .txn => |t| try self.host.txnNumber(t),
                .random => |limit| if (limit == 0) error.InvalidPlan else try self.host.random(limit),
                .session => |f| try self.host.sessionGet(f),
                .state => |i| stateNumber(try self.host.stateGet(i)),
                .http_cntl => |c| @intFromBool(try self.host.httpCntl(c)),
                .file_readable => |i| @intFromBool(try self.host.fileReadable(i)),
                .geo_asn => |db| try self.host.geoAsn(db),
                .geo_flag => |g| @intFromBool(try self.host.geoFlag(g)),
                .time => |f| (try self.now()).get(f),
                .epoch => (try self.now()).epoch,
            };
        }

        /// A state's text as a number: 0 while unset, null unless it is
        /// plain decimal digits that fit.
        fn stateNumber(stored: ?[]const u8) ?u64 {
            const text = stored orelse return 0;
            if (text.len == 0) {
                return null;
            }
            for (text) |ch| {
                if (!std.ascii.isDigit(ch)) {
                    return null;
                }
            }
            return std.fmt.parseInt(u64, text, 10) catch null;
        }

        fn appendDecimal(self: *Self, len: *usize, value: u64) Error!void {
            var buf: [20]u8 = undefined;
            const text = std.fmt.bufPrint(&buf, "{d}", .{value}) catch unreachable;
            try self.append(len, text);
        }

        /// Appends bytes read from a message. Core's parser normally keeps
        /// CR, LF and NUL out of them, but not under every setting, and one in
        /// a built header value would add a header line.
        fn appendFromMessage(self: *Self, len: *usize, bytes: []const u8) Error!void {
            if (std.mem.indexOfAny(u8, bytes, "\r\n\x00") != null) {
                return error.InvalidHeaderValue;
            }
            try self.append(len, bytes);
        }

        /// Appends bytes read from a message, percent-decoded once. Decoding
        /// keeps escaped controls encoded, and appendFromMessage's check of
        /// the raw bytes still applies.
        fn appendDecoded(self: *Self, len: *usize, bytes: []const u8) Error!void {
            if (std.mem.indexOfAny(u8, bytes, "\r\n\x00") != null) {
                return error.InvalidHeaderValue;
            }
            if (self.scratch.len - len.* < bytes.len) {
                return error.ScratchOverflow;
            }
            len.* += plan_mod.percentDecode(self.scratch[len.*..], bytes).len;
        }

        /// Apart from buildValue: sorting keeps every parameter on the
        /// stack, and inlined that frame would be probed on each value
        /// built, which most never sort.
        noinline fn appendSortedQuery(self: *Self, len: *usize) Error!void {
            const q = try self.urlPart(.query);
            if (std.mem.indexOfAny(u8, q, "\r\n\x00") != null) {
                return error.InvalidHeaderValue;
            }
            const out = query.sorted(self.scratch[len.*..], q) catch |err| return switch (err) {
                error.NoSpaceLeft => error.ScratchOverflow,
                error.TooManyParams => error.InvalidQueryValue,
            };
            len.* += out.len;
        }

        /// Picks parameters by a pattern on their decoded names.
        const PatternPicker = struct {
            re: plan_mod.Regex,
            /// Parameters whose names it may still match.
            left: usize = query.max_matched_params,

            pub fn picks(p: *PatternPicker, raw: []const u8) error{ MatchFailed, TooManyParams }!bool {
                if (p.left == 0) {
                    return error.TooManyParams;
                }
                p.left -= 1;
                var buf: [regex.max_subject_len]u8 = undefined;
                const name = query.decodeName(&buf, raw) orelse return error.MatchFailed;
                return (try regex.match(p.re, name)) != null;
            }
        };

        noinline fn appendFilteredQuery(self: *Self, index: u16, len: *usize) Error!void {
            if (self.plan.query_filters.len <= index) {
                return error.InvalidPlan;
            }
            const f = self.plan.query_filters[index];
            const q = try self.urlPart(.query);
            if (std.mem.indexOfAny(u8, q, "\r\n\x00") != null) {
                return error.InvalidHeaderValue;
            }
            const dst = self.scratch[len.*..];
            const out = switch (f.pick) {
                .names => |id| query.filtered(dst, q, f.keep, f.sort, query.Names{ .names = try self.str(id) }) catch |err| return switch (err) {
                    error.NoSpaceLeft => error.ScratchOverflow,
                    error.TooManyParams => error.InvalidQueryValue,
                },
                .pattern => |re| blk: {
                    if (self.plan.regexes.len <= re) {
                        return error.InvalidPlan;
                    }
                    var picker: PatternPicker = .{ .re = self.plan.regexes[re] };
                    break :blk query.filtered(dst, q, f.keep, f.sort, &picker) catch |err| return switch (err) {
                        error.NoSpaceLeft => error.ScratchOverflow,
                        error.TooManyParams => error.InvalidQueryValue,
                        error.MatchFailed => error.RegexMatchFailed,
                    };
                },
            };
            len.* += out.len;
        }

        fn append(self: *Self, len: *usize, bytes: []const u8) Error!void {
            if (self.scratch.len - len.* < bytes.len) {
                return error.ScratchOverflow;
            }
            @memcpy(self.scratch[len.*..][0..bytes.len], bytes);
            len.* += bytes.len;
        }

        /// replace: set the first field with this name and remove the rest,
        /// or create one. Otherwise always append a new field.
        fn setHeader(self: *Self, target: Target, name: []const u8, value: Value, replace: bool) Error!void {
            // Build first: the value may read the header being changed.
            try self.setHeaderBytes(target, name, try self.buildValue(value), replace);
        }

        /// Sets or adds the field name of target's message to bytes, a
        /// value already built.
        fn setHeaderBytes(self: *Self, target: Target, name: []const u8, bytes: []const u8, replace: bool) Error!void {
            const hd = try self.hdr(target);
            if (replace) {
                if (try self.host.fieldFind(hd, name)) |first| {
                    defer self.host.fieldRelease(hd, first);
                    try self.host.fieldSetValue(hd, first, bytes);
                    try self.removeDupsAfter(hd, first);
                    return;
                }
            }
            const field = try self.host.fieldCreate(hd, name);
            defer self.host.fieldRelease(hd, field);
            self.host.fieldSetValue(hd, field, bytes) catch |err| {
                self.discard(hd, field);
                return err;
            };
            self.host.fieldAppend(hd, field) catch |err| {
                self.discard(hd, field);
                return err;
            };
        }

        /// The value of the first cookie named name in hd's Cookie fields,
        /// valid until the next change to hd; null if there is none. Each
        /// field is searched where it is, so a large Cookie header costs no
        /// copy and no limit.
        fn findCookie(self: *Self, hd: Host.Hdr, name: []const u8) Error!?[]const u8 {
            var current = try self.host.fieldFind(hd, "Cookie");
            while (current) |field| {
                defer self.host.fieldRelease(hd, field);
                if (cookie.find(try self.host.fieldValue(hd, field), name)) |value| {
                    return value;
                }
                current = try self.host.fieldNextDup(hd, field);
            }
            return null;
        }

        /// Copies the values of every Cookie field of hd into buf, joined
        /// with "; " as one header, and returns them; null if there is no
        /// Cookie field.
        fn joinCookies(self: *Self, hd: Host.Hdr, buf: []u8) Error!?[]u8 {
            var len: usize = 0;
            var current = try self.host.fieldFind(hd, "Cookie");
            if (current == null) {
                return null;
            }
            while (current) |field| {
                defer self.host.fieldRelease(hd, field);
                const value = try self.host.fieldValue(hd, field);
                const sep: []const u8 = if (len == 0) "" else "; ";
                if (buf.len - len < sep.len + value.len) {
                    return error.ScratchOverflow;
                }
                @memcpy(buf[len..][0..sep.len], sep);
                @memcpy(buf[len + sep.len ..][0..value.len], value);
                len += sep.len + value.len;
                current = try self.host.fieldNextDup(hd, field);
            }
            return buf[0..len];
        }

        /// Sets, adds (add) or, with no value, removes a cookie in target's
        /// Cookie header, which it rewrites as one field.
        fn editCookie(self: *Self, target: Target, name: []const u8, value: ?Value, add: bool) Error!void {
            var change: cookie.Edit = .remove;
            if (value) |v| {
                const bytes = try self.buildValue(v);
                if (!cookie.valueAllowed(bytes)) {
                    return error.InvalidCookieValue;
                }
                change = if (add) .{ .add = bytes } else .{ .set = bytes };
            }
            return self.rewriteCookies(try self.hdr(target), name, change);
        }

        /// Room for a request's Cookie fields joined and for the rewritten
        /// header: a header of up to about half of this can be changed.
        const cookie_buf_len = 32 * 1024;

        /// Apart from editCookie so the buffer is on the stack only while a
        /// cookie changes.
        noinline fn rewriteCookies(self: *Self, hd: Host.Hdr, name: []const u8, change: cookie.Edit) Error!void {
            // With safety on, Zig would fill the buffer with 0xAA on every
            // call; only bytes written are read, and the functions called
            // keep their own safety checks.
            @setRuntimeSafety(false);
            var buf: [cookie_buf_len]u8 = undefined;
            const header = (try self.joinCookies(hd, &buf)) orelse "";
            const out = buf[header.len..];
            const updated = (cookie.edit(out, header, name, change) catch return error.ScratchOverflow) orelse return;
            if (updated.len == 0) {
                return self.removeAll(hd, "Cookie");
            }
            if (try self.host.fieldFind(hd, "Cookie")) |first| {
                defer self.host.fieldRelease(hd, first);
                try self.host.fieldSetValue(hd, first, updated);
                return self.removeDupsAfter(hd, first);
            }
            const field = try self.host.fieldCreate(hd, "Cookie");
            defer self.host.fieldRelease(hd, field);
            self.host.fieldSetValue(hd, field, updated) catch |err| {
                self.discard(hd, field);
                return err;
            };
            self.host.fieldAppend(hd, field) catch |err| {
                self.discard(hd, field);
                return err;
            };
        }

        /// Edits each Set-Cookie field of the target response in turn.
        noinline fn editCookieAttribute(self: *Self, target: Target, name_id: ?plan_mod.StrId, attr: cookie.Attribute, on: bool, value: Value) Error!void {
            // As in rewriteCookies: only bytes written are read.
            @setRuntimeSafety(false);
            var change: cookie.AttributeEdit = .remove;
            if (on) {
                change = .{ .set = "" };
                if (!attr.isFlag()) {
                    const bytes = try self.buildValue(value);
                    if (bytes.len == 0) {
                        return;
                    }
                    if (!cookie.attributeValueAllowed(bytes)) {
                        return error.InvalidCookieValue;
                    }
                    change = .{ .set = bytes };
                }
            }
            const name = if (name_id) |id| try self.str(id) else null;
            const hd = try self.hdr(target);
            var buf: [cookie_buf_len]u8 = undefined;
            var current = try self.host.fieldFind(hd, "Set-Cookie");
            while (current) |field| {
                const next = blk: {
                    defer self.host.fieldRelease(hd, field);
                    const text = try self.host.fieldValue(hd, field);
                    const updated = cookie.editAttribute(&buf, text, name, attr, change) catch return error.ScratchOverflow;
                    if (updated) |u| {
                        try self.host.fieldSetValue(hd, field, u);
                    }
                    break :blk try self.host.fieldNextDup(hd, field);
                };
                current = next;
            }
        }

        /// Built before the query is read: the value may read it.
        noinline fn setQueryParam(self: *Self, name: plan_mod.StrId, value: Value) Error!void {
            const bytes = try self.buildValue(value);
            if (!query.valueAllowed(bytes)) {
                return error.InvalidQueryValue;
            }
            try self.editQuery(.{ .set = .{ .name = try self.str(name), .value = bytes } });
        }

        noinline fn rmQueryParams(self: *Self, names: plan_mod.StrId, keep: bool) Error!void {
            const text = try self.str(names);
            try self.editQuery(if (keep) .{ .keep = text } else .{ .remove = text });
        }

        /// Room for the client request's query after a change: one of up to
        /// this size, less a set parameter, can be changed.
        const query_buf_len = 32 * 1024;

        /// Rewrites the client request URL's query; one the change leaves as
        /// it was is not written, so it doesn't count as a remap. Apart from
        /// execute so the buffer is on the stack only while a query changes.
        noinline fn editQuery(self: *Self, change: query.Edit) Error!void {
            // As in rewriteCookies: only bytes written are read.
            @setRuntimeSafety(false);
            var buf: [query_buf_len]u8 = undefined;
            const hd = try self.hdr(.client_request);
            const url = try self.clientUrl();
            const updated = (query.edit(&buf, try self.host.urlQuery(hd, url), change) catch return error.ScratchOverflow) orelse return;
            try self.host.urlSet(hd, url, .query, updated);
            self.did_remap = true;
        }

        /// Destroys a created field that never got appended. The plan is
        /// already failing, so a destroy failure is not reported; the
        /// detached field is then freed with the message.
        fn discard(self: *Self, hd: Host.Hdr, field: Host.Field) void {
            self.host.fieldDestroy(hd, field) catch {};
        }

        fn removeAll(self: *Self, hd: Host.Hdr, name: []const u8) Error!void {
            try self.removeChain(hd, try self.host.fieldFind(hd, name));
        }

        fn removeDupsAfter(self: *Self, hd: Host.Hdr, first: Host.Field) Error!void {
            try self.removeChain(hd, try self.host.fieldNextDup(hd, first));
        }

        /// Destroys start and every duplicate after it. Takes ownership of
        /// start's handle, so every handle is released on every path.
        fn removeChain(self: *Self, hd: Host.Hdr, start: ?Host.Field) Error!void {
            var current = start;
            while (current) |field| {
                // Fetch the next duplicate before destroying this one, which
                // unlinks it from the chain.
                const next = self.host.fieldNextDup(hd, field) catch |err| {
                    self.host.fieldRelease(hd, field);
                    return err;
                };
                const destroyed = self.host.fieldDestroy(hd, field);
                self.host.fieldRelease(hd, field);
                destroyed catch |err| {
                    if (next) |n| {
                        self.host.fieldRelease(hd, n);
                    }
                    return err;
                };
                current = next;
            }
        }
    };
}

/// Maps a plugin's raw return code the way core does: negative values,
/// including TSREMAP_ERROR, mean no remap. Values core does not define fail
/// the plan rather than being guessed at.
fn remapStatusFrom(raw: c_int) error{InvalidPluginStatus}!RemapStatus {
    if (raw < 0) {
        return .no_remap;
    }
    return switch (raw) {
        0 => .no_remap,
        1 => .did_remap,
        2 => .no_remap_stop,
        3 => .did_remap_stop,
        else => error.InvalidPluginStatus,
    };
}

fn matches(match: Match, subject: []const u8, expected: []const u8) bool {
    return switch (match.kind) {
        .exists => true,
        .equals => if (match.nocase) std.ascii.eqlIgnoreCase(subject, expected) else std.mem.eql(u8, subject, expected),
        .prefix => if (match.nocase) std.ascii.startsWithIgnoreCase(subject, expected) else std.mem.startsWith(u8, subject, expected),
        .suffix => if (match.nocase) std.ascii.endsWithIgnoreCase(subject, expected) else std.mem.endsWith(u8, subject, expected),
        .contains => if (match.nocase) contains(subject, expected, true) else contains(subject, expected, false),
        // testSubject, evalIp and inSet handle these and never get here.
        .regex, .cidr, .one_of => false,
    };
}

/// Whether haystack contains needle, with ignore_case comparing ASCII letters
/// without regard to case. Scans 16 bytes at a time for the needle's first
/// byte, in either case, and compares the rest only where it occurs. On
/// header-sized values this beats std.mem.indexOf, which builds a skip table
/// on every call, as well as comparing at every position.
fn contains(haystack: []const u8, needle: []const u8, comptime ignore_case: bool) bool {
    if (needle.len == 0) {
        return true;
    }
    if (haystack.len < needle.len) {
        return false;
    }
    const first = if (ignore_case) std.ascii.toLower(needle[0]) else needle[0];
    // For a lowercase letter, c | 0x20 == first exactly when c is that letter
    // in either case; any other byte must match as it is.
    const fold: u8 = if (ignore_case and std.ascii.isLower(first)) 0x20 else 0;
    const eql = if (ignore_case) std.ascii.eqlIgnoreCase else eqlBytes;
    const rest = needle[1..];
    const starts = haystack.len - needle.len + 1;
    const lanes = 16;
    const Block = @Vector(lanes, u8);
    var i: usize = 0;
    while (i + lanes <= starts) : (i += lanes) {
        const block: Block = haystack[i..][0..lanes].*;
        var hits: u16 = @bitCast((block | @as(Block, @splat(fold))) == @as(Block, @splat(first)));
        while (hits != 0) : (hits &= hits - 1) {
            const at = i + @ctz(hits);
            if (eql(haystack[at + 1 ..][0..rest.len], rest)) {
                return true;
            }
        }
    }
    while (i < starts) : (i += 1) {
        if (haystack[i] | fold == first and eql(haystack[i + 1 ..][0..rest.len], rest)) {
            return true;
        }
    }
    return false;
}

fn eqlBytes(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

/// The definition contains must agree with; used by its test.
fn containsIgnoreCaseSlow(haystack: []const u8, needle: []const u8) bool {
    if (haystack.len < needle.len) {
        return false;
    }
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i..][0..needle.len], needle)) {
            return true;
        }
    }
    return false;
}

test "contains agrees with comparing at every position" {
    try std.testing.expect(contains("Hello World", "o w", true));
    try std.testing.expect(contains("abc", "", true));
    try std.testing.expect(!contains("ab", "abc", true));
    try std.testing.expect(!contains("Hello World", "o w", false));
    try std.testing.expect(contains("Hello World", "o W", false));
    // A match in the last position, past the 16-byte blocks.
    try std.testing.expect(contains("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxBoT", "bot", true));
    // '`' is '@' with 0x20 set; a needle that starts with a non-letter must
    // match that byte exactly.
    try std.testing.expect(!contains("xxxxxxxxxxxxxxxxxxxx@", "`", true));

    // Agrees with comparing at every position on random text drawn from a
    // small alphabet that mixes case, so that partial matches are common.
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const random = prng.random();
    const alphabet = "aAbB@`[{01";
    var haystack: [80]u8 = undefined;
    var needle: [5]u8 = undefined;
    for (0..20_000) |_| {
        const h = haystack[0..random.uintAtMost(usize, haystack.len)];
        const n = needle[0..random.uintAtMost(usize, needle.len)];
        for (h) |*c| c.* = alphabet[random.uintLessThan(usize, alphabet.len)];
        for (n) |*c| c.* = alphabet[random.uintLessThan(usize, alphabet.len)];
        try std.testing.expectEqual(containsIgnoreCaseSlow(h, n), contains(h, n, true));
        try std.testing.expectEqual(std.mem.indexOf(u8, h, n) != null, contains(h, n, false));
    }
}
