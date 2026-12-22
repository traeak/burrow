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

//! An in-memory stand-in for the ATS header and remap APIs, for testing the
//! interpreter without traffic_server.
//!
//! It behaves like the MIME API where the interpreter depends on it: field
//! lookup is case-insensitive, created fields are invisible until appended,
//! and every handle must be released once. It also lets a test make any
//! fallible call fail, and records handle misuse instead of crashing so a
//! test can assert on it.

const std = @import("std");
const cast = @import("cast").cast;
const plan = @import("plan.zig");
const interp = @import("interp.zig");

const Allocator = std.mem.Allocator;
const Target = plan.Target;

pub const MockHost = @This();

pub const Error = error{HostFailure};

pub const Hdr = struct { target: Target, handle: u32 };
pub const Field = struct { entry: u32, handle: u32 };
pub const Url = struct { handle: u32 };

const Entry = struct {
    id: u32,
    name: []u8,
    value: []u8,
    /// Appended to the header; only linked fields are visible to lookups.
    linked: bool,
};

const Message = struct {
    entries: std.ArrayList(Entry) = .empty,
    method: []const u8 = "GET",
    host: []const u8 = "example.com",
    /// Without the leading slash, as TSUrlPathGet returns it.
    path: []const u8 = "",
    query: []const u8 = "",
    scheme: []const u8 = "http",
    port: u16 = 80,
    status: u16 = 200,
    reason: []const u8 = "OK",
};

const target_count = std.meta.tags(Target).len;

gpa: Allocator,
messages: [target_count]Message = @splat(.{}),
next_id: u32 = 1,

/// Handles acquired and not yet released.
open_handles: std.ArrayList(u32) = .empty,
/// Releases of handles that were not open.
bad_releases: usize = 0,
/// Calls on a field whose entry was destroyed, other than release.
use_after_destroy: usize = 0,

/// Fallible calls made so far. When it reaches fail_at, that call fails.
calls: usize = 0,
fail_at: ?usize = null,

/// Results returned by successive call_plugin ops, by plugin index.
plugin_results: []const interp.PluginResult = &.{},
plugins_called: std.ArrayList(u16) = .empty,
/// A field each called plugin adds to the client request, as a plugin
/// that changes the request does.
plugin_adds: ?struct { name: []const u8, value: []const u8 } = null,

/// Copies of values URL setters stored, freed with the host.
url_values: std.ArrayList([]u8) = .empty,

/// What addr(.client) returns, by setIpSource's source: the connection's
/// address, the PROXY protocol header's and a plugin's verified one.
client_addr: ?interp.ConnAddr = null,
proxy_addr: ?interp.ConnAddr = null,
plugin_addr: ?interp.ConnAddr = null,
/// What addr returns for the other addresses.
local_addr: ?interp.ConnAddr = null,
server_addr: ?interp.ConnAddr = null,
outbound_addr: ?interp.ConnAddr = null,
/// What txnText() returns, by plan.TxnText; null for text the
/// transaction lacks.
txn_texts: [@typeInfo(plan.TxnText).@"enum".field_names.len]?[]const u8 = @splat(null),
/// Whether each control is on, by plan.HttpCntl, as httpCntl() reads it
/// and setHttpCntl changes it.
http_cntl_on: [@typeInfo(plan.HttpCntl).@"enum".field_names.len]bool = @splat(false),
/// Whether each checked file is readable, by index.
files_readable: [plan.max_checks]bool = @splat(false),
/// Each geolocation database's text fields for the client, indexed by
/// plan.GeoText, and its ASN; null where the entry lacks one.
geo_text: [plan.max_geo_dbs][@typeInfo(plan.GeoText).@"enum".field_names.len]?[]const u8 = @splat(@splat(null)),
geo_asn: [plan.max_geo_dbs]?u64 = @splat(null),
/// Each geolocation database's flags for the client.
geo_flags: [plan.max_geo_dbs]std.EnumSet(plan.GeoFlag) = @splat(.empty),
ip_source: plan.IpSource = .peer,
/// Backs plugin_addr's text after setEffectiveAddress.
effective_text: [64]u8 = undefined,

/// What now() returns: seconds since 1970 UTC; now_calls counts the reads.
now_seconds: i64 = 0,
now_calls: usize = 0,
/// How many times fieldFind looked a field up.
field_finds: usize = 0,
/// How many times urlPath read the path.
path_reads: usize = 0,
/// What cacheStatus() returns.
cache_status: []const u8 = "none",
/// How many times increment() added to each counter, by index.
counts: [8]u32 = @splat(0),
/// The strategy setStrategy last set, by index; null after a clear, and
/// strategy_set is false until the first call.
strategy: ?u16 = null,
strategy_set: bool = false,
/// The key setCacheKey set, copied; as in core, a later call keeps the
/// first. cache_key_calls counts every call.
cache_key: std.ArrayList(u8) = .empty,
cache_key_calls: usize = 0,
/// The key setParentKey set, copied; a later call keeps the first, as
/// burrow does. parent_key_calls counts every call.
parent_key: std.ArrayList(u8) = .empty,
parent_key_calls: usize = 0,
/// The states, by index; set ones are owned copies, which, as the request
/// arena's do, last until deinit.
states: [64]?[]u8 = @splat(null),
state_copies: std.ArrayList([]u8) = .empty,
/// Every DSCP setDscp set, in order.
dscps: std.ArrayList(u6) = .empty,
/// Every mark setMark set, in order.
marks: std.ArrayList(u32) = .empty,
/// Every algorithm setCongestionControl set, in order; the plan's strings.
congestion_controls: std.ArrayList([]const u8) = .empty,
/// What cacheKey() returns: the key the cache lookup used, or null.
lookup_key: ?[]const u8 = null,
/// What txnNumber() returns, by plan.TxnNumber; null for one the
/// transaction lacks.
txn_numbers: [@typeInfo(plan.TxnNumber).@"enum".field_names.len]?u64 = .{ 7, 3, 1, 0, 51234, 443, null, 0, null, null, null, null },
/// The client session's word of session fields, which a test can carry
/// from one transaction's host to the next.
session_word: u64 = 0,
/// What processId() returns.
process_id: []const u8 = "8f0e7a52-5d1c-4a8e-9b1a-2c3d4e5f6a7b",
/// What random() returns, in order, each reduced below its n; 0 once they
/// run out.
random_values: []const u16 = &.{},
random_calls: usize = 0,

/// The last redirect, with its location copied.
redirect_status: ?u16 = null,
redirect_location: std.ArrayList(u8) = .empty,

/// The last setBody, with its body and type copied.
body_status: ?u16 = null,
body: std.ArrayList(u8) = .empty,
content_type: std.ArrayList(u8) = .empty,

/// The last setBodyFrom, with its URL and type copied; null type when
/// the call had none.
body_from: std.ArrayList(u8) = .empty,
body_from_type: ?std.ArrayList(u8) = null,

/// Each setOriginTimeout call, in order.
origin_timeouts: std.ArrayList(struct { plan.OriginTimeout, u32 }) = .empty,
/// Each setHttpCntl call, in order.
http_cntls: std.ArrayList(struct { plan.HttpCntl, bool }) = .empty,
/// How many times setDebug was called.
debug_calls: usize = 0,
/// Each setConfig call, in order.
configs_set: std.ArrayList(struct { index: u16, value: interp.ConfigArg }) = .empty,

failed_transaction: bool = false,
errors_recorded: usize = 0,
last_error: ?anyerror = null,
last_error_op: ?usize = null,

pub fn init(gpa: Allocator) MockHost {
    return .{ .gpa = gpa };
}

pub fn deinit(self: *MockHost) void {
    for (&self.messages) |*msg| {
        for (msg.entries.items) |e| {
            self.gpa.free(e.name);
            self.gpa.free(e.value);
        }
        msg.entries.deinit(self.gpa);
    }
    self.open_handles.deinit(self.gpa);
    self.dscps.deinit(self.gpa);
    self.marks.deinit(self.gpa);
    self.congestion_controls.deinit(self.gpa);
    self.http_cntls.deinit(self.gpa);
    self.origin_timeouts.deinit(self.gpa);
    for (self.state_copies.items) |c| self.gpa.free(c);
    self.state_copies.deinit(self.gpa);
    self.cache_key.deinit(self.gpa);
    self.parent_key.deinit(self.gpa);
    self.plugins_called.deinit(self.gpa);
    self.configs_set.deinit(self.gpa);
    for (self.url_values.items) |v| {
        self.gpa.free(v);
    }
    self.url_values.deinit(self.gpa);
    self.redirect_location.deinit(self.gpa);
    self.body.deinit(self.gpa);
    self.content_type.deinit(self.gpa);
    self.body_from.deinit(self.gpa);
    if (self.body_from_type) |*t| {
        t.deinit(self.gpa);
    }
}

/// Adds a linked field, as if the message arrived with it.
pub fn addField(self: *MockHost, target: Target, name: []const u8, value: []const u8) !void {
    const msg = &self.messages[@backingInt(target)];
    try msg.entries.append(self.gpa, .{
        .id = self.newId(),
        .name = try self.gpa.dupe(u8, name),
        .value = try self.gpa.dupe(u8, value),
        .linked = true,
    });
}

/// The values of every linked field named name, in header order.
pub fn values(self: *MockHost, target: Target, name: []const u8, out: [][]const u8) [][]const u8 {
    var n: usize = 0;
    for (self.messages[@backingInt(target)].entries.items) |e| {
        if (e.linked and std.ascii.eqlIgnoreCase(e.name, name) and n < out.len) {
            out[n] = e.value;
            n += 1;
        }
    }
    return out[0..n];
}

/// Created fields that were never appended, across all messages.
pub fn detachedCount(self: *const MockHost) usize {
    var n: usize = 0;
    for (self.messages) |msg| {
        for (msg.entries.items) |e| {
            if (!e.linked) {
                n += 1;
            }
        }
    }
    return n;
}

fn newId(self: *MockHost) u32 {
    const id = self.next_id;
    self.next_id += 1;
    return id;
}

fn tick(self: *MockHost) Error!void {
    const n = self.calls;
    self.calls += 1;
    if (self.fail_at) |f| {
        if (n == f) {
            return error.HostFailure;
        }
    }
}

fn acquire(self: *MockHost) Error!u32 {
    const h = self.newId();
    self.open_handles.append(self.gpa, h) catch return error.HostFailure;
    return h;
}

fn release(self: *MockHost, handle: u32) void {
    for (self.open_handles.items, 0..) |h, i| {
        if (h == handle) {
            _ = self.open_handles.swapRemove(i);
            return;
        }
    }
    self.bad_releases += 1;
}

fn entries(self: *MockHost, hdr: Hdr) *std.ArrayList(Entry) {
    return &self.messages[@backingInt(hdr.target)].entries;
}

fn entryIndex(self: *MockHost, hdr: Hdr, field: Field) ?usize {
    for (self.entries(hdr).items, 0..) |e, i| {
        if (e.id == field.entry) {
            return i;
        }
    }
    self.use_after_destroy += 1;
    return null;
}

fn findFrom(self: *MockHost, hdr: Hdr, name: []const u8, start: usize) Error!?Field {
    for (self.entries(hdr).items[start..]) |e| {
        if (e.linked and std.ascii.eqlIgnoreCase(e.name, name)) {
            return .{ .entry = e.id, .handle = try self.acquire() };
        }
    }
    return null;
}

pub fn hdrGet(self: *MockHost, target: Target) Error!Hdr {
    try self.tick();
    return .{ .target = target, .handle = try self.acquire() };
}

pub fn hdrRelease(self: *MockHost, hdr: Hdr) void {
    self.release(hdr.handle);
}

pub fn fieldFind(self: *MockHost, hdr: Hdr, name: []const u8) Error!?Field {
    try self.tick();
    self.field_finds += 1;
    return self.findFrom(hdr, name, 0);
}

pub fn fieldNextDup(self: *MockHost, hdr: Hdr, field: Field) Error!?Field {
    try self.tick();
    const i = self.entryIndex(hdr, field) orelse return error.HostFailure;
    return self.findFrom(hdr, self.entries(hdr).items[i].name, i + 1);
}

pub fn fieldRelease(self: *MockHost, hdr: Hdr, field: Field) void {
    _ = hdr;
    self.release(field.handle);
}

pub fn fieldValue(self: *MockHost, hdr: Hdr, field: Field) Error![]const u8 {
    try self.tick();
    const i = self.entryIndex(hdr, field) orelse return error.HostFailure;
    return self.entries(hdr).items[i].value;
}

pub fn fieldCreate(self: *MockHost, hdr: Hdr, name: []const u8) Error!Field {
    try self.tick();
    const owned_name = self.gpa.dupe(u8, name) catch return error.HostFailure;
    const id = self.newId();
    self.entries(hdr).append(self.gpa, .{ .id = id, .name = owned_name, .value = &.{}, .linked = false }) catch {
        self.gpa.free(owned_name);
        return error.HostFailure;
    };
    // The entry owns the name from here, so a failure below must not free it.
    return .{ .entry = id, .handle = try self.acquire() };
}

pub fn fieldSetValue(self: *MockHost, hdr: Hdr, field: Field, value: []const u8) Error!void {
    try self.tick();
    const i = self.entryIndex(hdr, field) orelse return error.HostFailure;
    const copy = self.gpa.dupe(u8, value) catch return error.HostFailure;
    const e = &self.entries(hdr).items[i];
    self.gpa.free(e.value);
    e.value = copy;
}

pub fn fieldAppend(self: *MockHost, hdr: Hdr, field: Field) Error!void {
    try self.tick();
    const i = self.entryIndex(hdr, field) orelse return error.HostFailure;
    var e = self.entries(hdr).orderedRemove(i);
    e.linked = true;
    self.entries(hdr).appendAssumeCapacity(e);
}

pub fn fieldDestroy(self: *MockHost, hdr: Hdr, field: Field) Error!void {
    try self.tick();
    const i = self.entryIndex(hdr, field) orelse return error.HostFailure;
    const e = self.entries(hdr).orderedRemove(i);
    self.gpa.free(e.name);
    self.gpa.free(e.value);
}

pub fn urlGet(self: *MockHost, hdr: Hdr) Error!Url {
    _ = hdr;
    try self.tick();
    return .{ .handle = try self.acquire() };
}

pub fn urlRelease(self: *MockHost, hdr: Hdr, url: Url) void {
    _ = hdr;
    self.release(url.handle);
}

pub fn urlHost(self: *MockHost, hdr: Hdr, url: Url) Error![]const u8 {
    _ = url;
    try self.tick();
    return self.messages[@backingInt(hdr.target)].host;
}

pub fn urlPath(self: *MockHost, hdr: Hdr, url: Url) Error![]const u8 {
    _ = url;
    try self.tick();
    self.path_reads += 1;
    return self.messages[@backingInt(hdr.target)].path;
}

pub fn urlQuery(self: *MockHost, hdr: Hdr, url: Url) Error![]const u8 {
    _ = url;
    try self.tick();
    return self.messages[@backingInt(hdr.target)].query;
}

pub fn urlScheme(self: *MockHost, hdr: Hdr, url: Url) Error![]const u8 {
    _ = url;
    try self.tick();
    return self.messages[@backingInt(hdr.target)].scheme;
}

pub fn urlPort(self: *MockHost, hdr: Hdr, url: Url) Error!u16 {
    _ = url;
    try self.tick();
    // As TSUrlPortGet: the scheme's default when the URL names no port.
    const msg = self.messages[@backingInt(hdr.target)];
    if (msg.port == 0) {
        return if (std.mem.eql(u8, msg.scheme, "https")) 443 else 80;
    }
    return msg.port;
}

pub fn urlSet(self: *MockHost, hdr: Hdr, url: Url, part: plan.UrlPart, value: []const u8) Error!void {
    _ = url;
    try self.tick();
    const copy = self.gpa.dupe(u8, value) catch return error.HostFailure;
    self.url_values.append(self.gpa, copy) catch {
        self.gpa.free(copy);
        return error.HostFailure;
    };
    const msg = &self.messages[@backingInt(hdr.target)];
    switch (part) {
        .host => msg.host = copy,
        .path => msg.path = copy,
        .query => msg.query = copy,
        .scheme => msg.scheme = copy,
        .port => return error.HostFailure,
    }
}

pub fn addr(self: *MockHost, which: plan.Addr) Error!?interp.ConnAddr {
    try self.tick();
    return switch (which) {
        .client => switch (self.ip_source) {
            .peer => self.client_addr,
            .proxy => self.proxy_addr,
            .plugin => self.plugin_addr,
        },
        .local => self.local_addr,
        .server => self.server_addr,
        .outbound => self.outbound_addr,
    };
}

pub fn txnText(self: *MockHost, which: plan.TxnText) Error!?[]const u8 {
    try self.tick();
    return self.txn_texts[@backingInt(which)];
}

pub fn httpCntl(self: *MockHost, cntl: plan.HttpCntl) Error!bool {
    try self.tick();
    return self.http_cntl_on[@backingInt(cntl)];
}

pub fn fileReadable(self: *MockHost, index: u16) Error!bool {
    try self.tick();
    return self.files_readable[index];
}

pub fn geoText(self: *MockHost, read: plan.GeoRead) Error!?[]const u8 {
    try self.tick();
    return self.geo_text[read.db][@backingInt(read.field)];
}

pub fn geoAsn(self: *MockHost, db: u8) Error!?u64 {
    try self.tick();
    return self.geo_asn[db];
}

pub fn geoFlag(self: *MockHost, read: plan.GeoFlagRead) Error!bool {
    try self.tick();
    return self.geo_flags[read.db].contains(read.flag);
}

pub fn setEffectiveAddress(self: *MockHost, address: plan.Address) Error!void {
    try self.tick();
    var text: std.Io.Writer = .fixed(&self.effective_text);
    if (address.v4) {
        text.print("{d}.{d}.{d}.{d}", .{ address.bytes[0], address.bytes[1], address.bytes[2], address.bytes[3] }) catch return error.HostFailure;
    } else {
        const a: std.Io.net.Ip6Address = .{ .bytes = address.bytes, .port = 0 };
        text.print("{f}", .{a}) catch return error.HostFailure;
    }
    // Ip6Address formats as [address]:port.
    const written = text.buffered();
    const shown = if (address.v4) written else written[1 .. std.mem.lastIndexOfScalar(u8, written, ']') orelse written.len];
    self.plugin_addr = .{ .v4 = address.v4, .bytes = address.bytes, .text = shown };
    self.ip_source = .plugin;
}

pub fn setIpSource(self: *MockHost, source: plan.IpSource) Error!void {
    try self.tick();
    self.ip_source = source;
}

pub fn now(self: *MockHost) Error!i64 {
    try self.tick();
    self.now_calls += 1;
    return self.now_seconds;
}

pub fn increment(self: *MockHost, index: u16) Error!void {
    try self.tick();
    if (self.counts.len <= index) {
        return error.HostFailure;
    }
    self.counts[index] += 1;
}

pub fn setStrategy(self: *MockHost, index: ?u16) Error!void {
    try self.tick();
    self.strategy = index;
    self.strategy_set = true;
}

pub fn txnNumber(self: *MockHost, which: plan.TxnNumber) Error!?u64 {
    try self.tick();
    return self.txn_numbers[@backingInt(which)];
}

pub fn processId(self: *MockHost) Error![]const u8 {
    try self.tick();
    return self.process_id;
}

pub fn random(self: *MockHost, n: u16) Error!u16 {
    try self.tick();
    defer self.random_calls += 1;
    if (self.random_values.len <= self.random_calls) {
        return 0;
    }
    return self.random_values[self.random_calls] % n;
}

pub fn sessionGet(self: *MockHost, field: plan.SessionField) Error!u16 {
    try self.tick();
    return field.get(self.session_word);
}

pub fn sessionSet(self: *MockHost, field: plan.SessionField, value: u16) Error!void {
    try self.tick();
    self.session_word = (self.session_word & ~field.mask()) | (cast(u64, value) << field.shift());
}

pub fn stateGet(self: *MockHost, index: u16) Error!?[]const u8 {
    try self.tick();
    if (index >= self.states.len) return error.HostFailure;
    return self.states[index];
}

pub fn stateSet(self: *MockHost, index: u16, value: ?[]const u8) Error!void {
    try self.tick();
    if (index >= self.states.len) return error.HostFailure;
    const v = value orelse {
        self.states[index] = null;
        return;
    };
    const copy = self.gpa.dupe(u8, v) catch return error.HostFailure;
    self.state_copies.append(self.gpa, copy) catch {
        self.gpa.free(copy);
        return error.HostFailure;
    };
    self.states[index] = copy;
}

pub fn setDscp(self: *MockHost, value: u6) Error!void {
    try self.tick();
    self.dscps.append(self.gpa, value) catch return error.HostFailure;
}

pub fn setMark(self: *MockHost, value: u32) Error!void {
    try self.tick();
    self.marks.append(self.gpa, value) catch return error.HostFailure;
}

pub fn setCongestionControl(self: *MockHost, name: []const u8) Error!void {
    try self.tick();
    self.congestion_controls.append(self.gpa, name) catch return error.HostFailure;
}

pub fn setParentKey(self: *MockHost, key: []const u8) Error!void {
    try self.tick();
    self.parent_key_calls += 1;
    if (self.parent_key_calls == 1) {
        self.parent_key.appendSlice(self.gpa, key) catch return error.HostFailure;
    }
}

pub fn setCacheKey(self: *MockHost, key: []const u8) Error!void {
    try self.tick();
    self.cache_key_calls += 1;
    if (self.cache_key_calls == 1) {
        self.cache_key.appendSlice(self.gpa, key) catch return error.HostFailure;
    }
}

pub fn cacheKey(self: *MockHost, dst: []u8) Error!?usize {
    try self.tick();
    const key = self.lookup_key orelse return null;
    if (dst.len < key.len) {
        return error.HostFailure;
    }
    @memcpy(dst[0..key.len], key);
    return key.len;
}

pub fn cacheStatus(self: *MockHost) Error![]const u8 {
    try self.tick();
    return self.cache_status;
}

pub fn redirect(self: *MockHost, status_code: u16, location: []const u8) Error!void {
    try self.tick();
    self.redirect_location.clearRetainingCapacity();
    self.redirect_location.appendSlice(self.gpa, location) catch return error.HostFailure;
    self.redirect_status = status_code;
}

pub fn setBodyFrom(self: *MockHost, url: []const u8, content_type: ?[]const u8) Error!void {
    try self.tick();
    self.body_from.clearRetainingCapacity();
    self.body_from.appendSlice(self.gpa, url) catch return error.HostFailure;
    if (self.body_from_type) |*t| {
        t.deinit(self.gpa);
        self.body_from_type = null;
    }
    if (content_type) |t| {
        var copy: std.ArrayList(u8) = .empty;
        copy.appendSlice(self.gpa, t) catch return error.HostFailure;
        self.body_from_type = copy;
    }
}

pub fn setBody(self: *MockHost, status_code: u16, body: []const u8, content_type: []const u8) Error!void {
    try self.tick();
    self.body.clearRetainingCapacity();
    self.body.appendSlice(self.gpa, body) catch return error.HostFailure;
    self.content_type.clearRetainingCapacity();
    self.content_type.appendSlice(self.gpa, content_type) catch return error.HostFailure;
    self.body_status = status_code;
}

pub fn urlSetPort(self: *MockHost, hdr: Hdr, url: Url, port: u16) Error!void {
    _ = url;
    try self.tick();
    self.messages[@backingInt(hdr.target)].port = port;
}

pub fn method(self: *MockHost, hdr: Hdr) Error![]const u8 {
    try self.tick();
    return self.messages[@backingInt(hdr.target)].method;
}

pub fn status(self: *MockHost, hdr: Hdr) Error!u16 {
    try self.tick();
    return self.messages[@backingInt(hdr.target)].status;
}

pub fn setStatus(self: *MockHost, hdr: Hdr, code: u16) Error!void {
    try self.tick();
    self.messages[@backingInt(hdr.target)].status = code;
}

pub fn setReason(self: *MockHost, hdr: Hdr, reason: []const u8) Error!void {
    try self.tick();
    const copy = self.gpa.dupe(u8, reason) catch return error.HostFailure;
    self.url_values.append(self.gpa, copy) catch {
        self.gpa.free(copy);
        return error.HostFailure;
    };
    self.messages[@backingInt(hdr.target)].reason = copy;
}

pub fn callPlugin(self: *MockHost, index: u16) Error!interp.PluginResult {
    try self.tick();
    self.plugins_called.append(self.gpa, index) catch return error.HostFailure;
    if (self.plugin_adds) |f| {
        self.addField(.client_request, f.name, f.value) catch return error.HostFailure;
    }
    if (index < self.plugin_results.len) {
        return self.plugin_results[index];
    }
    return .{ .status = 0 };
}

pub fn setConfig(self: *MockHost, index: u16, value: interp.ConfigArg) Error!void {
    try self.tick();
    self.configs_set.append(self.gpa, .{ .index = index, .value = value }) catch return error.HostFailure;
}

pub fn setOriginTimeout(self: *MockHost, kind: plan.OriginTimeout, ms: u32) Error!void {
    try self.tick();
    self.origin_timeouts.append(self.gpa, .{ kind, ms }) catch return error.HostFailure;
}

pub fn setHttpCntl(self: *MockHost, cntl: plan.HttpCntl, on: bool) Error!void {
    try self.tick();
    self.http_cntls.append(self.gpa, .{ cntl, on }) catch return error.HostFailure;
    self.http_cntl_on[@backingInt(cntl)] = on;
}

pub fn setDebug(self: *MockHost) Error!void {
    try self.tick();
    self.debug_calls += 1;
}

pub fn failTransaction(self: *MockHost) void {
    self.failed_transaction = true;
}

pub fn recordError(self: *MockHost, err: anyerror, op_index: usize) void {
    self.errors_recorded += 1;
    self.last_error = err;
    self.last_error_op = op_index;
}
