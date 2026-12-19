//! Reading MaxMind DB files (format 2.0), for `burrow.geoDb`: a binary
//! search tree over the address bits, then a data section of entries, then
//! metadata after a marker. A file is mapped read-only and every offset in
//! it is checked, so a damaged or hostile file gives no entry rather than a
//! read out of bounds.
//!
//! Format: https://maxmind.github.io/MaxMind-DB/

const std = @import("std");
const posix = std.posix;

const metadata_marker = "\xab\xcd\xefMaxMind.com";
/// The metadata is in the file's last 128 KiB.
const metadata_window = 128 * 1024;
/// How deeply maps and arrays may nest when an entry is skipped over;
/// MaxMind's own nest three deep.
const max_depth = 32;

pub const Error = error{ CannotOpen, InvalidDatabase };

/// An entry of a database, by its offset in the data section.
pub const Entry = struct { offset: usize };

pub const Db = struct {
    /// The search tree.
    tree: []const u8,
    /// The data section: entries, and what their pointers point to.
    data: []const u8,
    /// The whole mapped file, unmapped on close; null for bytes the caller
    /// owns (tests).
    mapped: ?[]align(std.heap.page_size_min) const u8 = null,
    node_count: u32,
    /// Bits per record: 24, 28 or 32.
    record_bits: u8,
    /// 4 for IPv4 addresses only, 6 for both, IPv4 under ::/96.
    ip_version: u8,
    /// Where an IPv4 lookup starts in an IPv6 tree: after 96 zero bits.
    ipv4_start: u32,

    /// Maps the file at `path`. It must not be changed in place while
    /// open; replace it by renaming a new one over it.
    pub fn open(path: [*:0]const u8) Error!Db {
        const fd = std.c.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true });
        if (fd < 0) return error.CannotOpen;
        defer _ = std.c.close(fd);
        const end = std.c.lseek(fd, 0, std.c.SEEK.END);
        // Too small for metadata, or too large for this address space.
        if (end < metadata_marker.len or std.math.maxInt(usize) < end) return error.InvalidDatabase;
        const mapped = posix.mmap(null, @intCast(end), .{ .READ = true }, .{ .TYPE = .PRIVATE }, fd, 0) catch return error.CannotOpen;
        var db = init(mapped) catch |err| {
            posix.munmap(mapped);
            return err;
        };
        db.mapped = mapped;
        return db;
    }

    /// Reads a database from `bytes`, which must outlive it.
    pub fn init(bytes: []const u8) error{InvalidDatabase}!Db {
        const window = bytes.len -| metadata_window;
        const marker = window + (std.mem.lastIndexOf(u8, bytes[window..], metadata_marker) orelse return error.InvalidDatabase);
        const meta = bytes[marker + metadata_marker.len ..];
        const major = metaUint(meta, "binary_format_major_version") orelse return error.InvalidDatabase;
        const node_count = metaUint(meta, "node_count") orelse return error.InvalidDatabase;
        const record_bits = metaUint(meta, "record_size") orelse return error.InvalidDatabase;
        const ip_version = metaUint(meta, "ip_version") orelse return error.InvalidDatabase;
        if (major != 2 or (record_bits != 24 and record_bits != 28 and record_bits != 32)) return error.InvalidDatabase;
        if (ip_version != 4 and ip_version != 6) return error.InvalidDatabase;
        if (node_count == 0 or std.math.maxInt(u32) < node_count) return error.InvalidDatabase;
        // Two records a node, then 16 zero bytes before the data section.
        const tree_size = std.math.mul(usize, @intCast(node_count), @as(usize, @intCast(record_bits)) / 4) catch return error.InvalidDatabase;
        if (marker < tree_size or marker - tree_size < 16) return error.InvalidDatabase;
        var db: Db = .{
            .tree = bytes[0..tree_size],
            .data = bytes[tree_size + 16 .. marker],
            .node_count = @intCast(node_count),
            .record_bits = @intCast(record_bits),
            .ip_version = @intCast(ip_version),
            .ipv4_start = 0,
        };
        if (db.ip_version == 6) {
            var node: u32 = 0;
            for (0..96) |_| {
                if (db.node_count <= node) break;
                node = db.record(node, 0);
            }
            db.ipv4_start = node;
        }
        return db;
    }

    pub fn close(db: *Db) void {
        if (db.mapped) |m| posix.munmap(m);
        db.* = undefined;
    }

    /// The node's left (0) or right (1) record; node < node_count.
    fn record(db: *const Db, node: u32, bit: u1) u32 {
        const n: usize = node;
        switch (db.record_bits) {
            24 => {
                const b = db.tree[n * 6 ..][0..6];
                const r = b[@as(usize, bit) * 3 ..][0..3];
                return std.mem.readInt(u24, r, .big);
            },
            28 => {
                const b = db.tree[n * 7 ..][0..7];
                // The middle byte holds the high four bits of each record.
                if (bit == 0) return @as(u32, b[3] >> 4) << 24 | std.mem.readInt(u24, b[0..3], .big);
                return @as(u32, b[3] & 0x0f) << 24 | std.mem.readInt(u24, b[4..7], .big);
            },
            else => {
                const b = db.tree[n * 8 ..][0..8];
                return std.mem.readInt(u32, b[@as(usize, bit) * 4 ..][0..4], .big);
            },
        }
    }

    /// The entry for an address: `bytes` as 16, with an IPv4 address
    /// IPv4-mapped (::ffff:a.b.c.d), or none.
    pub fn lookup(db: *const Db, bytes: [16]u8) ?Entry {
        const mapped = std.mem.eql(u8, bytes[0..12], &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff });
        var node: u32 = 0;
        var bits: []const u8 = &bytes;
        if (mapped) {
            node = if (db.ip_version == 6) db.ipv4_start else 0;
            bits = bytes[12..];
        } else if (db.ip_version == 4) {
            return null;
        }
        for (0..bits.len * 8) |i| {
            if (db.node_count <= node) break;
            const bit: u1 = @truncate(bits[i / 8] >> @intCast(7 - i % 8));
            node = db.record(node, bit);
        }
        // Still in the tree, or at the node count, which marks no entry.
        if (node <= db.node_count) return null;
        // Past the node count by the 16 zero bytes between the tree and
        // the data section; a record pointing into them is damaged.
        const past = node - db.node_count;
        if (past < 16) return null;
        const offset: usize = past - 16;
        if (db.data.len <= offset) return null;
        return .{ .offset = offset };
    }

    /// The text at `path`, a list of map keys, in `entry`; null unless it
    /// is there and a string.
    pub fn text(db: *const Db, entry: Entry, path: []const []const u8) ?[]const u8 {
        const h = valueAt(db.data, entry.offset, path) orelse return null;
        if (h.kind != @backingInt(Kind.string)) return null;
        return body(db.data, h);
    }

    /// The unsigned number at `path` in `entry`; null unless it is there
    /// and an unsigned integer that fits 64 bits.
    pub fn uint(db: *const Db, entry: Entry, path: []const []const u8) ?u64 {
        const h = valueAt(db.data, entry.offset, path) orelse return null;
        return asUint(db.data, h);
    }

    /// The boolean at `path` in `entry`; null unless it is there and one.
    /// Its size is its value, and it has no body.
    pub fn boolean(db: *const Db, entry: Entry, path: []const []const u8) ?bool {
        const h = valueAt(db.data, entry.offset, path) orelse return null;
        if (h.kind != @backingInt(Kind.boolean) or 1 < h.size) return null;
        return h.size == 1;
    }
};

const Kind = enum(u8) {
    pointer = 1,
    string = 2,
    double = 3,
    bytes = 4,
    uint16 = 5,
    uint32 = 6,
    map = 7,
    int32 = 8,
    uint64 = 9,
    uint128 = 10,
    array = 11,
    boolean = 14,
    float = 15,
    _,
};

/// A value's control bytes: its kind, its size (for a pointer, the offset
/// it points to; for a map, its pairs; for an array, its items), and where
/// its body starts.
const Head = struct { kind: u16, size: usize, body: usize };

/// The control bytes of the value at `off` in section `s`.
fn head(s: []const u8, off: usize) ?Head {
    if (s.len <= off) return null;
    const ctrl = s[off];
    var p = off + 1;
    var kind: u16 = ctrl >> 5;
    if (kind == @backingInt(Kind.pointer)) {
        const n: usize = ((ctrl >> 3) & 3) + 1;
        if (s.len < p + n) return null;
        const b = s[p..][0..n];
        const high: usize = ctrl & 7;
        const target: usize = switch (n) {
            1 => high << 8 | b[0],
            2 => (high << 16 | @as(usize, std.mem.readInt(u16, b[0..2], .big))) + 2048,
            3 => (high << 24 | @as(usize, std.mem.readInt(u24, b[0..3], .big))) + 526336,
            else => std.mem.readInt(u32, b[0..4], .big),
        };
        return .{ .kind = kind, .size = target, .body = p + n };
    }
    if (kind == 0) {
        // Extended: the next byte is the kind less 7.
        if (s.len <= p) return null;
        kind = @as(u16, s[p]) + 7;
        p += 1;
    }
    var size: usize = ctrl & 0x1f;
    if (29 <= size) {
        const n = size - 28;
        if (s.len < p + n) return null;
        var v: usize = 0;
        for (s[p..][0..n]) |b| v = v << 8 | b;
        size = switch (n) {
            1 => 29 + v,
            2 => 285 + v,
            else => 65821 + v,
        };
        p += n;
    }
    return .{ .kind = kind, .size = size, .body = p };
}

/// The value at `off`, through a pointer if it is one. A pointer to a
/// pointer is invalid.
fn resolve(s: []const u8, off: usize) ?Head {
    const h = head(s, off) orelse return null;
    if (h.kind != @backingInt(Kind.pointer)) return h;
    const target = head(s, h.size) orelse return null;
    if (target.kind == @backingInt(Kind.pointer)) return null;
    return target;
}

/// A string's or number's bytes.
fn body(s: []const u8, h: Head) ?[]const u8 {
    if (s.len < h.body or s.len - h.body < h.size) return null;
    return s[h.body..][0..h.size];
}

/// Where the value at `off` ends, not following pointers.
fn skip(s: []const u8, off: usize, depth: u8) ?usize {
    if (max_depth <= depth) return null;
    const h = head(s, off) orelse return null;
    switch (h.kind) {
        @backingInt(Kind.pointer) => return h.body,
        @backingInt(Kind.boolean) => return h.body,
        @backingInt(Kind.map), @backingInt(Kind.array) => {
            const items = if (h.kind == @backingInt(Kind.map)) std.math.mul(usize, h.size, 2) catch return null else h.size;
            var p = h.body;
            // Each item is at least a byte, so a size past the section's
            // end fails as soon as the items run out.
            for (0..items) |_| p = skip(s, p, depth + 1) orelse return null;
            return p;
        },
        @backingInt(Kind.string), @backingInt(Kind.double), @backingInt(Kind.bytes), @backingInt(Kind.uint16), @backingInt(Kind.uint32), @backingInt(Kind.int32), @backingInt(Kind.uint64), @backingInt(Kind.uint128), @backingInt(Kind.float) => {
            const b = body(s, h) orelse return null;
            return h.body + b.len;
        },
        else => return null,
    }
}

/// Where the value for `key` in the map at `off` starts; in an array,
/// `key` is the index, in decimal.
fn find(s: []const u8, off: usize, key: []const u8) ?usize {
    const map = resolve(s, off) orelse return null;
    if (map.kind == @backingInt(Kind.array)) {
        const index = std.fmt.parseInt(u32, key, 10) catch return null;
        if (map.size <= index) return null;
        var at = map.body;
        for (0..index) |_| at = skip(s, at, 0) orelse return null;
        return at;
    }
    if (map.kind != @backingInt(Kind.map)) return null;
    var p = map.body;
    for (0..map.size) |_| {
        const k = resolve(s, p) orelse return null;
        if (k.kind != @backingInt(Kind.string)) return null;
        const name = body(s, k) orelse return null;
        p = skip(s, p, 0) orelse return null;
        if (std.mem.eql(u8, name, key)) return p;
        p = skip(s, p, 0) orelse return null;
    }
    return null;
}

/// The value at `path` in the map at `off`.
fn valueAt(s: []const u8, off: usize, path: []const []const u8) ?Head {
    var p = off;
    for (path) |key| p = find(s, p, key) orelse return null;
    return resolve(s, p);
}

fn asUint(s: []const u8, h: Head) ?u64 {
    switch (h.kind) {
        @backingInt(Kind.uint16), @backingInt(Kind.uint32), @backingInt(Kind.uint64), @backingInt(Kind.uint128) => {},
        else => return null,
    }
    const b = body(s, h) orelse return null;
    if (8 < b.len) return null;
    var v: u64 = 0;
    for (b) |x| v = v << 8 | x;
    return v;
}

/// A number in the metadata map, which starts the metadata section and
/// whose pointers are relative to it.
fn metaUint(meta: []const u8, key: []const u8) ?u64 {
    const h = valueAt(meta, 0, &.{key}) orelse return null;
    return asUint(meta, h);
}

/// Builds databases for tests, as MaxMind's writer lays them out.
pub const testing = struct {
    const Allocator = std.mem.Allocator;

    /// A value's control bytes, for kind and size (not a pointer's).
    pub fn control(out: *std.ArrayList(u8), gpa: Allocator, kind: u8, size: usize) !void {
        const lead: u8, const extra: []const u8 = if (size < 29)
            .{ @intCast(size), &.{} }
        else if (size < 285)
            .{ 29, &.{@intCast(size - 29)} }
        else if (size < 65821)
            .{ 30, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(size - 285))) }
        else
            .{ 31, std.mem.toBytes(std.mem.nativeToBig(u32, @intCast(size - 65821)))[1..] };
        if (kind <= 7) {
            try out.append(gpa, kind << 5 | lead);
        } else {
            try out.appendSlice(gpa, &.{ lead, kind - 7 });
        }
        try out.appendSlice(gpa, extra);
    }

    pub fn string(out: *std.ArrayList(u8), gpa: Allocator, s: []const u8) !void {
        try control(out, gpa, 2, s.len);
        try out.appendSlice(gpa, s);
    }

    /// An unsigned integer of `kind` (5 uint16, 6 uint32, 9 uint64).
    pub fn uint(out: *std.ArrayList(u8), gpa: Allocator, kind: u8, v: u64) !void {
        const all = std.mem.toBytes(std.mem.nativeToBig(u64, v));
        const lead = std.mem.indexOfNone(u8, &all, &.{0}) orelse all.len;
        try control(out, gpa, kind, all.len - lead);
        try out.appendSlice(gpa, all[lead..]);
    }

    /// A pointer to `target` in the data section, in the shortest form.
    pub fn pointer(out: *std.ArrayList(u8), gpa: Allocator, target: usize) !void {
        if (target < 2048) {
            try out.appendSlice(gpa, &.{ 1 << 5 | @as(u8, @intCast(target >> 8)), @truncate(target) });
        } else if (target < 2048 + (1 << 19)) {
            const v = target - 2048;
            try out.appendSlice(gpa, &.{ 1 << 5 | 1 << 3 | @as(u8, @intCast(v >> 16)), @truncate(v >> 8), @truncate(v) });
        } else {
            const v = target - 526336;
            try out.appendSlice(gpa, &.{ 1 << 5 | 2 << 3 | @as(u8, @intCast(v >> 24)), @truncate(v >> 16), @truncate(v >> 8), @truncate(v) });
        }
    }

    /// A network and the data-section offset of its entry.
    pub const Network = struct { addr: [16]u8, prefix: u8, entry: usize };

    /// A database over `networks` (none overlapping, prefixes in bits of
    /// the 16-byte address) with `data` as its data section.
    pub fn build(gpa: Allocator, networks: []const Network, data: []const u8, record_bits: u8, ip_version: u8) ![]u8 {
        const Rec = union(enum) { empty, node: u32, entry: usize };
        var nodes: std.ArrayList([2]Rec) = .empty;
        defer nodes.deinit(gpa);
        try nodes.append(gpa, .{ .empty, .empty });
        // An IPv4 tree holds the last 32 bits only.
        const skip_bits: u8 = if (ip_version == 4) 96 else 0;
        for (networks) |n| {
            var node: u32 = 0;
            for (skip_bits..n.prefix) |i| {
                const bit: u1 = @truncate(n.addr[i / 8] >> @intCast(7 - i % 8));
                if (i + 1 == n.prefix) {
                    nodes.items[node][bit] = .{ .entry = n.entry };
                    break;
                }
                switch (nodes.items[node][bit]) {
                    .node => |next| node = next,
                    else => {
                        try nodes.append(gpa, .{ .empty, .empty });
                        const next: u32 = @intCast(nodes.items.len - 1);
                        nodes.items[node][bit] = .{ .node = next };
                        node = next;
                    },
                }
            }
        }
        const count: u32 = @intCast(nodes.items.len);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        for (nodes.items) |pair| {
            var v: [2]u32 = undefined;
            for (pair, &v) |r, *x| x.* = switch (r) {
                .empty => count,
                .node => |n| n,
                .entry => |e| count + 16 + @as(u32, @intCast(e)),
            };
            switch (record_bits) {
                24 => for (v) |x| try out.appendSlice(gpa, std.mem.toBytes(std.mem.nativeToBig(u32, x))[1..]),
                28 => {
                    const l = std.mem.toBytes(std.mem.nativeToBig(u32, v[0]));
                    const r = std.mem.toBytes(std.mem.nativeToBig(u32, v[1]));
                    try out.appendSlice(gpa, &.{ l[1], l[2], l[3], l[0] << 4 | r[0], r[1], r[2], r[3] });
                },
                else => for (v) |x| try out.appendSlice(gpa, &std.mem.toBytes(std.mem.nativeToBig(u32, x))),
            }
        }
        try out.appendNTimes(gpa, 0, 16);
        try out.appendSlice(gpa, data);
        try out.appendSlice(gpa, metadata_marker);
        // With the keys libmaxminddb requires, so its tools read these too.
        try control(&out, gpa, 7, 9);
        try string(&out, gpa, "binary_format_major_version");
        try uint(&out, gpa, 5, 2);
        try string(&out, gpa, "binary_format_minor_version");
        try uint(&out, gpa, 5, 0);
        try string(&out, gpa, "build_epoch");
        try uint(&out, gpa, 9, 1700000000);
        try string(&out, gpa, "languages");
        try control(&out, gpa, 11, 1);
        try string(&out, gpa, "en");
        try string(&out, gpa, "description");
        try control(&out, gpa, 7, 1);
        try string(&out, gpa, "en");
        try string(&out, gpa, "burrow test database");
        try string(&out, gpa, "node_count");
        try uint(&out, gpa, 6, count);
        try string(&out, gpa, "record_size");
        try uint(&out, gpa, 5, record_bits);
        try string(&out, gpa, "ip_version");
        try uint(&out, gpa, 5, ip_version);
        try string(&out, gpa, "database_type");
        try string(&out, gpa, "burrow-test");
        return out.toOwnedSlice(gpa);
    }

    /// `text` (an address) as 16 bytes, IPv4 mapped.
    pub fn addr(text: []const u8) [16]u8 {
        if (std.Io.net.Ip4Address.parse(text, 0)) |a| {
            var b: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0 };
            @memcpy(b[12..], &a.bytes);
            return b;
        } else |_| {}
        return (std.Io.net.Ip6Address.parse(text, 0) catch unreachable).bytes;
    }
};

const t = std.testing;

/// Two entries in the data section: MaxMind's nested layout at 0, sharing
/// its continent by a pointer, and a flat layout after it; returns the data
/// and where the flat entry starts.
fn sampleData(gpa: std.mem.Allocator) !struct { []u8, usize } {
    var d: std.ArrayList(u8) = .empty;
    errdefer d.deinit(gpa);
    const T = testing;
    // 0: {"continent": {"code": "NA"}, "country": {"iso_code": "US"}}
    try T.control(&d, gpa, 7, 2);
    try T.string(&d, gpa, "continent");
    const continent = d.items.len;
    try T.control(&d, gpa, 7, 1);
    try T.string(&d, gpa, "code");
    try T.string(&d, gpa, "NA");
    try T.string(&d, gpa, "country");
    try T.control(&d, gpa, 7, 1);
    try T.string(&d, gpa, "iso_code");
    try T.string(&d, gpa, "US");
    // A second nested entry whose continent is the first's, by pointer, and
    // whose key "country" is too.
    const second = d.items.len;
    try T.control(&d, gpa, 7, 3);
    try T.string(&d, gpa, "names");
    try T.control(&d, gpa, 11, 2);
    try T.string(&d, gpa, "a");
    try T.string(&d, gpa, "b");
    try T.string(&d, gpa, "continent");
    try T.pointer(&d, gpa, continent);
    try T.pointer(&d, gpa, std.mem.indexOf(u8, d.items, "\x47country").?);
    try T.control(&d, gpa, 7, 1);
    try T.string(&d, gpa, "iso_code");
    try T.string(&d, gpa, "CA");
    // Flat, with the ASN fields.
    const flat = d.items.len;
    try T.control(&d, gpa, 7, 4);
    try T.string(&d, gpa, "country_code");
    try T.string(&d, gpa, "DE");
    try T.string(&d, gpa, "continent");
    try T.string(&d, gpa, "EU");
    try T.string(&d, gpa, "autonomous_system_number");
    try T.uint(&d, gpa, 6, 64500);
    try T.string(&d, gpa, "autonomous_system_organization");
    try T.string(&d, gpa, "Example Net");
    _ = second;
    return .{ try d.toOwnedSlice(gpa), flat };
}

test "lookups follow the tree for every record size, and IPv4 in both trees" {
    const gpa = t.allocator;
    const data, const flat = try sampleData(gpa);
    defer gpa.free(data);
    const second = std.mem.indexOf(u8, data, "\xe3\x45names").?;
    const T = testing;
    const v6 = [_]T.Network{
        .{ .addr = T.addr("127.0.0.0"), .prefix = 96 + 8, .entry = 0 },
        .{ .addr = T.addr("192.0.2.0"), .prefix = 96 + 24, .entry = second },
        .{ .addr = T.addr("2001:db8::"), .prefix = 32, .entry = flat },
    };
    // An IPv6 tree's IPv4 networks are under ::/96, not ::ffff:0:0/96.
    var v6_tree = v6;
    for (v6_tree[0..2]) |*n| @memset(n.addr[10..12], 0);
    const Case = struct { address: []const u8, country: ?[]const u8, continent: ?[]const u8 };
    const cases = [_]Case{
        .{ .address = "127.0.0.1", .country = "US", .continent = "NA" },
        .{ .address = "127.255.255.255", .country = "US", .continent = "NA" },
        .{ .address = "192.0.2.77", .country = "CA", .continent = "NA" },
        .{ .address = "10.0.0.1", .country = null, .continent = null },
        .{ .address = "2001:db8::1", .country = null, .continent = "EU" },
        .{ .address = "2001:db9::1", .country = null, .continent = null },
    };
    for ([_]u8{ 24, 28, 32 }) |bits| {
        for ([_]u8{ 4, 6 }) |version| {
            const bytes = try T.build(gpa, if (version == 6) &v6_tree else v6[0..2], data, bits, version);
            defer gpa.free(bytes);
            const db = try Db.init(bytes);
            for (cases) |c| {
                errdefer std.debug.print("record size {d}, IPv{d}, {s}\n", .{ bits, version, c.address });
                const ipv6_only = std.mem.indexOfScalar(u8, c.address, ':') != null;
                const entry = db.lookup(T.addr(c.address)) orelse {
                    try t.expect(c.continent == null or (ipv6_only and version == 4));
                    continue;
                };
                try t.expect(!(ipv6_only and version == 4));
                const country = db.text(entry, &.{ "country", "iso_code" });
                try t.expectEqualDeep(c.country, country);
                const continent = db.text(entry, &.{ "continent", "code" }) orelse db.text(entry, &.{"continent"});
                try t.expectEqualDeep(c.continent, continent);
            }
        }
    }
}

test "a path goes through arrays by index" {
    var arena: std.heap.ArenaAllocator = .init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const T = testing;
    // {"subdivisions": [{"iso_code": "ENG"}, {"iso_code": "WBK"}]}
    var d: std.ArrayList(u8) = .empty;
    try T.control(&d, a, 7, 1);
    try T.string(&d, a, "subdivisions");
    try T.control(&d, a, 11, 2);
    for ([_][]const u8{ "ENG", "WBK" }) |code| {
        try T.control(&d, a, 7, 1);
        try T.string(&d, a, "iso_code");
        try T.string(&d, a, code);
    }
    const db = try Db.init(try T.build(a, &.{.{ .addr = T.addr("192.0.2.0"), .prefix = 120, .entry = 0 }}, d.items, 24, 4));
    const e = db.lookup(T.addr("192.0.2.1")).?;
    try t.expectEqualStrings("ENG", db.text(e, &.{ "subdivisions", "0", "iso_code" }).?);
    try t.expectEqualStrings("WBK", db.text(e, &.{ "subdivisions", "1", "iso_code" }).?);
    for ([_][]const u8{ "2", "-1", "x", "" }) |i| try t.expectEqual(null, db.text(e, &.{ "subdivisions", i, "iso_code" }));
}

test "fields are read by kind: text, numbers, and nothing for the wrong kind" {
    const gpa = t.allocator;
    const data, const flat = try sampleData(gpa);
    defer gpa.free(data);
    const T = testing;
    const nets = [_]T.Network{.{ .addr = T.addr("2001:db8::"), .prefix = 32, .entry = flat }};
    const bytes = try T.build(gpa, &nets, data, 24, 6);
    defer gpa.free(bytes);
    const db = try Db.init(bytes);
    const e = db.lookup(T.addr("2001:db8::5")).?;
    try t.expectEqualStrings("DE", db.text(e, &.{"country_code"}).?);
    try t.expectEqualStrings("Example Net", db.text(e, &.{"autonomous_system_organization"}).?);
    try t.expectEqual(@as(?u64, 64500), db.uint(e, &.{"autonomous_system_number"}));
    // A number read as text, text as a number, a map's missing key, and a
    // path through a string.
    try t.expectEqual(@as(?[]const u8, null), db.text(e, &.{"autonomous_system_number"}));
    try t.expectEqual(@as(?u64, null), db.uint(e, &.{"country_code"}));
    try t.expectEqual(@as(?[]const u8, null), db.text(e, &.{"city"}));
    try t.expectEqual(@as(?[]const u8, null), db.text(e, &.{ "country_code", "x" }));
}

test "booleans: true, false, missing, and nothing for another kind" {
    const gpa = t.allocator;
    const T = testing;
    var d: std.ArrayList(u8) = .empty;
    defer d.deinit(gpa);
    try T.control(&d, gpa, 7, 5);
    try T.string(&d, gpa, "yes");
    try T.control(&d, gpa, 14, 1);
    try T.string(&d, gpa, "no");
    try T.control(&d, gpa, 14, 0);
    try T.string(&d, gpa, "one");
    try T.uint(&d, gpa, 5, 1);
    try T.string(&d, gpa, "bad");
    try T.control(&d, gpa, 14, 2);
    // Read past the booleans before it, which have no body.
    try T.string(&d, gpa, "last");
    try T.control(&d, gpa, 14, 1);
    const nets = [_]T.Network{.{ .addr = T.addr("127.0.0.0"), .prefix = 96 + 8, .entry = 0 }};
    const bytes = try T.build(gpa, &nets, d.items, 24, 4);
    defer gpa.free(bytes);
    const db = try Db.init(bytes);
    const e = db.lookup(T.addr("127.0.0.1")).?;
    for ([_]struct { []const u8, ?bool }{ .{ "yes", true }, .{ "no", false }, .{ "one", null }, .{ "bad", null }, .{ "last", true }, .{ "missing", null } }) |c| {
        errdefer std.debug.print("field {s}\n", .{c[0]});
        try t.expectEqual(c[1], db.boolean(e, &.{c[0]}));
    }
    try t.expectEqual(@as(?u64, null), db.uint(e, &.{"yes"}));
}

test "damaged files are refused or give nothing, never a read past the end" {
    const gpa = t.allocator;
    const data, _ = try sampleData(gpa);
    defer gpa.free(data);
    const T = testing;
    const nets = [_]T.Network{.{ .addr = T.addr("127.0.0.0"), .prefix = 96 + 8, .entry = 0 }};
    const bytes = try T.build(gpa, &nets, data, 24, 4);
    defer gpa.free(bytes);
    // No metadata at all.
    try t.expectError(error.InvalidDatabase, Db.init(bytes[0 .. bytes.len - 200]));
    try t.expectError(error.InvalidDatabase, Db.init(""));
    // Every truncation of the data section: the metadata moved up, so each
    // lookup reads a section cut short.
    const marker = std.mem.lastIndexOf(u8, bytes, metadata_marker).?;
    const tree_end = marker - data.len;
    for (0..data.len) |cut| {
        const shorter = try std.mem.concat(gpa, u8, &.{ bytes[0 .. tree_end + cut], bytes[marker..] });
        defer gpa.free(shorter);
        const db = try Db.init(shorter);
        if (db.lookup(T.addr("127.0.0.1"))) |e| {
            if (db.text(e, &.{ "country", "iso_code" })) |s| try t.expectEqualStrings("US", s);
        }
    }
    // Every byte of the tree and the entries changed to every value: no
    // crash, whatever the answer.
    const copy = try gpa.dupe(u8, bytes);
    defer gpa.free(copy);
    for (0..marker) |i| {
        for (0..256) |v| {
            copy[i] = @intCast(v);
            const db = try Db.init(copy);
            if (db.lookup(T.addr("127.0.0.1"))) |e| {
                _ = db.text(e, &.{ "country", "iso_code" });
                _ = db.text(e, &.{ "continent", "code" });
                _ = db.uint(e, &.{"autonomous_system_number"});
                _ = db.boolean(e, &.{"is_tor_exit_node"});
            }
        }
        copy[i] = bytes[i];
    }
}

test "open maps a file, and refuses one that is missing or not a database" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const gpa = t.allocator;
    const data, _ = try sampleData(gpa);
    defer gpa.free(data);
    const T = testing;
    const nets = [_]T.Network{.{ .addr = T.addr("127.0.0.0"), .prefix = 96 + 8, .entry = 0 }};
    const bytes = try T.build(gpa, &nets, data, 24, 4);
    defer gpa.free(bytes);
    try tmp.dir.writeFile(t.io, .{ .sub_path = "geo.mmdb", .data = bytes });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "not.mmdb", .data = "hello" });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "empty.mmdb", .data = "" });
    const dir = try tmp.dir.realPathFileAlloc(t.io, ".", gpa);
    defer gpa.free(dir);
    const path = try std.fmt.allocPrintSentinel(gpa, "{s}/geo.mmdb", .{dir}, 0);
    defer gpa.free(path);
    var db = try Db.open(path);
    defer db.close();
    try t.expectEqualStrings("US", db.text(db.lookup(T.addr("127.0.0.1")).?, &.{ "country", "iso_code" }).?);
    for ([_][]const u8{ "missing.mmdb", "not.mmdb", "empty.mmdb" }) |name| {
        const p = try std.fmt.allocPrintSentinel(gpa, "{s}/{s}", .{ dir, name }, 0);
        defer gpa.free(p);
        try t.expect(std.meta.isError(Db.open(p)));
    }
}

test "pointers of every width reach their targets" {
    const gpa = t.allocator;
    const T = testing;
    // A padding string puts the target past each width's reach: 2048 for
    // one byte of offset, 526336 for two, and 3 bytes' worth past that.
    for ([_]usize{ 10, 3000, 600000 }) |pad| {
        var d: std.ArrayList(u8) = .empty;
        defer d.deinit(gpa);
        const filler = try gpa.alloc(u8, pad);
        defer gpa.free(filler);
        @memset(filler, 'x');
        try T.string(&d, gpa, filler);
        const target = d.items.len;
        try T.string(&d, gpa, "JP");
        const entry = d.items.len;
        try T.control(&d, gpa, 7, 1);
        try T.string(&d, gpa, "country_code");
        try T.pointer(&d, gpa, target);
        const nets = [_]T.Network{.{ .addr = T.addr("127.0.0.0"), .prefix = 96 + 8, .entry = entry }};
        const bytes = try T.build(gpa, &nets, d.items, 32, 4);
        defer gpa.free(bytes);
        const db = try Db.init(bytes);
        errdefer std.debug.print("padding {d}\n", .{pad});
        try t.expectEqualStrings("JP", db.text(db.lookup(T.addr("127.0.0.1")).?, &.{"country_code"}).?);
    }
}
