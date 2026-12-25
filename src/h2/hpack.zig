//! HPACK (RFC 7541): the header compression of HTTP/2. Pure: bytes in,
//! fields out, and back; no I/O.
//!
//! `Decoder` decodes the header blocks a peer sends, keeping the dynamic
//! table they build (§2.3.2). Anything malformed is an error, which HTTP/2
//! makes a connection error (COMPRESSION_ERROR, RFC 9113 §4.3). A header
//! list over the size allowed is not malformed: the block is still decoded
//! whole, so the table stays in step with the peer's, and the result says
//! the list was too large (RFC 9113 §4.3, §6.5.2).
//!
//! `Encoder` makes header blocks. Fields go out as references to the
//! static or dynamic table where one matches; else as literals the peer
//! adds to its table (and this side to its copy of it), but for values
//! that seldom repeat (`not_indexed`), large ones, and credentials and
//! cookies, which go never indexed (§7.1.3). The table is at most 4096
//! bytes, less if the peer's SETTINGS_HEADER_TABLE_SIZE says so (§4.2).
//! Blocks must reach the peer in the order they were made, and every one
//! made must: the two tables move together. Names are written in lower
//! case (RFC 9113 §8.2.1).

const std = @import("std");
const cast = @import("cast").cast;
const Field = @import("../http.zig").Field;
const tables = @import("hpack_tables.zig");

pub const Error = error{
    /// The block is malformed (RFC 7541 §2.3.3, §4.2, §5.1, §5.2, §6).
    CompressionError,
    OutOfMemory,
};

/// The overhead counted with each entry's name and value (§4.1); also
/// what RFC 9113 §6.5.2 counts for each field of a header list.
pub const entry_overhead = 32;

/// The size of a field, as tables and header lists count it (§4.1).
pub fn fieldSize(name: []const u8, value: []const u8) usize {
    return name.len + value.len + entry_overhead;
}

// Integers (§5.1).

/// The most a decoded integer may be: more than any table or block.
const max_int: u64 = 1 << 32;

/// Reads an integer with an `n`-bit prefix at `in[pos.*]` (the prefix
/// byte's other bits are the caller's).
fn readInt(in: []const u8, pos: *usize, n: u4) Error!u64 {
    if (pos.* >= in.len) return error.CompressionError;
    const mask: u8 = @intCast((cast(u16, 1) << n) - 1);
    var v: u64 = in[pos.*] & mask;
    pos.* += 1;
    if (v < mask) return v;
    var shift: u6 = 0;
    while (true) {
        if (pos.* >= in.len) return error.CompressionError;
        const b = in[pos.*];
        pos.* += 1;
        v += cast(u64, b & 0x7f) << shift;
        if (v > max_int) return error.CompressionError;
        if (b & 0x80 == 0) return v;
        shift += 7;
        // 5 continuation bytes reach 2^35: past `max_int` already.
        if (shift > 28) return error.CompressionError;
    }
}

/// Writes `v` with an `n`-bit prefix, `flags` in the prefix byte's other
/// bits.
fn writeInt(out: *std.ArrayList(u8), gpa: std.mem.Allocator, flags: u8, n: u4, v: u64) Error!void {
    const mask: u8 = @intCast((cast(u16, 1) << n) - 1);
    if (v < mask) return out.append(gpa, flags | cast(u8, v));
    try out.append(gpa, flags | mask);
    var rest = v - mask;
    while (rest >= 128) : (rest >>= 7) try out.append(gpa, cast(u8, rest & 0x7f) | 0x80);
    try out.append(gpa, @intCast(rest));
}

// Huffman (§5.2, Appendix B).

const max_code_len = 30;

/// The canonical code's decoding tables: for each length, the first code
/// and how many there are, and the symbols in code order.
const Canonical = struct {
    first: [max_code_len + 1]u32,
    count: [max_code_len + 1]u32,
    offset: [max_code_len + 1]u32,
    symbols: [257]u16,
};

const canonical: Canonical = blk: {
    @setEvalBranchQuota(200_000);
    var c: Canonical = .{ .first = @splat(0), .count = @splat(0), .offset = @splat(0), .symbols = undefined };
    var n: u32 = 0;
    for (1..max_code_len + 1) |len| {
        c.offset[len] = n;
        var lowest: ?u32 = null;
        for (tables.huffman) |code| {
            if (code.len != len) continue;
            if (lowest == null or code.code < lowest.?) lowest = code.code;
            c.count[len] += 1;
        }
        if (lowest) |l| c.first[len] = l;
        // Symbols of this length in code order; the code is canonical, so
        // its codes run on from `first` without a gap (checked here).
        for (0..c.count[len]) |k| {
            const want = c.first[len] + k;
            for (tables.huffman, 0..) |code, sym| {
                if (code.len == len and code.code == want) {
                    c.symbols[n] = sym;
                    n += 1;
                    break;
                }
            } else @compileError("RFC 7541's Huffman code is not canonical as read");
        }
    }
    if (n != 257) @compileError("Huffman table incomplete");
    break :blk c;
};

/// The code's tree walked four bits at a time: a state is an inner node
/// (0 the root); for each state and nibble, the state after it, and the
/// symbol it completes, if any. The shortest code is 5 bits, so a nibble
/// completes at most one.
const Nibble = packed struct(u16) {
    next: u8,
    /// `sym` is emitted.
    emit: bool,
    /// The nibble reaches EOS (§5.2: an error).
    fail: bool,
    _: u6 = 0,
};

const Fsm = struct {
    step: [256][16]Nibble,
    sym: [256][16]u8,
    /// A string may end in this state: at the root, or within at most 7
    /// bits of EOS's leading ones (§5.2's padding).
    accept: [256]bool,
};

const fsm: Fsm = blk: {
    @setEvalBranchQuota(2_000_000);
    // The tree: inner nodes by index, children an inner node's index or
    // a leaf's symbol.
    const Child = union(enum) { none, inner: u16, leaf: u16 };
    var kids: [256][2]Child = @splat(.{ .none, .none });
    var depth: [256]u8 = @splat(0);
    var ones: [256]bool = @splat(false);
    ones[0] = true;
    var nodes: u16 = 1;
    for (tables.huffman, 0..) |code, sym| {
        var node: u16 = 0;
        var i: u8 = code.len;
        while (i > 1) {
            i -= 1;
            const bit = (code.code >> i) & 1;
            switch (kids[node][bit]) {
                .none => {
                    kids[node][bit] = .{ .inner = nodes };
                    depth[nodes] = depth[node] + 1;
                    ones[nodes] = ones[node] and bit == 1;
                    node = nodes;
                    nodes += 1;
                },
                .inner => |n| node = n,
                .leaf => @compileError("Huffman code is not prefix-free"),
            }
        }
        kids[node][code.code & 1] = .{ .leaf = sym };
    }
    if (nodes != 256) @compileError("Huffman tree is not 256 inner nodes");
    var f: Fsm = .{ .step = undefined, .sym = @splat(@splat(0)), .accept = undefined };
    for (0..256) |state| {
        f.accept[state] = state == 0 or (ones[state] and depth[state] <= 7);
        for (0..16) |nib| {
            var node: u16 = state;
            var t: Nibble = .{ .next = 0, .emit = false, .fail = false };
            var b: u3 = 4;
            while (b > 0) {
                b -= 1;
                switch (kids[node][(nib >> b) & 1]) {
                    .none => unreachable,
                    .inner => |n| node = n,
                    .leaf => |sym| {
                        if (sym == 256) t.fail = true else {
                            t.emit = true;
                            f.sym[state][nib] = sym;
                        }
                        node = 0;
                    },
                }
            }
            t.next = node;
            f.step[state][nib] = t;
        }
    }
    break :blk f;
};

/// Decodes a Huffman-coded string into `out`, which it appends to: a
/// nibble at a time (`fsm`).
fn huffmanDecode(in: []const u8, out: *std.ArrayList(u8), gpa: std.mem.Allocator) Error!void {
    // Each byte decodes to at most 1.6 (at 5 bits a symbol).
    try out.ensureUnusedCapacity(gpa, in.len * 8 / 5 + 1);
    var state: u8 = 0;
    for (in) |byte| {
        inline for (.{ byte >> 4, byte & 15 }) |nib| {
            const t = fsm.step[state][nib];
            // §5.2: the EOS symbol in a string is an error.
            if (t.fail) return error.CompressionError;
            if (t.emit) out.appendAssumeCapacity(fsm.sym[state][nib]);
            state = t.next;
        }
    }
    // §5.2: padding is at most 7 bits, and the most significant bits of
    // EOS (all ones).
    if (!fsm.accept[state]) return error.CompressionError;
}

/// `huffmanDecode` a bit at a time, by the canonical code: what the tests
/// check it against.
fn huffmanDecodeBits(in: []const u8, out: *std.ArrayList(u8), gpa: std.mem.Allocator) Error!void {
    var code: u32 = 0;
    var len: u5 = 0;
    for (in) |byte| {
        var bit: u4 = 8;
        while (bit > 0) {
            bit -= 1;
            code = (code << 1) | ((byte >> @intCast(bit)) & 1);
            len += 1;
            if (code >= canonical.first[len] and code - canonical.first[len] < canonical.count[len]) {
                const sym = canonical.symbols[canonical.offset[len] + code - canonical.first[len]];
                // §5.2: the EOS symbol in a string is an error.
                if (sym == 256) return error.CompressionError;
                try out.append(gpa, @intCast(sym));
                code = 0;
                len = 0;
            } else if (len == max_code_len) return error.CompressionError;
        }
    }
    // §5.2: padding is at most 7 bits, and the most significant bits of
    // EOS (all ones).
    if (len > 7) return error.CompressionError;
    if (code != (cast(u32, 1) << len) - 1) return error.CompressionError;
}

/// The length of `s` Huffman-coded, in bytes.
fn huffmanLen(s: []const u8) usize {
    var bits: usize = 0;
    for (s) |c| bits += tables.huffman[c].len;
    return (bits + 7) / 8;
}

fn huffmanEncode(s: []const u8, out: *std.ArrayList(u8), gpa: std.mem.Allocator) Error!void {
    var acc: u64 = 0;
    var bits: u6 = 0;
    for (s) |c| {
        const code = tables.huffman[c];
        acc = (acc << @intCast(code.len)) | code.code;
        bits += @intCast(code.len);
        while (bits >= 8) {
            bits -= 8;
            try out.append(gpa, @truncate(acc >> bits));
        }
    }
    if (bits > 0) {
        // Padded with the most significant bits of EOS: ones.
        const pad: u6 = 8 - bits;
        try out.append(gpa, @truncate((acc << pad) | ((cast(u64, 1) << pad) - 1)));
    }
}

// Strings (§5.2).

/// Reads a string literal at `in[pos.*]` into `arena`.
fn readString(in: []const u8, pos: *usize, arena: std.mem.Allocator) Error![]const u8 {
    if (pos.* >= in.len) return error.CompressionError;
    const huffman = in[pos.*] & 0x80 != 0;
    const len = try readInt(in, pos, 7);
    if (len > in.len - pos.*) return error.CompressionError;
    const raw = in[pos.*..][0..@intCast(len)];
    pos.* += @intCast(len);
    if (!huffman) return arena.dupe(u8, raw);
    var out: std.ArrayList(u8) = try .initCapacity(arena, raw.len * 8 / 5 + 1);
    try huffmanDecode(raw, &out, arena);
    return out.items;
}

fn writeString(out: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8, lower: bool) Error!void {
    var buf: [256]u8 = undefined;
    var text = s;
    var owned: ?[]u8 = null;
    defer if (owned) |o| gpa.free(o);
    if (lower and hasUpper(s)) {
        const l = if (s.len <= buf.len) buf[0..s.len] else blk: {
            owned = try gpa.alloc(u8, s.len);
            break :blk owned.?;
        };
        text = std.ascii.lowerString(l, s);
    }
    const hlen = huffmanLen(text);
    if (hlen < text.len) {
        try writeInt(out, gpa, 0x80, 7, hlen);
        try huffmanEncode(text, out, gpa);
    } else {
        try writeInt(out, gpa, 0x00, 7, text.len);
        try out.appendSlice(gpa, text);
    }
}

fn hasUpper(s: []const u8) bool {
    for (s) |c| if (std.ascii.isUpper(c)) return true;
    return false;
}

// The dynamic table (§2.3.2, §4).

const Table = struct {
    /// Each entry's name and value in one allocation.
    slots: []Slot,
    /// The newest entry's slot; entries grow older going down (mod len).
    newest: usize = 0,
    len: usize = 0,
    /// The entries' sizes (§4.1).
    size: usize = 0,
    max_size: usize,

    const Slot = struct { bytes: []u8, name_len: usize };

    /// A table that may grow to `limit` bytes: at most `limit / 32`
    /// entries, each at least 32.
    fn init(gpa: std.mem.Allocator, limit: usize) Error!Table {
        return .{ .slots = try gpa.alloc(Slot, limit / entry_overhead + 1), .max_size = limit };
    }

    fn deinit(t: *Table, gpa: std.mem.Allocator) void {
        while (t.len > 0) t.evict(gpa);
        gpa.free(t.slots);
    }

    /// The `i`th entry, 1 the newest.
    fn get(t: *const Table, i: usize) ?tables.Entry {
        if (i == 0 or i > t.len) return null;
        const s = t.slots[(t.newest + t.slots.len - (i - 1)) % t.slots.len];
        return .{ .name = s.bytes[0..s.name_len], .value = s.bytes[s.name_len..] };
    }

    /// Drops the oldest entry.
    fn evict(t: *Table, gpa: std.mem.Allocator) void {
        const s = t.slots[(t.newest + t.slots.len - (t.len - 1)) % t.slots.len];
        t.size -= s.bytes.len + entry_overhead;
        gpa.free(s.bytes);
        t.len -= 1;
    }

    /// Adds an entry (§4.4): older ones go to make room; one larger than
    /// the table empties it, without error. `name` may be an entry's.
    fn add(t: *Table, gpa: std.mem.Allocator, name: []const u8, value: []const u8) Error!void {
        const size = fieldSize(name, value);
        if (size > t.max_size) {
            while (t.len > 0) t.evict(gpa);
            return;
        }
        // Copied first: the name may be an entry's that is evicted next.
        const bytes = try gpa.alloc(u8, name.len + value.len);
        @memcpy(bytes[0..name.len], name);
        @memcpy(bytes[name.len..], value);
        while (t.size + size > t.max_size) t.evict(gpa);
        t.newest = if (t.len == 0) t.newest else (t.newest + 1) % t.slots.len;
        t.slots[t.newest] = .{ .bytes = bytes, .name_len = name.len };
        t.len += 1;
        t.size += size;
    }

    /// A new maximum size (§4.3): entries are evicted until it holds.
    fn setMax(t: *Table, gpa: std.mem.Allocator, max: usize) void {
        t.max_size = max;
        while (t.size > max) t.evict(gpa);
    }
};

/// Decodes a peer's header blocks.
pub const Decoder = struct {
    gpa: std.mem.Allocator,
    table: Table,
    /// SETTINGS_HEADER_TABLE_SIZE as this side sent it: the largest size
    /// an update may set (§6.3).
    limit: usize,
    /// For a client's requests: what a block copies out of the dynamic table
    /// may come to no more than the table's size, as a list that names each
    /// entry once never does. Else a few bytes naming one large entry again
    /// and again would make a list as large as any allowed, in memory and to
    /// the parent. Not for a parent's responses: it gains nothing by it, and
    /// may honestly send a large field twice.
    bound_repeats: bool = false,

    pub fn init(gpa: std.mem.Allocator, limit: usize) Error!Decoder {
        return .{ .gpa = gpa, .table = try .init(gpa, limit), .limit = limit };
    }

    pub fn deinit(d: *Decoder) void {
        d.table.deinit(d.gpa);
    }

    pub const Result = struct {
        /// The fields, in order, their bytes in the arena given.
        fields: []Field,
        /// The list was over the size allowed, or took too much from the
        /// table (`bound_repeats`): `fields` holds only those before.
        too_large: bool,
    };

    /// Whether an index is the dynamic table's (§2.3.3).
    fn isDynamic(i: u64) bool {
        return tables.static.len < i;
    }

    /// The `i`th entry of the static then dynamic table (§2.3.3).
    fn entry(d: *const Decoder, i: u64) Error!tables.Entry {
        if (i == 0) return error.CompressionError;
        if (i <= tables.static.len) return tables.static[@intCast(i - 1)];
        return d.table.get(@intCast(i - tables.static.len)) orelse error.CompressionError;
    }

    /// Decodes one whole header block (all its frames' fragments) into
    /// fields in `arena`. `max_list_size`: the most the list may come to
    /// (RFC 9113 §6.5.2's count).
    pub fn decode(d: *Decoder, arena: std.mem.Allocator, block: []const u8, max_list_size: usize) Error!Result {
        var fields: std.ArrayList(Field) = .empty;
        var list_size: usize = 0;
        var from_table: usize = 0;
        var too_large = false;
        var pos: usize = 0;
        var at_start = true;
        while (pos < block.len) {
            const b = block[pos];
            // The field, its name or value perhaps a table entry's, and the
            // literal to index after it is emitted.
            var name: []const u8 = undefined;
            var value: []const u8 = undefined;
            var indexing = false;
            if (b & 0x80 != 0) {
                // §6.1: indexed.
                const index = try readInt(block, &pos, 7);
                const e = try d.entry(index);
                name = e.name;
                value = e.value;
                if (isDynamic(index)) from_table += name.len + value.len;
            } else if (b & 0xe0 == 0x20) {
                // §6.3: a size update, only at the start of a block (§4.2).
                if (!at_start) return error.CompressionError;
                const max = try readInt(block, &pos, 5);
                if (max > d.limit) return error.CompressionError;
                d.table.setMax(d.gpa, @intCast(max));
                continue;
            } else {
                // §6.2: literals; with incremental indexing (6-bit index),
                // without indexing or never indexed (4-bit index).
                indexing = b & 0xc0 == 0x40;
                const index = try readInt(block, &pos, if (indexing) 6 else 4);
                name = if (index == 0) try readString(block, &pos, arena) else (try d.entry(index)).name;
                if (isDynamic(index)) from_table += name.len;
                value = try readString(block, &pos, arena);
            }
            at_start = false;
            // Emitted before indexing, which can evict the entry `name` is
            // from; and copied only if emitted, so that a list over the
            // limit costs no more than the block's own bytes.
            if (!too_large) {
                list_size += fieldSize(name, value);
                if (max_list_size < list_size or (d.bound_repeats and d.limit < from_table)) {
                    too_large = true;
                } else {
                    // Copied: a table entry can be evicted later in this
                    // block. (A literal's own bytes are copied again; they
                    // are small beside the block.)
                    try fields.append(arena, .{ .name = try arena.dupe(u8, name), .value = try arena.dupe(u8, value) });
                }
            }
            if (indexing) try d.table.add(d.gpa, name, value);
        }
        return .{ .fields = fields.items, .too_large = too_large };
    }
};

/// Fields whose values are not to be indexed by anyone (§7.1.3).
const never_indexed = [_][]const u8{ "authorization", "proxy-authorization", "cookie", "set-cookie" };

/// A name in the static table: its first index, the entries of it that
/// have values, and whether its values are never to be indexed.
const StaticValue = struct { value: []const u8, index: u8 };
const StaticName = struct {
    first: u8,
    values: []const StaticValue = &.{},
    never: bool = false,
};

/// Every name of the static table, and the never-indexed ones, by name
/// in any case: one lookup a field, not a scan of the table.
const static_names = blk: {
    @setEvalBranchQuota(100_000);
    const KV = struct { []const u8, StaticName };
    var kvs: []const KV = &.{};
    for (tables.static, 1..) |e, i| {
        const seen = for (kvs) |kv| {
            if (std.mem.eql(u8, kv[0], e.name)) break true;
        } else false;
        if (seen) continue;
        var values: []const StaticValue = &.{};
        for (tables.static[i - 1 ..], i..) |e2, j| {
            if (std.mem.eql(u8, e2.name, e.name) and e2.value.len > 0) values = values ++ .{StaticValue{ .value = e2.value, .index = j }};
        }
        const never = for (never_indexed) |n| {
            if (std.mem.eql(u8, n, e.name)) break true;
        } else false;
        kvs = kvs ++ .{KV{ e.name, .{ .first = i, .values = values, .never = never } }};
    }
    for (never_indexed) |n| {
        const seen = for (kvs) |kv| {
            if (std.mem.eql(u8, kv[0], n)) break true;
        } else false;
        if (!seen) kvs = kvs ++ .{KV{ n, .{ .first = 0, .never = true } }};
    }
    break :blk std.StaticStringMapWithEql(StaticName, std.static_string_map.eqlAsciiIgnoreCase).initComptime(kvs);
};

/// Fields not worth a place in the table: each value is nearly always
/// new (a length, a validator, a date of change, a request's own id or
/// path, a range), and would push out ones that repeat.
const not_indexed = std.StaticStringMapWithEql(void, std.static_string_map.eqlAsciiIgnoreCase).initComptime(.{
    .{":path"},         .{"content-length"},    .{"etag"},     .{"last-modified"},
    .{"age"},           .{"x-request-id"},      .{"range"},    .{"content-range"},
    .{"if-none-match"}, .{"if-modified-since"}, .{"if-range"},
});

/// Makes header blocks; see the file's comment.
pub const Encoder = struct {
    /// The table as the peer's decoder holds it, made at the first block
    /// (with the allocator `encode` is given, which must be the same).
    table: ?Table = null,
    /// Entries ever added: the newest is number `added - 1`, and number
    /// `n` is dynamic index `added - n` while in the table.
    added: u64 = 0,
    /// Each entry's number, by its name and value, and the newest entry's
    /// number by each name alone; entries leave both as they are evicted.
    by_field: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    by_name: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    /// The peer's SETTINGS_HEADER_TABLE_SIZE, latest and least since the
    /// last block (set by the connection's reader, read by `encode`).
    peer_limit: std.atomic.Value(u32) = .init(default_limit),
    peer_least: std.atomic.Value(u32) = .init(default_limit),

    /// The size a table starts at (RFC 9113 §6.5.2), and the most this
    /// encoder uses, whatever the peer allows.
    pub const default_limit = 4096;

    pub fn deinit(e: *Encoder, gpa: std.mem.Allocator) void {
        if (e.table) |*t| t.deinit(gpa);
        e.by_field.deinit(gpa);
        e.by_name.deinit(gpa);
        e.* = .{};
    }

    /// The peer's SETTINGS_HEADER_TABLE_SIZE changed: the next block
    /// starts with the size updates that requires (§4.2).
    pub fn setPeerLimit(e: *Encoder, limit: u32) void {
        e.peer_limit.store(limit, .release);
        _ = e.peer_least.fetchMin(limit, .acq_rel);
    }

    fn nameHash(name: []const u8) u64 {
        return std.hash.Wyhash.hash(1, name);
    }

    /// Of a field: its value's, seeded with its name's.
    fn fieldHash(name_hash: u64, value: []const u8) u64 {
        return std.hash.Wyhash.hash(name_hash, value);
    }

    /// Entry number `n`, if still in the table.
    fn live(e: *const Encoder, n: u64) ?tables.Entry {
        const t = &e.table.?;
        if (n >= e.added or e.added - n > t.len) return null;
        return t.get(@intCast(e.added - n));
    }

    /// Drops the oldest entry, and its numbers.
    fn evictOldest(e: *Encoder, gpa: std.mem.Allocator) void {
        const t = &e.table.?;
        const n = e.added - t.len;
        const old = t.get(t.len).?;
        const nh = nameHash(old.name);
        const fh = fieldHash(nh, old.value);
        if (e.by_field.get(fh)) |m| if (m == n) {
            _ = e.by_field.remove(fh);
        };
        if (e.by_name.get(nh)) |m| if (m == n) {
            _ = e.by_name.remove(nh);
        };
        t.evict(gpa);
    }

    fn setMax(e: *Encoder, gpa: std.mem.Allocator, max: usize) void {
        const t = &e.table.?;
        while (t.size > max) e.evictOldest(gpa);
        t.setMax(gpa, max);
    }

    /// Adds `name` (lower case) and `value` as the peer's decoder will.
    fn add(e: *Encoder, gpa: std.mem.Allocator, name: []const u8, value: []const u8) Error!void {
        const t = &e.table.?;
        const size = fieldSize(name, value);
        try e.by_field.ensureUnusedCapacity(gpa, 1);
        try e.by_name.ensureUnusedCapacity(gpa, 1);
        while (t.len > 0 and t.size + size > t.max_size) e.evictOldest(gpa);
        // An entry larger than the table empties it, and is not added
        // (§4.4).
        if (size > t.max_size) return;
        try t.add(gpa, name, value);
        const n = e.added;
        e.added += 1;
        const nh = nameHash(name);
        e.by_field.putAssumeCapacity(fieldHash(nh, value), n);
        e.by_name.putAssumeCapacity(nh, n);
    }

    /// Appends the block for `fields` to `out`. On error the table may
    /// no longer match the peer's: the connection is no use.
    pub fn encode(e: *Encoder, out: *std.ArrayList(u8), gpa: std.mem.Allocator, fields: []const Field) Error!void {
        if (e.table == null) e.table = try .init(gpa, default_limit);
        // §4.2: the least size the peer allowed since the last block, if
        // under the table's, then the size to use now.
        const latest = e.peer_limit.load(.acquire);
        const least = e.peer_least.swap(latest, .acq_rel);
        const want: usize = @min(latest, default_limit);
        if (least < want or want != e.table.?.max_size) {
            if (least < want) {
                try writeInt(out, gpa, 0x20, 5, least);
                e.setMax(gpa, least);
            }
            try writeInt(out, gpa, 0x20, 5, want);
            e.setMax(gpa, want);
        }
        var lower_buf: [256]u8 = undefined;
        fields: for (fields) |f| {
            const known = static_names.get(f.name) orelse StaticName{ .first = 0 };
            for (known.values) |v| if (std.mem.eql(u8, v.value, f.value)) {
                // §6.1: the whole field is in the static table.
                try writeInt(out, gpa, 0x80, 7, v.index);
                continue :fields;
            };
            // Names go in lower case (RFC 9113 §8.2.1), and are kept so.
            const name = if (f.name.len <= lower_buf.len) std.ascii.lowerString(lower_buf[0..f.name.len], f.name) else null;
            const indexable = name != null and !known.never and not_indexed.get(f.name) == null and
                fieldSize(f.name, f.value) <= e.table.?.max_size / 2;
            const nh = if (name) |n| nameHash(n) else 0;
            if (name) |n| if (e.by_field.get(fieldHash(nh, f.value))) |num| if (e.live(num)) |en| {
                if (std.mem.eql(u8, en.name, n) and std.mem.eql(u8, en.value, f.value)) {
                    // §6.1: the whole field is in the dynamic table.
                    try writeInt(out, gpa, 0x80, 7, tables.static.len + e.added - num);
                    continue :fields;
                }
            };
            var name_index: u64 = known.first;
            if (name_index == 0) if (name) |n| if (e.by_name.get(nh)) |num| if (e.live(num)) |en| {
                if (std.mem.eql(u8, en.name, n)) name_index = tables.static.len + e.added - num;
            };
            if (indexable) {
                // §6.2.1: a literal the peer adds to its table, as this
                // side does.
                try writeInt(out, gpa, 0x40, 6, name_index);
                if (name_index == 0) try writeString(out, gpa, name.?, false);
                try writeString(out, gpa, f.value, false);
                try e.add(gpa, name.?, f.value);
            } else {
                // §6.2.2 without indexing, §6.2.3 never indexed.
                try writeInt(out, gpa, if (known.never) 0x10 else 0x00, 4, name_index);
                if (name_index == 0) try writeString(out, gpa, f.name, true);
                try writeString(out, gpa, f.value, false);
            }
        }
    }
};

// Tests.

const testing = std.testing;

fn hex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "integers: RFC 7541 C.1" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    // C.1.1: 10 with a 5-bit prefix; C.1.2: 1337; C.1.3: 42 at an octet.
    try writeInt(&out, gpa, 0, 5, 10);
    try writeInt(&out, gpa, 0, 5, 1337);
    try writeInt(&out, gpa, 0, 8, 42);
    try testing.expectEqualSlices(u8, &hex("0a1f9a0a2a"), out.items);
    var pos: usize = 0;
    try testing.expectEqual(10, try readInt(out.items, &pos, 5));
    try testing.expectEqual(1337, try readInt(out.items, &pos, 5));
    try testing.expectEqual(42, try readInt(out.items, &pos, 8));
    try testing.expectEqual(out.items.len, pos);
    // Past the end, and past the limit, in value and in length.
    pos = 0;
    try testing.expectError(error.CompressionError, readInt(&hex("1f9a"), &pos, 5));
    pos = 0;
    try testing.expectError(error.CompressionError, readInt(&hex("1fffffffff7f"), &pos, 5));
    pos = 0;
    try testing.expectError(error.CompressionError, readInt(&hex("1f808080808000"), &pos, 5));
    // The most there is room for, and one past it.
    for ([_]u64{ max_int - 1, max_int }) |v| {
        out.clearRetainingCapacity();
        try writeInt(&out, gpa, 0, 7, v);
        pos = 0;
        try testing.expectEqual(v, try readInt(out.items, &pos, 7));
    }
}

test "Huffman: the RFC's own codings, both ways" {
    const gpa = testing.allocator;
    // From C.4.1 and C.6.1: www.example.com, 302, private, a date, a URL.
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "www.example.com", "f1e3c2e5f23a6ba0ab90f4ff" },
        .{ "302", "6402" },
        .{ "private", "aec3771a4b" },
        .{ "Mon, 21 Oct 2013 20:13:21 GMT", "d07abe941054d444a8200595040b8166e082a62d1bff" },
        .{ "https://www.example.com", "9d29ad171863c78f0b97c8e9ae82ae43d3" },
    };
    for (cases) |c| {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        try huffmanEncode(c[0], &out, gpa);
        var want: [64]u8 = undefined;
        const w = try std.fmt.hexToBytes(&want, c[1]);
        try testing.expectEqualSlices(u8, w, out.items);
        try testing.expectEqual(w.len, huffmanLen(c[0]));
        var back: std.ArrayList(u8) = .empty;
        defer back.deinit(gpa);
        try huffmanDecode(w, &back, gpa);
        try testing.expectEqualStrings(c[0], back.items);
    }
    // Every byte value, alone and together.
    var all: [256]u8 = undefined;
    for (&all, 0..) |*b, i| b.* = @intCast(i);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try huffmanEncode(&all, &out, gpa);
    var back: std.ArrayList(u8) = .empty;
    defer back.deinit(gpa);
    try huffmanDecode(out.items, &back, gpa);
    try testing.expectEqualSlices(u8, &all, back.items);
}

test "Huffman: padding and EOS are checked (§5.2)" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    // "0" is 00000 (5 bits): padded with 111 it is 0x07.
    try huffmanDecode(&.{0x07}, &out, gpa);
    try testing.expectEqualStrings("0", out.items);
    // Padding not all ones.
    try testing.expectError(error.CompressionError, huffmanDecode(&.{0x06}, &out, gpa));
    // Padding longer than 7 bits: a whole byte of ones after "0".
    try testing.expectError(error.CompressionError, huffmanDecode(&.{ 0x07, 0xff }, &out, gpa));
    // EOS (30 ones) inside a string.
    try testing.expectError(error.CompressionError, huffmanDecode(&.{ 0xff, 0xff, 0xff, 0xff }, &out, gpa));
    // An empty string is fine.
    out.clearRetainingCapacity();
    try huffmanDecode("", &out, gpa);
    try testing.expectEqual(0, out.items.len);
}

test "Huffman: the nibble decoder agrees with the bitwise one on any bytes" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(0x48504143);
    const rand = prng.random();
    var a: std.ArrayList(u8) = .empty;
    defer a.deinit(gpa);
    var b: std.ArrayList(u8) = .empty;
    defer b.deinit(gpa);
    var buf: [40]u8 = undefined;
    var oks: usize = 0;
    for (0..200_000) |i| {
        const in = buf[0 .. i % buf.len];
        rand.bytes(in);
        // Mostly ones, to reach EOS's long codes and the padding's edge.
        if (i % 3 == 0) for (in) |*x| {
            x.* |= rand.int(u8);
        };
        a.clearRetainingCapacity();
        b.clearRetainingCapacity();
        const ra = huffmanDecode(in, &a, gpa);
        const rb = huffmanDecodeBits(in, &b, gpa);
        if (rb) |_| {
            try ra;
            try testing.expectEqualStrings(b.items, a.items);
            oks += 1;
        } else |err| try testing.expectError(err, ra);
    }
    // Random strings, coded and decoded.
    var text: [64]u8 = undefined;
    for (0..20_000) |i| {
        const t = text[0 .. i % text.len];
        rand.bytes(t);
        a.clearRetainingCapacity();
        try huffmanEncode(t, &a, gpa);
        b.clearRetainingCapacity();
        try huffmanDecode(a.items, &b, gpa);
        try testing.expectEqualSlices(u8, t, b.items);
    }
    try testing.expect(oks > 1000);
}

fn expectFields(want: []const tables.Entry, got: []const Field) !void {
    try testing.expectEqual(want.len, got.len);
    for (want, got) |w, g| {
        try testing.expectEqualStrings(w.name, g.name);
        try testing.expectEqualStrings(w.value, g.value);
    }
}

test "header fields: RFC 7541 C.2" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const cases = [_]struct { []const u8, tables.Entry, usize }{
        .{ "400a637573746f6d2d6b65790d637573746f6d2d686561646572", .{ .name = "custom-key", .value = "custom-header" }, 55 },
        .{ "040c2f73616d706c652f70617468", .{ .name = ":path", .value = "/sample/path" }, 0 },
        .{ "100870617373776f726406736563726574", .{ .name = "password", .value = "secret" }, 0 },
        .{ "82", .{ .name = ":method", .value = "GET" }, 0 },
    };
    for (cases) |c| {
        var d: Decoder = try .init(testing.allocator, 4096);
        defer d.deinit();
        var buf: [64]u8 = undefined;
        const r = try d.decode(arena.allocator(), try std.fmt.hexToBytes(&buf, c[0]), 1 << 20);
        try expectFields(&.{c[1]}, r.fields);
        try testing.expect(!r.too_large);
        try testing.expectEqual(c[2], d.table.size);
    }
}

test "header blocks: RFC 7541 C.3 to C.6, on one table each" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for (tables.examples) |ex| {
        // C.5 and C.6: "the HTTP/2 setting parameter
        // SETTINGS_HEADER_TABLE_SIZE is set to the value of 256 octets".
        const limit: usize = if (ex.section[2] >= '5') 256 else 4096;
        var d: Decoder = try .init(testing.allocator, limit);
        defer d.deinit();
        try testing.expectEqual(3, ex.steps.len);
        for (ex.steps) |step| {
            const r = try d.decode(arena.allocator(), step.block, 1 << 20);
            try expectFields(step.fields, r.fields);
            try testing.expectEqual(step.table_size, d.table.size);
        }
    }
}

test "malformed blocks are errors (§2.3.3, §4.2, §5.2, §6.3)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var d: Decoder = try .init(testing.allocator, 4096);
    defer d.deinit();
    const bad = [_][]const u8{
        "80", // index 0
        "be", // index 62: the dynamic table is empty
        "ff80808080808000", // an index far past both tables
        "8220", // a size update after a field
        "3fe21f", // a size update to 4097, over the limit
        "0f2f", // a name index of 0x2f+15 = 62, empty table
        "000a6375", // a name longer than the block
        "0001610a", // a value longer than the block
        "0080", // an empty Huffman name, then no value
        "0081ff0161", // a Huffman name with 8 bits of padding
        "0084ffffffff0161", // a Huffman name holding EOS
    };
    for (bad) |h| {
        var buf: [32]u8 = undefined;
        const b = try std.fmt.hexToBytes(&buf, h);
        try testing.expectError(error.CompressionError, d.decode(arena.allocator(), b, 1 << 20));
    }
    // A size update at the start, then fields: fine. Two updates: fine.
    _ = try d.decode(arena.allocator(), &hex("3fe11f82"), 1 << 20);
    _ = try d.decode(arena.allocator(), &hex("203fe11f82"), 1 << 20);
    // An empty block is an empty list.
    try testing.expectEqual(0, (try d.decode(arena.allocator(), "", 1 << 20)).fields.len);
}

test "the dynamic table: eviction, an entry larger than the table, a name from an evicted entry (§4)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var d: Decoder = try .init(testing.allocator, 4096);
    defer d.deinit();
    // A table of 60 bytes, then custom-key: custom-header (55 bytes).
    _ = try d.decode(a, &hex("3f1d400a637573746f6d2d6b65790d637573746f6d2d686561646572"), 1 << 20);
    try testing.expectEqual(55, d.table.size);
    // Name from entry 62 (the one entry), value "x": 10+1+32 = 43, which
    // does not fit beside it. The name must survive its entry's eviction.
    const r = try d.decode(a, &hex("7e0178be"), 1 << 20);
    try expectFields(&.{ .{ .name = "custom-key", .value = "x" }, .{ .name = "custom-key", .value = "x" } }, r.fields);
    try testing.expectEqual(1, d.table.len);
    try testing.expectEqual(43, d.table.size);
    // An entry larger than the table (10 + 20 + 32 = 62 > 60) empties
    // it; no error.
    const big = try d.decode(a, &hex("400a637573746f6d2d6b657914637573746f6d2d6865616465722d787878787878"), 1 << 20);
    try testing.expectEqual(1, big.fields.len);
    try testing.expectEqual(0, d.table.len);
    try testing.expectEqual(0, d.table.size);
    // A size update to 0 empties it too, and back up holds entries again.
    _ = try d.decode(a, &hex("400178017a"), 1 << 20);
    try testing.expectEqual(1, d.table.len);
    _ = try d.decode(a, &hex("20"), 1 << 20);
    try testing.expectEqual(0, d.table.len);
    _ = try d.decode(a, &hex("3f1d400178017a"), 1 << 20);
    try testing.expectEqual(1, d.table.len);
}

test "a header list over the limit is decoded, not kept (RFC 9113 §4.3, §6.5.2)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var d: Decoder = try .init(testing.allocator, 4096);
    defer d.deinit();
    // :method: GET (42 bytes), then custom-key: custom-header indexed (55).
    const r = try d.decode(a, &hex("82400a637573746f6d2d6b65790d637573746f6d2d686561646572"), 60);
    try testing.expect(r.too_large);
    try expectFields(&.{.{ .name = ":method", .value = "GET" }}, r.fields);
    // The table still took the entry: the next block can refer to it.
    const next = try d.decode(a, &hex("be"), 1 << 20);
    try expectFields(&.{.{ .name = "custom-key", .value = "custom-header" }}, next.fields);
    // One small reference to a large entry counts the entry's size.
    const many = try d.decode(a, &hex("bebebebe"), 3 * 55);
    try testing.expect(many.too_large);
    try testing.expectEqual(3, many.fields.len);
}

test "a list over the limit costs no more than its block, whatever its form" {
    // A table entry with a name of 4000 bytes, then 2-byte literals that
    // take that name: each would copy 4000 bytes if kept.
    var d: Decoder = try .init(testing.allocator, 4096);
    defer d.deinit();
    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(testing.allocator);
    try block.append(testing.allocator, 0x40);
    try writeInt(&block, testing.allocator, 0, 7, 4000);
    try block.appendNTimes(testing.allocator, 'n', 4000);
    try block.append(testing.allocator, 0);
    var arena_buf: [64 * 1024]u8 = undefined;
    {
        var fba: std.heap.FixedBufferAllocator = .init(&arena_buf);
        _ = try d.decode(fba.allocator(), block.items, 1 << 20);
    }
    try testing.expectEqual(4032, d.table.size);
    block.clearRetainingCapacity();
    // Literal not indexed, name 62 (0x0f 0x2f), empty value: 10000 times,
    // 4 MB were they copied.
    for (0..10_000) |_| try block.appendSlice(testing.allocator, &.{ 0x0f, 0x2f, 0x00 });
    // And as §6.1 references (0xbe), 10000 more.
    try block.appendNTimes(testing.allocator, 0xbe, 10_000);
    var fba: std.heap.FixedBufferAllocator = .init(&arena_buf);
    const r = try d.decode(fba.allocator(), block.items, 8192);
    try testing.expect(r.too_large);
    // Two fields of 4032 fit in 8192.
    try testing.expectEqual(2, r.fields.len);
}

test "a client's block may copy no more out of the table than the table holds" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(gpa);

    // A table filled to its last byte: 32 fields of 2 + 94 + 32 bytes. A
    // list of each once is an honest one, and is kept whole.
    var d: Decoder = try .init(gpa, 4096);
    defer d.deinit();
    d.bound_repeats = true;
    for (0..32) |i| {
        try block.appendSlice(gpa, &.{ 0x40, 2, 'x', 'a' + cast(u8, i), 94 });
        try block.appendNTimes(gpa, 'v', 94);
    }
    const first = try d.decode(a, block.items, 1 << 20);
    try testing.expect(!first.too_large);
    try testing.expectEqual(4096, d.table.size);
    block.clearRetainingCapacity();
    for (0..32) |i| try writeInt(&block, gpa, 0x80, 7, 62 + i);
    const once = try d.decode(a, block.items, 1 << 20);
    try testing.expect(!once.too_large);
    try testing.expectEqual(32, once.fields.len);
    // Nor do names alone count for more than they are.
    for (0..32) |i| {
        try writeInt(&block, gpa, 0, 4, 62 + i);
        try block.appendSlice(gpa, &.{ 1, 'w' });
    }
    try testing.expect(!(try d.decode(a, block.items, 1 << 20)).too_large);

    // Each twice, or one large one twice: refused, and the table goes on
    // as the peer has it.
    block.clearRetainingCapacity();
    for (0..64) |i| try writeInt(&block, gpa, 0x80, 7, 62 + i % 32);
    const twice = try d.decode(a, block.items, 1 << 20);
    try testing.expect(twice.too_large);
    try testing.expectEqual(4096 / 96, twice.fields.len);
    try testing.expect(!(try d.decode(a, &hex("be"), 1 << 20)).too_large);
    // Static entries are small, and only the list's own limit counts them.
    block.clearRetainingCapacity();
    try block.appendNTimes(gpa, 0x90, 1000);
    try testing.expect(!(try d.decode(a, block.items, 1 << 20)).too_large);

    // The control, and a parent's block.
    d.bound_repeats = false;
    block.clearRetainingCapacity();
    for (0..64) |i| try writeInt(&block, gpa, 0x80, 7, 62 + i % 32);
    try testing.expect(!(try d.decode(a, block.items, 1 << 20)).too_large);
}

test "the encoder: static references, literals, lower-case names, round trip" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var e: Encoder = .{};
    defer e.deinit(gpa);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    const fields = [_]Field{
        .{ .name = ":status", .value = "200" },
        .{ .name = "Content-Type", .value = "text/plain" },
        .{ .name = "X-Custom", .value = "Some Value" },
        .{ .name = "Set-Cookie", .value = "a=1" },
        .{ .name = "cache-control", .value = "" },
        .{ .name = "x-empty", .value = "" },
        .{ .name = "Content-Length", .value = "123" },
    };
    try e.encode(&out, gpa, &fields);
    // No size update (the table starts at the peer's 4096), then :status
    // 200 as static index 8.
    try testing.expectEqual(0x88, out.items[0]);
    var d: Decoder = try .init(gpa, 4096);
    defer d.deinit();
    const r = try d.decode(arena.allocator(), out.items, 1 << 20);
    try testing.expectEqual(fields.len, r.fields.len);
    for (fields, r.fields) |f, g| {
        var lower: [64]u8 = undefined;
        try testing.expectEqualStrings(std.ascii.lowerString(&lower, f.name), g.name);
        try testing.expectEqualStrings(f.value, g.value);
    }
    // Indexed: content-type, x-custom, cache-control, x-empty, in lower
    // case; not Set-Cookie (never indexed: 0x1N, by its static name 55)
    // nor Content-Length (not worth it).
    try testing.expectEqual(4, d.table.len);
    try testing.expectEqualStrings("x-empty", d.table.get(1).?.name);
    try testing.expectEqualStrings("content-type", d.table.get(4).?.name);
    try testing.expect(std.mem.indexOf(u8, out.items, &.{ 0x1f, 0x28 }) != null);
    try testing.expectEqual(e.table.?.len, d.table.len);
    // The second block: those four as one byte each.
    out.clearRetainingCapacity();
    try e.encode(&out, gpa, fields[0..3]);
    try testing.expectEqualSlices(u8, &.{ 0x88, 0x80 | 65, 0x80 | 64 }, out.items);
    const r2 = try d.decode(arena.allocator(), out.items, 1 << 20);
    for (fields[0..3], r2.fields) |f, g| try testing.expectEqualStrings(f.value, g.value);
}

test "the encoder's table moves with the peer's: eviction, a new value of a name, size updates (§4.2)" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var e: Encoder = .{};
    defer e.deinit(gpa);
    var d: Decoder = try .init(gpa, 4096);
    defer d.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var prng: std.Random.DefaultPrng = .init(7541);
    const rand = prng.random();
    const names = [_][]const u8{ "x-a", "X-B", "server", "via", "x-long", "date", "etag", "cookie" };
    var values: [8][300]u8 = undefined;
    var block: [6]Field = undefined;
    for (0..3000) |round| {
        // The peer's limit moves now and then, down and back up.
        if (round % 97 == 0) e.setPeerLimit(@intCast(rand.uintLessThan(u32, 5000)));
        if (round % 97 == 1) e.setPeerLimit(4096);
        for (&block, 0..) |*f, i| {
            const v = &values[i];
            // Few distinct values, so most repeat; some long.
            const len = if (rand.uintLessThan(u8, 10) == 0) 200 + rand.uintLessThan(usize, 100) else 1 + rand.uintLessThan(usize, 12);
            @memset(v[0..len], 'a' + cast(u8, rand.uintLessThan(u8, 4)));
            f.* = .{ .name = names[rand.uintLessThan(usize, names.len)], .value = v[0..len] };
        }
        out.clearRetainingCapacity();
        try e.encode(&out, gpa, &block);
        _ = arena.reset(.retain_capacity);
        const r = try d.decode(arena.allocator(), out.items, 1 << 20);
        try testing.expectEqual(block.len, r.fields.len);
        for (block, r.fields) |f, g| try testing.expectEqualStrings(f.value, g.value);
        // The two tables hold the same, entry for entry.
        const t = &e.table.?;
        try testing.expectEqual(t.len, d.table.len);
        try testing.expectEqual(t.max_size, d.table.max_size);
        for (1..t.len + 1) |i| {
            try testing.expectEqualStrings(t.get(i).?.name, d.table.get(i).?.name);
            try testing.expectEqualStrings(t.get(i).?.value, d.table.get(i).?.value);
        }
        // Nothing evicted is still looked up.
        try testing.expect(e.by_field.count() <= t.len and e.by_name.count() <= t.len);
    }
}

test "the encoder signals the least size between blocks, then the size now (§4.2)" {
    const gpa = testing.allocator;
    var e: Encoder = .{};
    defer e.deinit(gpa);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    const f = [_]Field{.{ .name = "x-a", .value = "1" }};
    try e.encode(&out, gpa, &f);
    try testing.expectEqual(1, e.table.?.len);
    // Down to 0 and back between blocks: the entry goes; both sizes are
    // signalled, the least first.
    e.setPeerLimit(0);
    e.setPeerLimit(4096);
    out.clearRetainingCapacity();
    try e.encode(&out, gpa, &f);
    try testing.expectEqualSlices(u8, &.{ 0x20, 0x3f, 0xe1, 0x1f }, out.items[0..4]);
    // A larger limit than 4096: no update, the table stays at 4096.
    e.setPeerLimit(65536);
    out.clearRetainingCapacity();
    try e.encode(&out, gpa, &f);
    try testing.expectEqualSlices(u8, &.{0x80 | 62}, out.items);
    // Lower: one update to it.
    e.setPeerLimit(100);
    out.clearRetainingCapacity();
    try e.encode(&out, gpa, &f);
    try testing.expectEqualSlices(u8, &.{ 0x3f, 0x45 }, out.items[0..2]);
}

test "random bytes: errors or fields, never a crash" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const rnd = prng.random();
    var d: Decoder = try .init(gpa, 4096);
    defer d.deinit();
    var buf: [256]u8 = undefined;
    for (0..20_000) |i| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const n = rnd.uintLessThan(usize, buf.len);
        rnd.bytes(buf[0..n]);
        // Half the time from a valid start, to get deeper.
        if (i % 2 == 0 and n > 0) buf[0] = 0x40;
        const r = d.decode(arena.allocator(), buf[0..n], 4096) catch continue;
        var total: usize = 0;
        for (r.fields) |f| total += fieldSize(f.name, f.value);
        try testing.expect(total <= 4096);
        try testing.expect(d.table.size <= d.table.max_size);
    }
}

test "blocks nghttp2's encoder made decode to what it was given" {
    // src/h2/testdata/nghttp2_deflate.json: 40 request header lists run
    // through nghttp2's deflatehd (nghttp2 1.70) with tables of 4096 and 256
    // bytes: dynamic indexing, Huffman, evictions, size updates.
    const Case = struct { wire: []const u8, headers: []const [2][]const u8 };
    const Data = struct { @"4096": []const Case, @"256": []const Case };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const data = try std.json.parseFromSliceLeaky(Data, a, @embedFile("testdata/nghttp2_deflate.json"), .{});
    for ([_]struct { usize, []const Case }{ .{ 4096, data.@"4096" }, .{ 256, data.@"256" } }) |run| {
        var d: Decoder = try .init(testing.allocator, 4096);
        defer d.deinit();
        try testing.expectEqual(40, run[1].len);
        for (run[1]) |c| {
            const block = try a.alloc(u8, c.wire.len / 2);
            _ = try std.fmt.hexToBytes(block, c.wire);
            const r = try d.decode(a, block, 1 << 20);
            try testing.expectEqual(c.headers.len, r.fields.len);
            for (c.headers, r.fields) |h, f| {
                try testing.expectEqualStrings(h[0], f.name);
                try testing.expectEqualStrings(h[1], f.value);
            }
            try testing.expect(d.table.size <= run[0]);
        }
    }
}
