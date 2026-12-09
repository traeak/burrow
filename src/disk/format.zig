//! The disk tier's on-disk structures (docs/disk.md, "On disk"): the
//! superblock and the record header. Pure encoding over byte slices, little
//! endian, no I/O.

const std = @import("std");

/// Everything on disk starts on a block boundary.
pub const block: u64 = 4096;

pub const Crc = std.hash.crc.@"CRC-32/ISCSI";

pub const StoreId = [16]u8;

// ---------------------------------------------------------------- superblock

pub const super_magic = "BURROWD1";
pub const super_version: u32 = 1;
const super_used = 100;

/// Bytes a checkpoint spends on each index entry (step 2 writes them).
pub const checkpoint_entry_len: u64 = 48;
const checkpoint_header_len: u64 = 64;

pub const Superblock = struct {
    store_id: StoreId,
    /// The store's size in bytes, as formatted.
    size: u64,
    /// What the index (and so each checkpoint) was sized for.
    avg_object_bytes: u64,
    /// The most records the index holds.
    max_entries: u64,
    checkpoint_a: u64,
    checkpoint_b: u64,
    checkpoint_len: u64,
    /// The log: `[log_start, log_end)`, block aligned.
    log_start: u64,
    log_end: u64,

    pub const Error = error{ TooSmall, BadAvgObjectBytes };

    /// The layout of a store of `size` bytes: the superblock, checkpoints
    /// A and B sized for `size / avg_object_bytes` entries, then the log.
    pub fn layout(store_id: StoreId, size: u64, avg_object_bytes: u64) Error!Superblock {
        if (avg_object_bytes < block) return error.BadAvgObjectBytes;
        const end = size / block * block;
        if (end < 64 * block) return error.TooSmall;
        const max_entries = (end - block) / avg_object_bytes;
        const ckpt = alignUp(checkpoint_header_len + max_entries * checkpoint_entry_len, block);
        const log_start = block + 2 * ckpt;
        if (log_start + 16 * block > end) return error.TooSmall;
        return .{
            .store_id = store_id,
            .size = size,
            .avg_object_bytes = avg_object_bytes,
            .max_entries = max_entries,
            .checkpoint_a = block,
            .checkpoint_b = block + ckpt,
            .checkpoint_len = ckpt,
            .log_start = log_start,
            .log_end = end,
        };
    }

    pub fn encode(sb: Superblock, out: *[block]u8) void {
        @memset(out, 0);
        @memcpy(out[0..8], super_magic);
        put(u32, out, 8, super_version);
        put(u32, out, 12, block);
        @memcpy(out[16..32], &sb.store_id);
        put(u64, out, 32, sb.size);
        put(u64, out, 40, sb.avg_object_bytes);
        put(u64, out, 48, sb.max_entries);
        put(u64, out, 56, sb.checkpoint_a);
        put(u64, out, 64, sb.checkpoint_b);
        put(u64, out, 72, sb.checkpoint_len);
        put(u64, out, 80, sb.log_start);
        put(u64, out, 88, sb.log_end);
        put(u32, out, 96, Crc.hash(out[0..96]));
    }

    pub const DecodeError = error{ NotABurrowStore, UnknownVersion, BadSuperblock };

    pub fn decode(b: *const [block]u8) DecodeError!Superblock {
        if (!std.mem.eql(u8, b[0..8], super_magic)) return error.NotABurrowStore;
        if (get(u32, b, 96) != Crc.hash(b[0..96])) return error.BadSuperblock;
        if (get(u32, b, 8) != super_version) return error.UnknownVersion;
        if (get(u32, b, 12) != block) return error.BadSuperblock;
        const sb: Superblock = .{
            .store_id = b[16..32].*,
            .size = get(u64, b, 32),
            .avg_object_bytes = get(u64, b, 40),
            .max_entries = get(u64, b, 48),
            .checkpoint_a = get(u64, b, 56),
            .checkpoint_b = get(u64, b, 64),
            .checkpoint_len = get(u64, b, 72),
            .log_start = get(u64, b, 80),
            .log_end = get(u64, b, 88),
        };
        // The layout must be the one `layout` gives.
        const want = layout(sb.store_id, sb.size, sb.avg_object_bytes) catch return error.BadSuperblock;
        if (!std.meta.eql(want, sb)) return error.BadSuperblock;
        return sb;
    }

    pub fn logLen(sb: Superblock) u64 {
        return sb.log_end - sb.log_start;
    }
};

// ---------------------------------------------------------------- records

pub const record_magic = "BRec";
pub const record_version: u16 = 1;
pub const header_len = 96;

pub const Kind = enum(u8) {
    object = 1,
    /// New metadata for a body held by an earlier record (step 4).
    update = 2,
    /// The key is no longer cached (step 4).
    tombstone = 3,
    /// The rest of the log, skipped: the next record is at `log_start`.
    pad = 4,
    _,
};

pub const Header = struct {
    kind: Kind,
    store_id: StoreId,
    seq: u64,
    key_len: u32,
    meta_len: u32,
    body_len: u64,
    /// For `update`: the record holding the body.
    body_seq: u64 = 0,
    body_off: u64 = 0,
    header_crc: u32 = 0,
    body_crc: u32 = 0,

    /// Header, key and metadata: what a reader reads first.
    pub fn prefixLen(h: Header) u64 {
        return header_len + @as(u64, h.key_len) + h.meta_len;
    }

    /// The whole record, padded to a block.
    pub fn recordLen(h: Header) u64 {
        return alignUp(h.prefixLen() + h.body_len, block);
    }

    pub fn encode(h: Header, out: *[header_len]u8) void {
        @memset(out, 0);
        @memcpy(out[0..4], record_magic);
        put(u16, out, 4, record_version);
        out[6] = @backingInt(h.kind);
        @memcpy(out[8..24], &h.store_id);
        put(u64, out, 24, h.seq);
        put(u32, out, 32, h.key_len);
        put(u32, out, 36, h.meta_len);
        put(u64, out, 40, h.body_len);
        put(u64, out, 48, h.body_seq);
        put(u64, out, 56, h.body_off);
        put(u32, out, 64, h.header_crc);
        put(u32, out, 68, h.body_crc);
    }

    pub const DecodeError = error{ NotARecord, UnknownVersion };

    pub fn decode(b: *const [header_len]u8) DecodeError!Header {
        if (!std.mem.eql(u8, b[0..4], record_magic)) return error.NotARecord;
        if (get(u16, b, 4) != record_version) return error.UnknownVersion;
        return .{
            .kind = @fromBackingInt(@intCast(b[6])),
            .store_id = b[8..24].*,
            .seq = get(u64, b, 24),
            .key_len = get(u32, b, 32),
            .meta_len = get(u32, b, 36),
            .body_len = get(u64, b, 40),
            .body_seq = get(u64, b, 48),
            .body_off = get(u64, b, 56),
            .header_crc = get(u32, b, 64),
            .body_crc = get(u32, b, 68),
        };
    }
};

/// The header CRC: over the header with its CRC field zero, the key and
/// the metadata.
pub fn headerCrc(h: Header, key: []const u8, meta: []const u8) u32 {
    var z = h;
    z.header_crc = 0;
    var b: [header_len]u8 = undefined;
    z.encode(&b);
    var c = Crc.init();
    c.update(&b);
    c.update(key);
    c.update(meta);
    return c.final();
}

/// Lays out a whole record (header, key, metadata, body, zero padding)
/// with both CRCs set. Allocates `h.recordLen()` bytes, block aligned.
pub fn buildRecord(gpa: std.mem.Allocator, h_in: Header, key: []const u8, meta: []const u8, body: []const u8) ![]align(block) u8 {
    var h = h_in;
    h.key_len = @intCast(key.len);
    h.meta_len = @intCast(meta.len);
    h.body_len = body.len;
    h.body_crc = Crc.hash(body);
    h.header_crc = headerCrc(h, key, meta);
    const buf = try gpa.alignedAlloc(u8, .fromByteUnits(block), @intCast(h.recordLen()));
    @memset(buf, 0);
    h.encode(buf[0..header_len]);
    var at: usize = header_len;
    @memcpy(buf[at..][0..key.len], key);
    at += key.len;
    @memcpy(buf[at..][0..meta.len], meta);
    at += meta.len;
    @memcpy(buf[at..][0..body.len], body);
    return buf;
}

/// What a record's first bytes say, checked: the header decodes, is of
/// `store_id`, and its CRC matches the key and metadata that follow.
/// `prefix` holds at least `header_len` bytes; `error.Short` asks for
/// `prefixLen()` of them.
pub fn checkPrefix(prefix: []const u8, store_id: StoreId) !Header {
    if (prefix.len < header_len) return error.Short;
    const h = try Header.decode(prefix[0..header_len]);
    if (!std.mem.eql(u8, &h.store_id, &store_id)) return error.OtherStore;
    if (prefix.len < h.prefixLen()) return error.Short;
    const key = prefix[header_len..][0..h.key_len];
    const meta = prefix[header_len + h.key_len ..][0..h.meta_len];
    if (headerCrc(h, key, meta) != h.header_crc) return error.BadHeaderCrc;
    return h;
}

pub fn alignUp(n: u64, a: u64) u64 {
    return (n + a - 1) / a * a;
}

fn put(comptime T: type, b: []u8, at: usize, v: T) void {
    std.mem.writeInt(T, b[at..][0..@sizeOf(T)], v, .little);
}

fn get(comptime T: type, b: []const u8, at: usize) T {
    return std.mem.readInt(T, b[at..][0..@sizeOf(T)], .little);
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "superblock round trip, and what it refuses" {
    const id: StoreId = @splat(7);
    const sb = try Superblock.layout(id, 64 << 20, 16 << 10);
    try testing.expectEqual(block, sb.checkpoint_a);
    try testing.expect(sb.log_start < sb.log_end and sb.log_start % block == 0);
    var b: [block]u8 = undefined;
    sb.encode(&b);
    try testing.expectEqual(sb, try Superblock.decode(&b));
    b[40] ^= 1;
    try testing.expectError(error.BadSuperblock, Superblock.decode(&b));
    b[0] = 'X';
    try testing.expectError(error.NotABurrowStore, Superblock.decode(&b));
    try testing.expectError(error.TooSmall, Superblock.layout(id, 128 << 10, 16 << 10));
}

test "a record checks itself" {
    const gpa = testing.allocator;
    const id: StoreId = @splat(3);
    const rec = try buildRecord(gpa, .{ .kind = .object, .store_id = id, .seq = 42, .key_len = 0, .meta_len = 0, .body_len = 0 }, "GET http://a/b", "meta!", "the body");
    defer gpa.free(rec);
    try testing.expectEqual(block, rec.len);
    const h = try checkPrefix(rec, id);
    try testing.expectEqual(42, h.seq);
    try testing.expectEqual(Crc.hash("the body"), h.body_crc);
    try testing.expectError(error.OtherStore, checkPrefix(rec, @splat(4)));
    try testing.expectError(error.Short, checkPrefix(rec[0..100], id));
    // One bit of the key changed: the header CRC catches it.
    rec[header_len] ^= 0x20;
    try testing.expectError(error.BadHeaderCrc, checkPrefix(rec, id));
}
