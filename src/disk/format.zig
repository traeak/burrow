//! The disk tier's on-disk structures (docs/disk.md, "On disk"): the
//! superblock, the checkpoint header and the record header. Pure encoding
//! over byte slices, little endian, no I/O.

const std = @import("std");
const cast = @import("cast").cast;
const table = @import("table.zig");

/// Everything on disk starts on a block boundary.
pub const block: u64 = 4096;

pub const Crc = @import("crc.zig").Crc;

pub const StoreId = [16]u8;

/// The most a count kept on disk (a seq, a generation, a serial, the
/// head's position in bytes) is taken to be. No store gets there: at 10
/// GB/s its head would in 14 years. A larger one is damage, or someone's
/// who can write the store, and a CRC is no proof against them; one within
/// it can be added to without wrapping.
pub const max_count: u64 = 1 << 62;

// ---------------------------------------------------------------- superblock

pub const super_magic = "BURROWD1";
/// Version 4: a checkpoint is the index table (docs/index-size.md, step
/// 5C), so the layout `layout` gives changed. No version before is read:
/// such a store is formatted again.
pub const super_version: u32 = 5;
const super_crc_at = 180;

/// The longest label a store may have.
pub const max_label = 64;

// ----------------------------------------------------------------- set state

/// What a store of a set last ran with (docs/disk.md, "Several stores"):
/// the set's generation and a digest of its members. Kept in two slots in
/// the superblock's block, past the superblock, written in turn: the valid
/// one with the higher `serial` is the state. Both zero (a store formatted
/// before there were sets): generation 0.
pub const SetState = struct {
    /// +1 per write, to tell the newer slot.
    serial: u64 = 0,
    gen: u64 = 0,
    /// `membersDigest` of the stores the set ran with at `gen`.
    members: u64 = 0,

    pub const slot_len = 512;
    /// Where the slots are: in block 0, past the superblock.
    pub const slots = [2]u64{ 2048, 3072 };
    const magic = "BSET";
    const version: u16 = 1;
    const crc_at = 32;

    pub fn encode(st: SetState, out: *[slot_len]u8) void {
        @memset(out, 0);
        @memcpy(out[0..4], magic);
        put(u16, out, 4, version);
        put(u64, out, 8, st.serial);
        put(u64, out, 16, st.gen);
        put(u64, out, 24, st.members);
        put(u32, out, crc_at, Crc.hash(out[0..crc_at]));
    }

    /// The state a slot holds, or null if it holds none that checks.
    pub fn decode(b: *const [slot_len]u8) ?SetState {
        if (!std.mem.eql(u8, b[0..4], magic)) return null;
        if (get(u32, b, crc_at) != Crc.hash(b[0..crc_at])) return null;
        if (get(u16, b, 4) != version) return null;
        // serial, gen
        for ([_]usize{ 8, 16 }) |at| if (max_count < get(u64, b, at)) return null;
        return .{ .serial = get(u64, b, 8), .gen = get(u64, b, 16), .members = get(u64, b, 24) };
    }

    /// The state of block 0's two slots: the newer that checks, or
    /// generation 0 if neither does.
    pub fn read(block0: *const [block]u8) SetState {
        const a = decode(block0[slots[0]..][0..slot_len]);
        const b = decode(block0[slots[1]..][0..slot_len]);
        if (a) |x| if (b) |y| return if (y.serial > x.serial) y else x;
        return a orelse b orelse .{};
    }

    /// The slot the state after `st` goes in: the one `st` is not in.
    pub fn nextSlot(st: SetState) u64 {
        return slots[@intCast((st.serial + 1) % 2)];
    }
};

/// Written by an open with nothing to replay, in place of a checkpoint: an
/// amendment to the newest one, generation `gen`. The seqs go on from
/// `next_seq`, past any a record lost to a power cut may have, and the
/// write limit from `limit_ahead`, both as in `Checkpoint`; its table and
/// head stand. Replay from that checkpoint starts with them, and so
/// follows the records written since the open. A later checkpoint has both
/// in its own header, and the mark is then stale. Kept as `SetState` is,
/// in two slots of block 0 written in turn: one torn leaves the other.
pub const OpenMark = struct {
    store_id: StoreId = @splat(0),
    /// +1 per write, to tell the newer slot.
    serial: u64 = 0,
    /// The checkpoint amended (0: no mark).
    gen: u64 = 0,
    next_seq: u64 = 0,
    limit_ahead: u64 = 0,

    pub const slot_len = 512;
    /// Between and after `SetState`'s.
    pub const slots = [2]u64{ 2560, 3584 };
    const magic = "BOpn";
    const version: u16 = 1;
    const crc_at = 56;

    pub fn encode(m: OpenMark, out: *[slot_len]u8) void {
        @memset(out, 0);
        @memcpy(out[0..4], magic);
        put(u16, out, 4, version);
        @memcpy(out[8..24], &m.store_id);
        put(u64, out, 24, m.serial);
        put(u64, out, 32, m.gen);
        put(u64, out, 40, m.next_seq);
        put(u64, out, 48, m.limit_ahead);
        put(u32, out, crc_at, Crc.hash(out[0..crc_at]));
    }

    /// The mark a slot holds, or null if it holds none that checks.
    pub fn decode(b: *const [slot_len]u8) ?OpenMark {
        if (!std.mem.eql(u8, b[0..4], magic)) return null;
        if (get(u32, b, crc_at) != Crc.hash(b[0..crc_at])) return null;
        if (get(u16, b, 4) != version) return null;
        // serial, next_seq
        for ([_]usize{ 24, 40 }) |at| if (max_count < get(u64, b, at)) return null;
        return .{ .store_id = b[8..24].*, .serial = get(u64, b, 24), .gen = get(u64, b, 32), .next_seq = get(u64, b, 40), .limit_ahead = get(u64, b, 48) };
    }

    /// Store `id`'s newer mark in block 0, or none.
    pub fn read(block0: *const [block]u8, id: StoreId) OpenMark {
        var newest: OpenMark = .{};
        for (slots) |at| {
            const m = decode(block0[@intCast(at)..][0..slot_len]) orelse continue;
            if (std.mem.eql(u8, &m.store_id, &id) and newest.serial < m.serial) newest = m;
        }
        return newest;
    }

    /// The slot the mark after `m` goes in: the one `m` is not in.
    pub fn nextSlot(m: OpenMark) u64 {
        return slots[@intCast((m.serial + 1) % 2)];
    }
};

/// A digest of a set's members: their store ids, in any order.
pub fn membersDigest(ids: []const StoreId) u64 {
    // Order-free: the sum of each id's own hash.
    var sum: u64 = 0;
    for (ids) |id| sum +%= std.hash.Wyhash.hash(0x6275_7272_6f77, &id);
    return sum;
}

/// A checkpoint's header: in the first block of its area, the table's
/// buckets after it (`Checkpoint`).
pub const checkpoint_header_len = 128;

pub const Superblock = struct {
    store_id: StoreId,
    /// The set of stores this one belongs to: random at format, or the
    /// set's it joins. Stores serving one cache from several disks share
    /// it; a set refuses a store of another (`disk_set.zig`).
    set_id: StoreId = @splat(0),
    /// The name of the cache the store is for (remap's `cache_name`; ""
    /// the default cache): `label()`.
    label_len: u8 = 0,
    label_buf: [max_label]u8 = @splat(0),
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

    pub const Error = error{ TooSmall, BadAvgObjectBytes, BadLabel };

    pub fn label(sb: *const Superblock) []const u8 {
        return sb.label_buf[0..sb.label_len];
    }

    /// Sets the label: at most `max_label` bytes, with no control bytes.
    pub fn setLabel(sb: *Superblock, text: []const u8) Error!void {
        if (!validLabel(text)) return error.BadLabel;
        sb.label_buf = @splat(0);
        @memcpy(sb.label_buf[0..text.len], text);
        sb.label_len = @intCast(text.len);
    }

    pub fn validLabel(text: []const u8) bool {
        if (text.len > max_label) return false;
        for (text) |ch| if (ch < 0x20 or ch == 0x7f) return false;
        return true;
    }

    /// The layout of a store of `size` bytes: the superblock, checkpoints
    /// A and B sized for `size / avg_object_bytes` entries, then the log.
    pub fn layout(store_id: StoreId, size: u64, avg_object_bytes: u64) Error!Superblock {
        if (avg_object_bytes < block) return error.BadAvgObjectBytes;
        const end = size / block * block;
        if (end < 64 * block) return error.TooSmall;
        const max_entries = (end - block) / avg_object_bytes;
        // A block for the header, then the table, whole buckets to a
        // block.
        const ckpt = block + table.Table.bucketsFor(max_entries) * @sizeOf(table.Bucket);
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
        @memcpy(out[96..112], &sb.set_id);
        put(u32, out, 112, sb.label_len);
        @memcpy(out[116..][0..max_label], &sb.label_buf);
        put(u32, out, super_crc_at, Crc.hash(out[0..super_crc_at]));
    }

    pub const DecodeError = error{ NotABurrowStore, UnknownVersion, BadSuperblock };

    pub fn decode(b: *const [block]u8) DecodeError!Superblock {
        if (!std.mem.eql(u8, b[0..8], super_magic)) return error.NotABurrowStore;
        if (get(u32, b, super_crc_at) != Crc.hash(b[0..super_crc_at])) {
            // Version 1's CRC was at 96: name it, rather than a damaged
            // store.
            if (get(u32, b, 8) != super_version) return error.UnknownVersion;
            return error.BadSuperblock;
        }
        if (get(u32, b, 8) != super_version) return error.UnknownVersion;
        if (get(u32, b, 12) != block) return error.BadSuperblock;
        var sb: Superblock = .{
            .store_id = b[16..32].*,
            .size = get(u64, b, 32),
            .avg_object_bytes = get(u64, b, 40),
            .max_entries = get(u64, b, 48),
            .checkpoint_a = get(u64, b, 56),
            .checkpoint_b = get(u64, b, 64),
            .checkpoint_len = get(u64, b, 72),
            .log_start = get(u64, b, 80),
            .log_end = get(u64, b, 88),
            .set_id = b[96..112].*,
            .label_buf = b[116..][0..max_label].*,
        };
        const len = get(u32, b, 112);
        if (len > max_label) return error.BadSuperblock;
        sb.label_len = @intCast(len);
        // A label as `setLabel` writes it: valid, zero past its end.
        if (!validLabel(sb.label())) return error.BadSuperblock;
        for (sb.label_buf[len..]) |ch| if (ch != 0) return error.BadSuperblock;
        // The layout must be the one `layout` gives.
        var want = layout(sb.store_id, sb.size, sb.avg_object_bytes) catch return error.BadSuperblock;
        want.set_id = sb.set_id;
        want.label_len = sb.label_len;
        want.label_buf = sb.label_buf;
        if (!std.meta.eql(want, sb)) return error.BadSuperblock;
        return sb;
    }

    pub fn logLen(sb: Superblock) u64 {
        return sb.log_end - sb.log_start;
    }
};

// ---------------------------------------------------------------- checkpoints

pub const checkpoint_magic = "BCkp";
/// Version 3: the table (docs/index-size.md, step 5C); 4: the header's
/// `limit_ahead`; 5: each block stamped with the checkpoint that wrote
/// it, a checkpoint writing only the blocks changed. burrow has never
/// been deployed, so there is no reading an older version: such a store
/// is formatted again.
pub const checkpoint_version: u16 = 5;

/// A checkpoint's header, at the start of its area (A or B). The table's
/// buckets follow from the next block, as they are in memory, a block of
/// them (`table.buckets_per_block`) to each CRC: the first bucket's
/// `spare` holds the CRC of the block, that `spare` zero
/// (`table.chunkCrc`), the second's and third's the generation of the
/// checkpoint that wrote the block (`table.blockGen`). A checkpoint
/// writes only the blocks changed since its area last had them, so its
/// blocks are of its generation or older; one newer is of a checkpoint
/// torn over this one, and refused. Written last, after the buckets are
/// synced.
pub const Checkpoint = struct {
    store_id: StoreId,
    /// +1 per checkpoint; the newest one that checks is used.
    gen: u64,
    /// Where the next record was to go when the copy of the table began,
    /// and its seq: replay starts there.
    head: u64,
    next_seq: u64,
    /// The table's buckets that follow, as many as the store's (0: none,
    /// an empty table, as `formatStore` writes it).
    buckets: u64,
    /// How far the head had moved since the store was formatted, the
    /// space pads skip included, when the index was copied: a record's
    /// position (docs/index-size.md) goes on from it, in whichever burrow
    /// opens the store next. The lap is `head_pos / logLen`.
    head_pos: u64 = 0,
    /// How far the write limit was past a lap behind the head: records
    /// a torn write may have reached, where replay stopped, are dead
    /// (`Store.limit`), and stay so at the next open, until the head
    /// passes them. At most a lap.
    limit_ahead: u64 = 0,

    pub const DecodeError = error{ NotACheckpoint, UnknownVersion, BadCheckpoint };

    pub fn encode(c: Checkpoint, out: *[checkpoint_header_len]u8) void {
        @memset(out, 0);
        @memcpy(out[0..4], checkpoint_magic);
        put(u16, out, 4, checkpoint_version);
        @memcpy(out[8..24], &c.store_id);
        put(u64, out, 24, c.gen);
        put(u64, out, 32, c.head);
        put(u64, out, 40, c.next_seq);
        put(u64, out, 48, c.buckets);
        put(u64, out, 56, c.limit_ahead);
        put(u64, out, 64, c.head_pos);
        put(u32, out, checkpoint_header_len - 4, Crc.hash(out[0 .. checkpoint_header_len - 4]));
    }

    pub fn decode(b: *const [checkpoint_header_len]u8) DecodeError!Checkpoint {
        if (!std.mem.eql(u8, b[0..4], checkpoint_magic)) return error.NotACheckpoint;
        if (get(u32, b, checkpoint_header_len - 4) != Crc.hash(b[0 .. checkpoint_header_len - 4])) {
            // Version 1's CRC was at 60: name it, rather than a damaged
            // checkpoint.
            if (get(u16, b, 4) != checkpoint_version) return error.UnknownVersion;
            return error.BadCheckpoint;
        }
        if (get(u16, b, 4) != checkpoint_version) return error.UnknownVersion;
        // gen, next_seq, head_pos
        for ([_]usize{ 24, 40, 64 }) |at| if (max_count < get(u64, b, at)) return error.BadCheckpoint;
        return .{
            .store_id = b[8..24].*,
            .gen = get(u64, b, 24),
            .head = get(u64, b, 32),
            .next_seq = get(u64, b, 40),
            .buckets = get(u64, b, 48),
            .head_pos = get(u64, b, 64),
            .limit_ahead = get(u64, b, 56),
        };
    }

    /// Where the buckets of the checkpoint area at `at` start.
    pub fn tableAt(at: u64) u64 {
        return at + block;
    }
};

// ---------------------------------------------------------------- records

pub const record_magic = "BRec";
pub const record_version: u16 = 2;
pub const header_len = 96;

pub const Kind = enum(u8) {
    object = 1,
    /// New metadata for a body held by an earlier record of the key (a
    /// 304's freshened fields): `body_*` say where it is.
    update = 2,
    /// The key is no longer cached: an invalidation, replayed after a
    /// crash as it was applied before.
    tombstone = 3,
    /// The rest of the log, skipped: the next record is at `log_start`.
    pad = 4,
    /// A piece of an object written as it arrived (docs/index-size.md,
    /// step 7A): its body only, no key or metadata, and no index entry.
    /// Only the manifest that lists it makes it part of an object.
    fragment = 5,
    /// An object written in fragments, written after them: the key and
    /// metadata, and as its body the fragments' list (`FragRef`s). The
    /// object's one index entry is this record's. `body_seq` and
    /// `body_off` are its first fragment's (the oldest: the object lives
    /// as long as it does), and `body_at` is the object's length.
    manifest = 6,
    /// A sliced object's head (docs/slicing.md): the key, the metadata,
    /// and as its body its `SliceInfo`. Indexed as an object is: a key
    /// has an object or a head, the newest. Its blocks are manifests
    /// under `blockKey`s.
    head = 7,
    _,
};

/// A sliced object's shape, a head's body: the representation's complete
/// length, the block size, and the id of the representation (chosen when
/// its head is first written), which every block's key carries: blocks
/// of two representations are never combined (RFC 9111 §3.4).
pub const SliceInfo = struct {
    length: u64,
    block_bytes: u32,
    id: u64,

    pub const len_bytes = 24;

    pub fn encode(i: SliceInfo, out: *[len_bytes]u8) void {
        @memset(out, 0);
        put(u64, out, 0, i.length);
        put(u32, out, 8, i.block_bytes);
        put(u64, out, 16, i.id);
    }

    pub fn decode(b: *const [len_bytes]u8) SliceInfo {
        return .{ .length = get(u64, b, 0), .block_bytes = get(u32, b, 8), .id = get(u64, b, 16) };
    }

    /// How many blocks the representation has.
    pub fn blocks(i: SliceInfo) u64 {
        if (i.block_bytes == 0) return 0;
        // Not `length + block_bytes - 1`, which wraps near the last u64:
        // right for any length, though none past `http.max_length` is
        // taken from a parent or the disk.
        return i.length / i.block_bytes + @intFromBool(i.length % i.block_bytes != 0);
    }

    /// Block `index`'s length: a whole block but the last; 0 past the end.
    pub fn blockLen(i: SliceInfo, index: u64) u64 {
        if (i.blocks() <= index) return 0;
        return @min(cast(u64, i.block_bytes), i.length - index * i.block_bytes);
    }
};

/// The key block `index` of the sliced object `key` (a cache key) is
/// stored under. It starts with a byte no cache key starts with (they
/// start with the method), and ends with the representation's id and the
/// index, fixed in place: no cache key and no other block's key is equal.
pub fn blockKey(gpa: std.mem.Allocator, key: []const u8, id: u64, index: u64) ![]u8 {
    return std.fmt.allocPrint(gpa, "\x01{s}\x00{x:0>16}/{d}", .{ key, id, index });
}

/// A manifest's entry for one of its fragments: where the fragment's
/// record is, its seq, and its body's length and CRC (which its own
/// header repeats: a reader checks the two agree).
pub const FragRef = struct {
    off: u64,
    seq: u64,
    len: u32,
    crc: u32,

    pub const len_bytes = 24;

    pub fn encode(f: FragRef, out: *[len_bytes]u8) void {
        put(u64, out, 0, f.off);
        put(u64, out, 8, f.seq);
        put(u32, out, 16, f.len);
        put(u32, out, 20, f.crc);
    }

    pub fn decode(b: *const [len_bytes]u8) FragRef {
        return .{ .off = get(u64, b, 0), .seq = get(u64, b, 8), .len = get(u32, b, 16), .crc = get(u32, b, 20) };
    }
};

/// What burrow makes its stores and their notes with: cached responses,
/// and the keys they are under, are not every local user's to read.
pub const owner_only: std.Io.File.Permissions = .fromMode(0o600);

pub const Header = struct {
    kind: Kind,
    store_id: StoreId,
    seq: u64,
    key_len: u32,
    meta_len: u32,
    /// The body's length and CRC; for an `update`, those of the body it
    /// refers to, which it does not hold.
    body_len: u64,
    /// For `update`: the record holding the body (its seq and offset), and
    /// where in the store the body starts.
    body_seq: u64 = 0,
    body_off: u64 = 0,
    body_at: u64 = 0,
    header_crc: u32 = 0,
    body_crc: u32 = 0,

    /// Header, key and metadata: what a reader reads first.
    pub fn prefixLen(h: Header) u64 {
        return header_len + cast(u64, h.key_len) + h.meta_len;
    }

    /// The whole record, padded to a block (an update holds no body).
    pub fn recordLen(h: Header) u64 {
        const body = if (h.kind == .update) 0 else h.body_len;
        return alignUp(h.prefixLen() + body, block);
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
        put(u64, out, 72, h.body_at);
    }

    pub const DecodeError = error{ NotARecord, UnknownVersion, BadLength };

    /// No store reaches this far: a length or an offset past it is none
    /// burrow wrote, and those within it can be added up without wrapping.
    const max_extent = 1 << 56;

    pub fn decode(b: *const [header_len]u8) DecodeError!Header {
        if (!std.mem.eql(u8, b[0..4], record_magic)) return error.NotARecord;
        if (get(u16, b, 4) != record_version) return error.UnknownVersion;
        // body_len, body_off, body_at. The CRC is no proof: whoever can
        // write the store can make one that fits.
        for ([_]usize{ 40, 56, 72 }) |at| if (max_extent < get(u64, b, at)) return error.BadLength;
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
            .body_at = get(u64, b, 72),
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
/// with both CRCs set. Allocates `h.recordLen()` bytes, block aligned. An
/// update or a tombstone has no body: its `body_len` and `body_crc` are
/// kept as given.
pub fn buildRecord(gpa: std.mem.Allocator, h_in: Header, key: []const u8, meta: []const u8, body: []const u8) ![]align(block) u8 {
    var h = h_in;
    h.key_len = @intCast(key.len);
    h.meta_len = @intCast(meta.len);
    if (h.kind != .update) {
        h.body_len = body.len;
        h.body_crc = Crc.hash(body);
    }
    h.header_crc = headerCrc(h, key, meta);
    const buf = try gpa.alignedAlloc(u8, .fromByteUnits(block), @intCast(h.recordLen()));
    @memset(buf, 0);
    h.encode(buf[0..header_len]);
    var at: usize = header_len;
    @memcpy(buf[at..][0..key.len], key);
    at += key.len;
    @memcpy(buf[at..][0..meta.len], meta);
    at += meta.len;
    if (h.kind != .update) @memcpy(buf[at..][0..body.len], body);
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
    var sb = try Superblock.layout(id, 64 << 20, 16 << 10);
    sb.set_id = @splat(3);
    try sb.setLabel("media");
    try testing.expectEqual(block, sb.checkpoint_a);
    try testing.expect(sb.log_start < sb.log_end and sb.log_start % block == 0);
    var b: [block]u8 = undefined;
    sb.encode(&b);
    const got = try Superblock.decode(&b);
    try testing.expectEqual(sb, got);
    try testing.expectEqualStrings("media", got.label());
    try testing.expectEqual(@as(StoreId, @splat(3)), got.set_id);
    // The label and set id are under the CRC.
    for ([_]usize{ 100, 117 }) |at| {
        var c = b;
        c[at] ^= 1;
        try testing.expectError(error.BadSuperblock, Superblock.decode(&c));
    }
    // Labels: no control bytes, at most max_label.
    try testing.expectError(error.BadLabel, sb.setLabel("a\nb"));
    try testing.expectError(error.BadLabel, sb.setLabel(&@as([max_label + 1]u8, @splat('x'))));
    try sb.setLabel(&@as([max_label]u8, @splat('x')));
    try sb.setLabel("");
    // A label longer than its bytes say, CRC and all, is refused.
    {
        var c = b;
        put(u32, &c, 112, max_label + 1);
        put(u32, &c, super_crc_at, Crc.hash(c[0..super_crc_at]));
        try testing.expectError(error.BadSuperblock, Superblock.decode(&c));
    }
    // A version 1 superblock: its CRC at 96.
    {
        var c = b;
        put(u32, &c, 8, 1);
        @memset(c[96..], 0);
        put(u32, &c, 96, Crc.hash(c[0..96]));
        try testing.expectError(error.UnknownVersion, Superblock.decode(&c));
    }
    b[40] ^= 1;
    try testing.expectError(error.BadSuperblock, Superblock.decode(&b));
    b[0] = 'X';
    try testing.expectError(error.NotABurrowStore, Superblock.decode(&b));
    try testing.expectError(error.TooSmall, Superblock.layout(id, 128 << 10, 16 << 10));
}

test "checkpoint header round trip" {
    const c: Checkpoint = .{ .store_id = @splat(9), .gen = 5, .head = 1 << 20, .next_seq = 77, .buckets = 3, .head_pos = 5 << 40, .limit_ahead = 3 * 4096 };
    var b: [checkpoint_header_len]u8 = undefined;
    c.encode(&b);
    try testing.expectEqual(c, try Checkpoint.decode(&b));
    // A version 1 header (its CRC at 60) is named, not taken as damaged.
    {
        var v1 = b;
        put(u16, &v1, 4, 1);
        put(u32, &v1, 60, Crc.hash(v1[0..60]));
        try testing.expectError(error.UnknownVersion, Checkpoint.decode(&v1));
    }
    // Version 2, the index's entries: named too.
    {
        var v2 = b;
        put(u16, &v2, 4, 2);
        put(u32, &v2, checkpoint_header_len - 4, Crc.hash(v2[0 .. checkpoint_header_len - 4]));
        try testing.expectError(error.UnknownVersion, Checkpoint.decode(&v2));
    }
    b[30] ^= 1;
    try testing.expectError(error.BadCheckpoint, Checkpoint.decode(&b));
}

test "a count no store reaches is refused, under a CRC that fits" {
    const c: Checkpoint = .{ .store_id = @splat(9), .gen = max_count, .head = 1 << 20, .next_seq = max_count, .buckets = 3, .head_pos = max_count };
    var b: [checkpoint_header_len]u8 = undefined;
    c.encode(&b);
    try testing.expectEqual(c, try Checkpoint.decode(&b));
    inline for (.{ "gen", "next_seq", "head_pos" }) |name| {
        var over = c;
        @field(over, name) += 1;
        over.encode(&b);
        try testing.expectError(error.BadCheckpoint, Checkpoint.decode(&b));
    }
    const m: OpenMark = .{ .store_id = @splat(9), .serial = max_count, .gen = 5, .next_seq = max_count };
    var mb: [OpenMark.slot_len]u8 = undefined;
    m.encode(&mb);
    try testing.expectEqual(m, OpenMark.decode(&mb).?);
    inline for (.{ "serial", "next_seq" }) |name| {
        var over = m;
        @field(over, name) += 1;
        over.encode(&mb);
        try testing.expectEqual(null, OpenMark.decode(&mb));
    }
    const st: SetState = .{ .serial = max_count, .gen = max_count, .members = 1 };
    var sb: [SetState.slot_len]u8 = undefined;
    st.encode(&sb);
    try testing.expectEqual(st, SetState.decode(&sb).?);
    inline for (.{ "serial", "gen" }) |name| {
        var over = st;
        @field(over, name) += 1;
        over.encode(&sb);
        try testing.expectEqual(null, SetState.decode(&sb));
    }
}

test "a checkpoint area holds the header's block and the table" {
    const sb = try Superblock.layout(@splat(1), 64 << 20, 16 << 10);
    const buckets = table.Table.bucketsFor(sb.max_entries);
    try testing.expectEqual(0, buckets % table.buckets_per_block);
    try testing.expectEqual(block + buckets * @sizeOf(table.Bucket), sb.checkpoint_len);
    try testing.expectEqual(sb.checkpoint_a + sb.checkpoint_len, sb.checkpoint_b);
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

test "set state: the newer slot that checks wins" {
    var b: [block]u8 = @splat(0);
    try std.testing.expectEqual(cast(u64, 0), SetState.read(&b).gen);
    var st: SetState = .{};
    for (1..4) |g| {
        const next: SetState = .{ .serial = st.serial + 1, .gen = g, .members = 7 };
        next.encode(b[st.nextSlot()..][0..SetState.slot_len]);
        st = next;
        try std.testing.expectEqual(cast(u64, g), SetState.read(&b).gen);
    }
    // A write torn in the newer slot: the older one is the state.
    const newest = SetState.slots[@intCast(st.serial % 2)];
    b[newest + 20] ^= 1;
    try std.testing.expectEqual(cast(u64, 2), SetState.read(&b).gen);
    try std.testing.expectEqual(membersDigest(&.{ @splat(1), @splat(2) }), membersDigest(&.{ @splat(2), @splat(1) }));
    try std.testing.expect(membersDigest(&.{@splat(1)}) != membersDigest(&.{ @splat(1), @splat(2) }));
}

test "an open's mark: the newer of two slots, one torn leaves the other, and only its own store's" {
    for (OpenMark.slots) |m| for (SetState.slots) |st| {
        try std.testing.expect(m + OpenMark.slot_len <= st or st + SetState.slot_len <= m);
    };
    for (OpenMark.slots) |m| try std.testing.expect(m % OpenMark.slot_len == 0 and m + OpenMark.slot_len <= block);
    var b: [block]u8 = @splat(0);
    const id: StoreId = @splat(3);
    try std.testing.expectEqual(OpenMark{}, OpenMark.read(&b, id));
    var m: OpenMark = .{ .store_id = id };
    for (1..5) |g| {
        const next: OpenMark = .{ .store_id = id, .serial = m.serial + 1, .gen = g, .next_seq = 100 * g, .limit_ahead = 4096 * g };
        next.encode(b[@intCast(m.nextSlot())..][0..OpenMark.slot_len]);
        m = next;
        try std.testing.expectEqual(m, OpenMark.read(&b, id));
    }
    try std.testing.expectEqual(OpenMark{}, OpenMark.read(&b, @splat(4)));
    b[@intCast(OpenMark.slots[@intCast(m.serial % 2)] + 40)] ^= 1;
    try std.testing.expectEqual(3, OpenMark.read(&b, id).gen);
}

test "a slice's blocks, and their keys: one for each representation and index, none a cache key" {
    const info: SliceInfo = .{ .length = 2 * 4096 + 1, .block_bytes = 4096, .id = 0xab };
    try std.testing.expectEqual(3, info.blocks());
    try std.testing.expectEqual(4096, info.blockLen(0));
    try std.testing.expectEqual(1, info.blockLen(2));
    try std.testing.expectEqual(0, info.blockLen(3));
    const even: SliceInfo = .{ .length = 2 * 4096, .block_bytes = 4096, .id = 1 };
    try std.testing.expectEqual(2, even.blocks());
    const most: SliceInfo = .{ .length = std.math.maxInt(u64), .block_bytes = 4096, .id = 1 };
    try std.testing.expectEqual(1 << 52, most.blocks());
    try std.testing.expectEqual(4095, most.blockLen((1 << 52) - 1));
    try std.testing.expectEqual(0, most.blockLen(1 << 52));
    try std.testing.expectEqual(4096, even.blockLen(1));
    var b: [SliceInfo.len_bytes]u8 = undefined;
    info.encode(&b);
    try std.testing.expectEqual(info, SliceInfo.decode(&b));
    const gpa = std.testing.allocator;
    const k = try blockKey(gpa, "GET:http://a/x", 0xab, 2);
    defer gpa.free(k);
    try std.testing.expectEqualStrings("\x01GET:http://a/x\x00" ++ "00000000000000ab/2", k);
    const other_id = try blockKey(gpa, "GET:http://a/x", 0xac, 2);
    defer gpa.free(other_id);
    const other_index = try blockKey(gpa, "GET:http://a/x", 0xab, 12);
    defer gpa.free(other_index);
    try std.testing.expect(!std.mem.eql(u8, k, other_id) and !std.mem.eql(u8, k, other_index));
}
