//! A disk store (docs/disk.md): formatting it, writing and reading records
//! in its log, checkpoints, and recovery when it is opened.
//!
//! Locks, in this order: `write_lock` (one writer), `ckpt_lock` (one
//! checkpoint at a time; the writer takes it to write one before its head
//! passes the last one's), then `lock` (the table, the head; held for no
//! I/O). Readers take `lock` only to copy an entry, and check `pos_limit`
//! (an atomic) after every read.

const std = @import("std");
const cast = @import("cast").cast;
const builtin = @import("builtin");
const Io = std.Io;
const format = @import("format.zig");
const Meta = @import("meta.zig").Meta;
const max_length = @import("../http.zig").max_length;

const block = format.block;
const Header = format.Header;
pub const SliceInfo = format.SliceInfo;
const table_mod = @import("table.zig");
const Table = table_mod.Table;
const Superblock = format.Superblock;

/// Bytes at the start of a file or device that must be zero for burrow
/// to format it without `force`: past the superblocks file systems and
/// volume managers keep there (btrfs's is at 64 KiB).
pub const probe_len = 1024 * 1024;

/// The most a record's key and metadata may take: replay reads that much
/// before it can check a header's CRC.
pub const max_prefix = 1024 * 1024;

pub const FormatOptions = struct {
    /// What the index is sized for: the store holds at most
    /// `size / avg_object_bytes` objects.
    avg_object_bytes: u64 = 64 * 1024,
    /// Format over whatever is there.
    force: bool = false,
    /// The cache the store is for (`Superblock.label`): "" the default.
    label: []const u8 = "",
    /// The set to join (`Superblock.set_id`); null makes a new one.
    set_id: ?format.StoreId = null,
};

pub const FormatError = error{
    /// Something is there already: a burrow store, an ATS span, a file
    /// system, anything not zero.
    NotEmpty,
    AlreadyABurrowStore,
    /// A block device smaller than the size asked for.
    DeviceTooSmall,
    /// A size of 0 (the whole device) for a file.
    SizeNeeded,
} || LockError || std.mem.Allocator.Error || Superblock.Error || Io.File.OpenError || Io.File.ReadPositionalError || Io.File.WritePositionalError || Io.File.SetLengthError || Io.File.LengthError || Io.File.SyncError;

pub const LockError = error{
    /// Another process (a running burrow, a format) has the store open.
    InUse,
    /// Neither a regular file nor a block device.
    NotAFile,
    /// A block device something other than burrow has claimed: mounted,
    /// or part of a RAID or LVM volume (its exclusive open was refused).
    DeviceBusy,
    /// Block devices are supported only on Linux; regular files work elsewhere.
    UnsupportedBlockDevice,
} || Io.File.StatError || Io.File.LockError;

/// Opens `path` (a regular file, or a block device) for reading and
/// writing, locked against every other process that opens it this way.
fn openLocked(io: Io, dir: Io.Dir, path: []const u8, create: bool) !Io.File {
    const st: ?Io.File.Stat = dir.statFile(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound => null,
        else => |e| return e,
    };
    if (st) |x| if (x.kind == .block_device) return openDevice(io, dir, path);
    const file = dir.openFile(io, path, .{ .mode = .read_write, .lock = .exclusive, .lock_nonblocking = true }) catch |err| switch (err) {
        error.WouldBlock => return error.InUse,
        error.FileNotFound => if (create)
            dir.createFile(io, path, .{ .read = true, .truncate = false, .exclusive = true, .lock = .exclusive, .lock_nonblocking = true, .permissions = format.owner_only }) catch |e| switch (e) {
                error.WouldBlock => return error.InUse,
                else => return e,
            }
        else
            return err,
        else => return err,
    };
    errdefer file.close(io);
    if ((try file.stat(io)).kind != .file) return error.NotAFile;
    return file;
}

/// A block device, opened exclusively (O_EXCL: the kernel refuses a
/// device that is mounted or otherwise claimed, and claims it against
/// them while open) and locked as a file is. The claim and the lock
/// belong to the open file description, so a burrow holding the store's
/// passed fd holds both.
fn openDevice(io: Io, dir: Io.Dir, path: []const u8) !Io.File {
    if (comptime builtin.os.tag != .linux) return error.UnsupportedBlockDevice;
    var busy_tries: u32 = 0;
    const fd = while (true) break std.posix.openat(dir.handle, path, .{ .ACCMODE = .RDWR, .EXCL = true, .CLOEXEC = true }, 0) catch |err| switch (err) {
        // Claimed: by burrow (the lock is held), or by the system. A
        // burrow that let it go between the two (one handing over as it
        // ends) leaves neither: tried again, briefly, before the device
        // is taken for the system's.
        error.DeviceBusy => {
            if (lockHeld(io, dir, path)) return error.InUse;
            busy_tries += 1;
            if (busy_tries == device_lock_tries) return error.DeviceBusy;
            try io.sleep(.fromMilliseconds(20), .awake);
            continue;
        },
        error.FileNotFound => return error.FileNotFound,
        error.AccessDenied => return error.AccessDenied,
        error.PermissionDenied => return error.PermissionDenied,
        error.NoDevice => return error.NoDevice,
        else => return error.Unexpected,
    };
    const file: Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    errdefer file.close(io);
    // Exclusive open got, the lock held: not by a burrow (its open is
    // exclusive too, so ours would have been refused) but by udev, which
    // holds a shared lock while it probes a device after any process
    // closes it from writing: burrow's own close as it stops, a format.
    // Waited for briefly.
    var tries: u32 = 0;
    while (!try file.tryLock(io, .exclusive)) {
        tries += 1;
        if (tries == device_lock_tries) return error.InUse;
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    return file;
}

/// How often a device's lock is tried, 20 ms apart, before `InUse`.
const device_lock_tries = 50;

/// Whether another open file description holds `path`'s lock.
pub fn lockHeld(io: Io, dir: Io.Dir, path: []const u8) bool {
    const f = dir.openFile(io, path, .{}) catch return false;
    defer f.close(io);
    const got = f.tryLock(io, .shared) catch return false;
    if (got) f.unlock(io);
    return !got;
}

/// A store's length: a file's, or a Linux block device's (BLKGETSIZE64).
/// Block devices elsewhere are explicitly unsupported.
pub fn storeLength(io: Io, file: Io.File) !u64 {
    if ((try file.stat(io)).kind != .block_device) return file.length(io);
    if (comptime builtin.os.tag != .linux) return error.UnsupportedBlockDevice;
    const blkgetsize64 = 0x80081272; // _IOR(0x12, 114, u64)
    var n: u64 = 0;
    const rc = std.os.linux.ioctl(file.handle, blkgetsize64, @intFromPtr(&n));
    if (std.os.linux.errno(rc) != .SUCCESS) return error.Unexpected;
    return n;
}

/// Makes a store of `size` bytes at `path`: a file (created if missing,
/// and grown to `size`), or a block device (at least `size` bytes; 0 for
/// the whole device). Refuses anything whose first `probe_len` bytes are
/// not all zero unless `opts.force`.
pub fn formatStore(io: Io, dir: Io.Dir, path: []const u8, size: u64, opts: FormatOptions) FormatError!Superblock {
    const file = try openLocked(io, dir, path, true);
    defer file.close(io);
    const device = (try file.stat(io)).kind == .block_device;
    const have = if (device) try storeLength(io, file) else 0;
    const want = if (size != 0) size else if (device) have else return error.SizeNeeded;
    if (device and have < want) return error.DeviceTooSmall;

    var id: format.StoreId = undefined;
    io.random(&id);
    var sb = try Superblock.layout(id, want, opts.avg_object_bytes);
    try sb.setLabel(opts.label);
    if (opts.set_id) |set| sb.set_id = set else io.random(&sb.set_id);

    if (!opts.force) {
        const probe = try std.heap.page_allocator.alloc(u8, probe_len);
        defer std.heap.page_allocator.free(probe);
        const n = try file.readPositionalAll(io, probe, 0);
        if (block <= n) {
            if (Superblock.decode(probe[0..block])) |_| return error.AlreadyABurrowStore else |_| {}
        }
        for (probe[0..n]) |b| if (b != 0) return error.NotEmpty;
    }
    if (!device and try file.length(io) < want) try file.setLength(io, want);
    try writeFirstCheckpoint(io, file, sb);
    var b: [block]u8 align(block) = @splat(0);
    sb.encode(&b);
    try file.writePositionalAll(io, &b, 0);
    try file.sync(io);
    return sb;
}

/// The superblock of the store at `path`, read without opening the store
/// (a running burrow may have it open).
pub fn readSuperblock(io: Io, dir: Io.Dir, path: []const u8) (Superblock.DecodeError || Io.File.OpenError || Io.File.ReadPositionalError)!Superblock {
    const file = try dir.openFile(io, path, .{});
    defer file.close(io);
    var b: [block]u8 = undefined;
    if (try file.readPositionalAll(io, &b, 0) != block) return error.NotABurrowStore;
    return Superblock.decode(&b);
}

/// What `look` finds of a store.
pub const Look = struct {
    sb: Superblock,
    set: format.SetState,
    /// Why `Store.open` would refuse it, if it would.
    refused: ?(Io.Dir.AccessError || error{Truncated}) = null,
};

/// The store at `path` as `Store.open` would find it, short of its lock
/// and its index: nothing is opened for writing (a running burrow may have
/// it open, and closing a device so opened makes udev probe it).
pub fn look(io: Io, dir: Io.Dir, path: []const u8) !Look {
    const file = try dir.openFile(io, path, .{});
    defer file.close(io);
    var b: [block]u8 = undefined;
    if (try file.readPositionalAll(io, &b, 0) != block) return error.NotABurrowStore;
    var l: Look = .{ .sb = try Superblock.decode(&b), .set = format.SetState.read(&b) };
    if (dir.access(io, path, .{ .read = true, .write = true })) |_| {
        if (try storeLength(io, file) < l.sb.size) l.refused = error.Truncated;
    } else |err| l.refused = err;
    return l;
}

/// An empty checkpoint (generation 1) in A, nothing in B, and nothing at
/// the start of the log that could pass for a record; synced.
fn writeFirstCheckpoint(io: Io, file: Io.File, sb: Superblock) !void {
    var b: [block]u8 align(block) = @splat(0);
    try file.writePositionalAll(io, &b, sb.checkpoint_b);
    try file.writePositionalAll(io, &b, sb.log_start);
    const c: format.Checkpoint = .{ .store_id = sb.store_id, .gen = 1, .head = sb.log_start, .next_seq = 1, .buckets = 0 };
    c.encode(b[0..format.checkpoint_header_len]);
    try file.writePositionalAll(io, &b, sb.checkpoint_a);
    try file.sync(io);
}

pub const KeyHash = u128;

pub fn keyHash(key: []const u8) KeyHash {
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(key, &d, .{});
    return std.mem.readInt(u128, d[0..16], .little);
}

/// A key's entry as the table gives it (`Store.lookup`, `take`): its
/// record's offset, length (rounded up), position and the low bits of
/// its seq. An update's body is found from its header (`refOf`).
pub const Placed = table_mod.Entry;

/// Where a key's body is, for an update to refer to: the record (its seq,
/// position and offset), where the body starts, its length and CRC.
pub const BodyRef = struct {
    seq: u64,
    pos: u64,
    off: u64,
    at: u64,
    len: u64,
    crc: u32,
};

/// Runs `f(ctx, i)` for each i below `n`, on up to `threads` threads, this
/// one among them; returns when all are done. CPU work only: the others
/// are plain threads, which may not call an Io. With no thread to be had,
/// fewer do it, this one at least.
fn forEach(threads: usize, n: usize, ctx: anytype, comptime f: fn (@TypeOf(ctx), usize) void) void {
    const W = struct {
        next: std.atomic.Value(usize) = .init(0),
        n: usize,
        ctx: @TypeOf(ctx),

        fn run(w: *@This()) void {
            while (true) {
                const i = w.next.fetchAdd(1, .monotonic);
                if (w.n <= i) return;
                f(w.ctx, i);
            }
        }
    };
    var w: W = .{ .n = n, .ctx = ctx };
    var spawned: [max_open_threads]?std.Thread = @splat(null);
    const others = @min(threads, n, max_open_threads) -| 1;
    for (spawned[0..others]) |*t| t.* = std.Thread.spawn(.{}, W.run, .{&w}) catch null;
    w.run();
    for (spawned[0..others]) |t| if (t) |x| x.join();
}

/// The most threads one store's open uses (`OpenOptions.threads`).
/// An object being written in fragments (docs/index-size.md, step 7A):
/// `Store.putFragment` writes each piece as it arrives, and
/// `Store.putManifest` the record that makes them an object. Holds no
/// reference to the store: what it lists is on disk.
pub const Stream = struct {
    frags: std.ArrayList(format.FragRef) = .empty,
    /// The first fragment's position: the stream is lost once the writer
    /// reaches it.
    first_pos: u64 = 0,
    /// The object's length so far.
    total: u64 = 0,

    pub fn deinit(st: *Stream, gpa: std.mem.Allocator) void {
        st.frags.deinit(gpa);
        st.* = undefined;
    }

    /// The stream of an object a lookup found in fragments (`Found.frags`),
    /// for its manifest to be written again over the same fragments, with
    /// new metadata (a 304's: docs/index-size.md, step 7C).
    /// `putManifest` files it only if its first fragment is still live.
    pub fn ofFrags(gpa: std.mem.Allocator, frags: []const Frag) error{OutOfMemory}!Stream {
        var st: Stream = .{ .first_pos = if (frags.len == 0) 0 else frags[0].pos };
        try st.frags.ensureTotalCapacity(gpa, frags.len);
        for (frags) |f| {
            st.frags.appendAssumeCapacity(.{ .off = f.off, .seq = f.seq, .len = f.len, .crc = f.crc });
            st.total += f.len;
        }
        return st;
    }
};

/// A fragment of an object a lookup found (`Found.frags`): its record's
/// place and position, and its body's length and CRC.
pub const Frag = struct {
    off: u64,
    pos: u64,
    seq: u64,
    len: u32,
    crc: u32,
};

pub const max_open_threads = 16;

/// Where a crash test stops the store, as a crash there would (the
/// design's kills at fault points). The store must then be closed and
/// opened again, as after a restart.
pub const Crash = enum {
    /// A record's first 40 bytes are written: a torn header.
    record_header,
    /// A record's header, key, metadata and half its body are written.
    record_body,
    /// A record is filed but never written, and the store goes on: a
    /// write a power cut lost while later ones were kept.
    lose_record,
    /// A checkpoint's header is taken, and nothing written.
    checkpoint_copied,
    /// Half a checkpoint is written.
    checkpoint_half,
    /// An open's mark (`format.OpenMark`) is torn: its first 40 bytes are
    /// written.
    mark_torn,
};

/// Test hooks (`*_FAULT` and `*_PAUSE` in the design's checks).
pub const Hooks = struct {
    /// Readers skip the check after reading (a negative control).
    skip_recheck: bool = false,
    /// A store that passed its table goes on using it (a negative control,
    /// docs/index-size.md, step 6).
    keep_passed_table: bool = false,
    /// A table passed is taken whatever its seal says (a negative control).
    no_seal_check: bool = false,
    /// A table taken keeps its seal (a negative control): a later open of
    /// it takes the seal again.
    keep_seal: bool = false,
    /// A table taken leaves a gap in the seqs, as `recover` does, without
    /// the checkpoint that goes with it (a negative control): a crash before
    /// the next checkpoint loses what was written since.
    seq_gap_on_pass: bool = false,
    /// Readers skip the header CRC and key checks (a negative control).
    skip_header_check: bool = false,
    /// The writer moves the write limit after writing, not before (a
    /// negative control).
    late_write_limit: bool = false,
    /// The writer leaves `pos_limit` where it is (a negative control: no
    /// record is ever taken for written over).
    stale_pos_limit: bool = false,
    /// An open starts positions at the head's place in the log, not at
    /// the checkpoint's: laps before the open are not counted, as when
    /// positions were each process's own, before docs/index-size.md step
    /// 3 (a negative control for the positions two burrows of a hand-over
    /// agree on).
    pos_from_open: bool = false,
    /// A record of another key found at a key's entry drops the entry, as
    /// a damaged one does (a negative control: the entry is the other
    /// key's, which shares its tag).
    drop_other_key: bool = false,
    /// An update's body is placed by its offset against the head at the
    /// time of the read, not behind the update's own position (a negative
    /// control: a body written over passes for the one now at its offset).
    body_pos_from_head: bool = false,
    /// Called after a record is written and before it is filed.
    after_write: ?Callback = null,
    /// A manifest lives as long as its own record, not its first fragment
    /// (a negative control, docs/index-size.md, step 7A: an object whose
    /// first fragments were written over is found).
    manifest_live_by_own_pos: bool = false,
    /// A stream's fragment is written even over the stream's own first
    /// fragment (a negative control).
    no_stream_lap_check: bool = false,
    /// Replay passes over manifests (a negative control).
    replay_skip_manifests: bool = false,
    /// Replay passes over heads (a negative control, docs/slicing.md).
    replay_skip_heads: bool = false,
    /// A block's key leaves out its representation's id (a negative
    /// control: a block of an older representation passes for the new
    /// one's).
    block_key_without_id: bool = false,
    /// A block read is not checked against the length its head gives it
    /// (a negative control).
    skip_block_length_check: bool = false,

    /// Crash at `crash`, once, after passing it `crash_skip` times.
    crash: ?Crash = null,
    crash_skip: u32 = 0,

    // Negative controls for recovery.
    /// Replay takes records without checking their CRCs.
    replay_skip_crc: bool = false,
    /// Replay takes records whatever their seq.
    replay_skip_seq: bool = false,
    /// Checkpoints are loaded without checking their blocks' CRCs.
    skip_checkpoint_check: bool = false,
    /// An open takes the write limit a lap behind the checkpoint's head,
    /// not where the checkpoint had it (a negative control: records a
    /// torn write reached, dropped at the last recovery, come back).
    forget_limit_ahead: bool = false,
    /// A checkpoint is skipped with the write limit moved since the last,
    /// if nothing else moved (a negative control: the limit a failed write
    /// raised is not kept).
    ckpt_skip_ignores_limit: bool = false,
    /// A checkpoint that fails leaves its area's blocks taken unmarked (a
    /// negative control): those it did not write stay as they were.
    ckpt_no_remark: bool = false,
    /// A checkpoint writes a run of changed blocks in one call however
    /// long (a negative control): the writer waits for all of it.
    ckpt_long_writes: bool = false,
    /// The table's own (`Table.Hooks`), given to every table the store
    /// makes.
    table: Table.Hooks = .{},
    /// The writer passes the last checkpoint's head without writing one.
    no_forced_checkpoint: bool = false,
    /// An open's mark is written and never read (a negative control: replay
    /// stops at the first record written since the open).
    ignore_mark: bool = false,
    /// An open's mark does not say how far the write limit was (a negative
    /// control: records a torn write reached come back).
    mark_no_limit: bool = false,
    /// An open with nothing to replay writes a whole checkpoint, as any
    /// other does (to compare).
    always_open_checkpoint: bool = false,
    /// Recovery goes on from the seq replay stopped at.
    no_seq_gap: bool = false,
    /// A checkpoint copies this many buckets per hold of `lock`, in whole
    /// blocks, at least one (0: a write's worth, `ckpt_write_buckets`).
    ckpt_hold_buckets: usize = 0,
    /// Called between a checkpoint's holds of `lock`, `lock` not held
    /// (tests).
    between_chunks: ?Callback = null,
    /// A checkpoint's header takes the head as it is when the copy of the
    /// table ends, not when it begins (a negative control: an entry copied
    /// before a later write of its key is not replayed over).
    ckpt_head_at_end: bool = false,
    /// A table loaded from a checkpoint is not swept at its head (a
    /// negative control: entries copied after the head stay, dead, until
    /// the head passes them again and they pass for live).
    no_load_sweep: bool = false,
    /// An open on several threads works in parts of at least this many
    /// blocks of the table (0: 4096): small, for tests to have several
    /// parts.
    open_part_len: usize = 0,
    /// Replay passes over tombstones.
    replay_skip_tombstones: bool = false,
    /// Replay files an update whatever the key's entry is.
    replay_trust_updates: bool = false,

    pub const Callback = struct {
        ctx: *anyopaque,
        f: *const fn (ctx: *anyopaque) void,
    };
};

/// What opening a store found.
pub const Recovery = struct {
    /// The checkpoint replay started from; 0 when neither checked and the
    /// store started over. With `passed`, the newest on disk.
    gen: u64 = 0,
    /// The table was the one the burrow handing over passed (`Seal`):
    /// replay started from its seal, and nothing was loaded.
    passed: bool = false,
    /// Records replayed after it, pads included, and how far they took the
    /// head (a pad: to the end of the log).
    replayed: u64 = 0,
    replayed_bytes: u64 = 0,
    stop: Stop = .no_checkpoint,
    /// Index entries starting in `[dropped_from, dropped_to)` were dropped:
    /// a record torn where replay stopped may have reached them.
    dropped_from: u64 = 0,
    dropped_to: u64 = 0,
    /// Nothing was replayed, and the open wrote a mark, not a checkpoint
    /// (`format.OpenMark`).
    marked: bool = false,
    /// How long each part of the open took, in microseconds: loading the
    /// checkpoint (reads, CRCs, the sweep), the replay, and the checkpoint
    /// at its end (or the mark).
    times: Times = .{},

    pub const Times = struct {
        load_us: u64 = 0,
        replay_us: u64 = 0,
        checkpoint_us: u64 = 0,
    };

    pub const Stop = enum {
        /// A lap after the checkpoint: the writer never goes further
        /// without writing one.
        end_of_lap,
        /// A whole record from before the checkpoint: where the log ended.
        older_record,
        /// A whole record with a later seq than the next one.
        unexpected_seq,
        /// Not a record of this store (zeros, another store, the middle of
        /// an older record).
        not_a_record,
        /// A header or key or metadata that fails its CRC.
        bad_header,
        /// A whole header with a body that fails its CRC: a torn write.
        bad_body,
        bad_length,
        unknown_kind,
        /// Neither checkpoint checked: the store started over, empty, with
        /// a new store id.
        no_checkpoint,
    };
};

pub const OpenOptions = struct {
    /// Check each body read against its CRC (`BodyReader`). Off, a body
    /// is served as read: headers, keys and metadata are still checked,
    /// and replay at start checks bodies either way.
    verify_bodies: bool = true,
    hooks: Hooks = .{},
    /// For a store a burrow handing over passed, which it still reads
    /// (docs/fast-restart.md, step 4): the write limits are published
    /// here, in memory it shares, before a byte is written over a record;
    /// it checks its reads against them (`setPeerLimit`).
    publish_limit: ?*WriteLimits = null,
    /// Threads the open checks and sweeps the checkpoint's table on, this
    /// one among them (at most `max_open_threads`): plain threads, CPU
    /// work only.
    threads: u16 = 1,
    /// The memfd of the table the burrow handing over passed with the
    /// store (docs/index-size.md, step 6), which the open owns: mapped
    /// instead of a checkpoint loaded if its seal checks (`Seal`), else
    /// closed untouched.
    table_fd: ?std.posix.fd_t = null,
};

/// What a burrow handing a store over writes in the first page of the
/// table it passes (`Store.passTable`, docs/index-size.md, step 6): the
/// store as the table stands, so that the successor goes on from it as
/// from a checkpoint, with nothing to load. Its successor clears it as it
/// takes it: a seal is taken once.
pub const Seal = extern struct {
    magic: [8]u8 = magic_v,
    version: u32 = version_v,
    /// Over the seal with this field zero.
    crc: u32 = 0,
    store_id: format.StoreId,
    buckets: u64,
    head: u64,
    next_seq: u64,
    pos: u64,
    pos_limit: u64,
    /// The newest checkpoint on disk, and `pos` when it began: a crash of
    /// the successor before its own recovers from it.
    ckpt_gen: u64,
    ckpt_pos: u64,
    used: u64,
    swept: u64,

    pub const magic_v = "burrowTS".*;
    /// Two builds read it: a layout of another version is refused.
    pub const version_v: u32 = 1;

    comptime {
        std.debug.assert(@sizeOf(Seal) <= table_mod.page_len);
    }

    fn sum(s: Seal) u32 {
        var c = s;
        c.crc = 0;
        return format.Crc.hash(std.mem.asBytes(&c));
    }

    fn write(s: Seal, page: []u8) void {
        var c = s;
        c.crc = c.sum();
        @memcpy(page[0..@sizeOf(Seal)], std.mem.asBytes(&c));
    }

    /// The seal in `page`, if one is there whole.
    fn read(page: []const u8) ?Seal {
        var c: Seal = undefined;
        @memcpy(std.mem.asBytes(&c), page[0..@sizeOf(Seal)]);
        if (!std.mem.eql(u8, &c.magic, &magic_v) or c.version != version_v or c.crc != c.sum()) return null;
        return c;
    }
};

/// A store's write limits, as one burrow publishes them to another across
/// a hand-over (`OpenOptions.publish_limit`, `Store.setPeerLimit`): in a
/// page both map, so plain atomics, zero for none.
pub const WriteLimits = extern struct {
    /// `pos_limit`: records at a lower position may have been written
    /// over. Positions are the store's, not the process's (`Store.pos`),
    /// so both burrows' agree.
    pos: std.atomic.Value(u64) = .init(0),

    comptime {
        // Two builds map the page: its layout is fixed.
        std.debug.assert(@sizeOf(WriteLimits) == 8);
    }
};

pub const Store = struct {
    gpa: std.mem.Allocator,
    io: Io,
    file: Io.File,
    sb: Superblock,

    write_lock: Io.Mutex = .init,
    ckpt_lock: Io.Mutex = .init,
    lock: Io.Mutex = .init,
    /// `OpenOptions.verify_bodies`.
    verify_bodies: bool = true,
    /// `OpenOptions.threads`.
    threads: u16 = 1,
    /// Where the next record goes.
    head: u64,
    next_seq: u64 = 1,
    /// How far the head has moved since the store was formatted, the space
    /// pads skip included: a checkpoint's head is passed when `pos` is a
    /// lap past where it was. Kept in each checkpoint (`head_pos`), and
    /// replay goes on from it, so it is the store's, not the process's:
    /// two burrows of a hand-over agree on it.
    pos: u64 = 0,
    /// The write limit (docs/index-size.md, steps 2 and A): a record's
    /// position is how far the head had moved when it was written
    /// (`headPos`), and records below `pos_limit` may have been written
    /// over. Moved before the writer writes over them. A record evicted
    /// early (past `max_entries`) leaves the index but is not written
    /// over: a read of it already begun goes on.
    pos_limit: std.atomic.Value(u64) = .init(0),
    /// The index (docs/index-size.md): a key's entry, under `lock`. Each
    /// checkpoint is a copy of it.
    table: Table,
    /// Entries the table refused (`Table.Error`): none, as `put` refuses
    /// a record longer than an entry can say.
    refused: std.atomic.Value(u64) = .init(0),
    /// Records found damaged, and dropped.
    corrupt: std.atomic.Value(u64) = .init(0),
    /// The table's memfd was passed to a successor (docs/index-size.md,
    /// step 6): a freeze passes the table (`passTable`) instead of writing
    /// a checkpoint.
    pass_table: bool = false,
    /// `passTable` let the table go: the one here is empty, and the
    /// successor writes the store: a checkpoint or a record from here is
    /// refused (`error.TablePassed`). Under `write_lock` and `lock`.
    table_passed: bool = false,
    /// `OpenOptions.publish_limit`.
    publish_limit: ?*WriteLimits = null,
    /// Another burrow's write limits for this store, which it writes now
    /// (this one handed it over, and reads it until it ends): records
    /// below them may be overwritten.
    peer_limit: std.atomic.Value(?*const WriteLimits) = .init(null),
    /// Checkpoints the writer wrote before passing the last one's head.
    forced_checkpoints: std.atomic.Value(u64) = .init(0),

    /// The newest checkpoint written whole (under `ckpt_lock`), and `pos`
    /// when it began (under `lock`).
    ckpt_gen: u64 = 0,
    ckpt_pos: u64 = 0,
    ckpt_buf: ?[]align(block) u8 = null,
    /// The longest a checkpoint has held `lock` at once, in microseconds.
    ckpt_longest_hold_us: std.atomic.Value(u64) = .init(0),
    /// Table blocks checkpoints wrote (each only the blocks changed since
    /// its area last had them), and checkpoints not written, nothing
    /// having changed since the last one.
    ckpt_blocks_written: std.atomic.Value(u64) = .init(0),
    /// The most blocks one of their writes had.
    ckpt_longest_write: std.atomic.Value(u64) = .init(0),
    ckpt_skipped: std.atomic.Value(u64) = .init(0),
    /// Checkpoints written; the last one's time, start to its header
    /// synced, and of that its two syncs (the first takes the records
    /// written since the last with it); the longest one's. Microseconds.
    ckpt_written: std.atomic.Value(u64) = .init(0),
    ckpt_last_us: std.atomic.Value(u64) = .init(0),
    ckpt_last_sync_us: std.atomic.Value(u64) = .init(0),
    ckpt_longest_us: std.atomic.Value(u64) = .init(0),
    /// What the last checkpoint this store wrote held: the table's
    /// `changes`, the head's position, the next seq and the write limit.
    /// Null until one is written.
    ckpt_last: ?struct { changes: u64, pos: u64, next_seq: u64, limit_ahead: u64 } = null,
    recovery: Recovery = .{},
    /// The newest open's mark on disk.
    mark: format.OpenMark = .{},
    /// What the store's set last ran with (`writeSetState`).
    set: format.SetState = .{},
    hooks: Hooks = .{},

    pub const OpenError = error{
        OutOfMemory,
        /// The file is shorter than the store it holds.
        Truncated,
        Crashed,
    } || LockError || Superblock.DecodeError || Io.File.OpenError || Io.File.LengthError || Io.File.ReadPositionalError || Io.File.WritePositionalError || Io.File.SyncError;

    /// Opens the store at `path`, recovering its index (`recover`), and
    /// holds it locked until `close`. Refuses anything that is not a store,
    /// or is shorter than one.
    pub fn open(gpa: std.mem.Allocator, io: Io, dir: Io.Dir, path: []const u8, opts: OpenOptions) OpenError!Store {
        return openFile(gpa, io, try openLocked(io, dir, path, false), opts);
    }

    /// As `open`, over `file`, opened and locked already (a burrow handing
    /// over passed it), which the store owns from here, closing it on
    /// failure too.
    pub fn openFile(gpa: std.mem.Allocator, io: Io, file: Io.File, opts: OpenOptions) OpenError!Store {
        errdefer file.close(io);
        var table_fd = opts.table_fd;
        errdefer if (table_fd) |fd| {
            _ = std.c.close(fd);
        };
        var b: [block]u8 = undefined;
        if (try file.readPositionalAll(io, &b, 0) != block) return error.NotABurrowStore;
        const sb = try Superblock.decode(&b);
        if (try storeLength(io, file) < sb.size) return error.Truncated;
        var seal: ?Seal = null;
        // The table passed, if its seal checks; else this store's own,
        // mapped, not allocated: what it takes grows as it fills.
        const table = passed: {
            const fd = table_fd orelse break :passed null;
            var t = Table.adopt(fd, Table.bucketsFor(sb.max_entries), sb.log_start, sb.logLen()) orelse break :passed null;
            table_fd = null; // the table's, closed with it
            seal = Seal.read(t.page);
            if (seal) |c| if (!std.mem.eql(u8, &c.store_id, &sb.store_id) or c.buckets != t.buckets.len) {
                seal = null;
            };
            if (seal == null and !opts.hooks.no_seal_check) {
                t.deinit();
                break :passed null;
            }
            if (!opts.hooks.keep_seal) @memset(t.page[0..@sizeOf(Seal)], 0);
            break :passed t;
        } orelse Table.init(sb.max_entries, sb.log_start, sb.logLen()) catch return error.OutOfMemory;
        if (table_fd) |fd| _ = std.c.close(fd);
        table_fd = null;
        var s: Store = .{ .gpa = gpa, .io = io, .file = file, .sb = sb, .head = sb.log_start, .hooks = opts.hooks, .verify_bodies = opts.verify_bodies, .set = format.SetState.read(&b), .mark = format.OpenMark.read(&b, sb.store_id), .publish_limit = opts.publish_limit, .threads = @max(1, opts.threads), .table = table };
        s.table.hooks = opts.hooks.table;
        errdefer s.freeMemory();
        if (seal) |c| try s.goOn(c) else try s.recover();
        s.publish(s.pos_limit.load(.acquire));
        return s;
    }

    /// Closes the store without a checkpoint (`checkpoint` first for a
    /// clean shutdown): what is written since the last one is replayed
    /// when it is opened again.
    pub fn close(s: *Store) void {
        // In tests, every store checks that the table refused no entry.
        if (builtin.is_test and s.refused.load(.monotonic) != 0)
            @panic("disk store: the table refused an entry");
        s.freeMemory();
        s.file.close(s.io);
    }

    fn freeMemory(s: *Store) void {
        s.table.deinit();
        if (s.ckpt_buf) |b| s.gpa.free(b);
        s.ckpt_buf = null;
    }

    /// `hash`'s entry (under `lock`).
    fn indexGet(s: *Store, hash: KeyHash) ?Placed {
        return s.table.get(hash, s.headPos(), s.pos_limit.load(.acquire));
    }

    /// Puts a record just written at the head in the table (under `lock`).
    fn tablePut(s: *Store, hash: KeyHash, n: u64, seq: u64) void {
        _ = s.table.put(hash, s.head, n, s.headPos(), seq, s.headPos(), s.pos_limit.load(.acquire)) catch {
            _ = s.refused.fetchAdd(1, .monotonic);
        };
    }

    fn removeEntry(s: *Store, hash: KeyHash) void {
        _ = s.table.remove(hash, s.headPos(), s.pos_limit.load(.acquire));
    }

    /// Entries in the index: the table's slots in use, a dead one among
    /// them until it is cleared (within a lap).
    pub fn count(s: *Store) usize {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        return s.table.used;
    }

    /// What the index takes in memory (docs/index-size.md).
    pub const Memory = struct {
        entries: u64,
        /// The table's whole mapping, though only the pages written take
        /// memory.
        table_bytes: u64,
    };

    pub fn memory(s: *Store) Memory {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        return .{ .entries = s.table.used, .table_bytes = s.table.bytes() };
    }

    fn crashAt(s: *Store, point: Crash) bool {
        if (s.hooks.crash != point) return false;
        if (s.hooks.crash_skip > 0) {
            s.hooks.crash_skip -= 1;
            return false;
        }
        s.hooks.crash = null;
        return true;
    }

    // ------------------------------------------------------------ writing

    /// `TablePassed`: the table was passed to a successor (`passTable`),
    /// which writes the store now.
    pub const PutError = error{ TooLarge, OutOfMemory, Crashed, TablePassed } || Io.File.WritePositionalError || Io.File.SyncError;

    /// Writes `key`'s object at the head, replacing any older record of
    /// it. Returns its record's position. One writer at a time.
    pub fn put(s: *Store, key: []const u8, meta: Meta, body: []const u8) PutError!u64 {
        return (try s.putUnless(key, meta, body, null)).?;
    }

    /// As `put`, but the record is not filed (null) if `cancel` is set by
    /// then. Whoever sets it and then calls `remove` for the key leaves no
    /// entry from this put: the flag is read under `lock`, which `remove`
    /// takes after setting it.
    pub fn putUnless(s: *Store, key: []const u8, meta: Meta, body: []const u8, cancel: ?*const std.atomic.Value(bool)) PutError!?u64 {
        return s.putRecord(.object, key, meta, body, cancel);
    }

    /// Writes `key`'s head (docs/slicing.md): its metadata and `info`,
    /// replacing any older record of the key, object or head. Filed as
    /// `putUnless` files. The blocks are written apart (`putBlock`).
    pub fn putHead(s: *Store, key: []const u8, meta: Meta, info: SliceInfo, cancel: ?*const std.atomic.Value(bool)) PutError!?u64 {
        var b: [SliceInfo.len_bytes]u8 = undefined;
        info.encode(&b);
        return s.putRecord(.head, key, meta, &b, cancel);
    }

    fn putRecord(s: *Store, kind: format.Kind, key: []const u8, meta: Meta, body: []const u8, cancel: ?*const std.atomic.Value(bool)) PutError!?u64 {
        const meta_bytes = try meta.encode(s.gpa);
        defer s.gpa.free(meta_bytes);
        s.write_lock.lockUncancelable(s.io);
        defer s.write_lock.unlock(s.io);
        if (s.table_passed) return error.TablePassed;

        const probe: Header = .{ .kind = kind, .store_id = s.sb.store_id, .seq = 0, .key_len = @intCast(key.len), .meta_len = @intCast(meta_bytes.len), .body_len = body.len };
        const n = probe.recordLen();
        // Half a lap at most: a record must leave room for others.
        if (n > s.sb.logLen() / 2 or probe.prefixLen() > max_prefix) return error.TooLarge;
        // Nor longer than an entry can say (2 GiB): written, it would
        // never be found.
        if (table_mod.roundLen(n) == null) return error.TooLarge;
        if (s.head + n > s.sb.log_end) try s.wrap();
        try s.room(n);

        const seq = s.next_seq;
        var h = probe;
        h.seq = seq;
        const rec = try format.buildRecord(s.gpa, h, key, meta_bytes, body);
        defer s.gpa.free(rec);
        try s.writeAt(rec, probe.prefixLen() + body.len / 2);
        const pos = s.headPos();
        if (!try s.fileRecord(keyHash(key), seq, n, cancel)) return null;
        return pos;
    }

    /// Writes `bytes` as the next fragment of `st` (docs/index-size.md,
    /// step 7A): a record of its own, at the head, with no index entry.
    /// `TooLarge` if it would be written over the stream's first fragment
    /// (the stream is longer than the log takes, with what else was written
    /// meanwhile): the stream is lost, and nothing written. Empty: nothing.
    pub fn putFragment(s: *Store, st: *Stream, bytes: []const u8) PutError!void {
        if (bytes.len == 0) return;
        s.write_lock.lockUncancelable(s.io);
        defer s.write_lock.unlock(s.io);
        if (s.table_passed) return error.TablePassed;
        const probe: Header = .{ .kind = .fragment, .store_id = s.sb.store_id, .seq = 0, .key_len = 0, .meta_len = 0, .body_len = bytes.len };
        const n = probe.recordLen();
        if (s.sb.logLen() / 2 < n or std.math.maxInt(u32) < bytes.len) return error.TooLarge;
        if (s.sb.log_end < s.head + n) try s.wrap();
        try s.room(n);
        try s.streamLapped(st, n);
        const seq = s.next_seq;
        var h = probe;
        h.seq = seq;
        const rec = try format.buildRecord(s.gpa, h, "", "", bytes);
        defer s.gpa.free(rec);
        const at = s.head;
        const pos = s.headPos();
        try st.frags.ensureUnusedCapacity(s.gpa, 1);
        try s.writeAt(rec, bytes.len / 2);
        _ = try s.fileUpdate(0, seq, n, 0, null, null);
        if (st.frags.items.len == 0) st.first_pos = pos;
        st.frags.appendAssumeCapacity(.{ .off = at, .seq = seq, .len = @intCast(bytes.len), .crc = format.Crc.hash(bytes) });
        st.total += bytes.len;
    }

    /// Writing `n` bytes at the head would write over `st`'s first
    /// fragment: the write limit would pass it (`writeAt` moves it to a lap
    /// behind the end of what it writes), or has (a pad, wrapping).
    fn streamLapped(s: *Store, st: *const Stream, n: u64) error{TooLarge}!void {
        if (st.frags.items.len == 0 or s.hooks.no_stream_lap_check) return;
        if (st.first_pos < s.pos_limit.load(.acquire) or st.first_pos + s.sb.logLen() < s.headPos() + n) return error.TooLarge;
    }

    /// Writes the manifest of `st` for `key` (docs/index-size.md, step 7A):
    /// the key, `meta`, and the fragments' list, after them. Filed as
    /// `putUnless` files, and only if the first fragment is still live
    /// (as an update is filed only over a live body). Null if not filed;
    /// an empty stream is no object (nothing written). `TooLarge` as
    /// `putFragment`.
    pub fn putManifest(s: *Store, key: []const u8, meta: Meta, st: *const Stream, cancel: ?*const std.atomic.Value(bool)) PutError!?u64 {
        const frags = st.frags.items;
        if (frags.len == 0) return null;
        const meta_bytes = try meta.encode(s.gpa);
        defer s.gpa.free(meta_bytes);
        const list = try s.gpa.alloc(u8, frags.len * format.FragRef.len_bytes);
        defer s.gpa.free(list);
        for (frags, 0..) |f, i| f.encode(list[i * format.FragRef.len_bytes ..][0..format.FragRef.len_bytes]);
        s.write_lock.lockUncancelable(s.io);
        defer s.write_lock.unlock(s.io);
        if (s.table_passed) return error.TablePassed;
        const probe: Header = .{ .kind = .manifest, .store_id = s.sb.store_id, .seq = 0, .key_len = @intCast(key.len), .meta_len = @intCast(meta_bytes.len), .body_len = list.len, .body_seq = frags[0].seq, .body_off = frags[0].off, .body_at = st.total };
        const n = probe.recordLen();
        if (s.sb.logLen() / 2 < n or max_prefix < probe.prefixLen()) return error.TooLarge;
        if (table_mod.roundLen(n) == null) return error.TooLarge;
        if (s.sb.log_end < s.head + n) try s.wrap();
        try s.room(n);
        try s.streamLapped(st, n);
        const seq = s.next_seq;
        var h = probe;
        h.seq = seq;
        const rec = try format.buildRecord(s.gpa, h, key, meta_bytes, list);
        defer s.gpa.free(rec);
        try s.writeAt(rec, probe.prefixLen() / 2);
        const pos = s.headPos();
        const body_pos = if (s.hooks.manifest_live_by_own_pos) pos else st.first_pos;
        if (!try s.fileUpdate(keyHash(key), seq, n, frags[0].seq, body_pos, cancel)) return null;
        return pos;
    }

    pub const PutBlockError = PutError || error{WrongLength};

    /// Writes the manifest of `st` as block `index` of the sliced object
    /// `key`, whose head has `info` (docs/slicing.md): under its block
    /// key, as `putManifest` writes. `WrongLength` (nothing written) if
    /// `st` is not as long as `info` makes that block.
    pub fn putBlock(s: *Store, key: []const u8, info: SliceInfo, index: u64, st: *const Stream, cancel: ?*const std.atomic.Value(bool)) PutBlockError!?u64 {
        if (st.total != info.blockLen(index) or st.total == 0) return error.WrongLength;
        const bk = try s.blockKey(key, info, index);
        defer s.gpa.free(bk);
        return s.putManifest(bk, block_meta, st, cancel);
    }

    /// Block `index` of the sliced object `key`, whose head has `info`, or
    /// null: not stored, overwritten, or found damaged (then dropped). A
    /// block must be a manifest as long as `info` makes it.
    pub fn getBlock(s: *Store, arena: std.mem.Allocator, key: []const u8, info: SliceInfo, index: u64) GetError!?Found {
        const bk = try s.blockKey(key, info, index);
        defer s.gpa.free(bk);
        const f = try s.get(arena, bk) orelse return null;
        if (f.frags.len == 0 or f.head != null) return s.damaged(f.hash, f.pos);
        if (f.body_len != info.blockLen(index) and !s.hooks.skip_block_length_check) return s.damaged(f.hash, f.pos);
        return f;
    }

    /// Whether the index has block `index` of the sliced object `key`
    /// (docs/slicing.md): not read, so not checked (`getBlock` does).
    pub fn hasBlock(s: *Store, key: []const u8, info: SliceInfo, index: u64) bool {
        const bk = s.blockKey(key, info, index) catch return false;
        defer s.gpa.free(bk);
        return s.entryPos(bk) != null;
    }

    fn blockKey(s: *const Store, key: []const u8, info: SliceInfo, index: u64) ![]u8 {
        return format.blockKey(s.gpa, key, if (s.hooks.block_key_without_id) 0 else info.id, index);
    }

    /// The metadata a block is written with: it has none of its own (its
    /// head's are the object's).
    pub const block_meta: Meta = .{ .code = 0, .origin_code = 0, .storable = true, .request_time = 0, .response_time = 0, .proxy = "", .req_fields = &.{}, .resp_fields = &.{} };

    /// Drops every entry `owns` says is not the store's (all of them with
    /// `owns` null): only in memory, until the next checkpoint. Returns
    /// how many live ones were dropped. For a set's change of members,
    /// before anything is served (docs/disk.md, "Several stores").
    /// Ownership goes by a key's tag (`Table.tagOf`), all the table keeps
    /// of its hash.
    pub fn retain(s: *Store, owns: ?Owns) error{OutOfMemory}!usize {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        return s.table.retain(owns, owned, s.headPos(), s.pos_limit.load(.acquire));
    }

    fn owned(owns: ?Owns, tag: u32) bool {
        const o = owns orelse return false;
        return o.f(o.ctx, tag);
    }

    pub const Owns = struct {
        ctx: *const anyopaque,
        /// Whether a key whose tag (`Table.tagOf` of its hash) is `tag` is
        /// the store's.
        f: *const fn (ctx: *const anyopaque, tag: u32) bool,
    };

    /// Records what the set ran with: written to the slot the current
    /// state is not in, and synced. Call after the checkpoint that makes
    /// the entries kept for it last.
    pub fn writeSetState(s: *Store, gen: u64, members: u64) (Io.File.WritePositionalError || Io.File.SyncError)!void {
        const next: format.SetState = .{ .serial = s.set.serial + 1, .gen = gen, .members = members };
        var b: [format.SetState.slot_len]u8 align(format.SetState.slot_len) = undefined;
        next.encode(&b);
        try s.file.writePositionalAll(s.io, &b, s.set.nextSlot());
        try s.file.sync(s.io);
        s.set = next;
    }

    /// Files a record just written (or replayed) at the head: in the
    /// index unless `cancel` is set. Whether it went in the index.
    fn fileRecord(s: *Store, hash: KeyHash, seq: u64, n: u64, cancel: ?*const std.atomic.Value(bool)) !bool {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const filed = if (cancel) |c| !c.load(.acquire) else true;
        if (filed) s.tablePut(hash, n, seq);
        s.head += n;
        s.pos += n;
        s.next_seq = seq + 1;
        return filed;
    }

    /// Whether `key`'s entry is the record at position `pos` and the
    /// record holding its body is among the next `window` bytes the
    /// writer will write over (a pad's included): the oldest part of the
    /// log, soon evicted.
    /// `body_pos` is the position of the record holding the body, as the
    /// read gave it (`Found.body_pos`): the table does not keep it.
    pub fn nearEviction(s: *Store, key: []const u8, pos: u64, body_pos: u64, window: u64) bool {
        const hash = keyHash(key);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const e = s.indexGet(hash) orelse return false;
        if (e.pos != pos) return false;
        // The writer reaches the body a lap after it was written.
        const end = body_pos + s.sb.logLen();
        if (end <= s.headPos()) return false;
        return end - s.headPos() < window;
    }

    /// `key`'s entry, if it has one.
    pub fn lookup(s: *Store, key: []const u8) ?Placed {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        return s.indexGet(keyHash(key));
    }

    /// The position of `key`'s entry's record, if it has one: which
    /// record it is (positions only grow).
    pub fn entryPos(s: *Store, key: []const u8) ?u64 {
        const hash = keyHash(key);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const e = s.indexGet(hash) orelse return null;
        return e.pos;
    }

    /// Drops `key`'s entry, if any: it is no longer served from here.
    /// Only in memory: `putTombstone` makes it last.
    pub fn remove(s: *Store, key: []const u8) void {
        _ = s.take(key);
    }

    /// As `remove`, returning the table's entry dropped.
    pub fn take(s: *Store, key: []const u8) ?Placed {
        const hash = keyHash(key);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const e = s.indexGet(hash);
        _ = s.removeEntry(hash);
        return e;
    }

    /// Where `p`'s body is (an entry of `key`, live or taken), read from
    /// its record and checked; null if it is gone or does not check.
    pub fn refOf(s: *Store, key: []const u8, p: Placed) !?BodyRef {
        if (!s.stillValid(p.pos)) return null;
        const buf = try s.gpa.alloc(u8, @intCast(@min(s.span(p), max_prefix + format.header_len)));
        defer s.gpa.free(buf);
        const got = try s.file.readPositionalAll(s.io, buf, p.off);
        const h = format.checkPrefix(buf[0..got], s.sb.store_id) catch return null;
        if (!s.stillValid(p.pos)) return null;
        if (@as(u16, @truncate(h.seq)) != p.seq or !std.mem.eql(u8, buf[format.header_len..][0..h.key_len], key)) return null;
        switch (h.kind) {
            .object => return .{ .seq = h.seq, .pos = p.pos, .off = p.off, .at = p.off + h.prefixLen(), .len = h.body_len, .crc = h.body_crc },
            .update => {
                const body_pos = s.bodyPos(p.pos, p.off, h) orelse return null;
                if (!s.stillValid(body_pos)) return null;
                return .{ .seq = h.body_seq, .pos = body_pos, .off = h.body_off, .at = h.body_at, .len = h.body_len, .crc = h.body_crc };
            },
            else => return null,
        }
    }

    /// How much of the log an entry's rounded length covers from its
    /// offset: up to the log's end, which no record passes.
    fn span(s: *const Store, p: Placed) u64 {
        return @min(p.len, s.sb.log_end - p.off);
    }

    /// The position of the record holding update `h`'s body, the update
    /// at `off` and position `pos`: the body was written before it, and
    /// less than a lap before (it was live when the update was filed), so
    /// its offset places it. Null if the header names no such record.
    /// Placed by `pos`, not by the head (`posOf`): read outside `lock`,
    /// the head may since have written over the body and moved on.
    fn bodyPos(s: *const Store, pos: u64, off: u64, h: Header) ?u64 {
        const sb = s.sb;
        if (h.body_off < sb.log_start or sb.log_end <= h.body_off or h.body_off % block != 0 or h.seq <= h.body_seq) return null;
        if (s.hooks.body_pos_from_head) return s.posOf(h.body_off);
        return s.placedBehind(pos, off, h.body_off);
    }

    /// The position of the record at `at`, written before the one at `off`
    /// and position `pos`, and less than a lap before it. At `off` itself:
    /// a lap behind, written over.
    fn placedBehind(s: *const Store, pos: u64, off: u64, at: u64) ?u64 {
        const back = if (at < off) off - at else s.sb.logLen() - (at - off);
        if (pos < back) return null;
        return pos - back;
    }

    /// Writes an update for `key`: `meta`, with the body at `ref` (a record
    /// of the key's, from `refOf`). Filed as `putUnless` files, and only
    /// if the body's record is still live once this one is written.
    pub fn putUpdate(s: *Store, key: []const u8, meta: Meta, ref: BodyRef, cancel: ?*const std.atomic.Value(bool)) PutError!?u64 {
        const meta_bytes = try meta.encode(s.gpa);
        defer s.gpa.free(meta_bytes);
        s.write_lock.lockUncancelable(s.io);
        defer s.write_lock.unlock(s.io);
        if (s.table_passed) return error.TablePassed;
        const probe: Header = .{ .kind = .update, .store_id = s.sb.store_id, .seq = 0, .key_len = @intCast(key.len), .meta_len = @intCast(meta_bytes.len), .body_len = ref.len, .body_crc = ref.crc, .body_seq = ref.seq, .body_off = ref.off, .body_at = ref.at };
        const n = probe.recordLen();
        if (n > s.sb.logLen() / 2 or probe.prefixLen() > max_prefix) return error.TooLarge;
        if (s.head + n > s.sb.log_end) try s.wrap();
        try s.room(n);
        const seq = s.next_seq;
        var h = probe;
        h.seq = seq;
        const rec = try format.buildRecord(s.gpa, h, key, meta_bytes, "");
        defer s.gpa.free(rec);
        try s.writeAt(rec, probe.prefixLen() / 2);
        const pos = s.headPos();
        if (!try s.fileUpdate(keyHash(key), seq, n, ref.seq, ref.pos, cancel)) return null;
        return pos;
    }

    /// Files an update written (or replayed) at the head: in the index if
    /// not canceled and its body's record is live. `body_pos` is the body
    /// record's position, when known. Once the body is written over, a
    /// read of the update finds it so (`stillValid` of its body), a miss.
    fn fileUpdate(s: *Store, hash: KeyHash, seq: u64, n: u64, body_seq: u64, body_pos: ?u64, cancel: ?*const std.atomic.Value(bool)) !bool {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const live = if (body_pos) |p| s.pos_limit.load(.acquire) <= p and body_seq < seq else false;
        const filed = live and if (cancel) |c| !c.load(.acquire) else true;
        if (filed) s.tablePut(hash, n, seq);
        s.head += n;
        s.pos += n;
        s.next_seq = seq + 1;
        return filed;
    }

    /// Writes a tombstone for `key`: its entry goes, and stays gone after
    /// a crash (replay applies it over the records before it).
    pub fn putTombstone(s: *Store, key: []const u8) PutError!u64 {
        s.write_lock.lockUncancelable(s.io);
        defer s.write_lock.unlock(s.io);
        if (s.table_passed) return error.TablePassed;
        const probe: Header = .{ .kind = .tombstone, .store_id = s.sb.store_id, .seq = 0, .key_len = @intCast(key.len), .meta_len = 0, .body_len = 0 };
        const n = probe.recordLen();
        if (probe.prefixLen() > max_prefix) return error.TooLarge;
        if (s.head + n > s.sb.log_end) try s.wrap();
        try s.room(n);
        const seq = s.next_seq;
        var h = probe;
        h.seq = seq;
        const rec = try format.buildRecord(s.gpa, h, key, "", "");
        defer s.gpa.free(rec);
        try s.writeAt(rec, probe.prefixLen() / 2);
        const pos = s.headPos();
        s.fileTombstone(keyHash(key), seq, n) catch |err| return err;
        return pos;
    }

    fn fileTombstone(s: *Store, hash: KeyHash, seq: u64, n: u64) !void {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        s.removeEntry(hash);
        s.head += n;
        s.pos += n;
        s.next_seq = seq + 1;
    }

    /// Before `n` bytes are written at the head: if they would reach the
    /// last checkpoint's head (a lap on), a checkpoint first. Replay
    /// starts at that head, so it must still hold what was written there.
    fn room(s: *Store, n: u64) CheckpointError!void {
        if (s.hooks.no_forced_checkpoint) return;
        const passes = blk: {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            break :blk s.pos + n > s.ckpt_pos + s.sb.logLen();
        };
        if (passes) {
            try s.checkpoint();
            _ = s.forced_checkpoints.fetchAdd(1, .monotonic);
        }
    }

    /// The write limit, then the write: `pos_limit` moves past the records
    /// `rec` overwrites before a byte of it is written, and their entries
    /// are dead from then. `torn` is how much of it a `record_body` crash
    /// writes.
    fn writeAt(s: *Store, rec: []const u8, torn: u64) !void {
        if (!s.hooks.late_write_limit) s.limit(s.head, s.head + rec.len);
        if (s.crashAt(.record_header)) {
            try s.file.writePositionalAll(s.io, rec[0..40], s.head);
            return error.Crashed;
        }
        if (s.crashAt(.record_body)) {
            try s.file.writePositionalAll(s.io, rec[0..@intCast(torn)], s.head);
            return error.Crashed;
        }
        if (!s.crashAt(.lose_record)) try s.file.writePositionalAll(s.io, rec, s.head);
        if (s.hooks.after_write) |cb| cb.f(cb.ctx);
        if (s.hooks.late_write_limit) s.limit(s.head, s.head + rec.len);
    }

    /// Moves the write limit past the records starting in `[from, to)`, a
    /// lap behind: their entries are dead (`Table.get`), and the sweep
    /// clears them.
    fn limit(s: *Store, from: u64, to: u64) void {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        std.debug.assert(from == s.head);
        // The records a lap behind from the head to `to` are written over.
        if (!s.hooks.stale_pos_limit) _ = s.pos_limit.fetchMax(s.headPos() - s.sb.logLen() + (to - from), .acq_rel);
        _ = s.table.sweepTo(s.headPos(), s.pos_limit.load(.acquire));
        s.publish(s.pos_limit.load(.acquire));
    }

    /// The head's position: `pos`, plus two laps so that a record a lap
    /// behind is above zero. The same in both burrows of a hand-over
    /// (`pos`).
    fn headPos(s: *const Store) u64 {
        return s.pos + 2 * s.sb.logLen();
    }

    /// The position of a live record at `off` (under `lock`): at most a
    /// lap behind the head, by how far behind it is.
    fn posOf(s: *const Store, off: u64) u64 {
        const behind = if (off < s.head) s.head - off else s.head - s.sb.log_start + (s.sb.log_end - off);
        return s.headPos() - behind;
    }

    /// `limit` for the burrow that handed the store over (`publish_limit`).
    fn publish(s: *Store, pos_limit: u64) void {
        const p = s.publish_limit orelse return;
        _ = p.pos.fetchMax(pos_limit, .acq_rel);
    }

    /// Reads are checked against `limits` too, from now on (null: no
    /// more): another burrow writes the store.
    pub fn setPeerLimit(s: *Store, limits: ?*const WriteLimits) void {
        s.peer_limit.store(limits, .release);
    }

    /// The end of the log: a `pad` record says the rest is skipped (none
    /// when the last record ended at `log_end`), the records there are
    /// dropped, and the head goes back to the start.
    fn wrap(s: *Store) !void {
        if (s.head == s.sb.log_end) {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            s.head = s.sb.log_start;
            return;
        }
        try s.room(block);
        const seq = s.next_seq;
        s.limit(s.head, s.sb.log_end);
        var b: [block]u8 align(block) = @splat(0);
        var h: Header = .{ .kind = .pad, .store_id = s.sb.store_id, .seq = seq, .key_len = 0, .meta_len = 0, .body_len = 0 };
        h.header_crc = format.headerCrc(h, "", "");
        h.encode(b[0..format.header_len]);
        try s.file.writePositionalAll(s.io, &b, s.head);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        s.pos += s.sb.log_end - s.head;
        s.head = s.sb.log_start;
        s.next_seq = seq + 1;
    }

    // -------------------------------------------------------- checkpoints

    pub const CheckpointError = error{ OutOfMemory, Crashed, TablePassed } || Io.File.WritePositionalError || Io.File.SyncError;

    /// Buckets a checkpoint writes at once (1 MiB), and copies per hold of
    /// `lock` unless `Hooks.ckpt_hold_buckets` says fewer.
    const ckpt_write_buckets = 4096;

    /// Blocks a checkpoint writes in one call, at most (64 KiB). The
    /// kernel runs a ring's buffered writes to one regular file one after
    /// another, so on io_uring the writer's next record waits for the
    /// checkpoint's write: at 1 MiB each it wrote some 2,000 records a
    /// second while an area was written whole, and its queue overflowed
    /// (docs/benchmarks.md, "Latency during a checkpoint").
    const ckpt_run_blocks = 16;

    comptime {
        std.debug.assert(ckpt_write_buckets % table_mod.buckets_per_block == 0);
    }

    /// Writes a checkpoint: the table, copied a part at a time under `lock`
    /// while the writer runs, each part written without it, then the file
    /// synced, then the header, which takes the head, next seq and position from
    /// before the first part was copied: replay from there puts back what
    /// was written since. An entry copied after its key's record was
    /// written there decodes as dead at that head (`Table.loadPart`), and
    /// replay files it again; an entry that left a part already copied is
    /// in the checkpoint, and replay drops it again if the record that
    /// took it is replayed; an entry lost to a part copied late (an update
    /// whose earlier entry is gone, and whose body replay cannot find) is
    /// a miss. Written over the older of A and B. Called every so often,
    /// at shutdown, and by the writer before its head passes the last one's.
    pub fn checkpoint(s: *Store) CheckpointError!void {
        s.ckpt_lock.lockUncancelable(s.io);
        defer s.ckpt_lock.unlock(s.io);
        if (s.table_passed) return error.TablePassed;
        const n = s.table.buckets.len;
        const per_write: usize = @min(n, ckpt_write_buckets);
        if (s.ckpt_buf == null) s.ckpt_buf = try s.gpa.alignedAlloc(u8, .fromByteUnits(block), per_write * @sizeOf(table_mod.Bucket));
        const buf: []table_mod.Bucket = @alignCast(std.mem.bytesAsSlice(table_mod.Bucket, s.ckpt_buf.?));
        var c: format.Checkpoint = undefined;
        var changes: u64 = undefined;
        {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            c = s.checkpointHeader();
            changes = s.table.changes;
            // Nothing changed since the last checkpoint (no record, no
            // change of the table): it stands.
            if (s.ckpt_last) |l| if (l.changes == changes and l.pos == c.head_pos and l.next_seq == c.next_seq and
                (l.limit_ahead == c.limit_ahead or s.hooks.ckpt_skip_ignores_limit))
            {
                _ = s.ckpt_skipped.fetchAdd(1, .monotonic);
                return;
            };
        }
        if (s.crashAt(.checkpoint_copied)) return error.Crashed;
        const started = Io.Clock.awake.now(s.io);
        const at = if (c.gen % 2 == 1) s.sb.checkpoint_a else s.sb.checkpoint_b;
        // Only the blocks changed since this area was last written
        // (`Table.dirty`); the others hold what memory does. A failure
        // leaves the area not known: all of it is written next time.
        const area: usize = if (c.gen % 2 == 1) 0 else 1;
        var written = false;
        defer if (!written and !s.hooks.ckpt_no_remark) {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            const d = &s.table.dirty[area];
            d.setRangeValue(.{ .start = 0, .end = d.bit_length }, true);
        };
        const bpb = table_mod.buckets_per_block;
        const hold_blocks = if (s.hooks.ckpt_hold_buckets == 0) per_write / bpb else @max(1, s.hooks.ckpt_hold_buckets / bpb);
        // A crash at `checkpoint_half` writes the blocks before this one.
        const half = n / 2 / bpb;
        var done: usize = 0;
        while (done < n) {
            const len = @min(per_write, n - done);
            const first = done / bpb;
            const blocks = len / bpb;
            var taken: std.StaticBitSet(ckpt_write_buckets / table_mod.buckets_per_block) = .empty;
            var i: usize = 0;
            while (i < blocks) {
                if (s.hooks.between_chunks) |cb| cb.f(cb.ctx);
                const to = @min(blocks, i + hold_blocks);
                s.lock.lockUncancelable(s.io);
                const t0 = Io.Clock.awake.now(s.io);
                const d = &s.table.dirty[area];
                while (i < to) : (i += 1) {
                    if (!d.isSet(first + i)) continue;
                    d.unset(first + i);
                    taken.set(i);
                    @memcpy(buf[i * bpb ..][0..bpb], s.table.buckets[(first + i) * bpb ..][0..bpb]);
                }
                const held: u64 = @intCast(@max(0, t0.durationTo(Io.Clock.awake.now(s.io)).toMicroseconds()));
                s.lock.unlock(s.io);
                _ = s.ckpt_longest_hold_us.fetchMax(held, .monotonic);
            }
            // Written in runs of blocks taken.
            const crash_here = first <= half and half < first + blocks;
            var it = taken.iterator(.{});
            var run_start: ?usize = null;
            var prev: usize = 0;
            var crashed = false;
            while (true) {
                const next = it.next();
                if (run_start) |r| if (next == null or next.? != prev + 1 or (ckpt_run_blocks <= next.? - r and !s.hooks.ckpt_long_writes)) {
                    const from = r;
                    var upto = prev + 1;
                    if (crash_here and first + from <= half and half < first + upto and s.crashAt(.checkpoint_half)) {
                        upto = half - first;
                        crashed = true;
                    }
                    if (from < upto) {
                        for (from..upto) |k| table_mod.stamp(c.gen, buf[k * bpb ..][0..bpb]);
                        const bytes = std.mem.sliceAsBytes(buf[from * bpb .. upto * bpb]);
                        try s.file.writePositionalAll(s.io, bytes, format.Checkpoint.tableAt(at) + (first + from) * block);
                        _ = s.ckpt_blocks_written.fetchAdd(upto - from, .monotonic);
                        _ = s.ckpt_longest_write.fetchMax(upto - from, .monotonic);
                    }
                    if (crashed) return error.Crashed;
                    run_start = null;
                };
                const k = next orelse break;
                if (run_start == null) run_start = k;
                prev = k;
            }
            // No block taken at the half: the crash comes all the same.
            if (crash_here and !taken.isSet(half - first) and s.crashAt(.checkpoint_half)) return error.Crashed;
            done += len;
        }
        if (s.hooks.ckpt_head_at_end) {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            c = s.checkpointHeader();
        }
        // The records before its head, and the buckets, are on disk before
        // the header that names them.
        const sync1 = Io.Clock.awake.now(s.io);
        try s.file.sync(s.io);
        const synced1 = Io.Clock.awake.now(s.io);
        var hb: [block]u8 align(block) = @splat(0);
        c.encode(hb[0..format.checkpoint_header_len]);
        try s.file.writePositionalAll(s.io, &hb, at);
        const sync2 = Io.Clock.awake.now(s.io);
        try s.file.sync(s.io);
        const ended = Io.Clock.awake.now(s.io);
        written = true;
        const total = microsBetween(started, ended);
        _ = s.ckpt_written.fetchAdd(1, .monotonic);
        s.ckpt_last_us.store(total, .monotonic);
        s.ckpt_last_sync_us.store(microsBetween(sync1, synced1) + microsBetween(sync2, ended), .monotonic);
        _ = s.ckpt_longest_us.fetchMax(total, .monotonic);
        s.ckpt_gen = c.gen;
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        s.ckpt_pos = c.head_pos;
        s.ckpt_last = .{ .changes = changes, .pos = c.head_pos, .next_seq = c.next_seq, .limit_ahead = c.limit_ahead };
    }

    fn microsBetween(a: Io.Timestamp, b: Io.Timestamp) u64 {
        return @intCast(@max(0, a.durationTo(b).toMicroseconds()));
    }

    /// The next checkpoint's header, as things are now (under `lock`).
    fn checkpointHeader(s: *const Store) format.Checkpoint {
        // The head sits where its position says (`loadCheckpoint` refuses
        // one that does not).
        if (builtin.is_test) std.debug.assert((s.head - s.sb.log_start) % s.sb.logLen() == s.pos % s.sb.logLen());
        return .{ .store_id = s.sb.store_id, .gen = s.ckpt_gen + 1, .head = s.head, .next_seq = s.next_seq, .buckets = s.table.buckets.len, .head_pos = s.pos, .limit_ahead = s.pos_limit.load(.acquire) -| (s.headPos() - s.sb.logLen()) };
    }

    /// The checkpoint at `at`, its table read into `table`, checked and
    /// swept at its head; or null if it does not check (the table then
    /// empty).
    fn loadCheckpoint(s: *Store, at: u64) !?format.Checkpoint {
        const hl = format.checkpoint_header_len;
        var hb: [hl]u8 = undefined;
        if (try s.file.readPositionalAll(s.io, &hb, at) != hl) return null;
        var c = format.Checkpoint.decode(&hb) catch return null;
        if (!std.mem.eql(u8, &c.store_id, &s.sb.store_id)) return null;
        if (c.head < s.sb.log_start or s.sb.log_end < c.head or c.head % block != 0) return null;
        // The head's position puts it where it is in the log (at the end
        // of the log is at its start, a lap on).
        if ((c.head - s.sb.log_start) % s.sb.logLen() != c.head_pos % s.sb.logLen()) return null;
        if (s.sb.logLen() < c.limit_ahead) return null;
        // As the last open since it left them, if one wrote no checkpoint.
        if (s.mark.gen == c.gen and s.mark.limit_ahead <= s.sb.logLen() and !s.hooks.ignore_mark) {
            c.next_seq = @max(c.next_seq, s.mark.next_seq);
            if (!s.hooks.mark_no_limit) c.limit_ahead = @max(c.limit_ahead, s.mark.limit_ahead);
        }
        if (c.buckets == 0) return c;
        const t = &s.table;
        if (c.buckets != t.buckets.len) return null;
        const bytes = std.mem.sliceAsBytes(t.buckets);
        if (try s.file.readPositionalAll(s.io, bytes, format.Checkpoint.tableAt(at)) != bytes.len) {
            try s.clearTable();
            return null;
        }
        // Checked and swept in parts, on `threads` threads.
        const head = s.posFrom(c) + 2 * s.sb.logLen();
        var l: Loading = .{ .t = t, .gen = c.gen, .check = !s.hooks.skip_checkpoint_check, .sweep = !s.hooks.no_load_sweep, .head = head, .limit = head - s.sb.logLen() + s.limitAhead(c), .blocks = t.blockCount(), .parts = s.partsFor(t.blockCount()) };
        forEach(s.threads, l.parts, &l, Loading.part);
        if (l.bad.load(.monotonic)) {
            try s.clearTable();
            return null;
        }
        t.loaded(l.used.load(.monotonic), head);
        return c;
    }

    /// A checkpoint's table, checked and swept a part at a time.
    const Loading = struct {
        t: *Table,
        gen: u64,
        check: bool,
        sweep: bool,
        head: u64,
        limit: u64,
        blocks: usize,
        parts: usize,
        used: std.atomic.Value(usize) = .init(0),
        bad: std.atomic.Value(bool) = .init(false),

        fn part(l: *Loading, k: usize) void {
            const from, const to = partRange(l.blocks, l.parts, k);
            const used = l.t.loadPart(l.gen, l.check, l.sweep, from, to, l.head, l.limit) orelse {
                l.bad.store(true, .monotonic);
                return;
            };
            _ = l.used.fetchAdd(used, .monotonic);
        }
    };

    /// How far past a lap behind its head checkpoint `c`'s write limit
    /// was (unless the hook forgets it).
    fn limitAhead(s: *const Store, c: format.Checkpoint) u64 {
        return if (s.hooks.forget_limit_ahead) 0 else c.limit_ahead;
    }

    /// An empty table in place of one that did not load.
    fn clearTable(s: *Store) !void {
        s.table.deinit();
        s.table = Table.init(s.sb.max_entries, s.sb.log_start, s.sb.logLen()) catch return error.OutOfMemory;
        s.table.hooks = s.hooks.table;
    }

    /// The store's position at a checkpoint's head: the checkpoint's,
    /// whichever burrow wrote it (unless the hook starts it where the
    /// open is).
    fn posFrom(s: *const Store, c: format.Checkpoint) u64 {
        const head = if (c.head == s.sb.log_end) s.sb.log_start else c.head;
        return if (s.hooks.pos_from_open) head - s.sb.log_start else c.head_pos;
    }

    /// How many parts an open works `n` blocks of the table in, on
    /// `threads` threads: one, on one; else several a thread, so a slow
    /// one holds up less.
    fn partsFor(s: *const Store, n: usize) usize {
        if (s.threads <= 1) return 1;
        const len = if (s.hooks.open_part_len == 0) 4096 else s.hooks.open_part_len;
        return @max(1, @min(n / len, cast(usize, s.threads) * 4));
    }

    /// Part `k` of `parts` of `n` items: [from, to).
    fn partRange(n: usize, parts: usize, k: usize) struct { usize, usize } {
        return .{ n * k / parts, n * (k + 1) / parts };
    }

    // ----------------------------------------------------------- recovery

    /// The generation of the checkpoint at `at`, from its header alone;
    /// null if the header does not check (or is another store's).
    fn checkpointGen(s: *Store, at: u64) !?u64 {
        var hb: [format.checkpoint_header_len]u8 = undefined;
        if (try s.file.readPositionalAll(s.io, &hb, at) != hb.len) return null;
        const c = format.Checkpoint.decode(&hb) catch return null;
        if (!std.mem.eql(u8, &c.store_id, &s.sb.store_id)) return null;
        return c.gen;
    }

    /// The newest checkpoint that checks, then the records written after
    /// it (`replay`), then a checkpoint of the result; with none replayed
    /// (after a clean stop), that checkpoint's mark instead (`writeMark`). With neither
    /// checkpoint usable, the store starts over (`startOver`).
    fn recover(s: *Store) !void {
        var t = Io.Clock.awake.now(s.io);
        var times: Recovery.Times = .{};
        // The newest checkpoint that checks: the slots by their headers'
        // generations, newest first, and only the first that checks read
        // whole (after a clean stop, both do).
        var slots = [2]u64{ s.sb.checkpoint_a, s.sb.checkpoint_b };
        const gen_a = try s.checkpointGen(slots[0]) orelse 0;
        const gen_b = try s.checkpointGen(slots[1]) orelse 0;
        if (gen_a < gen_b) std.mem.swap(u64, &slots[0], &slots[1]);
        var best: ?format.Checkpoint = null;
        for (slots) |at| {
            best = try s.loadCheckpoint(at) orelse continue;
            break;
        }
        const c = best orelse return s.startOver();
        times.load_us = sinceUs(s.io, &t);
        s.head = if (c.head == s.sb.log_end) s.sb.log_start else c.head;
        s.next_seq = c.next_seq;
        // Positions go on from the checkpoint's.
        s.pos = s.posFrom(c);
        s.ckpt_pos = s.pos;
        // Every record the table holds is at most a lap behind the head,
        // and past where a torn write may have reached.
        s.pos_limit.store(s.headPos() - s.sb.logLen() + s.limitAhead(c), .release);
        s.ckpt_gen = c.gen;
        s.recovery = .{ .gen = c.gen };
        try s.replay();
        times.replay_us = sinceUs(s.io, &t);
        // Records after the one replay stopped at may have been written
        // (a power cut keeps writes out of order). Their seqs are never
        // used again: a record written over the one that stopped replay
        // must not be followed, at the next replay, by one of them.
        if (!s.hooks.no_seq_gap) {
            // Past a mark's too, if its checkpoint was not the one loaded.
            if (!s.hooks.ignore_mark) s.next_seq = @max(s.next_seq, s.mark.next_seq);
            s.next_seq += s.sb.logLen() / block + 1;
        }
        if (s.recovery.replayed == 0 and !s.hooks.always_open_checkpoint) try s.writeMark() else try s.openCheckpoint();
        times.checkpoint_us = sinceUs(s.io, &t);
        s.recovery.times = times;
    }

    /// The end of an open that replayed nothing: the checkpoint loaded has
    /// the table and the head as they are, so only the next seq and the
    /// write limit are written, and synced, before any record is. Both
    /// checkpoints stay whole.
    fn writeMark(s: *Store) !void {
        const c = s.checkpointHeader();
        const next: format.OpenMark = .{ .store_id = s.sb.store_id, .serial = s.mark.serial + 1, .gen = s.ckpt_gen, .next_seq = c.next_seq, .limit_ahead = c.limit_ahead };
        var b: [format.OpenMark.slot_len]u8 align(format.OpenMark.slot_len) = undefined;
        next.encode(&b);
        if (s.crashAt(.mark_torn)) {
            try s.file.writePositionalAll(s.io, b[0..40], s.mark.nextSlot());
            return error.Crashed;
        }
        try s.file.writePositionalAll(s.io, &b, s.mark.nextSlot());
        try s.file.sync(s.io);
        s.mark = next;
        s.recovery.marked = true;
        // On disk as it is: no checkpoint until something changes.
        s.ckpt_last = .{ .changes = s.table.changes, .pos = c.head_pos, .next_seq = c.next_seq, .limit_ahead = c.limit_ahead };
    }

    /// The store as the seal of the table passed has it (docs/index-size.md,
    /// step 6), then the records after its head, if any (none, after a
    /// freeze). Nothing is loaded, and with nothing replayed nothing
    /// written: the seqs go on from the seal's (no gap), so that a crash
    /// before this store's first checkpoint replays from the newest on
    /// disk through the records of both burrows.
    fn goOn(s: *Store, c: Seal) !void {
        var t = Io.Clock.awake.now(s.io);
        var times: Recovery.Times = .{};
        s.head = if (c.head == s.sb.log_end) s.sb.log_start else c.head;
        s.next_seq = c.next_seq;
        s.pos = c.pos;
        s.pos_limit.store(c.pos_limit, .release);
        s.ckpt_gen = c.ckpt_gen;
        s.ckpt_pos = c.ckpt_pos;
        s.table.used = @intCast(c.used);
        s.table.swept = @intCast(c.swept);
        s.recovery = .{ .gen = c.ckpt_gen, .passed = true };
        times.load_us = sinceUs(s.io, &t);
        try s.replay();
        times.replay_us = sinceUs(s.io, &t);
        if (s.hooks.seq_gap_on_pass) s.next_seq += s.sb.logLen() / block + 1;
        if (s.recovery.replayed != 0) {
            // As `recover`.
            if (!s.hooks.no_seq_gap) s.next_seq += s.sb.logLen() / block + 1;
            try s.openCheckpoint();
        }
        times.checkpoint_us = sinceUs(s.io, &t);
        s.recovery.times = times;
    }

    /// Passes the table to the burrow this store is handed over to
    /// (docs/index-size.md, step 6), for a store frozen (nothing written
    /// from here): the seal written in the table's first page, and this
    /// store's table from here an empty one, so that nothing here reads or
    /// writes the one passed, which the successor writes once it takes it.
    /// Its finds miss from here; reads begun go on, checked against the
    /// successor's limits. False if the table has no memfd, or no empty
    /// one could be made: the caller writes a checkpoint instead.
    pub fn passTable(s: *Store) bool {
        s.write_lock.lockUncancelable(s.io);
        defer s.write_lock.unlock(s.io);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        if (s.table.fd == null) return false;
        var empty = Table.initBuckets(table_mod.buckets_per_block, s.sb.log_start, s.sb.logLen()) catch return false;
        (Seal{
            .store_id = s.sb.store_id,
            .buckets = s.table.buckets.len,
            .head = s.head,
            .next_seq = s.next_seq,
            .pos = s.pos,
            .pos_limit = s.pos_limit.load(.acquire),
            .ckpt_gen = s.ckpt_gen,
            .ckpt_pos = s.ckpt_pos,
            .used = s.table.used,
            .swept = s.table.swept,
        }).write(s.table.page);
        if (s.hooks.keep_passed_table) {
            empty.deinit();
            return true;
        }
        s.table.deinit();
        s.table = empty;
        s.table_passed = true;
        return true;
    }

    /// The checkpoint an open writes: the table is this store's.
    fn openCheckpoint(s: *Store) !void {
        s.checkpoint() catch |err| switch (err) {
            error.TablePassed => unreachable,
            else => |e| return e,
        };
    }

    /// Microseconds since `t`, which moves to now.
    fn sinceUs(io: Io, t: *Io.Timestamp) u64 {
        const now = Io.Clock.awake.now(io);
        const us = t.durationTo(now).toMicroseconds();
        t.* = now;
        return @intCast(@max(us, 0));
    }

    /// Applies the records after the checkpoint's head as the writer did:
    /// each is taken only if it is whole (its CRCs, the body's too) and
    /// has the next seq, and evicts what it overwrote. Stops at the first
    /// that is not, and drops what a torn write there may have reached.
    fn replay(s: *Store) !void {
        const lap = s.sb.logLen();
        var done: u64 = 0;
        var hb: [format.header_len]u8 = undefined;
        const Stopped = struct { why: Recovery.Stop, reach: u64 };
        const stop: Stopped = while (true) {
            const h = s.head;
            if (try s.file.readPositionalAll(s.io, &hb, h) != hb.len) break .{ .why = .not_a_record, .reach = block };
            const hd = Header.decode(&hb) catch break .{ .why = .not_a_record, .reach = block };
            if (!std.mem.eql(u8, &hd.store_id, &s.sb.store_id)) break .{ .why = .not_a_record, .reach = block };
            // The header's lengths are not checked yet: only bounded.
            const prefix_len = hd.prefixLen();
            if (prefix_len > max_prefix or h + prefix_len > s.sb.log_end) break .{ .why = .bad_header, .reach = block };
            const prefix = try s.gpa.alloc(u8, @intCast(prefix_len));
            defer s.gpa.free(prefix);
            if (try s.file.readPositionalAll(s.io, prefix, h) != prefix.len) break .{ .why = .not_a_record, .reach = block };
            if (!s.hooks.replay_skip_crc) {
                _ = format.checkPrefix(prefix, s.sb.store_id) catch break .{ .why = .bad_header, .reach = block };
            }
            if (hd.seq != s.next_seq and !s.hooks.replay_skip_seq) {
                break .{ .why = if (hd.seq < s.next_seq) .older_record else .unexpected_seq, .reach = 0 };
            }
            const n = hd.recordLen();
            if (n > lap / 2 or h + n > s.sb.log_end) break .{ .why = .bad_length, .reach = block };
            // The writer never writes past a lap without a checkpoint.
            if (done + n > lap) break .{ .why = .end_of_lap, .reach = 0 };
            switch (hd.kind) {
                .pad => {
                    s.limit(h, s.sb.log_end);
                    s.lock.lockUncancelable(s.io);
                    defer s.lock.unlock(s.io);
                    done += s.sb.log_end - h;
                    s.pos += s.sb.log_end - h;
                    s.head = s.sb.log_start;
                    s.next_seq = hd.seq + 1;
                },
                // Whole, body and all: an object, a fragment (filed as
                // nothing: the manifest that lists it files the object),
                // or a manifest (its body the fragments' list), filed if
                // its first fragment is still live, as the writer filed it.
                // A manifest's fragments are not read: a read checks them.
                .object, .head, .fragment, .manifest => {
                    const body = try s.gpa.alloc(u8, @intCast(hd.body_len));
                    defer s.gpa.free(body);
                    if (try s.file.readPositionalAll(s.io, body, h + prefix_len) != body.len) break .{ .why = .bad_body, .reach = n };
                    if (!s.hooks.replay_skip_crc and format.Crc.hash(body) != hd.body_crc) break .{ .why = .bad_body, .reach = n };
                    s.limit(h, h + n);
                    const hash = keyHash(prefix[format.header_len..][0..hd.key_len]);
                    switch (hd.kind) {
                        .object => _ = try s.fileRecord(hash, hd.seq, n, null),
                        .head => {
                            const skip: std.atomic.Value(bool) = .init(s.hooks.replay_skip_heads);
                            _ = try s.fileRecord(hash, hd.seq, n, &skip);
                        },
                        .fragment => _ = try s.fileUpdate(0, hd.seq, n, 0, null, null),
                        else => {
                            const pos = s.headPos();
                            const body_pos = if (s.hooks.manifest_live_by_own_pos) pos else s.bodyPos(pos, h, hd);
                            const skip: std.atomic.Value(bool) = .init(s.hooks.replay_skip_manifests);
                            _ = try s.fileUpdate(hash, hd.seq, n, hd.body_seq, body_pos, &skip);
                        },
                    }
                    done += n;
                    if (s.head == s.sb.log_end) s.head = s.sb.log_start;
                },
                // As the writer filed them: an update only if its body's
                // record is still live once it is written.
                .update => {
                    s.limit(h, h + n);
                    const key = prefix[format.header_len..][0..hd.key_len];
                    const hash = keyHash(key);
                    // Only over the body the key's entry leads to: one
                    // whose record the key had (a read of the update
                    // checks the body is still live). A body no checkpoint
                    // or replayed record gave the key (a checkpoint taken
                    // between the freshen and the update's write) leaves it
                    // a miss, and so does one live by position alone (a
                    // tombstone between it and an update canceled then).
                    const known = try s.replayBodyPos(hash, key, hd);
                    const skip: std.atomic.Value(bool) = .init(known == null and !s.hooks.replay_trust_updates);
                    const body_pos = known orelse if (s.hooks.replay_trust_updates) s.posOf(hd.body_off) else null;
                    _ = try s.fileUpdate(hash, hd.seq, n, hd.body_seq, body_pos, &skip);
                    done += n;
                    if (s.head == s.sb.log_end) s.head = s.sb.log_start;
                },
                .tombstone => {
                    s.limit(h, h + n);
                    const hash = keyHash(prefix[format.header_len..][0..hd.key_len]);
                    if (s.hooks.replay_skip_tombstones) {
                        _ = try s.fileUpdate(hash, hd.seq, n, 0, null, null);
                    } else try s.fileTombstone(hash, hd.seq, n);
                    done += n;
                    if (s.head == s.sb.log_end) s.head = s.sb.log_start;
                },
                else => break .{ .why = .unknown_kind, .reach = block },
            }
            s.recovery.replayed += 1;
        };
        s.recovery.replayed_bytes = done;
        s.recovery.stop = stop.why;
        if (stop.reach > 0) {
            s.recovery.dropped_from = s.head;
            s.recovery.dropped_to = @min(s.head + stop.reach, s.sb.log_end);
            s.limit(s.recovery.dropped_from, s.recovery.dropped_to);
        }
    }

    /// Replay of update `hd` (at the head) for `key`: the position of its
    /// body if the key's entry in the table leads to it, its record or an
    /// update naming the same body; else null.
    fn replayBodyPos(s: *Store, hash: KeyHash, key: []const u8, hd: Header) !?u64 {
        const g = blk: {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            break :blk s.table.get(hash, s.headPos(), s.pos_limit.load(.acquire)) orelse return null;
        };
        const buf = try s.gpa.alloc(u8, @intCast(@min(s.span(g), max_prefix + format.header_len)));
        defer s.gpa.free(buf);
        const got = try s.file.readPositionalAll(s.io, buf, g.off);
        const h = format.checkPrefix(buf[0..got], s.sb.store_id) catch return null;
        if (@as(u16, @truncate(h.seq)) != g.seq or !std.mem.eql(u8, buf[format.header_len..][0..h.key_len], key)) return null;
        // The body's own record, its seq whole.
        if (g.off == hd.body_off) return if (h.kind == .object and h.seq == hd.body_seq) g.pos else null;
        if (h.kind != .update or h.body_seq != hd.body_seq or h.body_off != hd.body_off) return null;
        return s.bodyPos(g.pos, g.off, h);
    }

    /// Neither checkpoint checks: the store starts over, empty, under a new
    /// store id, so that nothing in its log is taken for its own again.
    fn startOver(s: *Store) !void {
        // Seqs and positions start again: to the burrow that handed it
        // over, every record it reads may be overwritten.
        s.publish(std.math.maxInt(u64));
        s.pos = 0;
        s.ckpt_pos = 0;
        s.io.random(&s.sb.store_id);
        try writeFirstCheckpoint(s.io, s.file, s.sb);
        // The block is the superblock alone: the set's state, kept past
        // it, goes too, as the store is not the one the set ran with.
        var b: [block]u8 align(block) = @splat(0);
        s.sb.encode(&b);
        try s.file.writePositionalAll(s.io, &b, 0);
        try s.file.sync(s.io);
        s.set = .{};
        s.mark = .{};
        s.ckpt_gen = 1;
        s.recovery = .{ .stop = .no_checkpoint };
    }

    // ------------------------------------------------------------ reading

    /// Whether the record at position `pos` can still be trusted: no
    /// writer, this burrow's or the one it handed the store to, has
    /// reached it. Checked after every read.
    pub fn stillValid(s: *const Store, pos: u64) bool {
        if (s.hooks.skip_recheck) return true;
        if (s.peer_limit.load(.acquire)) |p| if (pos < p.pos.load(.acquire)) return false;
        return s.pos_limit.load(.acquire) <= pos;
    }

    pub const Found = struct {
        /// The entry's record's position: which record it is.
        pos: u64,
        /// The position of the record holding the body (the entry's, or an
        /// update's body's).
        body_pos: u64,
        hash: KeyHash,
        meta: Meta,
        /// Where the body starts in the store, and its length and CRC.
        body_off: u64,
        body_len: u64,
        body_crc: u32,
        /// An object written in fragments (a manifest's): its pieces, in
        /// order (`body_off` and `body_crc` unused; `body_len` is the
        /// object's). Empty for one record's body.
        frags: []const Frag = &.{},
        /// A head's (docs/slicing.md): the sliced object's shape. Its body
        /// (`body_off`, `body_len`) is this, encoded. Null for an object.
        head: ?SliceInfo = null,
    };

    pub const GetError = error{OutOfMemory} || Io.File.ReadPositionalError;

    /// `key`'s object, or null: not stored, overwritten, or found damaged
    /// (then dropped). Metadata strings are allocated with `arena`.
    pub fn get(s: *Store, arena: std.mem.Allocator, key: []const u8) GetError!?Found {
        const hash = keyHash(key);
        const e = blk: {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            break :blk s.indexGet(hash) orelse return null;
        };
        const pos = e.pos;
        // The entry's length is rounded up: the read stops at the log's
        // end, which no record passes.
        const reach = s.span(e);
        // Header, key and metadata: usually within the first read.
        var buf = try arena.alloc(u8, @intCast(@min(reach, 16 * 1024)));
        var got = try s.file.readPositionalAll(s.io, buf, e.off);
        var h: Header = undefined;
        var retried = false;
        while (true) {
            if (!s.stillValid(pos)) return null;
            // Less than a header: the store ends early.
            if (got < format.header_len) return s.damaged(hash, pos);
            h = s.checkPrefix(buf[0..got]) catch |err| switch (err) {
                error.Short => {
                    // Read again, once, as long as the header says.
                    const want = Header.decode(buf[0..format.header_len]) catch return s.damaged(hash, pos);
                    if (retried or reach < want.prefixLen()) return s.damaged(hash, pos);
                    retried = true;
                    buf = try arena.alloc(u8, @intCast(want.prefixLen()));
                    got = try s.file.readPositionalAll(s.io, buf, e.off);
                    continue;
                },
                else => return s.damaged(hash, pos),
            };
            break;
        }
        const k = buf[format.header_len..][0..h.key_len];
        var body_pos = pos;
        if (!s.hooks.skip_header_check) {
            // A whole record of another key: the entry is that key's (two
            // keys of a bucket share the tag), and stays.
            if (!std.mem.eql(u8, k, key)) {
                if (s.hooks.drop_other_key) s.dropAt(hash, pos);
                return null;
            }
            if (@as(u16, @truncate(h.seq)) != e.seq or table_mod.roundLen(h.recordLen()) != e.len) return s.damaged(hash, pos);
            switch (h.kind) {
                .object, .head => {},
                // The body is the older record: checking it checks both.
                .update => body_pos = s.bodyPos(pos, e.off, h) orelse return s.damaged(hash, pos),
                // The first fragment is the oldest: while it is live, so
                // are the others.
                .manifest => body_pos = if (s.hooks.manifest_live_by_own_pos) pos else s.bodyPos(pos, e.off, h) orelse return s.damaged(hash, pos),
                else => return s.damaged(hash, pos),
            }
        } else if (h.kind == .update or h.kind == .manifest) body_pos = s.bodyPos(pos, e.off, h) orelse pos;
        if (!s.stillValid(body_pos)) return null;
        var frags: []const Frag = &.{};
        var head: ?SliceInfo = null;
        if (h.kind == .head) {
            // Its body, the object's shape: read whole, and checked.
            const need = h.prefixLen() + h.body_len;
            if (h.body_len != SliceInfo.len_bytes or reach < need) return s.damaged(hash, pos);
            if (got < need) {
                buf = try arena.alloc(u8, @intCast(need));
                got = try s.file.readPositionalAll(s.io, buf, e.off);
                if (!s.stillValid(pos)) return null;
                if (got < need) return s.damaged(hash, pos);
                if (!std.meta.eql(s.checkPrefix(buf[0..got]) catch return s.damaged(hash, pos), h)) return s.damaged(hash, pos);
            }
            const b = buf[h.prefixLen()..][0..SliceInfo.len_bytes];
            if (!s.hooks.skip_header_check and format.Crc.hash(b) != h.body_crc) return s.damaged(hash, pos);
            const info = SliceInfo.decode(b);
            // No longer than a parent may say it is: past that, sums of
            // its offsets could wrap.
            if (info.block_bytes == 0 or max_length < info.length) return s.damaged(hash, pos);
            head = info;
        }
        if (h.kind == .manifest) {
            // The fragments' list: the manifest's body, read whole.
            const need = h.prefixLen() + h.body_len;
            if (reach < need) return s.damaged(hash, pos);
            if (got < need) {
                buf = try arena.alloc(u8, @intCast(need));
                got = try s.file.readPositionalAll(s.io, buf, e.off);
                if (!s.stillValid(body_pos)) return null;
                if (got < need) return s.damaged(hash, pos);
                // Read again: the same record (`stillValid`), its header
                // checked once more all the same.
                if (!std.meta.eql(s.checkPrefix(buf[0..got]) catch return s.damaged(hash, pos), h)) return s.damaged(hash, pos);
            }
            const list = buf[h.prefixLen()..][0..@intCast(h.body_len)];
            if (!s.hooks.skip_header_check and format.Crc.hash(list) != h.body_crc) return s.damaged(hash, pos);
            frags = s.fragsOf(arena, pos, e.off, h, list) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.BadList => return s.damaged(hash, pos),
            };
        }
        const meta_bytes = buf[format.header_len + h.key_len ..][0..h.meta_len];
        const meta = Meta.decode(arena, meta_bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return s.damaged(hash, pos),
        };
        if (h.kind == .manifest) return .{
            .pos = pos,
            .body_pos = body_pos,
            .hash = hash,
            .meta = meta,
            .body_off = 0,
            .body_len = h.body_at,
            .body_crc = 0,
            .frags = frags,
        };
        return .{
            .pos = pos,
            .body_pos = body_pos,
            .hash = hash,
            .meta = meta,
            .body_off = if (h.kind == .update) h.body_at else e.off + h.prefixLen(),
            .body_len = h.body_len,
            .body_crc = h.body_crc,
            .head = head,
        };
    }

    /// Manifest `h`'s fragments, from its `list` (checked by its CRC): each
    /// placed behind the manifest (at `off` and position `pos`), in order
    /// of seq and position, the first the one the header names, their
    /// lengths the object's. `BadList` if not.
    fn fragsOf(s: *const Store, arena: std.mem.Allocator, pos: u64, off: u64, h: Header, list: []const u8) error{ OutOfMemory, BadList }![]const Frag {
        const each = format.FragRef.len_bytes;
        if (list.len == 0 or list.len % each != 0) return error.BadList;
        const out = try arena.alloc(Frag, list.len / each);
        var sum: u64 = 0;
        for (out, 0..) |*f, i| {
            const r = format.FragRef.decode(list[i * each ..][0..each]);
            if (r.len == 0 or r.off < s.sb.log_start or s.sb.log_end <= r.off or r.off % block != 0) return error.BadList;
            if (s.sb.log_end < r.off + format.header_len + r.len or h.seq <= r.seq) return error.BadList;
            const p = s.placedBehind(pos, off, r.off) orelse return error.BadList;
            if (i == 0) {
                if (r.off != h.body_off or r.seq != h.body_seq) return error.BadList;
            } else if (r.seq <= out[i - 1].seq or p <= out[i - 1].pos) return error.BadList;
            f.* = .{ .off = r.off, .pos = p, .seq = r.seq, .len = r.len, .crc = r.crc };
            sum += r.len;
        }
        if (sum != h.body_at) return error.BadList;
        return out;
    }

    fn checkPrefix(s: *const Store, b: []const u8) !Header {
        if (!s.hooks.skip_header_check) return format.checkPrefix(b, s.sb.store_id);
        if (b.len < format.header_len) return error.Short;
        const h = try Header.decode(b[0..format.header_len]);
        if (b.len < h.prefixLen()) return error.Short;
        return h;
    }

    /// A record that failed its checks while still valid: dropped from the
    /// index (if it is still the key's), counted, and a miss.
    fn damaged(s: *Store, hash: KeyHash, pos: u64) ?Found {
        s.dropAt(hash, pos);
        _ = s.corrupt.fetchAdd(1, .monotonic);
        return null;
    }

    /// Drops `hash`'s entry if it is still the record at `pos`.
    fn dropAt(s: *Store, hash: KeyHash, pos: u64) void {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const head = s.headPos();
        const lim = s.pos_limit.load(.acquire);
        if (s.table.get(hash, head, lim)) |g| if (g.pos == pos) {
            _ = s.table.remove(hash, head, lim);
        };
    }

    /// Reads a found object's body, in pieces as the caller sends it.
    pub fn bodyReader(s: *Store, f: Found) BodyReader {
        if (f.frags.len != 0) return .{ .store = s, .pos = f.pos, .body_pos = f.body_pos, .hash = f.hash, .at = 0, .end = f.body_len, .want_crc = 0, .frags = f.frags };
        return .{ .store = s, .pos = f.pos, .body_pos = f.body_pos, .hash = f.hash, .at = f.body_off, .end = f.body_off + f.body_len, .want_crc = f.body_crc };
    }

    /// Reads one fragment of an object found in fragments (`pos`,
    /// `body_pos` and `hash` are its `Found`'s), its header checked
    /// before its body is read and its CRC at its end: for a hit sent a
    /// fragment at a time (docs/index-size.md, step 7C). `frag` stays
    /// where it is while the reader is used.
    pub fn fragmentReader(s: *Store, pos: u64, body_pos: u64, hash: KeyHash, frag: *const Frag) BodyReader {
        return .{ .store = s, .pos = pos, .body_pos = body_pos, .hash = hash, .at = 0, .end = frag.len, .want_crc = 0, .frags = @as(*const [1]Frag, frag) };
    }
};

pub const BodyReader = struct {
    store: *Store,
    /// The positions of the entry's record and of the one holding the
    /// body.
    pos: u64,
    body_pos: u64,
    hash: KeyHash,
    at: u64,
    end: u64,
    crc: format.Crc = .init(),
    want_crc: u32,
    /// Begun past the piece's start: its CRC can't be checked.
    unchecked: bool = false,
    /// An object in fragments (`Found.frags`): `at` and `end` count the
    /// object's bytes, and `in` is how far into fragment `fi` the read
    /// has got. Each fragment's header is checked before its body is
    /// read, and its CRC at its end.
    frags: []const Frag = &.{},
    fi: usize = 0,
    in: u64 = 0,

    pub const Error = error{
        /// The writer reached the record while it was read: what was read
        /// may be another record's bytes. Nothing more can be sent.
        Overwritten,
        /// The body's CRC does not match (found at its end; checked only
        /// with `verify_bodies`).
        BodyCorrupt,
        Truncated,
    } || Io.File.ReadPositionalError;

    pub fn remaining(r: *const BodyReader) u64 {
        return r.end - r.at;
    }

    /// What is left of the piece being read: the current fragment's, or
    /// the whole body's. A caller that must check bytes before it sends
    /// them reads a fragment whole: its CRC is checked as its last byte is
    /// read (docs/index-size.md, step 7A).
    pub fn pieceLeft(r: *const BodyReader) u64 {
        if (r.frags.len == 0) return r.remaining();
        if (r.fi == r.frags.len) return 0;
        return r.frags[r.fi].len - r.in;
    }

    fn corrupt(r: *BodyReader) Error {
        r.store.dropAt(r.hash, r.pos);
        _ = r.store.corrupt.fetchAdd(1, .monotonic);
        return error.BodyCorrupt;
    }

    fn readFragment(r: *BodyReader, dest: []u8) Error!usize {
        const s = r.store;
        const f = r.frags[r.fi];
        const check = !s.hooks.skip_header_check;
        if (r.in == 0) {
            var hb: [format.header_len]u8 = undefined;
            const got = try s.file.readPositionalAll(s.io, &hb, f.off);
            if (!s.stillValid(r.body_pos)) return error.Overwritten;
            if (got != hb.len) return error.Truncated;
            if (check) {
                const h = format.checkPrefix(&hb, s.sb.store_id) catch return r.corrupt();
                if (h.kind != .fragment or h.seq != f.seq or h.body_len != f.len or h.body_crc != f.crc or h.key_len != 0 or h.meta_len != 0) return r.corrupt();
            }
            r.crc = .init();
        }
        const n: usize = @intCast(@min(dest.len, f.len - r.in));
        const got = try s.file.readPositionalAll(s.io, dest[0..n], f.off + format.header_len + r.in);
        if (!s.stillValid(r.body_pos)) return error.Overwritten;
        if (got != n) return error.Truncated;
        const verify = s.verify_bodies and check and !r.unchecked;
        if (verify) r.crc.update(dest[0..n]);
        r.in += n;
        r.at += n;
        if (r.in == f.len) {
            if (verify and r.crc.final() != f.crc) return r.corrupt();
            r.fi += 1;
            r.in = 0;
        }
        return n;
    }

    /// Fills up to `dest.len` bytes; 0 at the end.
    pub fn read(r: *BodyReader, dest: []u8) Error!usize {
        if (r.at == r.end or dest.len == 0) return 0;
        if (r.frags.len != 0) return r.readFragment(dest);
        const n: usize = @intCast(@min(dest.len, r.end - r.at));
        const got = try r.store.file.readPositionalAll(r.store.io, dest[0..n], r.at);
        if (!r.store.stillValid(r.body_pos)) return error.Overwritten;
        if (got != n) return error.Truncated;
        const verify = r.store.verify_bodies and !r.store.hooks.skip_header_check and !r.unchecked;
        if (verify) r.crc.update(dest[0..n]);
        r.at += n;
        if (verify and r.at == r.end and r.crc.final() != r.want_crc) {
            r.store.dropAt(r.hash, r.pos);
            _ = r.store.corrupt.fetchAdd(1, .monotonic);
            return error.BodyCorrupt;
        }
        return n;
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;

const T = struct {
    tmp: testing.TmpDir,
    store: Store,

    fn init(size: u64, avg: u64) !T {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        _ = try formatStore(testing.io, tmp.dir, "store", size, .{ .avg_object_bytes = avg });
        return .{ .tmp = tmp, .store = try Store.open(testing.allocator, testing.io, tmp.dir, "store", .{}) };
    }

    fn deinit(t: *T) void {
        t.store.close();
        t.tmp.cleanup();
    }
};

fn testMeta(code: u16) Meta {
    return .{ .code = code, .origin_code = code, .storable = true, .request_time = 1, .response_time = 2, .proxy = "p", .req_fields = &.{}, .resp_fields = &.{.{ .name = "Content-Type", .value = "text/plain" }} };
}

fn readAll(gpa: std.mem.Allocator, r: *BodyReader) ![]u8 {
    const out = try gpa.alloc(u8, @intCast(r.remaining()));
    errdefer gpa.free(out);
    var at: usize = 0;
    while (at < out.len) {
        const n = try r.read(out[at..@min(out.len, at + 5000)]);
        if (n == 0) break;
        at += n;
    }
    return out;
}

test "format refuses what is there, and open refuses what is not a store" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // Something written at the start: refused, left as it was.
    {
        const f = try tmp.dir.createFile(io, "used", .{});
        defer f.close(io);
        try f.writePositionalAll(io, "\x01\x02", 200);
        try f.setLength(io, 4 << 20);
    }
    try testing.expectError(error.NotEmpty, formatStore(io, tmp.dir, "used", 4 << 20, .{}));
    try testing.expectError(error.NotABurrowStore, Store.open(testing.allocator, io, tmp.dir, "used", .{}));
    // A store: formatting it again is refused too.
    _ = try formatStore(io, tmp.dir, "s", 4 << 20, .{});
    try testing.expectError(error.AlreadyABurrowStore, formatStore(io, tmp.dir, "s", 4 << 20, .{}));
    // Unless forced.
    _ = try formatStore(io, tmp.dir, "used", 4 << 20, .{ .force = true });
    var s = try Store.open(testing.allocator, io, tmp.dir, "used", .{});
    s.close();
}

test "objects read back, the newest of a key" {
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    _ = try t.store.put("GET http://a/1", testMeta(200), "first");
    const nine_k: [9000]u8 = @splat('x');
    _ = try t.store.put("GET http://a/2", testMeta(203), &nine_k);
    _ = try t.store.put("GET http://a/1", testMeta(200), "second");
    const f = (try t.store.get(arena, "GET http://a/1")).?;
    var r = t.store.bodyReader(f);
    const b = try readAll(gpa, &r);
    defer gpa.free(b);
    try testing.expectEqualStrings("second", b);
    const g = (try t.store.get(arena, "GET http://a/2")).?;
    try testing.expectEqual(203, g.meta.code);
    try testing.expectEqualStrings("text/plain", g.meta.resp_fields[0].value);
    try testing.expectEqual(null, try t.store.get(arena, "GET http://a/3"));
}

/// An allocator that counts the bytes live in it.
const Counting = struct {
    child: std.mem.Allocator,
    live: usize = 0,

    fn allocator(c: *Counting) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawAlloc(len, a, ra) orelse return null;
        c.live += len;
        return p;
    }

    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        if (!c.child.rawResize(m, a, n, ra)) return false;
        c.live = c.live - m.len + n;
        return true;
    }

    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawRemap(m, a, n, ra) orelse return null;
        c.live = c.live - m.len + n;
        return p;
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.child.rawFree(m, a, ra);
        c.live -= m.len;
    }
};

test "the index is its table: nothing allocated a record" {
    // docs/index-size.md: a store filled through an allocator that counts
    // what is live; after the open, puts allocate nothing that stays. The
    // control shows the count sees what the store keeps: a checkpoint's
    // buffer, allocated again.
    const n = 20_000;
    for ([_]bool{ false, true }) |control| {
        var counting: Counting = .{ .child = testing.allocator };
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        _ = try formatStore(testing.io, tmp.dir, "store", 128 << 20, .{ .avg_object_bytes = 4096 });
        var s = try Store.open(counting.allocator(), testing.io, tmp.dir, "store", .{ .hooks = .{ .always_open_checkpoint = true } });
        defer s.close();
        if (control) {
            s.gpa.free(s.ckpt_buf.?);
            s.ckpt_buf = null;
        }
        const live0 = counting.live;
        var key_buf: [32]u8 = undefined;
        for (0..n) |i| _ = try s.put(try std.fmt.bufPrint(&key_buf, "GET http://m/{d}", .{i}), testMeta(200), "x");
        if (control) try s.checkpoint();
        try testing.expectEqual(!control, counting.live == live0);
        const m = s.memory();
        // At half the load the table is sized for, a full bucket is rare.
        try testing.expect(n - n / 100 <= m.entries and m.entries <= n);
        // 15 B an entry the store can hold (12 B a slot, 4/5 of them).
        try testing.expect(m.table_bytes <= 16 * s.sb.max_entries);
    }
}

/// A record a test holds: its position, and the seq its header had then.
const Held = struct {
    pos: u64,
    seq: u64,

    fn of(s: *Store, pos: u64) !Held {
        var hb: [format.header_len]u8 = undefined;
        _ = try s.file.readPositionalAll(s.io, &hb, s.sb.log_start + pos % s.sb.logLen());
        const h = Header.decode(&hb) catch return .{ .pos = pos, .seq = 0 };
        return .{ .pos = pos, .seq = h.seq };
    }

    /// Whether a head at `head` has written over any of it: the writer
    /// goes on in positions, a lap past each record before it is there
    /// again.
    fn reached(h: Held, head: u64, lap: u64) bool {
        return h.pos + lap < head;
    }
};

test "a record is valid until the writer reaches it, by its position" {
    // docs/index-size.md, steps 2 and A. Records written over four laps
    // or more, wraps that leave a pad, updates whose bodies are a lap back
    // (all counted), the store reopened after a checkpoint and after a
    // close without one (replayed, as after a crash); objects found before
    // the writer reached them checked again and again: `stillValid` until
    // the head is a lap past the record's position, and its header on
    // disk unchanged while it is. The control leaves the position limit
    // where it is: records written over still look valid.
    const gpa = testing.allocator;
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(1 << 20, 4096);
        defer t.deinit();
        t.store.hooks.stale_pos_limit = control;
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var prng: std.Random.DefaultPrng = .init(11);
        const r = prng.random();
        var held: std.ArrayList(Held) = .empty;
        defer held.deinit(gpa);
        // Records of one to three blocks: wraps that leave a pad.
        const body: [11000]u8 = @splat('b');
        var key_buf: [32]u8 = undefined;
        var checked_over: usize = 0;
        var wrong: usize = 0;
        // Taken for valid with another record's header where it was.
        var stale: usize = 0;
        var laps: u64 = 0;
        var pads: usize = 0;
        var lap_back_updates: usize = 0;
        for (0..3) |round| {
            for (0..400) |_| {
                const k = try std.fmt.bufPrint(&key_buf, "GET http://p/{d}", .{r.uintLessThan(u32, 64)});
                const head = t.store.head;
                switch (r.uintLessThan(u8, 10)) {
                    0 => _ = try t.store.putTombstone(k),
                    1, 2 => if (t.store.take(k)) |p| {
                        if (try t.store.refOf(k, p)) |ref| {
                            // At or past the head: written in the lap before.
                            lap_back_updates += @intFromBool(t.store.head <= ref.off);
                            _ = try t.store.putUpdate(k, testMeta(203), ref, null);
                        }
                    },
                    else => _ = try t.store.put(k, testMeta(200), body[0..r.uintLessThan(usize, body.len)]),
                }
                // Wrapped from short of the log's end: a pad.
                pads += @intFromBool(t.store.head < head and head < t.store.sb.log_end);
                if (try t.store.get(arena, k)) |f| {
                    const h = try Held.of(&t.store, f.body_pos);
                    if (held.items.len < 200) try held.append(gpa, h) else held.items[r.uintLessThan(usize, held.items.len)] = h;
                }
                for (held.items) |h| {
                    const valid = t.store.stillValid(h.pos);
                    checked_over += @intFromBool(!valid);
                    wrong += @intFromBool(valid != !h.reached(t.store.headPos(), t.store.sb.logLen()));
                    if (valid and h.seq != (try Held.of(&t.store, h.pos)).seq) stale += 1;
                }
            }
            // What is held is checked across the reopen too: positions
            // are the store's (step 3).
            if (round == 0) try t.store.checkpoint();
            laps = t.store.pos / t.store.sb.logLen();
            // Closed without a checkpoint after round 1: replayed, as after a crash.
            t.store.close();
            t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .stale_pos_limit = control } });
            if (round == 1) try testing.expect(0 < t.store.recovery.replayed);
        }
        try testing.expect(4 <= laps and 0 < pads and 0 < lap_back_updates);
        try testing.expect(1000 < checked_over);
        try testing.expectEqual(control, 0 < wrong);
        try testing.expectEqual(control, 0 < stale);
    }
}

test "positions are the store's: a reopen goes on from them, after a checkpoint or by replay" {
    // docs/index-size.md, step 3. Control: positions start again at each
    // open (`pos_from_open`), as each process's own.
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(1 << 20, 4096);
        defer t.deinit();
        const lap = t.store.sb.logLen();
        var key_buf: [32]u8 = undefined;
        var i: usize = 0;
        // One-block records: the log ends at a record's end, with no pad.
        // Past a lap, to the log's end exactly: a checkpoint whose head is
        // the log's end.
        const small: [1000]u8 = @splat('s');
        while (t.store.pos < lap or t.store.head != t.store.sb.log_end) : (i += 1) {
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://k/{d}", .{i}), testMeta(200), &small);
        }
        try t.store.checkpoint();
        const at_end = t.store.pos;
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .pos_from_open = control } });
        try testing.expectEqual(t.store.sb.log_start, t.store.head);
        const reopened = t.store.pos;
        // Records of one to three blocks: wraps that leave a pad. Closed
        // without a checkpoint: replayed.
        const big: [11000]u8 = @splat('b');
        var r: std.Random.DefaultPrng = .init(5);
        var pads: usize = 0;
        while (pads < 2) : (i += 1) {
            const head = t.store.head;
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://k/{d}", .{i}), testMeta(200), big[0..r.random().uintLessThan(usize, big.len)]);
            pads += @intFromBool(t.store.head < head and head < t.store.sb.log_end);
        }
        const before = t.store.pos;
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .pos_from_open = control } });
        try testing.expect(0 < t.store.recovery.replayed);
        const replayed = t.store.pos;
        try testing.expect(lap <= at_end);
        if (control) {
            try testing.expect(reopened != at_end and replayed != before);
        } else {
            try testing.expect(at_end < before);
            try testing.expectEqual(at_end, reopened);
            try testing.expectEqual(before, replayed);
        }
    }
}

test "across a hand-over, the successor's positions are the first burrow's" {
    // docs/index-size.md, step 3: the burrow handing over checks what it
    // reads against the successor's position limit too, which holds only
    // if both count positions from the same place. Control: the successor
    // counts from its open (`pos_from_open`).
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        const lap = t.store.sb.logLen();
        var key_buf: [32]u8 = undefined;
        const body: [11000]u8 = @splat('b');
        var r: std.Random.DefaultPrng = .init(7);
        var i: usize = 0;
        // The first burrow's store has laps behind it, some from before
        // its own open: its count since that open is not the store's.
        while (t.store.pos < 2 * lap) : (i += 1) {
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://a/{d}", .{i}), testMeta(200), body[0..r.random().uintLessThan(usize, body.len)]);
        }
        try t.store.checkpoint();
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{});
        while (t.store.pos < 3 * lap) : (i += 1) {
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://a/{d}", .{i}), testMeta(200), body[0..r.random().uintLessThan(usize, body.len)]);
        }
        // Frozen: the last checkpoint, then only reads, behind the
        // successor's limits.
        try t.store.checkpoint();
        var limits: WriteLimits = .{};
        t.store.setPeerLimit(&limits);
        var held: std.ArrayList(Placed) = .empty;
        defer held.deinit(gpa);
        for (0..i) |k| {
            if (t.store.lookup(try std.fmt.bufPrint(&key_buf, "GET http://a/{d}", .{k}))) |p| try held.append(gpa, p);
        }
        try testing.expect(50 < held.items.len);

        const fd = try dupFd(t.store.file.handle);
        var next = try Store.openFile(gpa, testing.io, .{ .handle = fd, .flags = .{ .nonblocking = false } }, .{ .publish_limit = &limits, .hooks = .{ .pos_from_open = control } });
        defer next.close();
        // The successor writes a lap and a half, over all of it; the first
        // checks what it holds as it goes: valid until the successor's
        // head (in the store's positions) is a lap past it.
        const start = next.pos;
        var over: usize = 0;
        var wrong: usize = 0;
        while (next.pos < start + lap + lap / 2) : (i += 1) {
            _ = try next.put(try std.fmt.bufPrint(&key_buf, "GET http://b/{d}", .{i}), testMeta(200), body[0..r.random().uintLessThan(usize, body.len)]);
            // The store's head: the first burrow's, frozen, and what the
            // successor wrote since (whatever it counts from).
            const store_head = t.store.headPos() + (next.pos - start);
            for (held.items) |p| {
                // Objects: the body is the record.
                const valid = t.store.stillValid(p.pos);
                over += @intFromBool(!valid);
                wrong += @intFromBool(valid != !(Held{ .pos = p.pos, .seq = 0 }).reached(store_head, lap));
            }
        }
        if (!control) try testing.expect(held.items.len * 10 < over);
        try testing.expectEqual(control, 0 < wrong);
    }
}

// docs/index-size.md, step 7A: objects in fragments.

/// Writes `body` as an object in fragments of `piece` bytes (the last
/// shorter), with a small object of another key between each two: the
/// manifest's position, or null if not filed.
fn putStreamed(s: *Store, key: []const u8, body: []const u8, piece: usize, between: ?[]const u8) !?u64 {
    var st: Stream = .{};
    defer st.deinit(testing.allocator);
    var at: usize = 0;
    var i: usize = 0;
    while (at < body.len) : (i += 1) {
        const n = @min(piece, body.len - at);
        try s.putFragment(&st, body[at..][0..n]);
        at += n;
        if (between) |b| {
            var key_buf: [64]u8 = undefined;
            _ = try s.put(try std.fmt.bufPrint(&key_buf, "{s}/between/{d}", .{ key, i }), testMeta(200), b);
        }
    }
    return s.putManifest(key, testMeta(200), &st, null);
}

/// `key`'s body, read a piece at a time (each fragment whole), or null.
fn readStreamed(s: *Store, key: []const u8) !?[]u8 {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const f = try s.get(arena_state.allocator(), key) orelse return null;
    var r = s.bodyReader(f);
    const out = try testing.allocator.alloc(u8, @intCast(r.remaining()));
    errdefer testing.allocator.free(out);
    var at: usize = 0;
    while (at < out.len) {
        const want: usize = @intCast(r.pieceLeft());
        const n = try r.read(out[at..][0..want]);
        // A piece is read whole, and checked as its last byte is.
        try testing.expectEqual(want, n);
        at += n;
    }
    return out;
}

test "an object in fragments reads back whole, past what was written between them, after a clean restart and after a crash" {
    // Control: replay passes over manifests (`replay_skip_manifests`): the
    // object written after the last checkpoint is gone after the crash.
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(8 << 20, 4096);
        defer t.deinit();
        var r: std.Random.DefaultPrng = .init(70);
        const one = try gpa.alloc(u8, 300 * 1024 + 123);
        defer gpa.free(one);
        r.random().bytes(one);
        const two = try gpa.alloc(u8, 200 * 1024 + 7);
        defer gpa.free(two);
        r.random().bytes(two);
        const small: [5000]u8 = @splat('s');
        // A checkpoint in the middle of the first: its first fragments are
        // before the checkpoint's head, its manifest after.
        var st: Stream = .{};
        defer st.deinit(gpa);
        try t.store.putFragment(&st, one[0 .. 64 * 1024]);
        try t.store.checkpoint();
        try t.store.putFragment(&st, one[64 * 1024 .. 200 * 1024]);
        _ = try t.store.put("GET http://big/x", testMeta(200), &small);
        try t.store.putFragment(&st, one[200 * 1024 ..]);
        try testing.expect(try t.store.putManifest("GET http://big/1", testMeta(200), &st, null) != null);
        {
            const got = (try readStreamed(&t.store, "GET http://big/1")).?;
            defer gpa.free(got);
            try testing.expectEqualSlices(u8, one, got);
        }
        // A clean restart.
        try t.store.checkpoint();
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{});
        {
            const got = (try readStreamed(&t.store, "GET http://big/1")).?;
            defer gpa.free(got);
            try testing.expectEqualSlices(u8, one, got);
        }
        // Another, then a crash: replayed.
        try testing.expect(try putStreamed(&t.store, "GET http://big/2", two, 48 * 1024, &small) != null);
        // A manifest canceled is not filed.
        var canceled: Stream = .{};
        defer canceled.deinit(gpa);
        try t.store.putFragment(&canceled, &small);
        const cancel: std.atomic.Value(bool) = .init(true);
        try testing.expectEqual(null, try t.store.putManifest("GET http://big/3", testMeta(200), &canceled, &cancel));
        try testing.expectEqual(null, t.store.lookup("GET http://big/3"));
        // (Replay files it: the tier writes a tombstone after what it
        // cancels, as it does for an object.)
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .replay_skip_manifests = control } });
        try testing.expect(0 < t.store.recovery.replayed);
        {
            const got = (try readStreamed(&t.store, "GET http://big/1")).?;
            defer gpa.free(got);
            try testing.expectEqualSlices(u8, one, got);
        }
        const got2 = try readStreamed(&t.store, "GET http://big/2");
        defer if (got2) |g| gpa.free(g);
        try testing.expectEqual(control, got2 == null);
        if (got2) |g| try testing.expectEqualSlices(u8, two, g);
    }
}

test "an object in fragments, its first ones before the checkpoint's head, is replayed after a crash" {
    // Control: replay passes over manifests (`replay_skip_manifests`).
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(8 << 20, 4096);
        defer t.deinit();
        var r: std.Random.DefaultPrng = .init(71);
        var body: [150 * 1024]u8 = undefined;
        r.random().bytes(&body);
        var st: Stream = .{};
        defer st.deinit(gpa);
        try t.store.putFragment(&st, body[0 .. 50 * 1024]);
        try t.store.checkpoint();
        try t.store.putFragment(&st, body[50 * 1024 .. 100 * 1024]);
        _ = try t.store.put("GET http://big/x", testMeta(200), "between");
        try t.store.putFragment(&st, body[100 * 1024 ..]);
        try testing.expect(try t.store.putManifest("GET http://big/1", testMeta(200), &st, null) != null);
        // A crash: closed with no checkpoint.
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .replay_skip_manifests = control } });
        const got = try readStreamed(&t.store, "GET http://big/1");
        defer if (got) |g| gpa.free(g);
        try testing.expectEqual(control, got == null);
        if (got) |g| try testing.expectEqualSlices(u8, &body, g);
    }
}

/// Writes `body` as block `index` of `key`, in fragments of `piece` bytes.
fn putBlockOf(s: *Store, key: []const u8, info: SliceInfo, index: u64, body: []const u8, piece: usize) !?u64 {
    var st: Stream = .{};
    defer st.deinit(testing.allocator);
    var at: usize = 0;
    while (at < body.len) : (at += piece) try s.putFragment(&st, body[at..@min(body.len, at + piece)]);
    return s.putBlock(key, info, index, &st, null);
}

fn readBlock(s: *Store, key: []const u8, info: SliceInfo, index: u64) !?[]u8 {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const f = try s.getBlock(arena_state.allocator(), key, info, index) orelse return null;
    var r = s.bodyReader(f);
    return try readAll(testing.allocator, &r);
}

fn headOf(s: *Store, key: []const u8) !?SliceInfo {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const f = try s.get(arena_state.allocator(), key) orelse return null;
    return f.head;
}

/// A sliced object written (a head and its 3 blocks, the last short), then
/// read back after a reopen: clean, or after a crash with `hooks`.
fn slicedRoundTrip(crash: bool, hooks: Hooks) !struct { head: ?SliceInfo, blocks: usize } {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    _ = try formatStore(testing.io, tmp.dir, "s", 4 << 20, .{ .avg_object_bytes = 4096 });
    const key = "GET http://a/big";
    const info: SliceInfo = .{ .length = 2 * 40000 + 1234, .block_bytes = 40000, .id = 0x1234_5678_9abc_def0 };
    var bodies: [3][]u8 = undefined;
    for (&bodies, 0..) |*b, i| {
        b.* = try gpa.alloc(u8, @intCast(info.blockLen(i)));
        @memset(b.*, @intCast(i + 1));
    }
    defer for (bodies) |b| gpa.free(b);
    {
        var s = try Store.open(gpa, testing.io, tmp.dir, "s", .{});
        defer s.close();
        // A clean restart checkpoints first; a crash replays what was
        // written since the open's checkpoint.
        defer if (!crash) s.checkpoint() catch {};
        _ = try s.put("GET http://a/other", testMeta(200), "x");
        _ = (try s.putHead(key, testMeta(200), info, null)).?;
        for (bodies, 0..) |b, i| _ = (try putBlockOf(&s, key, info, i, b, 16 * 1024)).?;
        try testing.expectEqual(info, (try headOf(&s, key)).?);
    }
    var s = try Store.open(gpa, testing.io, tmp.dir, "s", .{ .hooks = hooks });
    defer s.close();
    var found: usize = 0;
    for (bodies, 0..) |b, i| if (try readBlock(&s, key, info, i)) |got| {
        defer gpa.free(got);
        try testing.expectEqualSlices(u8, b, got);
        found += 1;
    };
    return .{ .head = try headOf(&s, key), .blocks = found };
}

test "a sliced object's head and blocks read back after a clean restart and after a crash" {
    const info: SliceInfo = .{ .length = 2 * 40000 + 1234, .block_bytes = 40000, .id = 0x1234_5678_9abc_def0 };
    for ([_]bool{ false, true }) |crash| {
        const r = try slicedRoundTrip(crash, .{});
        try testing.expectEqual(info, r.head.?);
        try testing.expectEqual(3, r.blocks);
    }
    // Control: replay passes over heads, and the head written since the
    // last checkpoint is gone after the crash (the blocks, manifests, stay).
    const c = try slicedRoundTrip(true, .{ .replay_skip_heads = true });
    try testing.expectEqual(null, c.head);
    try testing.expectEqual(3, c.blocks);
}

test "a head whose record claims a length no store has, under a CRC that fits, is a miss" {
    // Added to the prefix's, it would wrap to a length that passes.
    for ([_]u64{ 0, std.math.maxInt(u64), std.math.maxInt(u64) - 200, 1 << 57 }) |len| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        const s = &t.store;
        const key = "GET http://a/k";
        const info: SliceInfo = .{ .length = 100000, .block_bytes = 40000, .id = 7 };
        const off = s.head;
        _ = (try s.putHead(key, testMeta(200), info, null)).?;
        var b: [block]u8 = undefined;
        _ = try s.file.readPositionalAll(testing.io, &b, off);
        var h = try Header.decode(b[0..format.header_len]);
        // The control: the header written back, its CRC made again, reads.
        if (len != 0) h.body_len = len;
        const k = b[format.header_len..][0..h.key_len];
        h.header_crc = format.headerCrc(h, k, b[format.header_len + h.key_len ..][0..h.meta_len]);
        h.encode(b[0..format.header_len]);
        try s.file.writePositionalAll(testing.io, &b, off);
        try testing.expectEqual(if (len == 0) info else null, try headOf(s, key));
    }
}

test "a head whose shape claims more bytes than a parent may is a miss" {
    for ([_]u64{ max_length, max_length + 1, std.math.maxInt(u64) }) |len| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        const info: SliceInfo = .{ .length = len, .block_bytes = 40000, .id = 7 };
        _ = (try t.store.putHead("GET http://a/k", testMeta(200), info, null)).?;
        try testing.expectEqual(if (len == max_length) info else null, try headOf(&t.store, "GET http://a/k"));
    }
}

test "a checkpoint's entries that lead outside the log are dead, under CRCs that fit" {
    const Off = enum { as_is, before, end, past, far };
    for (std.enums.values(Off)) |where| for (0..4) |lap| {
        if (where == .as_is and lap != 0) continue;
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const io = testing.io;
        _ = try formatStore(io, tmp.dir, "s", 4 << 20, .{ .avg_object_bytes = 4096 });
        const key = "GET http://a/k";
        {
            var s = try Store.open(testing.allocator, io, tmp.dir, "s", .{});
            defer s.close();
            _ = try s.put(key, testMeta(200), "body");
            // The head far enough on that one past the end can pass for a
            // record of the lap before.
            for (0..3) |_| _ = try s.put("GET http://a/other", testMeta(200), "body");
            try s.checkpoint();
            // Every entry of the checkpoint just written, moved.
            const at = format.Checkpoint.tableAt(if (s.ckpt_gen % 2 == 1) s.sb.checkpoint_a else s.sb.checkpoint_b);
            var chunk: [table_mod.buckets_per_block]table_mod.Bucket align(block) = undefined;
            for (0..s.table.blockCount()) |i| {
                _ = try s.file.readPositionalAll(io, std.mem.asBytes(&chunk), at + i * block);
                for (&chunk) |*b| for (&b.slots) |*slot| {
                    if (slot.w[0] == 0) continue;
                    const to: u64 = switch (where) {
                        .as_is => continue,
                        .before => 1,
                        .end => s.sb.log_end / block,
                        .past => s.sb.log_end / block + 1,
                        .far => (1 << 34) - 1,
                    };
                    slot.w[0] = @truncate(to);
                    slot.w[1] = slot.w[1] & ~@as(u32, 3) | cast(u32, to >> 32);
                    slot.w[2] = slot.w[2] & ~@as(u32, 3 << 10) | cast(u32, lap) << 10;
                };
                table_mod.stamp(s.ckpt_gen, &chunk);
                try s.file.writePositionalAll(io, std.mem.asBytes(&chunk), at + i * block);
            }
        }
        var s = try Store.open(testing.allocator, io, tmp.dir, "s", .{});
        defer s.close();
        // The control: stamped again as it was, the entry is there.
        try testing.expectEqual(where == .as_is, s.lookup(key) != null);
        try testing.expectEqual(@as(usize, if (where == .as_is) 2 else 0), s.count());
        _ = try s.put(key, testMeta(200), "again");
        try testing.expect(s.lookup(key) != null);
    };
}

test "a newest checkpoint with a count no store reaches: the one before is loaded" {
    const Which = enum { none, head_pos, next_seq };
    for (std.enums.values(Which)) |which| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const io = testing.io;
        _ = try formatStore(io, tmp.dir, "s", 4 << 20, .{ .avg_object_bytes = 4096 });
        const key = "GET http://a/k";
        var gen: u64 = 0;
        {
            var s = try Store.open(testing.allocator, io, tmp.dir, "s", .{});
            defer s.close();
            _ = try s.put(key, testMeta(200), "body");
            try s.checkpoint();
            gen = s.ckpt_gen;
            const at = if (gen % 2 == 1) s.sb.checkpoint_a else s.sb.checkpoint_b;
            var hb: [format.checkpoint_header_len]u8 = undefined;
            _ = try s.file.readPositionalAll(io, &hb, at);
            var c = try format.Checkpoint.decode(&hb);
            const lap = s.sb.logLen();
            switch (which) {
                .none => {},
                // Where it puts the head in the log stays as it was.
                .head_pos => c.head_pos += (std.math.maxInt(u64) - c.head_pos) / lap * lap,
                .next_seq => c.next_seq = std.math.maxInt(u64),
            }
            c.encode(&hb);
            try s.file.writePositionalAll(io, &hb, at);
        }
        var s = try Store.open(testing.allocator, io, tmp.dir, "s", .{});
        defer s.close();
        try testing.expectEqual(if (which == .none) gen else gen - 1, s.recovery.gen);
        // Replayed from the one before: nothing is lost.
        try testing.expect(s.lookup(key) != null);
    }
}

test "a store's file is its owner's only" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    _ = try formatStore(testing.io, tmp.dir, "s", 4 << 20, .{ .avg_object_bytes = 4096 });
    const st = try tmp.dir.statFile(testing.io, "s", .{});
    try testing.expectEqual(0, st.permissions.toMode() & 0o077);
}

test "a head and an object of one key replace each other, and a head has no body to update" {
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    const s = &t.store;
    const key = "GET http://a/k";
    const info: SliceInfo = .{ .length = 100000, .block_bytes = 40000, .id = 7 };
    _ = try s.put(key, testMeta(200), "whole");
    try testing.expectEqual(null, try headOf(s, key));
    _ = (try s.putHead(key, testMeta(203), info, null)).?;
    try testing.expectEqual(info, (try headOf(s, key)).?);
    // An update needs a body of the key's: a head has none to give.
    try testing.expectEqual(null, try s.refOf(key, s.lookup(key).?));
    _ = try s.put(key, testMeta(200), "whole again");
    try testing.expectEqual(null, try headOf(s, key));
    const got = (try readStreamed(s, key)).?;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("whole again", got);
}

test "a block of an older representation is a miss under a new head" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        const s = &t.store;
        s.hooks.block_key_without_id = control;
        const key = "GET http://a/k";
        const old: SliceInfo = .{ .length = 50000, .block_bytes = 40000, .id = 1 };
        const new: SliceInfo = .{ .length = 50000, .block_bytes = 40000, .id = 2 };
        _ = (try s.putHead(key, testMeta(200), old, null)).?;
        _ = (try putBlockOf(s, key, old, 0, &@as([40000]u8, @splat('o')), 16 * 1024)).?;
        _ = (try s.putHead(key, testMeta(200), new, null)).?;
        const got = try readBlock(s, key, new, 0);
        defer if (got) |g| testing.allocator.free(g);
        // Control: with no id in the key, the old block passes for the new.
        try testing.expectEqual(control, got != null);
    }
}

test "a block is checked against the length its head gives it" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        const s = &t.store;
        s.hooks.skip_block_length_check = control;
        const key = "GET http://a/k";
        const info: SliceInfo = .{ .length = 50000, .block_bytes = 40000, .id = 9 };
        // Refused when written: block 0 is 40000 bytes, block 1 10000.
        var st: Stream = .{};
        defer st.deinit(testing.allocator);
        try s.putFragment(&st, &@as([30000]u8, @splat('a')));
        try testing.expectError(error.WrongLength, s.putBlock(key, info, 0, &st, null));
        try testing.expectError(error.WrongLength, s.putBlock(key, info, 1, &st, null));
        try testing.expectError(error.WrongLength, s.putBlock(key, info, 2, &st, null));
        // Written under the block's key all the same (a head since changed,
        // say): a miss, counted damaged.
        const bk = try format.blockKey(testing.allocator, key, info.id, 1);
        defer testing.allocator.free(bk);
        _ = (try s.putManifest(bk, Store.block_meta, &st, null)).?;
        const got = try readBlock(s, key, info, 1);
        defer if (got) |g| testing.allocator.free(g);
        // Control: the length unchecked, the wrong block is served.
        try testing.expectEqual(control, got != null);
        try testing.expectEqual(@as(u64, @intFromBool(!control)), s.corrupt.load(.monotonic));
    }
}

test "a head whose shape fails its CRC is a miss" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        const s = &t.store;
        s.hooks.skip_header_check = control;
        const key = "GET http://a/k";
        _ = (try s.putHead(key, testMeta(200), .{ .length = 50000, .block_bytes = 40000, .id = 9 }, null)).?;
        const e = s.lookup(key).?;
        // One byte of the head's body (its length), changed on disk.
        const at = e.off + format.header_len + key.len + testMeta(200).encodedLen();
        var b: [1]u8 = undefined;
        _ = try s.file.readPositionalAll(s.io, &b, at);
        b[0] ^= 0xff;
        try s.file.writePositionalAll(s.io, &b, at);
        // Control: unchecked, the damaged shape is taken.
        try testing.expectEqual(control, try headOf(s, key) != null);
    }
}

test "a damaged fragment fails the read at that piece, the pieces before it whole, and the object is dropped" {
    // Control: bodies not checked (`verify_bodies` off): the damaged byte
    // is read.
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(8 << 20, 4096);
        defer t.deinit();
        t.store.verify_bodies = !control;
        var body: [3 * 64 * 1024]u8 = undefined;
        for (&body, 0..) |*b, i| b.* = @truncate(i / 64 * 1024 + i);
        var st: Stream = .{};
        defer st.deinit(gpa);
        var at: usize = 0;
        while (at < body.len) : (at += 64 * 1024) try t.store.putFragment(&st, body[at..][0 .. 64 * 1024]);
        _ = (try t.store.putManifest("GET http://big/1", testMeta(200), &st, null)).?;
        // A byte of the second fragment's body.
        const where = st.frags.items[1].off + format.header_len + 100;
        var b: [1]u8 = undefined;
        _ = try t.store.file.readPositionalAll(testing.io, &b, where);
        b[0] ^= 0x40;
        try t.store.file.writePositionalAll(testing.io, &b, where);
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const f = (try t.store.get(arena_state.allocator(), "GET http://big/1")).?;
        var r = t.store.bodyReader(f);
        var piece: [64 * 1024]u8 = undefined;
        try testing.expectEqual(piece.len, try r.read(&piece));
        try testing.expectEqualSlices(u8, body[0 .. 64 * 1024], &piece);
        if (r.read(&piece)) |n| {
            try testing.expect(control);
            try testing.expectEqual(piece.len, n);
            try testing.expect(!std.mem.eql(u8, body[64 * 1024 ..][0 .. 64 * 1024], &piece));
        } else |err| {
            try testing.expect(!control);
            try testing.expectEqual(error.BodyCorrupt, err);
            try testing.expectEqual(null, t.store.lookup("GET http://big/1"));
        }
    }
}

test "a manifest whose fragments' list fails its CRC is a miss" {
    // Control: no header or list checks (`skip_header_check`): found.
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(8 << 20, 4096);
        defer t.deinit();
        t.store.hooks.skip_header_check = control;
        const body: [100 * 1024]u8 = @splat('m');
        _ = (try putStreamed(&t.store, "GET http://big/1", &body, 40 * 1024, null)).?;
        const e = t.store.lookup("GET http://big/1").?;
        var hb: [format.header_len]u8 = undefined;
        _ = try t.store.file.readPositionalAll(testing.io, &hb, e.off);
        const h = try Header.decode(&hb);
        // The first fragment's CRC, in the list.
        const where = e.off + h.prefixLen() + 20;
        var b: [1]u8 = undefined;
        _ = try t.store.file.readPositionalAll(testing.io, &b, where);
        b[0] ^= 1;
        try t.store.file.writePositionalAll(testing.io, &b, where);
        const before = t.store.corrupt.load(.monotonic);
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const f = try t.store.get(arena_state.allocator(), "GET http://big/1");
        try testing.expectEqual(control, f != null);
        try testing.expectEqual(!control, before < t.store.corrupt.load(.monotonic));
    }
}

test "an object in fragments is a miss once its first fragment is written over" {
    // Control: it lives as long as its manifest (`manifest_live_by_own_pos`):
    // found, with its first fragment gone.
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        t.store.hooks.manifest_live_by_own_pos = control;
        const body: [3 * 64 * 1024]u8 = @splat('f');
        var st: Stream = .{};
        defer st.deinit(gpa);
        var at: usize = 0;
        while (at < body.len) : (at += 64 * 1024) try t.store.putFragment(&st, body[at..][0 .. 64 * 1024]);
        const pos = (try t.store.putManifest("GET http://big/1", testMeta(200), &st, null)).?;
        // Other objects, until the writer has passed the first fragment and
        // not the manifest.
        const other: [16 * 1024]u8 = @splat('o');
        var i: usize = 0;
        var key_buf: [32]u8 = undefined;
        while (t.store.pos_limit.load(.acquire) <= st.first_pos) : (i += 1) {
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://o/{d}", .{i}), testMeta(200), &other);
        }
        try testing.expect(t.store.stillValid(pos));
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const f = try t.store.get(arena_state.allocator(), "GET http://big/1");
        try testing.expectEqual(control, f != null);
        if (f) |x| {
            // Its first fragment's header is another record's now.
            var r = t.store.bodyReader(x);
            var buf: [64 * 1024]u8 = undefined;
            try testing.expectError(error.BodyCorrupt, r.read(&buf));
        }
    }
}

test "a stream that would write over its own first fragment is refused, and the fragment stays" {
    // Control: written all the same (`no_stream_lap_check`): the first
    // fragment is gone.
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        t.store.hooks.no_stream_lap_check = control;
        const piece: [256 * 1024]u8 = @splat('p');
        var st: Stream = .{};
        defer st.deinit(gpa);
        const most = t.store.sb.logLen() / piece.len + 3;
        var refused = false;
        for (0..most) |_| {
            t.store.putFragment(&st, &piece) catch |err| switch (err) {
                error.TooLarge => {
                    refused = true;
                    break;
                },
                else => return err,
            };
        }
        try testing.expectEqual(!control, refused);
        var hb: [format.header_len]u8 = undefined;
        _ = try t.store.file.readPositionalAll(testing.io, &hb, st.frags.items[0].off);
        const h = try Header.decode(&hb);
        try testing.expectEqual(!control, h.kind == .fragment and h.seq == st.frags.items[0].seq);
    }
}

// docs/index-size.md, step 6: the table passed with its store.

fn dupFd(fd: std.posix.fd_t) !std.posix.fd_t {
    const rc = std.c.dup(fd);
    if (rc < 0) return error.Unexpected;
    return rc;
}

fn fileOf(fd: std.posix.fd_t) Io.File {
    return .{ .handle = fd, .flags = .{ .nonblocking = false } };
}

/// A table's memory, its page and its buckets.
fn tableMemory(t: *const Table) []const u8 {
    const p: [*]const u8 = @ptrCast(t.page);
    return p[0 .. table_mod.page_len + t.buckets.len * @sizeOf(table_mod.Bucket)];
}

/// Stores, updates of some and tombstones for others, under `prefix`:
/// the keys' count.
fn passFill(s: *Store, prefix: []const u8, n: usize, seed: u64) !usize {
    var key_buf: [64]u8 = undefined;
    const body: [3000]u8 = @splat('p');
    var r: std.Random.DefaultPrng = .init(seed);
    for (0..n) |i| {
        const key = try std.fmt.bufPrint(&key_buf, "GET http://{s}/{d}", .{ prefix, i });
        _ = try s.put(key, testMeta(200), body[0..r.random().uintLessThan(usize, body.len)]);
    }
    for (0..n) |i| {
        const key = try std.fmt.bufPrint(&key_buf, "GET http://{s}/{d}", .{ prefix, i });
        switch (r.random().uintLessThan(u8, 6)) {
            0 => _ = try s.putTombstone(key),
            1 => _ = try s.put(key, testMeta(203), body[0..r.random().uintLessThan(usize, body.len)]),
            else => {},
        }
    }
    return n;
}

fn passKey(buf: []u8, prefix: []const u8, i: usize) ![]const u8 {
    return std.fmt.bufPrint(buf, "GET http://{s}/{d}", .{ prefix, i });
}

test "a table passed with its store: nothing loaded or replayed, every entry as it was, and a crash later recovers from disk" {
  if (builtin.os.tag != .linux) return error.SkipZigTest;
    // The successor maps the table and goes on from its seal; it writes no
    // checkpoint, so its seqs must follow the seal's for a crash before its
    // first to replay through both burrows' records. Control: a seq gap as
    // `recover` leaves (`seq_gap_on_pass`): what the successor wrote is
    // lost.
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(8 << 20, 4096);
        defer t.deinit();
        var key_buf: [64]u8 = undefined;
        const n = try passFill(&t.store, "a", 300, 1);
        // The entries as the store has them, frozen.
        var want: [300]?Placed = undefined;
        for (&want, 0..) |*w, i| w.* = t.store.lookup(try passKey(&key_buf, "a", i));
        const gen = t.store.ckpt_gen;
        const tfd = try dupFd(t.store.table.fd.?);
        t.store.pass_table = true;
        try testing.expect(t.store.passTable());
        var next = try Store.openFile(gpa, testing.io, fileOf(try dupFd(t.store.file.handle)), .{ .table_fd = tfd, .hooks = .{ .seq_gap_on_pass = control } });
        {
            errdefer next.close();
            try testing.expect(next.recovery.passed);
            try testing.expectEqual(0, next.recovery.replayed);
            // Nothing written: the newest checkpoint on disk is the first
            // burrow's.
            try testing.expectEqual(gen, next.ckpt_gen);
            try testing.expectEqual(gen, try next.checkpointGen(if (gen % 2 == 1) next.sb.checkpoint_a else next.sb.checkpoint_b) orelse 0);
            for (want[0..n], 0..) |w, i| {
                const got = next.lookup(try passKey(&key_buf, "a", i));
                try testing.expect(std.meta.eql(w, got));
                // The first burrow finds nothing now.
                try testing.expectEqual(null, t.store.lookup(try passKey(&key_buf, "a", i)));
            }
            _ = try passFill(&next, "b", 200, 2);
        }
        var had: [200]?Placed = undefined;
        for (&had, 0..) |*w, i| w.* = next.lookup(try passKey(&key_buf, "b", i));
        // A crash: closed with no checkpoint.
        next.close();
        var again = try Store.openFile(gpa, testing.io, fileOf(try dupFd(t.store.file.handle)), .{});
        defer again.close();
        try testing.expect(!again.recovery.passed);
        // The first burrow's entries, from its checkpoint and replay.
        for (want[0..n], 0..) |w, i| {
            const got = again.lookup(try passKey(&key_buf, "a", i));
            try testing.expectEqual(w == null, got == null);
            if (w) |x| try testing.expect(got.?.off == x.off and got.?.pos == x.pos);
        }
        var lost: usize = 0;
        for (had, 0..) |w, i| {
            const got = again.lookup(try passKey(&key_buf, "b", i));
            if (w == null) continue;
            // Replay files a record anew: what it finds is the same record.
            if (got == null or got.?.off != w.?.off or got.?.pos != w.?.pos) lost += 1;
        }
        try testing.expectEqual(control, 0 < lost);
    }
}

test "a store that passed its table finds nothing, and leaves the table passed as it was" {
  if (builtin.os.tag != .linux) return error.SkipZigTest;
    // Control: it goes on using it (`keep_passed_table`).
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(8 << 20, 4096);
        defer t.deinit();
        t.store.hooks.keep_passed_table = control;
        var key_buf: [64]u8 = undefined;
        const n = try passFill(&t.store, "a", 300, 3);
        // The successor's view of it.
        var view = Table.adopt(try dupFd(t.store.table.fd.?), t.store.table.buckets.len, t.store.sb.log_start, t.store.sb.logLen()).?;
        defer view.deinit();
        try testing.expect(t.store.passTable());
        const before = try testing.allocator.dupe(u8, tableMemory(&view));
        defer testing.allocator.free(before);
        var found: usize = 0;
        for (0..n) |i| {
            const key = try passKey(&key_buf, "a", i);
            found += @intFromBool(t.store.lookup(key) != null);
            if (i % 3 == 0) _ = t.store.take(key);
            if (i % 3 == 1) t.store.remove(key);
        }
        _ = try t.store.retain(null);
        if (!control) {
            try testing.expectError(error.TablePassed, t.store.checkpoint());
            try testing.expectError(error.TablePassed, t.store.put("GET http://a/new", testMeta(200), "x"));
            try testing.expectError(error.TablePassed, t.store.putTombstone("GET http://a/1"));
            var st: Stream = .{};
            defer st.deinit(testing.allocator);
            try testing.expectError(error.TablePassed, t.store.putFragment(&st, "x"));
        }
        try testing.expectEqual(control, 0 < found);
        try testing.expectEqual(!control, std.mem.eql(u8, before, tableMemory(&view)));
    }
}

test "a table passed is taken once, and only with a seal of its store: else the checkpoint is loaded and the table left as it was" {
  if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;
    var key_buf: [64]u8 = undefined;
    // Taken, then passed again without a new seal (a freeze that wrote a
    // checkpoint instead): the second open loads the checkpoint. Control:
    // the seal kept (`keep_seal`), the second open takes it, and goes on
    // from the first burrow's head, behind what the second wrote.
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(8 << 20, 4096);
        defer t.deinit();
        _ = try passFill(&t.store, "a", 200, 4);
        const tfd = try dupFd(t.store.table.fd.?);
        try testing.expect(t.store.passTable());
        var next = try Store.openFile(gpa, testing.io, fileOf(try dupFd(t.store.file.handle)), .{ .table_fd = tfd, .hooks = .{ .keep_seal = control } });
        try testing.expect(next.recovery.passed);
        _ = try passFill(&next, "b", 100, 5);
        try next.checkpoint();
        const tfd2 = try dupFd(next.table.fd.?);
        next.close();
        var third = try Store.openFile(gpa, testing.io, fileOf(try dupFd(t.store.file.handle)), .{ .table_fd = tfd2 });
        defer third.close();
        try testing.expectEqual(control, third.recovery.passed);
    }
    // Not taken, the checkpoint loaded, and the table not touched by the
    // open or what it writes: a table with no seal (the store still uses
    // it), another store's, one whose seal fails its CRC, one of another
    // size. Control: taken whatever the seal (`no_seal_check`), and changed
    // (the size is checked either way).
    const Case = enum { no_seal, other_store, bad_crc, other_size };
    for ([_]bool{ false, true }) |control| for (std.enums.values(Case)) |case| {
        var t = try T.init(8 << 20, 4096);
        defer t.deinit();
        _ = try passFill(&t.store, "a", 200, 6);
        var want: [200]?Placed = undefined;
        for (&want, 0..) |*w, i| w.* = t.store.lookup(try passKey(&key_buf, "a", i));
        var o = try T.init(if (case == .other_size) 16 << 20 else 8 << 20, 4096);
        defer o.deinit();
        _ = try passFill(&o.store, "o", 50, 8);
        const from = if (case == .no_seal or case == .bad_crc) &t.store else &o.store;
        const buckets = from.table.buckets.len;
        const tfd = try dupFd(from.table.fd.?);
        if (case != .no_seal) try testing.expect(from.passTable());
        var view = Table.adopt(try dupFd(tfd), buckets, t.store.sb.log_start, t.store.sb.logLen()).?;
        defer view.deinit();
        if (case == .bad_crc) view.page[20] ^= 1;
        const before = try gpa.dupe(u8, tableMemory(&view));
        defer gpa.free(before);
        var opened = try Store.openFile(gpa, testing.io, fileOf(try dupFd(t.store.file.handle)), .{ .table_fd = tfd, .hooks = .{ .no_seal_check = control } });
        defer opened.close();
        try testing.expect(!opened.recovery.passed);
        _ = try passFill(&opened, "c", 50, 9);
        for (want, 0..) |w, i| try testing.expect(std.meta.eql(w, opened.lookup(try passKey(&key_buf, "a", i))));
        try testing.expectEqual(!control or case == .other_size, std.mem.eql(u8, before, tableMemory(&view)));
    };
}

// The model: the last body stored under each key, and every store in
// order with its record's length. A hit must be the key's newest; a key
// whose newest store is among the recent ones that fit in a lap less the
// largest record (and the index's size) must be a hit.
test "random stores against the model" {
    var t = try T.init(2 << 20, 4096);
    defer t.deinit();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const rand = prng.random();

    const keys = 60;
    var latest: [keys]?[]u8 = @splat(null);
    defer for (latest) |l| if (l) |b| gpa.free(b);
    const Stored = struct { key: usize, len: u64 };
    var history: std.ArrayList(Stored) = .empty;
    defer history.deinit(gpa);
    const lap = t.store.sb.logLen();
    const max_record = format.alignUp(64 * 1024 + 1024, block);
    var hits: usize = 0;

    for (0..3000) |step| {
        const k = rand.uintLessThan(usize, keys);
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "GET http://m/{d}", .{k});
        if (rand.boolean() or latest[k] == null) {
            const len = rand.uintLessThan(usize, 64 * 1024);
            const b = try gpa.alloc(u8, len);
            rand.bytes(b);
            const m = testMeta(200);
            const meta_len = m.encodedLen();
            _ = try t.store.put(key, m, b);
            if (latest[k]) |old| gpa.free(old);
            latest[k] = b;
            try history.append(gpa, .{ .key = k, .len = (Header{ .kind = .object, .store_id = undefined, .seq = 0, .key_len = @intCast(key.len), .meta_len = @intCast(meta_len), .body_len = len }).recordLen() });
        }
        // Every key: a hit is the newest; recent ones must hit.
        if (step % 50 != 0) continue;
        var must: [keys]bool = @splat(false);
        var room: u64 = lap - max_record - block;
        var n: usize = 0;
        var i = history.items.len;
        while (i > 0 and n + 1 < t.store.sb.max_entries) {
            i -= 1;
            const h = history.items[i];
            if (h.len > room) break;
            room -= h.len;
            n += 1;
            // Only the key's newest store counts.
            var newer = false;
            for (history.items[i + 1 ..]) |later| if (later.key == h.key) {
                newer = true;
                break;
            };
            if (!newer) must[h.key] = true;
        }
        for (0..keys) |kk| {
            _ = arena_state.reset(.retain_capacity);
            const kkey = try std.fmt.bufPrint(&key_buf, "GET http://m/{d}", .{kk});
            const f = try t.store.get(arena_state.allocator(), kkey) orelse {
                try testing.expect(!must[kk]);
                continue;
            };
            var r = t.store.bodyReader(f);
            const b = try readAll(gpa, &r);
            defer gpa.free(b);
            try testing.expectEqualSlices(u8, latest[kk].?, b);
            hits += 1;
        }
    }
    try testing.expect(hits > 1000);
    try testing.expectEqual(0, t.store.corrupt.load(.monotonic));
    // Nothing was written past the store.
    try testing.expectEqual(2 << 20, try t.store.file.length(testing.io));
}

/// A large object being read while the writer laps it.
fn lapWhileReading(hooks: Hooks) !union(enum) { overwritten, other_bytes: usize, same } {
    var t = try T.init(2 << 20, 4096);
    defer t.deinit();
    t.store.hooks = hooks;
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const big = try gpa.alloc(u8, 300 * 1024);
    defer gpa.free(big);
    @memset(big, 'A');
    _ = try t.store.put("GET http://big", testMeta(200), big);
    const f = (try t.store.get(arena_state.allocator(), "GET http://big")).?;
    var r = t.store.bodyReader(f);
    var chunk: [4096]u8 = undefined;
    _ = try r.read(&chunk);
    // Stores until the writer is past the whole object.
    const filler = try gpa.alloc(u8, 100 * 1024);
    defer gpa.free(filler);
    @memset(filler, 'B');
    var i: usize = 0;
    while (t.store.get(arena_state.allocator(), "GET http://big") catch null) |_| : (i += 1) {
        var key_buf: [32]u8 = undefined;
        _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i}), testMeta(200), filler);
    }
    // And a little more, over the object's body.
    for (0..6) |j| {
        var key_buf: [32]u8 = undefined;
        _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://g/{d}", .{j}), testMeta(200), filler);
    }
    // What a client would be sent, until an error ends it.
    var other: usize = 0;
    while (true) {
        const n = r.read(&chunk) catch |err| switch (err) {
            error.Overwritten => return .overwritten,
            // At the end, after every byte was sent.
            error.BodyCorrupt => break,
            else => return err,
        };
        if (n == 0) break;
        other += std.mem.count(u8, chunk[0..n], "B");
    }
    return if (other != 0) .{ .other_bytes = other } else .same;
}

test "a read the writer laps is cut short, never other bytes" {
    try testing.expectEqual(.overwritten, try lapWhileReading(.{}));
    // Negative control: without the check after reading, the writer's
    // bytes are read as the object's.
    const control = try lapWhileReading(.{ .skip_recheck = true });
    try testing.expect(control == .other_bytes);
}

/// `lapWhileReading` across a hand-over: the store, checkpointed, opened
/// a second time from its file (`openFile`, as a successor does), which
/// publishes its write limit; the first reads behind it (`setPeerLimit`,
/// unless `peer` is false) and writes nothing more.
fn lapFromSuccessor(peer: bool) !union(enum) { overwritten, other_bytes: usize, same } {
    var t = try T.init(2 << 20, 4096);
    defer t.deinit();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const big = try gpa.alloc(u8, 300 * 1024);
    defer gpa.free(big);
    @memset(big, 'A');
    _ = try t.store.put("GET http://big", testMeta(200), big);
    // Frozen: the last checkpoint, then only reads.
    try t.store.checkpoint();
    var limit: WriteLimits = .{};
    if (peer) t.store.setPeerLimit(&limit);
    const f = (try t.store.get(arena_state.allocator(), "GET http://big")).?;
    var r = t.store.bodyReader(f);
    var chunk: [4096]u8 = undefined;
    _ = try r.read(&chunk);

    const fd = try dupFd(t.store.file.handle);
    var next = try Store.openFile(gpa, testing.io, .{ .handle = fd, .flags = .{ .nonblocking = false } }, .{ .publish_limit = &limit });
    defer next.close();
    try testing.expect(try next.get(arena_state.allocator(), "GET http://big") != null);
    // The successor stores until it is past the whole object, and a
    // little more.
    const filler = try gpa.alloc(u8, 100 * 1024);
    defer gpa.free(filler);
    @memset(filler, 'B');
    var i: usize = 0;
    while (next.get(arena_state.allocator(), "GET http://big") catch null) |_| : (i += 1) {
        var key_buf: [32]u8 = undefined;
        _ = try next.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i}), testMeta(200), filler);
    }
    for (0..6) |j| {
        var key_buf: [32]u8 = undefined;
        _ = try next.put(try std.fmt.bufPrint(&key_buf, "GET http://g/{d}", .{j}), testMeta(200), filler);
    }
    // A find in the first store now is a miss, not the successor's bytes.
    if (peer) try testing.expect(try t.store.get(arena_state.allocator(), "GET http://big") == null);
    var other: usize = 0;
    while (true) {
        const n = r.read(&chunk) catch |err| switch (err) {
            error.Overwritten => return .overwritten,
            error.BodyCorrupt => break,
            else => return err,
        };
        if (n == 0) break;
        other += std.mem.count(u8, chunk[0..n], "B");
    }
    return if (other != 0) .{ .other_bytes = other } else .same;
}

test "across a hand-over, a read the successor laps is cut short, never other bytes" {
    try testing.expectEqual(.overwritten, try lapFromSuccessor(true));
    // Negative control: without the successor's limit, its bytes are read
    // as the object's.
    const control = try lapFromSuccessor(false);
    try testing.expect(control == .other_bytes);
}

test "a successor that starts a store over: every record the first reads is stale" {
    var t = try T.init(2 << 20, 4096);
    defer t.deinit();
    const seq = try t.store.put("GET http://a", testMeta(200), "body");
    var limit: WriteLimits = .{};
    t.store.setPeerLimit(&limit);
    try testing.expect(t.store.stillValid(seq));
    var next: Store = .{ .gpa = testing.allocator, .io = testing.io, .file = t.store.file, .sb = t.store.sb, .head = t.store.sb.log_start, .publish_limit = &limit, .table = try Table.init(t.store.sb.max_entries, t.store.sb.log_start, t.store.sb.logLen()) };
    defer next.table.deinit();
    try next.startOver();
    try testing.expect(!t.store.stillValid(seq));
    try testing.expect(!t.store.stillValid(std.math.maxInt(u64) - 1));
}

/// A reader reads during the write that overwrites its record (from the
/// `after_write` hook: the bytes are new, the record not yet filed).
const MidWrite = struct {
    reader: ?*BodyReader = null,
    result: ?BodyReader.Error!usize = null,
    buf: [4096]u8 = undefined,

    fn hook(ctx: *anyopaque) void {
        const m: *MidWrite = @ptrCast(@alignCast(ctx));
        const r = m.reader orelse return;
        if (m.result != null) return;
        // Only once the write has reached the reader's place.
        if (r.store.head > r.at or r.store.head + 300 * 1024 <= r.at) return;
        m.result = r.read(&m.buf);
    }
};

fn readDuringWrite(late_limit: bool) !?BodyReader.Error!usize {
    var t = try T.init(2 << 20, 4096);
    defer t.deinit();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const filler = try gpa.alloc(u8, 100 * 1024);
    defer gpa.free(filler);
    @memset(filler, 'B');
    // The object first, then stores up to just before it on the next lap.
    _ = try t.store.put("GET http://obj", testMeta(200), filler[0 .. 50 * 1024]);
    const f = (try t.store.get(arena_state.allocator(), "GET http://obj")).?;
    var r = t.store.bodyReader(f);
    var mid: MidWrite = .{ .reader = &r };
    t.store.hooks = .{ .late_write_limit = late_limit, .after_write = .{ .ctx = &mid, .f = MidWrite.hook } };
    var i: usize = 0;
    while (mid.result == null and i < 100) : (i += 1) {
        var key_buf: [32]u8 = undefined;
        _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i}), testMeta(200), filler);
    }
    return mid.result;
}

test "a read during the write over it fails: the write limit comes first" {
    const got = (try readDuringWrite(false)) orelse return error.NeverOverlapped;
    try testing.expectError(error.Overwritten, got);
    // Negative control: with the limit moved after the write, the read
    // during it passes, with the writer's bytes.
    const control = (try readDuringWrite(true)) orelse return error.NeverOverlapped;
    _ = try control;
}

test "an index entry is only a hint: the record must agree" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        t.store.hooks.skip_header_check = control;
        _ = try t.store.put("GET http://h/a", testMeta(200), "body a");
        _ = try t.store.put("GET http://h/b", testMeta(404), "body b");
        const ha = keyHash("GET http://h/a");
        const a = t.store.lookup("GET http://h/a").?;
        const b = t.store.lookup("GET http://h/b").?;
        const Plant = struct { e: Placed, stays: bool };
        const planted = [_]Plant{
            // Another key's record, whole (as when two keys share a tag):
            // a miss, and the entry stays.
            .{ .e = b, .stays = true },
            // The right record, but not the seq the entry expects (as a
            // record of an earlier lap would be).
            .{ .e = .{ .off = a.off, .len = a.len, .pos = a.pos, .seq = a.seq +% 7 }, .stays = false },
            // The right record and seq, the wrong length.
            .{ .e = .{ .off = a.off, .len = a.len + block, .pos = a.pos, .seq = a.seq }, .stays = false },
        };
        var served: usize = 0;
        for (planted) |p| {
            _ = try t.store.table.put(ha, p.e.off, p.e.len, p.e.pos, p.e.seq, t.store.headPos(), t.store.pos_limit.load(.acquire));
            if (try t.store.get(arena, "GET http://h/a")) |_| served += 1;
            if (!control) try testing.expectEqual(p.stays, t.store.lookup("GET http://h/a") != null);
        }
        // Without the checks, each is served as /h/a.
        try testing.expectEqual(if (control) planted.len else 0, served);
    }
}

test "a record of another key at a key's entry leaves the entry" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        t.store.hooks.drop_other_key = control;
        _ = try t.store.put("GET http://h/a", testMeta(200), "body a");
        _ = try t.store.put("GET http://h/b", testMeta(404), "body b");
        const b = t.store.lookup("GET http://h/b").?;
        // /h/a's slot names /h/b's record, as a tag the two share would.
        _ = try t.store.table.put(keyHash("GET http://h/a"), b.off, b.len, b.pos, b.seq, t.store.headPos(), t.store.pos_limit.load(.acquire));
        try testing.expectEqual(null, try t.store.get(arena, "GET http://h/a"));
        try testing.expectEqual(0, t.store.corrupt.load(.monotonic));
        // Negative control: dropped as damaged, the entry is gone.
        try testing.expectEqual(!control, t.store.lookup("GET http://h/a") != null);
    }
}

test "damaged records are dropped, never served" {
    const io = testing.io;
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        const gpa = testing.allocator;
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        t.store.hooks.skip_header_check = control;
        _ = try t.store.put("GET http://d/meta", testMeta(200), "body one");
        _ = try t.store.put("GET http://d/body", testMeta(200), "body two");
        const fm = (try t.store.get(arena, "GET http://d/meta")).?;
        const fb = (try t.store.get(arena, "GET http://d/body")).?;
        // A byte of the first's metadata (its proxy, "p"), and of the
        // second's body.
        try t.store.file.writePositionalAll(io, "q", fm.body_off - fm.meta.encodedLen() + 1 + 2 + 2 + 1 + 8 + 8 + 4);
        try t.store.file.writePositionalAll(io, "X", fb.body_off);
        const m = try t.store.get(arena, "GET http://d/meta");
        const b = (try t.store.get(arena, "GET http://d/body")).?;
        var r = t.store.bodyReader(b);
        const got = readAll(gpa, &r);
        if (!control) {
            try testing.expectEqual(null, m);
            try testing.expectError(error.BodyCorrupt, got);
            try testing.expectEqual(2, t.store.corrupt.load(.monotonic));
            try testing.expectEqual(null, try t.store.get(arena, "GET http://d/body"));
        } else {
            // Without the checks, the damage is served.
            try testing.expectEqualStrings("q", m.?.meta.proxy);
            const bytes = try got;
            defer gpa.free(bytes);
            try testing.expectEqualStrings("Xody two", bytes);
        }
    }
}

test "verify_bodies off: a damaged body is served, its header still checked" {
    const io = testing.io;
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    t.store.verify_bodies = false;
    _ = try t.store.put("GET http://d/meta", testMeta(200), "body one");
    _ = try t.store.put("GET http://d/body", testMeta(200), "body two");
    const fm = (try t.store.get(arena, "GET http://d/meta")).?;
    const fb = (try t.store.get(arena, "GET http://d/body")).?;
    try t.store.file.writePositionalAll(io, "q", fm.body_off - fm.meta.encodedLen() + 1 + 2 + 2 + 1 + 8 + 8 + 4);
    try t.store.file.writePositionalAll(io, "X", fb.body_off);
    // The metadata is still checked: that record is dropped.
    try testing.expectEqual(null, try t.store.get(arena, "GET http://d/meta"));
    // The body is not.
    var r = t.store.bodyReader((try t.store.get(arena, "GET http://d/body")).?);
    const bytes = try readAll(gpa, &r);
    defer gpa.free(bytes);
    try testing.expectEqualStrings("Xody two", bytes);
    try testing.expectEqual(1, t.store.corrupt.load(.monotonic));
}

test "a clean restart keeps every object" {
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    _ = try t.store.put("GET http://r/1", testMeta(200), "one");
    _ = try t.store.put("GET http://r/2", testMeta(200), "two");
    try t.store.checkpoint();
    _ = try t.store.put("GET http://r/3", testMeta(200), "three");
    // Closed without a checkpoint: /r/3 is replayed.
    t.store.close();
    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
    try testing.expectEqual(1, t.store.recovery.replayed);
    try testing.expectEqual(3, t.store.count());
    const f = (try t.store.get(arena_state.allocator(), "GET http://r/3")).?;
    var r = t.store.bodyReader(f);
    const b = try readAll(testing.allocator, &r);
    defer testing.allocator.free(b);
    try testing.expectEqualStrings("three", b);
}

/// A run of stores, checkpoints, clean restarts and crashes on a store
/// that crashes, and of the same stores on a twin that never does.
const CrashRun = struct {
    seed: u64,
    steps: usize = 1200,
    /// Where crashes are armed, at random.
    points: []const Crash = &.{ .record_header, .record_body, .checkpoint_copied, .checkpoint_half },
    /// Per hundred steps: crashes between operations.
    crash_pct: u32 = 4,
    /// Per hundred stores: updates and tombstones instead.
    update_pct: u32 = 12,
    tombstone_pct: u32 = 8,
    /// Periodic checkpoints and clean restarts.
    checkpoints: bool = true,
    /// For the crashing store (the negative controls).
    hooks: Hooks = .{},
    /// Checkpoints copy a bucket per hold of `lock`, and operations run
    /// between the holds: entries may be lost (`agree`'s `lost`).
    racing: bool = false,
    /// Per hundred stores: objects in fragments instead (docs/index-size.md,
    /// step 7A), a fragment an operation, others between them.
    stream_pct: u32 = 0,
    /// Per hundred stores: heads instead (docs/slicing.md), each with a
    /// shape of its own.
    head_pct: u32 = 0,
    /// Opens crash too, at random, in their mark or their checkpoint.
    open_crashes: bool = false,
};

const keys_in_run = 60;

const Outcome = struct {
    /// The two agreed after every restart.
    agreed: bool = true,
    /// The longest replay, in bytes of log.
    longest_replay: u64 = 0,
    /// Opens that wrote a mark, and opens that crashed.
    marks: u64 = 0,
    open_crashes: u64 = 0,
    forced_checkpoints: u64 = 0,
    /// Operations, and updates among them, made while a checkpoint copied
    /// the table.
    race_ops: u64 = 0,
    race_updates: u64 = 0,
    /// Entries the twin had and the store, reopened, did not (racing runs
    /// only: in others, a disagreement).
    lost: u64 = 0,
    /// Objects in fragments written whole on both, and streams given up
    /// (a crash between their fragments, or too long for the log).
    streams_done: usize = 0,
    streams_lost: usize = 0,
    /// Heads written on both.
    heads: usize = 0,
};

/// The state of a crash run, and one random operation on both stores.
const RunState = struct {
    run: *const CrashRun,
    s: *Store,
    t: *Store,
    rand: std.Random,
    latest: [keys_in_run]?[]u8 = @splat(null),
    /// Each key's newest status code: an update changes it, not the body.
    codes: [keys_in_run]u16 = @splat(200),
    /// Whether each key's newest record is a head (`latest` its shape,
    /// encoded).
    is_head: [keys_in_run]bool = @splat(false),
    heads: usize = 0,
    updates: usize = 0,
    tombstones: usize = 0,
    /// Within a checkpoint's copy (`between`).
    racing_now: bool = false,
    race_ops: usize = 0,
    race_updates: usize = 0,
    /// An operation in a checkpoint's copy that failed.
    race_err: ?anyerror = null,
    /// An object being written in fragments, on both stores.
    stream: ?Streaming = null,
    /// Manifests written on both, and streams given up (a crash, or too
    /// long for the log).
    streams_done: usize = 0,
    streams_lost: usize = 0,

    const Streaming = struct {
        k: usize,
        body: []u8,
        at: usize = 0,
        piece: usize,
        s: Stream = .{},
        t: Stream = .{},
    };

    fn deinit(rs: *RunState) void {
        for (rs.latest) |l| if (l) |b| testing.allocator.free(b);
        rs.dropStream();
    }

    /// The stream in progress given up: never finished, on either store.
    fn dropStream(rs: *RunState) void {
        const x = &(rs.stream orelse return);
        testing.allocator.free(x.body);
        x.s.deinit(testing.allocator);
        x.t.deinit(testing.allocator);
        rs.stream = null;
        rs.streams_lost += 1;
    }

    /// The stream's next fragment, or its manifest once all are written, on
    /// both: whether the crashing store crashed.
    fn streamStep(rs: *RunState) !bool {
        const gpa = testing.allocator;
        const x = &rs.stream.?;
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "GET http://c/{d}", .{x.k});
        if (x.at < x.body.len) {
            const piece = x.body[x.at..][0..@min(x.piece, x.body.len - x.at)];
            rs.s.putFragment(&x.s, piece) catch |err| switch (err) {
                error.Crashed => return true,
                error.TooLarge => {
                    rs.dropStream();
                    return false;
                },
                else => return err,
            };
            try rs.t.putFragment(&x.t, piece);
            x.at += piece.len;
            return false;
        }
        if (rs.s.putManifest(key, testMeta(200), &x.s, null)) |_| {
            _ = try rs.t.putManifest(key, testMeta(200), &x.t, null);
        } else |err| switch (err) {
            error.Crashed => return true,
            error.TooLarge => {
                rs.dropStream();
                return false;
            },
            else => return err,
        }
        if (rs.latest[x.k]) |old| gpa.free(old);
        rs.latest[x.k] = x.body;
        rs.codes[x.k] = 200;
        rs.is_head[x.k] = false;
        x.body = &.{};
        x.s.deinit(gpa);
        x.t.deinit(gpa);
        rs.stream = null;
        rs.streams_done += 1;
        return false;
    }

    /// A store, an update or a tombstone of a random key, on both: whether
    /// the crashing store crashed.
    fn op(rs: *RunState) !bool {
        const gpa = testing.allocator;
        const s = rs.s;
        const t = rs.t;
        const rand = rs.rand;
        const run = rs.run;
        if (rs.stream != null and rand.boolean()) return rs.streamStep();
        const k = rand.uintLessThan(usize, keys_in_run);
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "GET http://c/{d}", .{k});
        if (rs.stream == null and rand.uintLessThan(u32, 100) < run.stream_pct) {
            const b = try gpa.alloc(u8, 1024 + rand.uintLessThan(usize, 160 * 1024));
            rand.bytes(b);
            rs.stream = .{ .k = k, .body = b, .piece = 4096 + rand.uintLessThan(usize, 48 * 1024) };
            return rs.streamStep();
        }
        if (rand.uintLessThan(u32, 100) < run.head_pct) {
            const info: SliceInfo = .{ .length = rand.int(u64) % (max_length + 1), .block_bytes = 1 + rand.int(u32) / 2, .id = rand.int(u64) };
            const b = try gpa.alloc(u8, SliceInfo.len_bytes);
            info.encode(b[0..SliceInfo.len_bytes]);
            if (s.putHead(key, testMeta(200), info, null)) |_| {
                _ = try t.putHead(key, testMeta(200), info, null);
                if (rs.latest[k]) |old| gpa.free(old);
                rs.latest[k] = b;
                rs.codes[k] = 200;
                rs.is_head[k] = true;
                rs.heads += 1;
            } else |err| {
                gpa.free(b);
                if (err != error.Crashed) return err;
                return true;
            }
            return false;
        }
        const o = rand.uintLessThan(u32, 100);
        const update_pct = if (rs.racing_now) 50 else run.update_pct;
        if (update_pct + run.tombstone_pct <= o or rs.latest[k] == null) {
            const b = try gpa.alloc(u8, 64 + rand.uintLessThan(usize, 64 * 1024));
            rand.bytes(b);
            if (s.put(key, testMeta(200), b)) |_| {
                _ = try t.put(key, testMeta(200), b);
                if (rs.latest[k]) |old| gpa.free(old);
                rs.latest[k] = b;
                rs.codes[k] = 200;
                rs.is_head[k] = false;
            } else |err| {
                gpa.free(b);
                if (err != error.Crashed) return err;
                return true;
            }
        } else if (o < update_pct) {
            // New metadata for the body the key has, on both, if both
            // still have it.
            const code: u16 = 201 + rand.uintLessThan(u16, 50);
            const se = s.lookup(key);
            const te = t.lookup(key);
            const sref = if (se) |e| try s.refOf(key, e) else null;
            const tref = if (te) |e| try t.refOf(key, e) else null;
            if (sref != null and tref != null) {
                if (s.putUpdate(key, testMeta(code), sref.?, null)) |_| {
                    _ = try t.putUpdate(key, testMeta(code), tref.?, null);
                    rs.codes[k] = code;
                    rs.updates += 1;
                    if (rs.racing_now) rs.race_updates += 1;
                } else |err| {
                    if (err != error.Crashed) return err;
                    return true;
                }
            }
        } else {
            if (s.putTombstone(key)) |_| {
                _ = try t.putTombstone(key);
                if (rs.latest[k]) |old| gpa.free(old);
                rs.latest[k] = null;
                rs.is_head[k] = false;
                rs.tombstones += 1;
            } else |err| {
                if (err != error.Crashed) return err;
                return true;
            }
        }
        return false;
    }

    /// Between a checkpoint's holds of `lock`: an operation now and then,
    /// with no crash armed, and only with room for it without a forced
    /// checkpoint (which would wait for this one).
    fn between(ctx: *anyopaque) void {
        const rs: *RunState = @ptrCast(@alignCast(ctx));
        if (rs.race_err != null or rs.rand.uintLessThan(u32, 3) != 0) return;
        const s = rs.s;
        if (s.ckpt_pos + s.sb.logLen() < s.pos + 512 * 1024) return;
        const armed = s.hooks.crash;
        s.hooks.crash = null;
        defer s.hooks.crash = armed;
        rs.race_ops += 1;
        rs.racing_now = true;
        defer rs.racing_now = false;
        _ = rs.op() catch |err| {
            rs.race_err = err;
        };
    }
};

/// Runs `run`, until the first time the two disagree.
fn crashRun(run: CrashRun) !Outcome {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    _ = try formatStore(io, tmp.dir, "s", 2 << 20, .{ .avg_object_bytes = 4096 });
    _ = try formatStore(io, tmp.dir, "t", 2 << 20, .{ .avg_object_bytes = 4096 });
    var s_slot: ?Store = null;
    defer if (s_slot) |*s| s.close();
    var t = try Store.open(gpa, io, tmp.dir, "t", .{});
    defer t.close();
    var prng: std.Random.DefaultPrng = .init(run.seed);
    var rs: RunState = .{ .run = &run, .s = undefined, .t = &t, .rand = prng.random() };
    defer rs.deinit();
    var hooks = run.hooks;
    if (run.racing) hooks.ckpt_hold_buckets = 1;
    s_slot = try Store.open(gpa, io, tmp.dir, "s", .{ .hooks = hooks });
    rs.s = &s_slot.?;
    // Not during recovery's checkpoint, in `open`.
    if (run.racing) rs.s.hooks.between_chunks = .{ .ctx = &rs, .f = RunState.between };
    const rand = rs.rand;
    var open_prng: std.Random.DefaultPrng = .init(run.seed +% 1000);
    const open_rand = open_prng.random();
    // Entries the crashing store dropped at recovery (a torn record may
    // have reached them), or lost, that the twin still has.
    var dropped: std.AutoHashMapUnmanaged(KeyHash, u64) = .empty;
    defer dropped.deinit(gpa);
    var crashes: usize = 0;
    var out: Outcome = .{};

    for (0..run.steps) |_| {
        const s = &s_slot.?;
        if (run.points.len > 0 and s.hooks.crash == null and rand.uintLessThan(u32, 15) == 0) {
            s.hooks.crash = run.points[rand.uintLessThan(usize, run.points.len)];
            s.hooks.crash_skip = rand.uintLessThan(u32, 3);
        }
        const r = rand.uintLessThan(u32, 100);
        var crashed = false;
        var clean = false;
        if (r < run.crash_pct) {
            crashed = true;
        } else if (r < 90 or !run.checkpoints) {
            crashed = try rs.op();
        } else {
            const before = rs.race_ops;
            s.checkpoint() catch |err| {
                if (err != error.Crashed) return err;
                crashed = true;
            };
            if (rs.race_err) |err| return err;
            // What changed during the copy is replayed over it: crash
            // now, before another checkpoint covers it.
            if (before < rs.race_ops) crashed = true;
            clean = !crashed and 96 <= r;
        }
        if (!crashed and !clean) continue;
        if (crashed) crashes += 1;
        // A stream does not outlive a crash; a clean restart keeps it (what
        // it lists is on disk, and positions go on).
        if (crashed) rs.dropStream();
        out.forced_checkpoints += s.forced_checkpoints.load(.monotonic);
        s.close();
        s_slot = null;
        var reopen = hooks;
        reopen.crash = null;
        // Each open that does not crash is compared, then ends as at a
        // crash before anything is written, or goes on.
        while (true) {
            const again = run.open_crashes and open_rand.boolean();
            const at = [_]Crash{ .mark_torn, .checkpoint_copied, .checkpoint_half };
            reopen.crash = if (again) at[open_rand.uintLessThan(usize, at.len)] else null;
            s_slot = Store.open(gpa, io, tmp.dir, "s", .{ .hooks = reopen }) catch |err| {
                if (!again or err != error.Crashed) return err;
                out.open_crashes += 1;
                continue;
            };
            const o = &s_slot.?;
            o.hooks.crash = null;
            out.marks += @intFromBool(o.recovery.marked);
            if (run.racing) rs.s.hooks.between_chunks = .{ .ctx = &rs, .f = RunState.between };
            out.longest_replay = @max(out.longest_replay, o.recovery.replayed_bytes);
            // A write that crashed after wrapping left its pad, which replay
            // keeps: the twin, which never made the write, pads too.
            if (crashed and o.head == o.sb.log_start and t.head != o.head and t.head != t.sb.log_end and
                o.recovery.dropped_from == o.sb.log_start) try t.wrap();
            if (!try agree(o, &t, &rs.latest, &rs.codes, &rs.is_head, &dropped, clean, if (run.racing) &out.lost else null)) {
                out.agreed = false;
                break;
            }
            if (!again) break;
            o.close();
            s_slot = null;
        }
        if (!out.agreed) break;
    }
    out.race_ops = rs.race_ops;
    out.race_updates = rs.race_updates;
    out.streams_done = rs.streams_done;
    out.streams_lost = rs.streams_lost;
    out.heads = rs.heads;
    if (!out.agreed) return out;
    try testing.expect(10 <= crashes);
    if (0 < run.update_pct) try testing.expect(20 <= rs.updates);
    if (0 < run.tombstone_pct) try testing.expect(20 <= rs.tombstones);
    return out;
}

/// Whether the store just recovered holds what its twin holds: the same
/// head, the same entry for each key (less those it dropped where replay
/// stopped, never on a clean restart, and with `lost` those a checkpoint
/// raced, counted there), and every hit read back whole as the key's
/// newest body, a miss only where the twin misses too.
fn agree(s: *Store, t: *Store, latest: *const [keys_in_run]?[]u8, codes: *const [keys_in_run]u16, is_head: *const [keys_in_run]bool, dropped: *std.AutoHashMapUnmanaged(KeyHash, u64), clean: bool, lost: ?*u64) !bool {
    const gpa = testing.allocator;
    // The end of the log is its start (recovery says the start).
    const t_head = if (t.head == t.sb.log_end) t.sb.log_start else t.head;
    if (s.head != t_head) return false;
    const from = s.recovery.dropped_from;
    const to = s.recovery.dropped_to;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    for (0..keys_in_run) |k| {
        _ = arena_state.reset(.retain_capacity);
        const arena = arena_state.allocator();
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "GET http://c/{d}", .{k});
        const hash = keyHash(key);
        const te = t.lookup(key);
        const se = s.lookup(key);
        if (te) |x| if (from < to) {
            // Its record, or its body's, where a torn record may have
            // reached.
            const body = try t.refOf(key, x);
            var in_range = from <= x.off and x.off < to or if (body) |b| from <= b.off and b.off < to else false;
            // An object in fragments: any of them.
            if (try t.get(arena, key)) |tf| for (tf.frags) |f| {
                if (from <= f.off and f.off < to) in_range = true;
            };
            if (in_range) {
                // A clean restart may stop at what an earlier crash tore,
                // but drops nothing new.
                if (clean and dropped.get(hash) != x.off) return false;
                try dropped.put(gpa, hash, x.off);
            }
        };
        if (te) |x| {
            if (se) |y| {
                // Not the seq: the crashing store's skip those replay may
                // not have reached.
                if (y.off != x.off or y.len != x.len or y.pos != x.pos) return false;
            } else if (dropped.get(hash) != x.off and try t.get(arena, key) != null) {
                // (An update whose body is gone is a miss on both: replay
                // does not file it.)
                const l = lost orelse return false;
                l.* += 1;
                try dropped.put(gpa, hash, x.off);
            }
        } else if (se != null) return false;
        const sf = try s.get(arena, key) orelse {
            // A miss where the twin hits: only an entry dropped (or its
            // body) or lost.
            if (se != null and dropped.get(hash) != se.?.off and try t.get(arena, key) != null) return false;
            continue;
        };
        if (try t.get(arena, key) == null) return false;
        // A head is a head on both, its shape (its body) the newest.
        if ((sf.head != null) != is_head[k]) return false;
        var r = s.bodyReader(sf);
        const b = readAll(gpa, &r) catch return false;
        defer gpa.free(b);
        const want = latest[k] orelse return false;
        if (!std.mem.eql(u8, want, b)) return false;
        if (sf.meta.code != codes[k]) return false;
    }
    return true;
}

test "crash runs with objects in fragments: every hit whole, a stream cut short a miss" {
    var done: usize = 0;
    var lost: usize = 0;
    for ([_]u64{ 31, 32, 33, 34 }) |seed| {
        const o = try crashRun(.{ .seed = seed, .stream_pct = 20 });
        try testing.expect(o.agreed);
        done += o.streams_done;
        lost += o.streams_lost;
    }
    try testing.expect(40 <= done and 10 <= lost);
    // Racing checkpoints too: a manifest is filed by its first fragment's
    // position, not through the key's entry, so none is lost to a race.
    for ([_]u64{ 21, 22, 23, 24 }) |seed| {
        const o = try crashRun(.{ .seed = seed, .racing = true, .stream_pct = 20 });
        try testing.expect(o.agreed);
        try testing.expect(o.lost <= o.race_updates);
    }
    // Negative control: replay passes over manifests, and an object the
    // twin has, written since the last checkpoint, is a miss.
    var failed = false;
    for ([_]u64{ 31, 32, 33, 34 }) |seed| {
        const c = try crashRun(.{ .seed = seed, .stream_pct = 20, .hooks = .{ .replay_skip_manifests = true } });
        if (!c.agreed) failed = true;
    }
    try testing.expect(failed);
}

test "crash runs with heads: every hit a head where the twin has one, its shape the newest" {
    var heads: usize = 0;
    for ([_]u64{ 41, 42, 43, 44 }) |seed| {
        const o = try crashRun(.{ .seed = seed, .head_pct = 20, .stream_pct = 10 });
        try testing.expect(o.agreed);
        heads += o.heads;
    }
    try testing.expect(200 <= heads);
    for ([_]u64{ 45, 46 }) |seed| {
        const o = try crashRun(.{ .seed = seed, .racing = true, .head_pct = 20 });
        try testing.expect(o.agreed);
        try testing.expect(o.lost <= o.race_updates);
    }
    // Negative control: replay passes over heads, and a head the twin has,
    // written since the last checkpoint, is a miss.
    var failed = false;
    for ([_]u64{ 41, 42, 43, 44 }) |seed| {
        const c = try crashRun(.{ .seed = seed, .head_pct = 20, .stream_pct = 10, .hooks = .{ .replay_skip_heads = true } });
        if (!c.agreed) failed = true;
    }
    try testing.expect(failed);
}

test "operations racing a checkpoint's copy: no hit is stale, and only updates are lost" {
    var ops: u64 = 0;
    var lost: u64 = 0;
    var updates: u64 = 0;
    for ([_]u64{ 21, 22, 23, 24 }) |seed| {
        const o = try crashRun(.{ .seed = seed, .racing = true });
        try testing.expect(o.agreed);
        ops += o.race_ops;
        lost += o.lost;
        updates += o.race_updates;
    }
    try testing.expect(100 <= ops and 20 <= updates);
    // An entry is lost only to an update a copy raced, whose earlier entry
    // a part copied late no longer had.
    try testing.expect(lost <= updates);
    // Negative control: the header takes the head as it is when the copy
    // ends, and a write after a part was copied is not replayed over it:
    // the part's entry, older, is served.
    var failed = false;
    for ([_]u64{ 21, 22, 23, 24 }) |seed| {
        if (!(try crashRun(.{ .seed = seed, .racing = true, .hooks = .{ .ckpt_head_at_end = true } })).agreed) failed = true;
    }
    try testing.expect(failed);
}

test "crashes anywhere recover to what the twin holds" {
    for ([_]u64{ 1, 2, 3, 4 }) |seed| {
        try testing.expect((try crashRun(.{ .seed = seed })).agreed);
    }
}

test "crashes as a store opens, and after opens that wrote a mark, recover to what the twin holds" {
    var marks: u64 = 0;
    var crashes: u64 = 0;
    for ([_]u64{ 41, 42, 43, 44 }) |seed| {
        const o = try crashRun(.{ .seed = seed, .open_crashes = true, .stream_pct = 10 });
        try testing.expect(o.agreed);
        marks += o.marks;
        crashes += o.open_crashes;
    }
    try testing.expect(20 <= marks and 20 <= crashes);
    // Negative control: the mark not read, what was written since is lost.
    try testing.expect(!(try crashRun(.{ .seed = 41, .open_crashes = true, .hooks = .{ .ignore_mark = true } })).agreed);
}

test "an open after a clean stop writes a mark, not a checkpoint: what is written after it survives a crash" {
    // Negative control (`ignore_mark`): the replay after the crash stops
    // at the first record past the seqs' gap: the object stored is gone,
    // and the one invalidated is back.
    for ([_]bool{ false, true }) |control| {
        const hooks: Hooks = .{ .ignore_mark = control };
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        _ = try t.store.put("GET http://m/kept", testMeta(200), "kept");
        _ = try t.store.put("GET http://m/dropped", testMeta(200), "dropped");
        try t.store.checkpoint();
        const gen = t.store.ckpt_gen;
        // Several opens, each with nothing to replay: one checkpoint.
        for (0..3) |_| {
            t.store.close();
            t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
            try testing.expect(t.store.recovery.marked);
            try testing.expectEqual(gen, t.store.ckpt_gen);
            // Nothing changed since: none to write either.
            try t.store.checkpoint();
            try testing.expectEqual(1, t.store.ckpt_skipped.load(.monotonic));
            try testing.expectEqual(0, t.store.ckpt_blocks_written.load(.monotonic));
        }
        _ = try t.store.put("GET http://m/new", testMeta(200), "new");
        _ = t.store.take("GET http://m/dropped");
        _ = try t.store.putTombstone("GET http://m/dropped");
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
        try testing.expectEqual(@as(u64, if (control) 0 else 2), t.store.recovery.replayed);
        try testing.expectEqual(control, t.store.recovery.marked);
        try testing.expect(t.store.lookup("GET http://m/kept") != null);
        try testing.expectEqual(!control, t.store.lookup("GET http://m/new") != null);
        try testing.expectEqual(control, t.store.lookup("GET http://m/dropped") != null);
    }
}

test "records a torn write reached stay dead after an open that wrote a mark, and another crash" {
    // A write torn over several one-block records a lap old; then a
    // one-block record in its place, and a crash. Negative control
    // (`mark_no_limit`): the records past it, dropped, come back.
    for ([_]bool{ false, true }) |control| {
        const hooks: Hooks = .{ .mark_no_limit = control };
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
        const lap = t.store.sb.logLen();
        var kb: [32]u8 = undefined;
        var i: usize = 0;
        // A lap and some, each key once.
        while (t.store.pos < lap + 8 * block) : (i += 1) _ = try t.store.put(try std.fmt.bufPrint(&kb, "GET http://l/{d}", .{i}), testMeta(200), "x");
        try t.store.checkpoint();
        // The key whose record is three blocks past the head.
        const at = t.store.headPos() - lap + 2 * block;
        const key = for (0..i) |k| {
            const name = try std.fmt.bufPrint(&kb, "GET http://l/{d}", .{k});
            if (t.store.entryPos(name) == at) break name;
        } else return error.TestUnexpectedResult;
        var body: [8 * block]u8 = @splat('t');
        t.store.hooks.crash = .record_body;
        try testing.expectError(error.Crashed, t.store.put("GET http://torn", testMeta(200), &body));
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
        try testing.expect(t.store.recovery.marked);
        try testing.expect(t.store.lookup(key) == null);
        _ = try t.store.put("GET http://short", testMeta(200), "short");
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
        try testing.expectEqual(1, t.store.recovery.replayed);
        try testing.expectEqual(control, t.store.lookup(key) != null);
    }
}

test "the checkpoint a mark amends damaged: the open falls back, and no seq is used again" {
    // Negative control (`ignore_mark`): the gap from the older checkpoint
    // ends on the seq /f/3 was written with.
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        _ = try t.store.put("GET http://f/1", testMeta(200), "one");
        try t.store.checkpoint();
        _ = try t.store.put("GET http://f/2", testMeta(200), "two");
        try t.store.checkpoint();
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
        try testing.expect(t.store.recovery.marked);
        const gen = t.store.ckpt_gen;
        _ = try t.store.put("GET http://f/3", testMeta(200), "three");
        const used = t.store.next_seq;
        const zero: [block]u8 = @splat(0);
        try t.store.file.writePositionalAll(testing.io, &zero, if (gen % 2 == 1) t.store.sb.checkpoint_a else t.store.sb.checkpoint_b);
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .ignore_mark = control } });
        try testing.expectEqual(gen - 1, t.store.recovery.gen);
        // /f/2 replayed from the older checkpoint; /f/3 is past a gap only
        // the newer one's mark explains.
        try testing.expect(t.store.lookup("GET http://f/2") != null);
        try testing.expect(t.store.lookup("GET http://f/3") == null);
        try testing.expectEqual(!control, used <= t.store.next_seq);
    }
}

test "the writer checkpoints before passing the last checkpoint's head" {
    // Nothing else checkpoints, and crashes are a lap or more apart:
    // replays run up to a lap, from checkpoints the writer forced.
    const lap = (try Superblock.layout(@splat(0), 2 << 20, 4096)).logLen();
    for ([_]u64{ 8, 9 }) |seed| {
        const out = try crashRun(.{ .seed = seed, .points = &.{}, .checkpoints = false, .crash_pct = 1, .steps = 2000 });
        try testing.expect(out.agreed);
        try testing.expect(10 <= out.forced_checkpoints);
        try testing.expect(lap / 2 < out.longest_replay);
    }
}

test "recovery negative controls: each check, removed, lets the crash show" {
    // Without tombstones on replay, invalidated keys come back.
    try testing.expect(!(try crashRun(.{ .seed = 9, .points = &.{}, .hooks = .{ .replay_skip_tombstones = true } })).agreed);
    // Without the check of a body's position at a read, an update that
    // outlives its body serves another record's bytes.
    try testing.expect(!(try crashRun(.{ .seed = 10, .hooks = .{ .skip_recheck = true } })).agreed);
    // Without the CRCs on replay, a torn record is taken.
    try testing.expect(!(try crashRun(.{ .seed = 5, .points = &.{.record_body}, .hooks = .{ .replay_skip_crc = true } })).agreed);
    // Without the seq check, replay goes on into the previous lap.
    try testing.expect(!(try crashRun(.{ .seed = 6, .points = &.{}, .hooks = .{ .replay_skip_seq = true } })).agreed);
    // Without the checkpoint before the head passes the last one's, replay
    // finds its start overwritten.
    try testing.expect(!(try crashRun(.{ .seed = 8, .points = &.{}, .checkpoints = false, .crash_pct = 1, .steps = 2000, .hooks = .{ .no_forced_checkpoint = true } })).agreed);
}

test "records a torn write reached stay dead after the next checkpoint and a clean restart" {
    // An object in fragments, a lap old, its first fragment just ahead
    // of the head; a write there torn by a crash; recovery drops the
    // object. Negative control (`forget_limit_ahead`): the open after
    // the next clean stop takes it for live, its first fragment written
    // over.
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        t.store.close();
        const hooks: Hooks = .{ .always_open_checkpoint = true, .forget_limit_ahead = control };
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
        const gpa = testing.allocator;
        const body = try gpa.alloc(u8, 3 * 8192);
        defer gpa.free(body);
        for (body, 0..) |*c, i| c.* = @truncate(i *% 7 + 1);
        _ = try putStreamed(&t.store, "GET http://big", body, 8192, null);
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const big = (try t.store.get(arena_state.allocator(), "GET http://big")).?;
        try testing.expectEqual(3, big.frags.len);
        const first = big.frags[0].pos;
        const lap = t.store.sb.logLen();
        var kb: [32]u8 = undefined;
        var i: usize = 0;
        while (t.store.headPos() + block < first + lap) : (i += 1) {
            _ = try t.store.put(try std.fmt.bufPrint(&kb, "GET http://fill/{d}", .{i % 50}), testMeta(200), "fill");
        }
        try testing.expect(t.store.lookup("GET http://big") != null);
        // Torn half way through its 16 KiB body: past the first fragment's
        // first block.
        t.store.hooks.crash = .record_body;
        try testing.expectError(error.Crashed, t.store.put("GET http://torn", testMeta(200), body[0 .. 16 * 1024]));
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
        try testing.expect(t.store.recovery.dropped_from < t.store.recovery.dropped_to);
        try testing.expect(try t.store.get(arena_state.allocator(), "GET http://big") == null);
        // A clean stop, after the open's checkpoint (nothing was
        // replayed: `always_open_checkpoint` has it write one).
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
        try testing.expectEqual(0, t.store.recovery.replayed_bytes);
        _ = arena_state.reset(.retain_capacity);
        const found = try t.store.get(arena_state.allocator(), "GET http://big");
        if (!control) {
            try testing.expect(found == null);
        } else {
            var r = t.store.bodyReader(found.?);
            try testing.expectError(error.BodyCorrupt, readAll(gpa, &r));
        }
    }
}

test "a checkpoint with only the write limit moved is written: the limit lasts" {
    // A write that raised the limit and failed moves nothing else.
    // Negative control (`ckpt_skip_ignores_limit`): the checkpoint is
    // skipped, and the open after takes the limit a lap behind the head.
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .ckpt_skip_ignores_limit = control } });
        _ = try t.store.put("GET http://k", testMeta(200), "body");
        try t.store.checkpoint();
        t.store.limit(t.store.head, t.store.head + 3 * block);
        const raised = t.store.pos_limit.load(.acquire);
        try t.store.checkpoint();
        try testing.expectEqual(cast(u64, @intFromBool(control)), t.store.ckpt_skipped.load(.monotonic));
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
        try testing.expectEqual(!control, t.store.pos_limit.load(.acquire) == raised);
    }
}

test "a successor that took the table writes both areas whole first" {
  if (builtin.os.tag != .linux) return error.SkipZigTest;
    // What the areas hold is the first burrow's last checkpoints, behind
    // the table it passed. Negative control: the successor's table taken
    // as written to both areas: they keep blocks the table has changed.
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(8 << 20, 4096);
        defer t.deinit();
        _ = try passFill(&t.store, "a", 300, 1);
        const tfd = try dupFd(t.store.table.fd.?);
        t.store.pass_table = true;
        try testing.expect(t.store.passTable());
        var next = try Store.openFile(gpa, testing.io, fileOf(try dupFd(t.store.file.handle)), .{ .table_fd = tfd });
        defer next.close();
        try testing.expect(next.recovery.passed);
        if (control) for (&next.table.dirty) |*d| d.unsetAll();
        try next.checkpoint();
        _ = try next.put("GET http://after", testMeta(200), "body");
        try next.checkpoint();
        const stale = try staleBlocks(&next, 0) + try staleBlocks(&next, 1);
        if (control) {
            try testing.expect(0 < stale);
        } else {
            try testing.expectEqual(0, stale);
            try testing.expect(2 * next.table.blockCount() <= next.ckpt_blocks_written.load(.monotonic));
        }
    }
}

test "a checkpoint written is counted with its time and its syncs' share; one skipped is not" {
    var t = try T.init(64 << 20, 4096);
    defer t.deinit();
    const before = t.store.ckpt_written.load(.monotonic);
    _ = try t.store.put("GET http://timed", testMeta(200), "body");
    try t.store.checkpoint();
    try testing.expectEqual(before + 1, t.store.ckpt_written.load(.monotonic));
    const last = t.store.ckpt_last_us.load(.monotonic);
    try testing.expect(0 < last);
    try testing.expect(t.store.ckpt_last_sync_us.load(.monotonic) <= last);
    try testing.expect(last <= t.store.ckpt_longest_us.load(.monotonic));
    // Nothing changed: skipped, neither counted nor timed.
    try t.store.checkpoint();
    try testing.expectEqual(before + 1, t.store.ckpt_written.load(.monotonic));
    try testing.expectEqual(last, t.store.ckpt_last_us.load(.monotonic));
}

test "a checkpoint writes at most 64 KiB in one call; an area written whole holds what memory does" {
    // Negative control: a run of blocks in one call however long
    // (`ckpt_long_writes`).
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(64 << 20, 4096);
        defer t.deinit();
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .always_open_checkpoint = true, .ckpt_long_writes = control } });
        try testing.expect(2 * Store.ckpt_run_blocks <= t.store.table.blockCount());
        var kb: [32]u8 = undefined;
        for (0..200) |i| _ = try t.store.put(try std.fmt.bufPrint(&kb, "GET http://w/{d}", .{i}), testMeta(200), "body");
        // The open's wrote one area whole; this one writes the other.
        try t.store.checkpoint();
        const longest = t.store.ckpt_longest_write.load(.monotonic);
        if (control) {
            try testing.expect(Store.ckpt_run_blocks < longest);
        } else try testing.expectEqual(Store.ckpt_run_blocks, longest);
        for (0..2) |area| try testing.expectEqual(0, try staleBlocks(&t.store, area));
    }
}

test "a checkpoint writes only the blocks changed since its area last had them; reopened from it, every entry as it was" {
    // Negative control: changes mark no block (`no_mark`): the
    // checkpoints write nothing, and the keys put and taken since the
    // open's are as the open's checkpoint had them.
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(64 << 20, 4096);
        defer t.deinit();
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .always_open_checkpoint = true, .table = .{ .no_mark = control } } });
        const blocks = t.store.table.blockCount();
        try testing.expect(32 <= blocks);
        var kb: [32]u8 = undefined;
        for (0..200) |i| _ = try t.store.put(try std.fmt.bufPrint(&kb, "GET http://d/{d}", .{i}), testMeta(200), "body");
        // After an open each area is written whole, once: the open's
        // checkpoint, then the next.
        const opened = t.store.ckpt_blocks_written.load(.monotonic);
        try testing.expectEqual(blocks, opened);
        try t.store.checkpoint();
        try testing.expectEqual(2 * blocks, t.store.ckpt_blocks_written.load(.monotonic));
        // Nothing changed: no checkpoint.
        try t.store.checkpoint();
        try testing.expectEqual(1, t.store.ckpt_skipped.load(.monotonic));
        // A key put: the first area has the 200 to write as well.
        _ = try t.store.put("GET http://d/200", testMeta(200), "body");
        try t.store.checkpoint();
        // Two keys put, two taken: only their blocks, in each area.
        var before = t.store.ckpt_blocks_written.load(.monotonic);
        for (201..203) |i| _ = try t.store.put(try std.fmt.bufPrint(&kb, "GET http://d/{d}", .{i}), testMeta(200), "body");
        for (0..2) |i| _ = t.store.take(try std.fmt.bufPrint(&kb, "GET http://d/{d}", .{i}));
        try t.store.checkpoint();
        const one = t.store.ckpt_blocks_written.load(.monotonic) - before;
        _ = try t.store.put("GET http://d/1000", testMeta(200), "body");
        before = t.store.ckpt_blocks_written.load(.monotonic);
        try t.store.checkpoint();
        const two = t.store.ckpt_blocks_written.load(.monotonic) - before;
        if (control) {
            try testing.expectEqual(0, one + two);
        } else {
            try testing.expect(1 <= one and one <= 5 and 1 <= two and two <= 5);
        }
        const gen = t.store.ckpt_gen;
        // Closed without a checkpoint: opened from the last, nothing to
        // replay since.
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
        try testing.expectEqual(gen, t.store.recovery.gen);
        var found: usize = 0;
        for (0..203) |i| {
            const there = t.store.lookup(try std.fmt.bufPrint(&kb, "GET http://d/{d}", .{i})) != null;
            if (i < 2) {
                if (!control) try testing.expect(!there);
            } else found += @intFromBool(there);
        }
        if (control) {
            try testing.expect(found < 201);
        } else try testing.expectEqual(201, found);
    }
}

/// Blocks of checkpoint area `area` (0: A) that differ from the table in
/// memory, among those the area does not have marked to be written: none,
/// if every change marks its block.
fn staleBlocks(s: *Store, area: usize) !usize {
    const at = if (area == 0) s.sb.checkpoint_a else s.sb.checkpoint_b;
    const bpb = table_mod.buckets_per_block;
    var b: [bpb]table_mod.Bucket align(block) = undefined;
    var stale: usize = 0;
    for (0..s.table.blockCount()) |i| {
        if (s.table.dirty[area].isSet(i)) continue;
        _ = try s.file.readPositionalAll(s.io, std.mem.asBytes(&b), format.Checkpoint.tableAt(at) + i * block);
        for (b[0..3]) |*x| x.spare = 0;
        if (!std.mem.eql(u8, std.mem.asBytes(&b), std.mem.sliceAsBytes(s.table.buckets[i * bpb ..][0..bpb]))) stale += 1;
    }
    return stale;
}

test "over laps of writes and checkpoints, an area's blocks not marked hold what memory does" {
    // Negative control: the sweep's clears mark no block
    // (`no_mark_sweep`): an area keeps entries memory has cleared.
    for ([_]bool{ false, true }) |control| {
        // A table of many blocks for its log, and keys never put again:
        // their entries die as the writer laps them, and the sweep clears
        // them a few buckets at a time, between checkpoints.
        var t = try T.init(32 << 20, 4096);
        defer t.deinit();
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .table = .{ .no_mark_sweep = control } } });
        try testing.expect(16 <= t.store.table.blockCount());
        const lap = t.store.sb.logLen();
        var kb: [32]u8 = undefined;
        var i: usize = 0;
        var stale: usize = 0;
        var checks: usize = 0;
        while (t.store.headPos() < 5 * lap) : (i += 1) {
            _ = try t.store.put(try std.fmt.bufPrint(&kb, "GET http://l/{d}", .{i}), testMeta(200), "body");
            if (i % 64 == 0) {
                try t.store.checkpoint();
                stale += try staleBlocks(&t.store, 0) + try staleBlocks(&t.store, 1);
                checks += 1;
            }
        }
        try testing.expect(20 <= checks);
        if (control) try testing.expect(0 < stale) else try testing.expectEqual(0, stale);
    }
}

test "a checkpoint that fails leaves its whole area to be written again" {
    // Negative control: the blocks it took and did not write stay
    // unmarked (`ckpt_no_remark`): the area keeps them as they were.
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(32 << 20, 4096);
        defer t.deinit();
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .ckpt_no_remark = control } });
        var kb: [32]u8 = undefined;
        try t.store.checkpoint();
        for (0..400) |i| _ = try t.store.put(try std.fmt.bufPrint(&kb, "GET http://f/{d}", .{i}), testMeta(200), "body");
        const area: usize = @intCast((t.store.ckpt_gen + 1) % 2 ^ 1);
        t.store.hooks.crash = .checkpoint_half;
        try testing.expectError(error.Crashed, t.store.checkpoint());
        const before = t.store.ckpt_blocks_written.load(.monotonic);
        try t.store.checkpoint();
        const again = t.store.ckpt_blocks_written.load(.monotonic) - before;
        const stale = try staleBlocks(&t.store, area);
        if (control) {
            try testing.expect(again < t.store.table.blockCount() and 0 < stale);
        } else {
            try testing.expectEqual(t.store.table.blockCount(), again);
            try testing.expectEqual(0, stale);
        }
    }
}

test "a checkpoint torn between two generations is refused" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        var kb: [32]u8 = undefined;
        for (0..40) |i| _ = try t.store.put(try std.fmt.bufPrint(&kb, "GET http://g/{d}", .{i}), testMeta(200), "body");
        // Generations 2 and 3: in B and A.
        try t.store.checkpoint();
        _ = try t.store.put("GET http://g/40", testMeta(200), "body");
        try t.store.checkpoint();
        try testing.expectEqual(3, t.store.ckpt_gen);
        for (40..80) |i| _ = try t.store.put(try std.fmt.bufPrint(&kb, "GET http://g/{d}", .{i}), testMeta(200), "body");
        // Generation 4 over B, half written: B's header still says 2.
        t.store.hooks.crash = .checkpoint_half;
        try testing.expectError(error.Crashed, t.store.checkpoint());
        // A gone: B, torn, is all there is.
        const zero: [block]u8 align(block) = @splat(0);
        try t.store.file.writePositionalAll(testing.io, &zero, t.store.sb.checkpoint_a);
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .skip_checkpoint_check = control } });
        // Refused, the store starts over. Negative control: unchecked, its
        // blocks of generation 4 are loaded under generation 2's head.
        try testing.expectEqual(@as(u64, if (control) 2 else 0), t.store.recovery.gen);
    }
}

/// A record written while a checkpoint copies the table, in the bucket
/// copied after it, then lost to a crash that keeps the checkpoint.
const AheadWrite = struct {
    store: *Store,
    key_buf: [32]u8 = undefined,
    key: []const u8 = "",
    done: bool = false,

    fn hook(ctx: *anyopaque) void {
        const a: *AheadWrite = @ptrCast(@alignCast(ctx));
        if (a.done) return;
        a.done = true;
        const s = a.store;
        // A key whose bucket the sweep does not reach as the head moves a
        // few records on.
        const near = s.table.sweptAt(s.headPos()) / 8;
        var i: usize = 0;
        while (true) : (i += 1) {
            a.key = std.fmt.bufPrint(&a.key_buf, "GET http://ahead/{d}", .{i}) catch unreachable;
            if (s.table.bucketOf(keyHash(a.key)) / 8 != near) break;
        }
        _ = s.put(a.key, testMeta(200), "ahead") catch unreachable;
    }
};

test "a checkpoint's table is swept at its head: entries copied after it go" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        var kb: [32]u8 = undefined;
        for (0..20) |i| _ = try t.store.put(try std.fmt.bufPrint(&kb, "GET http://f/{d}", .{i}), testMeta(200), "body");
        var a: AheadWrite = .{ .store = &t.store };
        t.store.hooks.ckpt_hold_buckets = 1;
        t.store.hooks.between_chunks = .{ .ctx = &a, .f = AheadWrite.hook };
        try t.store.checkpoint();
        t.store.hooks.between_chunks = null;
        const p = t.store.lookup(a.key).?;
        // A crash, and the record's first block lost: replay stops there.
        const zero: [block]u8 align(block) = @splat(0);
        try t.store.file.writePositionalAll(testing.io, &zero, p.off);
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .no_load_sweep = control } });
        try testing.expectEqual(.not_a_record, t.store.recovery.stop);
        try testing.expectEqual(p.off, t.store.recovery.dropped_from);
        // Every slot in use is live.
        const live = t.store.table.count(t.store.headPos(), t.store.pos_limit.load(.acquire));
        try testing.expectEqual(!control, live == t.store.table.used);
        // Another key's record where the lost one was: the key's entry,
        // copied after the head, passes for live in the negative control.
        _ = try t.store.put("GET http://f/other", testMeta(200), "other");
        try testing.expectEqual(control, t.store.lookup(a.key) != null);
    }
}

/// A write lost to a power cut, later ones kept; after recovery the lost
/// record's place is written again by a store of the same length, and the
/// store crashes again. Returns /g/K's body.
fn lostWriteThenRewrite(no_gap: bool) ![]u8 {
    const gpa = testing.allocator;
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    const hooks: Hooks = .{ .no_seq_gap = no_gap };
    t.store.close();
    t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
    const old: [100]u8 = @splat('o');
    const kept: [100]u8 = @splat('r');
    const newer: [3000]u8 = @splat('n');
    _ = try t.store.put("GET http://g/K", testMeta(200), &old);
    try t.store.checkpoint();
    // /g/X is lost; /g/K's second store, after it, is kept.
    t.store.hooks.crash = .lose_record;
    _ = try t.store.put("GET http://g/X", testMeta(200), &newer);
    _ = try t.store.put("GET http://g/K", testMeta(200), &kept);
    t.store.close();
    t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
    // Replay stopped at the lost record: /g/K is the checkpoint's.
    try testing.expectEqual(.not_a_record, t.store.recovery.stop);
    // /g/K stored again, its record as long as the lost one, where it was.
    _ = try t.store.put("GET http://g/K", testMeta(200), &newer);
    t.store.close();
    t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const f = (try t.store.get(arena_state.allocator(), "GET http://g/K")).?;
    var r = t.store.bodyReader(f);
    return readAll(gpa, &r);
}

test "seqs are not used again after a crash: a kept record never follows a rewritten one" {
    const b = try lostWriteThenRewrite(false);
    defer testing.allocator.free(b);
    try testing.expectEqual(3000, std.mem.count(u8, b, "n"));
    // Negative control: going on from the seq replay stopped at, the
    // record kept after the lost one passes for the next, and /g/K goes
    // back to the store before the newest.
    const control = try lostWriteThenRewrite(true);
    defer testing.allocator.free(control);
    try testing.expectEqual(100, std.mem.count(u8, control, "r"));
}

test "a store with neither checkpoint starts over under a new id" {
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    _ = try t.store.put("GET http://z/1", testMeta(200), "one");
    try t.store.checkpoint();
    // It ran in a set of two.
    try t.store.writeSetState(5, format.membersDigest(&.{ t.store.sb.store_id, @splat(9) }));
    const id = t.store.sb.store_id;
    const zero: [block]u8 = @splat(0);
    try t.store.file.writePositionalAll(testing.io, &zero, t.store.sb.checkpoint_a);
    try t.store.file.writePositionalAll(testing.io, &zero, t.store.sb.checkpoint_b);
    t.store.close();
    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
    try testing.expectEqual(.no_checkpoint, t.store.recovery.stop);
    try testing.expectEqual(0, t.store.count());
    try testing.expect(!std.mem.eql(u8, &id, &t.store.sb.store_id));
    // Its set's state is gone with the old id, on disk and here: a new
    // store (`disk_set` would refuse one that says it ran in a set whose
    // members it is not).
    try testing.expectEqual(0, t.store.set.gen);
    // And it opens again as itself, from the checkpoint it wrote.
    t.store.close();
    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
    try testing.expectEqual(1, t.store.recovery.gen);
    try testing.expectEqual(0, t.store.set.gen);
}

const CancelMidWrite = struct {
    store: *Store,
    flag: std.atomic.Value(bool) = .init(false),

    fn hook(ctx: *anyopaque) void {
        const c: *CancelMidWrite = @ptrCast(@alignCast(ctx));
        // A newer store or an invalidation arrives while the record is
        // being written: the flag, then the entry dropped.
        c.flag.store(true, .release);
        c.store.remove("GET http://x");
    }
};

test "a put cancelled during its write is never filed" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var c: CancelMidWrite = .{ .store = &t.store };
        t.store.hooks.after_write = .{ .ctx = &c, .f = CancelMidWrite.hook };
        // Negative control: without the flag, filing undoes the drop.
        const filed = try t.store.putUnless("GET http://x", testMeta(200), "superseded", if (control) null else &c.flag);
        try testing.expectEqual(control, filed != null);
        try testing.expectEqual(control, try t.store.get(arena_state.allocator(), "GET http://x") != null);
    }
}

test "a store is used by one process at a time, and must be whole" {
    const io = testing.io;
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    try testing.expectError(error.InUse, Store.open(testing.allocator, io, t.tmp.dir, "store", .{}));
    try testing.expectError(error.InUse, formatStore(io, t.tmp.dir, "store", 4 << 20, .{ .force = true }));
    t.store.close();
    {
        const f = try t.tmp.dir.openFile(io, "store", .{ .mode = .read_write });
        defer f.close(io);
        try f.setLength(io, 3 << 20);
    }
    try testing.expectError(error.Truncated, Store.open(testing.allocator, io, t.tmp.dir, "store", .{}));
    // Neither a file nor a block device (a character device): refused
    // before anything is written to it.
    try testing.expectError(error.NotAFile, formatStore(io, Io.Dir.cwd(), "/dev/null", 4 << 20, .{ .force = true }));
    try testing.expectError(error.NotAFile, Store.open(testing.allocator, io, Io.Dir.cwd(), "/dev/null", .{}));
    // Reopened for deinit.
    _ = try formatStore(io, t.tmp.dir, "store", 4 << 20, .{ .force = true, .avg_object_bytes = 4096 });
    t.store = try Store.open(testing.allocator, io, t.tmp.dir, "store", .{});
}

test "a store on a block device (BURROW_TEST_DEVICE, emptied; skipped without it)" {
  if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    const path = std.mem.span(std.c.getenv("BURROW_TEST_DEVICE") orelse return error.SkipZigTest);
    const dir = Io.Dir.cwd();
    // Zero the first MiB, so the format's emptiness check passes.
    {
        const f = try dir.openFile(io, path, .{ .mode = .read_write });
        defer f.close(io);
        const zeros = try testing.allocator.alloc(u8, probe_len);
        defer testing.allocator.free(zeros);
        @memset(zeros, 0);
        try f.writePositionalAll(io, zeros, 0);
    }
    const f0 = try dir.openFile(io, path, .{});
    const have = try storeLength(io, f0);
    f0.close(io);
    try testing.expect(64 << 20 <= have);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectError(error.SizeNeeded, formatStore(io, tmp.dir, "f", 0, .{}));
    try testing.expectError(error.DeviceTooSmall, formatStore(io, dir, path, have + 4096, .{}));
    // Claimed by something else (as a mount would: an exclusive open,
    // with no lock): refused, and not taken for burrow's.
    {
        const fd = try std.posix.openat(dir.handle, path, .{ .ACCMODE = .RDONLY, .EXCL = true, .CLOEXEC = true }, 0);
        defer _ = std.c.close(fd);
        try testing.expectError(error.DeviceBusy, formatStore(io, dir, path, 0, .{}));
        try testing.expectError(error.DeviceBusy, Store.open(testing.allocator, io, dir, path, .{}));
    }
    // The whole device when no size is given.
    const sb = try formatStore(io, dir, path, 0, .{ .avg_object_bytes = 1 << 20 });
    try testing.expectEqual(have, sb.size);
    try testing.expectError(error.AlreadyABurrowStore, formatStore(io, dir, path, 0, .{}));

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const body = "on a device";
    // A shared lock held without an exclusive open, as udev holds one
    // while it probes the device: waited for while brief; past the wait,
    // `InUse`.
    for ([_]u64{ 200, 3000 }) |hold_ms| {
        const f = try dir.openFile(io, path, .{});
        try testing.expect(try f.tryLock(io, .shared));
        const th = try std.Thread.spawn(.{}, struct {
            fn run(tio: Io, tf: Io.File, ms: u64) void {
                tio.sleep(.fromMilliseconds(@intCast(ms)), .awake) catch {};
                tf.close(tio);
            }
        }.run, .{ io, f, hold_ms });
        defer th.join();
        if (hold_ms < device_lock_tries * 20) {
            var s = try Store.open(testing.allocator, io, dir, path, .{});
            s.close();
        } else try testing.expectError(error.InUse, Store.open(testing.allocator, io, dir, path, .{}));
    }
    {
        var s = try Store.open(testing.allocator, io, dir, path, .{});
        defer s.close();
        // Held: by this open (its exclusive claim and its lock).
        try testing.expectError(error.InUse, Store.open(testing.allocator, io, dir, path, .{}));
        try testing.expectError(error.InUse, formatStore(io, dir, path, 0, .{ .force = true }));
        _ = try s.put("GET http://dev", testMeta(200), body);
        try s.checkpoint();
        _ = try s.put("GET http://dev/after", testMeta(200), body);
    }
    // Reopened: one from the checkpoint, one replayed.
    var s = try Store.open(testing.allocator, io, dir, path, .{});
    defer s.close();
    for ([_][]const u8{ "GET http://dev", "GET http://dev/after" }) |key| {
        const got = (try s.get(arena_state.allocator(), key)) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(cast(u64, body.len), got.body_len);
    }
}

/// A body that says which key and version it is: 16 bytes of (key,
/// version), then bytes from a generator seeded with them.
fn selfBody(buf: []u8, key: u64, version: u64) void {
    std.mem.writeInt(u64, buf[0..8], key, .little);
    std.mem.writeInt(u64, buf[8..16], version, .little);
    var g: std.Random.DefaultPrng = .init(key *% 0x9e3779b97f4a7c15 ^ version);
    g.random().bytes(buf[16..]);
}

fn selfBodyOk(b: []const u8, key: u64) bool {
    if (b.len < 16 or std.mem.readInt(u64, b[0..8], .little) != key) return false;
    const want = testing.allocator.alloc(u8, b.len) catch return false;
    defer testing.allocator.free(want);
    selfBody(want, key, std.mem.readInt(u64, b[8..16], .little));
    return std.mem.eql(u8, want, b);
}

const TwoThreads = struct {
    store: *Store,
    writes: usize,
    done: std.atomic.Value(bool) = .init(false),
    good: usize = 0,
    bad: usize = 0,
    cut: usize = 0,

    const keys = 20;

    fn write(tt: *TwoThreads) void {
        defer tt.done.store(true, .release);
        var prng: std.Random.DefaultPrng = .init(11);
        const rand = prng.random();
        var buf: [64 * 1024]u8 = undefined;
        for (0..tt.writes) |v| {
            const k = rand.uintLessThan(u64, keys);
            const b = buf[0 .. 16 + rand.uintLessThan(usize, buf.len - 16)];
            selfBody(b, k, v);
            var key_buf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&key_buf, "GET http://t/{d}", .{k}) catch unreachable;
            _ = tt.store.put(key, testMeta(200), b) catch @panic("put");
        }
    }

    fn read(tt: *TwoThreads) void {
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var k: u64 = 0;
        while (!tt.done.load(.acquire)) : (k = (k + 1) % keys) {
            _ = arena_state.reset(.retain_capacity);
            var key_buf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&key_buf, "GET http://t/{d}", .{k}) catch unreachable;
            const f = (tt.store.get(arena_state.allocator(), key) catch @panic("get")) orelse continue;
            var r = tt.store.bodyReader(f);
            const b = readAll(testing.allocator, &r) catch {
                tt.cut += 1;
                continue;
            };
            defer testing.allocator.free(b);
            if (selfBodyOk(b, k)) tt.good += 1 else tt.bad += 1;
        }
    }

    fn run(hooks: Hooks, writes: usize) !TwoThreads {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        t.store.hooks = hooks;
        var tt: TwoThreads = .{ .store = &t.store, .writes = writes };
        const w = try std.Thread.spawn(.{}, write, .{&tt});
        const r = try std.Thread.spawn(.{}, read, .{&tt});
        w.join();
        r.join();
        return tt;
    }
};

test "a reader and the writer on two threads: every whole read is a stored body" {
    const tt = try TwoThreads.run(.{}, 4000);
    try testing.expectEqual(0, tt.bad);
    try testing.expect(tt.good > 100);
    // Negative control: without the check after reading and the CRCs, the
    // writer's bytes are read as the object's.
    // A run's reads catch the writer's bytes only now and then (one run
    // in three or so has none): up to 20 runs.
    var bad: usize = 0;
    for (0..20) |_| {
        const c = try TwoThreads.run(.{ .skip_recheck = true, .skip_header_check = true }, 4000);
        bad += c.bad;
        if (bad > 0) break;
    }
    try testing.expect(bad > 0);
}

test "an update serves new metadata with the old body, and goes with that body" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        _ = try t.store.put("GET http://u", testMeta(200), "the body");
        const e = t.store.lookup("GET http://u").?;
        const ref = (try t.store.refOf("GET http://u", e)).?;
        const head = t.store.head;
        const upos = (try t.store.putUpdate("GET http://u", testMeta(299), ref, null)).?;
        // One block: the body is not written again.
        try testing.expectEqual(head + block, t.store.head);
        {
            const f = (try t.store.get(arena, "GET http://u")).?;
            try testing.expectEqual(299, f.meta.code);
            var r = t.store.bodyReader(f);
            const b = try readAll(testing.allocator, &r);
            defer testing.allocator.free(b);
            try testing.expectEqualStrings("the body", b);
            // An update of an update refers to the same body.
            const ref2 = (try t.store.refOf("GET http://u", t.store.lookup("GET http://u").?)).?;
            try testing.expectEqual(ref, ref2);
        }
        // Over the body's record, not the update's: records of a block.
        const filler: [100]u8 = @splat('f');
        var i: usize = 0;
        while (t.store.stillValid(ref.pos)) : (i += 1) {
            var key_buf: [32]u8 = undefined;
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i % 50}), testMeta(200), &filler);
            if (2000 < i) return error.NeverLapped;
        }
        // The update's own record, and its entry, are still there; the
        // body's record is not, and the read finds so.
        try testing.expect(t.store.stillValid(upos));
        try testing.expect(t.store.lookup("GET http://u") != null);
        // Negative control: without the check, the update is served.
        t.store.hooks.skip_recheck = control;
        try testing.expectEqual(control, try t.store.get(arena, "GET http://u") != null);
        try testing.expectEqual(control, try t.store.refOf("GET http://u", t.store.lookup("GET http://u").?) != null);
    }
}

test "an update's body is placed behind the update, not by the head" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        // The entry outlives its body: the read alone must find it gone.
        t.store.hooks.body_pos_from_head = control;
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        _ = try t.store.put("GET http://u", testMeta(200), "the body");
        const ref = (try t.store.refOf("GET http://u", t.store.lookup("GET http://u").?)).?;
        const upos = (try t.store.putUpdate("GET http://u", testMeta(299), ref, null)).?;
        const filler: [100]u8 = @splat('f');
        var i: usize = 0;
        while (t.store.stillValid(ref.pos)) : (i += 1) {
            var key_buf: [32]u8 = undefined;
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i % 50}), testMeta(200), &filler);
            if (2000 < i) return error.NeverLapped;
        }
        try testing.expect(t.store.stillValid(upos));
        try testing.expect(t.store.lookup("GET http://u") != null);
        // Negative control: placed by the head, the body's offset passes
        // for the record written over it, and is served.
        try testing.expectEqual(control, try t.store.get(arena, "GET http://u") != null);
    }
}

test "a tombstone keeps an invalidated key gone after a crash" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        _ = try t.store.put("GET http://gone", testMeta(200), "invalidated");
        _ = try t.store.put("GET http://kept", testMeta(200), "kept");
        try t.store.checkpoint();
        // The record of /gone is after no checkpoint here: put it again.
        _ = try t.store.put("GET http://gone", testMeta(200), "invalidated");
        _ = try t.store.putTombstone("GET http://gone");
        try testing.expectEqual(null, try t.store.get(arena_state.allocator(), "GET http://gone"));
        // A crash: closed without a checkpoint.
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .replay_skip_tombstones = control } });
        // Negative control: without the tombstone, /gone comes back.
        try testing.expectEqual(control, try t.store.get(arena_state.allocator(), "GET http://gone") != null);
        try testing.expect(try t.store.get(arena_state.allocator(), "GET http://kept") != null);
    }
}

test "an update replayed over a body no checkpoint knows is not filed" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        // An older object, so the oldest live record is before the body's.
        _ = try t.store.put("GET http://older", testMeta(200), "older");
        _ = try t.store.put("GET http://u", testMeta(200), "the body");
        // As `DiskTier.freshen` does: the entry taken, then a checkpoint
        // (periodic, or forced by the update's own write) before the
        // update is written.
        const e = t.store.take("GET http://u").?;
        try t.store.checkpoint();
        const ref = (try t.store.refOf("GET http://u", e)).?;
        _ = (try t.store.putUpdate("GET http://u", testMeta(299), ref, null)).?;
        // A crash.
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .replay_trust_updates = control } });
        // Negative control: replay files it whatever the key's entry.
        try testing.expectEqual(control, t.store.lookup("GET http://u") != null);
    }
}

const RaceThreads = struct {
    store: *Store,
    done: std.atomic.Value(bool) = .init(false),
    checkpoints: usize = 0,
    err: ?anyerror = null,

    fn write(wt: *RaceThreads) void {
        defer wt.done.store(true, .release);
        wt.writeOps() catch |err| {
            wt.err = err;
        };
    }

    fn writeOps(wt: *RaceThreads) !void {
        const s = wt.store;
        var prng: std.Random.DefaultPrng = .init(31);
        const rand = prng.random();
        var buf: [16 * 1024]u8 = undefined;
        for (0..3000) |_| {
            var key_buf: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buf, "GET http://w/{d}", .{rand.uintLessThan(u32, 200)});
            const o = rand.uintLessThan(u32, 100);
            if (o < 15) {
                const e = s.lookup(key) orelse continue;
                const ref = try s.refOf(key, e) orelse continue;
                _ = try s.putUpdate(key, testMeta(201 + rand.uintLessThan(u16, 50)), ref, null);
            } else if (o < 20) {
                _ = try s.putTombstone(key);
            } else {
                rand.bytes(&buf);
                _ = try s.put(key, testMeta(200), buf[0 .. 64 + rand.uintLessThan(usize, buf.len - 64)]);
            }
        }
    }

    fn checkpointLoop(wt: *RaceThreads) void {
        while (!wt.done.load(.acquire)) {
            wt.store.checkpoint() catch |err| {
                wt.err = err;
                return;
            };
            wt.checkpoints += 1;
        }
    }
};

/// Checkpoints on one thread while the writer writes on another, then a
/// crash: the keys that had an entry, and of them the ones lost.
fn checkpointsWhileWriting() !struct { had: usize, lost: usize } {
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    t.store.hooks.ckpt_hold_buckets = 1;
    var wt: RaceThreads = .{ .store = &t.store };
    const w = try std.Thread.spawn(.{}, RaceThreads.write, .{&wt});
    const c = try std.Thread.spawn(.{}, RaceThreads.checkpointLoop, .{&wt});
    w.join();
    c.join();
    if (wt.err) |err| return err;
    try testing.expect(5 <= wt.checkpoints);
    var want: [200]?Placed = undefined;
    var kb: [32]u8 = undefined;
    var had: usize = 0;
    for (&want, 0..) |*x, i| {
        x.* = t.store.lookup(try std.fmt.bufPrint(&kb, "GET http://w/{d}", .{i}));
        had += @intFromBool(x.* != null);
    }
    // A crash: no checkpoint at close. The last one, and replay after it.
    t.store.close();
    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
    var lost: usize = 0;
    for (want, 0..) |x, i| {
        const got = t.store.lookup(try std.fmt.bufPrint(&kb, "GET http://w/{d}", .{i}));
        if (x) |e| {
            if (got) |g| try testing.expectEqual(e, g) else lost += 1;
        } else try testing.expectEqual(null, got);
    }
    return .{ .had = had, .lost = lost };
}

test "checkpoints while the writer writes: reopened, every entry is as it was, or lost" {
    const got = try checkpointsWhileWriting();
    try testing.expect(100 < got.had and got.lost * 10 <= got.had);
}
test "an open on several threads loads the table one thread does" {
    var t = try T.init(32 << 20, 4096);
    defer t.deinit();
    var kb: [32]u8 = undefined;
    for (0..2000) |i| {
        const key = try std.fmt.bufPrint(&kb, "GET http://h/{d}", .{i});
        _ = try t.store.put(key, testMeta(200), "body");
    }
    try t.store.checkpoint();
    t.store.close();

    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
    const one = try testing.allocator.dupe(table_mod.Bucket, t.store.table.buckets);
    defer testing.allocator.free(one);
    const used = t.store.table.used;
    t.store.close();
    try testing.expect(1900 <= used);

    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .threads = 4, .hooks = .{ .open_part_len = 2 } });
    const blocks = t.store.table.blockCount();
    try testing.expect(4 < t.store.partsFor(blocks));
    try testing.expectEqual(used, t.store.table.used);
    try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(one), std.mem.sliceAsBytes(t.store.table.buckets));
    // Control: the comparison sees one slot changed.
    one[blocks].slots[0].w[0] ^= 1;
    try testing.expect(!std.mem.eql(u8, std.mem.sliceAsBytes(one), std.mem.sliceAsBytes(t.store.table.buckets)));
}

test "non-Linux regular file stores checkpoint instead of passing a table" {
  if (builtin.os.tag == .linux) return error.SkipZigTest;
  var t = try T.init(2 << 20, 4096);
  defer t.deinit();
  _ = try t.store.put("GET http://portable", testMeta(200), "body");
  try testing.expect(!t.store.passTable());
  try testing.expect(!t.store.table_passed);
  try t.store.checkpoint();
  t.store.close();
  t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
  try testing.expect(t.store.lookup("GET http://portable") != null);
}
test "non-Linux block device opens are explicitly unsupported" {
  if (builtin.os.tag == .linux) return error.SkipZigTest;
  try testing.expectError(error.UnsupportedBlockDevice, openDevice(testing.io, Io.Dir.cwd(), "/dev/null"));
}
