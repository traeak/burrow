//! A disk tier that opens while burrow already serves (docs/fast-restart.md,
//! step 2). Until its set is open, the tier is not there: a find misses
//! and nothing is written, so requests are served from memory and the
//! parents. What changes meanwhile is not lost: the key of every keep,
//! freshen or drop made while it opens is noted, and dropped from the set
//! before the set answers its first find. A key kept meanwhile was fetched
//! again, so the store's copy is older; a key dropped was invalidated
//! (RFC 9111 §4.4). Either way the store must not serve what it has.
//!
//! Past `max_noted` keys (or without the memory to note one) the slot
//! notes no more (`overflowed`): the set it opens must be emptied before
//! it serves (`publish` says so), as it missed too much to drop key by
//! key.
//!
//! Each key noted is also written to a file (`load`), before the request
//! that changed it is answered: a crash while the tier opens loses the
//! memory, and the next start reads the file and drops them then. Written,
//! not synced, as tombstones are: it outlasts the process, not a power
//! cut. The file goes once every key in it has its tombstone.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const DiskSet = @import("disk_set.zig").DiskSet;

pub const DiskSlot = struct {
    gpa: std.mem.Allocator,
    io: Io,
    /// Published once open and every noted key dropped from it.
    set: std.atomic.Value(?*DiskSet) = .init(null),
    /// What the open came to, for the stats and the logs.
    state: std.atomic.Value(State) = .init(.opening),
    mutex: Io.Mutex = .init,
    /// Keys changed while opening, owned.
    noted: std.StringHashMapUnmanaged(void) = .empty,
    max_noted: usize = 1 << 20,
    /// Where the noted keys are written (`load`); null: nowhere.
    path: ?[]const u8 = null,
    set_id: [16]u8 = @splat(0),
    /// Made at the first key noted, and open until the tier is.
    file: ?Io.File = null,
    /// The end of its last whole record.
    end: u64 = 0,
    said_unwritten: bool = false,
    /// While open: more keys than could be noted are missing from the set
    /// (`note`).
    missed_too_many: bool = false,
    /// A negative control: a torn record at the file's end stays, and what
    /// is written after it is never read.
    no_trim: bool = false,

    /// The file: `file_magic`, the set's id and their CRC, then records,
    /// each its payload's length, the payload's CRC, and the payload: a
    /// `Kind`, then the key.
    const file_magic = "BNOTED01";
    const head_len = file_magic.len + 16 + 4;
    const Kind = enum(u8) { key = 1, overflow = 2 };
    const Crc = @import("disk/crc.zig").Crc;

    pub const State = enum(u8) { opening, overflowed, open, off };

    pub fn init(gpa: std.mem.Allocator, io: Io) DiskSlot {
        return .{ .gpa = gpa, .io = io };
    }

    pub fn deinit(s: *DiskSlot) void {
        if (s.file) |f| f.close(s.io);
        s.file = null;
        s.freeNoted();
    }

    /// Writes the keys noted from here on to the file at `path`, which
    /// must outlive the slot, for the tier of set `set_id`; and notes those
    /// a crash left there. Called before anything is noted. One burrow
    /// writes the file at a time: one hands over only once its tiers are
    /// open, and writes it no more.
    pub fn load(s: *DiskSlot, path: []const u8, set_id: [16]u8) void {
        s.path = path;
        s.set_id = set_id;
        s.readAll();
    }

    fn readAll(s: *DiskSlot) void {
        const path = s.path orelse return;
        s.read() catch |err| switch (err) {
            error.FileNotFound => {},
            else => std.debug.print("burrow: disk: reading '{s}', the keys changed while a tier opened: {s}\n", .{ path, @errorName(err) }),
        };
        if (s.state.load(.acquire) == .overflowed) {
            std.debug.print("burrow: disk: '{s}': burrow ended while a tier opened with too much changed: it is emptied as it opens\n", .{path});
        } else if (s.noted.count() != 0) std.debug.print("burrow: disk: '{s}': burrow ended while a tier opened: {d} key(s) changed then are dropped as it opens\n", .{ path, s.noted.count() });
    }

    fn read(s: *DiskSlot) !void {
        const f = try Io.Dir.cwd().openFile(s.io, s.path.?, .{ .mode = .read_write });
        s.file = f;
        const buf = try s.gpa.alloc(u8, @intCast(try f.length(s.io)));
        defer s.gpa.free(buf);
        const b = buf[0..try f.readPositionalAll(s.io, buf, 0)];
        var at: usize = 0;
        // Another set's (the stores were formatted again): not for these.
        if (head_len <= b.len and std.mem.eql(u8, b[0..head_len], &s.fileHead())) {
            at = head_len;
            while (8 < b.len - at) {
                const len = std.mem.readInt(u32, b[at..][0..4], .little);
                if (len == 0 or b.len - at - 8 < len) break;
                const payload = b[at + 8 ..][0..len];
                if (Crc.hash(payload) != std.mem.readInt(u32, b[at + 4 ..][0..4], .little)) break;
                at += 8 + len;
                if (s.state.load(.acquire) == .overflowed) continue;
                if (payload[0] != @backingInt(Kind.key) or s.max_noted <= s.noted.count()) {
                    s.overflow();
                } else s.noteInMemory(payload[1..]) catch s.overflow();
            }
        }
        // A record torn at the end goes, or what is written after it would
        // not be read. (Should the cut fail, the next is written over it.)
        s.end = if (s.no_trim) b.len else at;
        if (!s.no_trim) try f.setLength(s.io, at);
    }

    fn fileHead(s: *const DiskSlot) [head_len]u8 {
        var h: [head_len]u8 = undefined;
        @memcpy(h[0..file_magic.len], file_magic);
        @memcpy(h[file_magic.len..][0..16], &s.set_id);
        std.mem.writeInt(u32, h[head_len - 4 ..][0..4], Crc.hash(h[0 .. head_len - 4]), .little);
        return h;
    }

    /// Appends a record to the file (under the mutex). One that cannot be
    /// written fails no request: the key is noted in memory all the same.
    fn append(s: *DiskSlot, kind: Kind, key: []const u8) void {
        const path = s.path orelse return;
        s.write(path, kind, key) catch |err| {
            if (!s.said_unwritten) std.debug.print("burrow: disk: writing '{s}': {s}: if burrow is killed before the tier opens, keys changed meanwhile may be served in their older copy\n", .{ path, @errorName(err) });
            s.said_unwritten = true;
        };
    }

    fn write(s: *DiskSlot, path: []const u8, kind: Kind, key: []const u8) !void {
        const f = s.file orelse make: {
            // A request given up on must still leave its key here.
            const old = s.io.swapCancelProtection(.blocked);
            defer _ = s.io.swapCancelProtection(old);
            break :make try Io.Dir.cwd().createFile(s.io, path, .{ .read = true, .permissions = @import("disk/format.zig").owner_only });
        };
        s.file = f;
        const head: usize = if (s.end == 0) head_len else 0;
        const rec = try s.gpa.alloc(u8, head + 8 + 1 + key.len);
        defer s.gpa.free(rec);
        if (head != 0) rec[0..head_len].* = s.fileHead();
        const payload = rec[head + 8 ..];
        payload[0] = @backingInt(kind);
        @memcpy(payload[1..], key);
        std.mem.writeInt(u32, rec[head..][0..4], @intCast(payload.len), .little);
        std.mem.writeInt(u32, rec[head + 4 ..][0..4], Crc.hash(payload), .little);
        // A plain pwrite, not the Io's: into the page cache it takes a
        // microsecond or two, where a trip through the ring, the mutex held,
        // let through less than half the misses (docs/fast-restart.md).
        const linux = std.os.linux;
        var done: usize = 0;
        while (done < rec.len) {
            const rc = linux.pwrite(f.handle, rec[done..].ptr, rec.len - done, @intCast(s.end + done));
            switch (linux.errno(rc)) {
                .SUCCESS => if (rc == 0) return error.WriteFailed,
                .INTR => continue,
                .NOSPC, .DQUOT => return error.NoSpaceLeft,
                else => return error.WriteFailed,
            }
            done += rc;
        }
        s.end += rec.len;
    }

    /// Every key in the file is dropped from the stores: it goes.
    fn clearFile(s: *DiskSlot) void {
        const f = s.file orelse return;
        f.setLength(s.io, 0) catch {};
        f.close(s.io);
        s.file = null;
        s.end = 0;
        Io.Dir.cwd().deleteFile(s.io, s.path.?) catch |err|
            std.debug.print("burrow: disk: removing '{s}': {s}\n", .{ s.path.?, @errorName(err) });
    }

    fn noteInMemory(s: *DiskSlot, key: []const u8) error{OutOfMemory}!void {
        if (s.noted.contains(key)) return;
        const own = try s.gpa.dupe(u8, key);
        errdefer s.gpa.free(own);
        try s.noted.put(s.gpa, own, {});
    }

    fn freeNoted(s: *DiskSlot) void {
        var it = s.noted.keyIterator();
        while (it.next()) |k| s.gpa.free(k.*);
        s.noted.deinit(s.gpa);
        s.noted = .empty;
    }

    /// The set, if open; null while it opens (or if it is off).
    pub fn get(s: *const DiskSlot) ?*DiskSet {
        return s.set.load(.acquire);
    }

    /// The set, if open; else `key` is noted, to be dropped from the set
    /// as it opens, and null.
    pub fn getOrNote(s: *DiskSlot, key: []const u8) ?*DiskSet {
        if (s.set.load(.acquire)) |d| return d;
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        // Published meanwhile (under the mutex): use it.
        if (s.set.load(.acquire)) |d| return d;
        s.noteLocked(key);
        return null;
    }

    /// `key` changed, and the set may not have it: frozen for a successor
    /// that did not confirm it, or no longer this slot's. Noted as while
    /// opening, or, while the set is open still, for `reopen`.
    pub fn note(s: *DiskSlot, key: []const u8) void {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        if (s.state.load(.acquire) != .open) return s.noteLocked(key);
        if (s.max_noted <= s.noted.count()) {
            s.missed_too_many = true;
        } else s.noteInMemory(key) catch {
            s.missed_too_many = true;
        };
    }

    /// The successor this burrow froze its set for died: the tier is
    /// opening again, and what the successor noted while its own opened
    /// (in the file), and `note` did since, is dropped as it does. Returns
    /// the set it had, for the caller to stop once no request uses it.
    pub fn reopen(s: *DiskSlot) ?*DiskSet {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        const set = s.set.load(.acquire) orelse return null;
        var missed = s.noted;
        s.noted = .empty;
        s.state.store(.opening, .release);
        s.readAll();
        var it = missed.keyIterator();
        while (it.next()) |k| {
            s.noteLocked(k.*);
            s.gpa.free(k.*);
        }
        missed.deinit(s.gpa);
        if (s.missed_too_many and s.state.load(.acquire) == .opening) s.overflow();
        s.missed_too_many = false;
        s.set.store(null, .release);
        return set;
    }

    fn noteLocked(s: *DiskSlot, key: []const u8) void {
        if (s.state.load(.acquire) != .opening) return;
        if (s.max_noted <= s.noted.count()) {
            std.debug.print("burrow: disk: more than {d} keys changed while the tier opened: it is emptied as it opens\n", .{s.max_noted});
            return s.overflow();
        }
        if (s.noted.contains(key)) return;
        s.noteInMemory(key) catch {
            std.debug.print("burrow: disk: no memory to note a key changed while the tier opened: it is emptied as it opens\n", .{});
            return s.overflow();
        };
        s.append(.key, key);
    }

    fn overflow(s: *DiskSlot) void {
        s.state.store(.overflowed, .release);
        s.freeNoted();
        // Not as `read` finds it: `end` is 0 until it is done, and the
        // file says so already, or holds as many keys.
        if (s.file == null or s.end != 0) s.append(.overflow, "");
    }

    pub const Published = enum {
        /// The set serves.
        published,
        /// The slot overflowed: the set must be emptied first (stop it,
        /// open it again emptied, `publishEmptied`).
        must_empty,
        /// The tier went off meanwhile: stop the set.
        off,
    };

    /// Makes `set`, just opened, the tier: drops every noted key from it,
    /// then publishes it.
    pub fn publish(s: *DiskSlot, set: *DiskSet) Published {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        switch (s.state.load(.acquire)) {
            .opening => {},
            .overflowed => return .must_empty,
            .open, .off => return .off,
        }
        var tickets: std.ArrayList(DiskSet.Ticket) = .empty;
        defer tickets.deinit(s.gpa);
        var it = s.noted.keyIterator();
        while (it.next()) |k| {
            const t = set.drop(k.*);
            tickets.append(s.gpa, t) catch set.awaitTombstone(t);
        }
        // Written before the first find: a crash now cannot bring them
        // back either.
        for (tickets.items) |t| set.awaitTombstone(t);
        const n = s.noted.count();
        s.freeNoted();
        if (n != 0) std.debug.print("burrow: disk: {d} key(s) changed while the tier opened, dropped from it\n", .{n});
        s.clearFile();
        s.set.store(set, .release);
        s.state.store(.open, .release);
        return .published;
    }

    /// Makes `set`, opened emptied after `publish` said `must_empty`, the
    /// tier. False if the tier went off meanwhile (stop the set).
    pub fn publishEmptied(s: *DiskSlot, set: *DiskSet) bool {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        if (s.state.load(.acquire) != .overflowed) return false;
        s.clearFile();
        s.set.store(set, .release);
        s.state.store(.open, .release);
        return true;
    }

    /// Whether the tier is still opening.
    pub fn opening(s: *const DiskSlot) bool {
        return switch (s.state.load(.acquire)) {
            .opening, .overflowed => true,
            .open, .off => false,
        };
    }

    /// Whether keys changed while the tier opens, to be dropped from it
    /// as it does (or all of it emptied): lost if it never opens in this
    /// run, as the stores keep their copies.
    pub fn changedMeanwhile(s: *DiskSlot) bool {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        return s.state.load(.acquire) == .overflowed or s.noted.count() != 0;
    }

    /// The open failed: the tier is off for this run. The keys noted stay
    /// in the file, for the next; those changed from here on are not.
    pub fn fail(s: *DiskSlot) void {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        s.state.store(.off, .release);
        s.freeNoted();
    }
};

const testing = std.testing;

test "keys changed while the tier opens are noted, and past the bound the tier is off" {
    var s: DiskSlot = .init(testing.allocator, testing.io);
    defer s.deinit();
    try testing.expect(s.getOrNote("a") == null);
    try testing.expect(s.getOrNote("a") == null);
    try testing.expect(s.getOrNote("b") == null);
    try testing.expectEqual(cast(usize, 2), s.noted.count());
    s.max_noted = 2;
    try testing.expect(s.getOrNote("c") == null);
    try testing.expectEqual(DiskSlot.State.overflowed, s.state.load(.acquire));
    try testing.expectEqual(cast(usize, 0), s.noted.count());
    // Still opening, with something to drop: the set opened must be
    // emptied first.
    try testing.expect(s.opening());
    try testing.expect(s.changedMeanwhile());
    try testing.expect(s.getOrNote("d") == null);
    try testing.expectEqual(cast(usize, 0), s.noted.count());
}

/// A file for noted keys in `tmp`, freed by the caller.
fn testPath(tmp: *testing.TmpDir) ![]u8 {
    return std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/noted", .{tmp.sub_path});
}

/// A burrow that notes `keys` while its tier opens, and is killed.
fn noteAndDie(path: []const u8, keys: []const []const u8, max: usize, no_trim: bool) !void {
    var s: DiskSlot = .init(testing.allocator, testing.io);
    defer s.deinit();
    s.max_noted = max;
    s.no_trim = no_trim;
    s.load(path, @splat(7));
    for (keys) |k| try testing.expect(s.getOrNote(k) == null);
}

test "keys noted by a burrow killed while its tier opened are noted by the next, and by the one after it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try testPath(&tmp);
    defer testing.allocator.free(path);
    // A variant's key holds a NUL and whatever the request sent.
    const variant = "GET:http://k/v\x00ab\ncd";
    try noteAndDie(path, &.{ "a", variant, "a" }, 100, false);
    try noteAndDie(path, &.{"b"}, 100, false);
    var s: DiskSlot = .init(testing.allocator, testing.io);
    defer s.deinit();
    s.load(path, @splat(7));
    try testing.expectEqual(3, s.noted.count());
    for ([_][]const u8{ "a", variant, "b" }) |k| try testing.expect(s.noted.contains(k));
    try testing.expect(s.changedMeanwhile());
    // Another set's stores: none of these are theirs.
    var other: DiskSlot = .init(testing.allocator, testing.io);
    defer other.deinit();
    other.load(path, @splat(8));
    try testing.expectEqual(0, other.noted.count());
}

test "a record torn at the end of the noted keys' file is cut off before the next is written" {
    // Negative control (`no_trim`): the key noted after it is never read.
    for ([_]bool{ false, true }) |control| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const path = try testPath(&tmp);
        defer testing.allocator.free(path);
        try noteAndDie(path, &.{ "whole", "torn" }, 100, false);
        {
            const f = try tmp.dir.openFile(testing.io, "noted", .{ .mode = .read_write });
            defer f.close(testing.io);
            try f.setLength(testing.io, try f.length(testing.io) - 2);
        }
        try noteAndDie(path, &.{"after"}, 100, control);
        var s: DiskSlot = .init(testing.allocator, testing.io);
        defer s.deinit();
        s.load(path, @splat(7));
        try testing.expect(s.noted.contains("whole") and !s.noted.contains("torn"));
        try testing.expectEqual(!control, s.noted.contains("after"));
    }
}

test "too much noted by a burrow killed while its tier opened: the next empties the tier" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try testPath(&tmp);
    defer testing.allocator.free(path);
    // With room for both (the control) the next start has only keys.
    for ([_]bool{ true, false }) |control| {
        try noteAndDie(path, &.{ "a", "b" }, if (control) 2 else 1, false);
        var s: DiskSlot = .init(testing.allocator, testing.io);
        defer s.deinit();
        s.load(path, @splat(7));
        try testing.expectEqual(if (control) DiskSlot.State.opening else .overflowed, s.state.load(.acquire));
        if (control) try tmp.dir.deleteFile(testing.io, "noted");
    }
}

test "a noted keys' file that cannot be written fails nothing: the key is noted in memory" {
    var s: DiskSlot = .init(testing.allocator, testing.io);
    defer s.deinit();
    s.load(".zig-cache/no such directory/noted", @splat(7));
    try testing.expect(s.getOrNote("a") == null);
    try testing.expect(s.said_unwritten and s.noted.contains("a"));
}

test "a tier handed over opens again, its successor dead: what either changed is noted" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try testPath(&tmp);
    defer testing.allocator.free(path);
    // Never looked into: the slot only holds it.
    var placeholder: DiskSet = undefined;
    for ([_]usize{ 100, 1 }) |max| {
        var s: DiskSlot = .init(testing.allocator, testing.io);
        defer s.deinit();
        s.max_noted = max;
        s.load(path, @splat(7));
        s.set.store(&placeholder, .release);
        s.state.store(.open, .release);
        // Changed here, unconfirmed; then by the successor, whose tier
        // waits; then it dies.
        s.note("a");
        s.note("b");
        try testing.expectError(error.FileNotFound, tmp.dir.statFile(testing.io, "noted", .{}));
        if (max == 100) try noteAndDie(path, &.{ "c", "a" }, 100, false);
        try testing.expect(s.reopen() == &placeholder);
        try testing.expect(s.get() == null and s.opening());
        s.note("d");
        if (max == 1) {
            // More than it can note: the tier is emptied.
            try testing.expectEqual(DiskSlot.State.overflowed, s.state.load(.acquire));
        } else for ([_][]const u8{ "a", "b", "c", "d" }) |k| try testing.expect(s.noted.contains(k));
        // In the file too, for a crash before it is open.
        var next: DiskSlot = .init(testing.allocator, testing.io);
        defer next.deinit();
        next.load(path, @splat(7));
        try testing.expectEqual(if (max == 1) DiskSlot.State.overflowed else .opening, next.state.load(.acquire));
        if (max == 100) try testing.expectEqual(4, next.noted.count());
        try tmp.dir.deleteFile(testing.io, "noted");
    }
}
