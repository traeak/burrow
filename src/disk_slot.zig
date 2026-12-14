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

const std = @import("std");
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

    pub const State = enum(u8) { opening, overflowed, open, off };

    pub fn init(gpa: std.mem.Allocator, io: Io) DiskSlot {
        return .{ .gpa = gpa, .io = io };
    }

    pub fn deinit(s: *DiskSlot) void {
        s.freeNoted();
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
        if (s.state.load(.acquire) != .opening) return null;
        if (s.max_noted <= s.noted.count()) {
            std.debug.print("burrow: disk: more than {d} keys changed while the tier opened: it is emptied as it opens\n", .{s.max_noted});
            s.overflow();
            return null;
        }
        if (s.noted.contains(key)) return null;
        const own = s.gpa.dupe(u8, key) catch {
            std.debug.print("burrow: disk: no memory to note a key changed while the tier opened: it is emptied as it opens\n", .{});
            s.overflow();
            return null;
        };
        s.noted.put(s.gpa, own, {}) catch {
            s.gpa.free(own);
            std.debug.print("burrow: disk: no memory to note a key changed while the tier opened: it is emptied as it opens\n", .{});
            s.overflow();
        };
        return null;
    }

    fn overflow(s: *DiskSlot) void {
        s.state.store(.overflowed, .release);
        s.freeNoted();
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

    /// The open failed: the tier is off for this run.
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
    try testing.expectEqual(@as(usize, 2), s.noted.count());
    s.max_noted = 2;
    try testing.expect(s.getOrNote("c") == null);
    try testing.expectEqual(DiskSlot.State.overflowed, s.state.load(.acquire));
    try testing.expectEqual(@as(usize, 0), s.noted.count());
    // Still opening, with something to drop: the set opened must be
    // emptied first.
    try testing.expect(s.opening());
    try testing.expect(s.changedMeanwhile());
    try testing.expect(s.getOrNote("d") == null);
    try testing.expectEqual(@as(usize, 0), s.noted.count());
}
