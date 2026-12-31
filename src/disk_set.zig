//! One cache's disk tier kept on several stores (docs/disk.md, "Several
//! stores"): a `DiskTier` per store, each key placed on one by consistent
//! hashing, weighted rendezvous (highest random weight): the store whose
//! hash of (key, store id), scaled by the store's size, scores highest.
//! Each store's score is its own, whatever the others: a store added takes
//! only keys that go to it, a store removed moves only its own, and each
//! gets keys in proportion to its size. One store is a set of one.
//!
//! Opening a set settles which stores it has before anything is served:
//! stores that won't open are left out; if the members are not the ones
//! the set last ran with, the set's generation goes up, a store that ran
//! with the last one keeps only the entries it owns under the new members,
//! a store that missed it (or is new) is emptied, and each is checkpointed
//! before its new generation is written. A copy a store kept from before a
//! change of members, the key since invalidated or replaced in another
//! store, so never comes back.

const std = @import("std");
const storm = @import("storm.zig");
const cast = @import("cast").cast;
const Io = std.Io;
const disk = @import("disk/disk.zig");
const Store = disk.Store;
const format = disk.format;
const KeyHash = disk.store.KeyHash;
const CacheObj = @import("cacheobj.zig").CacheObj;
const disk_tier = @import("disk_tier.zig");
const DiskTier = disk_tier.DiskTier;

pub const DiskSet = struct {
    gpa: std.mem.Allocator,
    tiers: []*DiskTier,
    /// The stores' paths, in `tiers`' order.
    paths: []const []const u8,
    /// Each tier's place in the hashing, in `tiers`' order.
    nodes: []const Node,
    /// The set's generation.
    gen: u64,
    report: Report,

    /// What opening the set did, for the log.
    pub const Report = struct {
        gen: u64 = 0,
        /// The generation went up: the members changed.
        changed: bool = false,
        /// The state file was missing, with stores that had run in a set:
        /// every store was emptied.
        state_lost: bool = false,
        members: []const Member = &.{},
    };

    pub const Member = struct {
        path: []const u8,
        /// Why the store was left out (an error's name), or null.
        failed: ?[]const u8 = null,
        /// Entries dropped as no longer the store's.
        dropped: usize = 0,
        /// The store was emptied: new, or it missed a generation.
        emptied: bool = false,
        /// The store's index in `tiers`, if it is in the set.
        tier: ?u32 = null,
    };

    /// A tombstone to wait for: the store's and its number there (0:
    /// none).
    pub const Ticket = struct { tier: u32 = 0, n: u64 = 0 };

    pub const Hit = DiskTier.Hit;

    pub const OpenError = error{
        OutOfMemory,
        /// No store opened.
        NoStore,
        /// A store is for another cache (`why` says which).
        WrongCache,
        /// A store is of another set (`why` says which).
        OtherSet,
        /// The state file could not be read or written (`why`).
        StateFile,
        /// Tests: `Controls.crash_after`.
        Crashed,
        /// `openOrInUse`: a store is in use (another process has it).
        InUse,
        /// `openOrInUse` with `empty`: a store emptied could not be
        /// checkpointed (`why`).
        Checkpoint,
    };

    /// How a change of members treats each store.
    const Decision = struct {
        /// Nothing changed: the members are the set's, all at `base`.
        same: bool,
        /// The newest generation known; the new one is one more.
        base: u64,
        /// The generation the set last ran with, if known, and the digest
        /// of its members: a store at both keeps what it owns. (Both: a
        /// change of members that crashed may have left stores at a
        /// generation a later change reached too, with other members; any
        /// later change with the same members opened those stores, and so
        /// went past their generation.) Null: stores from before sets
        /// (generation 0) keep theirs by `legacy_keeps`.
        last: ?u64,
        last_members: u64 = 0,
        /// No store keeps anything (the state file is lost).
        none_keep: bool = false,

        fn keeps(d: Decision, st: format.SetState, legacy_keeps: bool) bool {
            if (d.none_keep) return false;
            const last = d.last orelse return st.gen == 0 and legacy_keeps;
            return st.gen == last and st.members == d.last_members;
        }
    };

    /// Opens the stores at `paths` for the cache `opts.cache_name` and
    /// settles the set (above). A store that can't be opened, or fails
    /// while the set is settled, is left out; one labelled for another
    /// cache, or of another set than the first opened, refuses the whole
    /// set, as it would otherwise be emptied. `why` (in `arena`) says what
    /// refused it.
    pub fn open(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, paths: []const []const u8, state_path: ?[]const u8, opts: disk_tier.Options, why: *[]const u8) OpenError!*DiskSet {
        return openWith(gpa, io, arena, paths, state_path, opts, .{}, why);
    }

    /// As `open`, but a store another process holds fails the open
    /// (`error.InUse`, every store closed again) where `open` leaves it
    /// out: for a burrow taking over from another, which lets them go as
    /// it ends. Left out, the store would lose its keys to the others,
    /// and be emptied when it came back.
    /// With `empty`, every store is emptied, durably (checkpointed),
    /// before the set serves: for a tier that missed too much to drop
    /// key by key (`DiskSlot`).
    pub fn openOrInUse(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, paths: []const []const u8, state_path: ?[]const u8, opts: disk_tier.Options, empty: bool, why: *[]const u8) OpenError!*DiskSet {
        return openWith(gpa, io, arena, paths, state_path, opts, .{ .in_use_fails = true, .empty = empty }, why);
    }

    /// A store a burrow handing over passed (docs/fast-restart.md, step
    /// 4): its file, opened and locked, and where to publish the write
    /// limit for it, which it reads until it ends.
    pub const Passed = struct {
        file: Io.File,
        limit: ?*disk.store.WriteLimits,
        /// Its table's memfd (docs/index-size.md, step 6), if passed.
        table: ?std.posix.fd_t = null,

        fn close(p: Passed, io: Io) void {
            p.file.close(io);
            if (p.table) |fd| _ = std.c.close(fd);
        }
    };

    /// As `openOrInUse`, the stores `passed` holds (`passed[i]` for
    /// `paths[i]`, null where it has none) opened from it; the set owns
    /// them from here, closing them on failure too. The others are opened
    /// by path.
    pub fn openPassed(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, paths: []const []const u8, passed: []const ?Passed, state_path: ?[]const u8, opts: disk_tier.Options, empty: bool, why: *[]const u8) OpenError!*DiskSet {
        return openWith(gpa, io, arena, paths, state_path, opts, .{ .in_use_fails = true, .empty = empty, .passed = passed }, why);
    }

    /// Every store emptied in place (a set opened, not yet serving): its
    /// entries dropped, then a checkpoint each. Whether every checkpoint
    /// was written; if not, the set must not serve (a crash would bring
    /// the entries back).
    pub fn emptyAll(set: *DiskSet) bool {
        for (set.tiers) |t| {
            _ = t.store.retain(null) catch return false;
            t.store.checkpoint() catch return false;
        }
        return true;
    }

    /// Every store frozen (`DiskTier.freeze`): nothing written from here
    /// on. Whether every table was passed or checkpoint written.
    pub fn freeze(set: *DiskSet) bool {
        var ok = true;
        for (set.tiers) |t| ok = t.freeze() and ok;
        return ok;
    }

    /// What `open` checks that needs no store's lock: each store's cache
    /// and set, whether any could be opened, the state file, and whether
    /// it could be written if the open would. An error here would refuse
    /// the open. A store that can't be opened is left out, as `open` does.
    pub fn check(io: Io, arena: std.mem.Allocator, paths: []const []const u8, state_path: ?[]const u8, opts: disk_tier.Options, why: *[]const u8) OpenError!void {
        var set_id: ?format.StoreId = null;
        var failed: std.Io.Writer.Allocating = .init(arena);
        // Those that would open: their ids, and what each last ran with.
        var ids: std.ArrayList(format.StoreId) = .empty;
        var ran: std.ArrayList(format.SetState) = .empty;
        for (paths) |p| {
            const found = disk.store.look(io, Io.Dir.cwd(), p) catch |err| {
                failed.writer.print(" '{s}' ({s})", .{ p, @errorName(err) }) catch return error.OutOfMemory;
                continue;
            };
            try checkSuperblock(arena, p, found.sb, opts, &set_id, why);
            if (found.refused) |err| {
                failed.writer.print(" '{s}' ({s})", .{ p, @errorName(err) }) catch return error.OutOfMemory;
                continue;
            }
            if (state_path == null and needsState(found.set, found.sb.store_id)) {
                why.* = std.fmt.allocPrint(arena, "disk '{s}': the store ran in a set of several; give the set's .disk.state", .{p}) catch "disk: a store of a set needs .disk.state";
                return error.StateFile;
            }
            try ids.append(arena, found.sb.store_id);
            try ran.append(arena, found.set);
        }
        if (ids.items.len == 0) {
            why.* = std.fmt.allocPrint(arena, "disk: no store could be opened:{s}", .{failed.written()}) catch "disk: no store could be opened";
            return error.NoStore;
        }
        const id = set_id.?;
        if (state_path) |sp| {
            const sf = readStateFile(io, arena, sp) catch |err| switch (err) {
                error.FileNotFound => return checkStateDir(io, arena, sp, why),
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    why.* = std.fmt.allocPrint(arena, "disk: the set's state file '{s}': {s} (remove it to start with every store emptied)", .{ sp, @errorName(err) }) catch "disk: a bad state file";
                    return error.StateFile;
                },
            };
            if (!std.mem.eql(u8, &id, &sf.set_id)) {
                why.* = std.fmt.allocPrint(arena, "disk: the state file '{s}' is for set {x}, the stores are of {x}", .{ sp, &sf.set_id, &id }) catch "disk: a state file of another set";
                return error.OtherSet;
            }
            // Written again if these are not the stores it last ran with.
            const digest = format.membersDigest(sf.members);
            var same = sameMembers(ids.items, sf.members);
            for (ran.items) |r| {
                if (r.gen != sf.gen or r.members != digest) same = false;
            }
            if (!same) return checkStateDir(io, arena, sp, why);
        }
    }

    /// Whether a store that last ran as `st` ran in a set of several, and
    /// so can't be opened without the set's state file: the others may have
    /// run without it.
    fn needsState(st: format.SetState, id: format.StoreId) bool {
        return 0 < st.gen and st.members != format.membersDigest(&.{id});
    }

    /// Whether `writeStateFile` could write in the state file's directory.
    fn checkStateDir(io: Io, arena: std.mem.Allocator, path: []const u8, why: *[]const u8) OpenError!void {
        const dir = std.fs.path.dirname(path) orelse ".";
        Io.Dir.cwd().access(io, dir, .{ .write = true, .execute = true }) catch |err| {
            why.* = std.fmt.allocPrint(arena, "disk: writing the set's state file '{s}': {s}", .{ path, @errorName(err) }) catch "disk: writing the set's state file";
            return error.StateFile;
        };
    }

    /// A store's superblock refuses the set if it is for another cache, or
    /// of another set than `set_id` (the first store's, set here).
    fn checkSuperblock(arena: std.mem.Allocator, p: []const u8, sb: format.Superblock, opts: disk_tier.Options, set_id: *?format.StoreId, why: *[]const u8) OpenError!void {
        if (!std.mem.eql(u8, sb.label(), opts.cache_name)) {
            why.* = (if (opts.cache_name_given)
                std.fmt.allocPrint(arena, "disk '{s}': the store is for cache '{s}', the config's .disk.name is '{s}'", .{ p, sb.label(), opts.cache_name })
            else
                std.fmt.allocPrint(arena, "disk '{s}': the store is for cache '{s}', the set's first store for '{s}'", .{ p, sb.label(), opts.cache_name })) catch "disk: a store for another cache";
            return error.WrongCache;
        }
        if (set_id.*) |id| if (!std.mem.eql(u8, &id, &sb.set_id)) {
            why.* = std.fmt.allocPrint(arena, "disk '{s}': the store is of set {x}, the others of {x} (format it with -set {x})", .{ p, &sb.set_id, &id, &id }) catch "disk: a store of another set";
            return error.OtherSet;
        };
        set_id.* = sb.set_id;
    }

    /// A store's open, on a thread of its own with an Io any thread may
    /// call: the open is seconds of work at millions of entries (reading
    /// and checking the checkpoint, building the index, the checkpoint at
    /// its end), which on an io_uring thread would hold up every
    /// connection served there.
    const Opening = struct {
        gpa: std.mem.Allocator,
        io: Io,
        path: []const u8,
        passed: ?Passed,
        opts: disk_tier.Options,
        result: Store.OpenError!Store = error.Crashed,
        thread: ?std.Thread = null,
        done: std.atomic.Value(bool) = .init(false),

        fn run(o: *Opening) void {
            o.result = if (o.passed) |f|
                DiskTier.openStoreFile(o.gpa, o.io, f.file, f.limit, f.table, o.opts)
            else
                DiskTier.openStore(o.gpa, o.io, o.path, o.opts);
            o.done.store(true, .release);
        }

        /// Runs every opening at once, and returns when all are done:
        /// waits in short sleeps on `io` (not a join, which would hold the
        /// calling thread); joins once they are, or if a sleep fails
        /// (canceled: burrow never cancels an open, a stop waits for it,
        /// as it did for one on the calling thread).
        fn all(io: Io, openings: []?Opening) void {
            for (openings) |*o| if (o.*) |*x| {
                x.thread = std.Thread.spawn(.{}, run, .{x}) catch blk: {
                    x.run(); // no thread: here.
                    break :blk null;
                };
            };
            wait: for (openings) |*o| if (o.*) |*x| {
                while (!x.done.load(.acquire)) io.sleep(.fromMilliseconds(2), .awake) catch break :wait;
            };
            for (openings) |*o| if (o.*) |*x| if (x.thread) |t| t.join();
        }
    };

    /// Negative controls, for the tests.
    const Controls = struct {
        /// `openOrInUse`.
        in_use_fails: bool = false,
        empty: bool = false,
        /// A change of members leaves every store's entries as they are.
        keep_all: bool = false,
        /// A store of a set of several opened without the state file is
        /// not refused (and decides from the stores opened alone).
        no_state_ok: bool = false,
        /// A crash in a change of members: after this many stores took
        /// the new generation, the next is checkpointed but its generation
        /// not written, and the open fails (`error.Crashed`).
        crash_after: ?usize = null,
        /// `openPassed`.
        passed: []const ?Passed = &.{},
    };

    fn openWith(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, paths: []const []const u8, state_path: ?[]const u8, opts: disk_tier.Options, ctl: Controls, why: *[]const u8) OpenError!*DiskSet {
        const members = try arena.alloc(Member, paths.len);
        for (members, paths) |*m, p| m.* = .{ .path = p };
        // The stores opened, by member (null: left out).
        const stores = try arena.alloc(?Store, paths.len);
        @memset(stores, null);
        errdefer for (stores) |*s| if (s.*) |*st| st.close();

        // Passed files not taken by a store are closed.
        const passed = try arena.alloc(?Passed, paths.len);
        @memset(passed, null);
        for (passed, 0..) |*f, i| {
            if (i < ctl.passed.len) f.* = ctl.passed[i];
        }
        defer for (passed) |f| if (f) |x| x.close(io);

        // The superblocks, in order (the first store's set is the set's),
        // then the stores opened at once, each on a thread of its own.
        var set_id: ?format.StoreId = null;
        const openings = try arena.alloc(?Opening, paths.len);
        @memset(openings, null);
        const open_io = opts.open_io orelse io;
        for (paths, members, passed, openings) |p, *m, *pf, *o| {
            const sb = disk.store.readSuperblock(io, Io.Dir.cwd(), p) catch |err| {
                m.failed = @errorName(err);
                continue;
            };
            try checkSuperblock(arena, p, sb, opts, &set_id, why);
            o.* = .{ .gpa = gpa, .io = open_io, .path = p, .passed = pf.*, .opts = opts };
        }
        // No return before the opens: a passed file is the store's now,
        // which closes it on failure too. The threads shared out.
        var opening: usize = 0;
        for (openings, passed) |o, *pf| if (o != null) {
            pf.* = null;
            opening += 1;
        };
        const each: u16 = @intCast(@max(1, @min(disk.store.max_open_threads, opts.open_threads / @max(1, opening))));
        for (openings) |*o| if (o.*) |*x| {
            x.opts.open_threads = each;
        };
        Opening.all(io, openings);
        // Every store opened is held before any failure returns.
        for (openings, stores) |o, *slot| if (o) |x| {
            var st = x.result catch continue;
            st.io = io;
            slot.* = st;
        };
        for (openings, members) |o, *m| if (o) |x| {
            _ = x.result catch |err| {
                if (ctl.in_use_fails and err == error.InUse) {
                    why.* = std.fmt.allocPrint(arena, "disk '{s}': in use", .{x.path}) catch "disk: a store in use";
                    return error.InUse;
                }
                m.failed = @errorName(err);
            };
        };

        // The set's state file: which generation it last ran with.
        var state_lost = false;
        const state: ?StateFile = if (state_path) |sp| readStateFile(io, arena, sp) catch |err| switch (err) {
            error.FileNotFound => null,
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                why.* = std.fmt.allocPrint(arena, "disk: the set's state file '{s}': {s} (remove it to start with every store emptied)", .{ sp, @errorName(err) }) catch "disk: a bad state file";
                return error.StateFile;
            },
        } else null;
        if (state) |sf| if (set_id) |id| if (!std.mem.eql(u8, &id, &sf.set_id)) {
            why.* = std.fmt.allocPrint(arena, "disk: the state file '{s}' is for set {x}, the stores are of {x}", .{ state_path.?, &sf.set_id, &id }) catch "disk: a state file of another set";
            return error.OtherSet;
        };

        // Settled again whenever a store fails while it is.
        var nodes: std.ArrayList(Node) = .empty;
        var gen: u64 = 0;
        var changed = false;
        settle: while (true) {
            nodes.clearRetainingCapacity();
            for (members) |*m| {
                m.tier = null;
                m.dropped = 0;
                m.emptied = false;
            }
            // The members, and their places in the hashing.
            var ids: std.ArrayList(format.StoreId) = .empty;
            for (stores, members) |s, *m| if (s) |st| {
                m.tier = @intCast(ids.items.len);
                try ids.append(arena, st.sb.store_id);
                try nodes.append(arena, .of(st.sb));
            };
            if (ids.items.len == 0) {
                var w: std.Io.Writer.Allocating = .init(arena);
                w.writer.writeAll("disk: no store could be opened:") catch return error.OutOfMemory;
                for (members) |m| w.writer.print(" '{s}' ({s})", .{ m.path, m.failed orelse "?" }) catch return error.OutOfMemory;
                why.* = w.written();
                return error.NoStore;
            }
            const digest = format.membersDigest(ids.items);

            // The newest generation any of them ran with.
            var newest: u64 = 0;
            for (stores) |s| if (s) |st| {
                newest = @max(newest, st.set.gen);
            };
            // Stores used before there were sets (generation 0) keep their
            // entries only if one alone has any.
            var with_entries: usize = 0;
            if (newest == 0) for (stores) |*s| if (s.*) |*st| {
                if (st.count() > 0) with_entries += 1;
            };
            const legacy_keeps = with_entries <= 1;

            // Which generation the set last ran with, and whether these
            // members, all at it, are the ones it ran with.
            const decision: Decision = if (state_path == null) blk: {
                // No state file: one store, which knows what it ran with.
                // One that ran in a set of several needs the set's file:
                // the others may have run without it.
                if (!ctl.no_state_ok) for (stores) |s| if (s) |st| {
                    if (needsState(st.set, st.sb.store_id)) {
                        why.* = std.fmt.allocPrint(arena, "disk '{s}': the store ran in a set of several; give the set's .disk.state", .{st.sb.label()}) catch "disk: a store of a set needs .disk.state";
                        for (members, stores) |m, s2| if (s2 != null and std.mem.eql(u8, &s2.?.sb.store_id, &st.sb.store_id)) {
                            why.* = std.fmt.allocPrint(arena, "disk '{s}': the store ran in a set of several; give the set's .disk.state", .{m.path}) catch why.*;
                        };
                        return error.StateFile;
                    }
                };
                var same = newest > 0;
                for (stores) |s| if (s) |st| {
                    if (st.set.gen != newest or st.set.members != digest) same = false;
                };
                break :blk .{ .same = same, .base = newest, .last = if (newest > 0) newest else null, .last_members = digest };
            } else if (state) |sf| blk: {
                const sf_digest = format.membersDigest(sf.members);
                var same = sameMembers(ids.items, sf.members);
                for (stores) |s| if (s) |st| {
                    if (st.set.gen != sf.gen or st.set.members != sf_digest) same = false;
                };
                break :blk .{ .same = same, .base = @max(sf.gen, newest), .last = sf.gen, .last_members = sf_digest };
            } else blk: {
                // The state file is missing: unless no store ran in a set
                // yet, none can tell whether it missed a run.
                if (newest > 0) state_lost = true;
                break :blk .{ .same = false, .base = newest, .last = null, .none_keep = newest > 0 };
            };
            if (decision.same) {
                gen = decision.base;
                break :settle;
            }
            gen = decision.base + 1;
            changed = true;
            var done: usize = 0;
            for (stores, members) |*s, *m| if (s.*) |*st| {
                const keeps = decision.keeps(st.set, legacy_keeps);
                const owner: Owner = .{ .nodes = nodes.items, .me = m.tier.? };
                const before = st.count();
                const dropped = if (ctl.keep_all) 0 else st.retain(if (keeps) owner.owns() else null) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                };
                m.emptied = !keeps and before > 0;
                m.dropped = if (keeps) dropped else 0;
                // The entries dropped stay dropped before the new
                // generation says so.
                const failed: ?[]const u8 = blk: {
                    st.checkpoint() catch |err| break :blk @errorName(err);
                    if (ctl.crash_after) |c| if (done == c) return error.Crashed;
                    done += 1;
                    st.writeSetState(gen, digest) catch |err| break :blk @errorName(err);
                    break :blk null;
                };
                if (failed) |e| {
                    m.failed = e;
                    st.close();
                    s.* = null;
                    continue :settle;
                }
            };
            if (ctl.crash_after) |c| if (done == c) return error.Crashed;
            // Only now is the new generation the set's: a crash before
            // leaves stores at it with members the state file doesn't
            // have, which the next start empties.
            if (state_path) |sp| {
                writeStateFile(io, arena, sp, .{ .set_id = set_id.?, .gen = gen, .members = ids.items }) catch |err| {
                    why.* = std.fmt.allocPrint(arena, "disk: writing the set's state file '{s}': {s}", .{ sp, @errorName(err) }) catch "disk: writing the set's state file";
                    return error.StateFile;
                };
            }
            break :settle;
        }

        if (ctl.empty) for (stores, members) |*s, *m| if (s.*) |*st| {
            const before = st.count();
            _ = try st.retain(null);
            st.checkpoint() catch |err| {
                why.* = std.fmt.allocPrint(arena, "disk '{s}': emptied, but not checkpointed: {s}", .{ m.path, @errorName(err) }) catch "disk: an emptied store not checkpointed";
                return error.Checkpoint;
            };
            if (0 < before) m.emptied = true;
        };

        // The tiers, in member order.
        const n = blk: {
            var k: usize = 0;
            for (stores) |s| if (s != null) {
                k += 1;
            };
            break :blk k;
        };
        const set = try gpa.create(DiskSet);
        errdefer gpa.destroy(set);
        const tiers = try gpa.alloc(*DiskTier, n);
        errdefer gpa.free(tiers);
        const tier_paths = try gpa.alloc([]const u8, n);
        errdefer gpa.free(tier_paths);
        const tier_nodes = try gpa.dupe(Node, nodes.items);
        errdefer gpa.free(tier_nodes);
        var started: usize = 0;
        errdefer for (tiers[0..started]) |t| t.stop();
        for (stores, members) |*s, m| if (s.*) |st| {
            const i = m.tier.?;
            s.* = null; // `start` owns it now, and closes it on failure.
            tiers[i] = DiskTier.start(gpa, io, st, opts) catch return error.OutOfMemory;
            tiers[i].index = @intCast(i);
            tier_paths[i] = m.path;
            started += 1;
        };
        set.* = .{
            .gpa = gpa,
            .tiers = tiers,
            .paths = tier_paths,
            .nodes = tier_nodes,
            .gen = gen,
            .report = .{ .gen = gen, .changed = changed, .members = members, .state_lost = state_lost },
        };
        return set;
    }

    /// Stops every store's tier (`DiskTier.stop`) and frees the set.
    pub fn stop(set: *DiskSet) void {
        for (set.tiers) |t| t.stop();
        set.gpa.free(set.nodes);
        set.gpa.free(set.tiers);
        set.gpa.free(set.paths);
        set.gpa.destroy(set);
    }

    /// The tier `key` belongs to.
    pub fn tierOf(set: *const DiskSet, key: []const u8) u32 {
        if (set.tiers.len == 1) return 0;
        return nodeOf(set.nodes, disk.store.keyHash(key));
    }

    /// A store's place in the hashing: a seed from its id, and its weight,
    /// the size of its log.
    pub const Node = struct {
        seed: u64,
        weight: f64,

        pub fn of(sb: format.Superblock) Node {
            return .{
                .seed = std.hash.Wyhash.hash(0x7374_6f72_6573, &sb.store_id),
                .weight = @floatFromInt(sb.log_end - sb.log_start),
            };
        }

        /// The node's score for a key whose tag is `k`: weight / -ln(u),
        /// u uniform in (0, 1) from (k, seed).
        fn score(n: Node, k: u64) f64 {
            const h = std.hash.Wyhash.hash(n.seed, std.mem.asBytes(&k));
            const u = (cast(f64, h >> 11) + 0.5) * 0x1p-53;
            return n.weight / -@log(u);
        }
    };

    /// The node a key hashing to `hash` belongs to: by its tag, all a
    /// store's table keeps of the hash (`Store.retain` walks the table).
    pub fn nodeOf(nodes: []const Node, hash: KeyHash) u32 {
        return nodeOfTag(nodes, disk.table.Table.tagOf(hash));
    }

    /// The node a key whose tag is `tag` belongs to: the highest score
    /// (ties, which take a collision of the seeded hashes, to the first).
    pub fn nodeOfTag(nodes: []const Node, tag: u32) u32 {
        const k: u64 = tag;
        var best: u32 = 0;
        var best_score: f64 = -1;
        for (nodes, 0..) |n, i| {
            const sc = n.score(k);
            if (best_score < sc) {
                best = @intCast(i);
                best_score = sc;
            }
        }
        return best;
    }

    /// Which entries a store owns: those whose key's node is its own.
    const Owner = struct {
        nodes: []const Node,
        me: u32,

        fn owns(o: *const Owner) Store.Owns {
            return .{ .ctx = o, .f = f };
        }

        fn f(ctx: *const anyopaque, tag: u32) bool {
            const o: *const Owner = @ptrCast(@alignCast(ctx));
            return nodeOfTag(o.nodes, tag) == o.me;
        }
    };

    fn of(set: *const DiskSet, key: []const u8) *DiskTier {
        return set.tiers[set.tierOf(key)];
    }

    pub fn keep(set: *DiskSet, key: []const u8, obj: *CacheObj) void {
        set.of(key).keep(key, obj);
    }

    pub fn freshen(set: *DiskSet, key: []const u8, obj: *CacheObj) void {
        set.of(key).freshen(key, obj);
    }

    /// `DiskTier.beginStream`, on the key's store.
    pub fn beginStream(set: *DiskSet, key: []const u8, len: u64) ?*disk_tier.Stream {
        return set.of(key).beginStream(key, len);
    }

    /// A sliced object's blocks being written as its fill arrives
    /// (docs/slicing.md, step 2), each to the store its block's key goes
    /// to; its head, at the end, to the key's (`keepHead`), once every
    /// block is filed. One a key at a time (`DiskTier.claimSlice`).
    pub const Slicer = struct {
        set: *DiskSet,
        /// The key's store, where the head is written.
        head_tier: *DiskTier,
        /// The key the head is written under (owned).
        key: []u8,
        info: format.SliceInfo,
        sw: *disk_tier.SliceWrite,
        /// The block being fed, and its bytes so far; all bytes so far.
        index: u64 = 0,
        in_block: u64 = 0,
        fed: u64 = 0,
        cur: ?*disk_tier.Stream = null,
        /// A block could not be begun: no head.
        lost: bool = false,

        /// The fill's next bytes, cut into blocks: each block's stream
        /// finished as its last byte comes.
        pub fn feed(s: *Slicer, bytes: []const u8) void {
            var rest = bytes;
            while (rest.len != 0 and s.index < s.info.blocks()) {
                const len = s.info.blockLen(s.index);
                if (s.in_block == 0) {
                    s.cur = s.set.beginBlock(s.key, s.info, s.index, s.sw);
                    if (s.cur == null) s.lost = true;
                }
                const n: usize = @intCast(@min(rest.len, len - s.in_block));
                if (s.cur) |c| c.feed(rest[0..n]);
                s.in_block += n;
                s.fed += n;
                rest = rest[n..];
                if (s.in_block == len) {
                    if (s.cur) |c| c.finishBlock();
                    s.cur = null;
                    s.in_block = 0;
                    s.index += 1;
                }
            }
            s.fed += rest.len;
        }

        /// The fill has ended (`whole`: with every byte). Waits up to
        /// `wait_ms` for every block to be filed or lost, polling: true if
        /// they were all filed, and every byte came. A block not ended is
        /// given up.
        pub fn settle(s: *Slicer, io: Io, whole: bool, wait_ms: u32) bool {
            if (s.cur) |c| c.abandon();
            s.cur = null;
            if (!whole or s.lost or s.fed != s.info.length or s.index != s.info.blocks()) return false;
            var waited: u32 = 0;
            while (!s.sw.settled()) {
                if (wait_ms <= waited) return false;
                io.sleep(.fromMilliseconds(5), .awake) catch return false;
                waited += 5;
            }
            return s.sw.whole();
        }

        /// Bytes still to come of the block being fed: 0 between blocks.
        pub fn blockLeft(s: *const Slicer) u64 {
            if (s.in_block == 0) return 0;
            return s.info.blockLen(s.index) - s.in_block;
        }

        /// Queues `head` (its `sliced` this slicer's) under the key,
        /// unless a newer object of the key, or a drop, came meanwhile.
        pub fn keepHead(s: *Slicer, head: *CacheObj) bool {
            return s.head_tier.keepHead(s.key, head, s.sw);
        }

        pub fn destroy(s: *Slicer) void {
            if (s.cur) |c| c.abandon();
            s.head_tier.unclaimSlice(s.key, s.sw);
            s.sw.release();
            const gpa = s.set.gpa;
            gpa.free(s.key);
            gpa.destroy(s);
        }
    };

    /// A slicer for `key`, an object of `length` bytes, in blocks of
    /// `block_bytes`, under a new representation id; null if another
    /// one's blocks are being written for the key (or out of memory).
    pub fn beginSlice(set: *DiskSet, io: Io, key: []const u8, length: u64, block_bytes: u32) ?*Slicer {
        var id_bytes: [8]u8 = undefined;
        io.random(&id_bytes);
        const gpa = set.gpa;
        const sw = gpa.create(disk_tier.SliceWrite) catch return null;
        sw.* = .{ .gpa = gpa };
        const s = gpa.create(Slicer) catch {
            sw.release();
            return null;
        };
        const own = gpa.dupe(u8, key) catch {
            gpa.destroy(s);
            sw.release();
            return null;
        };
        const head_tier = set.of(key);
        s.* = .{
            .set = set,
            .head_tier = head_tier,
            .key = own,
            .info = .{ .length = length, .block_bytes = block_bytes, .id = std.mem.readInt(u64, &id_bytes, .little) },
            .sw = sw,
        };
        if (!head_tier.claimSlice(key, sw)) {
            gpa.free(own);
            gpa.destroy(s);
            sw.release();
            return null;
        }
        return s;
    }

    /// A slicer for blocks `first` on of an object whose head is stored
    /// (`info`, its id included): a run fetched to fill missing blocks
    /// (docs/slicing.md, step 3). It claims nothing and writes no head;
    /// fed from block `first`'s start, each block whole is written.
    pub fn beginRun(set: *DiskSet, key: []const u8, info: format.SliceInfo, first: u64) ?*Slicer {
        const s = set.slicerAt(key, info, first) orelse return null;
        _ = set.of(key).counters.runs_fetched.fetchAdd(1, .monotonic);
        return s;
    }

    /// A slicer for block `index` of `sl`, read from its store near
    /// eviction (`blockDue`), to write it again (docs/slicing.md, step 3).
    pub fn beginRewrite(set: *DiskSet, sl: *const disk_tier.Sliced, index: u64) ?*Slicer {
        const s = set.slicerAt(sl.key, sl.info, index) orelse return null;
        _ = set.of(sl.key).counters.blocks_rewritten.fetchAdd(1, .monotonic);
        return s;
    }

    /// Whether block `index` of `sl`, read as `od` (`block`), is about to
    /// be written over, and is to be written again as it is served: as a
    /// hit near eviction is (`DiskTier.rewriteIfOld`).
    pub fn blockDue(set: *const DiskSet, arena: std.mem.Allocator, sl: *const disk_tier.Sliced, index: u64, od: *const disk_tier.OnDisk) error{OutOfMemory}!bool {
        _ = set;
        const bk = try format.blockKey(arena, sl.key, sl.info.id, index);
        return od.tier.blockDue(bk, od);
    }

    fn slicerAt(set: *DiskSet, key: []const u8, info: format.SliceInfo, first: u64) ?*Slicer {
        const gpa = set.gpa;
        const sw = gpa.create(disk_tier.SliceWrite) catch return null;
        sw.* = .{ .gpa = gpa };
        const s = gpa.create(Slicer) catch {
            sw.release();
            return null;
        };
        const own = gpa.dupe(u8, key) catch {
            gpa.destroy(s);
            sw.release();
            return null;
        };
        s.* = .{ .set = set, .head_tier = set.of(key), .key = own, .info = info, .sw = sw, .index = first, .fed = first * info.block_bytes };
        return s;
    }

    /// The store block `index` of `key` (in `info`) goes to: its block
    /// key's (`bk`), so one object's blocks spread over the stores.
    fn blockTier(set: *const DiskSet, bk: []const u8, key: []const u8) *DiskTier {
        if (set.tiers[0].opts.blocks_with_head) return set.of(key);
        return set.of(bk);
    }

    fn beginBlock(set: *DiskSet, key: []const u8, info: format.SliceInfo, index: u64, sw: *disk_tier.SliceWrite) ?*disk_tier.Stream {
        const bk = format.blockKey(set.gpa, key, info.id, index) catch return null;
        defer set.gpa.free(bk);
        return set.blockTier(bk, key).beginBlock(bk, key, info, index, sw);
    }

    /// Block `index` of the sliced object `sl`, to be sent a fragment at
    /// a time (`OnDisk`, in `arena`), or null: not there, or damaged.
    pub fn block(set: *DiskSet, arena: std.mem.Allocator, sl: *const disk_tier.Sliced, index: u64) error{OutOfMemory}!?disk_tier.OnDisk {
        const bk = try format.blockKey(arena, sl.key, sl.info.id, index);
        const t = set.blockTier(bk, sl.key);
        const got = t.store.getBlock(arena, sl.key, sl.info, index) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                _ = t.counters.read_failures.fetchAdd(1, .monotonic);
                storm.print("burrow: disk: reading block {d} of {s}: {s}\n", .{ index, sl.key, @errorName(err) });
                return null;
            },
        };
        const f = got orelse {
            _ = t.counters.blocks_missing.fetchAdd(1, .monotonic);
            return null;
        };
        _ = t.counters.block_reads.fetchAdd(1, .monotonic);
        return .{ .tier = t, .pos = f.pos, .body_pos = f.body_pos, .hash = f.hash, .len = f.body_len, .frags = f.frags };
    }

    /// Whether the index of its store has block `index` of `sl` (not
    /// read: `block` checks it). Counted if not.
    pub fn hasBlock(set: *DiskSet, arena: std.mem.Allocator, sl: *const disk_tier.Sliced, index: u64) error{OutOfMemory}!bool {
        const bk = try format.blockKey(arena, sl.key, sl.info.id, index);
        const t = set.blockTier(bk, sl.key);
        if (t.store.hasBlock(sl.key, sl.info, index)) return true;
        _ = t.counters.blocks_missing.fetchAdd(1, .monotonic);
        return false;
    }

    /// Whether an object of `len` bytes may be streamed (`DiskTier.streamable`;
    /// the stores' options are the same).
    pub fn streamable(set: *DiskSet, len: u64) bool {
        return set.tiers[0].streamable(len);
    }

    pub fn drop(set: *DiskSet, key: []const u8) Ticket {
        const i = set.tierOf(key);
        return .{ .tier = i, .n = set.tiers[i].drop(key) };
    }

    pub fn awaitTombstone(set: *DiskSet, ticket: Ticket) void {
        if (ticket.n == 0) return;
        set.tiers[ticket.tier].awaitTombstone(ticket.n);
    }

    pub fn find(set: *DiskSet, key: []const u8) error{OutOfMemory}!?Hit {
        return set.of(key).find(key);
    }

    /// `DiskTier.findWithin`.
    pub fn findWithin(set: *DiskSet, key: []const u8, limit: u64) error{OutOfMemory}!?Hit {
        return set.of(key).findWithin(key, limit);
    }

    /// `DiskTier.peek`.
    pub fn peek(set: *DiskSet, key: []const u8) error{OutOfMemory}!?*CacheObj {
        return set.of(key).peek(key);
    }

    /// `DiskTier.has`.
    pub fn has(set: *DiskSet, key: []const u8) bool {
        return set.of(key).has(key);
    }

    /// The most blocks `blocksStored` looks for: 1 TiB of 4 MiB ones. A
    /// parent may say a response is far longer than any store.
    const max_looked = 256 * 1024;

    /// How many of `sl`'s blocks the stores' indexes have: not read, nor
    /// counted in the stats. Null: too many to look for.
    pub fn blocksStored(set: *DiskSet, sl: *const disk_tier.Sliced) error{OutOfMemory}!?u64 {
        if (max_looked < sl.info.blocks()) return null;
        var n: u64 = 0;
        for (0..sl.info.blocks()) |i| {
            const bk = try format.blockKey(set.gpa, sl.key, sl.info.id, i);
            defer set.gpa.free(bk);
            n += @intFromBool(set.blockTier(bk, sl.key).store.hasBlock(sl.key, sl.info, i));
        }
        return n;
    }

    /// `DiskTier.renew`, for `obj` served from memory: in the store it was
    /// read from or written to, which is the key's.
    pub fn renew(set: *DiskSet, key: []const u8, obj: *CacheObj) void {
        const i = obj.in_store.store.load(.monotonic);
        if (i < set.tiers.len) set.tiers[i].renew(key, obj);
    }

    pub fn promote(set: *DiskSet, key: []const u8, hit: Hit, mem: anytype) void {
        set.of(key).promote(key, hit, mem);
    }

    pub fn lookup(set: *DiskSet, key: []const u8) !?*CacheObj {
        return set.of(key).lookup(key);
    }

    /// The stores' stats added up; `recovery` is the first store's
    /// (`storeStats` has each one's).
    pub fn stats(set: *DiskSet) DiskTier.Stats {
        var sum = set.tiers[0].stats();
        for (set.tiers[1..]) |t| {
            const s = t.stats();
            inline for (@typeInfo(DiskTier.Stats).@"struct".field_names) |name| {
                if (@FieldType(DiskTier.Stats, name) == u64) {
                    if (comptime std.mem.eql(u8, name, "checkpoint_longest_hold_us"))
                        @field(sum, name) = @max(@field(sum, name), @field(s, name))
                    else
                        @field(sum, name) += @field(s, name);
                }
            }
        }
        return sum;
    }

    pub const StoreStats = struct {
        path: []const u8,
        store_id: []const u8,
        stats: DiskTier.Stats,
    };

    /// Each store's stats, in `arena`.
    pub fn storeStats(set: *DiskSet, arena: std.mem.Allocator) error{OutOfMemory}![]const StoreStats {
        const out = try arena.alloc(StoreStats, set.tiers.len);
        for (set.tiers, set.paths, out) |t, p, *o| o.* = .{
            .path = p,
            .store_id = try std.fmt.allocPrint(arena, "{x}", .{&t.store.sb.store_id}),
            .stats = t.stats(),
        };
        return out;
    }
};

// ----------------------------------------------------------- state file

/// The set's state file (`.disk.state`): which generation the set last
/// ran with, and its members. Text:
///
///     burrow disk set 1
///     set <32 hex digits>
///     gen <decimal>
///     member <32 hex digits>     (one line each)
pub const StateFile = struct {
    set_id: format.StoreId,
    gen: u64,
    members: []const format.StoreId,
};

const state_header = "burrow disk set 1";

pub fn readStateFile(io: Io, arena: std.mem.Allocator, path: []const u8) (error{ BadStateFile, OutOfMemory } || Io.Dir.ReadFileAllocError)!StateFile {
    const text = try Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(64 * 1024));
    var lines = std.mem.splitScalar(u8, text, '\n');
    if (!std.mem.eql(u8, lines.next() orelse "", state_header)) return error.BadStateFile;
    var out: StateFile = .{ .set_id = undefined, .gen = 0, .members = &.{} };
    var have_set = false;
    var have_gen = false;
    var members: std.ArrayList(format.StoreId) = .empty;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse return error.BadStateFile;
        const word = line[0..sp];
        const val = line[sp + 1 ..];
        if (std.mem.eql(u8, word, "set")) {
            out.set_id = parseId(val) orelse return error.BadStateFile;
            have_set = true;
        } else if (std.mem.eql(u8, word, "gen")) {
            out.gen = std.fmt.parseInt(u64, val, 10) catch return error.BadStateFile;
            have_gen = true;
        } else if (std.mem.eql(u8, word, "member")) {
            try members.append(arena, parseId(val) orelse return error.BadStateFile);
        } else return error.BadStateFile;
    }
    if (!have_set or !have_gen or out.gen == 0 or format.max_count < out.gen or members.items.len == 0) return error.BadStateFile;
    out.members = members.items;
    return out;
}

fn parseId(hex: []const u8) ?format.StoreId {
    var id: format.StoreId = undefined;
    if (hex.len != 32) return null;
    _ = std.fmt.hexToBytes(&id, hex) catch return null;
    return id;
}

/// Writes the state file whole, synced, in place of the old one (by a
/// rename), and syncs its directory.
pub fn writeStateFile(io: Io, arena: std.mem.Allocator, path: []const u8, sf: StateFile) !void {
    var w: std.Io.Writer.Allocating = .init(arena);
    try w.writer.print("{s}\nset {x}\ngen {d}\n", .{ state_header, &sf.set_id, sf.gen });
    for (sf.members) |id| try w.writer.print("member {x}\n", .{&id});
    const dir_path = std.fs.path.dirname(path) orelse ".";
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{});
    defer dir.close(io);
    var af = try dir.createFileAtomic(io, std.fs.path.basename(path), .{ .replace = true, .permissions = @import("disk/format.zig").owner_only });
    defer af.deinit(io);
    try af.file.writeStreamingAll(io, w.written());
    try af.file.sync(io);
    try af.replace(io);
    // The rename lasts once the directory is synced. (Lost to a power cut,
    // the file falls back a generation, and the stores past it are
    // emptied at the next start.)
    syncDir(arena, dir_path);
}

/// fsync on a directory (best effort): `Io.Dir` handles are O_PATH.
fn syncDir(arena: std.mem.Allocator, path: []const u8) void {
  const z = arena.dupeSentinel(u8, path, 0) catch return;
  const fd = std.posix.openatZ(std.posix.AT.FDCWD, z, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0) catch return;
  defer _ = std.c.close(fd);
  _ = std.c.fsync(fd);
}

/// Whether two lists of store ids hold the same ids.
fn sameMembers(a: []const format.StoreId, b: []const format.StoreId) bool {
    if (a.len != b.len) return false;
    for (a) |x| {
        for (b) |y| {
            if (std.mem.eql(u8, &x, &y)) break;
        } else return false;
    }
    return true;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

/// Stores in a temporary directory, all of one set.
const TestStores = struct {
    tmp: testing.TmpDir,
    dir: [:0]u8,
    set_id: ?format.StoreId = null,
    arena: std.heap.ArenaAllocator,

    fn init() !TestStores {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        return .{ .tmp = tmp, .dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator), .arena = .init(testing.allocator) };
    }

    fn deinit(ts: *TestStores) void {
        ts.arena.deinit();
        testing.allocator.free(ts.dir);
        ts.tmp.cleanup();
    }

    /// Formats `name` (`mib` MiB) into the set; returns its path.
    fn add(ts: *TestStores, name: []const u8, mib: u64) ![]const u8 {
        const sb = try disk.store.formatStore(testing.io, ts.tmp.dir, name, mib << 20, .{ .avg_object_bytes = 4096, .set_id = ts.set_id });
        ts.set_id = sb.set_id;
        return ts.path(name);
    }

    fn path(ts: *TestStores, name: []const u8) ![]const u8 {
        return std.fs.path.join(ts.arena.allocator(), &.{ ts.dir, name });
    }

    fn open(ts: *TestStores, paths: []const []const u8, ctl: DiskSet.Controls) !*DiskSet {
        return ts.openOpts(paths, ctl, .{ .checkpoint_interval_s = 0 });
    }

    fn openOpts(ts: *TestStores, paths: []const []const u8, ctl: DiskSet.Controls, opts: disk_tier.Options) !*DiskSet {
        var why: []const u8 = "";
        return DiskSet.openWith(testing.allocator, testing.io, ts.arena.allocator(), paths, try ts.path("set.state"), opts, ctl, &why);
    }
};

fn testObj(body: []const u8) !*CacheObj {
    return CacheObj.create(testing.allocator, .{
        .body = body,
        .req_fields = &.{},
        .resp_fields = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
        .code = 200,
        .origin_code = 200,
        .proxy = "",
        .request_time = 100,
        .response_time = 101,
        .storable = true,
    });
}

/// Keeps `body` under `key` and waits for its store to write it.
fn keepWritten(set: *DiskSet, key: []const u8, body: []const u8) !void {
    const t = set.tiers[set.tierOf(key)];
    const before = t.counters.written.load(.acquire);
    const o = try testObj(body);
    defer o.release();
    set.keep(key, o);
    for (0..400) |_| {
        if (t.counters.written.load(.acquire) > before) return;
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    return error.NeverWritten;
}

/// The body stored for `key`, if any (`out` holds it).
fn bodyOf(set: *DiskSet, key: []const u8, out: []u8) !?[]const u8 {
    const obj = try set.lookup(key) orelse return null;
    defer obj.release();
    @memcpy(out[0..obj.body.len], obj.body);
    return out[0..obj.body.len];
}

fn keyName(buf: []u8, i: usize) []const u8 {
    return std.fmt.bufPrint(buf, "GET:http://k/{d}", .{i}) catch unreachable;
}

test "keys are spread by size, and a store added or removed moves only its share" {
    var ts = try TestStores.init();
    defer ts.deinit();
    const a = try ts.add("a", 8);
    const b = try ts.add("b", 8);
    const c = try ts.add("c", 16);
    const d = try ts.add("d", 8);
    const n = 20_000;
    var buf: [64]u8 = undefined;
    // Each key's store, by path, under each set of members.
    const owners = struct {
        fn of(set: *DiskSet, out: [][]const u8) void {
            var kb: [64]u8 = undefined;
            for (out, 0..) |*o, i| o.* = set.paths[set.tierOf(keyName(&kb, i))];
        }
    };
    const abc = try testing.allocator.alloc([]const u8, n);
    defer testing.allocator.free(abc);
    const abcd = try testing.allocator.alloc([]const u8, n);
    defer testing.allocator.free(abcd);
    const acd = try testing.allocator.alloc([]const u8, n);
    defer testing.allocator.free(acd);
    {
        const set = try ts.open(&.{ a, b, c }, .{});
        defer set.stop();
        owners.of(set, abc);
    }
    var on_c: usize = 0;
    var on_a: usize = 0;
    for (abc) |p| {
        if (std.mem.eql(u8, p, c)) on_c += 1;
        if (std.mem.eql(u8, p, a)) on_a += 1;
    }
    // c is twice the size of a or b: about half the keys (within 5%).
    try testing.expect(on_c > n * 45 / 100 and on_c < n * 55 / 100);
    try testing.expect(on_a > n * 20 / 100 and on_a < n * 30 / 100);
    {
        const set = try ts.open(&.{ a, b, c, d }, .{});
        defer set.stop();
        owners.of(set, abcd);
    }
    // Adding d: only keys that go to d move, about its share (8 of 40).
    var moved: usize = 0;
    for (abc, abcd) |was, now| if (!std.mem.eql(u8, was, now)) {
        try testing.expectEqualStrings(d, now);
        moved += 1;
    };
    try testing.expect(moved > n * 15 / 100 and moved < n * 25 / 100);
    {
        const set = try ts.open(&.{ a, c, d }, .{});
        defer set.stop();
        owners.of(set, acd);
    }
    // Removing b: exactly b's keys move.
    for (abcd, acd) |was, now| {
        if (std.mem.eql(u8, was, b)) try testing.expect(!std.mem.eql(u8, now, b)) else try testing.expectEqualStrings(was, now);
    }
    _ = &buf;
}

test "a copy kept from before a change of members never comes back" {
    for ([_]bool{ false, true }) |control| {
        var ts = try TestStores.init();
        defer ts.deinit();
        const a = try ts.add("a", 8);
        const b = try ts.add("b", 8);
        // A key that is b's with both, and so a's alone.
        var kb: [64]u8 = undefined;
        var key: []const u8 = undefined;
        {
            const set = try ts.open(&.{ a, b }, .{});
            defer set.stop();
            var i: usize = 0;
            while (true) : (i += 1) {
                key = keyName(&kb, i);
                if (set.tierOf(key) == 1) break;
            }
        }
        var out: [64]u8 = undefined;
        {
            // a alone: version 1 goes to a.
            const set = try ts.open(&.{a}, .{ .keep_all = control });
            defer set.stop();
            try keepWritten(set, key, "version 1");
        }
        {
            // With b, the key is b's: version 2 there, then invalidated.
            const set = try ts.open(&.{ a, b }, .{ .keep_all = control });
            defer set.stop();
            try testing.expectEqual(null, try bodyOf(set, key, &out));
            if (!control) try testing.expectEqual(1, set.report.members[0].dropped);
            try keepWritten(set, key, "version 2");
            try testing.expectEqualStrings("version 2", (try bodyOf(set, key, &out)).?);
            set.awaitTombstone(set.drop(key));
        }
        // a alone again: the key is a's, and a must not have version 1.
        const set = try ts.open(&.{a}, .{ .keep_all = control });
        defer set.stop();
        const got = try bodyOf(set, key, &out);
        if (control) {
            try testing.expectEqualStrings("version 1", got.?);
        } else try testing.expectEqual(null, got);
    }
}

test "a store left out is emptied when it comes back" {
    var ts = try TestStores.init();
    defer ts.deinit();
    const a = try ts.add("a", 8);
    const b = try ts.add("b", 8);
    var kb: [64]u8 = undefined;
    var out: [64]u8 = undefined;
    var b_key: []const u8 = undefined;
    var b_buf: [64]u8 = undefined;
    {
        const set = try ts.open(&.{ a, b }, .{});
        defer set.stop();
        try testing.expect(set.report.changed);
        var i: usize = 0;
        while (true) : (i += 1) {
            const k = keyName(&kb, i);
            if (set.tierOf(k) == 1) {
                b_key = b_buf[0..k.len];
                @memcpy(b_buf[0..k.len], k);
                break;
            }
        }
        try keepWritten(set, b_key, "on b");
        try testing.expectEqualStrings("on b", (try bodyOf(set, b_key, &out)).?);
    }
    {
        // Nothing changed: the same members, the same generation.
        const set = try ts.open(&.{ a, b }, .{});
        defer set.stop();
        try testing.expect(!set.report.changed);
        try testing.expectEqualStrings("on b", (try bodyOf(set, b_key, &out)).?);
    }
    {
        // b missing: started without it.
        const set = try ts.open(&.{ a, try ts.path("missing") }, .{});
        defer set.stop();
        try testing.expectEqual(1, set.tiers.len);
        try testing.expectEqualStrings("FileNotFound", set.report.members[1].failed.?);
        try testing.expect(set.report.changed);
    }
    // b back, having missed a generation: emptied.
    const set = try ts.open(&.{ a, b }, .{});
    defer set.stop();
    try testing.expect(set.report.members[1].emptied);
    try testing.expectEqual(0, set.tiers[1].store.count());
    try testing.expectEqual(null, try bodyOf(set, b_key, &out));
}

test "a store of another set or cache refuses the set; none opened refuses it" {
    var ts = try TestStores.init();
    defer ts.deinit();
    const a = try ts.add("a", 8);
    _ = try disk.store.formatStore(testing.io, ts.tmp.dir, "other", 8 << 20, .{ .avg_object_bytes = 4096 });
    _ = try disk.store.formatStore(testing.io, ts.tmp.dir, "media", 8 << 20, .{ .avg_object_bytes = 4096, .label = "media", .set_id = ts.set_id });
    var why: []const u8 = "";
    const ar = ts.arena.allocator();
    try testing.expectError(error.OtherSet, DiskSet.open(testing.allocator, testing.io, ar, &.{ a, try ts.path("other") }, null, .{}, &why));
    try testing.expect(std.mem.indexOf(u8, why, "format it with -set") != null);
    try testing.expectError(error.WrongCache, DiskSet.open(testing.allocator, testing.io, ar, &.{ a, try ts.path("media") }, null, .{}, &why));
    try testing.expectError(error.NoStore, DiskSet.open(testing.allocator, testing.io, ar, &.{ try ts.path("x"), try ts.path("y") }, null, .{}, &why));
    try testing.expect(std.mem.indexOf(u8, why, "(FileNotFound)") != null);
}

test "a set refused after a store was passed: the passed file is closed, its lock let go" {
    var ts = try TestStores.init();
    defer ts.deinit();
    const a = try ts.add("a", 8);
    _ = try disk.store.formatStore(testing.io, ts.tmp.dir, "other", 8 << 20, .{ .avg_object_bytes = 4096 });
    // As a burrow handing over passes it: open and locked.
    const f = try ts.tmp.dir.openFile(testing.io, "a", .{ .mode = .read_write, .lock = .exclusive, .lock_nonblocking = true });
    try testing.expect(disk.store.lockHeld(testing.io, Io.Dir.cwd(), a));
    var why: []const u8 = "";
    const passed = [_]?DiskSet.Passed{ .{ .file = f, .limit = null }, null };
    try testing.expectError(error.OtherSet, DiskSet.openPassed(testing.allocator, testing.io, ts.arena.allocator(), &.{ a, try ts.path("other") }, &passed, null, .{}, false, &why));
    try testing.expect(!disk.store.lockHeld(testing.io, Io.Dir.cwd(), a));
}

test "stores opened at once: of several in use, the first in path order is the one named" {
    var ts = try TestStores.init();
    defer ts.deinit();
    const a = try ts.add("a", 8);
    const b = try ts.add("b", 8);
    const c = try ts.add("c", 8);
    const fb = try ts.tmp.dir.openFile(testing.io, "b", .{ .mode = .read_write, .lock = .exclusive, .lock_nonblocking = true });
    defer fb.close(testing.io);
    const fc = try ts.tmp.dir.openFile(testing.io, "c", .{ .mode = .read_write, .lock = .exclusive, .lock_nonblocking = true });
    defer fc.close(testing.io);
    const ar = ts.arena.allocator();
    for ([_][3][]const u8{ .{ a, b, c }, .{ a, c, b } }) |order| {
        for (0..5) |_| {
            var why: []const u8 = "";
            try testing.expectError(error.InUse, DiskSet.openOrInUse(testing.allocator, testing.io, ar, &order, try ts.path("set.state"), .{}, false, &why));
            try testing.expect(std.mem.indexOf(u8, why, order[1]) != null);
        }
        // Every store opened was closed again: a is free.
        try testing.expect(!disk.store.lockHeld(testing.io, Io.Dir.cwd(), a));
    }
}

test "stores used before sets keep their entries only if one alone has any" {
    for ([_]bool{ false, true }) |both| {
        var ts = try TestStores.init();
        defer ts.deinit();
        const a = try ts.add("a", 8);
        const b = try ts.add("b", 8);
        // Each written as a tier of its own, as before sets: generation 0.
        for ([_][]const u8{ a, b }, 0..) |p, i| {
            if (i == 1 and !both) break;
            const t = try DiskTier.open(testing.allocator, testing.io, p, .{ .checkpoint_interval_s = 0 });
            defer t.stop();
            const o = try testObj("old");
            defer o.release();
            t.keep("GET:http://k/old", o);
        }
        const set = try ts.open(&.{ a, b }, .{});
        defer set.stop();
        try testing.expectEqual(1, set.gen);
        try testing.expect(set.report.members[0].emptied == both);
        if (both) try testing.expectEqual(0, set.tiers[0].store.count() + set.tiers[1].store.count());
    }
}

/// Random changes of members, stores and drops, with crashes (closing
/// without a checkpoint, and in the middle of a change of members), against
/// a model of each key's newest version: a lookup finds that version or
/// nothing, never another. Returns how many lookups found an older one.
fn modelRun(seed: u64, ctl: DiskSet.Controls, with_state: bool) !usize {
    var ts = try TestStores.init();
    defer ts.deinit();
    const paths = [_][]const u8{ try ts.add("a", 8), try ts.add("b", 8), try ts.add("c", 16) };
    var prng: std.Random.DefaultPrng = .init(seed);
    const r = prng.random();
    const keys = 24;
    // Each key's newest version (0: dropped or never kept).
    var newest: [keys]u32 = @splat(0);
    var version: u32 = 0;
    var stale: usize = 0;
    var kb: [64]u8 = undefined;
    var out: [64]u8 = undefined;
    var vb: [32]u8 = undefined;
    for (0..30) |_| {
        // A random non-empty set of members, in a random order.
        var chosen: std.ArrayList([]const u8) = .empty;
        defer chosen.deinit(testing.allocator);
        while (chosen.items.len == 0) {
            for (paths) |p| if (r.boolean()) try chosen.append(testing.allocator, p);
        }
        r.shuffle([]const u8, chosen.items);
        var c = ctl;
        if (r.uintLessThan(u8, 6) == 0) c.crash_after = r.uintLessThan(usize, chosen.items.len + 1);
        var why: []const u8 = "";
        const crash = r.boolean();
        const set = DiskSet.openWith(testing.allocator, testing.io, ts.arena.allocator(), chosen.items, if (with_state) try ts.path("set.state") else null, .{
            .checkpoint_interval_s = 0,
            .no_stop_checkpoint = crash,
            .abandon_on_stop = crash,
        }, c, &why) catch |err| switch (err) {
            error.Crashed => continue,
            else => return err,
        };
        defer set.stop();
        for (0..20) |_| {
            const k = r.uintLessThan(usize, keys);
            const key = keyName(&kb, k);
            switch (r.uintLessThan(u8, 3)) {
                0 => {
                    version += 1;
                    try keepWritten(set, key, std.fmt.bufPrint(&vb, "v{d}", .{version}) catch unreachable);
                    newest[k] = version;
                },
                1 => {
                    set.awaitTombstone(set.drop(key));
                    newest[k] = 0;
                },
                else => {},
            }
        }
        for (0..keys) |k| {
            const got = try bodyOf(set, keyName(&kb, k), &out) orelse continue;
            const want = std.fmt.bufPrint(&vb, "v{d}", .{newest[k]}) catch unreachable;
            if (newest[k] == 0 or !std.mem.eql(u8, got, want)) stale += 1;
        }
    }
    return stale;
}

test "model: never an older or dropped version, whatever the members and crashes" {
    for ([_]u64{ 1, 2, 3, 4, 5, 6 }) |seed| try testing.expectEqual(0, try modelRun(seed, .{}, true));
    // Negative controls: without dropping what is no longer a store's, or
    // without the state file, older versions come back.
    for ([_]struct { DiskSet.Controls, bool }{ .{ .{ .keep_all = true }, true }, .{ .{ .no_state_ok = true }, false } }) |c| {
        var stale: usize = 0;
        for ([_]u64{ 1, 2, 3, 4, 5, 6 }) |seed| stale += try modelRun(seed, c[0], c[1]);
        try testing.expect(stale > 0);
    }
}

test "a lost state file empties every store; one of another set refuses" {
    var ts = try TestStores.init();
    defer ts.deinit();
    const a = try ts.add("a", 8);
    const b = try ts.add("b", 8);
    var out: [64]u8 = undefined;
    {
        const set = try ts.open(&.{ a, b }, .{});
        defer set.stop();
        try keepWritten(set, "GET:http://k/1", "one");
    }
    const st = try readStateFile(testing.io, ts.arena.allocator(), try ts.path("set.state"));
    try testing.expectEqual(1, st.gen);
    try testing.expectEqual(2, st.members.len);
    try ts.tmp.dir.deleteFile(testing.io, "set.state");
    {
        const set = try ts.open(&.{ a, b }, .{});
        defer set.stop();
        try testing.expect(set.report.state_lost);
        try testing.expectEqual(null, try bodyOf(set, "GET:http://k/1", &out));
        try testing.expectEqual(2, set.gen);
    }
    // A state file of another set.
    var other = st;
    other.set_id = @splat(9);
    other.gen = 2;
    try writeStateFile(testing.io, ts.arena.allocator(), try ts.path("set.state"), other);
    try testing.expectError(error.OtherSet, ts.open(&.{ a, b }, .{}));
    // One whose generation no set reaches: the next would wrap.
    other = st;
    other.gen = std.math.maxInt(u64);
    try writeStateFile(testing.io, ts.arena.allocator(), try ts.path("set.state"), other);
    try testing.expectError(error.StateFile, ts.open(&.{ a, b }, .{}));
    // One that is not one.
    try ts.tmp.dir.writeFile(testing.io, .{ .sub_path = "set.state", .data = "nonsense\n" });
    try testing.expectError(error.StateFile, ts.open(&.{ a, b }, .{}));
}

test "a key's store goes by its tag alone, all a store's table keeps" {
    var nodes: [4]DiskSet.Node = undefined;
    for (&nodes, 0..) |*n, i| n.* = .{ .seed = 0x9e37 * (i + 1), .weight = @floatFromInt(1 + i) };
    var prng: std.Random.DefaultPrng = .init(11);
    const r = prng.random();
    var moved: usize = 0;
    for (0..1000) |_| {
        const h = r.int(KeyHash);
        // The same tag, the rest of the hash another.
        const h2 = h ^ (@as(KeyHash, r.int(u96) | 1) << 32);
        try testing.expectEqual(DiskSet.nodeOf(&nodes, h), DiskSet.nodeOf(&nodes, h2));
        // Negative control: by the hash's top bits, as before, the two
        // often go to different stores, which a walk of the table could
        // not tell.
        moved += @intFromBool(byTop(&nodes, h) != byTop(&nodes, h2));
    }
    try testing.expect(100 < moved);
}

fn byTop(nodes: []const DiskSet.Node, h: KeyHash) u32 {
    const k: u64 = @truncate(h >> 64);
    var best: u32 = 0;
    var best_score: f64 = -1;
    for (nodes, 0..) |n, i| {
        const sc = n.score(k);
        if (best_score < sc) {
            best = @intCast(i);
            best_score = sc;
        }
    }
    return best;
}

/// A key that is the first store's under each of `sets` (placement needs
/// no open: the nodes come from the superblocks), in `buf`.
fn keyOfFirst(sets: []const []const []const u8, buf: []u8) ![]const u8 {
    var i: usize = 0;
    next: while (true) : (i += 1) {
        const k = keyName(buf, i);
        for (sets) |paths| {
            var nodes: [8]DiskSet.Node = undefined;
            for (paths, 0..) |p, j| nodes[j] = .of(try disk.store.readSuperblock(testing.io, Io.Dir.cwd(), p));
            if (DiskSet.nodeOf(nodes[0..paths.len], disk.store.keyHash(k)) != 0) continue :next;
        }
        return k;
    }
}

test "a crashed change and a later one that reach the same generation don't mix" {
    // State G with {a, b}; a alone crashes after taking G+1; b alone
    // commits G+1 and drops a key that is a's with both; then {a, b}.
    var ts = try TestStores.init();
    defer ts.deinit();
    const a = try ts.add("a", 8);
    const b = try ts.add("b", 8);
    var kb: [64]u8 = undefined;
    const key = try keyOfFirst(&.{&.{ a, b }}, &kb);
    var out: [64]u8 = undefined;
    {
        const set = try ts.open(&.{ a, b }, .{});
        defer set.stop();
        try keepWritten(set, key, "old");
    }
    try testing.expectError(error.Crashed, ts.open(&.{a}, .{ .crash_after = 1 }));
    {
        const set = try ts.open(&.{b}, .{});
        defer set.stop();
        set.awaitTombstone(set.drop(key));
    }
    const set = try ts.open(&.{ a, b }, .{});
    defer set.stop();
    try testing.expectEqual(null, try bodyOf(set, key, &out));
}

test "a store two crashed changes left one past the state file is not kept" {
    // A crashed change leaves a at G+1; another, a and c, crashes too and
    // leaves a at G+2; b alone commits G+1 and drops a key a holds; then
    // {a, b}: a is one past the state file.
    var ts = try TestStores.init();
    defer ts.deinit();
    const a = try ts.add("a", 8);
    const b = try ts.add("b", 8);
    const c = try ts.add("c", 8);
    var kb: [64]u8 = undefined;
    const key = try keyOfFirst(&.{ &.{ a, b }, &.{ a, c } }, &kb);
    var out: [64]u8 = undefined;
    {
        const set = try ts.open(&.{ a, b }, .{});
        defer set.stop();
        try keepWritten(set, key, "old");
    }
    try testing.expectError(error.Crashed, ts.open(&.{a}, .{ .crash_after = 1 }));
    try testing.expectError(error.Crashed, ts.open(&.{ a, c }, .{ .crash_after = 1 }));
    {
        const set = try ts.open(&.{b}, .{});
        defer set.stop();
        set.awaitTombstone(set.drop(key));
    }
    const set = try ts.open(&.{ a, b }, .{});
    defer set.stop();
    try testing.expectEqual(null, try bodyOf(set, key, &out));
}

test "a store that ran in a set of several, opened without the state file, refuses" {
    var ts = try TestStores.init();
    defer ts.deinit();
    const a = try ts.add("a", 8);
    const b = try ts.add("b", 8);
    {
        const set = try ts.open(&.{ a, b }, .{});
        defer set.stop();
    }
    var why: []const u8 = "";
    try testing.expectError(error.StateFile, DiskSet.open(testing.allocator, testing.io, ts.arena.allocator(), &.{a}, null, .{}, &why));
    try testing.expect(std.mem.indexOf(u8, why, "give the set's .disk.state") != null);
    // A store that only ever ran alone needs none.
    const c = try ts.add("c", 8);
    for (0..2) |_| {
        const set = try DiskSet.open(testing.allocator, testing.io, ts.arena.allocator(), &.{c}, null, .{ .checkpoint_interval_s = 0 }, &why);
        set.stop();
    }
}

test "check: refuses what open refuses, with the same words, and takes what it takes" {
    var ts = try TestStores.init();
    defer ts.deinit();
    const ar = ts.arena.allocator();
    const io = testing.io;
    const a = try ts.add("a", 8);
    const b = try ts.add("b", 8);
    const Both = struct {
        /// The words both refuse with, or null if both take it.
        fn say(arena: std.mem.Allocator, paths: []const []const u8, state: ?[]const u8) !?[]const u8 {
            const opts: disk_tier.Options = .{ .checkpoint_interval_s = 0 };
            var checked: []const u8 = "";
            var opened: []const u8 = "";
            const c = DiskSet.check(testing.io, arena, paths, state, opts, &checked);
            const set = DiskSet.open(testing.allocator, testing.io, arena, paths, state, opts, &opened) catch |err| {
                try testing.expectError(err, c);
                try testing.expectEqualStrings(opened, checked);
                return checked;
            };
            set.stop();
            try c;
            return null;
        }
        fn has(words: ?[]const u8, part: []const u8) !void {
            try testing.expect(std.mem.indexOf(u8, words orelse return error.Taken, part) != null);
        }
        fn chmod(arena: std.mem.Allocator, path: []const u8, mode: std.posix.mode_t) !void {
            const rc = std.c.chmod(try arena.dupeSentinel(u8, path, 0), mode);
            if (rc != 0) return error.Chmod;
        }
    };
    const state = try ts.path("dir/set.state");
    // No directory for the state file; then one.
    try Both.has(try Both.say(ar, &.{ a, b }, state), "writing the set's state file");
    try ts.tmp.dir.createDir(io, "dir", .default_dir);
    try testing.expectEqual(null, try Both.say(ar, &.{ a, b }, state));
    // One that ran in a set of two, alone and without the file.
    try Both.has(try Both.say(ar, &.{a}, null), "give the set's .disk.state");
    // A store cut short: refused alone, left out of two.
    const c = try ts.add("c", 8);
    {
        const f = try ts.tmp.dir.openFile(io, "c", .{ .mode = .read_write });
        defer f.close(io);
        try f.setLength(io, 1 << 20);
    }
    try Both.has(try Both.say(ar, &.{c}, null), "(Truncated)");
    try testing.expectEqual(null, try Both.say(ar, &.{ a, b, c }, state));
    // Root may write these all the same.
    if (std.c.geteuid() == 0) return;
    const dir = try ts.path("dir");
    try Both.chmod(ar, dir, 0o555);
    defer Both.chmod(ar, dir, 0o755) catch {};
    // The file is written only if the stores are not those it ran with.
    try testing.expectEqual(null, try Both.say(ar, &.{ a, b }, state));
    try Both.has(try Both.say(ar, &.{a}, state), "writing the set's state file");
    try Both.chmod(ar, dir, 0o755);
    const d = try ts.add("d", 8);
    try Both.chmod(ar, d, 0o444);
    try Both.has(try Both.say(ar, &.{d}, null), "(AccessDenied)");
    try testing.expectEqual(null, try Both.say(ar, &.{ a, b, d }, state));
}

test "a tier opening in the background: a key changed meanwhile is dropped from it before its first find" {
    const DiskSlot = @import("disk_slot.zig").DiskSlot;
    for ([_]bool{ false, true }) |control| {
        var ts = try TestStores.init();
        defer ts.deinit();
        const a = try ts.add("a", 8);
        {
            const set = try ts.open(&.{a}, .{});
            defer set.stop();
            try keepWritten(set, "GET:http://k/changed", "old copy");
            try keepWritten(set, "GET:http://k/same", "kept");
        }
        var slot: DiskSlot = .init(testing.allocator, testing.io);
        defer slot.deinit();
        // While it opens: a keep or drop of the key is noted, and the
        // tier is not there.
        if (!control) try testing.expect(slot.getOrNote("GET:http://k/changed") == null);
        try testing.expect(slot.get() == null);
        const set = try ts.open(&.{a}, .{});
        defer set.stop();
        try testing.expectEqual(DiskSlot.Published.published, slot.publish(set));
        try testing.expect(slot.get() == set);
        var out: [64]u8 = undefined;
        try testing.expectEqualStrings("kept", (try bodyOf(set, "GET:http://k/same", &out)).?);
        const got = try bodyOf(set, "GET:http://k/changed", &out);
        if (control) {
            // Not noted: the old copy would be served.
            try testing.expectEqualStrings("old copy", got.?);
        } else try testing.expectEqual(null, got);
    }
}

test "a key changed while a tier opened is dropped by the next start, if a crash came before the tier opened" {
    const DiskSlot = @import("disk_slot.zig").DiskSlot;
    // Negative control: the keys noted in memory alone.
    for ([_]bool{ false, true }) |control| {
        var ts = try TestStores.init();
        defer ts.deinit();
        const a = try ts.add("a", 8);
        const noted = try ts.path("noted");
        {
            const set = try ts.open(&.{a}, .{});
            defer set.stop();
            try keepWritten(set, "GET:http://k/changed", "old copy");
            try keepWritten(set, "GET:http://k/same", "kept");
        }
        {
            var slot: DiskSlot = .init(testing.allocator, testing.io);
            defer slot.deinit();
            if (!control) slot.load(noted, ts.set_id.?);
            try testing.expect(slot.getOrNote("GET:http://k/changed") == null);
        }
        // Twice: the second finds it gone from the store, and no file.
        for (0..2) |_| {
            var slot: DiskSlot = .init(testing.allocator, testing.io);
            defer slot.deinit();
            if (!control) slot.load(noted, ts.set_id.?);
            const set = try ts.open(&.{a}, .{});
            defer set.stop();
            try testing.expectEqual(DiskSlot.Published.published, slot.publish(set));
            try testing.expectError(error.FileNotFound, ts.tmp.dir.statFile(testing.io, "noted", .{}));
            var out: [64]u8 = undefined;
            try testing.expectEqualStrings("kept", (try bodyOf(set, "GET:http://k/same", &out)).?);
            const got = try bodyOf(set, "GET:http://k/changed", &out);
            if (control) try testing.expectEqualStrings("old copy", got.?) else try testing.expectEqual(null, got);
        }
    }
}

test "a tier opening in the background that noted too much is emptied before its first find" {
    const DiskSlot = @import("disk_slot.zig").DiskSlot;
    for ([_]bool{ false, true }) |control| {
        var ts = try TestStores.init();
        defer ts.deinit();
        const a = try ts.add("a", 8);
        const b = try ts.add("b", 8);
        {
            const set = try ts.open(&.{ a, b }, .{});
            defer set.stop();
            try keepWritten(set, "GET:http://k/1", "old 1");
            try keepWritten(set, "GET:http://k/2", "old 2");
        }
        var slot: DiskSlot = .init(testing.allocator, testing.io);
        defer slot.deinit();
        slot.max_noted = 1;
        try testing.expect(slot.getOrNote("GET:http://k/1") == null);
        try testing.expect(slot.getOrNote("GET:http://k/2") == null);
        var out: [64]u8 = undefined;
        {
            const set = try ts.open(&.{ a, b }, .{});
            defer set.stop();
            try testing.expectEqual(DiskSlot.Published.must_empty, slot.publish(set));
            try testing.expect(slot.get() == null);
        }
        // Opened again emptied (control: not), then published.
        const set = try ts.open(&.{ a, b }, .{ .empty = !control });
        defer set.stop();
        try testing.expect(slot.publishEmptied(set));
        try testing.expect(slot.get() == set);
        for ([_][]const u8{ "GET:http://k/1", "GET:http://k/2" }) |k| {
            const got = try bodyOf(set, k, &out);
            if (control) try testing.expect(got != null) else try testing.expectEqual(null, got);
        }
        if (!control) try testing.expectEqual(cast(u64, 0), set.stats().objects);
    }
}

// docs/slicing.md, step 2: a sliced object written through a set.

fn sliceBody(buf: []u8) void {
    for (buf, 0..) |*x, i| x.* = @truncate(i * 13 + i / 4093);
}

/// Slices `body` under `key` in blocks of `block_bytes`, fed in uneven
/// bites, and writes its head; whether it was (every block filed, the
/// claim not canceled). `between` runs after the blocks, before the head.
fn sliceInto(set: *DiskSet, key: []const u8, body: []const u8, block_bytes: u32, between: ?*const fn (*DiskSet, []const u8) void) !bool {
    const s = set.beginSlice(testing.io, key, body.len, block_bytes) orelse return error.NotClaimed;
    defer s.destroy();
    var at: usize = 0;
    while (at < body.len) {
        const n = @min(9001, body.len - at);
        s.feed(body[at..][0..n]);
        at += n;
    }
    if (!s.settle(testing.io, true, 5000)) return false;
    if (between) |f| f(set, key);
    const head = try CacheObj.create(testing.allocator, .{
        .body = "",
        .req_fields = &.{},
        .resp_fields = &.{.{ .name = "ETag", .value = "\"v1\"" }},
        .code = 200,
        .origin_code = 200,
        .request_time = 100,
        .response_time = 101,
        .storable = true,
        .sliced = &.{ .info = s.info, .key = key },
    });
    defer head.release();
    const t = s.head_tier;
    const before = t.counters.heads_written.load(.acquire);
    if (!s.keepHead(head)) return false;
    for (0..400) |_| {
        if (before < t.counters.heads_written.load(.acquire)) return true;
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    return error.NeverWritten;
}

/// The sliced object `key` read back through its head and blocks, into
/// `out`; null if its head or a block is missing.
fn readSliced(set: *DiskSet, key: []const u8, out: []u8) !?[]const u8 {
    const hit = try set.find(key) orelse return null;
    defer hit.obj.release();
    const sl = hit.obj.sliced orelse return error.NotSliced;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var at: usize = 0;
    var i: u64 = 0;
    while (i < sl.info.blocks()) : (i += 1) {
        const od = try set.block(arena.allocator(), sl, i) orelse return null;
        const buf = try arena.allocator().alloc(u8, od.longestFragment());
        for (0..od.frags.len) |fi| {
            const piece = try od.readFragment(fi, buf);
            @memcpy(out[at..][0..piece.len], piece);
            at += piece.len;
        }
    }
    return out[0..at];
}

test "a sliced object's blocks spread over the stores, and its head finds them, after a restart too" {
    for ([_]bool{ false, true }) |control| {
        var ts = try TestStores.init();
        defer ts.deinit();
        const paths = [_][]const u8{ try ts.add("a", 8), try ts.add("b", 8), try ts.add("c", 8) };
        const opts: disk_tier.Options = .{ .checkpoint_interval_s = 0, .stream_piece_bytes = 16 * 1024, .blocks_with_head = control };
        const key = "GET:http://big/1";
        // 40 blocks and a short one: a store with none of them is a chance
        // of 3 * (2/3)^41, about one in 10^7.
        var body: [40 * 64 * 1024 + 1000]u8 = undefined;
        sliceBody(&body);
        var out: [body.len]u8 = undefined;
        {
            const set = try ts.openOpts(&paths, .{}, opts);
            defer set.stop();
            try testing.expect(try sliceInto(set, key, &body, 64 * 1024, null));
            try testing.expectEqualSlices(u8, &body, (try readSliced(set, key, &out)).?);
            // Control: every block in the head's store.
            const head_store = set.tierOf(key);
            for (set.tiers, 0..) |t, i| {
                const n = t.counters.blocks_written.load(.monotonic);
                if (control) try testing.expectEqual(@as(u64, if (i == head_store) 41 else 0), n) else try testing.expect(0 < n);
            }
        }
        const set = try ts.openOpts(&paths, .{}, opts);
        defer set.stop();
        try testing.expectEqualSlices(u8, &body, (try readSliced(set, key, &out)).?);
    }
}

test "a sliced object's head is not written if the key is dropped while its blocks are" {
    for ([_]bool{ false, true }) |control| {
        var ts = try TestStores.init();
        defer ts.deinit();
        const paths = [_][]const u8{ try ts.add("a", 8), try ts.add("b", 8) };
        const set = try ts.openOpts(&paths, .{}, .{ .checkpoint_interval_s = 0, .stream_piece_bytes = 16 * 1024, .no_stream_cancel = control });
        defer set.stop();
        var body: [5 * 64 * 1024 + 7]u8 = undefined;
        sliceBody(&body);
        const drop = struct {
            fn f(s: *DiskSet, key: []const u8) void {
                s.awaitTombstone(s.drop(key));
            }
        }.f;
        // Control: the drop leaves the claim, and the head is written.
        try testing.expectEqual(control, try sliceInto(set, "GET:http://big/2", &body, 64 * 1024, &drop));
        var out: [body.len]u8 = undefined;
        try testing.expectEqual(control, try readSliced(set, "GET:http://big/2", &out) != null);
    }
}

test "one slicer a key at a time; a block cut short leaves no head" {
    // Control: no claims, a second slicer begins.
    {
        var ts = try TestStores.init();
        defer ts.deinit();
        const paths = [_][]const u8{try ts.add("a", 8)};
        const set = try ts.openOpts(&paths, .{}, .{ .checkpoint_interval_s = 0, .no_slice_claims = true });
        defer set.stop();
        const one = set.beginSlice(testing.io, "GET:http://big/3", 3 * 64 * 1024, 64 * 1024).?;
        defer one.destroy();
        const two = set.beginSlice(testing.io, "GET:http://big/3", 3 * 64 * 1024, 64 * 1024);
        try testing.expect(two != null);
        two.?.destroy();
    }
    var ts = try TestStores.init();
    defer ts.deinit();
    const paths = [_][]const u8{try ts.add("a", 8)};
    const set = try ts.openOpts(&paths, .{}, .{ .checkpoint_interval_s = 0, .stream_piece_bytes = 16 * 1024 });
    defer set.stop();
    const key = "GET:http://big/3";
    const first = set.beginSlice(testing.io, key, 3 * 64 * 1024, 64 * 1024).?;
    try testing.expectEqual(null, set.beginSlice(testing.io, key, 3 * 64 * 1024, 64 * 1024));
    var body: [3 * 64 * 1024]u8 = undefined;
    sliceBody(&body);
    // Short by a byte: no head.
    first.feed(body[0 .. body.len - 1]);
    try testing.expect(!first.settle(testing.io, true, 5000));
    first.destroy();
    // The claim is let go with it.
    const again = set.beginSlice(testing.io, key, body.len, 64 * 1024).?;
    again.destroy();
}
