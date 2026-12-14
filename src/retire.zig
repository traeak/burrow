//! Retiring, and idle (docs/shared-cache.md, "Draining without
//! stopping"): what `burrow migrate` asks of the burrow it is moving
//! traffic away from, on its management socket.
//!
//! Retiring, the listeners stay open: connections BPF still sends are
//! served, and can be sent back on a rollback. Every response closes its
//! connection (`Connection: close` for HTTP/1.1; for HTTP/2, a GOAWAY
//! naming the last stream served). Connections waiting for their next
//! request are closed once they have waited a quiet spell, at a bounded
//! rate (the watchdog). Clearing it stops the closes: what was already
//! told to close still closes.
//!
//! Idle: retiring, with no client connection, no background fill or
//! revalidation, and nothing this burrow asked of the disk still to be
//! written or answered. Only then may the burrow be stopped without
//! losing anything (SIGTERM, which drains what is left as ever).

const std = @import("std");
const Io = std.Io;
const handler_mod = @import("handler.zig");
const watchdog = @import("watchdog.zig");

pub const Options = struct {
    /// How long a connection must have waited for its next request
    /// before it is closed.
    quiet_ms: u32 = 2000,
    /// At most this many such closes a second.
    closes_per_second: u32 = 1000,
};

pub const Retire = struct {
    io: Io,
    handler: *handler_mod.Handler,
    watchdog: *watchdog.Watchdog,
    /// Client connections open (`Server.active`).
    connections: *const std.atomic.Value(u32),
    /// When retiring started (awake clock, ms); 0 when not retiring.
    since_ms: std.atomic.Value(i64) = .init(0),
    /// `start` and `clear` one at a time, so the handler's flag and the
    /// watchdog's agree.
    mutex: Io.Mutex = .init,

    pub fn start(r: *Retire, opts: Options) void {
        r.mutex.lockUncancelable(r.io);
        defer r.mutex.unlock(r.io);
        r.watchdog.startRetiring(opts.quiet_ms, opts.closes_per_second);
        if (r.handler.retiring.swap(true, .acq_rel)) return;
        r.since_ms.store(@max(1, watchdog.nowMs(r.io)), .release);
    }

    pub fn clear(r: *Retire) void {
        r.mutex.lockUncancelable(r.io);
        defer r.mutex.unlock(r.io);
        r.handler.retiring.store(false, .release);
        r.watchdog.stopRetiring();
        r.since_ms.store(0, .release);
    }

    pub const State = enum { serving, retiring, idle, stopping };

    pub const Report = struct {
        state: State,
        /// How long it has been retiring, if it is.
        retiring_ms: ?i64,
        /// What idle waits for: all three 0.
        client_connections: u32,
        background_fills: u32,
        disk_unwritten: u64,
        quiet_ms: u32,
        closes_per_second: u32,
    };

    pub fn report(r: *const Retire) Report {
        const h = r.handler;
        const conns = r.connections.load(.acquire);
        const fills = h.background.load(.acquire);
        var disk: u64 = 0;
        for (h.caches) |c| if (c.disk) |d| {
            disk += d.unwritten();
        };
        const since = r.since_ms.load(.acquire);
        const retiring = h.retiring.load(.acquire);
        const state: State = if (h.isDraining())
            .stopping
        else if (!retiring)
            .serving
        else if (conns == 0 and fills == 0 and disk == 0)
            .idle
        else
            .retiring;
        return .{
            .state = state,
            .retiring_ms = if (retiring and since != 0) watchdog.nowMs(r.io) - since else null,
            .client_connections = conns,
            .background_fills = fills,
            .disk_unwritten = disk,
            .quiet_ms = r.watchdog.retire_quiet_ms.load(.acquire),
            .closes_per_second = r.watchdog.retire_closes_per_second.load(.acquire),
        };
    }
};
