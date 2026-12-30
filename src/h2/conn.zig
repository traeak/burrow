//! An HTTP/2 connection (RFC 9113), as a server serves one: its frames
//! read on the connection's task, each request (stream) served on a task
//! of its own, responses written by those tasks.
//!
//! Who does what:
//! - The reader (`run`) reads every frame, decodes every field block (the
//!   HPACK table is the connection's), keeps the streams' states and
//!   windows, answers SETTINGS and PING, and starts a task per request. It
//!   never waits on a stream or on a window, and holds at most a stream's
//!   window of its request body (§5.2: flow control bounds it).
//! - A stream's task calls the handler with an `Exchange` (`Stream`'s
//!   methods), which reads the request body the reader gathered and writes
//!   the response: HEADERS, then DATA as the windows allow.
//! - Frames are written whole by whoever holds the writer, each write
//!   flushed; a field block's HEADERS and CONTINUATION go together
//!   (§4.3). Nothing waits for a window holding it. The writer passes to
//!   those waiting for it in the order they came, a frame at a time: a
//!   stream with more to send waits behind the others, so the streams'
//!   DATA interleave rather than one body going whole while the rest
//!   wait (a mutex let the task that just let go take it straight back).
//!   While none waits, a stream's DATA frames go several to a write, as
//!   many as the writer's buffer holds (`Stream.another`).
//!
//! `mutex` guards the state (streams, windows, settings, who holds the
//! writer and who waits for it) and is held for no I/O. The watchdog calls a stream's
//! deadline's wake holding its own lock, and the wake takes `mutex`: so
//! nothing calls the watchdog holding `mutex`.
//!
//! Timeouts: the connection's deadline (a socket's) covers the preface,
//! the wait for a request while no stream is open (idle), and each write
//! (progress, as for HTTP/1.1). Each stream has a deadline of its own
//! (body, write), which ends only its stream.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const frame = @import("frame.zig");
const hpack = @import("hpack.zig");
const http = @import("../http.zig");
const Field = http.Field;
const Header = std.http.Header;
const watchdog = @import("../watchdog.zig");
const allowance = @import("allowance.zig");
const Deadline = watchdog.Deadline;
const Phase = watchdog.Phase;
const Counted = @import("../counted.zig").Counted;
const dscp = @import("../dscp.zig");
const Exchange = @import("../exchange.zig").Exchange;
const Client = @import("../handler.zig").Handler.Client;

/// What serves a request: the handler, as a function (tests use others).
pub const Serve = struct {
    context: *anyopaque,
    call: *const fn (context: *anyopaque, arena: std.mem.Allocator, ex: *Exchange, client: *const Client, deadline: *Deadline) anyerror!bool,
};

pub const Options = struct {
    /// Streams served at once; more are refused (REFUSED_STREAM, which a
    /// client may retry).
    max_concurrent_streams: u32 = 100,
    /// The largest header list a request may have (§6.5.2's count); a
    /// larger one is answered 431. HTTP/1.1's 16 KiB of head (server.zig's
    /// read buffer), and room for the 32 bytes §6.5.2 counts for each field.
    max_header_list_size: u32 = 24 * 1024,
    /// The connection's receive window: what all streams' bodies may have
    /// in flight together.
    connection_window: u31 = 1 << 20,
    timeouts: watchdog.Timeouts = .{},
    /// When the preface and first SETTINGS must have come (awake clock,
    /// ms), if ever.
    first_by: ?i64 = null,
    /// GOAWAY (NO_ERROR, last stream 0) right after the SETTINGS: a
    /// server going away as the connection opens, every stream refused
    /// for the client to retry elsewhere (§6.8). For tests of a client.
    go_away_at_start: bool = false,
    /// How long a connection with no stream stays open after burrow's
    /// GOAWAY, for the client to close it, or to hear that a request it had
    /// sent already is refused (§6.8).
    going_away_ms: u32 = 1000,
    /// How long a connection has been open, at least, when `connection_close`
    /// ends it: a client with many requests, such as another tier, would
    /// else spend its time, descriptors and ports on new connections.
    closing_after_ms: u32 = 1000,
    /// A negative control: an idle connection is closed without a GOAWAY.
    no_idle_goaway: bool = false,
    /// Told of each error that is the client's fault (`Conn.fault`).
    fault: ?Fault = null,
    /// Tests: called as the writer is given up, before it passes to the
    /// next waiting for it (`unlockOut`).
    before_pass: ?Hook = null,
    /// A negative control: a request may name the header table's entries as
    /// often as the list's limit allows (`hpack.Decoder.bound_repeats`).
    any_repeats: bool = false,
    /// Frames that carry no request and no body a client may send, a second,
    /// beyond those its requests and what it is sent account for
    /// (`Conn.overhead`); two seconds' worth may come at once. 0: no limit.
    control_frames_per_second: u32 = 100,
    /// Counts the connections ended for more.
    floods: ?*std.atomic.Value(u64) = null,
    /// Requests in progress a client may give up, a second (`Conn.gaveUp`);
    /// at once, twice as many as it may have open. 0: no limit.
    canceled_requests_per_second: u32 = 20,
    /// Counts the connections told GOAWAY for more.
    cancel_goaways: ?*std.atomic.Value(u64) = null,
    /// A negative control: the writer goes to the newest waiting for it,
    /// not the oldest.
    newest_first: bool = false,

    /// Returns whether it ended the connection.
    pub const Fault = struct {
        context: *anyopaque,
        call: *const fn (context: *anyopaque, client: *const Client) bool,
    };

    pub const Hook = struct {
        ctx: *anyopaque,
        f: *const fn (ctx: *anyopaque, c: *Conn) void,
    };
};

/// Each stream's receive window: SETTINGS_INITIAL_WINDOW_SIZE's initial
/// value, which burrow does not change; the most of a request body held
/// at once.
const stream_window = 65535;
/// The most a field block may have, as sent. One past the list's limit but
/// not this is read to its end, for the table (§4.3), and answered 431; past
/// it, the connection ends.
const max_block_len = 128 * 1024;
/// What a response body's writer holds before it sends a DATA frame.
const body_buffer_len = 16 * 1024;

pub const Conn = struct {
    gpa: std.mem.Allocator,
    io: Io,
    in: *Io.Reader,
    out: *Io.Writer,
    /// The connection's, copied per stream (see `Stream.client`).
    client: *const Client,
    deadline: *Deadline,
    wd: ?*watchdog.Watchdog,
    serve: Serve,
    draining: *const std.atomic.Value(bool),
    options: Options,
    /// A frame's payload, as read (at most our SETTINGS_MAX_FRAME_SIZE).
    payload: []u8,

    mutex: Io.Mutex = .init,
    /// Broadcast on any change a stream may wait for: data, a window, a
    /// reset, the connection's end, a stream's deadline.
    cond: Io.Condition = .init,
    /// Under `mutex`: the writer is held, and who waits for it, oldest
    /// first (`lockOutFor`).
    write_held: bool = false,
    write_queue: ?*WriteWaiter = null,
    write_queue_tail: ?*WriteWaiter = null,

    // The writer's (whoever holds it).
    encoder: hpack.Encoder = .{},
    block: std.ArrayList(u8) = .empty,

    // The reader's own.
    decoder: hpack.Decoder,
    field_block: frame.FieldBlock,
    /// For field blocks that start no stream (trailers, refusals).
    scratch: std.heap.ArenaAllocator,
    /// Control frames the client may still send (`overhead`).
    allowance: allowance.Allowance = .{},
    /// Requests it may still cancel (`gaveUp`).
    cancels: allowance.Allowance = .{},
    // Under `mutex`.
    peer: frame.Settings = .{},
    send_window: i64 = 65535,
    /// What the client may still send on the connection, all streams.
    recv_window: i64 = 65535,
    streams: std.AutoHashMapUnmanaged(u31, *Stream) = .empty,
    /// The highest stream the client opened (§5.1.1).
    last_stream: u31 = 0,
    /// Streams whose task has not ended.
    active: u32 = 0,
    requests: u64 = 0,
    /// Nothing more may be written: the reader ended, or a write failed.
    closed: bool = false,
    /// No new streams. A GOAWAY of the client's own doesn't stop it from
    /// opening more: only the one who receives it may not (§6.8).
    goaway_sent: bool = false,
    /// The last stream the first GOAWAY named: a later one may not name a
    /// higher (§6.8).
    goaway_last: u31 = 0,
    /// A task is on its way to say GOAWAY (`idleOver`).
    leaving: bool = false,
    /// A request's settings have the connection end (`Exchange.closeConnection`).
    closing: bool = false,
    /// When the client was told so (`askToLeave`; awake clock, ms).
    asked_at: ?i64 = null,
    /// When the client's preface was complete (awake clock, ms).
    settled_at: i64 = 0,
    /// A frame is being written: the connection's deadline is the write's.
    writing: bool = false,
    /// The deadline between writes.
    rest: Rest = .{ .phase = .header, .at = null },
    /// Streams burrow reset lately: frames in flight on them are dropped
    /// (§5.4.2), not taken as errors.
    reset_ids: [32]u31 = @splat(0),
    reset_next: usize = 0,

    tasks: Io.Group = .init,

    const Rest = struct { phase: Phase, at: ?i64 };

    /// A task waiting for the writer, on its stack.
    const WriteWaiter = struct {
        cond: Io.Condition = .init,
        next: ?*WriteWaiter = null,
        granted: bool = false,
    };

    pub fn init(c: *Conn, gpa: std.mem.Allocator, io: Io, in: *Io.Reader, out: *Io.Writer, client: *const Client, deadline: *Deadline, wd: ?*watchdog.Watchdog, serve: Serve, draining: *const std.atomic.Value(bool), payload: []u8, options: Options) !void {
        std.debug.assert(payload.len >= frame.min_max_frame_size);
        c.* = .{
            .gpa = gpa,
            .io = io,
            .in = in,
            .out = out,
            .client = client,
            .deadline = deadline,
            .wd = wd,
            .serve = serve,
            .draining = draining,
            .options = options,
            .payload = payload,
            .decoder = try .init(gpa, 4096),
            .field_block = .{ .max_bytes = max_block_len, .max_frames = 128 },
            .scratch = .init(gpa),
            .rest = .{ .phase = .header, .at = options.first_by },
            .allowance = .init(options.control_frames_per_second, watchdog.nowMs(io)),
            .cancels = .initBurst(options.canceled_requests_per_second, 2 *| options.max_concurrent_streams, watchdog.nowMs(io)),
        };
        c.decoder.bound_repeats = !options.any_repeats;
    }

    pub fn deinit(c: *Conn) void {
        std.debug.assert(c.streams.count() == 0);
        c.streams.deinit(c.gpa);
        c.decoder.deinit();
        c.encoder.deinit(c.gpa);
        c.field_block.deinit(c.gpa);
        c.block.deinit(c.gpa);
        c.scratch.deinit();
    }

    /// Serves the connection until the client closes it, a connection
    /// error, a timeout or a shutdown; then waits for its streams' tasks.
    pub fn run(c: *Conn) void {
        const over: ?Deadline.IdleOver = if (c.options.no_idle_goaway) null else .{ .context = c, .call = idleOver };
        if (c.wd) |wd| wd.setIdleOver(c.deadline, over);
        defer if (c.wd) |wd| wd.setIdleOver(c.deadline, null);
        c.readFrames() catch |err| switch (err) {
            error.Closed, error.ReadFailed, error.EndOfStream, error.OutOfMemory => {},
        };
        c.mutex.lockUncancelable(c.io);
        c.closed = true;
        c.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
        c.tasks.await(c.io) catch {};
    }

    const ReadError = error{ Closed, ReadFailed, EndOfStream, OutOfMemory };

    fn readFrames(c: *Conn) ReadError!void {
        // The server's preface: its SETTINGS (§3.4), and a larger window
        // for the connection's request bodies.
        {
            const max = try c.lockOut();
            defer c.unlockOut();
            _ = max;
            frame.writeSettings(c.out, &.{
                .{ .id = .max_concurrent_streams, .value = c.options.max_concurrent_streams },
                .{ .id = .max_header_list_size, .value = c.options.max_header_list_size },
            }) catch return c.failOut();
            if (c.options.connection_window > 65535)
                frame.writeWindowUpdate(c.out, 0, c.options.connection_window - 65535) catch return c.failOut();
            c.out.flush() catch return c.failOut();
        }
        if (c.options.go_away_at_start) try c.goAway(.no_error);
        c.recv_window = c.options.connection_window;
        const preface = try c.in.takeArray(frame.preface.len);
        if (!std.mem.eql(u8, preface, frame.preface)) return c.lastFault(.protocol_error);
        var first = true;
        while (true) {
            const h: frame.Header = .parse(try c.in.takeArray(frame.header_len));
            h.checkLength(frame.min_max_frame_size) catch |err| return c.lastFault(frame.failure(err).code);
            c.field_block.check(h) catch |err| return c.lastFault(frame.failure(err).code);
            const payload = c.payload[0..h.length];
            try c.in.readSliceAll(payload);
            const f = frame.Frame.parse(h, payload) catch |err| {
                c.frameError(err, h.stream) catch |e| switch (e) {
                    error.ConnectionError => return,
                    else => |x| return x,
                };
                continue;
            };
            // §3.4: the client's preface ends with a SETTINGS frame.
            if (first) {
                if (f != .settings or f.settings.ack) return c.lastFault(.protocol_error);
                first = false;
                c.mutex.lockUncancelable(c.io);
                c.settled_at = watchdog.nowMs(c.io);
                if (c.active == 0) c.setIdle();
                c.mutex.unlock(c.io);
            }
            if (try c.overdue(f)) return;
            c.dispatch(f) catch |err| switch (err) {
                error.ConnectionError => return,
                else => |e| return e,
            };
        }
    }

    /// A frame's error: a connection error ends the connection (GOAWAY), a
    /// stream error its stream (RST_STREAM).
    fn frameError(c: *Conn, err: frame.Error, stream: u31) DispatchError!void {
        const fl = frame.failure(err);
        if (fl.connection or stream == 0) return c.connectionError(fl.code);
        // No RST_STREAM for an idle stream (§6.4): a frame on one that
        // breaks a rule ends the connection (§5.1).
        c.mutex.lockUncancelable(c.io);
        const idle = stream > c.last_stream;
        c.mutex.unlock(c.io);
        if (idle) return c.connectionError(fl.code);
        try c.overhead();
        try c.resetFaulty(stream, fl.code);
    }

    /// Counts a frame that asks for nothing and brings nothing, but takes
    /// work to read and often to answer (`allowance.zig`).
    fn overhead(c: *Conn) DispatchError!void {
        if (c.allowance.take(c.io, &c.mutex)) return;
        if (c.options.floods) |n| _ = n.fetchAdd(1, .monotonic);
        return c.connectionError(.enhance_your_calm);
    }

    /// Counts a request that the client ended while burrow was at work on it:
    /// canceled, or reset for a fault of the client's, which costs it as
    /// little (§10.5). Past the limit the connection is told GOAWAY, with
    /// NO_ERROR: what is in progress on it finishes, as it may be a proxy's
    /// and carry others' requests, and more take a new connection.
    fn gaveUp(c: *Conn) ReadError!void {
        if (c.cancels.take(c.io, &c.mutex)) return;
        c.mutex.lockUncancelable(c.io);
        const told = c.goaway_sent;
        c.mutex.unlock(c.io);
        if (told) return;
        if (c.options.cancel_goaways) |n| _ = n.fetchAdd(1, .monotonic);
        return c.goAway(.no_error);
    }

    const DispatchError = ReadError || error{ConnectionError};

    /// Tells `Options.fault` of an error that is the client's: a rule of
    /// the protocol broken, a stream it reset, or one opened beyond the
    /// limit. Not of what burrow ends for reasons of its own (a shutdown,
    /// a parent that failed, a timeout). Without `mutex`: it may wait for
    /// locks of its own. `error.Closed` if it ended the connection.
    fn fault(c: *Conn) error{Closed}!void {
        const f = c.options.fault orelse return;
        if (f.call(f.context, c.client)) return error.Closed;
    }

    /// A fault that ends the connection.
    fn lastFault(c: *Conn, code: frame.ErrorCode) ReadError!void {
        try c.fault();
        return c.goAway(code);
    }

    /// A fault that ends its stream only.
    fn resetFaulty(c: *Conn, id: u31, code: frame.ErrorCode) ReadError!void {
        try c.fault();
        c.mutex.lockUncancelable(c.io);
        const live = if (c.streams.get(id)) |s| s.inProgress() else false;
        c.mutex.unlock(c.io);
        try c.resetStream(id, code);
        if (live) try c.gaveUp();
    }

    fn dispatch(c: *Conn, f: frame.Frame) DispatchError!void {
        switch (f) {
            .settings, .ping, .goaway, .window_update, .priority, .unknown => try c.overhead(),
            // Only with nothing in it, or for a stream that is over: below.
            .rst_stream, .headers, .continuation, .data => {},
        }
        switch (f) {
            .settings => |s| if (!s.ack) {
                try c.applySettings(s);
                try c.writeFrame(frame.writeSettingsAck, .{});
            },
            .ping => |p| if (!p.ack) try c.writeFrame(frame.writePing, .{ p.data, true }),
            .goaway => |g| if (g.code != .no_error) try c.fault(),
            .window_update => |u| try c.windowUpdate(u.stream, u.increment),
            .rst_stream => |r| {
                if (r.stream > c.last_stream) return c.connectionError(.protocol_error);
                c.mutex.lockUncancelable(c.io);
                var over = true;
                var live = false;
                if (c.streams.get(r.stream)) |s| {
                    over = s.reset;
                    live = s.inProgress();
                    s.reset = true;
                    c.cond.broadcast(c.io);
                }
                c.mutex.unlock(c.io);
                if (over) try c.overhead();
                // Whatever code it gives for it, a request given up counts.
                if (live or r.code != .no_error) try c.fault();
                if (live) try c.gaveUp();
            },
            .headers => |hd| {
                const block = c.field_block.begin(c.gpa, hd) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => |e| return c.frameError(e, hd.stream),
                };
                if (block) |b| try c.fieldBlock(hd.stream, b, c.field_block.end_stream);
            },
            .continuation => |ct| {
                if (ct.fragment.len == 0) try c.overhead();
                const block = c.field_block.more(c.gpa, ct) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => |e| return c.frameError(e, ct.stream),
                };
                if (block) |b| try c.fieldBlock(ct.stream, b, c.field_block.end_stream);
            },
            .data => |d| try c.data(d),
            .priority, .unknown => {},
        }
    }

    /// Always the client's: a rule of the protocol broken.
    fn connectionError(c: *Conn, code: frame.ErrorCode) DispatchError {
        try c.lastFault(code);
        return error.ConnectionError;
    }

    /// Sends GOAWAY (`code`), after which the connection ends (unless
    /// NO_ERROR: a shutdown, letting streams finish).
    fn goAway(c: *Conn, code: frame.ErrorCode) ReadError!void {
        c.mutex.lockUncancelable(c.io);
        const sent = c.goaway_sent;
        if (!sent) c.goaway_last = c.last_stream;
        const last = c.goaway_last;
        c.goaway_sent = true;
        c.mutex.unlock(c.io);
        if (sent and code == .no_error) return;
        c.writeFrame(frame.writeGoAway, .{ last, code, "" }) catch {};
        // The time to leave runs from when the client was told.
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        if (c.rest.phase == .idle) c.setIdle();
    }

    /// The first of the two GOAWAYs of RFC 9113 §6.8, which names the highest
    /// stream there can be: the client opens no more once it has it, and none
    /// on its way is refused. The one that names the last (`goAway`) goes
    /// `going_away_ms` later: with a stream that still comes, or to a
    /// connection left idle, before it is closed.
    fn askToLeave(c: *Conn) void {
        c.mutex.lockUncancelable(c.io);
        const told = c.goaway_sent or c.asked_at != null;
        if (!told) c.asked_at = watchdog.nowMs(c.io);
        c.leaving = false; // there is more to say
        c.mutex.unlock(c.io);
        if (told) return;
        c.writeFrame(frame.writeGoAway, .{ std.math.maxInt(u31), .no_error, "" }) catch {};
        // The time to leave runs from when the client was told.
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        c.asked_at = watchdog.nowMs(c.io);
        if (c.rest.phase == .idle) c.setIdle();
    }

    /// Whether the client has had its time to hear `askToLeave`. Under
    /// `mutex`.
    fn askedLongAgo(c: *const Conn) bool {
        const at = c.asked_at orelse return false;
        return at + c.options.going_away_ms <= watchdog.nowMs(c.io);
    }

    /// The reader's own look at the time, at each frame: the answers to a
    /// client that sends PINGs without end hide the deadline between them
    /// from the watchdog. Whether the connection is to end now.
    fn overdue(c: *Conn, f: frame.Frame) ReadError!bool {
        c.mutex.lockUncancelable(c.io);
        const phase = c.rest.phase;
        const at = c.rest.at;
        const told = c.leaving or c.goaway_sent;
        const ask = c.closing and !c.askedLongAgo();
        const wait_first = c.awaitsFirst();
        c.mutex.unlock(c.io);
        if (phase != .idle and phase != .linger) return false;
        const past = if (at) |t| t <= watchdog.nowMs(c.io) else false;
        if (phase == .linger) return past;
        // A request that comes first is served, its GOAWAY sent with it.
        if (f == .headers or f == .continuation or told) return false;
        const draining = c.draining.load(.acquire);
        if (past and ask and !draining) c.askToLeave() else if (past or (draining and !wait_first)) try c.goAway(.no_error);
        return false;
    }

    /// Whether the client, its preface just read, has yet to make its first
    /// request, which is likely on its way: a shutdown leaves it a moment.
    /// Under `mutex`.
    fn awaitsFirst(c: *const Conn) bool {
        return c.last_stream == 0 and watchdog.nowMs(c.io) < c.settled_at + c.options.going_away_ms;
    }

    /// The watchdog's: no stream for `idle_ms`, or a shutdown finds the
    /// connection idle. The client is told before it is closed (§6.8), on a
    /// task, as the reader waits for the client and this may not.
    fn idleOver(context: *anyopaque) bool {
        const c: *Conn = @ptrCast(@alignCast(context));
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        if (c.closed) return false;
        // Told, or about to be; or a stream has come meanwhile.
        if (c.leaving or c.goaway_sent or c.rest.phase != .idle) return true;
        const past = if (c.rest.at) |t| t <= watchdog.nowMs(c.io) else false;
        if (!past and c.awaitsFirst()) return true;
        c.tasks.concurrent(c.io, leave, .{c}) catch return false;
        c.leaving = true;
        return true;
    }

    fn leave(c: *Conn) void {
        c.mutex.lockUncancelable(c.io);
        const ask = c.closing and !c.askedLongAgo();
        c.mutex.unlock(c.io);
        if (ask and !c.draining.load(.acquire)) c.askToLeave() else c.goAway(.no_error) catch {};
    }

    fn applySettings(c: *Conn, s: frame.Frame.SettingsFrame) DispatchError!void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const old = c.peer.initial_window_size;
        c.peer.apply(s);
        c.encoder.setPeerLimit(c.peer.header_table_size);
        // §6.9.2: a new initial window changes every stream's by the
        // difference.
        const delta = cast(i64, c.peer.initial_window_size) - old;
        var over = false;
        var it = c.streams.valueIterator();
        while (it.next()) |st| {
            st.*.send_window += delta;
            if (st.*.send_window > frame.max_window) over = true;
        }
        c.cond.broadcast(c.io);
        if (over) {
            c.mutex.unlock(c.io);
            defer c.mutex.lockUncancelable(c.io);
            return c.connectionError(.flow_control_error);
        }
    }

    fn windowUpdate(c: *Conn, stream: u31, increment: u31) DispatchError!void {
        c.mutex.lockUncancelable(c.io);
        if (stream == 0) {
            c.send_window += increment;
            const over = c.send_window > frame.max_window;
            c.cond.broadcast(c.io);
            c.mutex.unlock(c.io);
            if (over) return c.connectionError(.flow_control_error);
            return;
        }
        if (stream > c.last_stream) {
            c.mutex.unlock(c.io);
            return c.connectionError(.protocol_error);
        }
        const s = c.streams.get(stream) orelse {
            // Closed: frames in flight are expected (§6.9).
            c.mutex.unlock(c.io);
            return;
        };
        s.send_window += increment;
        const over = s.send_window > frame.max_window;
        c.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
        if (over) try c.resetFaulty(stream, .flow_control_error);
    }

    fn data(c: *Conn, d: frame.Frame.Data) DispatchError!void {
        // Nothing but padding, at most (§10.5).
        if (d.data.len == 0 and !d.end_stream) try c.overhead();
        // The connection's window counts every DATA frame, whatever its
        // stream's state (§6.9).
        c.mutex.lockUncancelable(c.io);
        if (d.flow_length > c.recv_window) {
            c.mutex.unlock(c.io);
            return c.connectionError(.flow_control_error);
        }
        c.recv_window -= d.flow_length;
        var refill: u31 = 0;
        if (c.recv_window < c.options.connection_window / 2) {
            refill = @intCast(c.options.connection_window - c.recv_window);
            c.recv_window = c.options.connection_window;
        }
        c.mutex.unlock(c.io);
        if (refill > 0) try c.writeFrame(frame.writeWindowUpdate, .{ 0, refill });

        if (d.stream > c.last_stream) return c.connectionError(.protocol_error);
        if (c.wasReset(d.stream)) {
            // What was on its way when burrow reset it is dropped, and not
            // held against the client but for tiny frames, which cost it
            // nothing to send on and on.
            if (d.data.len < allowance.tiny_data_len and (d.data.len != 0 or d.end_stream)) try c.overhead();
            return;
        }
        c.mutex.lockUncancelable(c.io);
        const s = c.streams.get(d.stream) orelse {
            c.mutex.unlock(c.io);
            // Closed (§5.1).
            try c.overhead();
            return c.resetFaulty(d.stream, .stream_closed);
        };
        if (s.remote_ended) {
            c.mutex.unlock(c.io);
            return c.resetFaulty(d.stream, .stream_closed);
        }
        if (d.flow_length > s.recv_window) {
            c.mutex.unlock(c.io);
            return c.resetFaulty(d.stream, .flow_control_error);
        }
        s.recv_window -= d.flow_length;
        s.recv.appendSlice(c.gpa, d.data) catch {
            c.mutex.unlock(c.io);
            return error.OutOfMemory;
        };
        s.received += d.data.len;
        // §8.1.1: a body longer, or (at its end) other, than its
        // content-length is malformed.
        var malformed = if (s.content_length) |n| s.received > n else false;
        if (d.end_stream) {
            s.remote_ended = true;
            if (s.content_length) |n| malformed = malformed or s.received != n;
        }
        const padding: u31 = @intCast(d.flow_length - d.data.len);
        s.recv_window += padding;
        const live = s.inProgress();
        // Reset with the end, so the body is never read as whole.
        if (malformed) c.markReset(s);
        c.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
        if (malformed) {
            try c.fault();
            try c.writeFrame(frame.writeRstStream, .{ d.stream, .protocol_error });
            return if (live) c.gaveUp();
        }
        // Padding is not the body: its share of the window comes back now.
        if (padding > 0 and !d.end_stream) try c.writeFrame(frame.writeWindowUpdate, .{ d.stream, padding });
    }

    /// A whole field block: a request's head, or its trailers.
    fn fieldBlock(c: *Conn, id: u31, block: []const u8, end_stream: bool) DispatchError!void {
        // §5.1.1: clients open odd streams, each higher than the last.
        if (id % 2 == 0) return c.connectionError(.protocol_error);
        c.mutex.lockUncancelable(c.io);
        const last = c.last_stream;
        c.mutex.unlock(c.io);
        if (id <= last) {
            // The table must take every block, whatever comes of it.
            _ = c.scratch.reset(.retain_capacity);
            const r = c.decoder.decode(c.scratch.allocator(), block, c.options.max_header_list_size) catch |err| switch (err) {
                error.CompressionError => return c.connectionError(.compression_error),
                error.OutOfMemory => return error.OutOfMemory,
            };
            return c.trailers(id, r, end_stream);
        }
        try c.newStream(id, block, end_stream);
    }

    /// A field block on a stream already open: its trailers. The stream is
    /// looked up under the lock: its task may have ended it meanwhile.
    fn trailers(c: *Conn, id: u31, r: hpack.Decoder.Result, end_stream: bool) DispatchError!void {
        // §8.1: trailers end the stream, and have no pseudo-header fields
        // (§8.3).
        var malformed = !end_stream;
        for (r.fields) |f| {
            if (f.name.len > 0 and f.name[0] == ':') malformed = true;
            if (!validField(f.name, f.value)) malformed = true;
        }
        c.mutex.lockUncancelable(c.io);
        if (std.mem.indexOfScalar(u31, &c.reset_ids, id) != null) {
            c.mutex.unlock(c.io);
            return c.overhead();
        }
        const s = c.streams.get(id) orelse {
            c.mutex.unlock(c.io);
            return c.connectionError(.stream_closed);
        };
        if (s.remote_ended) {
            c.mutex.unlock(c.io);
            return c.resetFaulty(id, .stream_closed);
        }
        s.remote_ended = true;
        if (s.content_length) |n| malformed = malformed or s.received != n;
        const live = s.inProgress();
        // Reset with the end, so the body is never read as whole.
        if (malformed) c.markReset(s);
        c.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
        if (malformed) {
            try c.fault();
            try c.writeFrame(frame.writeRstStream, .{ id, .protocol_error });
            if (live) try c.gaveUp();
        }
    }

    fn newStream(c: *Conn, id: u31, block: []const u8, end_stream: bool) DispatchError!void {
        const s = try c.gpa.create(Stream);
        s.* = .{
            .conn = c,
            .id = id,
            .arena_state = .init(c.gpa),
            .deadline = .initWake(c.io, .{ .context = s, .call = Stream.wake }),
            .tally = .tally(),
            .mark = c.client.mark.*,
            .client = undefined,
            .body_reader = undefined,
        };
        var started = false;
        defer if (!started) s.destroy();
        const arena = s.arena_state.allocator();
        const r = c.decoder.decode(arena, block, c.options.max_header_list_size) catch |err| switch (err) {
            error.CompressionError => return c.connectionError(.compression_error),
            error.OutOfMemory => return error.OutOfMemory,
        };

        c.mutex.lockUncancelable(c.io);
        c.last_stream = id;
        // A shutdown: this stream is served, and GOAWAY names it the last
        // one; those after it are refused, for the client to retry
        // (RFC 9113 §6.8, §8.7).
        const told = c.goaway_sent;
        const full = c.options.max_concurrent_streams <= c.active;
        // `active` counts tasks, which end a little after their streams: a
        // client that opens a stream as another ends may be refused, but is
        // not at fault (§5.1.2).
        const excess = !told and full and c.options.max_concurrent_streams <= c.openStreams();
        const draining = (c.draining.load(.acquire) or c.askedLongAgo()) and !c.goaway_sent;
        c.mutex.unlock(c.io);
        if (draining) try c.goAway(.no_error);
        // The handler never sees such a request, nor the one below: a fault is
        // counted here or nowhere. Not for one that crossed burrow's GOAWAY.
        if (excess) return c.resetFaulty(id, .refused_stream);
        if (told or full) return c.resetStream(id, .refused_stream);
        if (r.too_large) {
            try c.fault();
            // RFC 6585 §5; a body still coming is not wanted (§8.1).
            try c.answerAlone(id, "431");
            if (!end_stream) try c.resetStream(id, .no_error);
            return;
        }
        s.request(r.fields, end_stream) catch |err| switch (err) {
            error.Malformed => return c.resetFaulty(id, .protocol_error),
            error.OutOfMemory => return error.OutOfMemory,
        };

        c.mutex.lockUncancelable(c.io);
        s.send_window = c.peer.initial_window_size;
        c.streams.put(c.gpa, id, s) catch {
            c.mutex.unlock(c.io);
            return error.OutOfMemory;
        };
        c.active += 1;
        c.requests += 1;
        c.allowance.earn(allowance.per_request, 0);
        s.client = c.client.*;
        s.client.mark = &s.mark;
        s.client.counted = &s.tally;
        s.client.requests = c.requests;
        c.setRest(.none, null);
        c.mutex.unlock(c.io);
        started = true;
        c.tasks.concurrent(c.io, Stream.run, .{s}) catch {
            // No task to serve it on: refused, which a client may retry.
            c.mutex.lockUncancelable(c.io);
            _ = c.streams.remove(id);
            c.active -= 1;
            if (c.active == 0) c.setIdle();
            c.mutex.unlock(c.io);
            s.destroy();
            return c.resetStream(id, .refused_stream);
        };
    }

    /// Under `mutex`: the streams that count toward the limit, open or half
    /// closed (§5.1.2), as the client may see it.
    fn openStreams(c: *Conn) u32 {
        var n: u32 = 0;
        var it = c.streams.valueIterator();
        while (it.next()) |s| {
            const closed = s.*.reset or (s.*.remote_ended and s.*.ending.load(.acquire));
            if (!closed) n += 1;
        }
        return n;
    }

    /// A response the reader gives itself, with no stream task: a status
    /// and nothing else.
    fn answerAlone(c: *Conn, id: u31, status: []const u8) ReadError!void {
        const max = try c.lockOut();
        defer c.unlockOut();
        c.block.clearRetainingCapacity();
        // A block encoded and not sent parts the tables (the encoder's).
        c.encoder.encode(&c.block, c.gpa, &.{.{ .name = ":status", .value = status }}) catch return c.failOut();
        frame.writeHeaders(c.out, id, c.block.items, true, max) catch return c.failOut();
        c.out.flush() catch return c.failOut();
    }

    /// Sends RST_STREAM, and drops what comes on the stream after.
    fn resetStream(c: *Conn, id: u31, code: frame.ErrorCode) error{Closed}!void {
        c.mutex.lockUncancelable(c.io);
        c.noteReset(id);
        if (c.streams.get(id)) |s| {
            s.reset = true;
            c.cond.broadcast(c.io);
        }
        c.mutex.unlock(c.io);
        try c.writeFrame(frame.writeRstStream, .{ id, code });
    }

    /// Under `mutex`: `s` is reset, and frames on it dropped from now.
    fn markReset(c: *Conn, s: *Stream) void {
        c.noteReset(s.id);
        s.reset = true;
    }

    /// Under `mutex`.
    fn noteReset(c: *Conn, id: u31) void {
        c.reset_ids[c.reset_next] = id;
        c.reset_next = (c.reset_next + 1) % c.reset_ids.len;
    }

    fn wasReset(c: *Conn, id: u31) bool {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return std.mem.indexOfScalar(u31, &c.reset_ids, id) != null;
    }

    fn idleAt(c: *const Conn) ?i64 {
        const ms = c.options.timeouts.idle_ms;
        return if (ms == 0) null else watchdog.nowMs(c.io) + ms;
    }

    /// No stream is open: the idle timeout, or once the client was told
    /// GOAWAY, the time it has to leave. Under `mutex`.
    fn setIdle(c: *Conn) void {
        const leave_by = watchdog.nowMs(c.io) + c.options.going_away_ms;
        if (c.goaway_sent) return c.setRest(.linger, leave_by);
        if (c.asked_at != null) return c.setRest(.idle, leave_by);
        const at = c.idleAt();
        if (!c.closing) return c.setRest(.idle, at);
        const end = c.settled_at + c.options.closing_after_ms;
        c.setRest(.idle, if (at) |t| @min(t, end) else end);
    }

    /// The deadline between writes; under `mutex`.
    fn setRest(c: *Conn, phase: Phase, at: ?i64) void {
        c.rest = .{ .phase = phase, .at = at };
        if (!c.writing) c.applyRest();
    }

    fn applyRest(c: *Conn) void {
        if (c.rest.phase == .none) return c.deadline.disarm();
        if (c.rest.at) |at| c.deadline.armAt(c.rest.phase, at) else c.deadline.arm(c.rest.phase, 0);
    }

    /// Takes the writer: returns the peer's largest frame size.
    fn lockOut(c: *Conn) error{Closed}!u24 {
        return c.lockOutFor(null) catch |err| switch (err) {
            error.Closed => error.Closed,
            error.StreamReset => unreachable,
        };
    }

    /// Takes the writer for a frame on `s` (if not null): not once it is
    /// reset, as no frame may follow a RST_STREAM (§5.1).
    fn lockOutFor(c: *Conn, s: ?*Stream) error{ Closed, StreamReset }!u24 {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        if (c.write_held) {
            var w: WriteWaiter = .{};
            if (c.write_queue_tail) |t| t.next = &w else c.write_queue = &w;
            c.write_queue_tail = &w;
            while (!w.granted) w.cond.waitUncancelable(c.io, &c.mutex);
        } else c.write_held = true;
        if (c.closed) {
            c.passWriter();
            return error.Closed;
        }
        if (s) |st| if (st.reset) {
            c.passWriter();
            return error.StreamReset;
        };
        c.writing = true;
        c.deadline.arm(.write, c.options.timeouts.write_ms);
        return c.peer.max_frame_size;
    }

    fn unlockOut(c: *Conn) void {
        if (c.options.before_pass) |h| h.f(h.ctx, c);
        c.mutex.lockUncancelable(c.io);
        c.writing = false;
        c.applyRest();
        c.passWriter();
        c.mutex.unlock(c.io);
    }

    /// How long a DATA frame may be with `left` to send, but for the
    /// windows. One that more body follows fills one TLS record (16 KiB of
    /// plaintext) with its header, not a full record and a 9-byte one. A
    /// body that fits one frame goes as one. Under `mutex`.
    fn dataLen(c: *const Conn, left: usize) u24 {
        const max = c.peer.max_frame_size;
        if (left <= max) return cast(u24, left);
        return @min(max, (1 << 14) - frame.header_len);
    }

    /// Gives the writer to the oldest waiting for it, if any. Under
    /// `mutex`, holding the writer.
    fn passWriter(c: *Conn) void {
        std.debug.assert(c.write_held);
        const w = c.write_queue orelse {
            c.write_held = false;
            return;
        };
        if (c.options.newest_first) if (w.next != null) {
            var prev = w;
            while (prev.next.?.next != null) prev = prev.next.?;
            const newest = prev.next.?;
            prev.next = null;
            c.write_queue_tail = prev;
            newest.granted = true;
            newest.cond.signal(c.io);
            return;
        };
        c.write_queue = w.next;
        if (c.write_queue == null) c.write_queue_tail = null;
        w.granted = true;
        w.cond.signal(c.io);
    }

    /// A write failed: nothing more can be written. Under the writer.
    fn failOut(c: *Conn) error{Closed} {
        c.markFailed();
        return error.Closed;
    }

    fn markFailed(c: *Conn) void {
        c.mutex.lockUncancelable(c.io);
        c.closed = true;
        c.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
    }

    fn failRead(c: *Conn) error{ReadFailed} {
        c.markFailed();
        return error.ReadFailed;
    }

    fn failWrite(c: *Conn) error{WriteFailed} {
        c.markFailed();
        return error.WriteFailed;
    }

    /// Writes one frame with `write(c.out, args...)`, and flushes it.
    fn writeFrame(c: *Conn, comptime write: anytype, args: anytype) error{Closed}!void {
        _ = try c.lockOut();
        defer c.unlockOut();
        @call(.auto, write, .{c.out} ++ args) catch return c.failOut();
        c.out.flush() catch return c.failOut();
    }
};

/// One request and its response.
pub const Stream = struct {
    conn: *Conn,
    id: u31,
    arena_state: std.heap.ArenaAllocator,
    deadline: Deadline,
    /// What was sent on the stream, for the access log.
    tally: Counted,
    /// The connection's DSCP mark: the last stream to set it wins.
    mark: dscp.Mark,
    client: Client,

    // The request, set before the task starts.
    method: []const u8 = "",
    target: []const u8 = "",
    fields: []const Header = &.{},
    head: bool = false,
    has_body: bool = false,
    content_length: ?u64 = null,
    expect_continue: bool = false,
    /// The connection is to take no more requests after this one
    /// (`Exchange.endConnection`). Only its own task's.
    last: bool = false,
    /// Nor, before long, any (`Exchange.closeConnection`). The same.
    closing: bool = false,

    // Under the connection's `mutex`.
    recv: std.ArrayList(u8) = .empty,
    recv_off: usize = 0,
    received: u64 = 0,
    remote_ended: bool = false,
    recv_window: i64 = stream_window,
    send_window: i64 = 65535,
    /// RST_STREAM sent or received: nothing more is sent.
    reset: bool = false,

    // The task's own.
    /// Body bytes read but not yet given back to the window.
    unacked: u32 = 0,
    continued: bool = false,
    /// The final response's END_STREAM went.
    ended: bool = false,
    /// It is about to: the client may see the stream closed from here on.
    ending: std.atomic.Value(bool) = .init(false),
    /// A streamed body's bytes still to send, where its length is known:
    /// the DATA frame that sends the last of them carries END_STREAM.
    body_left: ?u64 = null,
    /// Its HEADERS wait in the connection's buffer for the body's first
    /// DATA: flushed before any wait for a window.
    unflushed: bool = false,
    /// A final response's HEADERS went.
    responded: bool = false,
    body_reader: Io.Reader,

    /// Under the connection's `mutex`: neither reset nor about to end.
    fn inProgress(s: *const Stream) bool {
        return !s.reset and !s.ending.load(.acquire);
    }

    fn destroy(s: *Stream) void {
        s.recv.deinit(s.conn.gpa);
        s.arena_state.deinit();
        s.conn.gpa.destroy(s);
    }

    fn wake(context: *anyopaque, phase: Phase) void {
        _ = phase;
        const s: *Stream = @ptrCast(@alignCast(context));
        const c = s.conn;
        c.mutex.lockUncancelable(c.io);
        c.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
    }

    fn run(s: *Stream) void {
        const c = s.conn;
        defer s.finish();
        if (c.wd) |wd| wd.register(&s.deadline);
        defer if (c.wd) |wd| wd.unregister(&s.deadline);
        var ex: Exchange = .{ .h2 = s };
        _ = c.serve.call(c.serve.context, s.arena_state.allocator(), &ex, &s.client, &s.deadline) catch {};
    }

    /// After the handler: a response cut short is reset, as is a request
    /// body still coming (§8.1); then the stream is gone.
    fn finish(s: *Stream) void {
        const c = s.conn;
        c.mutex.lockUncancelable(c.io);
        const reset = s.reset;
        const remote_ended = s.remote_ended;
        // A response cut short: by a timeout (CANCEL: no longer wanted), or
        // by the handler failing.
        const cut: frame.ErrorCode = if (s.deadline.fired() != null) .cancel else .internal_error;
        const code: ?frame.ErrorCode = if (reset) null else if (!s.ended) cut else if (!remote_ended) .no_error else null;
        if (code != null) c.markReset(s);
        c.mutex.unlock(c.io);
        if (code) |x| c.writeFrame(frame.writeRstStream, .{ s.id, x }) catch {};
        c.mutex.lockUncancelable(c.io);
        _ = c.streams.remove(s.id);
        c.active -= 1;
        if (s.closing) c.closing = true;
        const done = c.active == 0;
        if (done) c.setIdle();
        const draining = (s.last or c.draining.load(.acquire)) and !c.goaway_sent;
        const closing = c.closing and c.settled_at + c.options.closing_after_ms <= watchdog.nowMs(c.io);
        c.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
        // A shutdown, or the handler's word: once told, the client opens no more streams here.
        if (draining) c.goAway(.no_error) catch {} else if (closing) c.askToLeave();
        s.destroy();
    }

    /// Checks the request's fields (§8.2, §8.3.1) and takes what the
    /// handler needs from them.
    fn request(s: *Stream, list: []const Field, end_stream: bool) error{ Malformed, OutOfMemory }!void {
        const arena = s.arena_state.allocator();
        var method: ?[]const u8 = null;
        var scheme: ?[]const u8 = null;
        var path: ?[]const u8 = null;
        var authority: ?[]const u8 = null;
        var host: ?[]const u8 = null;
        var regular = false;
        var fields: std.ArrayList(Header) = .empty;
        var cookie: std.ArrayList(u8) = .empty;
        var cookie_at: ?usize = null;
        for (list) |f| {
            if (!validField(f.name, f.value)) return error.Malformed;
            if (f.name[0] == ':') {
                // §8.3: pseudo-header fields first, each once, only the
                // request's.
                if (regular) return error.Malformed;
                const slot = if (std.mem.eql(u8, f.name, ":method"))
                    &method
                else if (std.mem.eql(u8, f.name, ":scheme"))
                    &scheme
                else if (std.mem.eql(u8, f.name, ":path"))
                    &path
                else if (std.mem.eql(u8, f.name, ":authority"))
                    &authority
                else
                    return error.Malformed;
                if (slot.* != null) return error.Malformed;
                // What HTTP/1.1's request line could carry: the method a
                // token (RFC 9110 §9.1), the others without spaces or
                // controls (they go into a parent's request line).
                if (slot == &method) {
                    if (!http.isToken(f.value)) return error.Malformed;
                } else for (f.value) |ch| if (ch <= 0x20 or ch == 0x7f) return error.Malformed;
                slot.* = f.value;
                continue;
            }
            regular = true;
            // §8.2.2: connection-specific fields; TE only as "trailers".
            for ([_][]const u8{ "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade" }) |n|
                if (std.mem.eql(u8, f.name, n)) return error.Malformed;
            if (std.mem.eql(u8, f.name, "te") and !std.ascii.eqlIgnoreCase(f.value, "trailers")) return error.Malformed;
            if (std.mem.eql(u8, f.name, "content-length")) {
                // Digits only (RFC 9110 §8.6): parseInt would take a sign
                // and underscores.
                if (f.value.len == 0) return error.Malformed;
                for (f.value) |ch| if (!std.ascii.isDigit(ch)) return error.Malformed;
                const n = std.fmt.parseInt(u64, f.value, 10) catch return error.Malformed;
                if (s.content_length != null and s.content_length.? != n) return error.Malformed;
                s.content_length = n;
            }
            if (std.mem.eql(u8, f.name, "expect")) {
                var e: http.Expectation = .{};
                e.add(f.value);
                if (e.go_on) s.expect_continue = true;
            }
            if (std.mem.eql(u8, f.name, "host")) {
                if (host != null) return error.Malformed;
                host = f.value;
                continue;
            }
            if (std.mem.eql(u8, f.name, "cookie")) {
                // §8.2.3: one field, "; " between, for HTTP/1.1 parents.
                if (cookie_at == null) {
                    cookie_at = fields.items.len;
                    try fields.append(arena, .{ .name = "cookie", .value = "" });
                } else try cookie.appendSlice(arena, "; ");
                try cookie.appendSlice(arena, f.value);
                continue;
            }
            try fields.append(arena, .{ .name = f.name, .value = f.value });
        }
        if (cookie_at) |i| fields.items[i].value = cookie.items;
        const m = method orelse return error.Malformed;
        if (std.mem.eql(u8, m, "CONNECT")) {
            // §8.5: the authority, nothing of a path.
            if (scheme != null or path != null or authority == null) return error.Malformed;
            s.target = authority.?;
        } else {
            if (scheme == null) return error.Malformed;
            const p = path orelse return error.Malformed;
            // §8.3.1: a path from its slash on, or "*" for OPTIONS.
            if (p.len == 0) return error.Malformed;
            if (p[0] != '/' and !(std.mem.eql(u8, p, "*") and std.mem.eql(u8, m, "OPTIONS"))) return error.Malformed;
            s.target = p;
        }
        // §8.3.1: the host comes from :authority, and a Host field that
        // names another is malformed.
        if (authority) |a| {
            if (host) |h| if (!std.ascii.eqlIgnoreCase(h, a)) return error.Malformed;
            host = a;
        }
        if (host) |h| try fields.insert(arena, 0, .{ .name = "host", .value = h });
        // §8.1.1: a content-length the DATA frames will not match.
        if (end_stream and s.content_length != null and s.content_length.? != 0) return error.Malformed;
        s.method = m;
        s.head = std.mem.eql(u8, m, "HEAD");
        s.fields = fields.items;
        s.has_body = !end_stream;
        s.remote_ended = end_stream;
        s.body_reader = .{
            .buffer = try arena.alloc(u8, 16 * 1024),
            .seek = 0,
            .end = 0,
            .vtable = &.{ .stream = readerStream },
        };
    }

    // The request body.

    pub fn bodyReader(s: *Stream) !*Io.Reader {
        return &s.body_reader;
    }

    fn readerStream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const s: *Stream = @alignCast(@fieldParentPtr("body_reader", r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const n = try s.readBody(dest);
        w.advance(n);
        return n;
    }

    fn readBody(s: *Stream, dest: []u8) Io.Reader.Error!usize {
        const c = s.conn;
        // A client waiting for it is told to send the body (RFC 9110
        // §10.1.1).
        if (s.expect_continue and !s.continued) {
            s.continued = true;
            s.sendHeaders("100", &.{}, null, false, true) catch return error.ReadFailed;
        }
        c.mutex.lockUncancelable(c.io);
        var n: usize = 0;
        while (true) {
            if (s.reset or c.closed) {
                c.mutex.unlock(c.io);
                return error.ReadFailed;
            }
            const there = s.recv.items[s.recv_off..];
            if (there.len > 0) {
                n = @min(there.len, dest.len);
                @memcpy(dest[0..n], there[0..n]);
                s.recv_off += n;
                if (s.recv_off == s.recv.items.len) {
                    s.recv.clearRetainingCapacity();
                    s.recv_off = 0;
                }
                break;
            }
            if (s.remote_ended) {
                c.mutex.unlock(c.io);
                return error.EndOfStream;
            }
            if (s.deadline.fired() == .body) {
                c.mutex.unlock(c.io);
                return error.ReadFailed;
            }
            c.cond.waitUncancelable(c.io, &c.mutex);
        }
        // Read: its room in the window goes back to the client, in
        // batches of half the window.
        s.unacked += @intCast(n);
        var credit: u31 = 0;
        if (!s.remote_ended and s.unacked >= stream_window / 2) {
            credit = @intCast(s.unacked);
            s.recv_window += credit;
            s.unacked = 0;
        }
        c.mutex.unlock(c.io);
        if (credit > 0) {
            _ = c.lockOutFor(s) catch return error.ReadFailed;
            defer c.unlockOut();
            frame.writeWindowUpdate(c.out, s.id, credit) catch return c.failRead();
            c.out.flush() catch return c.failRead();
        }
        return n;
    }

    // The response.

    /// The final response, all of it.
    pub fn respond(s: *Stream, status: u16, headers: []const Header, body: []const u8) !void {
        const end = s.head or body.len == 0;
        // Flushed with the body's DATA, in one write.
        try s.sendHeaders(try s.statusText(status), headers, body.len, end, end);
        if (!end) try s.sendData(body, true);
    }

    /// A 304, 204 or 1xx: HEADERS alone (a 1xx not ending the stream).
    pub fn respondNoBody(s: *Stream, status: u16, headers: []const Header) !void {
        try s.sendHeaders(try s.statusText(status), headers, null, status >= 200, true);
    }

    /// The response's HEADERS, its body to come through the `BodyWriter`.
    pub fn respondStreaming(s: *Stream, status: u16, headers: []const Header, length: ?u64) !BodyWriter {
        const end = s.head or length == 0;
        // Not flushed if a body follows: it goes with the body's first
        // DATA (as HTTP/1.1's head waits in its buffer for the body), or
        // with any other stream's next frame.
        try s.sendHeaders(try s.statusText(status), headers, length, end, end);
        if (!end) s.body_left = length;
        const buffer: []u8 = if (s.head) &.{} else try s.arena_state.allocator().alloc(u8, body_buffer_len);
        return .{ .stream = s, .writer = .{
            .buffer = buffer,
            .vtable = if (s.head) &.{ .drain = BodyWriter.elide } else &.{ .drain = BodyWriter.drain, .flush = BodyWriter.flush },
        } };
    }

    fn statusText(s: *Stream, status: u16) ![]const u8 {
        return std.fmt.allocPrint(s.arena_state.allocator(), "{d}", .{status});
    }

    /// Sends a HEADERS frame (and CONTINUATION frames): `:status`, then
    /// `headers` without the fields HTTP/2 has no place for (§8.2.2), and
    /// `content-length: length` in place of any given.
    fn sendHeaders(s: *Stream, status: []const u8, headers: []const Header, length: ?u64, end_stream: bool, flush: bool) !void {
        const c = s.conn;
        const arena = s.arena_state.allocator();
        var list: std.ArrayList(Field) = try .initCapacity(arena, headers.len + 2);
        list.appendAssumeCapacity(.{ .name = ":status", .value = status });
        for (headers) |h| {
            const skip = for ([_][]const u8{ "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade" }) |n| {
                if (std.ascii.eqlIgnoreCase(h.name, n)) break true;
            } else length != null and std.ascii.eqlIgnoreCase(h.name, "content-length");
            if (!skip) list.appendAssumeCapacity(.{ .name = h.name, .value = h.value });
        }
        if (length) |n| list.appendAssumeCapacity(.{ .name = "content-length", .value = try std.fmt.allocPrint(arena, "{d}", .{n}) });

        const max = try c.lockOutFor(s);
        defer c.unlockOut();
        c.block.clearRetainingCapacity();
        // A block encoded and not sent parts the tables (the encoder's).
        c.encoder.encode(&c.block, c.gpa, list.items) catch return c.failOut();
        if (end_stream and status[0] != '1') s.ending.store(true, .release);
        frame.writeHeaders(c.out, s.id, c.block.items, end_stream, max) catch return c.failOut();
        if (flush) c.out.flush() catch return c.failOut() else s.unflushed = true;
        const frames = (c.block.items.len + max - 1) / max;
        s.tally.add(c.block.items.len + frame.header_len * @max(frames, 1));
        if (status[0] != '1') s.responded = true;
        if (end_stream and status[0] != '1') s.ended = true;
    }

    /// The next DATA frame's length, if it may go in the same write as the
    /// one before it: `left` is what is still to send. Not while another
    /// waits for the writer, nor past what the writer's buffer or the
    /// windows (§6.9.1) have room for. Its bytes are taken from the
    /// windows. Holding the writer.
    fn another(s: *Stream, left: usize) ?usize {
        const c = s.conn;
        if (left == 0) return null;
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const n = c.dataLen(left);
        if (c.out.buffer.len - c.out.end < frame.header_len + n) return null;
        if (c.write_queue != null or s.reset or c.closed) return null;
        if (@min(c.send_window, s.send_window) < n) return null;
        c.send_window -= n;
        s.send_window -= n;
        c.allowance.earn(allowance.per_data, n);
        return n;
    }

    /// Sends `bytes` as DATA frames, as the windows allow, the last with
    /// END_STREAM if `end`.
    fn sendData(s: *Stream, bytes: []const u8, end_asked: bool) Io.Writer.Error!void {
        const c = s.conn;
        if (s.ended) return;
        // The last of a body of known length ends the stream.
        const end = end_asked or if (s.body_left) |l| l == bytes.len else false;
        var rest = bytes;
        while (true) {
            var n: usize = 0;
            if (rest.len > 0) {
                c.mutex.lockUncancelable(c.io);
                while (true) {
                    if (s.reset or c.closed or s.deadline.fired() == .write) {
                        c.mutex.unlock(c.io);
                        return error.WriteFailed;
                    }
                    const want = c.dataLen(rest.len);
                    const room = @min(c.send_window, s.send_window, want);
                    if (0 < room) {
                        n = cast(usize, room);
                        c.send_window -= @intCast(n);
                        s.send_window -= @intCast(n);
                        // Cut short by the windows, only its bytes count: a
                        // client that opens them a byte at a time (§10.5)
                        // earns nothing by the frames it gets.
                        c.allowance.earn(if (n == want) allowance.per_data else 0, n);
                        break;
                    }
                    if (s.unflushed) {
                        // The client has the head while the body waits.
                        c.mutex.unlock(c.io);
                        {
                            _ = c.lockOutFor(s) catch return error.WriteFailed;
                            defer c.unlockOut();
                            c.out.flush() catch return c.failWrite();
                        }
                        s.unflushed = false;
                        c.mutex.lockUncancelable(c.io);
                        continue;
                    }
                    c.cond.waitUncancelable(c.io, &c.mutex);
                }
                c.mutex.unlock(c.io);
            } else if (!end) return;
            var last = end and n == rest.len;
            var frames: usize = 1;
            {
                _ = c.lockOutFor(s) catch return error.WriteFailed;
                defer c.unlockOut();
                if (last) s.ending.store(true, .release);
                frame.writeDataHeader(c.out, s.id, @intCast(n), last) catch return c.failWrite();
                c.out.writeAll(rest[0..n]) catch return c.failWrite();
                while (s.another(rest.len - n)) |k| {
                    last = end and n + k == rest.len;
                    if (last) s.ending.store(true, .release);
                    frame.writeDataHeader(c.out, s.id, cast(u24, k), last) catch return c.failWrite();
                    c.out.writeAll(rest[n..][0..k]) catch return c.failWrite();
                    n += k;
                    frames += 1;
                }
                c.out.flush() catch return c.failWrite();
            }
            s.unflushed = false;
            s.tally.add(frames * frame.header_len + n);
            s.deadline.renew();
            if (s.body_left) |*l| l.* -|= n;
            rest = rest[n..];
            if (last) {
                s.ended = true;
                return;
            }
            if (rest.len == 0) return;
        }
    }
};

/// A response body being written: DATA frames.
pub const BodyWriter = struct {
    stream: *Stream,
    writer: Io.Writer,

    pub fn isEliding(b: *const BodyWriter) bool {
        return b.stream.head;
    }

    /// Ends the body: what is buffered goes, with END_STREAM.
    pub fn end(b: *BodyWriter) !void {
        if (b.stream.head) return;
        try b.stream.sendData(b.writer.buffered(), true);
        b.writer.end = 0;
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const b: *BodyWriter = @alignCast(@fieldParentPtr("writer", w));
        const s = b.stream;
        const buffered = w.buffered();
        try s.sendData(buffered, false);
        var n = buffered.len;
        for (data[0 .. data.len - 1]) |d| {
            try s.sendData(d, false);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            try s.sendData(last, false);
            n += last.len;
        }
        return w.consume(n);
    }

    fn flush(w: *Io.Writer) Io.Writer.Error!void {
        const b: *BodyWriter = @alignCast(@fieldParentPtr("writer", w));
        try b.stream.sendData(w.buffered(), false);
        w.end = 0;
    }

    /// HEAD: the body is counted and dropped.
    fn elide(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        var n = w.end;
        for (data[0 .. data.len - 1]) |d| n += d.len;
        n += data[data.len - 1].len * splat;
        return w.consume(n);
    }
};

/// §8.2.1's checks: a name that is a token (RFC 9110 §5.1) without upper
/// case, after a pseudo-header's colon; a value without NUL, CR or LF, nor
/// whitespace at either end.
fn validField(name: []const u8, value: []const u8) bool {
    if (!http.isToken(if (std.mem.startsWith(u8, name, ":")) name[1..] else name)) return false;
    for (name) |ch| if (std.ascii.isUpper(ch)) return false;
    for (value) |ch| if (ch == 0 or ch == '\r' or ch == '\n') return false;
    if (value.len > 0) {
        const ws = " \t";
        if (std.mem.indexOfScalar(u8, ws, value[0]) != null or std.mem.indexOfScalar(u8, ws, value[value.len - 1]) != null) return false;
    }
    return true;
}

test validField {
    try std.testing.expect(validField("x-a", "b c"));
    try std.testing.expect(validField(":path", "/"));
    try std.testing.expect(validField("x", ""));
    try std.testing.expect(!validField("X-A", "b"));
    try std.testing.expect(!validField("x a", "b"));
    try std.testing.expect(!validField("x:a", "b"));
    try std.testing.expect(!validField(":", "b"));
    try std.testing.expect(!validField("", "b"));
    try std.testing.expect(!validField("x", " b"));
    try std.testing.expect(!validField("x", "b\t"));
    try std.testing.expect(!validField("x", "a\r\nb: c"));
    try std.testing.expect(!validField("x", "a\x00"));
    try std.testing.expect(!validField("x\x80", "a"));
    // Every character a token may have, and those none may.
    try std.testing.expect(validField("x!#$%&'*+-.^_`|~09az", "a"));
    for ("\"(),/;<=>?@[\\]{}") |ch| try std.testing.expect(!validField(&.{ 'x', ch, 'a' }, "a"));
}

// Tests: a connection over a loopback socket, a test client made of
// `frame` and `hpack`, and a handler of the test's own. (Interop with
// other implementations: tools/check-h2.sh.)

const testing = std.testing;

/// "/big"'s body: 64 DATA frames of the default largest size.
const big_body_len = 64 * frame.min_max_frame_size;
const big_streams = 4;

const TestServer = struct {
    /// Set by "/go"; "/wait" waits for it, so the two answer in the
    /// order only concurrent streams allow.
    go: Io.Event = .unset,
    /// "/big" answers once `big_streams` have asked for it, all at once.
    big_arrived: std.atomic.Value(u32) = .init(0),
    big_go: Io.Event = .unset,
    /// The connection, once it runs.
    conn: ?*Conn = null,
    /// Holds the writer until every "/big" waits for it (`holdWriter`).
    holder: ?Io.Future(anyerror!void) = null,
    /// The connection's options.
    opts: Options = .{},
    /// Shutting down.
    draining: std.atomic.Value(bool) = .init(false),
    faults: std.atomic.Value(u32) = .init(0),
    /// "/big" bodies sent whole.
    big_done: std.atomic.Value(u32) = .init(0),
    /// Set once every "/big" waits for the writer: from then on each
    /// gives it up only once the others wait for it (`beforePass`).
    pace: std.atomic.Value(bool) = .init(false),
    /// The writer's buffer: by default as long as a client's (server.zig).
    wbuf_len: usize = 64 * 1024,
    /// How often the writer was given up (`countWrite`).
    writes: std.atomic.Value(u32) = .init(0),
    /// Watches the connection's deadline.
    wd: ?*watchdog.Watchdog = null,

    fn countWrite(ctx: *anyopaque, _: *Conn) void {
        const t: *TestServer = @ptrCast(@alignCast(ctx));
        _ = t.writes.fetchAdd(1, .acq_rel);
    }

    /// While the "/big" bodies are sent (`pace`): the writer passes on
    /// only once every other "/big" stream not yet done waits for it, so
    /// its queue decides the order, not which task the scheduler runs
    /// first (a stream that has just written must queue again).
    fn beforePass(ctx: *anyopaque, c: *Conn) void {
        const t: *TestServer = @ptrCast(@alignCast(ctx));
        if (!t.pace.load(.acquire)) return;
        for (0..5000) |_| {
            const active = big_streams - t.big_done.load(.acquire);
            if (active <= writeWaiters(c) + 1) return;
            testing.io.sleep(.fromMilliseconds(1), .awake) catch return;
        }
    }

    /// `Options.fault`: counts.
    fn countFault(context: *anyopaque, _: *const Client) bool {
        const t: *TestServer = @ptrCast(@alignCast(context));
        _ = t.faults.fetchAdd(1, .acq_rel);
        return false;
    }

    /// Takes the connection's writer, lets the "/big" streams answer, and
    /// gives the writer up once each waits for it: from then on its queue
    /// decides the order, not which task the scheduler runs first.
    fn holdWriter(t: *TestServer) anyerror!void {
        const c = t.conn.?;
        _ = try c.lockOut();
        defer c.unlockOut();
        t.big_go.set(testing.io);
        for (0..5000) |_| {
            if (big_streams <= writeWaiters(c)) {
                if (t.opts.before_pass != null) t.pace.store(true, .release);
                return;
            }
            try testing.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestStreamsNeverWaited;
    }

    fn serve(context: *anyopaque, arena: std.mem.Allocator, ex: *Exchange, client: *const Client, deadline: *Deadline) anyerror!bool {
        _ = .{ client, deadline };
        const t: *TestServer = @ptrCast(@alignCast(context));
        const io = testing.io;
        const target = ex.target();
        if (std.mem.eql(u8, target, "/wait")) {
            try t.go.wait(io);
            try ex.respond(200, null, &.{}, "waited", true);
        } else if (std.mem.eql(u8, target, "/linger")) {
            // Its task goes on after its stream has ended.
            try ex.respond(200, null, &.{}, "done", true);
            try t.go.wait(io);
        } else if (std.mem.eql(u8, target, "/fail")) {
            return error.TestHandlerFailed;
        } else if (std.mem.eql(u8, target, "/go")) {
            t.go.set(io);
            try ex.respond(200, null, &.{}, "went", true);
        } else if (std.mem.eql(u8, target, "/big")) {
            const body = try arena.alloc(u8, big_body_len);
            @memset(body, 'b');
            if (t.big_arrived.fetchAdd(1, .acq_rel) + 1 == big_streams) t.holder = try io.concurrent(holdWriter, .{t});
            try t.big_go.wait(io);
            try ex.respond(200, null, &.{}, body, true);
            _ = t.big_done.fetchAdd(1, .acq_rel);
        } else if (std.mem.eql(u8, target, "/alone")) {
            const body = try arena.alloc(u8, big_body_len);
            for (body, 0..) |*b, i| b.* = @truncate(i / 251);
            try ex.respond(200, null, &.{}, body, true);
        } else if (std.mem.eql(u8, target, "/echo")) {
            var body: Io.Writer.Allocating = .init(arena);
            const r = try ex.bodyReader();
            _ = try r.streamRemaining(&body.writer);
            var host: []const u8 = "";
            var cookie: []const u8 = "";
            var it = ex.fields();
            while (it.next()) |f| {
                if (std.mem.eql(u8, f.name, "host")) host = f.value;
                if (std.mem.eql(u8, f.name, "cookie")) cookie = f.value;
            }
            const text = try std.fmt.allocPrint(arena, "{s} {s} [{s}] [{s}] {s}", .{ ex.method(), target, host, cookie, body.written() });
            var bw = try ex.respondStreaming(201, null, &.{ .{ .name = "Connection", .value = "close" }, .{ .name = "X-Test", .value = "yes" } }, null, true);
            try bw.writer().writeAll(text);
            try bw.end();
        } else {
            try ex.respond(404, null, &.{}, "", true);
        }
        return true;
    }

    fn run(t: *TestServer, listener: *Io.net.Server) !void {
        const io = testing.io;
        const stream = try listener.accept(io);
        defer stream.close(io);
        var rbuf: [16 * 1024]u8 = undefined;
        const wbuf = try testing.allocator.alloc(u8, t.wbuf_len);
        defer testing.allocator.free(wbuf);
        var raw_in = stream.reader(io, &rbuf);
        var raw_out = stream.writer(io, wbuf);
        var mark: dscp.Mark = .{ .handle = null };
        var word: u64 = 0;
        var counted: Counted = .tally();
        const client: Client = .{
            .address = stream.socket.address,
            .ip = .fromAddress(stream.socket.address),
            .secure = false,
            .mark = &mark,
            .session_word = &word,
            .counted = &counted,
        };
        var deadline: Deadline = .init(io, stream);
        if (t.wd) |w| w.register(&deadline);
        defer if (t.wd) |w| w.unregister(&deadline);
        var payload: [frame.min_max_frame_size]u8 = undefined;
        var c: Conn = undefined;
        try c.init(testing.allocator, io, &raw_in.interface, &raw_out.interface, &client, &deadline, t.wd, .{ .context = t, .call = serve }, &t.draining, &payload, t.opts);
        defer c.deinit();
        t.conn = &c;
        c.run();
        if (t.holder) |*h| try h.await(io);
    }
};

/// How many wait for the connection's writer (`lockOutFor`).
fn writeWaiters(c: *Conn) usize {
    c.mutex.lockUncancelable(c.io);
    defer c.mutex.unlock(c.io);
    var n: usize = 0;
    var w = c.write_queue;
    while (w) |x| : (w = x.next) n += 1;
    return n;
}

const TestClient = struct {
    stream: Io.net.Stream,
    in: Io.net.Stream.Reader,
    out: Io.net.Stream.Writer,
    rbuf: [32 * 1024]u8 = undefined,
    wbuf: [32 * 1024]u8 = undefined,
    // Frames are at most the default size: the client never raises it.
    payload: [frame.min_max_frame_size]u8 = undefined,
    encoder: hpack.Encoder = .{},
    decoder: hpack.Decoder,
    block: std.ArrayList(u8) = .empty,

    fn request(cl: *TestClient, id: u31, method: []const u8, path: []const u8, extra: []const Field, end: bool) !void {
        cl.block.clearRetainingCapacity();
        var list: std.ArrayList(Field) = .empty;
        defer list.deinit(testing.allocator);
        try list.appendSlice(testing.allocator, &.{
            .{ .name = ":method", .value = method }, .{ .name = ":scheme", .value = "http" },
            .{ .name = ":path", .value = path },     .{ .name = ":authority", .value = "test.example" },
        });
        try list.appendSlice(testing.allocator, extra);
        try cl.encoder.encode(&cl.block, testing.allocator, list.items);
        try frame.writeHeaders(&cl.out.interface, id, cl.block.items, end, frame.min_max_frame_size);
        try cl.out.interface.flush();
    }

    /// The next frame; its payload is the client's until the next call.
    fn next(cl: *TestClient) !struct { frame.Header, []const u8 } {
        const h: frame.Header = .parse(try cl.in.interface.takeArray(frame.header_len));
        const p = cl.payload[0..h.length];
        try cl.in.interface.readSliceAll(p);
        return .{ h, p };
    }
};

const Answer = struct { status: []const u8 = "", fields: []const Field = &.{}, body: std.ArrayList(u8) = .empty, done: bool = false };

/// Reads frames until each of `answers` (by stream id, 1, 3, 5...) has
/// ended; the order streams ended in is in `order`.
fn testAnswers(cl: *TestClient, arena: std.mem.Allocator, answers: []Answer, order: []u31) !void {
    var ended: usize = 0;
    while (ended < answers.len) {
        const h, const p = try cl.next();
        const f = try frame.Frame.parse(h, p);
        const i = (h.stream -| 1) / 2;
        switch (f) {
            .headers => |hd| {
                const r = try cl.decoder.decode(arena, hd.fragment, 1 << 20);
                answers[i].status = r.fields[0].value;
                answers[i].fields = r.fields[1..];
            },
            .data => |d| try answers[i].body.appendSlice(arena, d.data),
            .rst_stream, .goaway => return error.TestUnexpectedReset,
            else => continue,
        }
        if (h.flags & frame.flags.end_stream != 0) {
            order[ended] = h.stream;
            ended += 1;
        }
    }
}

test "streams are served at once, bodies read and written, fields as HTTP/1.1 parents need them" {
    const io = testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server: TestServer = .{};
    var task = try io.concurrent(TestServer.run, .{ &server, &listener });
    defer _ = task.cancel(io) catch {};

    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    // On a failure, before the server task is canceled: its streams would
    // otherwise block writing to a client no one reads.
    errdefer stream.close(io);
    var cl: TestClient = .{ .stream = stream, .in = undefined, .out = undefined, .decoder = try .init(testing.allocator, 4096) };
    defer cl.decoder.deinit();
    defer cl.encoder.deinit(testing.allocator);
    defer cl.block.deinit(testing.allocator);
    cl.in = stream.reader(io, &cl.rbuf);
    cl.out = stream.writer(io, &cl.wbuf);
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try cl.out.interface.writeAll(frame.preface);
    try frame.writeSettings(&cl.out.interface, &.{});
    // Stream 1 waits for stream 3: it can end only if both run at once.
    try cl.request(1, "GET", "/wait", &.{}, true);
    try cl.request(3, "GET", "/go", &.{}, true);
    // A body in two DATA frames, two cookies.
    try cl.request(5, "POST", "/echo", &.{ .{ .name = "cookie", .value = "a=1" }, .{ .name = "cookie", .value = "b=2" } }, false);
    try frame.writeDataHeader(&cl.out.interface, 5, 3, false);
    try cl.out.interface.writeAll("abc");
    try frame.writeDataHeader(&cl.out.interface, 5, 3, true);
    try cl.out.interface.writeAll("def");
    try cl.out.interface.flush();

    var answers: [3]Answer = @splat(.{});
    var order: [3]u31 = undefined;
    try testAnswers(&cl, arena, &answers, &order);
    try testing.expectEqualStrings("200", answers[0].status);
    try testing.expectEqualStrings("waited", answers[0].body.items);
    try testing.expectEqualStrings("went", answers[1].body.items);
    // Stream 1 ended at all: it waited on stream 3, so both ran at once.
    // (Either may end first: stream 3 wakes it before answering.)
    // Host from :authority, cookies joined (§8.2.3).
    try testing.expectEqualStrings("201", answers[2].status);
    try testing.expectEqualStrings("POST /echo [test.example] [a=1; b=2] abcdef", answers[2].body.items);
    // Connection is dropped (§8.2.2); names go lower case (§8.2.1).
    try testing.expectEqual(1, answers[2].fields.len);
    try testing.expectEqualStrings("x-test", answers[2].fields[0].name);
    stream.close(io);
    try task.await(io);
}

/// The "/big" streams' DATA as the client gets it: the longest run of one
/// stream's frames once all have begun, and how many had begun when the
/// first ended.
fn takeTurns(newest_first: bool) !struct { longest: usize, begun_at_first_end: usize } {
    const io = testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server: TestServer = .{};
    server.opts = .{ .before_pass = .{ .ctx = &server, .f = TestServer.beforePass }, .newest_first = newest_first };
    var task = try io.concurrent(TestServer.run, .{ &server, &listener });
    defer _ = task.cancel(io) catch {};

    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    // On a failure, before the server task is canceled: its streams would
    // otherwise block writing to a client no one reads.
    errdefer stream.close(io);
    var cl: TestClient = .{ .stream = stream, .in = undefined, .out = undefined, .decoder = try .init(testing.allocator, 4096) };
    defer cl.decoder.deinit();
    defer cl.encoder.deinit(testing.allocator);
    defer cl.block.deinit(testing.allocator);
    cl.in = stream.reader(io, &cl.rbuf);
    cl.out = stream.writer(io, &cl.wbuf);

    // Windows that hold every body whole, and the bodies sent once all
    // the streams have started: flow control and the tasks' start do not
    // make the streams take turns, the writer does. Each gives the writer
    // up only once the others wait for it (`TestServer.beforePass`), so
    // its queue decides, not which task the scheduler runs first.
    try cl.out.interface.writeAll(frame.preface);
    try frame.writeSettings(&cl.out.interface, &.{.{ .id = .initial_window_size, .value = 1 << 24 }});
    try frame.writeWindowUpdate(&cl.out.interface, 0, 1 << 30);
    const n = big_streams;
    for (0..n) |i| try cl.request(@intCast(1 + 2 * i), "GET", "/big", &.{}, true);

    var got: [n]usize = @splat(0);
    var started: usize = 0;
    var ended: usize = 0;
    var begun_at_first_end: usize = 0;
    var last: u31 = 0;
    var run: usize = 0;
    var longest: usize = 0;
    while (ended < n) {
        const h, const p = try cl.next();
        const f = try frame.Frame.parse(h, p);
        switch (f) {
            .data => |d| {
                const i = (h.stream - 1) / 2;
                if (got[i] == 0) started += 1;
                got[i] += d.data.len;
                if (h.stream == last) run += 1 else run = 1;
                last = h.stream;
                if (started == n) longest = @max(longest, run);
                if (h.flags & frame.flags.end_stream != 0) {
                    if (ended == 0) begun_at_first_end = started;
                    ended += 1;
                }
            },
            .rst_stream, .goaway => return error.TestUnexpectedReset,
            else => {},
        }
    }
    for (got) |g| try testing.expectEqual(big_body_len, g);
    stream.close(io);
    try task.await(io);
    return .{ .longest = longest, .begun_at_first_end = begun_at_first_end };
}

test "streams with bodies to send take turns at the writer" {
    // The writer goes to the oldest waiting for it: every stream begins
    // before any ends, and none holds it for long (a mutex gave one body
    // whole).
    const fair = try takeTurns(false);
    try testing.expectEqual(big_streams, fair.begun_at_first_end);
    try testing.expectEqual(1, fair.longest);
    // Negative control: given to the newest waiting, two streams pass the
    // writer between them, and end before the others begin.
    const newest = try takeTurns(true);
    try testing.expect(newest.begun_at_first_end < big_streams);
}

/// Asks for "/alone", the only stream, with stream windows of `window`,
/// and returns how many writes the answer took. Checks the body and, as it
/// comes, that it keeps to the window.
fn writesAlone(wbuf_len: usize, window: u32) !u32 {
    const io = testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server: TestServer = .{ .wbuf_len = wbuf_len };
    server.opts = .{ .before_pass = .{ .ctx = &server, .f = TestServer.countWrite } };
    var task = try io.concurrent(TestServer.run, .{ &server, &listener });
    defer _ = task.cancel(io) catch {};
    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    errdefer stream.close(io);
    var cl: TestClient = .{ .stream = stream, .in = undefined, .out = undefined, .decoder = try .init(testing.allocator, 4096) };
    defer cl.decoder.deinit();
    defer cl.encoder.deinit(testing.allocator);
    defer cl.block.deinit(testing.allocator);
    cl.in = stream.reader(io, &cl.rbuf);
    cl.out = stream.writer(io, &cl.wbuf);
    try cl.out.interface.writeAll(frame.preface);
    try frame.writeSettings(&cl.out.interface, &.{.{ .id = .initial_window_size, .value = window }});
    try frame.writeWindowUpdate(&cl.out.interface, 0, 1 << 30);
    try cl.request(1, "GET", "/alone", &.{}, true);
    var got: usize = 0;
    var allowed: usize = window;
    while (true) {
        const h, const p = try cl.next();
        switch (try frame.Frame.parse(h, p)) {
            .data => |d| {
                for (d.data, got..) |b, i| try testing.expectEqual(@as(u8, @truncate(i / 251)), b);
                got += d.data.len;
                try testing.expect(got <= allowed);
                if (h.flags & frame.flags.end_stream != 0) break;
                if (got == allowed) {
                    allowed += window;
                    try frame.writeWindowUpdate(&cl.out.interface, 1, cast(u31, window));
                    try cl.out.interface.flush();
                }
            },
            .rst_stream, .goaway => return error.TestUnexpectedReset,
            else => {},
        }
    }
    try testing.expectEqual(big_body_len, got);
    stream.close(io);
    try task.await(io);
    return server.writes.load(.acquire);
}

test "a stream alone sends several DATA frames in a write, within its window" {
    // 65 frames, the first with the HEADERS in the buffer: 3 with those,
    // then 4 a write; and the connection's own few.
    try testing.expect(try writesAlone(64 * 1024, 1 << 24) <= 17 + 6);
    // Negative control: a buffer of one frame, a write for each.
    try testing.expect(65 <= try writesAlone(16 * 1024, 1 << 24));
    // A window smaller than the buffer.
    _ = try writesAlone(64 * 1024, 40_000);
}

test "what counts as the client's fault, and what does not" {
    const io = testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server: TestServer = .{};
    server.opts = .{ .max_concurrent_streams = 1, .fault = .{ .context = &server, .call = TestServer.countFault } };
    var task = try io.concurrent(TestServer.run, .{ &server, &listener });
    defer _ = task.cancel(io) catch {};

    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    errdefer stream.close(io);
    var cl: TestClient = .{ .stream = stream, .in = undefined, .out = undefined, .decoder = try .init(testing.allocator, 4096) };
    defer cl.decoder.deinit();
    defer cl.encoder.deinit(testing.allocator);
    defer cl.block.deinit(testing.allocator);
    cl.in = stream.reader(io, &cl.rbuf);
    cl.out = stream.writer(io, &cl.wbuf);
    const out = &cl.out.interface;

    try out.writeAll(frame.preface);
    try frame.writeSettings(out, &.{});
    // Not: a stream opened when the one before has ended, though burrow,
    // whose task for it goes on, refuses it.
    try cl.request(1, "GET", "/linger", &.{}, true);
    try testing.expectEqual(null, try testEnd(&cl, 1));
    try cl.request(3, "GET", "/go", &.{}, true);
    try testing.expectEqual(.refused_stream, try testEnd(&cl, 3));
    try testing.expectEqual(0, server.faults.load(.acquire));
    server.go.set(io);
    try testIdle(&server);
    server.go.reset();
    // Not: the handler failing.
    try cl.request(5, "GET", "/fail", &.{}, true);
    try testing.expectEqual(.internal_error, try testEnd(&cl, 5));
    try testIdle(&server);
    // Nor a GOAWAY without an error, after which the client may go on.
    try frame.writeGoAway(out, 0, .no_error, "");
    try cl.request(7, "GET", "/none", &.{}, true);
    try testing.expectEqual(null, try testEnd(&cl, 7));
    try testIdle(&server);
    try testing.expectEqual(0, server.faults.load(.acquire));

    // One too many at once.
    try cl.request(9, "GET", "/wait", &.{}, true);
    try cl.request(11, "GET", "/none", &.{}, true);
    try testing.expectEqual(.refused_stream, try testEnd(&cl, 11));
    try testing.expectEqual(1, server.faults.load(.acquire));
    server.go.set(io);
    try testing.expectEqual(null, try testEnd(&cl, 9));
    try testIdle(&server);
    server.go.reset();
    // A malformed request (§8.2.2).
    try cl.request(13, "GET", "/none", &.{.{ .name = "connection", .value = "close" }}, true);
    try testing.expectEqual(.protocol_error, try testEnd(&cl, 13));
    try testing.expectEqual(2, server.faults.load(.acquire));
    // A stream it cancels, whatever the code; the answer to the one after
    // shows it was read.
    try cl.request(15, "GET", "/wait", &.{}, true);
    try frame.writeRstStream(out, 15, .no_error);
    try cl.request(17, "GET", "/none", &.{}, true);
    _ = try testEnd(&cl, 17);
    try testing.expectEqual(3, server.faults.load(.acquire));
    server.go.set(io);
    try testIdle(&server);
    server.go.reset();

    // Shutting down: the request that finds it so is served, with a GOAWAY;
    // one that crosses that is refused, and no fault, though it is also
    // one too many.
    server.draining.store(true, .release);
    try cl.request(19, "GET", "/wait", &.{}, true);
    try cl.request(21, "GET", "/none", &.{}, true);
    try testing.expectEqual(.refused_stream, try testEnd(&cl, 21));
    server.go.set(io);
    try testing.expectEqual(null, try testEnd(&cl, 19));
    try testing.expectEqual(3, server.faults.load(.acquire));
    stream.close(io);
    try task.await(io);
}

/// What a client sends in `testFlood`.
const Flood = enum {
    pings,
    settings,
    priorities,
    unknown,
    empty_data,
    padding,
    windows,
    dead_resets,
    reset_data,
    byte_windows,
    // Good clients: more frames than the limit alone allows, each with
    // requests or a body to account for it.
    many_requests,
    large_body,
    /// A refused upload's, on its way when burrow reset the stream.
    late_data,

    fn good(f: Flood) bool {
        return f == .many_requests or f == .large_body or f == .late_data;
    }
};

/// The code of the GOAWAY a client gets for `flood`: null if none, and it
/// is served after it.
fn testFlood(flood: Flood, rate: u32) !?frame.ErrorCode {
    const io = testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var floods: std.atomic.Value(u64) = .init(0);
    var server: TestServer = .{ .opts = .{ .control_frames_per_second = rate, .floods = &floods } };
    var task = try io.concurrent(TestServer.run, .{ &server, &listener });
    defer _ = task.cancel(io) catch {};
    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var cl: TestClient = .{ .stream = stream, .in = undefined, .out = undefined, .decoder = try .init(testing.allocator, 4096) };
    defer cl.decoder.deinit();
    defer cl.encoder.deinit(testing.allocator);
    defer cl.block.deinit(testing.allocator);
    cl.in = stream.reader(io, &cl.rbuf);
    cl.out = stream.writer(io, &cl.wbuf);
    const out = &cl.out.interface;
    try out.writeAll(frame.preface);
    // A window for its bodies of nothing, to be opened a byte at a time.
    try frame.writeSettings(out, if (flood == .byte_windows) &.{.{ .id = .initial_window_size, .value = 0 }} else &.{});
    try cl.request(1, "GET", "/none", &.{}, true);
    try testing.expectEqual(null, try testEnd(&cl, 1));
    try testIdle(&server);
    var last: u31 = 3;
    switch (flood) {
        .empty_data, .padding => try cl.request(3, "POST", "/echo", &.{}, false),
        .byte_windows, .large_body => try cl.request(3, "GET", "/alone", &.{}, true),
        // Answered with its body not all here: reset, with NO_ERROR.
        .reset_data, .late_data => {
            try cl.request(3, "POST", "/none", &.{}, false);
            while (true) {
                const h, _ = try cl.next();
                if (h.type == .rst_stream) break;
            }
        },
        else => {},
    }
    // One step does not fill the sockets' buffers, so that both ends would
    // wait to write; past the limit of the first ones.
    for (0..100) |i| switch (flood) {
        .pings => try frame.writePing(out, "12345678".*, i % 2 == 1),
        .settings => try frame.writeSettings(out, &.{}),
        .priorities => {
            try frame.writeHeader(out, 5, .priority, 0, 9);
            try out.writeAll(&@as([5]u8, @splat(0)));
        },
        .unknown => try frame.writeHeader(out, 0, @fromBackingInt(0xfa), 0, 0),
        .empty_data => try frame.writeDataHeader(out, 3, 0, false),
        .padding => {
            try frame.writeHeader(out, 2, .data, frame.flags.padded, 3);
            try out.writeAll(&.{ 1, 0 });
        },
        .reset_data, .late_data => {
            const n: u24 = if (flood == .late_data) 256 else 1;
            try frame.writeDataHeader(out, 3, n, false);
            try out.splatByteAll('x', n);
        },
        .windows => try frame.writeWindowUpdate(out, 0, 1),
        .byte_windows => try frame.writeWindowUpdate(out, 3, 1),
        .dead_resets => try frame.writeRstStream(out, 1, .no_error),
        .many_requests => {
            for (0..3) |_| {
                try frame.writeHeader(out, 5, .priority, 0, 9);
                try out.writeAll(&@as([5]u8, @splat(0)));
            }
            try cl.request(last, "GET", "/none", &.{}, true);
            try testing.expectEqual(null, try testEnd(&cl, last));
            last += 2;
        },
        .large_body => {},
    };
    if (flood == .large_body) {
        // Both windows given back for every 4 KiB read.
        var got: usize = 0;
        var owed: usize = 0;
        while (got < big_body_len) {
            const h, const p = try cl.next();
            const f = try frame.Frame.parse(h, p);
            if (f == .goaway) return f.goaway.code;
            if (f != .data) continue;
            got += f.data.data.len;
            owed += f.data.data.len;
            while (4096 <= owed) : (owed -= 4096) {
                try frame.writeWindowUpdate(out, 0, 4096);
                try frame.writeWindowUpdate(out, 3, 4096);
            }
            try out.flush();
        }
        last += 2;
    }
    if (flood == .byte_windows) try frame.writeRstStream(out, 3, .no_error);
    if (flood == .empty_data or flood == .padding or flood == .byte_windows or flood == .reset_data or flood == .late_data) last = 5;
    try cl.request(last, "GET", "/none", &.{}, true);
    while (true) {
        const h, const p = try cl.next();
        const f = try frame.Frame.parse(h, p);
        if (f == .goaway) {
            try testing.expectEqual(1, floods.load(.monotonic));
            return f.goaway.code;
        }
        if (h.stream == last and h.flags & frame.flags.end_stream != 0) break;
    }
    try testing.expectEqual(0, floods.load(.monotonic));
    return null;
}

test "control frames without end: ENHANCE_YOUR_CALM; not for a client whose requests and bodies account for them (§10.5)" {
    for (std.enums.values(Flood)) |flood| {
        errdefer std.debug.print("flood: {s}\n", .{@tagName(flood)});
        // Ten at once, and five more a second.
        try testing.expectEqual(if (flood.good()) null else frame.ErrorCode.enhance_your_calm, try testFlood(flood, 5));
        // Control: with no limit, served on.
        try testing.expectEqual(null, try testFlood(flood, 0));
        // Nor is a hundred too many by default.
        try testing.expectEqual(null, try testFlood(flood, 100));
    }
}

/// How a client gives up the requests it opens, in `testCancels`.
const GiveUp = enum {
    cancel,
    no_error,
    // Burrow resets the stream, for a fault of the client's.
    zero_window,
    after_end,
    bad_body,
    bad_trailers,
    /// It lets as many finish, which buys it nothing.
    half,
};

/// The code of the GOAWAY a client gets that gives up thirty requests, one
/// after another, with five allowed at once: null if none. Either way one it
/// opened before them is answered.
fn testCancels(how: GiveUp, rate: u32) !?frame.ErrorCode {
    const io = testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var goaways: std.atomic.Value(u64) = .init(0);
    var server: TestServer = .{ .opts = .{
        .max_concurrent_streams = 5,
        .control_frames_per_second = 0,
        .canceled_requests_per_second = rate,
        .cancel_goaways = &goaways,
    } };
    var task = try io.concurrent(TestServer.run, .{ &server, &listener });
    defer _ = task.cancel(io) catch {};
    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var cl: TestClient = .{ .stream = stream, .in = undefined, .out = undefined, .decoder = try .init(testing.allocator, 4096) };
    defer cl.decoder.deinit();
    defer cl.encoder.deinit(testing.allocator);
    defer cl.block.deinit(testing.allocator);
    cl.in = stream.reader(io, &cl.rbuf);
    cl.out = stream.writer(io, &cl.wbuf);
    const out = &cl.out.interface;
    try out.writeAll(frame.preface);
    // No body gets through, so none of these responses can finish.
    try frame.writeSettings(out, &.{.{ .id = .initial_window_size, .value = 0 }});
    try cl.request(1, "GET", "/wait", &.{}, true);
    var id: u31 = 3;
    var requests: u64 = 1;
    for (0..30) |_| {
        const post = how == .bad_body or how == .bad_trailers;
        try cl.request(id, if (post) "POST" else "GET", if (post) "/echo" else "/alone", if (post) &.{.{ .name = "content-length", .value = "1" }} else &.{}, !post);
        switch (how) {
            .cancel, .half => try frame.writeRstStream(out, id, .cancel),
            .no_error => try frame.writeRstStream(out, id, .no_error),
            .zero_window => {
                try frame.writeHeader(out, 4, .window_update, 0, id);
                try out.writeAll(&@as([4]u8, @splat(0)));
            },
            .after_end, .bad_body => {
                try frame.writeDataHeader(out, id, 2, false);
                try out.writeAll("xx");
            },
            .bad_trailers => try cl.request(id, "POST", "/echo", &.{}, true),
        }
        id += 2;
        requests += 1;
        if (how == .half) {
            try cl.request(id, "GET", "/none", &.{}, true);
            id += 2;
            requests += 1;
        }
        try out.flush();
        if (try testGivenUp(&server, requests)) break;
    }
    const told = goaways.load(.monotonic);
    if (told != 0) {
        try cl.request(id, "GET", "/none", &.{}, true);
        try testing.expectEqual(.refused_stream, try testEnd(&cl, id));
    }
    try frame.writeWindowUpdate(out, 1, 100);
    try out.flush();
    server.go.set(io);
    try testing.expectEqual(null, try testEnd(&cl, 1));
    try testing.expectEqual(told, goaways.load(.monotonic));
    try testing.expectEqual(told != 0, server.conn.?.goaway_sent);
    return if (told == 0) null else .no_error;
}

/// Waits until `requests` have come and all but the first are over, or the
/// connection was told GOAWAY: whether it was.
fn testGivenUp(server: *TestServer, requests: u64) !bool {
    for (0..5000) |_| {
        if (server.conn) |c| {
            c.mutex.lockUncancelable(c.io);
            defer c.mutex.unlock(c.io);
            if (c.goaway_sent) return true;
            if (c.requests == requests and c.active == 1) return false;
        }
        try testing.io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestStillActive;
}

test "requests opened and given up without end: GOAWAY, and those in progress finish (§10.5)" {
    for (std.enums.values(GiveUp)) |how| {
        errdefer std.debug.print("given up: {s}\n", .{@tagName(how)});
        // Ten at once, and one more a second.
        try testing.expectEqual(.no_error, try testCancels(how, 1));
        // Control: with no limit, served on.
        try testing.expectEqual(null, try testCancels(how, 0));
        // Nor are thirty too many by default.
        try testing.expectEqual(null, try testCancels(how, 20));
    }
}

test "an idle connection is told GOAWAY before it is closed, at a shutdown and at the idle timeout" {
    const io = testing.io;
    const End = enum { shutdown, timeout, late_request, control };
    for ([_]End{ .shutdown, .timeout, .late_request, .control }) |end| {
        const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        var listener = try addr.listen(io, .{});
        defer listener.deinit(io);
        var wd: watchdog.Watchdog = .{ .io = io, .tick_ms = 10 };
        var watching = try io.concurrent(watchdog.Watchdog.run, .{&wd});
        defer watching.cancel(io);
        var server: TestServer = .{ .wd = &wd };
        server.opts = .{ .going_away_ms = if (end == .late_request) 5000 else 300, .no_idle_goaway = end == .control };
        if (end == .timeout) server.opts.timeouts.idle_ms = 100;
        var task = try io.concurrent(TestServer.run, .{ &server, &listener });
        defer _ = task.cancel(io) catch {};

        const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var cl: TestClient = .{ .stream = stream, .in = undefined, .out = undefined, .decoder = try .init(testing.allocator, 4096) };
        defer cl.decoder.deinit();
        defer cl.encoder.deinit(testing.allocator);
        defer cl.block.deinit(testing.allocator);
        cl.in = stream.reader(io, &cl.rbuf);
        cl.out = stream.writer(io, &cl.wbuf);
        const out = &cl.out.interface;
        try out.writeAll(frame.preface);
        try frame.writeSettings(out, &.{});
        try cl.request(1, "GET", "/none", &.{}, true);
        try testing.expectEqual(null, try testEnd(&cl, 1));
        try testIdle(&server);
        const before = watchdog.nowMs(io);
        if (end != .timeout) {
            wd.draining.store(true, .release);
            server.draining.store(true, .release);
        }
        if (end == .control) {
            try testing.expectError(error.EndOfStream, cl.next());
            try task.await(io);
            continue;
        }
        const h, const p = try cl.next();
        const f = try frame.Frame.parse(h, p);
        try testing.expectEqual(frame.ErrorCode.no_error, f.goaway.code);
        try testing.expectEqual(1, f.goaway.last_stream);
        // One that crossed it: above its last stream, and refused; and an
        // error after that names no higher stream.
        if (end == .late_request) {
            try cl.request(3, "GET", "/none", &.{}, true);
            try testing.expectEqual(.refused_stream, try testEnd(&cl, 3));
            try frame.writeWindowUpdate(out, 99, 1);
            try out.flush();
            const h2_, const p2 = try cl.next();
            const g = (try frame.Frame.parse(h2_, p2)).goaway;
            try testing.expectEqual(frame.ErrorCode.protocol_error, g.code);
            try testing.expectEqual(1, g.last_stream);
        } else {
            // Then closed, and only then, with nothing more said.
            try testing.expectError(error.EndOfStream, cl.next());
            try testing.expect(server.opts.going_away_ms <= watchdog.nowMs(io) - before);
        }
        try task.await(io);
    }
}

/// Reads until stream `id` ends: the code it was reset with, null if it
/// was answered.
fn testEnd(cl: *TestClient, id: u31) !?frame.ErrorCode {
    try cl.out.interface.flush();
    while (true) {
        const h, const p = try cl.next();
        if (h.stream != id) continue;
        const f = try frame.Frame.parse(h, p);
        if (f == .rst_stream) return f.rst_stream.code;
        if (h.flags & frame.flags.end_stream != 0) return null;
    }
}

/// Waits until no stream's task runs.
fn testIdle(server: *TestServer) !void {
    const c = server.conn.?;
    for (0..5000) |_| {
        c.mutex.lockUncancelable(c.io);
        const active = c.active;
        c.mutex.unlock(c.io);
        if (active == 0) return;
        try testing.io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestStillActive;
}
