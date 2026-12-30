//! An HTTP/2 connection (RFC 9113) as a client uses one: burrow's to a
//! parent. Many requests at once, each on a stream of its own.
//!
//! Who does what:
//! - The reader (`run`) reads every frame, decodes every field block (the
//!   HPACK table is the connection's), keeps the streams' states and
//!   windows, and answers SETTINGS and PING. It never waits on a stream:
//!   a response body is held in its stream, at most the stream's window
//!   of it (`Options.stream_window`), which goes back to the parent only
//!   as the body is read (`Stream.read`). A slow reader holds up its own
//!   stream and no other.
//! - A request's task opens its stream (`Conn.request`: HEADERS, then the
//!   body as DATA as the windows allow), waits for the response head
//!   (`Stream.head`), reads the body, and closes the stream.
//! - Frames are written whole under `write_mutex`; a field block's HEADERS
//!   and CONTINUATION go together (§4.3), and stream ids go out in the
//!   order they were taken (§5.1.1). Leaving the writer flushes, unless
//!   another task waits for it: its frames then go in the same write.
//! - Each stream waits on its own condition, woken by what concerns it,
//!   or by what concerns them all (`wakeAll`).
//!
//! A frame is written whole, whatever happens to the task writing it: the
//! write is not a cancelation point (`lockWriter`), as a frame cut short
//! would end the connection for every stream. A request canceled while
//! its body goes out stops between frames.
//!
//! Locks, in this order: `write_mutex`, then `mutex` (the state: streams,
//! windows, settings; held for no I/O).
//!
//! What failed, as a request's error (`Error`), says whether the request
//! may be sent again: `error.Refused` when the parent did not process it
//! (REFUSED_STREAM, a stream above a GOAWAY's last, or never sent), so any
//! method may go again (§8.7); `error.Closed` when the connection ended
//! and it may have.
//!
//! Timeouts: each stream has a deadline (`Stream.deadline`, a wake), on
//! the watchdog given to `request` (`Limits`), armed from the start, so it
//! covers the wait for a free stream and the request body; the owner arms
//! it again as it goes. A wait on the stream ends with `error.Timeout`
//! once it fires. Waits are cancelable.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const frame = @import("frame.zig");
const hpack = @import("hpack.zig");
const http = @import("../http.zig");
const Field = http.Field;
const watchdog = @import("../watchdog.zig");
const allowance = @import("allowance.zig");
const Deadline = watchdog.Deadline;
const Phase = watchdog.Phase;

pub const Options = struct {
    /// Each stream's receive window (SETTINGS_INITIAL_WINDOW_SIZE): the
    /// most of a response body held before it is read.
    stream_window: u31 = 1 << 20,
    /// The connection's receive window: what all streams' bodies may have
    /// in flight together.
    connection_window: u31 = 16 << 20,
    /// The largest response header list (§6.5.2's count); a larger one
    /// fails its stream.
    max_header_list_size: u32 = 64 * 1024,
    /// The connection's socket deadline, if any: armed (phase `write`,
    /// for `write_ms`) while a frame is written, so a parent that stops
    /// reading ends the connection rather than holding its writers. The
    /// watchdog renews it while the parent acknowledges data.
    write_deadline: ?*Deadline = null,
    write_ms: u32 = 60_000,
    /// Frames that bring no response the parent may send, a second, beyond
    /// those the requests account for (`Conn.overhead`); two seconds'
    /// worth may come at once. 0: no limit.
    control_frames_per_second: u32 = 100,
    /// Counts the connections ended for more.
    floods: ?*std.atomic.Value(u64) = null,
    /// A negative control: `awaitSettings` returns once the parent's
    /// first SETTINGS is read, before it is applied (after a pause, so a
    /// request opened then goes out under the defaults).
    settle_before_apply: bool = false,
};

pub const Error = error{
    /// The parent did not process the request: it may go again, on
    /// another connection, whatever its method.
    Refused,
    /// The connection ended; the parent may have processed the request.
    Closed,
    /// The parent reset the stream once it had the request.
    Reset,
    /// The response broke HTTP/2's rules (§8.1.1, §8.3.2).
    Malformed,
    /// The response head is larger than `max_header_list_size`.
    HeadTooLong,
    /// The stream's deadline passed.
    Timeout,
    Canceled,
    OutOfMemory,
};

/// A request: the pseudo-header fields, then the fields (as for HTTP/1.1:
/// any case; those HTTP/2 has no place for are left out, §8.2.2), and the
/// body.
pub const Request = struct {
    method: []const u8,
    scheme: []const u8,
    authority: []const u8,
    path: []const u8,
    fields: []const Field = &.{},
    body: ?[]const u8 = null,
};

/// A request's time limit: its stream's deadline, on `watchdog`, armed
/// (phase `parent`) at `until_ms` on the awake clock (`watchdog.nowMs`).
pub const Limits = struct {
    watchdog: ?*watchdog.Watchdog = null,
    until_ms: ?i64 = null,
};

/// A final response's head: the status, and the fields but `:status`, in
/// the stream's arena.
pub const Head = struct {
    status: u16,
    fields: []const Field,
};

/// Why the connection ended, if it did for a reason of its own.
pub const Failure = enum {
    /// The parent's first frame was not SETTINGS: it does not speak
    /// HTTP/2 (an HTTP/1.1 server answering a preface, say).
    not_http2,
    /// The parent broke the protocol; burrow sent GOAWAY.
    protocol,
    /// It sent control frames without end (§10.5); burrow sent GOAWAY.
    flood,
};

/// Fields HTTP/2 has no place for (§8.2.2), and Host, which `:authority`
/// carries (§8.3.1).
const dropped_fields = [_][]const u8{ "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "host" };

pub const Conn = struct {
    gpa: std.mem.Allocator,
    io: Io,
    in: *Io.Reader,
    out: *Io.Writer,
    options: Options,
    /// A frame's payload, as read (at most our SETTINGS_MAX_FRAME_SIZE,
    /// the default).
    payload: []u8,

    mutex: Io.Mutex = .init,
    /// For waits on the connection: a free stream, the first SETTINGS. A
    /// stream's own waits are on its `cond`, woken only by what concerns
    /// it, or the whole connection (`wakeAll`): on io_uring each futex
    /// wait and wake is a ring operation.
    cond: Io.Condition = .init,
    write_mutex: Io.Mutex = .init,
    /// Tasks waiting for the writer: while there are any, the one leaving
    /// it leaves its frames to them to flush (`unlockWriter`).
    writers_waiting: std.atomic.Value(u32) = .init(0),

    // The writer's (under `write_mutex`).
    encoder: hpack.Encoder = .{},
    block: std.ArrayList(u8) = .empty,

    // The reader's own.
    decoder: hpack.Decoder,
    field_block: frame.FieldBlock,
    /// For field blocks no stream keeps (1xx, trailers, closed streams).
    scratch: std.heap.ArenaAllocator,
    /// Control frames the parent may still send (`overhead`).
    allowance: allowance.Allowance,

    // Under `mutex`.
    peer: frame.Settings = .{},
    /// The parent's first SETTINGS came: it speaks HTTP/2.
    settled: bool = false,
    send_window: i64 = 65535,
    /// What the parent may still send on the connection, all streams.
    recv_window: i64 = 65535,
    streams: std.AutoHashMapUnmanaged(u31, *Stream) = .empty,
    /// The next stream id (odd, §5.1.1); past the largest, none is left.
    next_id: u32 = 1,
    /// Streams open or being opened: at most the parent's
    /// SETTINGS_MAX_CONCURRENT_STREAMS.
    active: u32 = 0,
    /// Streams opened on the connection so far.
    opened: u32 = 0,
    /// Nothing more is read or written: the reader ended, or a write
    /// failed.
    closed: bool = false,
    failure: ?Failure = null,
    /// A GOAWAY's last stream: streams above it were not processed, and no
    /// new ones may open.
    goaway_last: ?u31 = null,
    /// burrow sent GOAWAY: no new streams.
    goaway_sent: bool = false,
    /// Streams burrow closed or reset lately: frames in flight on them
    /// are dropped (§5.1, §6.4), not taken as errors.
    reset_ids: [32]u31 = @splat(0),
    reset_next: usize = 0,
    /// When the last stream closed (awake ms), or the connection started.
    idle_since_ms: i64 = 0,
    /// A PING of ours not yet acknowledged: its data, and when it went.
    ping_out: ?struct { data: [8]u8, at_ms: i64 } = null,
    pings_sent: u64 = 0,

    /// When a frame last came (awake ms): the parent is alive. Atomic: the
    /// reader sets it with no lock.
    last_frame_ms: std.atomic.Value(i64) = .init(0),

    /// `payload` is at least `frame.min_max_frame_size` bytes.
    pub fn init(c: *Conn, gpa: std.mem.Allocator, io: Io, in: *Io.Reader, out: *Io.Writer, payload: []u8, options: Options) !void {
        std.debug.assert(payload.len >= frame.min_max_frame_size);
        c.* = .{
            .gpa = gpa,
            .io = io,
            .in = in,
            .out = out,
            .options = options,
            .payload = payload,
            .decoder = try .init(gpa, 4096),
            // Past this the connection ends, with all its streams: far
            // over what fails one stream, however little that is.
            .field_block = .{ .max_bytes = 2 * @max(64 * 1024, cast(usize, options.max_header_list_size)), .max_frames = 128 },
            .scratch = .init(gpa),
            .allowance = .init(options.control_frames_per_second, watchdog.nowMs(io)),
        };
    }

    /// After `run` has returned and every stream is closed.
    pub fn deinit(c: *Conn) void {
        std.debug.assert(c.streams.count() == 0);
        c.streams.deinit(c.gpa);
        c.decoder.deinit();
        c.encoder.deinit(c.gpa);
        c.field_block.deinit(c.gpa);
        c.block.deinit(c.gpa);
        c.scratch.deinit();
    }

    /// Sends the client's preface (§3.4): the magic, SETTINGS, and the
    /// connection's larger window. Before `run`; requests may follow at
    /// once, without waiting for the parent's SETTINGS.
    pub fn start(c: *Conn) error{Closed}!void {
        const protect = c.lockWriter();
        defer c.unlockWriter(protect);
        c.out.writeAll(frame.preface) catch return c.failOut();
        frame.writeSettings(c.out, &.{
            .{ .id = .enable_push, .value = 0 },
            .{ .id = .initial_window_size, .value = c.options.stream_window },
            .{ .id = .max_header_list_size, .value = c.options.max_header_list_size },
        }) catch return c.failOut();
        if (c.options.connection_window > 65535)
            frame.writeWindowUpdate(c.out, 0, c.options.connection_window - 65535) catch return c.failOut();
        c.out.flush() catch return c.failOut();
        c.mutex.lockUncancelable(c.io);
        c.recv_window = c.options.connection_window;
        c.idle_since_ms = watchdog.nowMs(c.io);
        c.last_frame_ms.store(c.idle_since_ms, .monotonic);
        c.mutex.unlock(c.io);
    }

    /// What `keep` and the pool go by.
    pub const Health = struct {
        closed: bool,
        /// Usable for new streams (`usable`).
        usable: bool,
        active: u32,
        idle_since_ms: i64,
        last_frame_ms: i64,
        /// When our unacknowledged PING went, if one is out.
        ping_since_ms: ?i64,
    };

    pub fn health(c: *Conn) Health {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return .{
            .closed = c.closed,
            .usable = c.usableLocked(),
            .active = c.active,
            .idle_since_ms = c.idle_since_ms,
            .last_frame_ms = c.last_frame_ms.load(.monotonic),
            .ping_since_ms = if (c.ping_out) |p| p.at_ms else null,
        };
    }

    /// Closes the connection to new streams (GOAWAY, NO_ERROR) if none
    /// has been open for `idle_ms`, deciding and closing at once, so a
    /// request racing it is refused (unprocessed: it may go again) rather
    /// than sent; whether it did. The caller may then end the connection.
    pub fn goAwayIfIdle(c: *Conn, idle_ms: u32) bool {
        {
            c.mutex.lockUncancelable(c.io);
            defer c.mutex.unlock(c.io);
            if (c.active != 0 or !c.usableLocked()) return false;
            if (watchdog.nowMs(c.io) - c.idle_since_ms <= idle_ms) return false;
            c.goaway_sent = true;
            c.cond.broadcast(c.io);
        }
        c.sendGoAway(.no_error);
        return true;
    }

    /// Sends a PING (§6.7) unless one is out: its ACK, or any frame,
    /// shows the parent is there.
    pub fn ping(c: *Conn) error{Closed}!void {
        c.mutex.lockUncancelable(c.io);
        if (c.ping_out != null) {
            c.mutex.unlock(c.io);
            return;
        }
        c.pings_sent += 1;
        var payload: [8]u8 = undefined;
        std.mem.writeInt(u64, &payload, c.pings_sent, .big);
        c.ping_out = .{ .data = payload, .at_ms = watchdog.nowMs(c.io) };
        c.mutex.unlock(c.io);
        try c.writeFrame(frame.writePing, .{ payload, false });
    }

    /// Reads the parent's frames until the connection ends (the parent
    /// closes it, an error, or the task is canceled); then every stream
    /// still waiting is told.
    pub fn run(c: *Conn) void {
        c.readFrames() catch {};
        c.mutex.lockUncancelable(c.io);
        c.closed = true;
        c.wakeAll();
        c.mutex.unlock(c.io);
    }

    /// Waits for the parent's first SETTINGS, applied: whether it speaks
    /// HTTP/2.
    /// `error.Closed` if the connection ended first (`failure` says why).
    pub fn awaitSettings(c: *Conn) error{ Closed, Canceled }!void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        while (!c.settled) {
            if (c.closed) return error.Closed;
            try c.cond.wait(c.io, &c.mutex);
        }
    }

    /// Whether a new request may be sent here now or once a stream is
    /// free: not after either side's GOAWAY, nor once closed or out of
    /// stream ids.
    pub fn usable(c: *Conn) bool {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return c.usableLocked();
    }

    fn usableLocked(c: *const Conn) bool {
        return !c.closed and c.goaway_last == null and !c.goaway_sent and c.next_id <= std.math.maxInt(u31);
    }

    /// Streams open or being opened.
    pub fn activeStreams(c: *Conn) u32 {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return c.active;
    }

    /// Opens no more streams, and tells the parent so (GOAWAY, NO_ERROR):
    /// those open go on.
    pub fn goAway(c: *Conn) void {
        c.mutex.lockUncancelable(c.io);
        const sent = c.goaway_sent;
        c.goaway_sent = true;
        c.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
        // The parent opens no streams: none of its was processed.
        if (!sent) c.sendGoAway(.no_error);
    }

    const ReadError = error{ Closed, ReadFailed, EndOfStream, OutOfMemory };

    fn readFrames(c: *Conn) ReadError!void {
        var first = true;
        while (true) {
            const h: frame.Header = .parse(try c.in.takeArray(frame.header_len));
            c.last_frame_ms.store(watchdog.nowMs(c.io), .monotonic);
            // §3.4: the server's preface is a SETTINGS frame. Anything
            // else (an HTTP/1.1 status line, read as a frame header) is
            // not HTTP/2.
            if (first and (h.type != .settings or h.stream != 0 or h.flags & frame.flags.ack != 0 or h.length % 6 != 0)) {
                c.mutex.lockUncancelable(c.io);
                c.failure = .not_http2;
                c.mutex.unlock(c.io);
                return error.Closed;
            }
            h.checkLength(frame.min_max_frame_size) catch |err| return c.goAway2(frame.failure(err).code);
            c.field_block.check(h) catch |err| return c.goAway2(frame.failure(err).code);
            const payload = c.payload[0..h.length];
            try c.in.readSliceAll(payload);
            const f = frame.Frame.parse(h, payload) catch |err| {
                c.frameError(err, h.stream) catch |e| switch (e) {
                    error.ConnectionError => return,
                    else => |x| return x,
                };
                continue;
            };
            if (first) {
                first = false;
                if (c.options.settle_before_apply) {
                    c.mutex.lockUncancelable(c.io);
                    c.settled = true;
                    c.cond.broadcast(c.io);
                    c.mutex.unlock(c.io);
                    c.io.sleep(.fromMilliseconds(200), .awake) catch {};
                }
            }
            c.dispatch(f) catch |err| switch (err) {
                error.ConnectionError => return,
                else => |e| return e,
            };
        }
    }

    const DispatchError = ReadError || error{ConnectionError};

    /// A frame's error: a connection error ends the connection (GOAWAY), a
    /// stream error its stream (RST_STREAM).
    fn frameError(c: *Conn, err: frame.Error, stream: u31) DispatchError!void {
        const fl = frame.failure(err);
        if (fl.connection or stream == 0 or c.idle(stream)) return c.connectionError(fl.code);
        try c.overhead();
        try c.resetStream(stream, fl.code);
    }

    /// Counts a frame that brings nothing burrow waits for, but takes work
    /// to read and often to answer (`allowance.zig`). Past the limit the
    /// connection ends, and its streams with it.
    fn overhead(c: *Conn) DispatchError!void {
        if (c.allowance.take(c.io, &c.mutex)) return;
        if (c.options.floods) |n| _ = n.fetchAdd(1, .monotonic);
        c.mutex.lockUncancelable(c.io);
        c.failure = .flood;
        c.mutex.unlock(c.io);
        return c.connectionError(.enhance_your_calm);
    }

    /// Whether `id` names a stream burrow never opened (§5.1: idle).
    fn idle(c: *Conn, id: u31) bool {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return id % 2 == 0 or id >= c.next_id;
    }

    fn dispatch(c: *Conn, f: frame.Frame) DispatchError!void {
        switch (f) {
            .settings, .ping, .goaway, .window_update, .priority, .unknown => try c.overhead(),
            // Only with nothing in it, for a stream that is over, or an
            // interim response: below.
            .rst_stream, .headers, .continuation, .data => {},
        }
        switch (f) {
            .settings => |s| if (!s.ack) {
                try c.applySettings(s);
                try c.writeFrame(frame.writeSettingsAck, .{});
            },
            .ping => |p| if (!p.ack) {
                try c.writeFrame(frame.writePing, .{ p.data, true });
            } else {
                c.mutex.lockUncancelable(c.io);
                defer c.mutex.unlock(c.io);
                if (c.ping_out) |out| if (std.mem.eql(u8, &out.data, &p.data)) {
                    c.ping_out = null;
                };
            },
            .goaway => |g| {
                c.mutex.lockUncancelable(c.io);
                defer c.mutex.unlock(c.io);
                // A later GOAWAY may lower the last stream, never raise it
                // (§6.8).
                const last = if (c.goaway_last) |l| @min(l, g.last_stream) else g.last_stream;
                c.goaway_last = last;
                var it = c.streams.valueIterator();
                while (it.next()) |st| if (st.*.id > last) {
                    st.*.refused = true;
                };
                c.wakeAll();
            },
            .window_update => |u| try c.windowUpdate(u.stream, u.increment),
            .rst_stream => |r| {
                if (c.idle(r.stream)) return c.connectionError(.protocol_error);
                c.mutex.lockUncancelable(c.io);
                var over = true;
                if (c.streams.get(r.stream)) |s| {
                    over = s.reset;
                    s.reset = true;
                    s.peer_code = r.code;
                    s.cond.broadcast(c.io);
                }
                c.mutex.unlock(c.io);
                if (over) try c.overhead();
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

    fn connectionError(c: *Conn, code: frame.ErrorCode) DispatchError {
        try c.goAway2(code);
        return error.ConnectionError;
    }

    /// A connection error: GOAWAY with `code`, after which the connection
    /// ends.
    fn goAway2(c: *Conn, code: frame.ErrorCode) error{Closed}!void {
        c.mutex.lockUncancelable(c.io);
        if (c.failure == null) c.failure = .protocol;
        c.goaway_sent = true;
        c.mutex.unlock(c.io);
        c.sendGoAway(code);
        return error.Closed;
    }

    fn applySettings(c: *Conn, s: frame.Frame.SettingsFrame) DispatchError!void {
        c.mutex.lockUncancelable(c.io);
        const old = c.peer.initial_window_size;
        c.peer.apply(s);
        // `awaitSettings` returns once the first is applied, not read:
        // what is sent after it keeps to the parent's limits. (Before them,
        // §6.5.3 and §6.9.2 let a client go by the defaults; the parent
        // must allow for that, but burrow waits so as not to rely on it.)
        c.settled = true;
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
        c.wakeAll();
        c.mutex.unlock(c.io);
        if (over) return c.connectionError(.flow_control_error);
    }

    fn windowUpdate(c: *Conn, stream: u31, increment: u31) DispatchError!void {
        if (stream != 0 and c.idle(stream)) return c.connectionError(.protocol_error);
        c.mutex.lockUncancelable(c.io);
        if (stream == 0) {
            c.send_window += increment;
            const over = c.send_window > frame.max_window;
            c.wakeAll();
            c.mutex.unlock(c.io);
            if (over) return c.connectionError(.flow_control_error);
            return;
        }
        const s = c.streams.get(stream) orelse {
            // Closed: frames in flight are expected (§6.9).
            c.mutex.unlock(c.io);
            return;
        };
        s.send_window += increment;
        const over = s.send_window > frame.max_window;
        s.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
        if (over) try c.resetStream(stream, .flow_control_error);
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

        if (c.idle(d.stream)) return c.connectionError(.protocol_error);
        c.mutex.lockUncancelable(c.io);
        if (std.mem.indexOfScalar(u31, &c.reset_ids, d.stream) != null) {
            c.mutex.unlock(c.io);
            // What was on its way is dropped, and not held against the
            // parent but for tiny frames, which cost it nothing to send on
            // and on.
            if (d.data.len < allowance.tiny_data_len and (d.data.len != 0 or d.end_stream)) try c.overhead();
            return;
        }
        const s = c.streams.get(d.stream) orelse {
            c.mutex.unlock(c.io);
            // Closed (§5.1).
            try c.overhead();
            return c.resetStream(d.stream, .stream_closed);
        };
        if (s.remote_ended) {
            c.mutex.unlock(c.io);
            try c.overhead();
            return c.resetStream(d.stream, .stream_closed);
        }
        // §8.1: DATA only after the final response's head.
        if (!s.head_ready) {
            c.markMalformed(s);
            c.mutex.unlock(c.io);
            return c.writeFrame(frame.writeRstStream, .{ d.stream, .protocol_error });
        }
        if (d.flow_length > s.recv_window) {
            c.mutex.unlock(c.io);
            return c.resetStream(d.stream, .flow_control_error);
        }
        s.recv_window -= d.flow_length;
        s.recv.appendSlice(c.gpa, d.data) catch {
            c.mutex.unlock(c.io);
            return error.OutOfMemory;
        };
        s.received += d.data.len;
        // §8.1.1: a body longer, or (at its end) other, than its
        // content-length is malformed.
        var malformed = s.bodyLimited() and s.received > s.content_length.?;
        if (d.end_stream) {
            s.remote_ended = true;
            malformed = malformed or (s.bodyLimited() and s.received != s.content_length.?);
        }
        const padding: u31 = @intCast(d.flow_length - d.data.len);
        s.recv_window += padding;
        if (malformed) c.markMalformed(s);
        s.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
        if (malformed) return c.writeFrame(frame.writeRstStream, .{ d.stream, .protocol_error });
        // Padding is not the body: its share of the window comes back now.
        if (padding > 0 and !d.end_stream) try c.writeFrame(frame.writeWindowUpdate, .{ d.stream, padding });
    }

    /// A whole field block: a response head (informational or final), or
    /// trailers. Every block is decoded, for the table, whatever becomes
    /// of it.
    fn fieldBlock(c: *Conn, id: u31, block: []const u8, end_stream: bool) DispatchError!void {
        // Push is off, so the parent opens no streams (§8.4).
        if (c.idle(id)) return c.connectionError(.protocol_error);
        // Decoded here, as the stream's owner may close it meanwhile; a
        // final head is copied into the stream's arena, under the lock.
        _ = c.scratch.reset(.retain_capacity);
        const r = c.decoder.decode(c.scratch.allocator(), block, c.options.max_header_list_size) catch |err| switch (err) {
            error.CompressionError => return c.connectionError(.compression_error),
            error.OutOfMemory => return error.OutOfMemory,
        };

        c.mutex.lockUncancelable(c.io);
        const gone = std.mem.indexOfScalar(u31, &c.reset_ids, id) != null;
        const st = (if (gone) null else c.streams.get(id)) orelse {
            c.mutex.unlock(c.io);
            // Closed by burrow: dropped. Else closed some other way: §5.1.
            try c.overhead();
            if (gone) return;
            return c.resetStream(id, .stream_closed);
        };
        if (st.remote_ended) {
            c.mutex.unlock(c.io);
            try c.overhead();
            return c.resetStream(id, .stream_closed);
        }
        var malformed = r.too_large;
        var interim = false;
        if (!st.head_ready) {
            st.head_too_long = r.too_large;
            if (!malformed) if (parseHead(r.fields)) |head| {
                if (head.status < 200) {
                    // §8.1: an informational response does not end the
                    // stream; it is passed over.
                    malformed = end_stream;
                    interim = true;
                } else if (http.dupe(st.arena_state.allocator(), r.fields[1..])) |fields| {
                    st.status = head.status;
                    st.fields = fields;
                    st.content_length = head.content_length;
                    st.head_ready = true;
                    if (end_stream) {
                        st.remote_ended = true;
                        malformed = st.bodyLimited() and st.content_length.? != 0;
                    }
                } else |_| {
                    c.mutex.unlock(c.io);
                    return error.OutOfMemory;
                }
            } else |_| {
                malformed = true;
            };
        } else {
            // Trailers: they end the stream, and have no pseudo-header
            // fields (§8.1, §8.3). Not kept.
            malformed = malformed or !end_stream;
            for (r.fields) |f| if (f.name.len > 0 and f.name[0] == ':' or !validField(f.name, f.value)) {
                malformed = true;
            };
            st.remote_ended = true;
            malformed = malformed or (st.bodyLimited() and st.received != st.content_length.?);
        }
        if (malformed) c.markMalformed(st);
        st.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
        // They may come without end too, for a request that never gets its
        // response.
        if (interim) try c.overhead();
        // Too large is no fault of the parent's: burrow wants no more of it.
        if (malformed) try c.writeFrame(frame.writeRstStream, .{ id, if (r.too_large) frame.ErrorCode.cancel else frame.ErrorCode.protocol_error });
    }

    /// Under `mutex`: the response on `s` broke the rules; nothing more of
    /// it is taken (an RST_STREAM follows).
    fn markMalformed(c: *Conn, s: *Stream) void {
        s.malformed = true;
        s.reset = true;
        c.noteReset(s.id);
        s.cond.broadcast(c.io);
    }

    /// Sends RST_STREAM, and drops what comes on the stream after.
    fn resetStream(c: *Conn, id: u31, code: frame.ErrorCode) error{Closed}!void {
        c.mutex.lockUncancelable(c.io);
        c.noteReset(id);
        if (c.streams.get(id)) |s| {
            s.reset = true;
            s.cond.broadcast(c.io);
        }
        c.mutex.unlock(c.io);
        try c.writeFrame(frame.writeRstStream, .{ id, code });
    }

    /// Under `mutex`.
    fn noteReset(c: *Conn, id: u31) void {
        c.reset_ids[c.reset_next] = id;
        c.reset_next = (c.reset_next + 1) % c.reset_ids.len;
    }

    // Requests.

    /// Opens a stream for `req`: `reserve`, then `send`. The stream is the
    /// caller's to `close`.
    pub fn request(c: *Conn, req: Request, limits: Limits) Error!*Stream {
        const s = try c.reserve(std.mem.eql(u8, req.method, "HEAD"), limits);
        s.send(req) catch |err| {
            s.close();
            return err;
        };
        return s;
    }

    /// Waits for a free stream (the parent's SETTINGS_MAX_CONCURRENT_STREAMS)
    /// and takes it, for one request (`Stream.send`); `head_request` for
    /// HEAD, whose response has no body. The stream is the caller's to
    /// `close`.
    pub fn reserve(c: *Conn, head_request: bool, limits: Limits) Error!*Stream {
        const s = try c.gpa.create(Stream);
        s.* = .{
            .conn = c,
            .id = 0,
            .arena_state = .init(c.gpa),
            .deadline = .initWake(c.io, .{ .context = s, .call = Stream.wake }),
            .watchdog = limits.watchdog,
            .head_request = head_request,
            .recv_window = c.options.stream_window,
        };
        if (limits.until_ms) |at| s.deadline.armAt(.parent, at);
        if (limits.watchdog) |w| w.register(&s.deadline);
        // Not destroyed under `mutex`: that takes the watchdog's lock,
        // whose holder may be waking a stream (taking `mutex`).
        const free: Error!void = free: {
            c.mutex.lockUncancelable(c.io);
            defer c.mutex.unlock(c.io);
            while (true) {
                if (!c.usableLocked()) break :free error.Refused;
                if (c.active < c.peer.max_concurrent_streams) break;
                if (s.deadline.fired() != null) break :free error.Timeout;
                c.cond.wait(c.io, &c.mutex) catch break :free error.Canceled;
            }
            c.active += 1;
            s.reserved = true;
        };
        free catch |err| {
            s.destroy();
            return err;
        };
        return s;
    }

    /// Takes the writer, for a frame written whole: not canceled (a
    /// cancelation is seen at the task's next cancelation point after),
    /// and bounded by the write deadline instead.
    fn lockWriter(c: *Conn) Io.CancelProtection {
        _ = c.writers_waiting.fetchAdd(1, .monotonic);
        c.write_mutex.lockUncancelable(c.io);
        _ = c.writers_waiting.fetchSub(1, .monotonic);
        const old = c.io.swapCancelProtection(.blocked);
        if (c.options.write_deadline) |d| d.arm(.write, c.options.write_ms);
        return old;
    }

    /// Flushes what is written, unless another task waits for the writer:
    /// then it goes with that task's frames, in one write. The last to
    /// leave flushes.
    fn unlockWriter(c: *Conn, old: Io.CancelProtection) void {
        if (c.writers_waiting.load(.monotonic) == 0) {
            c.out.flush() catch c.markClosed();
        }
        if (c.options.write_deadline) |d| d.disarm();
        _ = c.io.swapCancelProtection(old);
        c.write_mutex.unlock(c.io);
    }

    fn markClosed(c: *Conn) void {
        c.mutex.lockUncancelable(c.io);
        c.closed = true;
        c.wakeAll();
        c.mutex.unlock(c.io);
    }

    /// Under `mutex`: a change every wait may care about (the end, a
    /// GOAWAY, the connection's window, SETTINGS). A condition no one
    /// waits on costs no wake.
    fn wakeAll(c: *Conn) void {
        c.cond.broadcast(c.io);
        var it = c.streams.valueIterator();
        while (it.next()) |st| st.*.cond.broadcast(c.io);
    }

    /// A write failed: nothing more can be written. Under the writer.
    fn failOut(c: *Conn) error{Closed} {
        c.markClosed();
        return error.Closed;
    }

    /// Writes one frame with `write(c.out, args...)`; it is flushed
    /// leaving the writer.
    fn writeFrame(c: *Conn, comptime write: anytype, args: anytype) error{Closed}!void {
        const protect = c.lockWriter();
        defer c.unlockWriter(protect);
        if (c.isClosed()) return error.Closed;
        @call(.auto, write, .{c.out} ++ args) catch return c.failOut();
    }

    /// Writes GOAWAY (no stream processed: the parent opens none) and
    /// flushes it now, whoever else waits for the writer: the connection
    /// may end next.
    fn sendGoAway(c: *Conn, code: frame.ErrorCode) void {
        const protect = c.lockWriter();
        defer c.unlockWriter(protect);
        if (c.isClosed()) return;
        frame.writeGoAway(c.out, 0, code, "") catch return c.markClosed();
        c.out.flush() catch return c.markClosed();
    }

    fn isClosed(c: *Conn) bool {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return c.closed;
    }
};

/// The request's field list: pseudo-header fields first (§8.3.1), then
/// the fields with lower-case names (§8.2.1), without those HTTP/2 has no
/// place for, those Connection names, and TE but "trailers" (§8.2.2);
/// Content-Length the body's.
fn requestFields(arena: std.mem.Allocator, req: Request) error{OutOfMemory}![]const Field {
    var list: std.ArrayList(Field) = try .initCapacity(arena, req.fields.len + 5);
    list.appendAssumeCapacity(.{ .name = ":method", .value = req.method });
    list.appendAssumeCapacity(.{ .name = ":scheme", .value = req.scheme });
    list.appendAssumeCapacity(.{ .name = ":authority", .value = req.authority });
    list.appendAssumeCapacity(.{ .name = ":path", .value = req.path });
    for (try http.withoutConnection(arena, req.fields)) |f| {
        const skip = for (dropped_fields) |n| {
            if (std.ascii.eqlIgnoreCase(f.name, n)) break true;
        } else std.ascii.eqlIgnoreCase(f.name, "content-length") or
            (std.ascii.eqlIgnoreCase(f.name, "te") and !std.ascii.eqlIgnoreCase(f.value, "trailers"));
        if (skip) continue;
        const name = try arena.alloc(u8, f.name.len);
        _ = std.ascii.lowerString(name, f.name);
        list.appendAssumeCapacity(.{ .name = name, .value = f.value });
    }
    if (req.body) |b| list.appendAssumeCapacity(.{ .name = "content-length", .value = try std.fmt.allocPrint(arena, "{d}", .{b.len}) });
    return list.items;
}

const ParsedHead = struct { status: u16, content_length: ?u64 };

/// Checks a response head's fields (§8.3.2, §8.2): `:status` first and
/// alone of the pseudo-header fields, three digits; valid names and
/// values; none HTTP/2 has no place for; a content-length of digits,
/// repeated only as itself. 101 has no place in HTTP/2 (§8.6).
fn parseHead(list: []const Field) error{Malformed}!ParsedHead {
    if (list.len == 0 or !std.mem.eql(u8, list[0].name, ":status")) return error.Malformed;
    const v = list[0].value;
    if (v.len != 3) return error.Malformed;
    for (v) |ch| if (!std.ascii.isDigit(ch)) return error.Malformed;
    const status = std.fmt.parseInt(u16, v, 10) catch return error.Malformed;
    if (status < 100 or status > 599 or status == 101) return error.Malformed;
    var content_length: ?u64 = null;
    for (list[1..]) |f| {
        if (!validField(f.name, f.value) or f.name[0] == ':') return error.Malformed;
        for (dropped_fields[0 .. dropped_fields.len - 1]) |n| if (std.mem.eql(u8, f.name, n)) return error.Malformed;
        if (std.mem.eql(u8, f.name, "content-length")) {
            const n = http.parseLength(f.value) orelse return error.Malformed;
            if (content_length != null and content_length.? != n) return error.Malformed;
            content_length = n;
        }
    }
    return .{ .status = status, .content_length = content_length };
}

/// One request and its response.
pub const Stream = struct {
    conn: *Conn,
    id: u31,
    arena_state: std.heap.ArenaAllocator,
    /// A wait on the stream ends with `error.Timeout` once this fires. On
    /// `watchdog`, if any; the owner may arm it again.
    deadline: Deadline,
    watchdog: ?*watchdog.Watchdog,
    /// Another deadline waits end at (`watchWith`).
    outer: ?*const Deadline = null,
    head_request: bool,
    /// Counts toward the connection's open streams (`Conn.reserve`).
    reserved: bool = false,
    /// Its own waits (`head`, `read`, a window), on the connection's
    /// `mutex`.
    cond: Io.Condition = .init,

    // Under the connection's `mutex`.
    status: u16 = 0,
    fields: []const Field = &.{},
    head_ready: bool = false,
    /// The response's content-length, when it gave one.
    content_length: ?u64 = null,
    recv: std.ArrayList(u8) = .empty,
    recv_off: usize = 0,
    received: u64 = 0,
    remote_ended: bool = false,
    local_ended: bool = false,
    recv_window: i64,
    send_window: i64 = 65535,
    /// RST_STREAM sent or received: nothing more is sent or taken.
    reset: bool = false,
    /// The parent's RST_STREAM code, if it sent one.
    peer_code: ?frame.ErrorCode = null,
    /// Above a GOAWAY's last stream: never processed.
    refused: bool = false,
    malformed: bool = false,
    /// Then with `malformed` too: that is what was wrong.
    head_too_long: bool = false,

    // The owner's.
    /// Body bytes read but not yet given back to the window.
    unacked: u32 = 0,

    fn destroy(s: *Stream) void {
        if (s.watchdog) |w| w.unregister(&s.deadline);
        s.recv.deinit(s.conn.gpa);
        s.arena_state.deinit();
        s.conn.gpa.destroy(s);
    }

    /// A deadline's wake for the stream (`Deadline.initWake`, the stream
    /// as context): its waits look again.
    pub fn wake(context: *anyopaque, phase: Phase) void {
        _ = phase;
        const s: *Stream = @ptrCast(@alignCast(context));
        const c = s.conn;
        c.mutex.lockUncancelable(c.io);
        s.cond.broadcast(c.io);
        // It may be waiting for a free stream yet (`reserve`).
        c.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
    }

    /// Whether the body's length must be the content-length: not for HEAD,
    /// 204 or 304 (§8.1.1).
    fn bodyLimited(s: *const Stream) bool {
        return s.content_length != null and !s.head_request and s.status != 204 and s.status != 304;
    }

    /// Under the connection's `mutex`: why the stream can go no further,
    /// if it cannot.
    fn failed(s: *const Stream) ?Error {
        const c = s.conn;
        if (s.head_too_long) return error.HeadTooLong;
        if (s.malformed) return error.Malformed;
        if (s.refused) return error.Refused;
        if (s.reset) return if (s.peer_code == .refused_stream) error.Refused else error.Reset;
        if (c.closed) {
            if (c.goaway_last) |l| if (s.id > l) return error.Refused;
            return error.Closed;
        }
        if (s.deadline.fired() != null) return error.Timeout;
        if (s.outer) |d| if (d.fired() != null) return error.Timeout;
        return null;
    }

    /// From now on, waits on the stream also end at `d`, whose wake must
    /// be `wake` with this stream; `d` outlives the stream.
    pub fn watchWith(s: *Stream, d: *const Deadline) void {
        const c = s.conn;
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        s.outer = d;
    }

    /// Waits for the final response's head; informational responses are
    /// passed over. The fields are in the stream's arena.
    pub fn head(s: *Stream) Error!Head {
        const c = s.conn;
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        while (true) {
            // A body found malformed already is `read`'s to report.
            if (s.head_ready) return .{ .status = s.status, .fields = s.fields };
            if (s.failed()) |err| return err;
            s.cond.wait(c.io, &c.mutex) catch return error.Canceled;
        }
    }

    /// Reads up to `dest.len` bytes of the body; 0 at its end. A body cut
    /// short (reset, the connection's end) or other than its
    /// content-length fails.
    pub fn read(s: *Stream, dest: []u8) Error!usize {
        if (dest.len == 0) return 0;
        const c = s.conn;
        c.mutex.lockUncancelable(c.io);
        var n: usize = 0;
        while (true) {
            if (s.malformed) {
                c.mutex.unlock(c.io);
                return error.Malformed;
            }
            const there = s.recv.items[s.recv_off..];
            if (there.len > 0) {
                n = @min(there.len, dest.len);
                @memcpy(dest[0..n], there[0..n]);
                s.recv_off += n;
                // What is read goes once it is as much as what is not:
                // the buffer stays within twice the window.
                const unread = s.recv.items.len - s.recv_off;
                if (s.recv_off >= unread) {
                    std.mem.copyForwards(u8, s.recv.items[0..unread], s.recv.items[s.recv_off..]);
                    s.recv.shrinkRetainingCapacity(unread);
                    s.recv_off = 0;
                }
                break;
            }
            if (s.remote_ended) {
                c.mutex.unlock(c.io);
                return 0;
            }
            if (s.failed()) |err| {
                c.mutex.unlock(c.io);
                return err;
            }
            s.cond.wait(c.io, &c.mutex) catch {
                c.mutex.unlock(c.io);
                return error.Canceled;
            };
        }
        // Read: its room in the window goes back to the parent, in batches
        // of half the window.
        s.unacked += @intCast(n);
        var credit: u31 = 0;
        if (!s.remote_ended and !s.reset and s.unacked >= c.options.stream_window / 2) {
            credit = @intCast(s.unacked);
            s.recv_window += credit;
            s.unacked = 0;
        }
        c.mutex.unlock(c.io);
        if (credit > 0) c.writeFrame(frame.writeWindowUpdate, .{ s.id, credit }) catch return error.Closed;
        return n;
    }

    /// Sends the request on a reserved stream (`Conn.reserve`): HEADERS,
    /// numbered as they go, then the body as the windows allow. On
    /// failure the stream is still the caller's to close.
    pub fn send(s: *Stream, req: Request) Error!void {
        const c = s.conn;
        std.debug.assert(s.reserved and s.id == 0);
        const list = try requestFields(s.arena_state.allocator(), req);
        const end = if (req.body) |b| b.len == 0 else true;
        {
            const protect = c.lockWriter();
            defer c.unlockWriter(protect);
            c.mutex.lockUncancelable(c.io);
            if (!c.usableLocked()) {
                c.mutex.unlock(c.io);
                return error.Refused;
            }
            c.streams.ensureUnusedCapacity(c.gpa, 1) catch {
                c.mutex.unlock(c.io);
                return error.OutOfMemory;
            };
            c.mutex.unlock(c.io);
            // Only once it will go (the writer held throughout): every
            // block encoded must reach the parent, in order, or the
            // tables part (the encoder's dynamic table). One that fails
            // here leaves the stream unopened, and the connection no use.
            c.block.clearRetainingCapacity();
            c.encoder.encode(&c.block, c.gpa, list) catch return c.failOut();
            c.mutex.lockUncancelable(c.io);
            s.id = @intCast(c.next_id);
            c.next_id += 2;
            c.opened += 1;
            c.allowance.earn(allowance.per_request, 0);
            s.send_window = c.peer.initial_window_size;
            s.local_ended = end;
            c.streams.putAssumeCapacity(s.id, s);
            const max = c.peer.max_frame_size;
            c.mutex.unlock(c.io);
            // Not all of it may have gone: the connection is no use.
            frame.writeHeaders(c.out, s.id, c.block.items, end, max) catch return c.failOut();
        }
        if (!end) try s.sendData(req.body.?, true);
    }

    /// Whether the whole body has been read.
    pub fn complete(s: *Stream) bool {
        const c = s.conn;
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return s.remote_ended and !s.malformed and s.recv_off == s.recv.items.len;
    }

    /// Ends the stream and frees it: one not yet ended both ways is reset
    /// (CANCEL: the response is no longer wanted), and anything that comes
    /// on it after is dropped.
    pub fn close(s: *Stream) void {
        const c = s.conn;
        c.mutex.lockUncancelable(c.io);
        // Not one the parent refused: it never had it.
        const reset = s.id != 0 and !s.reset and !s.refused and !(s.remote_ended and s.local_ended);
        if (s.id != 0) {
            c.noteReset(s.id);
            _ = c.streams.remove(s.id);
        }
        if (s.reserved) {
            c.active -= 1;
            if (c.active == 0) c.idle_since_ms = watchdog.nowMs(c.io);
        }
        c.cond.broadcast(c.io);
        c.mutex.unlock(c.io);
        if (reset) c.writeFrame(frame.writeRstStream, .{ s.id, .cancel }) catch {};
        s.destroy();
    }

    /// Before a DATA frame of `n` bytes goes, under the writer: whether it
    /// should not after all (the stream or connection gone meanwhile, or
    /// the response whole), and then the window it took goes back, and
    /// `sendData` returns this.
    fn unsent(s: *Stream, n: usize) ?Error!void {
        const c = s.conn;
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        if (!c.closed and !s.reset and !s.remote_ended) return null;
        c.send_window += @intCast(n);
        s.send_window += @intCast(n);
        // The connection's window: any stream's.
        c.wakeAll();
        if (s.remote_ended) return {};
        return s.failed() orelse error.Closed;
    }

    /// Sends `bytes` as DATA frames, as the windows allow, the last with
    /// END_STREAM if `end`.
    fn sendData(s: *Stream, bytes: []const u8, end: bool) Error!void {
        const c = s.conn;
        var rest = bytes;
        while (true) {
            var n: usize = 0;
            // Between frames: where a canceled request stops.
            c.io.checkCancel() catch return error.Canceled;
            if (rest.len > 0) {
                c.mutex.lockUncancelable(c.io);
                defer c.mutex.unlock(c.io);
                while (true) {
                    // A whole response may come before the whole request
                    // (a 413, say), even with RST_STREAM NO_ERROR after:
                    // the rest is not wanted, the response is (§8.1).
                    if (s.remote_ended) return;
                    if (s.failed()) |err| return err;
                    const room = @min(c.send_window, s.send_window, c.peer.max_frame_size);
                    if (room > 0) {
                        n = @min(cast(usize, room), rest.len);
                        c.send_window -= @intCast(n);
                        s.send_window -= @intCast(n);
                        // Cut short by the windows, only its bytes count, as
                        // on the server's side.
                        const whole = n == @min(rest.len, c.peer.max_frame_size);
                        c.allowance.earn(if (whole) allowance.per_data else 0, n);
                        break;
                    }
                    s.cond.wait(c.io, &c.mutex) catch return error.Canceled;
                }
            } else if (!end) return;
            const last = end and n == rest.len;
            {
                const protect = c.lockWriter();
                defer c.unlockWriter(protect);
                if (s.unsent(n)) |stop| return stop;
                frame.writeDataHeader(c.out, s.id, @intCast(n), last) catch return c.failOut();
                c.out.writeAll(rest[0..n]) catch return c.failOut();
            }
            rest = rest[n..];
            if (last) {
                c.mutex.lockUncancelable(c.io);
                s.local_ended = true;
                c.mutex.unlock(c.io);
                return;
            }
            if (rest.len == 0) return;
        }
    }
};

/// §8.2.1's checks: a name of lower-case visible characters, without a
/// colon but a pseudo-header's leading one; a value without NUL, CR or
/// LF, nor whitespace at either end.
fn validField(name: []const u8, value: []const u8) bool {
    if (name.len == 0) return false;
    for (name, 0..) |ch, i| {
        if (ch <= 0x20 or (ch >= 0x41 and ch <= 0x5a) or ch >= 0x7f) return false;
        if (ch == ':' and i != 0) return false;
    }
    if (name[0] == ':' and name.len == 1) return false;
    for (value) |ch| if (ch == 0 or ch == '\r' or ch == '\n') return false;
    if (value.len > 0) {
        const ws = " \t";
        if (std.mem.indexOfScalar(u8, ws, value[0]) != null or std.mem.indexOfScalar(u8, ws, value[value.len - 1]) != null) return false;
    }
    return true;
}

test parseHead {
    const ok = try parseHead(&.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "5" }, .{ .name = "content-length", .value = "5" } });
    try std.testing.expectEqual(200, ok.status);
    try std.testing.expectEqual(5, ok.content_length.?);
    const bad = [_][]const Field{
        &.{},
        &.{.{ .name = "x", .value = "1" }},
        &.{.{ .name = ":status", .value = "20" }},
        &.{.{ .name = ":status", .value = "+20" }},
        &.{.{ .name = ":status", .value = "101" }},
        &.{.{ .name = ":status", .value = "600" }},
        &.{ .{ .name = ":status", .value = "200" }, .{ .name = ":status", .value = "200" } },
        &.{ .{ .name = ":status", .value = "200" }, .{ .name = ":path", .value = "/" } },
        &.{ .{ .name = ":status", .value = "200" }, .{ .name = "X-Upper", .value = "1" } },
        &.{ .{ .name = ":status", .value = "200" }, .{ .name = "connection", .value = "close" } },
        &.{ .{ .name = ":status", .value = "200" }, .{ .name = "transfer-encoding", .value = "chunked" } },
        &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "1" }, .{ .name = "content-length", .value = "2" } },
        &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "-1" } },
        &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "18446744073709551615" } },
    };
    for (bad) |list| try std.testing.expectError(error.Malformed, parseHead(list));
}

test requestFields {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const got = try requestFields(a.allocator(), .{
        .method = "POST",
        .scheme = "https",
        .authority = "o.example",
        .path = "/p?q",
        .fields = &.{
            .{ .name = "Host", .value = "o.example" },
            .{ .name = "Connection", .value = "keep-alive, X-Hop" },
            .{ .name = "X-Hop", .value = "1" },
            .{ .name = "Keep-Alive", .value = "timeout=5" },
            .{ .name = "TE", .value = "gzip" },
            .{ .name = "Content-Length", .value = "99" },
            .{ .name = "X-Request-Id", .value = "abc" },
        },
        .body = "hello",
    });
    const want = [_]Field{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "o.example" },
        .{ .name = ":path", .value = "/p?q" },
        .{ .name = "x-request-id", .value = "abc" },
        .{ .name = "content-length", .value = "5" },
    };
    try std.testing.expectEqual(want.len, got.len);
    for (want, got) |w, g| {
        try std.testing.expectEqualStrings(w.name, g.name);
        try std.testing.expectEqualStrings(w.value, g.value);
    }
}

// Tests: against burrow's own server (`conn.zig`), on both backends, and
// against a server of the test's own made of `frame` and `hpack`, for what
// a good server never does. Every request has a deadline, so a wait that
// is never woken fails the test rather than hanging it.

const testing = std.testing;
const server_conn = @import("conn.zig");
const Exchange = @import("../exchange.zig").Exchange;
const HandlerClient = @import("../handler.zig").Handler.Client;
const dscp = @import("../dscp.zig");
const Counted = @import("../counted.zig").Counted;
const Evented = @import("../io_backend.zig").Uring;

/// Byte `i` of a test body.
fn bodyByte(i: usize) u8 {
    return @truncate(i *% 31 +% (i >> 9));
}

const TestOrigin = struct {
    io: Io,
    go: Io.Event = .unset,
    max_streams: u32 = 100,

    fn serve(context: *anyopaque, arena: std.mem.Allocator, ex: *Exchange, client: *const HandlerClient, deadline: *Deadline) anyerror!bool {
        _ = .{ client, deadline };
        const t: *TestOrigin = @ptrCast(@alignCast(context));
        const target = ex.target();
        if (std.mem.startsWith(u8, target, "/len/")) {
            const n = try std.fmt.parseInt(usize, target[5..], 10);
            var bw = try ex.respondStreaming(200, null, &.{.{ .name = "X-Len", .value = target[5..] }}, n, true);
            var buf: [4096]u8 = undefined;
            var i: usize = 0;
            while (i < n) {
                const k = @min(buf.len, n - i);
                for (buf[0..k], i..) |*b, j| b.* = bodyByte(j);
                try bw.writer().writeAll(buf[0..k]);
                i += k;
            }
            try bw.end();
        } else if (std.mem.eql(u8, target, "/echo")) {
            var body: Io.Writer.Allocating = .init(arena);
            const r = try ex.bodyReader();
            _ = try r.streamRemaining(&body.writer);
            var sum: u64 = 0;
            for (body.written()) |b| sum += b;
            var host: []const u8 = "";
            var it = ex.fields();
            while (it.next()) |f| if (std.mem.eql(u8, f.name, "host")) {
                host = f.value;
            };
            const text = try std.fmt.allocPrint(arena, "{s} {s} {s} {d} {d}", .{ ex.method(), target, host, body.written().len, sum });
            try ex.respond(201, null, &.{}, text, true);
        } else if (std.mem.eql(u8, target, "/wait")) {
            try t.go.wait(t.io);
            try ex.respond(200, null, &.{}, "waited", true);
        } else if (std.mem.eql(u8, target, "/go")) {
            t.go.set(t.io);
            try ex.respond(200, null, &.{}, "went", true);
        } else {
            try ex.respond(404, null, &.{}, "", true);
        }
        return true;
    }

    fn run(t: *TestOrigin, listener: *Io.net.Server) !void {
        const io = t.io;
        const stream = try listener.accept(io);
        defer stream.close(io);
        var rbuf: [16 * 1024]u8 = undefined;
        var wbuf: [16 * 1024]u8 = undefined;
        var raw_in = stream.reader(io, &rbuf);
        var raw_out = stream.writer(io, &wbuf);
        var mark: dscp.Mark = .{ .handle = null };
        var word: u64 = 0;
        var counted: Counted = .tally();
        const client: HandlerClient = .{
            .address = stream.socket.address,
            .ip = .fromAddress(stream.socket.address),
            .secure = false,
            .mark = &mark,
            .session_word = &word,
            .counted = &counted,
        };
        var deadline: Deadline = .init(io, stream);
        var draining: std.atomic.Value(bool) = .init(false);
        var payload: [frame.min_max_frame_size]u8 = undefined;
        var c: server_conn.Conn = undefined;
        try c.init(testing.allocator, io, &raw_in.interface, &raw_out.interface, &client, &deadline, null, .{ .context = t, .call = serve }, &draining, &payload, .{ .max_concurrent_streams = t.max_streams });
        defer c.deinit();
        c.run();
    }
};

/// A client connection over a loopback socket, its reader and a watchdog
/// on tasks.
const TestConn = struct {
    io: Io,
    stream: Io.net.Stream = undefined,
    in: Io.net.Stream.Reader = undefined,
    out: Io.net.Stream.Writer = undefined,
    rbuf: [32 * 1024]u8 = undefined,
    wbuf: [32 * 1024]u8 = undefined,
    payload: [frame.min_max_frame_size]u8 = undefined,
    conn: Conn = undefined,
    reader: ?Io.Future(void) = null,
    wd: watchdog.Watchdog = undefined,
    wd_task: ?Io.Future(void) = null,
    /// If set, the socket's deadline for writes (`Options.write_deadline`),
    /// for this long.
    write_ms: ?u32 = null,
    socket_deadline: Deadline = undefined,

    fn open(t: *TestConn, address: Io.net.IpAddress, options: Options) !void {
        const io = t.io;
        t.wd = .{ .io = io, .tick_ms = 10 };
        t.wd_task = try io.concurrent(watchdog.Watchdog.run, .{&t.wd});
        t.stream = try address.connect(io, .{ .mode = .stream });
        t.in = t.stream.reader(io, &t.rbuf);
        t.out = t.stream.writer(io, &t.wbuf);
        var opts = options;
        if (t.write_ms) |ms| {
            t.socket_deadline = .init(io, t.stream);
            t.wd.register(&t.socket_deadline);
            opts.write_deadline = &t.socket_deadline;
            opts.write_ms = ms;
        }
        try t.conn.init(testing.allocator, io, &t.in.interface, &t.out.interface, &t.payload, opts);
        try t.conn.start();
        t.reader = try io.concurrent(Conn.run, .{&t.conn});
    }

    /// A request's limits: `ms` from now.
    fn limits(t: *TestConn, ms: u32) Limits {
        return .{ .watchdog = &t.wd, .until_ms = watchdog.nowMs(t.io) + ms };
    }

    fn req(t: *TestConn, method: []const u8, path: []const u8, body: ?[]const u8) Error!*Stream {
        return t.conn.request(.{ .method = method, .scheme = "http", .authority = "o.test", .path = path, .body = body }, t.limits(10_000));
    }

    /// Closes the socket, which ends the reader.
    fn close(t: *TestConn) void {
        const io = t.io;
        t.stream.shutdown(io, .both) catch {};
        if (t.reader) |*f| f.await(io);
        t.stream.close(io);
        t.conn.deinit();
        if (t.write_ms != null) t.wd.unregister(&t.socket_deadline);
        if (t.wd_task) |*f| f.cancel(io);
    }
};

const Fetched = struct { status: u16, fields: []const Field, body: []const u8 };

/// A whole response, in `arena`.
fn fetch(t: *TestConn, arena: std.mem.Allocator, method: []const u8, path: []const u8, body: ?[]const u8) !Fetched {
    const s = try t.req(method, path, body);
    defer s.close();
    const h = try s.head();
    var out: std.ArrayList(u8) = .empty;
    var buf: [7000]u8 = undefined;
    while (true) {
        const n = try s.read(&buf);
        if (n == 0) break;
        try out.appendSlice(arena, buf[0..n]);
    }
    try testing.expect(s.complete());
    return .{ .status = h.status, .fields = try http.dupe(arena, h.fields), .body = out.items };
}

fn expectBody(n: usize, got: []const u8) !void {
    try testing.expectEqual(n, got.len);
    for (got, 0..) |b, i| if (b != bodyByte(i)) return error.TestUnexpectedByte;
}

fn fetchBody(t: *TestConn, a: std.mem.Allocator, path: []const u8) anyerror![]const u8 {
    return (try fetch(t, a, "GET", path, null)).body;
}

fn getLen(t: *TestConn, n: usize) anyerror!void {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const path = try std.fmt.allocPrint(a.allocator(), "/len/{d}", .{n});
    const r = try fetch(t, a.allocator(), "GET", path, null);
    try testing.expectEqual(200, r.status);
    try expectBody(n, r.body);
}

fn againstServer(io: Io) !void {
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: TestOrigin = .{ .io = io };
    var task = try io.concurrent(TestOrigin.run, .{ &origin, &listener });
    defer _ = task.cancel(io) catch {};

    var tc: TestConn = .{ .io = io };
    // Small windows, so the bodies go through many updates of them.
    try tc.open(listener.socket.address, .{ .stream_window = 32 * 1024, .connection_window = 96 * 1024 });
    defer tc.close();
    try tc.conn.awaitSettings();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // A stream that can end only once another has run at once with it.
    var wa: std.heap.ArenaAllocator = .init(testing.allocator);
    defer wa.deinit();
    var waiter = try io.concurrent(fetchBody, .{ &tc, wa.allocator(), "/wait" });
    try testing.expectEqualStrings("went", (try fetch(&tc, arena, "GET", "/go", null)).body);
    try testing.expectEqualStrings("waited", try waiter.await(io));

    // Many at once, some larger than every window.
    const sizes = [_]usize{ 0, 1, 16384, 16385, 100_000, 300_000, 777, 65535, 65536, 250_001 };
    var futures: [sizes.len]Io.Future(anyerror!void) = undefined;
    for (&futures, sizes) |*f, n| f.* = try io.concurrent(getLen, .{ &tc, n });
    for (&futures) |*f| try f.await(io);

    // A request body past the server's windows.
    const big = try arena.alloc(u8, 200_000);
    var sum: u64 = 0;
    for (big, 0..) |*b, i| {
        b.* = bodyByte(i);
        sum += b.*;
    }
    const echo = try fetch(&tc, arena, "POST", "/echo", big);
    try testing.expectEqual(201, echo.status);
    try testing.expectEqualStrings(try std.fmt.allocPrint(arena, "POST /echo o.test 200000 {d}", .{sum}), echo.body);

    // HEAD: a content-length, no body.
    const head = try fetch(&tc, arena, "HEAD", "/len/5000", null);
    try testing.expectEqual(200, head.status);
    try testing.expectEqual(0, head.body.len);
    try testing.expectEqualStrings("5000", http.get(head.fields, "content-length").?);
    try testing.expectEqual(0, tc.conn.activeStreams());
    try testing.expectEqual(14, tc.conn.opened);
}

test "against burrow's server: concurrent streams, bodies past the windows, a request body, HEAD" {
    try againstServer(testing.io);
}

test "against burrow's server, on io_uring" {
    if (!@import("../io_backend.zig").supported) return error.SkipZigTest;
    var ev: Evented = undefined;
    try ev.init(testing.allocator, .{ .log2_ring_entries = 8, .thread_limit = 2 });
    defer ev.deinit();
    Evented.placeChildrenInTurn();
    try againstServer(ev.io());
}

test "against burrow's server: past its stream limit, requests wait for a free stream" {
    const io = testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: TestOrigin = .{ .io = io, .max_streams = 1 };
    var task = try io.concurrent(TestOrigin.run, .{ &origin, &listener });
    defer _ = task.cancel(io) catch {};
    var tc: TestConn = .{ .io = io };
    try tc.open(listener.socket.address, .{});
    defer tc.close();
    try tc.conn.awaitSettings();
    var futures: [6]Io.Future(anyerror!void) = undefined;
    for (&futures) |*f| f.* = try io.concurrent(getLen, .{ &tc, 50_000 });
    for (&futures) |*f| try f.await(io);
    try testing.expectEqual(6, tc.conn.opened);
}

/// A server of the test's own: frames written as a scenario says.
const RawServer = struct {
    stream: Io.net.Stream = undefined,
    in: Io.net.Stream.Reader = undefined,
    out: Io.net.Stream.Writer = undefined,
    rbuf: [32 * 1024]u8 = undefined,
    wbuf: [32 * 1024]u8 = undefined,
    payload: [frame.min_max_frame_size]u8 = undefined,
    encoder: hpack.Encoder = .{},
    decoder: hpack.Decoder,
    block: std.ArrayList(u8) = .empty,
    arena: std.heap.ArenaAllocator,
    /// SETTINGS ACKs seen.
    acks: u32 = 0,

    fn accept(r: *RawServer, listener: *Io.net.Server) !void {
        const io = testing.io;
        r.stream = try listener.accept(io);
        r.in = r.stream.reader(io, &r.rbuf);
        r.out = r.stream.writer(io, &r.wbuf);
    }

    fn deinit(r: *RawServer) void {
        r.stream.close(testing.io);
        r.decoder.deinit();
        r.encoder.deinit(testing.allocator);
        r.block.deinit(testing.allocator);
        r.arena.deinit();
    }

    /// The client's preface; then the server's SETTINGS.
    fn handshake(r: *RawServer, params: []const frame.Param) !void {
        const magic = try r.in.interface.takeArray(frame.preface.len);
        try testing.expectEqualStrings(frame.preface, magic);
        try r.write(frame.writeSettings, .{params});
    }

    fn next(r: *RawServer) !struct { frame.Header, []const u8 } {
        const h: frame.Header = .parse(try r.in.interface.takeArray(frame.header_len));
        if (h.length > r.payload.len) {
            // Larger than any frame looked into: passed over.
            try r.in.interface.discardAll(h.length);
            return .{ h, &.{} };
        }
        const p = r.payload[0..h.length];
        try r.in.interface.readSliceAll(p);
        if (h.type == .settings and h.flags & frame.flags.ack != 0) r.acks += 1;
        return .{ h, p };
    }

    /// Reads frames up to the next request's head; returns its stream and
    /// fields (in the arena).
    fn request(r: *RawServer) !struct { u31, []const Field } {
        while (true) {
            const h, const p = try r.next();
            if (h.type != .headers) continue;
            const f = try frame.Frame.parse(h, p);
            try testing.expect(f.headers.end_headers);
            const d = try r.decoder.decode(r.arena.allocator(), f.headers.fragment, 1 << 20);
            return .{ h.stream, d.fields };
        }
    }

    /// Reads frames until `n` bytes of DATA on stream `id` have come;
    /// whether the last ended the stream.
    fn readData(r: *RawServer, id: u31, n: usize) !bool {
        var got: usize = 0;
        while (true) {
            const h, _ = try r.next();
            if (h.type != .data) continue;
            try testing.expectEqual(id, h.stream);
            got += h.length;
            try testing.expect(got <= n);
            if (got == n) return h.flags & frame.flags.end_stream != 0;
        }
    }

    /// Reads until the client closes.
    fn drain(r: *RawServer) void {
        while (true) _ = r.next() catch return;
    }

    fn headers(r: *RawServer, id: u31, fields: []const Field, end: bool) !void {
        r.block.clearRetainingCapacity();
        try r.encoder.encode(&r.block, testing.allocator, fields);
        try r.write(frame.writeHeaders, .{ id, r.block.items, end, frame.min_max_frame_size });
    }

    fn data(r: *RawServer, id: u31, bytes: []const u8, end: bool) !void {
        try frame.writeDataHeader(&r.out.interface, id, @intCast(bytes.len), end);
        try r.out.interface.writeAll(bytes);
        try r.out.interface.flush();
    }

    fn write(r: *RawServer, comptime w: anytype, args: anytype) !void {
        try @call(.auto, w, .{&r.out.interface} ++ args);
        try r.out.interface.flush();
    }
};

const Scenario = enum { goaway, failures, not_http2, early_response, settings, stall, slow_reader, stops_reading, drops, stops_for_good, window_back, holds };

const ok_head: []const Field = &.{.{ .name = ":status", .value = "200" }};

fn rawServe(listener: *Io.net.Server, scenario: Scenario) anyerror!void {
    var r: RawServer = .{ .decoder = try .init(testing.allocator, 4096), .arena = .init(testing.allocator) };
    try r.accept(listener);
    defer r.deinit();
    switch (scenario) {
        .goaway => {
            try r.handshake(&.{});
            const a, _ = try r.request();
            const b, _ = try r.request();
            try testing.expectEqual(1, a);
            try testing.expectEqual(3, b);
            // Stream 3 was not processed; stream 1 is answered.
            try r.write(frame.writeGoAway, .{ 1, .no_error, "" });
            try r.headers(1, ok_head, false);
            try r.data(1, "ok", true);
            // The client sends nothing more but frames on stream 1.
            while (true) {
                const h, _ = r.next() catch return;
                try testing.expect(h.stream <= 1);
            }
        },
        .failures => {
            try r.handshake(&.{});
            // 1: refused; 3: reset once processing.
            var id, _ = try r.request();
            try r.write(frame.writeRstStream, .{ id, .refused_stream });
            id, _ = try r.request();
            try r.write(frame.writeRstStream, .{ id, .internal_error });
            // 5: a body shorter than its content-length.
            id, _ = try r.request();
            try r.headers(id, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "10" } }, false);
            try r.data(id, "12345", true);
            // 7: DATA before the head.
            id, _ = try r.request();
            try r.data(id, "early", true);
            // 9: a 103, the head, the body, trailers.
            id, const fields = try r.request();
            try testing.expectEqualStrings("x-request-id", fields[4].name);
            try r.headers(id, &.{ .{ .name = ":status", .value = "103" }, .{ .name = "link", .value = "</a>" } }, false);
            try r.headers(id, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "x-y", .value = "z" } }, false);
            try r.data(id, "abc", false);
            try r.headers(id, &.{.{ .name = "x-trailer", .value = "1" }}, true);
            // 11: the connection ends mid-body.
            id, _ = try r.request();
            try r.headers(id, ok_head, false);
            try r.data(id, "ab", false);
        },
        .not_http2 => {
            _ = try r.in.interface.takeArray(frame.preface.len);
            try r.out.interface.writeAll("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            try r.out.interface.flush();
        },
        .early_response => {
            // A 413 before the body, which is never read, then RST_STREAM
            // NO_ERROR (§8.1).
            try r.handshake(&.{});
            const id, _ = try r.request();
            try r.headers(id, &.{ .{ .name = ":status", .value = "413" }, .{ .name = "content-length", .value = "0" } }, true);
            try r.write(frame.writeRstStream, .{ id, .no_error });
            // The connection goes on: a second request's body goes once
            // the connection's window is open again.
            const id2, _ = try r.request();
            try testing.expectEqual(3, id2);
            try r.write(frame.writeWindowUpdate, .{ 0, 70_000 });
            try testing.expect(try r.readData(id2, 65535));
            try r.headers(id2, ok_head, true);
            r.drain();
        },
        .settings => {
            // One stream at a time; windows of 100 bytes.
            try r.handshake(&.{ .{ .id = .max_concurrent_streams, .value = 1 }, .{ .id = .initial_window_size, .value = 100 } });
            const id, _ = try r.request();
            try testing.expect(!try r.readData(id, 100));
            // The PING once the request waits for the window: the client
            // sends nothing else meanwhile, so no frame of the request is
            // passed over looking for the answer.
            try r.write(frame.writePing, .{ "pingdata".*, false });
            while (true) {
                const h, const p = try r.next();
                if (h.type != .ping) continue;
                try testing.expect(h.flags & frame.flags.ack != 0);
                try testing.expectEqualStrings("pingdata", p);
                break;
            }
            // §6.9.2: a larger initial window gives the open stream the
            // difference at once.
            try r.write(frame.writeSettings, .{&[_]frame.Param{.{ .id = .initial_window_size, .value = 150 }}});
            try testing.expect(!try r.readData(id, 50));
            try r.write(frame.writeWindowUpdate, .{ id, 150 });
            try testing.expect(try r.readData(id, 150));
            try testing.expectEqual(2, r.acks);
            try r.headers(id, ok_head, true);
            const id2, _ = try r.request();
            try testing.expectEqual(3, id2);
            try r.headers(id2, &.{.{ .name = ":status", .value = "204" }}, true);
            r.drain();
        },
        .stall => {
            // One stream at a time. /silent: no answer; else half a body.
            try r.handshake(&.{.{ .id = .max_concurrent_streams, .value = 1 }});
            while (true) {
                const id, const fields = r.request() catch return;
                if (std.mem.eql(u8, http.get(fields, ":path").?, "/silent")) continue;
                try r.headers(id, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "10" } }, false);
                try r.data(id, "abcde", false);
            }
        },
        .stops_reading => {
            // Windows as large as can be; the first request's body is not
            // read for a while, so its writer blocks on the socket.
            try r.handshake(&.{.{ .id = .initial_window_size, .value = frame.max_window }});
            try r.write(frame.writeWindowUpdate, .{ 0, frame.max_window - 65535 });
            const id, _ = try r.request();
            try testing.expectEqual(1, id);
            try testing.io.sleep(.fromMilliseconds(400), .awake);
            // Then everything is read: the next request is answered.
            const id2, _ = try r.request();
            try testing.expectEqual(3, id2);
            try r.headers(id2, ok_head, true);
            r.drain();
        },
        .drops => {
            // Two requests: 3 gets half its body, 1 nothing; then, while
            // both wait, the connection ends.
            try r.handshake(&.{});
            _ = try r.request();
            const id, _ = try r.request();
            try r.headers(id, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "10" } }, false);
            try r.data(id, "abcde", false);
            try testing.io.sleep(.fromMilliseconds(200), .awake);
        },
        .stops_for_good => {
            // Windows as large as can be; after two requests' heads,
            // nothing more is read, and the connection stays (until the
            // test ends).
            try r.handshake(&.{.{ .id = .initial_window_size, .value = frame.max_window }});
            try r.write(frame.writeWindowUpdate, .{ 0, frame.max_window - 65535 });
            _ = try r.request();
            _ = try r.request();
            try testing.io.sleep(.fromSeconds(30), .awake);
        },
        .holds => {
            // One request's head; then nothing read or written, the
            // connection kept (until the test ends).
            try r.handshake(&.{});
            _ = try r.request();
            try testing.io.sleep(.fromSeconds(30), .awake);
        },
        .window_back => {
            // No stream may send until given a window; frames as large as
            // can be, so /x takes its whole window in one, and the
            // connection's window is /x's and /a's together.
            try r.handshake(&.{ .{ .id = .initial_window_size, .value = 0 }, .{ .id = .max_frame_size, .value = frame.max_max_frame_size } });
            try r.write(frame.writeWindowUpdate, .{ 0, window_back_x + 1000 - 65535 });
            var a: u31 = 0;
            var b: u31 = 0;
            var x: u31 = 0;
            for (0..3) |_| {
                const id, const fields = try r.request();
                const path = http.get(fields, ":path").?;
                if (std.mem.eql(u8, path, "/a")) a = id else if (std.mem.eql(u8, path, "/b")) b = id else x = id;
            }
            // /x's one frame fills the socket, its writer holding the
            // connection's writer; /a takes the rest of the connection's
            // window and waits for the writer; /b waits for a window.
            try r.write(frame.writeWindowUpdate, .{ x, window_back_x });
            try testing.io.sleep(.fromMilliseconds(300), .awake);
            try r.write(frame.writeWindowUpdate, .{ a, 1000 });
            try testing.io.sleep(.fromMilliseconds(100), .awake);
            try r.write(frame.writeWindowUpdate, .{ b, 500 });
            try testing.io.sleep(.fromMilliseconds(100), .awake);
            // /a is reset before it writes: its share must go to /b.
            try r.write(frame.writeRstStream, .{ a, .cancel });
            try testing.io.sleep(.fromMilliseconds(100), .awake);
            var left: u32 = 2;
            while (left > 0) {
                const h, _ = try r.next();
                if (h.type != .data or h.flags & frame.flags.end_stream == 0) continue;
                try testing.expect(h.stream == b or h.stream == x);
                try r.headers(h.stream, ok_head, true);
                left -= 1;
            }
            r.drain();
        },
        .slow_reader => {
            // As fast as the window lets it: 4 MiB, the window 16 KiB.
            try r.handshake(&.{});
            const id, _ = try r.request();
            try r.headers(id, ok_head, false);
            var window: i64 = 16 * 1024;
            var sent: usize = 0;
            const total = 4 << 20;
            var chunk: [16 * 1024]u8 = undefined;
            while (sent < total) {
                if (window > 0) {
                    const n = @min(cast(usize, window), total - sent, chunk.len);
                    for (chunk[0..n], sent..) |*b, i| b.* = bodyByte(i);
                    try r.data(id, chunk[0..n], sent + n == total);
                    sent += n;
                    window -= @intCast(n);
                    continue;
                }
                const h, const p = try r.next();
                if (h.type == .window_update and h.stream == id) window += std.mem.readInt(u32, p[0..4], .big) & 0x7fff_ffff;
            }
            r.drain();
        },
    }
}

fn rawOpen(tc: *TestConn, listener: *Io.net.Server, scenario: Scenario, options: Options) !Io.Future(anyerror!void) {
    const io = testing.io;
    const server = try io.concurrent(rawServe, .{ listener, scenario });
    try tc.open(listener.socket.address, options);
    return server;
}

fn loopback() !Io.net.Server {
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    return addr.listen(testing.io, .{});
}

test "a GOAWAY: streams above its last are refused, those below finish, no new ones open" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .goaway, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    const start = watchdog.nowMs(io);
    const s1 = try tc.req("GET", "/1", null);
    const s3 = try tc.req("GET", "/3", null);
    try testing.expectError(error.Refused, s3.head());
    s3.close();
    try testing.expectEqual(200, (try s1.head()).status);
    var buf: [16]u8 = undefined;
    try testing.expectEqual(2, try s1.read(&buf));
    try testing.expectEqual(0, try s1.read(&buf));
    try testing.expect(s1.complete());
    s1.close();
    try testing.expect(!tc.conn.usable());
    try testing.expectError(error.Refused, tc.req("POST", "/x", "b"));
    tc.stream.shutdown(io, .both) catch {};
    try server.await(io);
    // No wait was left for its deadline to end.
    try testing.expect(watchdog.nowMs(io) - start < 5_000);
}

test "refused, reset, malformed, informational, trailers, and the connection's end mid-body" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .failures, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    const start = watchdog.nowMs(io);
    const req: Request = .{ .method = "GET", .scheme = "http", .authority = "o.test", .path = "/", .fields = &.{.{ .name = "X-Request-Id", .value = "r1" }} };
    var buf: [64]u8 = undefined;

    var s = try tc.conn.request(req, tc.limits(10_000));
    try testing.expectError(error.Refused, s.head());
    s.close();
    s = try tc.conn.request(req, tc.limits(10_000));
    try testing.expectError(error.Reset, s.head());
    s.close();
    s = try tc.conn.request(req, tc.limits(10_000));
    try testing.expectEqual(200, (try s.head()).status);
    try testing.expectError(error.Malformed, s.read(&buf));
    s.close();
    s = try tc.conn.request(req, tc.limits(10_000));
    try testing.expectError(error.Malformed, s.head());
    s.close();
    s = try tc.conn.request(req, tc.limits(10_000));
    const h = try s.head();
    try testing.expectEqual(200, h.status);
    try testing.expectEqualStrings("z", http.get(h.fields, "x-y").?);
    try testing.expectEqual(3, try s.read(&buf));
    try testing.expectEqualStrings("abc", buf[0..3]);
    try testing.expectEqual(0, try s.read(&buf));
    try testing.expect(s.complete());
    s.close();
    s = try tc.conn.request(req, tc.limits(10_000));
    try testing.expectEqual(200, (try s.head()).status);
    try server.await(io);
    try testing.expectEqual(2, try s.read(&buf));
    try testing.expectError(error.Closed, s.read(&buf));
    try testing.expect(!s.complete());
    s.close();
    try testing.expectError(error.Refused, tc.conn.request(req, tc.limits(10_000)));
    // No wait was left for its deadline to end.
    try testing.expect(watchdog.nowMs(io) - start < 5_000);
}

/// More than the socket buffers hold, in one DATA frame.
const window_back_x = frame.max_max_frame_size - 1000;

fn post(tc: *TestConn, path: []const u8, body: []const u8) Error!u16 {
    const s = try tc.req("POST", path, body);
    defer s.close();
    return (try s.head()).status;
}

fn getStatus(tc: *TestConn, path: []const u8) Error!u16 {
    const s = try tc.req("GET", path, null);
    defer s.close();
    return (try s.head()).status;
}

test "a write that times out ends the connection for every stream waiting on it" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io, .write_ms = 200 };
    var server = try rawOpen(&tc, &listener, .stops_for_good, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    try tc.conn.awaitSettings();
    const start = watchdog.nowMs(io);
    var waiting = try io.concurrent(getStatus, .{ &tc, "/wait" });
    try io.sleep(.fromMilliseconds(50), .awake);
    // More than the socket buffers hold: its write blocks, until the
    // deadline shuts the socket for writes. The parent is still there.
    const body = try testing.allocator.alloc(u8, 64 << 20);
    defer testing.allocator.free(body);
    @memset(body, 'p');
    try testing.expectError(error.Closed, post(&tc, "/big", body));
    // The head's wait ends with it: woken, not at its deadline.
    try testing.expectError(error.Closed, waiting.await(io));
    try testing.expect(watchdog.nowMs(io) - start < 5_000);
}

test "a write that fails ends the connection for every stream waiting on it, the reader still reading" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .holds, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    try tc.conn.awaitSettings();
    const start = watchdog.nowMs(io);
    var waiting = try io.concurrent(getStatus, .{ &tc, "/wait" });
    try io.sleep(.fromMilliseconds(100), .awake);
    // Nothing more can be sent; the parent is still there, and silent.
    try tc.stream.shutdown(io, .send);
    try testing.expectError(error.Closed, getStatus(&tc, "/next"));
    // The head's wait ends with it: woken, not at its deadline.
    try testing.expectError(error.Closed, waiting.await(io));
    try testing.expect(watchdog.nowMs(io) - start < 5_000);
}

test "a window a stream took and never used goes to the others waiting for one" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .window_back, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    try tc.conn.awaitSettings();
    const start = watchdog.nowMs(io);
    const x_body = try testing.allocator.alloc(u8, window_back_x);
    defer testing.allocator.free(x_body);
    @memset(x_body, 'x');
    const a_body: [1000]u8 = @splat('a');
    const b_body: [500]u8 = @splat('b');
    // In this order, each HEADERS out before the next request.
    var a = try io.concurrent(post, .{ &tc, "/a", &a_body });
    try io.sleep(.fromMilliseconds(50), .awake);
    var b = try io.concurrent(post, .{ &tc, "/b", &b_body });
    try io.sleep(.fromMilliseconds(50), .awake);
    var x = try io.concurrent(post, .{ &tc, "/x", x_body });
    try testing.expectError(error.Reset, a.await(io));
    try testing.expectEqual(200, try b.await(io));
    try testing.expectEqual(200, try x.await(io));
    tc.stream.shutdown(io, .both) catch {};
    try server.await(io);
    try testing.expect(watchdog.nowMs(io) - start < 5_000);
}

fn readRest(s: *Stream) Error!usize {
    var buf: [64]u8 = undefined;
    var n: usize = 0;
    while (true) {
        const k = try s.read(&buf);
        if (k == 0) return n;
        n += k;
    }
}

test "the connection's end wakes every stream waiting on it: for a head, for the body" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .drops, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    const start = watchdog.nowMs(io);
    const s1 = try tc.req("GET", "/1", null);
    defer s1.close();
    const s3 = try tc.req("GET", "/3", null);
    defer s3.close();
    try testing.expectEqual(200, (try s3.head()).status);
    // Each waits until the end: woken by it, not by its deadline.
    var body = try io.concurrent(readRest, .{s3});
    try testing.expectError(error.Closed, s1.head());
    try testing.expectError(error.Closed, body.await(io));
    try server.await(io);
    try testing.expect(watchdog.nowMs(io) - start < 5_000);
}

test "a parent that answers the preface in HTTP/1.1 does not speak HTTP/2" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .not_http2, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    try testing.expectError(error.Closed, tc.conn.awaitSettings());
    try testing.expectEqual(Failure.not_http2, tc.conn.failure.?);
    try testing.expectError(error.Refused, tc.req("GET", "/", null));
    try server.await(io);
}

test "§8.1: a whole response before the whole request body is kept; the connection goes on" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .early_response, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    const body = try testing.allocator.alloc(u8, 200_000);
    defer testing.allocator.free(body);
    @memset(body, 'x');
    const s = try tc.req("POST", "/upload", body);
    try testing.expectEqual(413, (try s.head()).status);
    var buf: [8]u8 = undefined;
    try testing.expectEqual(0, try s.read(&buf));
    s.close();
    const s2 = try tc.req("POST", "/upload", body[0..65535]);
    try testing.expectEqual(200, (try s2.head()).status);
    s2.close();
    tc.stream.shutdown(io, .both) catch {};
    try server.await(io);
}

/// What a parent sends in `testFlood`.
const Flood = enum {
    pings,
    ping_acks,
    settings,
    windows,
    unknown,
    goaways,
    empty_data,
    interim,
    dead_resets,
    dead_data,
    dead_heads,
    /// On the stream whose response has just ended, still held.
    after_end,
    // A good parent: more frames than the limit alone allows, each with a
    // request or its body to account for it.
    many_requests,
    upload,
    /// Whole frames for a stream that is over, as after a download that
    /// burrow gave up.
    late_data,

    fn good(f: Flood) bool {
        return f == .many_requests or f == .upload or f == .late_data;
    }
};

const flood_upload = 200_000;

/// Answers a request, floods, and answers the next ones: the code of the
/// GOAWAY it gets, or null if there is none.
fn floodServe(listener: *Io.net.Server, flood: Flood) anyerror!?frame.ErrorCode {
    var r: RawServer = .{ .decoder = try .init(testing.allocator, 4096), .arena = .init(testing.allocator) };
    try r.accept(listener);
    defer r.deinit();
    try r.handshake(&.{});
    const first, _ = try r.request();
    try r.headers(first, ok_head, true);
    if (flood == .many_requests) {
        for (0..60) |_| {
            const id, _ = try r.request();
            for (0..2) |_| try r.write(frame.writePing, .{ "12345678".*, false });
            try r.headers(id, ok_head, true);
        }
        // Closed with anything unread, the socket would take back what the
        // client has not read of the last answer.
        r.drain();
        return null;
    }
    const id, _ = try r.request();
    if (flood == .upload) {
        var got: usize = 0;
        while (got < flood_upload) {
            const h, const p = try r.next();
            const f = try frame.Frame.parse(h, p);
            if (f == .goaway) return f.goaway.code;
            if (f != .data) continue;
            got += f.data.data.len;
            // Both windows given back for every 4 KiB read.
            for (0..f.data.data.len / 4096) |_| {
                try r.write(frame.writeWindowUpdate, .{ 0, 4096 });
                try r.write(frame.writeWindowUpdate, .{ id, 4096 });
            }
        }
    }
    if (flood == .empty_data) try r.headers(id, ok_head, false);
    if (flood == .after_end) try r.headers(id, ok_head, true);
    for (0..100) |i| switch (flood) {
        .pings, .ping_acks => try r.write(frame.writePing, .{ "12345678".*, flood == .ping_acks }),
        .settings => try r.write(frame.writeSettings, .{&[_]frame.Param{}}),
        .windows => try r.write(frame.writeWindowUpdate, .{ @as(u31, if (i % 2 == 0) 0 else id), 1 }),
        .unknown => try r.write(frame.writeHeader, .{ 0, @as(frame.Type, @fromBackingInt(0xfa)), 0, 0 }),
        // Not one that refuses the request to come.
        .goaways => try r.write(frame.writeGoAway, .{ id, .no_error, "" }),
        .empty_data => try r.data(id, "", false),
        .interim => try r.headers(id, &.{.{ .name = ":status", .value = "103" }}, false),
        .dead_resets => try r.write(frame.writeRstStream, .{ first, .no_error }),
        .dead_data => try r.data(first, "x", false),
        .dead_heads => try r.headers(first, ok_head, false),
        .late_data => try r.data(first, &@as([256]u8, @splat('x')), false),
        .after_end => if (i % 2 == 0) try r.data(id, "x", false) else try r.headers(id, ok_head, false),
        .many_requests, .upload => {},
    };
    if (flood == .empty_data) try r.data(id, "", true) else if (flood != .after_end) try r.headers(id, ok_head, true);
    while (true) {
        const h, const p = r.next() catch return null;
        const f = try frame.Frame.parse(h, p);
        if (f == .goaway) return f.goaway.code;
        // The request after one that had its answer before the flood.
        if (f == .headers and flood == .after_end) try r.headers(h.stream, ok_head, true);
    }
}

fn testFlood(flood: Flood, rate: u32) !?frame.ErrorCode {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var floods: std.atomic.Value(u64) = .init(0);
    var tc: TestConn = .{ .io = io };
    var server = try io.concurrent(floodServe, .{ &listener, flood });
    defer _ = server.cancel(io) catch {};
    try tc.open(listener.socket.address, .{ .control_frames_per_second = rate, .floods = &floods });
    defer tc.close();
    const s1 = try tc.req("GET", "/1", null);
    try testing.expectEqual(200, (try s1.head()).status);
    s1.close();
    if (flood == .many_requests) {
        for (0..60) |_| {
            const s = try tc.req("GET", "/", null);
            defer s.close();
            try testing.expectEqual(200, (try s.head()).status);
        }
        try testing.expectEqual(0, floods.load(.monotonic));
        tc.stream.shutdown(io, .send) catch {};
        return server.await(io);
    }
    const body: ?[]u8 = if (flood == .upload) try testing.allocator.alloc(u8, flood_upload) else null;
    defer if (body) |b| testing.allocator.free(b);
    if (body) |b| @memset(b, 'x');
    const s2 = try tc.req(if (body != null) "POST" else "GET", "/2", body);
    defer s2.close();
    // Until its end, or the connection's.
    const failed: ?Error = failed: {
        if (s2.head()) |h| try testing.expectEqual(200, h.status) else |err| break :failed err;
        var buf: [16]u8 = undefined;
        if (s2.read(&buf)) |n| try testing.expectEqual(0, n) else |err| break :failed err;
        if (flood == .after_end) {
            // Refused, if it comes only once the connection is over.
            const s3 = tc.req("GET", "/3", null) catch |err| break :failed if (err == error.Refused) error.Closed else err;
            defer s3.close();
            if (s3.head()) |h| try testing.expectEqual(200, h.status) else |err| break :failed err;
        }
        break :failed null;
    };
    tc.stream.shutdown(io, .send) catch {};
    const code = try server.await(io);
    try testing.expectEqual(if (code == null) null else @as(?Error, error.Closed), failed);
    try testing.expectEqual(@as(u64, if (code == null) 0 else 1), floods.load(.monotonic));
    if (code != null) try testing.expectEqual(Failure.flood, tc.conn.failure.?);
    return code;
}

test "control frames without end from a parent: ENHANCE_YOUR_CALM; not where requests and their bodies account for them (§10.5)" {
    for (std.enums.values(Flood)) |flood| {
        errdefer std.debug.print("flood: {s}\n", .{@tagName(flood)});
        // Ten at once, and five more a second.
        try testing.expectEqual(if (flood.good()) null else frame.ErrorCode.enhance_your_calm, try testFlood(flood, 5));
        // Control: with no limit, the request is answered.
        try testing.expectEqual(null, try testFlood(flood, 0));
        // Nor is a hundred too many by default.
        try testing.expectEqual(null, try testFlood(flood, 100));
    }
}

fn openAndHead(tc: *TestConn, method: []const u8, body: ?[]const u8) anyerror!*Stream {
    const s = try tc.req(method, "/", body);
    errdefer s.close();
    _ = try s.head();
    return s;
}

test "SETTINGS: the parent's stream limit and windows, a window changed mid-stream; PING answered" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .settings, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    try tc.conn.awaitSettings();
    const body: [300]u8 = @splat('b');
    const s1 = try tc.req("POST", "/", &body);
    try testing.expectEqual(200, (try s1.head()).status);
    // The limit is one stream: the next waits for this one's end.
    var second = try io.concurrent(openAndHead, .{ &tc, "GET", null });
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectEqual(1, tc.conn.opened);
    s1.close();
    const s2 = try second.await(io);
    try testing.expectEqual(204, s2.status);
    s2.close();
    tc.stream.shutdown(io, .both) catch {};
    try server.await(io);
}

test "awaitSettings returns with the parent's SETTINGS in effect" {
    for ([_]bool{ false, true }) |control| {
        const io = testing.io;
        var listener = try loopback();
        defer listener.deinit(io);
        var tc: TestConn = .{ .io = io };
        // The parent's SETTINGS: a window of 100 bytes.
        var server = try rawOpen(&tc, &listener, .settings, .{ .settle_before_apply = control });
        defer _ = server.cancel(io) catch {};
        defer tc.close();
        try tc.conn.awaitSettings();
        tc.conn.mutex.lockUncancelable(io);
        const window = tc.conn.peer.initial_window_size;
        tc.conn.mutex.unlock(io);
        // Negative control: settled before it is applied, the window is
        // still the default.
        try testing.expectEqual(@as(u32, if (control) 65535 else 100), window);
    }
}

fn headOf(s: *Stream) Error!u16 {
    return (try s.head()).status;
}

fn readOf(s: *Stream) Error!usize {
    var buf: [16]u8 = undefined;
    return s.read(&buf);
}

fn requestOf(tc: *TestConn) Error!*Stream {
    return tc.req("GET", "/stall", null);
}

test "waits end when canceled, or at the deadline: for the head, the body, a free stream" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .stall, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    try tc.conn.awaitSettings();
    var buf: [16]u8 = undefined;

    // Canceled, waiting for a head.
    var s = try tc.req("GET", "/silent", null);
    var task = try io.concurrent(headOf, .{s});
    try io.sleep(.fromMilliseconds(50), .awake);
    try testing.expectError(error.Canceled, task.cancel(io));
    s.close();

    // Canceled, waiting for the body.
    s = try tc.req("GET", "/stall", null);
    _ = try s.head();
    try testing.expectEqual(5, try s.read(&buf));
    var reading = try io.concurrent(readOf, .{s});
    try io.sleep(.fromMilliseconds(50), .awake);
    try testing.expectError(error.Canceled, reading.cancel(io));
    s.close();

    // At the deadline, waiting for the body.
    const held = try tc.conn.request(.{ .method = "GET", .scheme = "http", .authority = "o.test", .path = "/stall" }, tc.limits(200));
    _ = try held.head();
    try testing.expectEqual(5, try held.read(&buf));
    try testing.expectError(error.Timeout, held.read(&buf));

    // The one stream is in use: canceled, then at the deadline, waiting
    // for it.
    var opening = try io.concurrent(requestOf, .{&tc});
    try io.sleep(.fromMilliseconds(50), .awake);
    try testing.expectError(error.Canceled, opening.cancel(io));
    try testing.expectError(error.Timeout, tc.conn.request(.{ .method = "GET", .scheme = "http", .authority = "o.test", .path = "/stall" }, tc.limits(200)));
    try testing.expectEqual(3, tc.conn.opened);

    // Freed, the connection goes on.
    held.close();
    s = try tc.req("GET", "/stall", null);
    try testing.expectEqual(200, (try s.head()).status);
    s.close();
    try testing.expectEqual(0, tc.conn.activeStreams());
    tc.stream.shutdown(io, .both) catch {};
    try server.await(io);
}

test "a slow reader: the body held stays within the window" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .slow_reader, .{ .stream_window = 16 * 1024 });
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    const s = try tc.req("GET", "/", null);
    _ = try s.head();
    var buf: [3000]u8 = undefined;
    var got: usize = 0;
    var most: usize = 0;
    while (true) {
        const n = try s.read(&buf);
        if (n == 0) break;
        for (buf[0..n], got..) |b, i| if (b != bodyByte(i)) return error.TestUnexpectedByte;
        got += n;
        tc.conn.mutex.lockUncancelable(io);
        most = @max(most, s.recv.capacity);
        tc.conn.mutex.unlock(io);
    }
    try testing.expectEqual(4 << 20, got);
    try testing.expect(most <= 4 * 16 * 1024);
    s.close();
    tc.stream.shutdown(io, .both) catch {};
    try server.await(io);
}

fn postBig(tc: *TestConn, body: []const u8) Error!void {
    const s = try tc.req("POST", "/big", body);
    s.close();
}

test "a request canceled while its body is blocked on the socket leaves the connection to the others" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var tc: TestConn = .{ .io = io };
    var server = try rawOpen(&tc, &listener, .stops_reading, .{});
    defer _ = server.cancel(io) catch {};
    defer tc.close();
    try tc.conn.awaitSettings();
    // More than the socket buffers hold.
    const body = try testing.allocator.alloc(u8, 64 << 20);
    defer testing.allocator.free(body);
    @memset(body, 'p');
    var posting = try io.concurrent(postBig, .{ &tc, body });
    try io.sleep(.fromMilliseconds(150), .awake);
    try testing.expectError(error.Canceled, posting.cancel(io));
    try testing.expect(tc.conn.usable());
    const s = try tc.req("GET", "/after", null);
    defer s.close();
    try testing.expectEqual(200, (try s.head()).status);
    tc.stream.shutdown(io, .both) catch {};
    try server.await(io);
}

test "idle close decides with the streams: one reserved keeps the connection; after, requests are refused" {
    const io = testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: TestOrigin = .{ .io = io };
    var task = try io.concurrent(TestOrigin.run, .{ &origin, &listener });
    defer _ = task.cancel(io) catch {};
    var tc: TestConn = .{ .io = io };
    try tc.open(listener.socket.address, .{});
    defer tc.close();
    try tc.conn.awaitSettings();
    try io.sleep(.fromMilliseconds(30), .awake);
    // Reserved, not yet sent: in use.
    const s = try tc.conn.reserve(false, tc.limits(10_000));
    try testing.expect(!tc.conn.goAwayIfIdle(10));
    try s.send(.{ .method = "GET", .scheme = "http", .authority = "o.test", .path = "/len/5" });
    try testing.expectEqual(200, (try s.head()).status);
    s.close();
    try testing.expect(!tc.conn.goAwayIfIdle(10_000));
    try io.sleep(.fromMilliseconds(30), .awake);
    try testing.expect(tc.conn.goAwayIfIdle(10));
    try testing.expect(!tc.conn.usable());
    try testing.expectError(error.Refused, tc.req("GET", "/len/5", null));
}
