//! HTTP/2 (RFC 9113): its frames (`frame`), header compression
//! (`hpack`, RFC 7541), and connections as a server serves them (`conn`).

pub const conn = @import("conn.zig");
pub const frame = @import("frame.zig");
pub const hpack = @import("hpack.zig");

test {
    _ = conn;
    _ = frame;
    _ = hpack;
}
