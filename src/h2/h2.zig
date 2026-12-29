//! HTTP/2 (RFC 9113): its frames (`frame`), header compression
//! (`hpack`, RFC 7541), connections as a server serves them (`conn`), and
//! as a client uses them (`client`).

pub const client = @import("client.zig");
pub const conn = @import("conn.zig");
pub const frame = @import("frame.zig");
pub const hpack = @import("hpack.zig");

test {
    _ = @import("allowance.zig");
    _ = client;
    _ = conn;
    _ = frame;
    _ = hpack;
}
