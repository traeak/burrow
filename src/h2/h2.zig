//! HTTP/2 (RFC 9113): its frames (`frame`) and header compression
//! (`hpack`, RFC 7541). Not yet served.

pub const frame = @import("frame.zig");
pub const hpack = @import("hpack.zig");

test {
    _ = frame;
    _ = hpack;
}
