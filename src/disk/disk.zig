//! burrow's own disk tier (docs/disk.md): a log of self-checking records
//! with an index in memory, written and read in-process.

pub const format = @import("format.zig");
pub const meta = @import("meta.zig");
pub const store = @import("store.zig");
pub const table = @import("table.zig");
pub const crc = @import("crc.zig");

pub const Store = store.Store;
pub const Meta = meta.Meta;

test {
    @import("std").testing.refAllDecls(@This());
}
