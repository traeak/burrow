//! burrow rules: the language a rules file is written in, and the engine
//! that loads it (`loader`) and runs it per request (`interp`) against a
//! host, burrow's request handling (`src/rules_host.zig`).

pub const plan = @import("plan.zig");
pub const loader = @import("loader.zig");
pub const interp = @import("interp.zig");
pub const regex = @import("regex.zig");
pub const file_check = @import("file_check.zig");

test {
    _ = @import("tests.zig");
}
