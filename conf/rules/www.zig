//! burrow rules for the "www" rule in conf/remap.zon, after edge.zig.
const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    if (req.path().eql("health")) {
        req.respond(200, "ok\n", "text/plain");
    }
}
