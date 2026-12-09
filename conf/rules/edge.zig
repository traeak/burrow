//! burrow rules every rule in conf/remap.zon runs first (docs/rules.md).
const burrow = @import("burrow");

pub fn send_response(resp: burrow.ClientResponse) void {
    resp.rmHeader("X-Powered-By");
    resp.setHeader("X-Cache", burrow.cacheStatus());
}
