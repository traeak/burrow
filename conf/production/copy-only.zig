//! For a burrow that gets a copy of production's requests
//! (docs/production-test.md): GET and HEAD only. The parents have had the
//! original of any other, and would do it a second time.
const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    if (!req.method().eql("GET") and !req.method().eql("HEAD")) {
        req.respond(403, "a burrow under test: GET and HEAD only\n", "text/plain");
    }
}
