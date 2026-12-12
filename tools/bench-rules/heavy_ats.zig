// heavy.zig for zig_dsl, the ATS remap plugin burrow's rules came from: the
// same 46 rules, importing "ats" rather than "burrow". bench.sh's heavyz-1k
// runs it in ATS when the ATS installation has zig_dsl.
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.header("X-H0").eql("v0")) {
        req.setHeader("X-Eq0", "1");
    }
    if (req.header("X-H1").eql("v1")) {
        req.setHeader("X-Eq1", "1");
    }
    if (req.header("X-H2").eql("v2")) {
        req.setHeader("X-Eq2", "1");
    }
    if (req.header("X-H3").eql("v3")) {
        req.setHeader("X-Eq3", "1");
    }
    if (req.header("X-H4").eql("v4")) {
        req.setHeader("X-Eq4", "1");
    }
    if (req.header("X-H5").eql("v5")) {
        req.setHeader("X-Eq5", "1");
    }
    if (req.header("X-H6").eql("v6")) {
        req.setHeader("X-Eq6", "1");
    }
    if (req.header("X-H7").eql("v7")) {
        req.setHeader("X-Eq7", "1");
    }
    if (req.path().startsWith("p0/")) {
        req.setHeader("X-Pre0", "1");
    }
    if (req.path().startsWith("p1/")) {
        req.setHeader("X-Pre1", "1");
    }
    if (req.path().startsWith("p2/")) {
        req.setHeader("X-Pre2", "1");
    }
    if (req.path().startsWith("p3/")) {
        req.setHeader("X-Pre3", "1");
    }
    if (req.path().startsWith("p4/")) {
        req.setHeader("X-Pre4", "1");
    }
    if (req.path().startsWith("p5/")) {
        req.setHeader("X-Pre5", "1");
    }
    if (req.path().startsWith("p6/")) {
        req.setHeader("X-Pre6", "1");
    }
    if (req.path().startsWith("p7/")) {
        req.setHeader("X-Pre7", "1");
    }
    if (req.path().matches("^r0/([^.]+)\\.ts$")) |m| {
        req.setHeader("X-Re0", m.group(1));
    }
    if (req.path().matches("^r1/([^.]+)\\.ts$")) |m| {
        req.setHeader("X-Re1", m.group(1));
    }
    if (req.path().matches("^r2/([^.]+)\\.ts$")) |m| {
        req.setHeader("X-Re2", m.group(1));
    }
    if (req.path().matches("^r3/([^.]+)\\.ts$")) |m| {
        req.setHeader("X-Re3", m.group(1));
    }
    if (req.path().matches("^r4/([^.]+)\\.ts$")) |m| {
        req.setHeader("X-Re4", m.group(1));
    }
    if (req.path().matches("^r5/([^.]+)\\.ts$")) |m| {
        req.setHeader("X-Re5", m.group(1));
    }
    if (req.path().matches("^r6/([^.]+)\\.ts$")) |m| {
        req.setHeader("X-Re6", m.group(1));
    }
    if (req.path().matches("^r7/([^.]+)\\.ts$")) |m| {
        req.setHeader("X-Re7", m.group(1));
    }
    if (req.header("X-H0").eql("a0") or req.header("X-H0").eql("b0") or req.header("X-H0").eql("v0")) {
        req.setHeader("X-In0", "1");
    }
    if (req.header("X-H1").eql("a1") or req.header("X-H1").eql("b1") or req.header("X-H1").eql("v1")) {
        req.setHeader("X-In1", "1");
    }
    if (req.header("X-H2").eql("a2") or req.header("X-H2").eql("b2") or req.header("X-H2").eql("v2")) {
        req.setHeader("X-In2", "1");
    }
    if (req.header("X-H3").eql("a3") or req.header("X-H3").eql("b3") or req.header("X-H3").eql("v3")) {
        req.setHeader("X-In3", "1");
    }
    if (req.header("X-H4").eql("a4") or req.header("X-H4").eql("b4") or req.header("X-H4").eql("v4")) {
        req.setHeader("X-In4", "1");
    }
    if (req.header("X-H5").eql("a5") or req.header("X-H5").eql("b5") or req.header("X-H5").eql("v5")) {
        req.setHeader("X-In5", "1");
    }
    if (req.header("X-H6").eql("a6") or req.header("X-H6").eql("b6") or req.header("X-H6").eql("v6")) {
        req.setHeader("X-In6", "1");
    }
    if (req.header("X-H7").eql("a7") or req.header("X-H7").eql("b7") or req.header("X-H7").eql("v7")) {
        req.setHeader("X-In7", "1");
    }
}

pub fn send_request(sreq: ats.ServerRequest, req: ats.ClientRequest) void {
    sreq.setHeader("X-S0", .{ "s0-", req.header("X-H0") });
    sreq.setHeader("X-S1", .{ "s1-", req.header("X-H1") });
    sreq.setHeader("X-S2", .{ "s2-", req.header("X-H2") });
    sreq.setHeader("X-S3", .{ "s3-", req.header("X-H3") });
}

pub fn send_response(resp: ats.ClientResponse, req: ats.ClientRequest) void {
    resp.setHeader("X-T0", .{ "t0-", req.header("X-H0") });
    resp.setHeader("X-T1", .{ "t1-", req.header("X-H1") });
    resp.setHeader("X-T2", .{ "t2-", req.header("X-H2") });
    resp.setHeader("X-T3", .{ "t3-", req.header("X-H3") });
    resp.setHeader("X-T4", .{ "t4-", req.header("X-H4") });
    resp.setHeader("X-T5", .{ "t5-", req.header("X-H5") });
    resp.setHeader("X-T6", .{ "t6-", req.header("X-H6") });
    resp.setHeader("X-T7", .{ "t7-", req.header("X-H7") });
    resp.setHeader("X-T8", .{ "t8-", req.header("X-H8") });
    resp.setHeader("X-T9", .{ "t9-", req.header("X-H9") });
}
