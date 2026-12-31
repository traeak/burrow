//! burrow: an HTTP caching proxy (RFC 9111), ported from Go, with a disk
//! tier of its own behind the memory cache.

pub const cast = @import("cast").cast;
pub const http = @import("http.zig");
pub const rfc = @import("rfc.zig");
pub const chash = @import("chash.zig");
pub const rendezvous = @import("rendezvous.zig");
pub const config = @import("config.zig");
pub const remap = @import("remap.zig");
pub const target = @import("target.zig");
pub const via = @import("via.zig");
pub const max_forwards = @import("max_forwards.zig");
pub const url_sig = @import("plugins/url_sig/url_sig.zig");
pub const compress = @import("plugins/compress/compress.zig");
pub const cat = @import("plugins/cat/cat.zig");
pub const revalidate = @import("plugins/revalidate/revalidate.zig");
pub const cacheobj = @import("cacheobj.zig");
pub const memcache = @import("memcache.zig");
pub const thread = @import("thread.zig");
pub const parent = @import("parent.zig");
pub const handler = @import("handler.zig");
pub const exchange = @import("exchange.zig");
pub const chunked = @import("chunked.zig");
pub const h2 = @import("h2/h2.zig");
pub const server = @import("server.zig");
pub const watchdog = @import("watchdog.zig");
pub const udi = @import("udi.zig");
pub const health = @import("health.zig");
pub const checks = @import("checks.zig");
pub const stats = @import("stats.zig");
pub const live = @import("live.zig");
pub const signals = @import("signals.zig");
pub const tls = @import("tls.zig");
pub const tls_fingerprint = @import("plugins/jax_fingerprint/jax_fingerprint.zig");
pub const shield_table = @import("plugins/abuse_shield/table.zig");
pub const shield = @import("plugins/abuse_shield/abuse_shield.zig");
pub const rules_host = @import("rules_host.zig");
pub const mmdb = @import("mmdb.zig");
pub const plugin = @import("plugin.zig");
pub const dscp = @import("dscp.zig");
pub const access_log = @import("access_log.zig");
pub const cli = @import("cli.zig");
pub const counted = @import("counted.zig");
pub const disk = @import("disk/disk.zig");
pub const disk_tier = @import("disk_tier.zig");
pub const disk_set = @import("disk_set.zig");
pub const disk_slot = @import("disk_slot.zig");
pub const handover = @import("handover.zig");
pub const sd_notify = @import("sd_notify.zig");
pub const doc = @import("doc.zig");
pub const control = @import("control.zig");
pub const management = @import("management.zig");
pub const ctl = @import("ctl.zig");
pub const listen = @import("listen.zig");
pub const outage = @import("outage.zig");
pub const storm = @import("storm.zig");
pub const io_uring = @import("io_backend.zig").Uring;

test {
    _ = @import("golden_test.zig");
}

test {
    @import("std").testing.refAllDecls(@This());
}
