//! burrow: an HTTP caching proxy (RFC 9111), ported from Go, with a disk
//! tier of its own behind the memory cache.

pub const http = @import("http.zig");
pub const rfc = @import("rfc.zig");
pub const chash = @import("chash.zig");
pub const config = @import("config.zig");
pub const remap = @import("remap.zig");
pub const cacheobj = @import("cacheobj.zig");
pub const memcache = @import("memcache.zig");
pub const thread = @import("thread.zig");
pub const parent = @import("parent.zig");
pub const handler = @import("handler.zig");
pub const exchange = @import("exchange.zig");
pub const h2 = @import("h2/h2.zig");
pub const server = @import("server.zig");
pub const watchdog = @import("watchdog.zig");
pub const udi = @import("udi.zig");
pub const stats = @import("stats.zig");
pub const live = @import("live.zig");
pub const signals = @import("signals.zig");
pub const tls = @import("tls.zig");
pub const rules_host = @import("rules_host.zig");
pub const plugin = @import("plugin.zig");
pub const dscp = @import("dscp.zig");
pub const access_log = @import("access_log.zig");
pub const counted = @import("counted.zig");
pub const disk = @import("disk/disk.zig");
pub const disk_tier = @import("disk_tier.zig");
pub const disk_set = @import("disk_set.zig");
pub const disk_cache = @import("disk_cache.zig");
pub const cache_proto = @import("cache_proto.zig");
pub const cache_server = @import("cache_server.zig");
pub const cache_client = @import("cache_client.zig");
pub const cache_rtt = @import("cache_rtt.zig");
pub const shared_index = @import("shared_index.zig");
pub const doc = @import("doc.zig");
pub const control = @import("control.zig");
pub const management = @import("management.zig");
pub const listen = @import("listen.zig");
pub const retire = @import("retire.zig");
pub const steering = @import("steering.zig");
pub const migrate = @import("migrate.zig");
pub const io_uring = @import("io_uring.zig");

test {
    _ = @import("golden_test.zig");
}

test {
    @import("std").testing.refAllDecls(@This());
}
