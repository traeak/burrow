//! HTTPS serving on the system OpenSSL (libssl 3).
//!
//! `Certs` holds the certificates: burrow.zon's `cert_file`/`key_file`
//! (the default) and each remap rule's own, chosen by the name the client
//! asks for (SNI). `Conn` is one TLS connection: the ciphertext goes
//! through the connection's `std.Io` socket reader and writer (a custom
//! BIO), so client timeouts and shutdown work as for plain HTTP, and the
//! plaintext is an `Io.Reader` and `Io.Writer` for `std.http.Server`.
//!
//! `Client` and `Conn.initClient` are the other side, for parents: the
//! system's trusted CAs (or `SSL_CERT_FILE`), the parent's name checked
//! against its certificate, and the certificate's dates against the clock
//! at every handshake.
//!
//! Only TLS 1.2 and 1.3; no renegotiation. ALPN (RFC 7301) chooses the
//! application protocol from those burrow serves: HTTP/2 first, where
//! enabled (`Options.h2`), then HTTP/1.1. A client that offers none of
//! them is refused, with a `no_application_protocol` alert; one that
//! offers no ALPN at all gets HTTP/1.1.

const std = @import("std");
const cast = @import("cast").cast;
const io_uring = @import("io_backend.zig").Uring;
pub const fingerprint = @import("plugins/jax_fingerprint/jax_fingerprint.zig");
const CertField = @import("rules").plan.CertField;
const Io = std.Io;

// The few OpenSSL calls burrow makes, declared by hand: several are
// macros over `SSL_CTX_ctrl`, whose numbers come from the 3.x headers.
const SSL_CTX = opaque {};
const SSL = opaque {};
const SSL_METHOD = opaque {};
const BIO = opaque {};
const BIO_METHOD = opaque {};
const X509 = opaque {};
const X509_VERIFY_PARAM = opaque {};
const X509_STORE = opaque {};
const X509_STORE_CTX = opaque {};
const ASN1_TIME = opaque {};
const ASN1_STRING = opaque {};
const ASN1_INTEGER = opaque {};
const X509_NAME = opaque {};
const X509_NAME_ENTRY = opaque {};
const GENERAL_NAME = opaque {};
/// `STACK_OF(GENERAL_NAME)`: its functions are macros over this one's.
const OPENSSL_STACK = opaque {};

extern fn TLS_server_method() ?*const SSL_METHOD;
extern fn TLS_client_method() ?*const SSL_METHOD;
extern fn SSL_CTX_set_default_verify_paths(ctx: *SSL_CTX) c_int;
extern fn SSL_CTX_load_verify_locations(ctx: *SSL_CTX, file: ?[*:0]const u8, path: ?[*:0]const u8) c_int;
extern fn SSL_CTX_set_verify(ctx: *SSL_CTX, mode: c_int, cb: ?*const fn (ok: c_int, ctx: *X509_STORE_CTX) callconv(.c) c_int) void;
extern fn SSL_CTX_set_session_id_context(ctx: *SSL_CTX, sid_ctx: [*]const u8, len: c_uint) c_int;
extern fn SSL_CTX_add_client_CA(ctx: *SSL_CTX, x: *X509) c_int;
extern fn SSL_CTX_get_cert_store(ctx: *const SSL_CTX) ?*X509_STORE;
extern fn X509_STORE_add_cert(store: *X509_STORE, x: *X509) c_int;
extern fn X509_STORE_set_flags(store: *X509_STORE, flags: c_ulong) c_int;
extern fn SSL_get1_peer_certificate(ssl: *const SSL) ?*X509;
extern fn X509_free(x: *X509) void;
extern fn X509_get0_notAfter(x: *const X509) ?*const ASN1_TIME;
extern fn X509_get0_notBefore(x: *const X509) ?*const ASN1_TIME;
extern fn X509_get_subject_name(x: *const X509) ?*const X509_NAME;
extern fn X509_get_issuer_name(x: *const X509) ?*const X509_NAME;
extern fn X509_get0_serialNumber(x: *const X509) ?*const ASN1_INTEGER;
extern fn X509_get0_signature(sig: *?*const ASN1_STRING, alg: ?*?*const anyopaque, x: *const X509) void;
extern fn X509_get_version(x: *const X509) c_long;
extern fn X509_get_ext_d2i(x: *const X509, nid: c_int, crit: ?*c_int, idx: ?*c_int) ?*anyopaque;
extern fn X509_NAME_print_ex(out: *BIO, name: *const X509_NAME, indent: c_int, flags: c_ulong) c_int;
extern fn X509_NAME_get_index_by_NID(name: *const X509_NAME, nid: c_int, lastpos: c_int) c_int;
extern fn X509_NAME_get_entry(name: *const X509_NAME, loc: c_int) ?*const X509_NAME_ENTRY;
extern fn X509_NAME_ENTRY_get_data(e: *const X509_NAME_ENTRY) ?*const ASN1_STRING;
extern fn GENERAL_NAMES_free(names: *OPENSSL_STACK) void;
extern fn GENERAL_NAME_get0_value(name: *const GENERAL_NAME, kind: *c_int) ?*const anyopaque;
extern fn OPENSSL_sk_num(s: *const OPENSSL_STACK) c_int;
extern fn OPENSSL_sk_value(s: *const OPENSSL_STACK, i: c_int) ?*const anyopaque;
extern fn ASN1_STRING_get0_data(s: *const ASN1_STRING) [*]const u8;
extern fn ASN1_STRING_length(s: *const ASN1_STRING) c_int;
extern fn ASN1_STRING_print_ex(out: *BIO, s: *const ASN1_STRING, flags: c_ulong) c_int;
extern fn ASN1_TIME_print(out: *BIO, t: *const ASN1_TIME) c_int;
extern fn i2a_ASN1_INTEGER(out: *BIO, a: *const ASN1_INTEGER) c_int;
extern fn PEM_write_bio_X509(out: *BIO, x: *const X509) c_int;
extern fn BIO_s_mem() *const BIO_METHOD;
extern fn BIO_write(b: *BIO, data: [*]const u8, len: c_int) c_int;
extern fn BIO_ctrl(b: *BIO, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
extern fn inet_ntop(af: c_int, src: [*]const u8, dst: [*]u8, size: c_uint) ?[*:0]const u8;
extern fn X509_cmp_current_time(t: *const ASN1_TIME) c_int;
extern fn BIO_new_mem_buf(buf: *const anyopaque, len: c_int) ?*BIO;
extern fn PEM_read_bio_X509(b: *BIO, x: ?*?*X509, cb: ?*const anyopaque, u: ?*anyopaque) ?*X509;
extern fn SSL_ctrl(ssl: *SSL, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
extern fn SSL_set1_host(ssl: *SSL, host: [*:0]const u8) c_int;
extern fn SSL_get0_param(ssl: *SSL) ?*X509_VERIFY_PARAM;
extern fn X509_VERIFY_PARAM_set1_ip_asc(param: *X509_VERIFY_PARAM, ip: [*:0]const u8) c_int;
extern fn SSL_connect(ssl: *SSL) c_int;
extern fn SSL_get_verify_result(ssl: *const SSL) c_long;
extern fn X509_verify_cert_error_string(n: c_long) [*:0]const u8;
extern fn SSL_CTX_new(method: ?*const SSL_METHOD) ?*SSL_CTX;
extern fn SSL_CTX_free(ctx: *SSL_CTX) void;
extern fn SSL_CTX_up_ref(ctx: *SSL_CTX) c_int;
extern fn SSL_CTX_ctrl(ctx: *SSL_CTX, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
extern fn SSL_CTX_callback_ctrl(ctx: *SSL_CTX, cmd: c_int, fp: ?*const fn () callconv(.c) void) c_long;
extern fn SSL_CTX_set_options(ctx: *SSL_CTX, op: u64) u64;
extern fn SSL_CTX_use_certificate_chain_file(ctx: *SSL_CTX, file: [*:0]const u8) c_int;
extern fn SSL_CTX_use_PrivateKey_file(ctx: *SSL_CTX, file: [*:0]const u8, type: c_int) c_int;
extern fn SSL_CTX_check_private_key(ctx: *const SSL_CTX) c_int;
extern fn SSL_CTX_get0_certificate(ctx: *const SSL_CTX) ?*X509;
extern fn SSL_new(ctx: *SSL_CTX) ?*SSL;
extern fn SSL_free(ssl: *SSL) void;
extern fn SSL_set_bio(ssl: *SSL, rbio: *BIO, wbio: *BIO) void;
extern fn SSL_accept(ssl: *SSL) c_int;
extern fn SSL_read_ex(ssl: *SSL, buf: [*]u8, num: usize, readbytes: *usize) c_int;
extern fn SSL_write_ex(ssl: *SSL, buf: [*]const u8, num: usize, written: *usize) c_int;
extern fn SSL_shutdown(ssl: *SSL) c_int;
extern fn SSL_get_error(ssl: *const SSL, ret: c_int) c_int;
extern fn SSL_get_servername(ssl: *const SSL, type: c_int) ?[*:0]const u8;
extern fn SSL_set_SSL_CTX(ssl: *SSL, ctx: *SSL_CTX) ?*SSL_CTX;
extern fn SSL_get_version(ssl: *const SSL) [*:0]const u8;
const AlpnSelect = fn (ssl: *SSL, out: *[*]const u8, outlen: *u8, in: [*]const u8, inlen: c_uint, arg: ?*anyopaque) callconv(.c) c_int;
extern fn SSL_CTX_set_alpn_select_cb(ctx: *SSL_CTX, cb: *const AlpnSelect, arg: ?*anyopaque) void;
const MsgCallback = fn (write_p: c_int, version: c_int, content_type: c_int, buf: ?*const anyopaque, len: usize, ssl: *SSL, arg: ?*anyopaque) callconv(.c) void;
const HelloCallback = fn (ssl: *SSL, alert: *c_int, arg: ?*anyopaque) callconv(.c) c_int;
extern fn SSL_CTX_set_client_hello_cb(ctx: *SSL_CTX, cb: ?*const HelloCallback, arg: ?*anyopaque) void;
extern fn SSL_set_ex_data(ssl: *SSL, idx: c_int, data: ?*anyopaque) c_int;
extern fn SSL_get_ex_data(ssl: *const SSL, idx: c_int) ?*anyopaque;
extern fn SSL_set_msg_callback(ssl: *SSL, cb: ?*const MsgCallback) void;
extern fn SSL_get0_alpn_selected(ssl: *const SSL, data: *?[*]const u8, len: *c_uint) void;
extern fn SSL_set_alpn_protos(ssl: *SSL, protos: [*]const u8, len: c_uint) c_int;
extern fn X509_check_host(x: *X509, chk: [*]const u8, chklen: usize, flags: c_uint, peername: ?*?[*:0]u8) c_int;
extern fn ERR_clear_error() void;
extern fn ERR_get_error() c_ulong;
extern fn ERR_peek_error() c_ulong;
/// The reason in an OpenSSL error code (`ERR_GET_REASON`) for a
/// `no_application_protocol` alert received: SSL_AD_REASON_OFFSET (1000)
/// plus the alert's number, 120.
const SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL = SSL_AD_REASON_OFFSET + 120;
const SSL_AD_REASON_OFFSET = 1000;
extern fn ERR_reason_error_string(e: c_ulong) ?[*:0]const u8;
extern fn ERR_error_string_n(e: c_ulong, buf: [*]u8, len: usize) void;
extern fn BIO_get_new_index() c_int;
extern fn BIO_meth_new(type: c_int, name: [*:0]const u8) ?*BIO_METHOD;
extern fn BIO_meth_set_write(m: *BIO_METHOD, f: *const fn (*BIO, [*]const u8, c_int) callconv(.c) c_int) c_int;
extern fn BIO_meth_set_read(m: *BIO_METHOD, f: *const fn (*BIO, [*]u8, c_int) callconv(.c) c_int) c_int;
extern fn BIO_meth_set_destroy(m: *BIO_METHOD, f: *const fn (*BIO) callconv(.c) c_int) c_int;
extern fn SSL_CTX_set_default_passwd_cb(ctx: *SSL_CTX, cb: ?*const fn ([*]u8, c_int, c_int, ?*anyopaque) callconv(.c) c_int) void;
extern fn BIO_meth_set_ctrl(m: *BIO_METHOD, f: *const fn (*BIO, c_int, c_long, ?*anyopaque) callconv(.c) c_long) c_int;
extern fn BIO_new(m: *const BIO_METHOD) ?*BIO;
extern fn BIO_up_ref(b: *BIO) c_int;
extern fn BIO_free(b: *BIO) c_int;
extern fn BIO_set_data(b: *BIO, ptr: ?*anyopaque) void;
extern fn BIO_get_data(b: *BIO) ?*anyopaque;
extern fn BIO_set_init(b: *BIO, init: c_int) void;
extern fn BIO_set_flags(b: *BIO, flags: c_int) void;
extern fn BIO_clear_flags(b: *BIO, flags: c_int) void;

const SSL_CTRL_SET_MSG_CALLBACK_ARG = 16;
const SSL3_RT_HANDSHAKE = 22;
const X509_V_OK = 0;
const X509_V_FLAG_PARTIAL_CHAIN = 0x80000;
const X509_CHECK_FLAG_NO_WILDCARDS = 0x2;
/// ASN1_STRFLGS_RFC2253 | ASN1_STRFLGS_ESC_QUOTE | XN_FLAG_SEP_CPLUS_SPC |
/// XN_FLAG_SPC_EQ: "C = US, CN = a", with control characters and those
/// over 0x7e escaped.
const XN_FLAG_ONELINE = 0x82031f;
const ASN1_STRFLGS_UTF8_CONVERT = 0x10;
const NID_commonName = 13;
const NID_subject_alt_name = 85;
const BIO_CTRL_INFO = 3;
/// `ERR_GET_REASON` of what `PEM_read_bio_X509` ends with at the end of
/// the text.
const PEM_R_NO_START_LINE = 108;
const SSL3_MT_CLIENT_HELLO = 1;
const SSL_CLIENT_HELLO_SUCCESS = 1;
const SSL_CLIENT_HELLO_ERROR = 0;
const SSL_AD_HANDSHAKE_FAILURE = 40;
const SSL_CTRL_SET_TLSEXT_SERVERNAME_CB = 53;
const SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG = 54;
const SSL_CTRL_SET_MIN_PROTO_VERSION = 123;
const SSL_CTRL_SET_TLSEXT_HOSTNAME = 55;
const SSL_VERIFY_PEER = 1;
const TLS1_2_VERSION = 0x0303;
const TLSEXT_NAMETYPE_host_name = 0;
const SSL_TLSEXT_ERR_OK = 0;
const SSL_TLSEXT_ERR_ALERT_FATAL = 2;
const SSL_FILETYPE_PEM = 1;
const SSL_ERROR_WANT_READ = 2;
const SSL_ERROR_ZERO_RETURN = 6;
const SSL_OP_ENABLE_KTLS: u64 = 1 << 3;
const SSL_OP_IGNORE_UNEXPECTED_EOF: u64 = 1 << 7;
const SSL_OP_CIPHER_SERVER_PREFERENCE: u64 = 1 << 22;
const SSL_OP_NO_RENEGOTIATION: u64 = 1 << 30;
const BIO_TYPE_SOURCE_SINK = 0x0400;
const BIO_CTRL_EOF = 2;
const BIO_CTRL_FLUSH = 11;
// kTLS, from OpenSSL's internal BIO controls (bio.h lists their numbers).
const BIO_CTRL_SET_KTLS = 72;
const BIO_CTRL_GET_KTLS_SEND = 73;
const BIO_CTRL_SET_KTLS_TX_SEND_CTRL_MSG = 74;
const BIO_CTRL_CLEAR_KTLS_TX_CTRL_MSG = 75;
const BIO_CTRL_GET_KTLS_RECV = 76;
// Linux: linux/tls.h and linux/tcp.h.
const SOL_TLS = 282;
const TLS_TX = 1;
const TLS_SET_RECORD_TYPE = 1;
const TCP_ULP = 31;
const BIO_FLAGS_READ = 0x01;
const BIO_FLAGS_WRITE = 0x02;
const BIO_FLAGS_IO_SPECIAL = 0x04;
const BIO_FLAGS_SHOULD_RETRY = 0x08;

/// The BIO method every connection uses; made once (`init`) and never
/// freed, as connections may outlive any one set of certificates.
var bio_method: ?*BIO_METHOD = null;

/// Connections' BIOs not yet freed (a leak shows here).
var bios_live: std.atomic.Value(usize) = .init(0);

/// Makes the BIO method. Call once, before any `Conn` (not thread-safe).
pub fn init() error{TlsInit}!void {
    if (bio_method != null) return;
    const m = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "burrow-io") orelse return error.TlsInit;
    if (BIO_meth_set_read(m, Conn.bioRead) != 1 or
        BIO_meth_set_write(m, Conn.bioWrite) != 1 or
        BIO_meth_set_ctrl(m, Conn.bioCtrl) != 1 or
        BIO_meth_set_destroy(m, Conn.bioDestroy) != 1) return error.TlsInit;
    bio_method = m;
}

/// Why loading certificates failed.
pub const Diagnostic = struct {
    buf: [512]u8 = undefined,
    message: []const u8 = "",

    fn set(d: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        d.message = std.fmt.bufPrint(&d.buf, fmt, args) catch d.buf[0..];
    }

    /// `fmt` followed by OpenSSL's reason for the last failure.
    fn setSsl(d: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        var reason: [256]u8 = undefined;
        const e = ERR_get_error();
        ERR_clear_error();
        if (e == 0) return d.set(fmt, args);
        ERR_error_string_n(e, &reason, reason.len);
        const r = std.mem.sliceTo(&reason, 0);
        var head: [256]u8 = undefined;
        const h = std.fmt.bufPrint(&head, fmt, args) catch head[0..];
        d.set("{s}: {s}", .{ h, r });
    }
};

/// A certificate and its key, as files.
pub const Pair = struct {
    cert_file: []const u8,
    key_file: []const u8,

    /// Has `ctx` show this certificate.
    fn use(p: Pair, gpa: std.mem.Allocator, ctx: *SSL_CTX, diag: *Diagnostic) error{ InvalidCertificate, OutOfMemory }!void {
        const cert = try gpa.dupeSentinel(u8, p.cert_file, 0);
        defer gpa.free(cert);
        const key = try gpa.dupeSentinel(u8, p.key_file, 0);
        defer gpa.free(key);
        // An encrypted key is an error, not a prompt on the terminal.
        SSL_CTX_set_default_passwd_cb(ctx, noPassword);
        // The chain, so intermediates are sent too.
        if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1) {
            diag.setSsl("certificate '{s}'", .{p.cert_file});
            return error.InvalidCertificate;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) {
            diag.setSsl("key '{s}'", .{p.key_file});
            return error.InvalidCertificate;
        }
        if (SSL_CTX_check_private_key(ctx) != 1) {
            diag.setSsl("key '{s}' does not match certificate '{s}'", .{ p.key_file, p.cert_file });
            return error.InvalidCertificate;
        }
    }

    fn noPassword(buf: [*]u8, size: c_int, rwflag: c_int, arg: ?*anyopaque) callconv(.c) c_int {
        _ = .{ buf, size, rwflag, arg };
        return 0;
    }
};

/// The application protocols ALPN can choose (RFC 7301 §6 names them).
pub const Protocol = enum {
    http1_1,
    h2,

    /// The protocol's ALPN identifier.
    pub fn id(p: Protocol) []const u8 {
        return switch (p) {
            .http1_1 => "http/1.1",
            .h2 => "h2",
        };
    }

    fn ofId(name: []const u8) ?Protocol {
        for (std.enums.values(Protocol)) |p| if (std.mem.eql(u8, name, p.id())) return p;
        return null;
    }
};

/// The protocols burrow serves, in its order of preference.
/// What ALPN may choose, in burrow's order of preference.
const served_h1 = [_]Protocol{.http1_1};
const served_h2 = [_]Protocol{ .h2, .http1_1 };

/// The first of `ours` that the client's ALPN list `offered` (each name
/// with a length byte before it) holds, or null. Null too if the list
/// is malformed.
fn choose(ours: []const Protocol, offered: []const u8) ?Protocol {
    for (ours) |p| {
        var rest = offered;
        while (rest.len > 0) {
            const n = rest[0];
            if (n == 0 or n >= rest.len) return null;
            if (std.mem.eql(u8, rest[1..][0..n], p.id())) return p;
            rest = rest[1 + n ..];
        }
    }
    return null;
}

/// What a connection's client showed of itself in the handshake: a
/// certificate a CA of `client_ca_file` signed, or none.
pub const Identity = struct {
    /// The CA file it was asked for one of; null: it was not asked.
    ca: ?CaDigest = null,
    /// Its certificate, if it has one that verified.
    cert: ?*X509 = null,
    /// `cert`'s `logName`, made once, with the handshake.
    log_name: [max_log_name]u8 = undefined,
    log_name_len: usize = 0,

    /// One more than the log shows of a value: it marks the cut.
    const max_log_name = 513;

    /// The SHA-256 of a `client_ca_file`.
    pub const CaDigest = [std.crypto.hash.sha2.Sha256.digest_length]u8;

    pub const Answer = enum {
        yes,
        no,
        /// The connection was made before the CA file now in effect was: a
        /// new one may do better.
        other_ca,
    };

    /// Whether the client may have what is for `names` only
    /// (`remap.Rule.client_certs`), as `certs` now are. A certificate that
    /// has run out since the handshake is none.
    pub fn is(id: *const Identity, names: []const []const u8, certs: ?*const Certs) Answer {
        const x = switch (id.standing(certs)) {
            .cert => |x| x,
            .none => return .no,
            .other_ca => return .other_ca,
        };
        for (names) |n| {
            if (std.mem.eql(u8, n, any_name)) return .yes;
            // A wildcard in it says which servers it may be, not which client.
            if (X509_check_host(x, n.ptr, n.len, X509_CHECK_FLAG_NO_WILDCARDS, null) == 1) return .yes;
        }
        return .no;
    }

    /// In `names`: every certificate of the CA's.
    pub const any_name = "*";

    /// The one judgement of whether the client has a certificate, for
    /// `client_certs`, rules files and the log alike.
    fn standing(id: *const Identity, certs: ?*const Certs) union(enum) { cert: *X509, none, other_ca } {
        const c = certs orelse return .none;
        const ca = c.client_ca orelse return .none;
        const asked = id.ca orelse return .other_ca;
        if (!std.mem.eql(u8, &asked, &ca)) return .other_ca;
        const x = id.cert orelse return .none;
        // 1: later than now; -1: not; 0: not a time.
        if (X509_cmp_current_time(X509_get0_notAfter(x) orelse return .none) != 1) return .none;
        return .{ .cert = x };
    }

    fn current(id: *const Identity, certs: ?*const Certs) ?*X509 {
        return switch (id.standing(certs)) {
            .cert => |x| x,
            else => null,
        };
    }

    /// For the access log: the names `is` goes by. Null without a
    /// certificate that counts now.
    pub fn logged(id: *const Identity, certs: ?*const Certs) ?[]const u8 {
        _ = id.current(certs) orelse return null;
        return id.log_name[0..id.log_name_len];
    }

    /// A field of the client's certificate, for rules files, in `arena`.
    /// Null if it has none, or without a certificate that counts now.
    pub fn field(id: *const Identity, certs: ?*const Certs, arena: std.mem.Allocator, which: CertField) error{OutOfMemory}!?[]const u8 {
        const x = id.current(certs) orelse return null;
        const bio = BIO_new(BIO_s_mem()) orelse return error.OutOfMemory;
        defer _ = BIO_free(bio);
        if (!writeField(x, which, bio)) {
            ERR_clear_error();
            return null;
        }
        const text = try arena.dupe(u8, written(bio));
        // On one line, for a header.
        if (which == .pem) std.mem.replaceScalar(u8, text, '\n', ' ');
        return text;
    }

    /// Takes `x` as the client's.
    fn take(id: *Identity, x: *X509) void {
        id.cert = x;
        const bio = BIO_new(BIO_s_mem()) orelse return;
        defer _ = BIO_free(bio);
        logName(x, bio);
        ERR_clear_error();
        const text = written(bio);
        id.log_name_len = @min(text.len, id.log_name.len);
        @memcpy(id.log_name[0..id.log_name_len], text[0..id.log_name_len]);
    }

    /// Its DNS names; without one, its common name, and without that, its
    /// whole subject.
    fn logName(x: *X509, bio: *BIO) void {
        const dns = writeNames(x, .dns, bio);
        if (dns == .written) return;
        const subject = X509_get_subject_name(x) orelse return;
        const at = X509_NAME_get_index_by_NID(subject, NID_commonName, -1);
        // Beside DNS names, even left out ones, its common name is not one
        // `is` goes by.
        if (dns == .none and 0 <= at) if (X509_NAME_get_entry(subject, at)) |e| if (X509_NAME_ENTRY_get_data(e)) |cn| {
            if (0 < ASN1_STRING_print_ex(bio, cn, ASN1_STRFLGS_UTF8_CONVERT)) return;
        };
        _ = X509_NAME_print_ex(bio, subject, 0, XN_FLAG_ONELINE);
    }

    /// What a memory BIO holds; the BIO's.
    fn written(bio: *BIO) []const u8 {
        var p: ?[*]const u8 = null;
        const n = BIO_ctrl(bio, BIO_CTRL_INFO, 0, @ptrCast(&p));
        const text = p orelse return "";
        return if (n <= 0) "" else text[0..cast(usize, n)];
    }

    fn put(bio: *BIO, text: []const u8) void {
        _ = BIO_write(bio, text.ptr, cast(c_int, text.len));
    }

    /// As Traffic Server's header_rewrite has them (`CertField`). False
    /// if the certificate has no such field.
    fn writeField(x: *X509, which: CertField, bio: *BIO) bool {
        switch (which) {
            .pem => return PEM_write_bio_X509(bio, x) == 1,
            .signature => {
                var sig: ?*const ASN1_STRING = null;
                X509_get0_signature(&sig, null, x);
                for (bytesOf(sig orelse return false)) |b| put(bio, &.{ "0123456789ABCDEF"[b >> 4], "0123456789ABCDEF"[b & 15] });
                return true;
            },
            .subject, .issuer => {
                const name = (if (which == .subject) X509_get_subject_name(x) else X509_get_issuer_name(x)) orelse return false;
                return 0 <= X509_NAME_print_ex(bio, name, 0, XN_FLAG_ONELINE);
            },
            .serial => return 0 <= i2a_ASN1_INTEGER(bio, X509_get0_serialNumber(x) orelse return false),
            .not_before, .not_after => {
                const t = (if (which == .not_before) X509_get0_notBefore(x) else X509_get0_notAfter(x)) orelse return false;
                return ASN1_TIME_print(bio, t) == 1;
            },
            .version => {
                var buf: [24]u8 = undefined;
                put(bio, std.fmt.bufPrint(&buf, "{d}", .{X509_get_version(x)}) catch unreachable);
                return true;
            },
            .san_dns => return writeNames(x, .dns, bio) == .written,
            .san_ip => return writeNames(x, .ip, bio) == .written,
            .san_email => return writeNames(x, .email, bio) == .written,
            .san_uri => return writeNames(x, .uri, bio) == .written,
        }
    }

    fn bytesOf(s: *const ASN1_STRING) []const u8 {
        return ASN1_STRING_get0_data(s)[0..cast(usize, ASN1_STRING_length(s))];
    }

    /// OpenSSL's GEN_* numbers.
    const NameKind = enum(c_int) { email = 1, dns = 2, uri = 6, ip = 7 };

    /// Its subject alternative names of `kind`, joined by ';'. One that
    /// has a ';', or anything but visible ASCII, is left out: it could
    /// pass for two.
    fn writeNames(x: *X509, kind: NameKind, bio: *BIO) enum { none, left_out, written } {
        const names: *OPENSSL_STACK = @ptrCast(X509_get_ext_d2i(x, NID_subject_alt_name, null, null) orelse return .none);
        defer GENERAL_NAMES_free(names);
        var found = false;
        var any = false;
        var i: c_int = 0;
        while (i < OPENSSL_sk_num(names)) : (i += 1) {
            var has: c_int = -1;
            const value = GENERAL_NAME_get0_value(@ptrCast(OPENSSL_sk_value(names, i) orelse continue), &has) orelse continue;
            if (has != @backingInt(kind)) continue;
            found = true;
            const bytes = bytesOf(@ptrCast(value));
            var buf: [64]u8 = undefined;
            const text = if (kind == .ip) ip: {
                // Four bytes or sixteen (RFC 5280 §4.2.1.6).
                const af: c_int = switch (bytes.len) {
                    4 => std.posix.AF.INET,
                    16 => std.posix.AF.INET6,
                    else => continue,
                };
                break :ip std.mem.span(inet_ntop(af, bytes.ptr, &buf, buf.len) orelse continue);
            } else bytes;
            if (text.len == 0) continue;
            for (text) |c| {
                if (c == ';' or !std.ascii.isGraphical(c)) break;
            } else {
                if (any) put(bio, ";");
                put(bio, text);
                any = true;
            }
        }
        return if (any) .written else if (found) .left_out else .none;
    }
};

/// The server's certificates: one default, and others chosen by the
/// client's server name.
pub const Certs = struct {
    default: *SSL_CTX,
    /// In the order given; the first whose certificate names the
    /// client's server name is used.
    named: []*SSL_CTX,
    gpa: std.mem.Allocator,
    options: Options,
    /// Of `Options.client_ca`, where clients are asked for a certificate.
    client_ca: ?Identity.CaDigest = null,

    pub const Options = struct {
        /// Offer OpenSSL the kernel's TLS for sending (see `Conn`).
        ktls: bool = false,
        /// Serve HTTP/2 to clients that ask for it (ALPN).
        h2: bool = false,
        /// The fingerprints computed of each client (`Conn.fingerprints`).
        fingerprints: fingerprint.Wanted = .empty,
        /// The CAs (PEM) clients' certificates may chain to; "" for none.
        /// Only read by `load`.
        client_ca: []const u8 = "",
        /// Ask every client for a certificate; one without still connects.
        ask_client: bool = false,
    };

    pub const Error = error{ InvalidCertificate, OutOfMemory };

    /// Loads `default` and each of `named` (a pair given twice is loaded
    /// once). The result must not move: OpenSSL keeps a pointer to it.
    pub fn load(gpa: std.mem.Allocator, default: Pair, named: []const Pair, options: Options, diag: *Diagnostic) Error!*Certs {
        ERR_clear_error();
        const c = try gpa.create(Certs);
        errdefer gpa.destroy(c);
        c.options = options;
        const d = try newCtx(gpa, c, default, diag);
        errdefer SSL_CTX_free(d);
        var list: std.ArrayList(*SSL_CTX) = .empty;
        errdefer {
            for (list.items) |x| SSL_CTX_free(x);
            list.deinit(gpa);
        }
        for (named, 0..) |p, i| {
            const seen = for (named[0..i]) |q| {
                if (std.mem.eql(u8, p.cert_file, q.cert_file) and std.mem.eql(u8, p.key_file, q.key_file)) break true;
            } else false;
            if (seen) continue;
            try list.ensureUnusedCapacity(gpa, 1);
            list.appendAssumeCapacity(try newCtx(gpa, c, p, diag));
        }
        c.* = .{ .default = d, .named = try list.toOwnedSlice(gpa), .gpa = gpa, .options = options };
        c.options.client_ca = "";
        if (options.ask_client) {
            var digest: Identity.CaDigest = undefined;
            std.crypto.hash.sha2.Sha256.hash(options.client_ca, &digest, .{});
            c.client_ca = digest;
        }
        _ = SSL_CTX_callback_ctrl(d, SSL_CTRL_SET_TLSEXT_SERVERNAME_CB, @ptrCast(&serverName));
        _ = SSL_CTX_ctrl(d, SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG, 0, c);
        return c;
    }

    /// Connections already made keep the certificates they use.
    pub fn deinit(c: *Certs) void {
        for (c.named) |x| SSL_CTX_free(x);
        c.gpa.free(c.named);
        SSL_CTX_free(c.default);
        c.gpa.destroy(c);
    }

    fn newCtx(gpa: std.mem.Allocator, c: *const Certs, p: Pair, diag: *Diagnostic) Error!*SSL_CTX {
        const ctx = SSL_CTX_new(TLS_server_method()) orelse return error.OutOfMemory;
        errdefer SSL_CTX_free(ctx);
        if (SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, null) != 1) {
            diag.setSsl("setting the minimum TLS version", .{});
            return error.InvalidCertificate;
        }
        // An EOF without close_notify reads as the end of the stream:
        // HTTP's own framing shows whether a request was cut short.
        _ = SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_IGNORE_UNEXPECTED_EOF | SSL_OP_CIPHER_SERVER_PREFERENCE);
        if (c.options.ktls) _ = SSL_CTX_set_options(ctx, SSL_OP_ENABLE_KTLS);
        // On every context: the servername callback may switch to
        // another before ALPN is chosen.
        SSL_CTX_set_alpn_select_cb(ctx, alpnSelect, @constCast(c));
        SSL_CTX_set_client_hello_cb(ctx, Conn.onHello, null);
        try p.use(gpa, ctx, diag);
        if (c.options.client_ca.len != 0) try trustClients(ctx, c.options, diag);
        return ctx;
    }

    /// Has `ctx` ask clients for a certificate of `options.client_ca`'s.
    /// On every context, as the servername callback may switch to another,
    /// whose CAs then count.
    fn trustClients(ctx: *SSL_CTX, options: Options, diag: *Diagnostic) Error!void {
        const store = SSL_CTX_get_cert_store(ctx) orelse return error.OutOfMemory;
        const bio = BIO_new_mem_buf(options.client_ca.ptr, cast(c_int, options.client_ca.len)) orelse return error.OutOfMemory;
        defer _ = BIO_free(bio);
        ERR_clear_error();
        var n: usize = 0;
        while (PEM_read_bio_X509(bio, null, null, null)) |x| : (n += 1) {
            defer X509_free(x);
            // The names go with the request for a certificate (RFC 8446
            // §4.2.4), so that a browser with none of theirs need not ask
            // its user.
            if (X509_STORE_add_cert(store, x) != 1 or SSL_CTX_add_client_CA(ctx, x) != 1) return error.OutOfMemory;
        }
        if (n == 0 or ERR_peek_error() & 0x7f_ffff != PEM_R_NO_START_LINE) {
            diag.setSsl("client_ca_file: {s}", .{if (n == 0) "no PEM certificate in it" else "a certificate in it is not valid"});
            return error.InvalidCertificate;
        }
        ERR_clear_error();
        // Each of them is trusted as it is, an intermediate CA without its
        // root too.
        if (X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN) != 1) return error.OutOfMemory;
        // OpenSSL resumes no session without one where it asks for
        // certificates; the client's is kept in the session.
        if (SSL_CTX_set_session_id_context(ctx, "burrow", 6) != 1) return error.OutOfMemory;
        if (options.ask_client) SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, anyCertificate);
    }

    /// The handshake goes on whatever the certificate: only what is for
    /// certain clients is refused (`Identity.is`), so a bad one is as none
    /// (`Conn.identify` looks at the result).
    fn anyCertificate(ok: c_int, ctx: *X509_STORE_CTX) callconv(.c) c_int {
        _ = .{ ok, ctx };
        return 1;
    }

    /// The ALPN callback: the first of those served the client offers.
    /// None of them is a fatal `no_application_protocol` alert (RFC 7301
    /// §3.2).
    fn alpnSelect(ssl: *SSL, out: *[*]const u8, outlen: *u8, in: [*]const u8, inlen: c_uint, arg: ?*anyopaque) callconv(.c) c_int {
        _ = ssl;
        const c: *const Certs = @ptrCast(@alignCast(arg.?));
        const served: []const Protocol = if (c.options.h2) &served_h2 else &served_h1;
        const p = choose(served, in[0..inlen]) orelse return SSL_TLSEXT_ERR_ALERT_FATAL;
        const name = p.id();
        out.* = name.ptr;
        outlen.* = cast(u8, name.len);
        return SSL_TLSEXT_ERR_OK;
    }

    /// The servername callback: switches to the first named certificate
    /// that covers the name the client asked for (RFC 6066 §3).
    fn serverName(ssl: *SSL, alert: *c_int, arg: ?*anyopaque) callconv(.c) c_int {
        _ = alert;
        const c: *Certs = @ptrCast(@alignCast(arg orelse return SSL_TLSEXT_ERR_OK));
        const name = std.mem.span(SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name) orelse return SSL_TLSEXT_ERR_OK);
        for (c.named) |ctx| {
            const x = SSL_CTX_get0_certificate(ctx) orelse continue;
            if (X509_check_host(x, name.ptr, name.len, 0, null) == 1) {
                _ = SSL_set_SSL_CTX(ssl, ctx);
                break;
            }
        }
        return SSL_TLSEXT_ERR_OK;
    }
};

/// The TLS client side, for connections to parents. Counted: each
/// `retain` has its `deinit`.
pub const Client = struct {
    ctx: *SSL_CTX,
    /// What tells it from another: `Options.id`.
    id: Id = @splat(0),

    pub const Id = [std.crypto.hash.sha2.Sha256.digest_length]u8;

    pub const Options = struct {
        /// CAs (PEM) trusted beside the system's.
        ca_file: ?[]const u8 = null,
        /// Shown to a parent that asks for a certificate; null: none is.
        shown: ?Pair = null,
        /// A digest of the files.
        id: Id = @splat(0),
    };

    /// Trusts the system's CAs (OpenSSL's default paths, which
    /// `SSL_CERT_FILE` and `SSL_CERT_DIR` override), and `ca_file`'s too.
    pub fn init(gpa: std.mem.Allocator, options: Options, diag: *Diagnostic) error{ TlsInit, InvalidCertificate, OutOfMemory }!Client {
        ERR_clear_error();
        const ctx = SSL_CTX_new(TLS_client_method()) orelse return error.OutOfMemory;
        errdefer SSL_CTX_free(ctx);
        if (SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, null) != 1) {
            diag.setSsl("setting the minimum TLS version", .{});
            return error.TlsInit;
        }
        // As for clients: the response's framing shows a cut-off body.
        _ = SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_IGNORE_UNEXPECTED_EOF);
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            diag.setSsl("loading the system's trusted certificates", .{});
            return error.TlsInit;
        }
        if (options.ca_file) |f| {
            const path = try gpa.dupeSentinel(u8, f, 0);
            defer gpa.free(path);
            if (SSL_CTX_load_verify_locations(ctx, path, null) != 1) {
                diag.setSsl("CA file '{s}'", .{f});
                return error.TlsInit;
            }
        }
        if (options.shown) |p| try p.use(gpa, ctx, diag);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, null);
        return .{ .ctx = ctx, .id = options.id };
    }

    pub fn retain(c: *const Client) Client {
        _ = SSL_CTX_up_ref(c.ctx);
        return c.*;
    }

    pub fn deinit(c: *const Client) void {
        SSL_CTX_free(c.ctx);
    }
};

/// The most plaintext a record holds (RFC 8446 §5.1).
const record_len = 16 * 1024;
/// An `out` with a buffer this long is sent several records at once: four,
/// each with its header, its content type and padding or nonce, and its tag.
pub const batch_len = 4 * (record_len + 256);
/// Writes of at least this much plaintext are sent without io_uring's ring
/// while the socket has room (`io_uring.sendDirect`).
const direct_min = 8 * 1024;

/// One TLS connection over a socket's reader and writer. Must not move
/// once `init` has run.
pub const Conn = struct {
    ssl: *SSL,
    /// The socket: ciphertext.
    in: *Io.Reader,
    out: *Io.Writer,
    /// The socket's end was read.
    eof: bool = false,
    /// A read or write failed: no close_notify may follow (OpenSSL).
    failed: bool = false,
    /// The error in OpenSSL's words of the fatal alert the other side ended
    /// the connection with, after the handshake; 0 for none.
    alert: c_ulong = 0,
    /// The socket's writer (`out`'s), for the kernel's TLS: set before
    /// the handshake to allow it.
    sock: ?*Io.net.Stream.Writer = null,
    /// The kernel encrypts what is sent: plaintext goes straight to the
    /// socket, not through OpenSSL.
    ktls_tx: bool = false,
    /// OpenSSL's next write is a record of this type, not application
    /// data (kTLS sends it with a control message).
    ctrl_type: ?u8 = null,
    /// In `writeAll`, for more than a record: records gather in `out`'s
    /// buffer, which `writeAll` then sends.
    batching: bool = false,
    /// Of the client's first ClientHello, those `wanted`; known once the
    /// handshake has read it.
    fingerprints: fingerprint.Fingerprints = .{},
    wanted: fingerprint.Wanted = .empty,
    /// Who the client is, once the handshake is done.
    identity: Identity = .{},
    /// Asked once they are known, before the ClientHello is answered: the
    /// handshake may be refused.
    judge: ?Judge = null,
    /// Plaintext, for HTTP.
    reader: Io.Reader,
    writer: Io.Writer,
    /// Shared (`share`): one task reads while others write, and every
    /// OpenSSL call on the connection holds `mutex`.
    shared: ?Io = null,
    mutex: Io.Mutex = .init,
    /// The reader is inside `SSL_read`: only it may take ciphertext from
    /// `in`.
    reading: bool = false,
    /// `SSL_read` wants more ciphertext than `in` holds (shared only).
    want_more: bool = false,

    pub const Judge = struct {
        context: *anyopaque,
        refuses: *const fn (context: *anyopaque, fps: *const fingerprint.Fingerprints) bool,
    };

    /// OpenSSL's ClientHello callback, called when `onMessage` has seen it
    /// and before anything is chosen from it. Refused: a
    /// handshake_failure alert (RFC 8446 §6.2).
    fn onHello(ssl: *SSL, alert: *c_int, arg: ?*anyopaque) callconv(.c) c_int {
        _ = arg;
        const c: *Conn = @ptrCast(@alignCast(SSL_get_ex_data(ssl, 0) orelse return SSL_CLIENT_HELLO_SUCCESS));
        const j = c.judge orelse return SSL_CLIENT_HELLO_SUCCESS;
        // Once: not for a second one, after a HelloRetryRequest.
        c.judge = null;
        if (!j.refuses(j.context, &c.fingerprints)) return SSL_CLIENT_HELLO_SUCCESS;
        alert.* = SSL_AD_HANDSHAKE_FAILURE;
        return SSL_CLIENT_HELLO_ERROR;
    }

    /// Starts a connection with `certs`' default certificate. `rbuf` and
    /// `wbuf` buffer the plaintext.
    pub fn init(c: *Conn, certs: *const Certs, in: *Io.Reader, out: *Io.Writer, rbuf: []u8, wbuf: []u8) error{OutOfMemory}!void {
        try c.initCtx(certs.default, in, out, rbuf, wbuf);
        c.wanted = certs.options.fingerprints;
        c.identity.ca = certs.client_ca;
    }

    /// OpenSSL's message callback: the first ClientHello, whole, however
    /// many records it came in. A second (after a HelloRetryRequest, RFC
    /// 8446 §4.1.2) is changed to suit the server.
    fn onMessage(write_p: c_int, tls_version: c_int, content_type: c_int, buf: ?*const anyopaque, len: usize, ssl: *SSL, arg: ?*anyopaque) callconv(.c) void {
        _ = tls_version;
        if (write_p != 0 or content_type != SSL3_RT_HANDSHAKE or len == 0) return;
        const msg = @as([*]const u8, @ptrCast(buf orelse return))[0..len];
        if (msg[0] != SSL3_MT_CLIENT_HELLO) return;
        const c: *Conn = @ptrCast(@alignCast(arg orelse return));
        c.fingerprints = .of(msg, c.wanted);
        // Not called again, for the rest of the connection.
        SSL_set_msg_callback(ssl, null);
    }

    /// Starts the client side of a connection to `server`, a name or an
    /// IP address, which its certificate must cover; a name is also sent
    /// as SNI (RFC 6066 §3). `offer` is what ALPN offers (RFC 7301), in
    /// order of preference; empty for no ALPN.
    pub fn initClient(c: *Conn, client: *const Client, server: []const u8, offer: []const Protocol, in: *Io.Reader, out: *Io.Writer, rbuf: []u8, wbuf: []u8) error{ OutOfMemory, InvalidServerName }!void {
        var buf: [256]u8 = undefined;
        if (server.len >= buf.len or std.mem.indexOfScalar(u8, server, 0) != null) return error.InvalidServerName;
        @memcpy(buf[0..server.len], server);
        buf[server.len] = 0;
        const name: [*:0]const u8 = buf[0..server.len :0];
        try c.initCtx(client.ctx, in, out, rbuf, wbuf);
        errdefer c.deinit();
        ERR_clear_error();
        const is_ip = if (Io.net.IpAddress.parse(server, 0)) |_| true else |_| false;
        if (is_ip) {
            const param = SSL_get0_param(c.ssl) orelse return error.OutOfMemory;
            if (X509_VERIFY_PARAM_set1_ip_asc(param, name) != 1) return error.InvalidServerName;
        } else {
            if (SSL_set1_host(c.ssl, name) != 1) return error.InvalidServerName;
            if (SSL_ctrl(c.ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, @constCast(name)) != 1) return error.InvalidServerName;
        }
        if (offer.len > 0) {
            // Each name after its length (§3.1).
            var list: [32]u8 = undefined;
            var n: usize = 0;
            for (offer) |p| {
                list[n] = cast(u8, p.id().len);
                @memcpy(list[n + 1 ..][0..p.id().len], p.id());
                n += 1 + p.id().len;
            }
            // 0 on success, unlike most of OpenSSL.
            if (SSL_set_alpn_protos(c.ssl, &list, cast(c_uint, n)) != 0) return error.OutOfMemory;
        }
        ERR_clear_error();
    }

    /// The client handshake. On failure, `why` says why when the
    /// certificate was refused. `error.NoApplicationProtocol`: the server
    /// refused every protocol ALPN offered (its `no_application_protocol`
    /// alert, RFC 7301 §3.2).
    pub fn connect(c: *Conn, why: *[]const u8) error{ Handshake, NoApplicationProtocol }!void {
        ERR_clear_error();
        if (SSL_connect(c.ssl) != 1) {
            const code = ERR_peek_error();
            const reason = code & 0x7f_ffff;
            ERR_clear_error();
            c.failed = true;
            if (reason == SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL) {
                why.* = "no application protocol in common";
                return error.NoApplicationProtocol;
            }
            const v = SSL_get_verify_result(c.ssl);
            const said: ?[*:0]const u8 = if (v != 0) X509_verify_cert_error_string(v) else if (code != 0) ERR_reason_error_string(code) else null;
            why.* = if (said) |s| std.mem.span(s) else "handshake failed";
            return error.Handshake;
        }
    }

    /// Why the other side ended the connection after the handshake, if it
    /// said. In TLS 1.3 a server looks at the client's certificate only
    /// then (RFC 8446 §4.4.2.4, §6.2).
    pub fn refusal(c: *const Conn) ?[]const u8 {
        if (c.alert == 0) return null;
        return std.mem.span(ERR_reason_error_string(c.alert) orelse "a fatal alert");
    }

    /// What ALPN chose, client side: null when the server chose nothing
    /// (it has no ALPN, or nothing was offered).
    pub fn chosen(c: *const Conn) ?Protocol {
        var data: ?[*]const u8 = null;
        var len: c_uint = 0;
        SSL_get0_alpn_selected(c.ssl, &data, &len);
        const d = data orelse return null;
        return Protocol.ofId(d[0..len]);
    }

    fn initCtx(c: *Conn, ctx: *SSL_CTX, in: *Io.Reader, out: *Io.Writer, rbuf: []u8, wbuf: []u8) error{OutOfMemory}!void {
        const ssl = SSL_new(ctx) orelse return error.OutOfMemory;
        errdefer SSL_free(ssl);
        const bio = BIO_new(bio_method.?) orelse return error.OutOfMemory;
        _ = bios_live.fetchAdd(1, .monotonic);
        BIO_set_data(bio, c);
        BIO_set_init(bio, 1);
        // One BIO both ways: SSL_set_bio takes the one reference.
        SSL_set_bio(ssl, bio, bio);
        c.* = .{
            .ssl = ssl,
            .in = in,
            .out = out,
            .reader = .{
                .buffer = rbuf,
                .seek = 0,
                .end = 0,
                .vtable = &.{ .stream = stream, .readVec = readVec },
            },
            .writer = .{
                .buffer = wbuf,
                .vtable = &.{ .drain = drain, .flush = flush },
            },
        };
    }

    pub fn deinit(c: *Conn) void {
        if (c.identity.cert) |x| X509_free(x);
        SSL_free(c.ssl);
    }

    /// The TLS handshake. Nothing can be answered when it fails.
    pub fn handshake(c: *Conn) error{Handshake}!void {
        ERR_clear_error();
        if (c.wanted.count() != 0) {
            _ = SSL_ctrl(c.ssl, SSL_CTRL_SET_MSG_CALLBACK_ARG, 0, c);
            SSL_set_msg_callback(c.ssl, onMessage);
        }
        if (c.judge != null and SSL_set_ex_data(c.ssl, 0, c) != 1) c.judge = null;
        if (SSL_accept(c.ssl) != 1) {
            ERR_clear_error();
            c.failed = true;
            return error.Handshake;
        }
        c.identify();
    }

    /// Keeps the client's certificate, if it verified. The result is "OK"
    /// for a client that sent none, too.
    fn identify(c: *Conn) void {
        if (c.identity.ca == null) return;
        const x = SSL_get1_peer_certificate(c.ssl) orelse return;
        if (SSL_get_verify_result(c.ssl) == X509_V_OK) c.identity.take(x) else X509_free(x);
    }

    /// The application protocol ALPN chose: HTTP/1.1 when the client
    /// offered none (RFC 7301 §3.1 leaves the protocol to it then).
    pub fn protocol(c: *const Conn) Protocol {
        var data: ?[*]const u8 = null;
        var len: c_uint = 0;
        SSL_get0_alpn_selected(c.ssl, &data, &len);
        const d = data orelse return .http1_1;
        return Protocol.ofId(d[0..len]) orelse .http1_1;
    }

    /// The negotiated version, e.g. "TLSv1.3".
    pub fn version(c: *const Conn) []const u8 {
        return std.mem.span(SSL_get_version(c.ssl));
    }

    /// From here on, one task may read the plaintext while another writes
    /// it (HTTP/2: a connection's reader and its streams' writers). Each
    /// side is still one task at a time. OpenSSL allows one call at a time
    /// on a connection, so each holds `mutex`; and the reader waits for
    /// ciphertext without it, so writes go on meanwhile: `SSL_read` takes
    /// only what is buffered, and reports it wants more (the BIO says
    /// retry) instead of waiting in the BIO.
    pub fn share(c: *Conn, io: Io) void {
        c.shared = io;
    }

    fn lock(c: *Conn) void {
        if (c.shared) |io| c.mutex.lockUncancelable(io);
    }

    fn unlock(c: *Conn) void {
        if (c.shared) |io| c.mutex.unlock(io);
    }

    /// Sends close_notify (RFC 8446 §6.1), after what was written.
    pub fn close(c: *Conn) void {
        c.lock();
        defer c.unlock();
        if (c.failed) return;
        c.flushLocked(&c.writer) catch return;
        ERR_clear_error();
        _ = SSL_shutdown(c.ssl);
        ERR_clear_error();
    }

    fn readSome(c: *Conn, dest: []u8) Io.Reader.Error!usize {
        if (c.shared == null) return c.readLocked(dest);
        while (true) {
            c.lock();
            c.reading = true;
            const got = c.readLocked(dest);
            c.reading = false;
            const want_more = c.want_more;
            c.want_more = false;
            c.unlock();
            if (!want_more) return got;
            // Wait for ciphertext outside the lock. What `in` held was
            // taken, so this reads at least a byte more.
            c.in.fillMore() catch |err| {
                c.lock();
                defer c.unlock();
                switch (err) {
                    error.EndOfStream => c.eof = true,
                    error.ReadFailed => {
                        c.failed = true;
                        return error.ReadFailed;
                    },
                }
            };
        }
    }

    fn readLocked(c: *Conn, dest: []u8) Io.Reader.Error!usize {
        ERR_clear_error();
        var got: usize = 0;
        const rc = SSL_read_ex(c.ssl, dest.ptr, dest.len, &got);
        if (rc == 1) return got;
        const e = SSL_get_error(c.ssl, rc);
        const code = ERR_peek_error();
        ERR_clear_error();
        // Only alerts have a reason past the offset.
        if (SSL_AD_REASON_OFFSET < code & 0x7f_ffff) c.alert = code;
        // close_notify, or (SSL_OP_IGNORE_UNEXPECTED_EOF) the socket's end.
        if (e == SSL_ERROR_ZERO_RETURN) return error.EndOfStream;
        if (e == SSL_ERROR_WANT_READ and c.shared != null) {
            c.want_more = true;
            return 0;
        }
        c.failed = true;
        return error.ReadFailed;
    }

    fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const c: *Conn = @alignCast(@fieldParentPtr("reader", r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const n = try c.readSome(dest);
        w.advance(n);
        return n;
    }

    fn readVec(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const c: *Conn = @alignCast(@fieldParentPtr("reader", r));
        var iovecs: [8][]u8 = undefined;
        const dest_n, const data_size = try r.writableVector(&iovecs, data);
        if (dest_n == 0) return 0;
        const n = try c.readSome(iovecs[0]);
        if (n > data_size) {
            r.end += n - data_size;
            return data_size;
        }
        return n;
    }

    fn writeAll(c: *Conn, bytes: []const u8) Io.Writer.Error!void {
        if (bytes.len == 0) return;
        ERR_clear_error();
        c.batching = record_len < bytes.len and batch_len <= c.out.buffer.len;
        defer c.batching = false;
        // Data enough that encrypting what follows it is worth keeping the
        // CPU's cache for. A small response is one send, which the ring
        // makes together with other connections'.
        const direct = direct_min <= bytes.len;
        if (direct) io_uring.sendDirect(true);
        defer if (direct) io_uring.sendDirect(false);
        var written: usize = 0;
        if (SSL_write_ex(c.ssl, bytes.ptr, bytes.len, &written) != 1) {
            ERR_clear_error();
            c.failed = true;
            return error.WriteFailed;
        }
        if (c.batching) {
            errdefer c.failed = true;
            try c.out.flush();
        }
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const c: *Conn = @alignCast(@fieldParentPtr("writer", w));
        c.lock();
        defer c.unlock();
        if (c.ktls_tx) return c.drainPlain(w, data, splat);
        const buffered = w.buffered();
        try c.writeAll(buffered);
        var n: usize = buffered.len;
        for (data[0 .. data.len - 1]) |d| {
            try c.writeAll(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        if (last.len == 1 and splat > 1) {
            // A repeated byte: in blocks, not a record per byte.
            var block: [4096]u8 = @splat(last[0]);
            var left = splat;
            while (left > 0) {
                const k = @min(left, block.len);
                try c.writeAll(block[0..k]);
                left -= k;
            }
            n += splat;
        } else for (0..splat) |_| {
            try c.writeAll(last);
            n += last.len;
        }
        return w.consume(n);
    }

    /// With kTLS: what is buffered and `data`, sent as they are in one
    /// write, as for plain HTTP (OpenSSL's records were flushed first).
    fn drainPlain(c: *Conn, w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        errdefer c.failed = true;
        try c.out.flush();
        var parts: [16][]const u8 = undefined;
        parts[0] = w.buffered();
        const k = @min(data.len, parts.len - 1);
        @memcpy(parts[1..][0..k], data[0..k]);
        const n = try c.out.vtable.drain(c.out, parts[0 .. k + 1], if (k == data.len) splat else 1);
        return w.consume(n);
    }

    fn flush(w: *Io.Writer) Io.Writer.Error!void {
        const c: *Conn = @alignCast(@fieldParentPtr("writer", w));
        c.lock();
        defer c.unlock();
        return c.flushLocked(w);
    }

    fn flushLocked(c: *Conn, w: *Io.Writer) Io.Writer.Error!void {
        if (c.ktls_tx) {
            while (w.end > 0) _ = try c.drainPlain(w, &.{""}, 1);
            return;
        }
        try c.writeAll(w.buffered());
        w.end = 0;
    }

    // The BIO: OpenSSL's ciphertext through the socket's reader and
    // writer. A read returns what is there (at least a byte); a write is
    // sent at once, or with the records after it (`batching`).

    fn bioRead(b: *BIO, buf: [*]u8, len: c_int) callconv(.c) c_int {
        const c: *Conn = @ptrCast(@alignCast(BIO_get_data(b) orelse return -1));
        BIO_clear_flags(b, BIO_FLAGS_READ | BIO_FLAGS_WRITE | BIO_FLAGS_IO_SPECIAL | BIO_FLAGS_SHOULD_RETRY);
        if (len <= 0) return 0;
        if (c.shared != null) {
            // Only the reader takes ciphertext, and never waits for it
            // here (see `share`).
            if (c.reading and c.in.bufferedLen() > 0) return c.bioTake(buf, len);
            if (c.reading and c.eof) return 0;
            BIO_set_flags(b, BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY);
            return -1;
        }
        c.in.fill(1) catch |err| switch (err) {
            error.EndOfStream => {
                c.eof = true;
                return 0;
            },
            error.ReadFailed => return -1,
        };
        return c.bioTake(buf, len);
    }

    /// What `in` holds, at most `len` bytes of it.
    fn bioTake(c: *Conn, buf: [*]u8, len: c_int) c_int {
        const avail = c.in.buffered();
        const k = @min(avail.len, cast(usize, len));
        @memcpy(buf[0..k], avail[0..k]);
        c.in.toss(k);
        return cast(c_int, k);
    }

    fn bioWrite(b: *BIO, buf: [*]const u8, len: c_int) callconv(.c) c_int {
        const c: *Conn = @ptrCast(@alignCast(BIO_get_data(b) orelse return -1));
        BIO_clear_flags(b, BIO_FLAGS_READ | BIO_FLAGS_WRITE | BIO_FLAGS_IO_SPECIAL | BIO_FLAGS_SHOULD_RETRY);
        if (len <= 0) return 0;
        if (c.ctrl_type) |record_type| {
            c.sendRecord(record_type, buf[0..cast(usize, len)]) catch return -1;
            c.ctrl_type = null;
            return len;
        }
        // Several records in one send: that saves more than copying them
        // costs, while they are in the CPU's cache.
        if (c.batching) {
            c.out.writeAll(buf[0..cast(usize, len)]) catch return -1;
            return len;
        }
        // One: straight to the socket, past `out`'s buffer, as copying it
        // there first would be for nothing.
        c.out.flush() catch return -1;
        var rest: []const u8 = buf[0..cast(usize, len)];
        while (0 < rest.len) {
            const n = c.out.vtable.drain(c.out, &.{rest}, 1) catch return -1;
            rest = rest[n..];
        }
        return len;
    }

    fn bioDestroy(b: *BIO) callconv(.c) c_int {
        _ = b;
        _ = bios_live.fetchSub(1, .monotonic);
        return 1;
    }

    fn bioCtrl(b: *BIO, cmd: c_int, larg: c_long, parg: ?*anyopaque) callconv(.c) c_long {
        const c: *Conn = @ptrCast(@alignCast(BIO_get_data(b) orelse return 0));
        return switch (cmd) {
            BIO_CTRL_FLUSH => if (c.out.flush()) 1 else |_| 0,
            BIO_CTRL_EOF => @intFromBool(c.eof),
            // Sending only (larg 1): what was read ahead of the handshake's
            // end is in `in`'s buffer, beyond the kernel's reach.
            BIO_CTRL_SET_KTLS => @intFromBool(larg == 1 and c.startKtlsTx(parg)),
            BIO_CTRL_GET_KTLS_SEND => @intFromBool(c.ktls_tx),
            BIO_CTRL_GET_KTLS_RECV => 0,
            BIO_CTRL_SET_KTLS_TX_SEND_CTRL_MSG => blk: {
                c.ctrl_type = cast(u8, larg);
                break :blk 0;
            },
            BIO_CTRL_CLEAR_KTLS_TX_CTRL_MSG => blk: {
                c.ctrl_type = null;
                break :blk 0;
            },
            else => 0,
        };
    }

    /// Hands the sending keys to the kernel (linux/tls.h): OpenSSL's
    /// `struct tls_crypto_info_all`, the kernel's crypto info (at most 56
    /// bytes) then its length. False leaves OpenSSL encrypting.
    fn startKtlsTx(c: *Conn, parg: ?*anyopaque) bool {
        const sock = c.sock orelse return false;
        const info: [*]const u8 = @ptrCast(parg orelse return false);
        const len = std.mem.readInt(usize, info[56..64], .little);
        if (len < 4 or len > 56) return false;
        const tls_version = std.mem.readInt(u16, info[0..2], .little);
        if (tls_version != 0x0303 and tls_version != 0x0304) return false;
        c.out.flush() catch return false;
        const fd = sock.stream.socket.handle;
        // Once: new keys (a TLS 1.3 KeyUpdate) go to the same socket.
        if (!c.ktls_tx) std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, TCP_ULP, "tls") catch return false;
        std.posix.setsockopt(fd, SOL_TLS, TLS_TX, info[0..len]) catch return false;
        c.ktls_tx = true;
        return true;
    }

    /// A record that is not application data (a ticket, an alert),
    /// through the kernel's TLS: its type in a control message.
    fn sendRecord(c: *Conn, record_type: u8, bytes: []const u8) Io.Writer.Error!void {
        const sock = c.sock orelse return error.WriteFailed;
        try c.out.flush();
        // struct cmsghdr { size_t len; int level; int type; } then the byte.
        var cmsg: [24]u8 align(8) = @splat(0);
        std.mem.writeInt(usize, cmsg[0..8], 17, .little);
        std.mem.writeInt(i32, cmsg[8..12], SOL_TLS, .little);
        std.mem.writeInt(i32, cmsg[12..16], TLS_SET_RECORD_TYPE, .little);
        cmsg[16] = record_type;
        var rest = bytes;
        while (rest.len > 0) {
            sock.control = &cmsg;
            rest = rest[try c.out.vtable.drain(c.out, &.{rest}, 1)..];
        }
    }
};

const test_default_pem = @embedFile("testdata/tls/default.pem");
const test_default_key = @embedFile("testdata/tls/default.key");
const test_named_pem = @embedFile("testdata/tls/named.pem");
const test_named_key = @embedFile("testdata/tls/named.key");
const test_client_ca = @embedFile("testdata/tls/client-ca.pem");
/// Signed by `test_client_ca`: for ops.test and *.wild.test, with another
/// common name; and with a common name only, "Ops Laptop".
const test_client: Pair = .{ .cert_file = "src/testdata/tls/client.pem", .key_file = "src/testdata/tls/client.key" };
const test_client_cn_pem = @embedFile("testdata/tls/client-cn.pem");

/// The test certificates, written to a test directory; paths relative to
/// the working directory.
const TestCerts = struct {
    tmp: std.testing.TmpDir,
    buf: [4][128]u8 = undefined,
    default: Pair = undefined,
    named: Pair = undefined,

    fn make(t: *TestCerts) !void {
        const io = std.testing.io;
        t.tmp = std.testing.tmpDir(.{});
        const files = [_]struct { []const u8, []const u8 }{
            .{ "default.pem", test_default_pem }, .{ "default.key", test_default_key },
            .{ "named.pem", test_named_pem },     .{ "named.key", test_named_key },
        };
        var paths: [4][]const u8 = undefined;
        for (files, 0..) |f, i| {
            try t.tmp.dir.writeFile(io, .{ .sub_path = f[0], .data = f[1] });
            paths[i] = try std.fmt.bufPrint(&t.buf[i], ".zig-cache/tmp/{s}/{s}", .{ t.tmp.sub_path, f[0] });
        }
        t.default = .{ .cert_file = paths[0], .key_file = paths[1] };
        t.named = .{ .cert_file = paths[2], .key_file = paths[3] };
    }
};

test "certificates load; a key that does not match is refused" {
    try init();
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const c = try Certs.load(std.testing.allocator, t.default, &.{ t.named, t.named }, .{}, &diag);
    try std.testing.expectEqual(cast(usize, 1), c.named.len);
    c.deinit();
    try std.testing.expectError(error.InvalidCertificate, Certs.load(std.testing.allocator, .{ .cert_file = t.default.cert_file, .key_file = t.named.key_file }, &.{}, .{}, &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "key values mismatch") != null);
    try std.testing.expectError(error.InvalidCertificate, Certs.load(std.testing.allocator, .{ .cert_file = "/nonexistent.pem", .key_file = t.default.key_file }, &.{}, .{}, &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "/nonexistent.pem") != null);
}

fn testServe(io: Io, listener: *Io.net.Server, certs: *const Certs, ktls_used: *bool) !void {
    const s = try listener.accept(io);
    defer s.close(io);
    var raw_rbuf: [16 * 1024]u8 = undefined;
    var raw_wbuf: [16 * 1024]u8 = undefined;
    var raw_in = s.reader(io, &raw_rbuf);
    var raw_out = s.writer(io, &raw_wbuf);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var c: Conn = undefined;
    try c.init(certs, &raw_in.interface, &raw_out.interface, &rbuf, &wbuf);
    defer c.deinit();
    c.sock = &raw_out;
    try c.handshake();
    ktls_used.* = c.ktls_tx;
    const line = try c.reader.takeDelimiterInclusive('\n');
    try c.writer.print("you said {s}", .{line});
    // A long run of one byte, as a HEAD response's elided body is not,
    // but a splat is.
    try c.writer.splatByteAll('z', 10_000);
    // Larger than a record and the write buffer, from a slice.
    try c.writer.writeAll(&test_body);
    c.close();
}

const test_body: [300_000]u8 = blk: {
    @setEvalBranchQuota(400_000);
    var b: [300_000]u8 = undefined;
    for (&b, 0..) |*x, i| x.* = @truncate(i * 7 + i / 251);
    break :blk b;
};

test "a TLS connection carries data both ways" {
    try testCarries(false);
}

test "a TLS connection carries data both ways, the kernel encrypting" {
    try testCarries(true);
}

fn testCarries(ktls: bool) !void {
    try init();
    const io = std.testing.io;
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const certs = try Certs.load(std.testing.allocator, t.default, &.{t.named}, .{ .ktls = ktls }, &diag);
    defer certs.deinit();
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var ktls_used = false;
    var server = try io.concurrent(testServe, .{ io, &listener, certs, &ktls_used });
    defer _ = server.cancel(io) catch {};

    const s = try Io.net.IpAddress.connect(&listener.socket.address, io, .{ .mode = .stream });
    defer s.close(io);
    var raw_rbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var raw_wbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var raw_in = s.reader(io, &raw_rbuf);
    var raw_out = s.writer(io, &raw_wbuf);
    var rbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var wbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
    io.random(&entropy);
    var client = try std.crypto.tls.Client.init(&raw_in.interface, &raw_out.interface, .{
        .host = .no_verification,
        .ca = .no_verification,
        .read_buffer = &rbuf,
        .write_buffer = &wbuf,
        .entropy = &entropy,
        .realtime_now = Io.Clock.real.now(io),
    });
    try client.writer.writeAll("hello\n");
    try client.writer.flush();
    try raw_out.interface.flush();
    var got: Io.Writer.Allocating = .init(std.testing.allocator);
    defer got.deinit();
    _ = try client.reader.streamRemaining(&got.writer);
    try std.testing.expect(client.eof()); // close_notify came
    try std.testing.expectStringStartsWith(got.written(), "you said hello\n");
    try std.testing.expectEqual(cast(usize, "you said hello\n".len + 10_000 + test_body.len), got.written().len);
    try std.testing.expectEqualSlices(u8, &test_body, got.written()[got.written().len - test_body.len ..]);
    try server.await(io);
    // With the kernel's TLS module loaded, it took the sending over.
    const have_module = if (std.Io.Dir.cwd().access(io, "/sys/module/tls", .{})) true else |_| false;
    try std.testing.expectEqual(ktls and have_module, ktls_used);
    // The connection's BIO went with it.
    try std.testing.expectEqual(cast(usize, 0), bios_live.load(.monotonic));
}

fn testSharedRead(c: *Conn) ![]const u8 {
    return c.reader.takeDelimiterInclusive('\n');
}

fn testSharedServe(io: Io, listener: *Io.net.Server, certs: *const Certs, ktls_used: *bool) !void {
    const s = try listener.accept(io);
    defer s.close(io);
    var raw_rbuf: [17 * 1024 + 512]u8 = undefined;
    var raw_wbuf: [17 * 1024 + 512]u8 = undefined;
    var raw_in = s.reader(io, &raw_rbuf);
    var raw_out = s.writer(io, &raw_wbuf);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var c: Conn = undefined;
    try c.init(certs, &raw_in.interface, &raw_out.interface, &rbuf, &wbuf);
    defer c.deinit();
    c.sock = &raw_out;
    try c.handshake();
    ktls_used.* = c.ktls_tx;
    c.share(io);
    // The reader waits for a line the client sends only once it has had
    // all of what is written meanwhile: a reader that held the connection
    // while it waited would stop the writing, and neither would end.
    var reading = try io.concurrent(testSharedRead, .{&c});
    defer _ = reading.cancel(io) catch {};
    // Long enough for the reader to be waiting before the writes.
    try io.sleep(.fromMilliseconds(50), .awake);
    for (0..3) |_| {
        try c.writer.writeAll(&test_body);
        try c.writer.flush();
    }
    const line = try reading.await(io);
    try c.writer.print("you said {s}", .{line});
    c.close();
}

test "a shared TLS connection writes while its reader waits" {
    try testShared(false);
    try testShared(true);
}

fn testShared(ktls: bool) !void {
    try init();
    const io = std.testing.io;
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const certs = try Certs.load(std.testing.allocator, t.default, &.{}, .{ .ktls = ktls }, &diag);
    defer certs.deinit();
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var ktls_used = false;
    var server = try io.concurrent(testSharedServe, .{ io, &listener, certs, &ktls_used });
    defer _ = server.cancel(io) catch {};

    const s = try Io.net.IpAddress.connect(&listener.socket.address, io, .{ .mode = .stream });
    defer s.close(io);
    const T = std.crypto.tls.Client;
    var raw_rbuf: [T.min_buffer_len]u8 = undefined;
    var raw_wbuf: [T.min_buffer_len]u8 = undefined;
    var raw_in = s.reader(io, &raw_rbuf);
    var raw_out = s.writer(io, &raw_wbuf);
    var rbuf: [T.min_buffer_len]u8 = undefined;
    var wbuf: [T.min_buffer_len]u8 = undefined;
    var entropy: [T.Options.entropy_len]u8 = undefined;
    io.random(&entropy);
    var client = try T.init(&raw_in.interface, &raw_out.interface, .{
        .host = .no_verification,
        .ca = .no_verification,
        .read_buffer = &rbuf,
        .write_buffer = &wbuf,
        .entropy = &entropy,
        .realtime_now = Io.Clock.real.now(io),
    });
    var got: Io.Writer.Allocating = .init(std.testing.allocator);
    defer got.deinit();
    for (0..3) |_| {
        try client.reader.streamExact(&got.writer, test_body.len);
        try std.testing.expectEqualSlices(u8, &test_body, got.written()[got.written().len - test_body.len ..]);
    }
    // A line in two records, so the reader waits between them.
    try client.writer.writeAll("hel");
    try client.writer.flush();
    try raw_out.interface.flush();
    try io.sleep(.fromMilliseconds(20), .awake);
    try client.writer.writeAll("lo\n");
    try client.writer.flush();
    try raw_out.interface.flush();
    got.clearRetainingCapacity();
    _ = try client.reader.streamRemaining(&got.writer);
    try std.testing.expectEqualStrings("you said hello\n", got.written());
    try server.await(io);
    const have_module = if (std.Io.Dir.cwd().access(io, "/sys/module/tls", .{})) true else |_| false;
    try std.testing.expectEqual(ktls and have_module, ktls_used);
    try std.testing.expectEqual(cast(usize, 0), bios_live.load(.monotonic));
}

/// A socket's writer that counts its sends.
const CountedSends = struct {
    inner: *Io.Writer,
    sends: usize = 0,
    writer: Io.Writer,

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const s: *CountedSends = @alignCast(@fieldParentPtr("writer", w));
        std.debug.assert(data.len == 1 and splat == 1);
        s.sends += 1;
        return w.consume(try s.inner.vtable.drain(s.inner, &.{ w.buffered(), data[0] }, 1));
    }
};

/// Serves `test_body` with an `out` whose buffer is `out_len` long, and
/// returns how many sends it took.
fn testSends(io: Io, listener: *Io.net.Server, certs: *const Certs, out_len: usize) !usize {
    const s = try listener.accept(io);
    defer s.close(io);
    const obuf = try std.testing.allocator.alloc(u8, out_len);
    defer std.testing.allocator.free(obuf);
    var raw_rbuf: [17 * 1024]u8 = undefined;
    var raw_in = s.reader(io, &raw_rbuf);
    var raw_out = s.writer(io, &.{});
    var counted: CountedSends = .{ .inner = &raw_out.interface, .writer = .{ .buffer = obuf, .vtable = &.{ .drain = CountedSends.drain } } };
    var c: Conn = undefined;
    try c.init(certs, &raw_in.interface, &counted.writer, &.{}, &.{});
    defer c.deinit();
    try c.handshake();
    counted.sends = 0;
    try c.writer.writeAll(&test_body);
    const large = counted.sends;
    // A small one is not kept back.
    try c.writer.writeAll("end");
    try std.testing.expectEqual(large + 1, counted.sends);
    c.close();
    return large;
}

test "several records go out in one send, where the buffer holds them" {
    try init();
    const io = std.testing.io;
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const certs = try Certs.load(std.testing.allocator, t.default, &.{}, .{}, &diag);
    defer certs.deinit();
    var sends: [2]usize = undefined;
    for ([_]usize{ 17 * 1024, batch_len }, &sends) |out_len, *n| {
        const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        var listener = try addr.listen(io, .{});
        defer listener.deinit(io);
        var server = try io.concurrent(testSends, .{ io, &listener, certs, out_len });
        defer _ = server.cancel(io) catch 0;
        const s = try Io.net.IpAddress.connect(&listener.socket.address, io, .{ .mode = .stream });
        defer s.close(io);
        const T = std.crypto.tls.Client;
        var raw_rbuf: [T.min_buffer_len]u8 = undefined;
        var raw_wbuf: [T.min_buffer_len]u8 = undefined;
        var raw_in = s.reader(io, &raw_rbuf);
        var raw_out = s.writer(io, &raw_wbuf);
        var rbuf: [T.min_buffer_len]u8 = undefined;
        var wbuf: [T.min_buffer_len]u8 = undefined;
        var entropy: [T.Options.entropy_len]u8 = undefined;
        io.random(&entropy);
        var client = try T.init(&raw_in.interface, &raw_out.interface, .{
            .host = .no_verification,
            .ca = .no_verification,
            .read_buffer = &rbuf,
            .write_buffer = &wbuf,
            .entropy = &entropy,
            .realtime_now = Io.Clock.real.now(io),
        });
        var got: Io.Writer.Allocating = .init(std.testing.allocator);
        defer got.deinit();
        _ = try client.reader.streamRemaining(&got.writer);
        try std.testing.expectEqualSlices(u8, &(test_body ++ "end".*), got.written());
        n.* = try server.await(io);
    }
    // test_body is 19 records.
    try std.testing.expectEqual(19, sends[0]);
    try std.testing.expect(sends[1] <= 5);
}

fn testHandshakeOnly(io: Io, listener: *Io.net.Server, certs: *const Certs) !void {
    const s = try listener.accept(io);
    defer s.close(io);
    var raw_rbuf: [16 * 1024]u8 = undefined;
    var raw_wbuf: [16 * 1024]u8 = undefined;
    var raw_in = s.reader(io, &raw_rbuf);
    var raw_out = s.writer(io, &raw_wbuf);
    var c: Conn = undefined;
    try c.init(certs, &raw_in.interface, &raw_out.interface, &.{}, &.{});
    defer c.deinit();
    c.handshake() catch {};
}

/// Whether a client asking for `name`, trusting only the certificate
/// served (it is self-signed), finds it names `name`.
fn testServedFor(certs: *const Certs, name: []const u8) !bool {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server = try io.concurrent(testHandshakeOnly, .{ io, &listener, certs });
    defer server.await(io) catch {};
    const s = try Io.net.IpAddress.connect(&listener.socket.address, io, .{ .mode = .stream });
    defer s.close(io);
    const T = std.crypto.tls.Client;
    var raw_rbuf: [T.min_buffer_len]u8 = undefined;
    var raw_wbuf: [T.min_buffer_len]u8 = undefined;
    var raw_in = s.reader(io, &raw_rbuf);
    var raw_out = s.writer(io, &raw_wbuf);
    var rbuf: [T.min_buffer_len]u8 = undefined;
    var wbuf: [T.min_buffer_len]u8 = undefined;
    var entropy: [T.Options.entropy_len]u8 = undefined;
    io.random(&entropy);
    _ = T.init(&raw_in.interface, &raw_out.interface, .{
        .host = .{ .explicit = name },
        .ca = .self_signed,
        .read_buffer = &rbuf,
        .write_buffer = &wbuf,
        .entropy = &entropy,
        .realtime_now = Io.Clock.real.now(io),
    }) catch return false;
    return true;
}

test "the certificate for the name asked for, else the default" {
    try init();
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const certs = try Certs.load(std.testing.allocator, t.default, &.{t.named}, .{}, &diag);
    defer certs.deinit();
    try std.testing.expect(try testServedFor(certs, "named.test"));
    try std.testing.expect(try testServedFor(certs, "localhost"));
    // Another name gets the default, which does not name it.
    try std.testing.expect(!try testServedFor(certs, "other.test"));
    try std.testing.expectEqual(cast(usize, 0), bios_live.load(.monotonic));
}

test "ALPN: the first protocol of ours the client offers" {
    const both = "\x02h2\x08http/1.1";
    try std.testing.expectEqual(Protocol.http1_1, choose(&.{.http1_1}, both).?);
    try std.testing.expectEqual(Protocol.h2, choose(&.{ .h2, .http1_1 }, both).?);
    try std.testing.expectEqual(Protocol.http1_1, choose(&.{ .h2, .http1_1 }, "\x08http/1.1").?);
    try std.testing.expectEqual(@as(?Protocol, null), choose(&.{.http1_1}, "\x02h2"));
    // Malformed lists choose nothing: a name past the end, or empty.
    try std.testing.expectEqual(@as(?Protocol, null), choose(&.{.http1_1}, "\x09http/1.1"));
    try std.testing.expectEqual(@as(?Protocol, null), choose(&.{.http1_1}, "\x00\x08http/1.1"));
    // A prefix is not a match.
    try std.testing.expectEqual(@as(?Protocol, null), choose(&.{.http1_1}, "\x04http"));
}

const AlpnResult = struct { ok: bool = false, protocol: Protocol = .h2, fingerprints: fingerprint.Fingerprints = .{}, any: Identity.Answer = .no, ops: Identity.Answer = .no };

/// Refuses every ClientHello, or none; keeps the fingerprints it was asked
/// about.
const TestJudge = struct {
    refuse: bool,
    asked: u32 = 0,
    seen: fingerprint.Fingerprints = .{},

    fn refuses(context: *anyopaque, fps: *const fingerprint.Fingerprints) bool {
        const j: *TestJudge = @ptrCast(@alignCast(context));
        j.asked += 1;
        j.seen = fps.*;
        return j.refuse;
    }
};
/// The client's in `testAlpn`.
var test_shown: ?Pair = null;
/// The server's in `testAlpnServe`.
var test_judge: ?*TestJudge = null;

fn testAlpnServe(io: Io, listener: *Io.net.Server, certs: *const Certs, result: *AlpnResult) !void {
    const s = try listener.accept(io);
    defer s.close(io);
    var raw_rbuf: [16 * 1024]u8 = undefined;
    var raw_wbuf: [16 * 1024]u8 = undefined;
    var raw_in = s.reader(io, &raw_rbuf);
    var raw_out = s.writer(io, &raw_wbuf);
    var c: Conn = undefined;
    try c.init(certs, &raw_in.interface, &raw_out.interface, &.{}, &.{});
    defer c.deinit();
    if (test_judge) |j| c.judge = .{ .context = j, .refuses = TestJudge.refuses };
    c.handshake() catch return;
    result.* = .{
        .ok = true,
        .protocol = c.protocol(),
        .fingerprints = c.fingerprints,
        .any = c.identity.is(&.{"*"}, certs),
        .ops = c.identity.is(&.{ "other.test", "ops.test" }, certs),
    };
}

/// A handshake for `name`, trusting `ca_file`, offering `offer` (an ALPN list; null for no extension).
/// Whether it succeeded, the server's protocol, and what the client was
/// told (null: no ALPN in the answer).
fn testAlpn(certs: *const Certs, ca_file: []const u8, name: []const u8, offer: ?[]const u8) !struct { AlpnResult, ?[]const u8 } {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var result: AlpnResult = .{};
    var server = try io.concurrent(testAlpnServe, .{ io, &listener, certs, &result });
    const s = try Io.net.IpAddress.connect(&listener.socket.address, io, .{ .mode = .stream });
    var raw_rbuf: [16 * 1024]u8 = undefined;
    var raw_wbuf: [16 * 1024]u8 = undefined;
    var raw_in = s.reader(io, &raw_rbuf);
    var raw_out = s.writer(io, &raw_wbuf);
    var diag: Diagnostic = .{};
    var client = try Client.init(std.testing.allocator, .{ .ca_file = ca_file, .shown = test_shown }, &diag);
    defer client.deinit();
    var c: Conn = undefined;
    try c.initClient(&client, name, &.{}, &raw_in.interface, &raw_out.interface, &.{}, &.{});
    defer c.deinit();
    // OpenSSL's one inverted return: 0 is success.
    if (offer) |o| try std.testing.expectEqual(cast(c_int, 0), SSL_set_alpn_protos(c.ssl, o.ptr, cast(c_uint, o.len)));
    var why: []const u8 = "";
    const connected = if (c.connect(&why)) true else |_| false;
    var told: ?[]const u8 = null;
    if (connected) {
        var data: ?[*]const u8 = null;
        var len: c_uint = 0;
        SSL_get0_alpn_selected(c.ssl, &data, &len);
        if (data) |d| told = try std.testing.allocator.dupe(u8, d[0..len]);
    }
    s.close(io);
    try server.await(io);
    try std.testing.expectEqual(connected, result.ok);
    return .{ result, told };
}

test "fingerprints in the handshake: those asked for, of the hello as sent" {
    try init();
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const ca = t.default.cert_file;
    var last: [2]fingerprint.Fingerprints = undefined;
    for (&last) |*f| {
        const certs = try Certs.load(std.testing.allocator, t.default, &.{t.named}, .{ .fingerprints = .full }, &diag);
        defer certs.deinit();
        const r, const told = try testAlpn(certs, ca, "localhost", "\x08http/1.1");
        defer if (told) |x| std.testing.allocator.free(x);
        try std.testing.expect(r.ok);
        f.* = r.fingerprints;
    }
    // The same client: the same both times; a name and http/1.1.
    try std.testing.expectEqualStrings(last[0].text(.ja4).?, last[1].text(.ja4).?);
    try std.testing.expectEqualStrings(last[0].text(.ja3).?, last[1].text(.ja3).?);
    try std.testing.expectStringStartsWith(last[0].text(.ja4).?, "t13d");
    try std.testing.expectEqualStrings("h1", last[0].text(.ja4).?[8..10]);
    // None asked for: none.
    const plain = try Certs.load(std.testing.allocator, t.default, &.{t.named}, .{}, &diag);
    defer plain.deinit();
    const r, const told = try testAlpn(plain, ca, "localhost", "\x08http/1.1");
    defer if (told) |x| std.testing.allocator.free(x);
    try std.testing.expect(r.ok and r.fingerprints.ja3 == null and r.fingerprints.ja4 == null);
}

test "a ClientHello may be refused, by its fingerprints" {
    try init();
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const certs = try Certs.load(std.testing.allocator, t.default, &.{t.named}, .{ .fingerprints = .full }, &diag);
    defer certs.deinit();
    defer test_judge = null;
    // The default certificate, and a named one.
    for ([_][]const u8{ t.default.cert_file, t.named.cert_file }, [_][]const u8{ "localhost", "named.test" }) |ca, name| for ([_]bool{ true, false }) |refuse| {
        var j: TestJudge = .{ .refuse = refuse };
        test_judge = &j;
        const r, const told = try testAlpn(certs, ca, name, null);
        defer if (told) |x| std.testing.allocator.free(x);
        try std.testing.expectEqual(!refuse, r.ok);
        try std.testing.expectEqual(1, j.asked);
        try std.testing.expectStringStartsWith(j.seen.text(.ja4).?, "t13d");
        try std.testing.expect(j.seen.ja3 != null);
    };
}

test "a client's certificate: asked for, and one that is missing or bad is as none" {
    try init();
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const asking = try Certs.load(std.testing.allocator, t.default, &.{t.named}, .{ .client_ca = test_client_ca, .ask_client = true }, &diag);
    defer asking.deinit();
    const other_ca = try Certs.load(std.testing.allocator, t.default, &.{t.named}, .{ .client_ca = test_named_pem, .ask_client = true }, &diag);
    defer other_ca.deinit();
    const silent = try Certs.load(std.testing.allocator, t.default, &.{t.named}, .{ .client_ca = test_client_ca }, &diag);
    defer silent.deinit();
    defer test_shown = null;
    const Case = struct { certs: *const Certs, shown: ?Pair, want: Identity.Answer };
    for ([_]Case{
        .{ .certs = asking, .shown = test_client, .want = .yes },
        .{ .certs = asking, .shown = null, .want = .no },
        // Of no CA's, or of another's.
        .{ .certs = asking, .shown = t.default, .want = .no },
        .{ .certs = other_ca, .shown = test_client, .want = .no },
        .{ .certs = silent, .shown = test_client, .want = .no },
    }) |c| {
        test_shown = c.shown;
        // By the default certificate, and by a named one.
        for ([_][]const u8{ t.default.cert_file, t.named.cert_file }, [_][]const u8{ "localhost", "named.test" }) |ca, name| {
            const r, const told = try testAlpn(c.certs, ca, name, null);
            defer if (told) |x| std.testing.allocator.free(x);
            // The connection is made all the same.
            try std.testing.expect(r.ok);
            try std.testing.expectEqual(c.want, r.any);
            try std.testing.expectEqual(c.want, r.ops);
        }
    }
    // One that is itself in the file is trusted as it is.
    test_shown = t.named;
    const r, const told = try testAlpn(other_ca, t.default.cert_file, "localhost", null);
    defer if (told) |x| std.testing.allocator.free(x);
    try std.testing.expectEqual(Identity.Answer.yes, r.any);
    // A broken certificate after a good one.
    try std.testing.expectError(error.InvalidCertificate, Certs.load(std.testing.allocator, t.default, &.{}, .{ .client_ca = test_client_ca ++ "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" }, &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "is not valid") != null);
}

fn testCert(pem: []const u8) *X509 {
    const bio = BIO_new_mem_buf(pem.ptr, cast(c_int, pem.len)).?;
    defer _ = BIO_free(bio);
    return PEM_read_bio_X509(bio, null, null, null).?;
}

test "a client is who its certificate names, whole; a changed CA file needs a new connection" {
    try init();
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const certs = try Certs.load(std.testing.allocator, t.default, &.{}, .{ .client_ca = test_client_ca, .ask_client = true }, &diag);
    defer certs.deinit();
    const san = testCert(@embedFile("testdata/tls/client.pem"));
    defer X509_free(san);
    const cn = testCert(test_client_cn_pem);
    defer X509_free(cn);
    const expired = testCert(@embedFile("testdata/tls/client-expired.pem"));
    defer X509_free(expired);
    const Case = struct { x: *X509, name: []const u8, want: Identity.Answer };
    for ([_]Case{
        // It ran out while the connection was open.
        .{ .x = expired, .name = "ops.test", .want = .no },
        .{ .x = san, .name = "ops.test", .want = .yes },
        .{ .x = san, .name = "OPS.test", .want = .yes },
        .{ .x = san, .name = "*", .want = .yes },
        .{ .x = san, .name = "ops.tes", .want = .no },
        .{ .x = san, .name = "a.ops.test", .want = .no },
        // Not by its wildcard, nor by the common name it has other names
        // beside (RFC 6125 §6.4.4).
        .{ .x = san, .name = "a.wild.test", .want = .no },
        .{ .x = san, .name = "ignored.test", .want = .no },
        .{ .x = cn, .name = "Ops Laptop", .want = .yes },
        .{ .x = cn, .name = "Ops", .want = .no },
    }) |c| {
        const id: Identity = .{ .ca = certs.client_ca, .cert = c.x };
        try std.testing.expectEqual(c.want, id.is(&.{c.name}, certs));
        // Made when others were trusted, or no one was asked.
        const before: Identity = .{ .ca = @splat(0), .cert = c.x };
        try std.testing.expectEqual(Identity.Answer.other_ca, before.is(&.{c.name}, certs));
        try std.testing.expectEqual(Identity.Answer.other_ca, (Identity{}).is(&.{c.name}, certs));
        try std.testing.expectEqual(Identity.Answer.no, id.is(&.{c.name}, null));
    }
}

test "a certificate's fields and its name in the log" {
    try init();
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const certs = try Certs.load(std.testing.allocator, t.default, &.{}, .{ .client_ca = test_client_ca, .ask_client = true }, &diag);
    defer certs.deinit();
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const names = @embedFile("testdata/tls/client-names.pem");
    const mail = @embedFile("testdata/tls/client-mail.pem");
    const Case = struct { pem: []const u8, field: CertField, want: ?[]const u8 };
    // As `openssl x509 -nameopt oneline` has them.
    for ([_]Case{
        .{ .pem = names, .field = .subject, .want = "O = \"Test, Inc\", CN = M\\C3\\BCller" },
        .{ .pem = names, .field = .issuer, .want = "O = \"Test, Inc\", CN = M\\C3\\BCller" },
        .{ .pem = names, .field = .serial, .want = "5DDB772600A1734AD3E116137228509CE9610C36" },
        .{ .pem = names, .field = .not_before, .want = "Dec 30 04:15:35 2026 GMT" },
        .{ .pem = names, .field = .not_after, .want = "Dec  6 04:15:35 2126 GMT" },
        .{ .pem = names, .field = .version, .want = "2" },
        // Without "b;c.test", which would pass for two, and "d e.test".
        .{ .pem = names, .field = .san_dns, .want = "a.test;f.test" },
        .{ .pem = names, .field = .san_ip, .want = "10.1.2.3;2001:db8::1" },
        .{ .pem = names, .field = .san_email, .want = "ops@a.test" },
        .{ .pem = names, .field = .san_uri, .want = "spiffe://a.test/ops" },
        .{ .pem = mail, .field = .san_dns, .want = null },
        .{ .pem = mail, .field = .san_uri, .want = null },
        .{ .pem = test_client_cn_pem, .field = .san_dns, .want = null },
        .{ .pem = test_client_cn_pem, .field = .issuer, .want = "CN = burrow test client CA" },
    }) |c| {
        var id: Identity = .{ .ca = certs.client_ca };
        id.take(testCert(c.pem));
        defer X509_free(id.cert.?);
        const got = try id.field(certs, arena, c.field);
        if (c.want) |w| try std.testing.expectEqualStrings(w, got.?) else try std.testing.expectEqual(null, got);
    }
    // The PEM reads back as the certificate, once its spaces are newlines
    // again; the signature is hex, in upper case.
    {
        var id: Identity = .{ .ca = certs.client_ca };
        id.take(testCert(names));
        defer X509_free(id.cert.?);
        const pem = (try id.field(certs, arena, .pem)).?;
        const label = "-----BEGIN CERTIFICATE----- ";
        try std.testing.expectStringStartsWith(pem, label);
        try std.testing.expect(std.mem.indexOfScalar(u8, pem, '\n') == null);
        const lines = try arena.dupe(u8, pem);
        std.mem.replaceScalar(u8, lines[label.len - 1 .. std.mem.indexOf(u8, pem, "-----END").?], ' ', '\n');
        std.mem.replaceScalar(u8, lines[lines.len - 1 ..], ' ', '\n');
        try std.testing.expectEqualStrings(names, lines);
        const sig = (try id.field(certs, arena, .signature)).?;
        try std.testing.expectStringStartsWith(sig, "30");
        for (sig) |c| try std.testing.expect(std.ascii.isDigit(c) or ('A' <= c and c <= 'F'));
    }
    for ([_]struct { []const u8, []const u8 }{
        .{ names, "a.test;f.test" },
        .{ @embedFile("testdata/tls/client.pem"), "ops.test;*.wild.test" },
        .{ test_client_cn_pem, "Ops Laptop" },
        .{ mail, "O = Mail only" },
        .{ @embedFile("testdata/tls/client-odd.pem"), "CN = Not Its Name" },
    }) |c| {
        var id: Identity = .{ .ca = certs.client_ca };
        id.take(testCert(c[0]));
        defer X509_free(id.cert.?);
        try std.testing.expectEqualStrings(c[1], id.logged(certs).?);
        // The same judgement as `is`: not of another CA file's, nor where
        // no one is asked.
        const before: Identity = .{ .ca = @splat(0), .cert = id.cert };
        for ([_]?[]const u8{
            before.logged(certs),                     id.logged(null),                     (Identity{ .ca = certs.client_ca }).logged(certs),
            try before.field(certs, arena, .subject), try id.field(null, arena, .subject), try (Identity{}).field(certs, arena, .subject),
        }) |none| try std.testing.expectEqual(null, none);
    }
    // Nor one that ran out.
    var late: Identity = .{ .ca = certs.client_ca };
    late.take(testCert(@embedFile("testdata/tls/client-expired.pem")));
    defer X509_free(late.cert.?);
    try std.testing.expectEqual(null, late.logged(certs));
    try std.testing.expectEqual(null, try late.field(certs, arena, .san_dns));
}

test "ALPN in the handshake: HTTP/1.1 chosen, or none offered, or refused" {
    try init();
    var t: TestCerts = .{ .tmp = undefined };
    try t.make();
    defer t.tmp.cleanup();
    var diag: Diagnostic = .{};
    const certs = try Certs.load(std.testing.allocator, t.default, &.{t.named}, .{}, &diag);
    defer certs.deinit();
    const ca = t.default.cert_file;
    // h2 offered first: burrow serves only HTTP/1.1, and says so.
    {
        const r, const told = try testAlpn(certs, ca, "localhost", "\x02h2\x08http/1.1");
        defer if (told) |x| std.testing.allocator.free(x);
        try std.testing.expect(r.ok);
        try std.testing.expectEqual(Protocol.http1_1, r.protocol);
        try std.testing.expectEqualStrings("http/1.1", told.?);
    }
    // No ALPN: HTTP/1.1, and no ALPN in the answer.
    {
        const r, const told = try testAlpn(certs, ca, "localhost", null);
        try std.testing.expect(r.ok);
        try std.testing.expectEqual(Protocol.http1_1, r.protocol);
        try std.testing.expectEqual(@as(?[]const u8, null), told);
    }
    // Nothing burrow serves: refused (RFC 7301 §3.2).
    {
        const r, const told = try testAlpn(certs, ca, "localhost", "\x02h2\x06spdy/3");
        try std.testing.expect(!r.ok);
        try std.testing.expectEqual(@as(?[]const u8, null), told);
    }
    // After the servername callback switched to the named certificate
    // (trusted alone here, so the handshake shows it was served).
    {
        const r, const told = try testAlpn(certs, t.named.cert_file, "named.test", "\x08http/1.1");
        defer if (told) |x| std.testing.allocator.free(x);
        try std.testing.expect(r.ok);
        try std.testing.expectEqualStrings("http/1.1", told.?);
    }
    // With HTTP/2 served: chosen over HTTP/1.1 whatever the client's order,
    // on the named certificate too; HTTP/1.1 still for those not offering it.
    const certs2 = try Certs.load(std.testing.allocator, t.default, &.{t.named}, .{ .h2 = true }, &diag);
    defer certs2.deinit();
    for ([_]struct { []const u8, []const u8, []const u8, Protocol }{
        .{ ca, "localhost", "\x08http/1.1\x02h2", .h2 },
        .{ t.named.cert_file, "named.test", "\x02h2\x08http/1.1", .h2 },
        .{ ca, "localhost", "\x08http/1.1", .http1_1 },
    }) |case| {
        const r, const told = try testAlpn(certs2, case[0], case[1], case[2]);
        defer if (told) |x| std.testing.allocator.free(x);
        try std.testing.expect(r.ok);
        try std.testing.expectEqual(case[3], r.protocol);
        try std.testing.expectEqualStrings(case[3].id(), told.?);
    }
    try std.testing.expectEqual(cast(usize, 0), bios_live.load(.monotonic));
}
