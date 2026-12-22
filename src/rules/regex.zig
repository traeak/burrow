//  Licensed to the Apache Software Foundation (ASF) under one
//  or more contributor license agreements.  See the NOTICE file
//  distributed with this work for additional information
//  regarding copyright ownership.  The ASF licenses this file
//  to you under the Apache License, Version 2.0 (the
//  "License"); you may not use this file except in compliance
//  with the License.  You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
//  Unless required by applicable law or agreed to in writing, software
//  distributed under the License is distributed on an "AS IS" BASIS,
//  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//  See the License for the specific language governing permissions and
//  limitations under the License.

//! Regular expressions for rules, through PCRE2, the library the rest of
//! Traffic Server matches with. The loader compiles each pattern once; the
//! interpreter matches with per-thread match data, so a match allocates
//! nothing after a thread's first.
//!
//! The subject is usually client-controlled, so a match must not run long.
//! The backtracking limit alone doesn't ensure that: it doesn't count the
//! retries inside a single-character repeat, so each counted step can cost
//! up to the subject's length. Two adjacent repeats such as (\w+)(\w+)/
//! are quadratic in it; with three, such as ^(\w*?)(\w+)(\w+)$, the limit
//! is what stops the match. The worst case is therefore about match_limit
//! times the subject cap, which JIT, required of every pattern, runs in
//! about 5 ms on 4 KiB. A match that reaches a limit fails the operation, as
//! on_error says, rather than reading as "no match", which would skip rules.

const std = @import("std");
const cast = @import("cast").cast;

/// At most this many capture groups in a pattern, as header_rewrite's
/// LAST-CAPTURE allows.
pub const max_groups = 9;

/// The longest subject a pattern is matched against. A longer one fails the
/// match; see the file comment.
pub const max_subject_len = 4096;

/// Bounds on one match. match_limit counts backtracking steps; a pattern
/// such as (a+)+$ on a long run of "a" reaches it within a millisecond
/// instead of running for seconds. It is low because each step can cost a
/// scan of the subject (see the file comment); ordinary patterns, even on a
/// 4 KiB subject, need far fewer steps. The depth and heap limits apply only to
/// PCRE2's interpreter, which compile's JIT requirement keeps out of use.
const match_limit = 10_000;
const depth_limit = 10_000;
const heap_limit_kib = 1024;

/// The JIT stack's starting and largest size. PCRE2's default of 32 KiB
/// fails patterns such as ^(/[^/]+)+$ on paths of a few hundred segments.
const jit_stack_start = 32 * 1024;
const jit_stack_max = 1024 * 1024;

// The PCRE2 API, 8-bit code units. Declared here rather than translated from
// pcre2.h so the loader, and the tests need only the library;
// the test "PCRE2 constants match the library" checks the constants.
const Code = opaque {};
const MatchData = opaque {};
const MatchContext = opaque {};
const JitStack = opaque {};
extern fn pcre2_compile_8(pattern: [*]const u8, len: usize, options: u32, errorcode: *c_int, erroroffset: *usize, ccontext: ?*anyopaque) ?*Code;
extern fn pcre2_code_free_8(code: ?*Code) void;
extern fn pcre2_pattern_info_8(code: *const Code, what: u32, where: *anyopaque) c_int;
extern fn pcre2_get_error_message_8(errorcode: c_int, buffer: [*]u8, len: usize) c_int;
extern fn pcre2_jit_compile_8(code: *Code, options: u32) c_int;
extern fn pcre2_match_data_create_8(pairs: u32, gcontext: ?*anyopaque) ?*MatchData;
extern fn pcre2_match_8(code: *const Code, subject: [*]const u8, len: usize, start: usize, options: u32, md: *MatchData, mcontext: ?*MatchContext) c_int;
extern fn pcre2_get_ovector_pointer_8(md: *MatchData) [*]usize;
extern fn pcre2_match_context_create_8(gcontext: ?*anyopaque) ?*MatchContext;
extern fn pcre2_match_context_free_8(mcontext: ?*MatchContext) void;
extern fn pcre2_set_match_limit_8(mcontext: *MatchContext, limit: u32) c_int;
extern fn pcre2_set_depth_limit_8(mcontext: *MatchContext, limit: u32) c_int;
extern fn pcre2_set_heap_limit_8(mcontext: *MatchContext, limit: u32) c_int;
extern fn pcre2_match_data_free_8(md: ?*MatchData) void;
extern fn pcre2_jit_stack_create_8(start: usize, max: usize, gcontext: ?*anyopaque) ?*JitStack;
extern fn pcre2_jit_stack_assign_8(mcontext: *MatchContext, callback: ?*const anyopaque, data: ?*anyopaque) void;
extern fn pcre2_jit_stack_free_8(stack: ?*JitStack) void;

const PCRE2_CASELESS: u32 = 0x00000008;
const PCRE2_NEVER_UCP: u32 = 0x00000800;
const PCRE2_NEVER_UTF: u32 = 0x00001000;
const PCRE2_NEVER_BACKSLASH_C: u32 = 0x00100000;
const PCRE2_JIT_COMPLETE: u32 = 0x00000001;
const PCRE2_INFO_CAPTURECOUNT: u32 = 4;
const PCRE2_INFO_JITSIZE: u32 = 10;
const PCRE2_ERROR_NOMATCH: c_int = -1;
const PCRE2_UNSET: usize = std.math.maxInt(usize);

/// A compiled pattern. Matching only reads it, so threads share it.
pub const Regex = struct {
    code: *Code,
    /// Capture groups in the pattern, not counting group 0.
    groups: u8,

    pub fn deinit(self: Regex) void {
        pcre2_code_free_8(self.code);
    }
};

pub const CompileError = struct {
    /// Byte offset in the pattern where PCRE2 stopped.
    offset: usize,
    message: [120]u8 = undefined,
    len: usize = 0,

    pub fn text(self: *const CompileError) []const u8 {
        return self.message[0..self.len];
    }
};

/// Compiles pattern. On failure, err says where and why.
pub fn compile(pattern: []const u8, nocase: bool, err: *CompileError) error{ InvalidPattern, TooManyGroups, NoJit }!Regex {
    var code_num: c_int = 0;
    var offset: usize = 0;
    // \C matches a single code unit and can split a character; nothing in a
    // rule needs it. A pattern can't switch to UTF mode with (*UTF): client
    // text that is not UTF-8 would then fail every match.
    const options = PCRE2_NEVER_BACKSLASH_C | PCRE2_NEVER_UTF | PCRE2_NEVER_UCP | (if (nocase) PCRE2_CASELESS else 0);
    const code = pcre2_compile_8(pattern.ptr, pattern.len, options, &code_num, &offset, null) orelse {
        err.offset = offset;
        const n = pcre2_get_error_message_8(code_num, &err.message, err.message.len);
        err.len = if (0 < n) @intCast(n) else 0;
        return error.InvalidPattern;
    };
    var groups: u32 = 0;
    _ = pcre2_pattern_info_8(code, PCRE2_INFO_CAPTURECOUNT, &groups);
    if (max_groups < groups) {
        pcre2_code_free_8(code);
        return error.TooManyGroups;
    }
    // Without JIT, the quadratic case runs for seconds on a 4 KiB subject.
    // JIT compiling fails when PCRE2 was built without it, and (*NO_JIT) in
    // the pattern skips it, leaving the JIT size 0.
    var jit_size: usize = 0;
    if (pcre2_jit_compile_8(code, PCRE2_JIT_COMPLETE) != 0 or
        pcre2_pattern_info_8(code, PCRE2_INFO_JITSIZE, &jit_size) != 0 or jit_size == 0)
    {
        pcre2_code_free_8(code);
        return error.NoJit;
    }
    return .{ .code = code, .groups = @intCast(groups) };
}

/// What one thread matches with: the match context, which holds the limits
/// and the JIT stack, and the match data, which holds the offsets of the
/// thread's last match. Being per thread, none of it needs a lock.
const ThreadState = struct {
    context: *MatchContext,
    jit_stack: *JitStack,
    data: *MatchData,
    /// The next thread's state in the list releaseAll frees.
    next: ?*ThreadState = null,

    fn create() ?*ThreadState {
        const self = std.heap.c_allocator.create(ThreadState) catch return null;
        const mc = pcre2_match_context_create_8(null);
        const stack = pcre2_jit_stack_create_8(jit_stack_start, jit_stack_max, null);
        const md = pcre2_match_data_create_8(max_groups + 1, null);
        if (mc == null or stack == null or md == null) {
            pcre2_match_context_free_8(mc);
            pcre2_jit_stack_free_8(stack);
            pcre2_match_data_free_8(md);
            std.heap.c_allocator.destroy(self);
            return null;
        }
        _ = pcre2_set_match_limit_8(mc.?, match_limit);
        _ = pcre2_set_depth_limit_8(mc.?, depth_limit);
        _ = pcre2_set_heap_limit_8(mc.?, heap_limit_kib);
        pcre2_jit_stack_assign_8(mc.?, null, stack);
        self.* = .{ .context = mc.?, .jit_stack = stack.?, .data = md.? };
        return self;
    }

    fn destroy(self: *ThreadState) void {
        pcre2_match_context_free_8(self.context);
        pcre2_jit_stack_free_8(self.jit_stack);
        pcre2_match_data_free_8(self.data);
        std.heap.c_allocator.destroy(self);
    }
};

/// Every thread's state, so releaseAll can free state it can't reach
/// through other threads' thread-locals.
var all_states: ?*ThreadState = null;
/// Bumped by releaseAll; a thread whose state is from an earlier generation
/// makes a new one, since its old one was freed.
var generation: u32 = 0;

threadlocal var thread_state: ?*ThreadState = null;
threadlocal var thread_generation: u32 = 0;

fn threadState() ?*ThreadState {
    if (thread_state) |state| {
        if (thread_generation == @atomicLoad(u32, &generation, .acquire)) {
            return state;
        }
    }
    const state = ThreadState.create() orelse return null;
    var head = @atomicLoad(?*ThreadState, &all_states, .acquire);
    while (true) {
        state.next = head;
        head = @cmpxchgWeak(?*ThreadState, &all_states, head, state, .acq_rel, .acquire) orelse break;
    }
    thread_state = state;
    thread_generation = @atomicLoad(u32, &generation, .acquire);
    return state;
}

/// Frees every thread's matching state. Core calls TSRemapDone, and with it
/// this, when the last rules using this copy of the plugin are gone, so no
/// thread is matching; without it, each copy unloaded after a reload would
/// leave its state on every thread. A thread that matches again afterwards
/// makes new state.
pub fn releaseAll() void {
    var state = @atomicRmw(?*ThreadState, &all_states, .Xchg, null, .acq_rel);
    _ = @atomicRmw(u32, &generation, .Add, 1, .release);
    while (state) |s| {
        state = s.next;
        s.destroy();
    }
}

pub const MatchError = error{MatchFailed};

/// Offsets of each group in the subject of a successful match; a group that
/// did not take part is null.
pub const Groups = struct {
    ovector: [*]const usize,
    count: u8,

    pub fn get(self: Groups, subject: []const u8, group: u8) ?[]const u8 {
        if (self.count < group) {
            return null;
        }
        const start = self.ovector[2 * group];
        const end = self.ovector[2 * group + 1];
        if (start == PCRE2_UNSET or end < start or subject.len < end) {
            return null;
        }
        return subject[start..end];
    }
};

/// Matches subject against re. Returns the groups on a match and null when
/// it does not match. The groups are valid until the next match on this
/// thread. error.MatchFailed covers every other outcome, such as a subject
/// longer than max_subject_len or reaching a limit.
pub fn match(re: Regex, subject: []const u8) MatchError!?Groups {
    if (max_subject_len < subject.len) {
        return error.MatchFailed;
    }
    const state = threadState() orelse return error.MatchFailed;
    const mc = state.context;
    const md = state.data;
    // An empty slice may have an undefined pointer; PCRE2 needs a valid one.
    const ptr: [*]const u8 = if (subject.len == 0) "" else subject.ptr;
    const rc = pcre2_match_8(re.code, ptr, subject.len, 0, 0, md, mc);
    if (rc == PCRE2_ERROR_NOMATCH) {
        return null;
    }
    if (rc <= 0) {
        // 0 means the ovector was too small, which max_groups rules out.
        return error.MatchFailed;
    }
    return .{ .ovector = pcre2_get_ovector_pointer_8(md), .count = re.groups };
}

const testing = std.testing;

test "PCRE2 constants match the library" {
    var err: CompileError = .{ .offset = 0 };
    // CASELESS
    const nocase = try compile("abc", true, &err);
    defer nocase.deinit();
    try testing.expect(try match(nocase, "xABCx") != null);
    // NEVER_BACKSLASH_C
    try testing.expectError(error.InvalidPattern, compile("a\\Cb", false, &err));
    // CAPTURECOUNT, ERROR_NOMATCH and UNSET
    const re = try compile("^(a)(x)?(b)", false, &err);
    defer re.deinit();
    try testing.expectEqual(cast(u8, 3), re.groups);
    try testing.expectEqual(@as(?Groups, null), try match(re, "zab"));
    const g = (try match(re, "abc")).?;
    try testing.expectEqualStrings("ab", g.get("abc", 0).?);
    try testing.expectEqualStrings("a", g.get("abc", 1).?);
    try testing.expectEqual(@as(?[]const u8, null), g.get("abc", 2));
    try testing.expectEqualStrings("b", g.get("abc", 3).?);
}

test "compile reports errors and the group limit" {
    var err: CompileError = .{ .offset = 0 };
    try testing.expectError(error.InvalidPattern, compile("a(b", false, &err));
    try testing.expectEqual(cast(usize, 3), err.offset);
    try testing.expect(std.mem.indexOf(u8, err.text(), "parenthesis") != null);
    try testing.expectError(error.TooManyGroups, compile("(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)", false, &err));
    const nine = try compile("(a)(b)(c)(d)(e)(f)(g)(h)(i)", false, &err);
    nine.deinit();
}

test "a pattern that backtracks without end fails instead of not matching" {
    var err: CompileError = .{ .offset = 0 };
    const re = try compile("^(a+)+$", false, &err);
    defer re.deinit();
    var subject: [41]u8 = @splat('a');
    subject[40] = 'b';
    try testing.expectError(error.MatchFailed, match(re, &subject));
    try testing.expect(try match(re, "aaa") != null);
    try testing.expect(try match(re, "") == null);
}

test "three adjacent repeats reach the limit, and ordinary patterns on a full subject don't" {
    var err: CompileError = .{ .offset = 0 };
    const slow = try compile("^(\\w*?)(\\w+)(\\w+)$", false, &err);
    defer slow.deinit();
    var subject: [max_subject_len]u8 = @splat('a');
    subject[max_subject_len - 1] = '!';
    try testing.expectError(error.MatchFailed, match(slow, &subject));

    const quadratic = try compile("^(\\w+)(\\w+)$", false, &err);
    defer quadratic.deinit();
    try testing.expect(try match(quadratic, &subject) == null);

    const path = try compile("^(.*)/(.*)/(.*)$", false, &err);
    defer path.deinit();
    var slashes: [max_subject_len]u8 = @splat('/');
    try testing.expect(try match(path, &slashes) != null);
}

test "subjects past the cap fail, and patterns need JIT and stay out of UTF mode" {
    var err: CompileError = .{ .offset = 0 };
    const re = try compile("^a+$", false, &err);
    defer re.deinit();
    var subject: [max_subject_len + 1]u8 = @splat('a');
    try testing.expect(try match(re, subject[0..max_subject_len]) != null);
    try testing.expectError(error.MatchFailed, match(re, &subject));
    try testing.expectError(error.NoJit, compile("(*NO_JIT)abc", false, &err));
    try testing.expectError(error.InvalidPattern, compile("(*UTF)abc", false, &err));
    try testing.expectError(error.InvalidPattern, compile("(*UCP)\\w", false, &err));
}

test "deep but ordinary patterns fit in the JIT stack" {
    var err: CompileError = .{ .offset = 0 };
    const re = try compile("^(/[^/]+)+$", false, &err);
    defer re.deinit();
    var path: [2000]u8 = undefined;
    for (0..path.len / 2) |i| {
        path[2 * i] = '/';
        path[2 * i + 1] = 'x';
    }
    const g = (try match(re, &path)).?;
    try testing.expectEqualStrings("/x", g.get(&path, 1).?);
}

test "a thread matches again after releaseAll frees its state" {
    var err: CompileError = .{ .offset = 0 };
    const re = try compile("b(c)", false, &err);
    defer re.deinit();
    try testing.expect(try match(re, "abc") != null);
    releaseAll();
    const g = (try match(re, "abcd")).?;
    try testing.expectEqualStrings("c", g.get("abcd", 1).?);
    releaseAll();
}
