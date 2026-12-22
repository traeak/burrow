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

//! Whether a file is readable, as header_rewrite's ACCESS condition tests
//! it, for burrow.fileReadable. Each file the rules name has one check, shared
//! by every transaction on every thread. The check looks at the disk when
//! the rules load and then at most once a second, so a busy server doesn't
//! call access() on every request; in between it gives the last answer.

const std = @import("std");
const cast = @import("cast").cast;

/// How long an answer stands before the next look at the disk, in seconds.
pub const interval_s: i64 = 1;

pub const FileCheck = struct {
    /// The file's path, resolved against the rules file's directory.
    path: [:0]const u8,
    /// When the answer is next due a look at the disk, in seconds of
    /// monotonicSeconds().
    next_s: std.atomic.Value(i64),
    /// The answer of the last look.
    readable: std.atomic.Value(bool),
    /// Looks at the disk; tests give one that doesn't.
    probe: *const fn (path: [*:0]const u8) bool = canRead,

    /// A check whose first answer is taken now, at now_s.
    pub fn init(path: [:0]const u8, now_s: i64, probe: *const fn (path: [*:0]const u8) bool) FileCheck {
        return .{ .path = path, .next_s = .init(now_s + interval_s), .readable = .init(probe(path.ptr)), .probe = probe };
    }

    /// Whether the file was readable at the last look, looking again first
    /// when the last answer is due. Two threads that find it due at once
    /// may both look, as header_rewrite's may; either answer is current.
    pub fn isReadable(self: *FileCheck, now_s: i64) bool {
        if (self.next_s.load(.monotonic) <= now_s) {
            self.next_s.store(now_s + interval_s, .monotonic);
            self.readable.store(self.probe(self.path.ptr), .monotonic);
        }
        return self.readable.load(.monotonic);
    }
};

/// Whether this process can read path now: access(path, R_OK), as
/// header_rewrite's ACCESS calls it. A missing file is not readable.
pub fn canRead(path: [*:0]const u8) bool {
    return std.c.access(path, std.c.R_OK) == 0;
}

/// Seconds on the monotonic clock, which the wall clock's changes don't
/// move; 0 if it can't be read.
pub fn monotonicSeconds() i64 {
    var ts: std.c.timespec = undefined;
    if (std.c.clock_gettime(.MONOTONIC, &ts) != 0) {
        return 0;
    }
    return @intCast(ts.sec);
}

const testing = std.testing;

/// A probe the tests set, counting its looks.
const FakeDisk = struct {
    var readable: bool = false;
    var looks: usize = 0;

    fn probe(_: [*:0]const u8) bool {
        looks += 1;
        return readable;
    }
};

test "a check looks at the disk when made, then once each interval" {
    FakeDisk.readable = true;
    FakeDisk.looks = 0;
    var check: FileCheck = .init("/healthy", 100, FakeDisk.probe);
    try testing.expectEqual(cast(usize, 1), FakeDisk.looks);

    // The file goes away, but the last answer stands until it is due.
    FakeDisk.readable = false;
    try testing.expect(check.isReadable(100));
    try testing.expect(check.isReadable(100));
    try testing.expectEqual(cast(usize, 1), FakeDisk.looks);

    // Due a second later: one look, whose answer then stands.
    try testing.expect(!check.isReadable(100 + interval_s));
    try testing.expect(!check.isReadable(100 + interval_s));
    try testing.expectEqual(cast(usize, 2), FakeDisk.looks);

    // After a quiet spell, the first test looks again.
    FakeDisk.readable = true;
    try testing.expect(check.isReadable(500));
    try testing.expectEqual(cast(usize, 3), FakeDisk.looks);
}

test "canRead: a directory this process can read, and a missing file" {
    try testing.expect(canRead("/"));
    try testing.expect(!canRead("/nonexistent/zig_dsl/file_check"));
}
