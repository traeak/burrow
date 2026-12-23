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

//! Root of the unit tests. engine.zig and ts_host.zig call into the C++
//! glue, which only exists inside traffic_server, so they are covered by the
//! Uranium tests instead.

test {
    _ = @import("cookie.zig");
    _ = @import("file_check.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("query.zig");
    _ = @import("plan.zig");
    _ = @import("interp.zig");
    _ = @import("interp_test.zig");
    _ = @import("loader.zig");
    _ = @import("loader_test.zig");
}
