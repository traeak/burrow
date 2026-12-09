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

//! One rules file in place of a chain of plugins on the remap rule. Each
//! plugin loads once, when the rules load, with the arguments given here; a
//! plugin that is missing or rejects its arguments rejects the whole file.

const burrow = @import("burrow");

const cachekey = burrow.plugin("cachekey.so", .{"--include-headers=Accept-Language"});
const rewrite = burrow.plugin("header_rewrite.so", .{"legacy.conf"});

pub fn remap(req: burrow.ClientRequest) void {
    // Plugins run in the order the rules call them, and only when called.
    if (req.path().startsWith("i18n/")) {
        cachekey.run();
    }
    rewrite.run();

    // The rules' own changes can come before or after a plugin's.
    req.setHeader("X-Rules", "plugins.zig");
}
