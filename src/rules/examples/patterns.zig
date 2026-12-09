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

//! Regular expressions. matches() is a condition like eql(); with |m| after
//! it, the body can build values from the groups it captured.

const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    // Move one API version to the next, keeping the rest of the path.
    if (req.path().matches("^api/v1/(.*)$")) |m| {
        req.setPath(.{ "api/v2/", m.group(1) });
    } else if (req.path().matches("^blog/(\\d{4})/(\\d{2})/([^/]+)$")) |m| {
        // Old blog URLs move to the new site, which has no month.
        req.redirect(301, .{ "https://blog.example.com/", m.group(1), "/", m.group(3) });
    }

    if (req.header("User-Agent").matchesNoCase("bot|crawler|spider")) {
        req.setHeader("X-Client-Class", "robot");
    }
}
