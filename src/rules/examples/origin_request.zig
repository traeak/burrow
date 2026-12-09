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

//! Cleans up the request just before it goes to the origin. Changes made
//! here are to the request sent to the origin, not to the client's request.

const burrow = @import("burrow");

pub fn send_request(sreq: burrow.ServerRequest, req: burrow.ClientRequest) void {
    // Credentials meant for the proxy layer never reach the origin.
    sreq.rmHeader("Proxy-Authorization");
    sreq.rmHeader("X-Internal-Token");

    // Values join literals and request data; at most 16 parts, 8 KiB in all.
    sreq.setHeader("X-Original-Request", .{ req.method(), " /", req.path() });

    if (req.header("Accept-Encoding").containsNoCase("br")) {
        sreq.setHeader("X-Client-Accepts", "br");
    }
}
