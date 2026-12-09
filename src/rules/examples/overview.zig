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

//! Rules for example.com. The engine checks the whole file at load time,
//! and on reload a file with any error is rejected and the old rules keep running.

const burrow = @import("burrow");

/// What happens when an op fails mid-transaction: .fail_closed, the default,
/// returns a 500; .fail_open skips the rest of the hook's rules.
pub const on_error = .fail_closed;

/// Other plugins this file calls. Each loads once, when the rules load;
/// if one fails to load or initialize, the whole file is rejected.
const cachekey = burrow.plugin("cachekey.so", .{ "--include-headers=Accept-Language", "--remove-all-params=true" });
const s3_auth = burrow.plugin("s3_auth.so", .{"--config=s3_auth_v4.config"});

/// Runs at remap, the only hook where other plugins can be called.
pub fn remap(req: burrow.ClientRequest) void {
    // Paths have no leading slash, the same as header_rewrite.
    if (req.path().startsWith("static/") or req.path().endsWith(".css")) {
        req.setHeader("X-Route", "static");
        s3_auth.run();
    } else if (req.method().eql("POST") and req.header("Content-Type").startsWithNoCase("application/json")) {
        req.setHeader("X-Route", "api");
        req.rmHeader("Cookie");
    } else {
        req.setHeader("X-Route", "web");
    }

    // Values join literals with request data, built in a fixed per-transaction buffer.
    req.addHeader("X-Request-Info", .{ "m=", req.method(), ";p=", req.path() });

    if (req.header("X-Debug").exists()) {
        cachekey.run();
    }
}

/// Runs just before the response goes to the client.
pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
    resp.rmHeader("Server");
    resp.rmHeader("X-Powered-By");

    if (resp.status().in(500, 599)) {
        resp.setHeader("Cache-Control", "no-store");
    }

    // Rules can read the client request on any hook, but can only change the hook's own message.
    if (req.header("Origin").exists()) {
        // Vary is a list; addHeader keeps what the origin already listed.
        resp.addHeader("Vary", "Origin");
    }
}
