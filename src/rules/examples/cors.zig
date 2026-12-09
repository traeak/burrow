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

//! CORS for browser clients on example.com and its subdomains: the response
//! names the requesting origin only when it is one of ours.

const burrow = @import("burrow");

pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
    if (req.header("Origin").eql("https://example.com") or req.header("Origin").endsWith(".example.com")) {
        // A value can be read from another message: here, the request's Origin.
        resp.setHeader("Access-Control-Allow-Origin", req.header("Origin"));
        resp.setHeader("Access-Control-Allow-Credentials", "true");
    }
    // Caches must keep a separate copy per Origin, whether or not it matched.
    if (req.header("Origin").exists()) {
        resp.addHeader("Vary", "Origin");
    }
}
