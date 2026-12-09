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

//! Changing the request URL at remap. The remap rule has already copied its
//! target into the URL, so these changes start from the target, and the cache
//! key and the origin request both use the result.

const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    // Old clients still call the v1 health check, which moved.
    if (req.path().eql("api/v1/status")) {
        req.setPath("api/v2/health");
        req.setQuery(.{ "compat=v1&", req.query() });
    }
    // A version prefix in front of whatever the client asked for.
    if (req.header("X-Api-Version").eql("3")) {
        req.setPath(.{ "v3/", req.path() });
    }
    // Uploads go to a separate pool, over TLS. Unless pristine_host_hdr is
    // on, core rewrites the Host header to match.
    if (req.method().eql("PUT") or req.method().eql("POST")) {
        req.setScheme("https");
        req.setHost("uploads.origin.example");
        req.setPort(8443);
    }
}
