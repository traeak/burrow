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

//! Redirects. In remap, Traffic Server answers the client itself and never
//! contacts the origin; in send_response, the origin's response becomes the
//! redirect.

const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    // The public name is written out: after remap, req.host() is the
    // origin's, and the Host header is whatever the client sent.
    if (req.scheme().eql("http")) {
        req.redirect(308, .{ "https://www.example.com/", req.path() });
    } else if (req.path().startsWith("blog/")) {
        req.redirect(301, .{ "https://blog.example.com/", req.path() });
    }
}

pub fn send_response(resp: burrow.ClientResponse) void {
    if (resp.status().eql(404)) {
        resp.redirect(302, "https://www.example.com/not-found");
    }
}
