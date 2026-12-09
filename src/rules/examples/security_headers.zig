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

//! Response hardening for every response sent to the client.

const burrow = @import("burrow");

pub fn send_response(resp: burrow.ClientResponse) void {
    // Don't advertise the software that served the response.
    resp.rmHeader("Server");
    resp.rmHeader("X-Powered-By");

    resp.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    resp.setHeader("X-Content-Type-Options", "nosniff");
    resp.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");

    // Errors must never be cached by browsers or shared caches downstream.
    if (resp.status().in(500, 599)) {
        resp.setHeader("Cache-Control", "no-store");
    }
}
