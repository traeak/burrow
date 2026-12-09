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

//! Settings for one transaction. burrow.setConfig overrides a setting that
//! records.yaml marks as overridable, only for the transaction that runs it.

const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    // Live streams are never cached, and their origin may be slow to start.
    if (req.path().startsWith("live/")) {
        burrow.setConfig("proxy.config.http.cache.http", false);
        burrow.setConfig("proxy.config.http.transaction_no_activity_timeout_out", 120);
    }
    // Large downloads keep filling the cache once half of the object has
    // arrived, even if the client goes away.
    if (req.path().startsWith("downloads/")) {
        burrow.setConfig("proxy.config.http.background_fill_completed_threshold", 0.5);
    }
    // Core builds the Server header after remap, so setting the string here
    // is in time; in send_response it would be too late.
    if (req.header("Host").eqlNoCase("api.example.com")) {
        burrow.setConfig("proxy.config.http.response_server_str", "example-api");
    }
}
