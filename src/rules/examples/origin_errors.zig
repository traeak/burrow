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

//! Adjusts the origin's response as soon as it arrives, before Traffic Server
//! decides whether to cache it, so the changes are cached too.

const burrow = @import("burrow");

pub fn read_response(resp: burrow.ServerResponse) void {
    // This origin answers 404 for content that was deliberately removed.
    if (resp.status().eql(404) and resp.header("X-Removed").exists()) {
        resp.setStatus(410);
    }

    // Short caching for errors the origin forgot to mark.
    if (resp.status().in(500, 599) and !resp.header("Cache-Control").exists()) {
        resp.setHeader("Cache-Control", "max-age=5");
    }
}
