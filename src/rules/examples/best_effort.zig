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

//! Rules that are only cosmetic. By default, a failed operation (for example,
//! a value over 8 KiB built from a long client URL) answers the client with a
//! 500, so that no rule is ever skipped. These headers don't matter enough to
//! fail a request for, so this file skips the rest of the hook instead.

const burrow = @import("burrow");

pub const on_error = .fail_open;

pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
    resp.setHeader("X-Served-Path", .{ "/", req.path() });
    resp.setHeader("X-Served-By", "edge");
}
