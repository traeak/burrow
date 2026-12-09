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

//! Routes each tenant to a backend pool, named in a header the origin reads.
//! The first matching branch wins; unknown tenants get the default pool.

const burrow = @import("burrow");

pub fn remap(req: burrow.ClientRequest) void {
    if (req.header("X-Tenant").eqlNoCase("acme")) {
        req.setHeader("X-Backend-Pool", "pool-a");
    } else if (req.header("X-Tenant").eqlNoCase("globex") or req.header("X-Tenant").eqlNoCase("initech")) {
        req.setHeader("X-Backend-Pool", "pool-b");
    } else if (req.path().startsWith("partners/")) {
        req.setHeader("X-Backend-Pool", "pool-partners");
    } else {
        req.setHeader("X-Backend-Pool", "pool-default");
    }
}
