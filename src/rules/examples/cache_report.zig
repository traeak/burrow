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

//! Reporting on the cache: every response says how the cache answered, and
//! two counters track misses and stale hits for dashboards.

const burrow = @import("burrow");

const misses = burrow.counter("rules.cache_misses");
const stale = burrow.counter("rules.cache_stale_hits");

pub fn send_response(resp: burrow.ClientResponse) void {
    // In send_response rather than read_response: a header set there is
    // cached with the response, and every later hit would say "miss".
    resp.setHeader("X-Cache", burrow.cacheStatus());
    if (burrow.cacheStatus().eql("miss")) {
        misses.increment();
    } else if (burrow.cacheStatus().eql("hit-stale")) {
        stale.increment();
    }
}
