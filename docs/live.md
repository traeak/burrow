# Live video with held requests

Players know the names of segments to come and ask for them early. The
origin accepts such a request and answers once the segment exists. At each
tier one request waits on the tier above, and everyone else who wants the
segment waits on that one. When the origin answers, all of them get it.

`conf/live/` has an edge and a mid set up for an origin that holds a
request for up to 10 seconds. `tools/check-live.sh` runs those files.

| | Mid | Edge | |
|---|---|---|---|
| `timeout_ms` | 15000 | 20000 | More than the hold, and more at each tier towards the players. The mid gives up first, and its one 504 answers everyone. |
| `header_timeout_ms` | 0 | 0 | The hold comes before the response head, so this would cut it short. |
| `retry_num` | 0 | 1 | An edge has another mid to ask if one is gone. |
| `retry_codes` | none | none | With 504 among them, an edge would ask the other mid for what has just run out. |
| `share_errors` | true | true | An error that may not be stored goes to all who waited, in place of sending each of them to the origin. |
| `parent_request_timeout_ms` | 2000 | 1000 | Connecting only. An edge leaves a mid that does not answer after a second. |
| `max_connections` | 20000 | 20000 | Over HTTP/1.1 a player that waits holds a connection. The default is 1024. |

For another hold, keep the order: hold, then mid, then edge, with a few
seconds between them.

- **The origin sends a Content-Length.** A body over 256 KiB is then passed
  on as it arrives. Without one it is read whole first.
- **If a mid goes away** while it holds requests, its edges ask the other
  one, and the origin is asked again for those segments. A mid that still
  accepts connections but never answers is found out only after
  `timeout_ms`; the edge then asks the other, so a player may wait 20 s and
  up to 15 s more. With `parent_down_failures` set in the edge's file, only
  the first few wait so long: the mid is then left alone for a while
  ([Parents that are down](connections.md#parents-that-are-down)). The files
  leave it off, since requests for segments that never come run out too, and
  with no other traffic they count against a mid that is well.
- **Every edge asks once.** Edges pick the mid by the path and query the
  player asked for, so all of them wait at the same mid for a segment, and
  the origin sees one request. Where players ask for one segment by several
  paths, those may go to different mids, and each asks the origin: have a
  rules file give them one key (`setParentKey`, [rules](rules.md)). Several
  host names with the same path are no such case.
- **The stats endpoint's `waiting`** is how many requests are held now.

What else the files use: [revalidation rules](revalidate.md), kept at the
edges and passed up; and, commented out, [signed URLs](url-sig.md) and
[tokens](cat.md). They name certificates and keys under `/etc/burrow`, which
burrow needs to start.
