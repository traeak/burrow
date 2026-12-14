"""A load client for tools/check-migrate.sh that behaves as an HTTP/1.1
client should: connections kept alive, a new one when a response says
`Connection: close`, and a request counted failed if it was sent and got
no whole 2xx response (an error, a connection closed with no answer, or
another status). No retries: a failure is a failure. (h2load counts the
requests it could not send on a closed connection as errors, and under
-D drops those in flight at the end.)

  load-client.py PORT PATH THREADS SECONDS INTERVAL_MS

Prints requests=, failed=, non2xx=, connections= and a few failures.
"""
import socket
import sys
import threading
import time

port, path = int(sys.argv[1]), sys.argv[2]
threads, seconds, interval = int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]) / 1000
lock = threading.Lock()
totals = {"requests": 0, "failed": 0, "non2xx": 0, "connections": 0}
examples = []


def note(kind, what):
    with lock:
        totals[kind] += 1
        if kind != "requests" and kind != "connections" and len(examples) < 5:
            examples.append(what)


def response(f):
    line = f.readline()
    if not line:
        raise EOFError("closed with no response")
    status = int(line.split()[1])
    headers = {}
    while True:
        h = f.readline()
        if not h:
            raise EOFError("closed in the head")
        h = h.decode().strip()
        if not h:
            break
        k, v = h.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    n = int(headers.get("content-length", "0"))
    body = f.read(n)
    if len(body) != n:
        raise EOFError("closed in the body")
    return status, headers


def worker(i):
    end = time.time() + seconds
    s = f = None
    req = ("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (path, port)).encode()
    while time.time() < end:
        if s is None:
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=10)
                f = s.makefile("rb")
                note("connections", "")
            except OSError as e:
                note("requests", "")
                note("failed", "connect: %s" % e)
                time.sleep(interval)
                continue
        note("requests", "")
        try:
            s.sendall(req)
            status, headers = response(f)
            if status // 100 != 2:
                note("non2xx", "status %d" % status)
            if headers.get("connection", "").lower() == "close":
                s.close()
                s = None
        except (OSError, EOFError, ValueError, IndexError) as e:
            note("failed", "%s: %s" % (type(e).__name__, e))
            try:
                s.close()
            except OSError:
                pass
            s = None
        time.sleep(interval)
    if s is not None:
        s.close()


ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
for t in ts:
    t.start()
for t in ts:
    t.join()
for k, v in totals.items():
    print("%s=%d" % (k, v))
for e in examples:
    print("example=%s" % e)
