#!/bin/sh
# End-to-end check of parent_response_header_bytes, the most a response head
# from a plain HTTP parent may take: at the default (8192) a head of 7000
# bytes passes and one of 9000 is a 502; with it raised, 30000 passes, which
# the default is the control for. A head that is too long is an answer: the
# parent is asked once and not marked down. The control for that is a parent
# that closes without a word, asked three times and marked down.
#
# usage: tools/check-parent-head.sh   (after zig build; needs python3.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=19051  # burrow as it is by default; the raised one after it
oport=19053 # the parent
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/check.py" <<'PY'
import http.client, json, os, signal, socket, subprocess, sys, threading, time
burrow, tmp, port, oport = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
http.client._MAXHEADERS = 10000 # its own limit is 100
problems = 0
def expect(name, got, want):
    global problems
    if got == want: print("ok: " + name)
    else:
        problems += 1
        print("PROBLEM: %s: got %r, want %r" % (name, got, want))

asked = {}
def head(first, size, more=""):
    """A head of exactly `size` bytes, half of it one field, half small ones."""
    h = first + "\r\n" + more + "X-Long: " + "l" * (size // 2) + "\r\n"
    while len(h) + 40 < size: h += "X-Small: 12345\r\n"
    return h + "X-Pad: " + "p" * (size - len(h) - 11) + "\r\n\r\n"
def serve(s):
    buf = b""
    try:
        while True:
            b = s.recv(65536)
            if not b: return
            buf += b
            while b"\r\n\r\n" in buf:
                req, buf = buf.split(b"\r\n\r\n", 1)
                path = req.split(b" ")[1].decode()
                asked[path] = asked.get(path, 0) + 1
                kind, size = path.split("/")[1:3]
                if kind == "silent": s.close(); return
                out = ""
                if kind == "hints": out = head("HTTP/1.1 103 Early Hints", 5000)
                s.sendall((out + head("HTTP/1.1 200 OK", int(size), "Cache-Control: no-store\r\nContent-Length: 2\r\n") + "ok").encode())
    except OSError: pass
l = socket.create_server(("127.0.0.1", oport), backlog=64)
def accept():
    while True: threading.Thread(target=serve, args=(l.accept()[0],), daemon=True).start()
threading.Thread(target=accept, daemon=True).start()

def rule(name): return '.{ .name = "%s", .from = "http://%s.test", .to = .{.{ .url = "http://127.0.0.1:%d" }} },' % (name, name, oport)
open(tmp + "/remap.zon", "w").write(".{ .retry_num = 0, .timeout_ms = 10000, .retry_codes = .{}, .parent_selection = .consistent_hash, .rules = .{ %s } }" % rule("w"))
def config(name, p, more):
    path = "%s/%s.zon" % (tmp, name)
    open(path, "w").write('.{ .port = %d, .management_port = 0, .stats_path = "/_stats", .parent_down_failures = 1, .parent_down_ms = 60000, .remap_rules_file = "%s/remap.zon", %s }' % (p, tmp, more))
    return path
def log(name): return open("%s/%s.log" % (tmp, name)).read()
def start(name, p, more):
    b = subprocess.Popen([burrow, "-cfg", config(name, p, more)], stdout=open("%s/%s.log" % (tmp, name), "w"), stderr=subprocess.STDOUT)
    end = time.time() + 20
    while time.time() < end and b.poll() is None:
        try: socket.create_connection(("127.0.0.1", p)).close(); return b
        except OSError: time.sleep(0.05)
    sys.exit("FAIL: burrow did not start: " + log(name))
def ask(p, path):
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=20)
    try:
        c.request("GET", path, headers={"Host": "w.test"})
        r = c.getresponse()
        r.read()
        return r.status
    except (OSError, http.client.HTTPException) as e: return repr(e)
    finally: c.close()
def stats(p):
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=20)
    c.request("GET", "/_stats")
    s = json.loads(c.getresponse().read())
    c.close()
    return s["parent_errors"].get("head_too_long"), s["parents"][0]["marked_down"]

small, big = port, port + 1
started = []
try:
    started.append(start("small", small, ""))
    started.append(start("big", big, ".parent_response_header_bytes = 32768,"))
    expect("default: a head of 7000 bytes", ask(small, "/plain/7000/a"), 200)
    expect("default: 5000 bytes after an interim response of 5000", ask(small, "/hints/5000/a"), 200)
    expect("default: a head of 9000 bytes is a 502", ask(small, "/plain/9000/a"), 502)
    expect("default: the parent was asked for it once", asked.get("/plain/9000/a"), 1)
    expect("default: counted as head_too_long, the parent not marked down", stats(small), (1, 0))
    expect("default: the next request gets its answer", ask(small, "/plain/200/a"), 200)
    expect("default: 30000 bytes are a 502 (control for the next)", ask(small, "/plain/30000/a"), 502)
    expect("raised to 32768: a head of 30000 bytes", ask(big, "/plain/30000/b"), 200)
    expect("raised: again, on the connection it left", ask(big, "/plain/30000/c"), 200)
    expect("raised: 34000 bytes are a 502", ask(big, "/plain/34000/b"), 502)
    expect("control: a parent that closes is asked three times", (ask(small, "/silent/0/a"), asked.get("/silent/0/a")), (502, 3))
    expect("control: and marked down", stats(small)[1], 1)
    # A connection is freed by the size it was made with: no reload changes it.
    config("big", big, ".parent_response_header_bytes = 4096,")
    started[1].send_signal(signal.SIGHUP)
    end = time.time() + 10
    while time.time() < end and "'parent_response_header_bytes' changed; restart" not in log("big"): time.sleep(0.05)
    expect("a reload says it takes a restart", "'parent_response_header_bytes' changed; restart" in log("big"), True)
    expect("and keeps the value it had", ask(big, "/plain/30000/d"), 200)
    for v in 1023, 65537:
        r = subprocess.run([burrow, "-check", "-cfg", config("refused", port, ".parent_response_header_bytes = %d," % v)], capture_output=True, text=True, timeout=20)
        expect("%d is refused" % v, (r.returncode, "parent_response_header_bytes is %d; give 1024 to 65536" % v in r.stderr), (1, True))
    r = subprocess.run([burrow, "-check", "-cfg", config("taken", port, ".parent_response_header_bytes = 65536,")], capture_output=True, text=True, timeout=20)
    expect("65536 is taken", r.returncode, 0)
finally:
    for b in started: b.terminate()
    codes = [b.wait(30) for b in started]
expect("both stopped cleanly", codes, [0, 0])
for name in "small", "big":
    if "panic" in log(name) or "unreachable" in log(name): expect(name + ": no crash", log(name)[-600:], "")
if problems: sys.exit("check-parent-head: %d problem(s)" % problems)
print("check-parent-head: all passed")
PY
python3 -I "$tmp/check.py" "$burrow" "$tmp" $port $oport
