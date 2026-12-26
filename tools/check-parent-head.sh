#!/bin/sh
# End-to-end check of parent_response_header_bytes, the most a response head
# from a parent may take: at the default (8192) a head of 7000 bytes passes
# and one of 9000 is a 502; with it raised, 30000 passes, which the default
# is the control for. The same over HTTPS and over HTTP/2, from a second
# burrow with it raised; there a head too long fails its own request, not
# the others on its connection. A head that is too long is an answer: the
# parent is asked once and not marked down. The control for that is a parent
# that closes without a word, asked three times and marked down.
#
# usage: tools/check-parent-head.sh   (after zig build; needs python3 and
# openssl.
# BURROW=path picks another binary; BURROW_IO is passed on.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
tmp=$(mktemp -d)
port=19051  # burrow as it is by default; the raised one after it
oport=19053 # the parent; after it the second burrow, HTTP and HTTPS
trap 'rm -rf "$tmp"' EXIT

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" -days 2 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null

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
                if kind == "slow":
                    s.sendall(b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 2\r\n\r\no")
                    time.sleep(2); s.sendall(b"k"); continue
                out = ""
                if kind == "hints": out = head("HTTP/1.1 103 Early Hints", 5000)
                s.sendall((out + head("HTTP/1.1 200 OK", int(size), "Cache-Control: no-store\r\nContent-Length: 2\r\n") + "ok").encode())
    except OSError: pass
l = socket.create_server(("127.0.0.1", oport), backlog=64)
def accept():
    while True: threading.Thread(target=serve, args=(l.accept()[0],), daemon=True).start()
threading.Thread(target=accept, daemon=True).start()

def rule(name, scheme="http", p=oport, protocol="http1"):
    return '.{ .name = "%s", .from = "http://%s.test", .to = .{.{ .url = "%s://127.0.0.1:%d", .protocol = .%s }} },' % (name, name, scheme, p, protocol)
mid, mids = oport + 1, oport + 2
open(tmp + "/remap.zon", "w").write(".{ .retry_num = 0, .timeout_ms = 10000, .retry_codes = .{}, .parent_selection = .consistent_hash, .rules = .{ %s } }" % (
    rule("w") + rule("tls", "https", mids) + rule("h2", "http", mid, "http2") + rule("h2s", "https", mids, "http2")
    + '.{ .name = "mid", .from = "http://127.0.0.1:%d", .to = .{.{ .url = "http://127.0.0.1:%d" }} }, .{ .name = "mids", .from = "https://127.0.0.1:%d", .to = .{.{ .url = "http://127.0.0.1:%d" }} },' % (mid, oport, mids, oport)))
def config(name, p, more):
    path = "%s/%s.zon" % (tmp, name)
    open(path, "w").write('.{ .port = %d, .management_port = 0, .stats_path = "/_stats", .parent_down_failures = 1, .parent_down_ms = 60000, .parent_ca_file = "%s/cert.pem", .remap_rules_file = "%s/remap.zon", %s }' % (p, tmp, tmp, more))
    return path
def log(name): return open("%s/%s.log" % (tmp, name)).read()
def start(name, p, more):
    b = subprocess.Popen([burrow, "-cfg", config(name, p, more)], stdout=open("%s/%s.log" % (tmp, name), "w"), stderr=subprocess.STDOUT)
    end = time.time() + 20
    while time.time() < end and b.poll() is None:
        try: socket.create_connection(("127.0.0.1", p)).close(); return b
        except OSError: time.sleep(0.05)
    sys.exit("FAIL: burrow did not start: " + log(name))
def ask(p, path, host="w"):
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=20)
    try:
        c.request("GET", path, headers={"Host": host + ".test"})
        r = c.getresponse()
        return r.status if r.read() == b"ok" or r.status != 200 else "a wrong body"
    except (OSError, http.client.HTTPException) as e: return repr(e)
    finally: c.close()
def stats(p, rule=0):
    c = http.client.HTTPConnection("127.0.0.1", p, timeout=20)
    c.request("GET", "/_stats")
    s = json.loads(c.getresponse().read())
    c.close()
    return s["parent_errors"].get("head_too_long"), s["parents"][rule]["marked_down"]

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
    # Over HTTPS and HTTP/2, by way of a burrow that takes 65536 itself.
    started.append(start("mid", mid, '.http2 = true, .https_port = %d, .cert_file = "%s/cert.pem", .key_file = "%s/key.pem", .parent_response_header_bytes = 65536,' % (mids, tmp, tmp)))
    for i, host in enumerate(("tls", "h2", "h2s"), 1):
        before = stats(small, i)[0]
        expect(host + ": a head of 3000 bytes", ask(small, "/plain/3000/" + host, host), 200)
        expect(host + ": 9000 bytes are a 502", ask(small, "/plain/9000/" + host, host), 502)
        expect(host + ": the parent was asked for it once", asked.get("/plain/9000/" + host), 1)
        expect(host + ": counted as head_too_long, the parent not marked down", stats(small, i), (before + 1, 0))
        expect(host + ": raised, 9000 bytes pass", ask(big, "/plain/9000/%s2" % host, host), 200)
    # More at once than burrow has connections to share among them, and
    # heads whose field blocks are over twice the limit.
    got = {}
    def run(k, path): got[k] = ask(small, path, "h2")
    ts = [threading.Thread(target=run, args=(("slow", i), "/slow/0/%d" % i)) for i in range(64)]
    for t in ts: t.start()
    end = time.time() + 15
    while time.time() < end and sum(k.startswith("/slow/") for k in list(asked)) < 64: time.sleep(0.02)
    long = [threading.Thread(target=run, args=(("long", i), "/plain/60000/%d" % i)) for i in range(32)]
    for t in long: t.start()
    for t in ts + long: t.join()
    expect("h2: 32 heads of 60000 bytes are 502s", [got["long", i] for i in range(32)], [502] * 32)
    expect("h2: the 64 others on those connections are whole", [got["slow", i] for i in range(64)], [200] * 64)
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
expect("all stopped cleanly", codes, [0, 0, 0])
for name in "small", "big", "mid":
    if "panic" in log(name) or "unreachable" in log(name): expect(name + ": no crash", log(name)[-600:], "")
if problems: sys.exit("check-parent-head: %d problem(s)" % problems)
print("check-parent-head: all passed")
PY
python3 -I "$tmp/check.py" "$burrow" "$tmp" $port $oport
