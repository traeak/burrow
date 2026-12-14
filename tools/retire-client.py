"""Clients for tools/check-retire.sh: connections held open across a
retire, raw HTTP/1.1 and HTTP/2 (prior knowledge), printing what happened
as `key=value` lines.

  h1idle PORT HOST           one request, then wait idle: when was it closed
  h1first PORT HOST WAIT     connect, wait WAIT s sending nothing, then ask
  h1two PORT HOST DIR        a request; wait for DIR/go; another
  h2idle PORT HOST           an HTTP/2 connection with no stream: GOAWAY?
  h2stream PORT HOST DIR     an HTTP/2 connection; wait for DIR/go; a stream
  h2multi PORT HOST DIR      an HTTP/2 connection; wait for DIR/go; five
                             streams at once
  h2noack PORT HOST DIR      as h2stream, never answering a PING, and a new
                             stream every 200 ms until the last GOAWAY
  h1loop PORT HOST SECONDS   requests on one kept-alive connection until it
                             closes or SECONDS pass: was it told first?

DIR/ready is made once the first part is done.
"""
import os
import socket
import threading
import struct
import sys
import time


def wait_for(path, limit=30):
    end = time.time() + limit
    while not os.path.exists(path):
        if time.time() > end:
            sys.exit("no " + path)
        time.sleep(0.02)


def h1_request(s, host, path):
    s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (path, host)).encode())


def h1_response(f):
    """Status and headers (lower-case names), the body read."""
    line = f.readline()
    if not line:
        return None, {}
    status = int(line.split()[1])
    headers = {}
    while True:
        line = f.readline().decode().strip()
        if not line:
            break
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    f.read(int(headers.get("content-length", "0")))
    return status, headers


def closed_after(s, t0, limit=30):
    s.settimeout(limit)
    try:
        while s.recv(65536):
            pass
    except socket.timeout:
        return None
    except OSError:
        pass
    return time.time() - t0


def h1idle(port, host):
    s = socket.create_connection(("127.0.0.1", port))
    f = s.makefile("rb")
    h1_request(s, host, "/obj/1")
    status, headers = h1_response(f)
    print("status=%s" % status)
    print("connection=%s" % headers.get("connection", ""))
    print("ready=1", flush=True)
    t = closed_after(s, time.time())
    print("closed_after=%s" % ("never" if t is None else "%.2f" % t))


def h1first(port, host, wait):
    s = socket.create_connection(("127.0.0.1", port))
    time.sleep(wait)
    f = s.makefile("rb")
    try:
        h1_request(s, host, "/obj/3")
        status, headers = h1_response(f)
    except OSError:
        status, headers = None, {}
    print("status=%s" % status)
    print("connection=%s" % headers.get("connection", ""))


def h1two(port, host, d):
    s = socket.create_connection(("127.0.0.1", port))
    f = s.makefile("rb")
    h1_request(s, host, "/obj/4")
    status, headers = h1_response(f)
    print("first_status=%s" % status)
    print("first_connection=%s" % headers.get("connection", ""))
    open(os.path.join(d, "ready"), "w").close()
    wait_for(os.path.join(d, "go"))
    h1_request(s, host, "/obj/5")
    status, headers = h1_response(f)
    print("second_status=%s" % status)
    print("second_connection=%s" % headers.get("connection", ""))
    t = closed_after(s, time.time(), 5)
    print("closed_after=%s" % ("never" if t is None else "%.2f" % t))


# HTTP/2: frames by hand.
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, RST_STREAM, SETTINGS, PING, GOAWAY = 0, 1, 3, 4, 6, 7


def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def literal(name, value):
    # Literal header field without indexing, new name (RFC 7541 §6.2.2).
    return bytes([0, len(name)]) + name.encode() + bytes([len(value)]) + value.encode()


def read_frame(s):
    head = b""
    while len(head) < 9:
        b = s.recv(9 - len(head))
        if not b:
            return None
        head += b
    length = int.from_bytes(head[:3], "big")
    payload = b""
    while len(payload) < length:
        b = s.recv(length - len(payload))
        if not b:
            return None
        payload += b
    return head[3], head[4], int.from_bytes(head[5:9], "big") & 0x7FFFFFFF, payload


def h2_open(port):
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(PREFACE + frame(SETTINGS, 0, 0))
    return s


def h2_frames(s, t0, limit=30, ack_pings=True):
    """Reads until the connection ends: what came, in order."""
    s.settimeout(limit)
    seen = []
    try:
        while True:
            f = read_frame(s)
            if f is None:
                break
            kind, flags, stream, payload = f
            if kind == SETTINGS and not flags & 1:
                s.sendall(frame(SETTINGS, 1, 0))
            if kind == PING and not flags & 1 and ack_pings:
                s.sendall(frame(PING, 1, 0, payload))
            seen.append((kind, flags, stream, payload, time.time() - t0))
    except socket.timeout:
        return seen, None
    except OSError:
        pass
    return seen, time.time() - t0


def h2_report(seen, ended):
    goaways = [f for f in seen if f[0] == GOAWAY]
    if goaways:
        def last(f):
            return int.from_bytes(f[3][:4], "big") & 0x7FFFFFFF
        print("goaways=%d" % len(goaways))
        print("goaway_first_last=%d" % last(goaways[0]))
        print("goaway_last=%d" % last(goaways[-1]))
        print("goaway_code=%d" % int.from_bytes(goaways[-1][3][4:8], "big"))
        print("goaway_after=%.2f" % goaways[0][4])
    else:
        print("goaways=0")
        print("goaway_last=none")
    print("refused=%d" % sum(1 for f in seen if f[0] == RST_STREAM))
    print("ended=%s" % ("never" if ended is None else "%.2f" % ended))


def h2idle(port, host):
    s = h2_open(port)
    print("ready=1", flush=True)
    seen, ended = h2_frames(s, time.time())
    h2_report(seen, ended)


def h2stream(port, host, d):
    s = h2_open(port)
    open(os.path.join(d, "ready"), "w").close()
    wait_for(os.path.join(d, "go"))
    block = literal(":method", "GET") + literal(":scheme", "http") + literal(":authority", host) + literal(":path", "/obj/6")
    s.sendall(frame(HEADERS, 0x4 | 0x1, 1, block))  # END_HEADERS, END_STREAM
    seen, ended = h2_frames(s, time.time())
    answered = any(f[0] == HEADERS and f[2] == 1 for f in seen)
    body_done = any(f[2] == 1 and f[1] & 1 and f[0] in (DATA, HEADERS) for f in seen)
    print("answered=%s" % answered)
    print("body_done=%s" % body_done)
    h2_report(seen, ended)


def h2multi(port, host, d):
    s = h2_open(port)
    open(os.path.join(d, "ready"), "w").close()
    wait_for(os.path.join(d, "go"))
    ids = [1, 3, 5, 7, 9]
    out = b""
    for i in ids:
        block = literal(":method", "GET") + literal(":scheme", "http") + literal(":authority", host) + literal(":path", "/slow/200")
        out += frame(HEADERS, 0x4 | 0x1, i, block)
    s.sendall(out)
    seen, ended = h2_frames(s, time.time())
    done = [i for i in ids if any(f[2] == i and f[1] & 1 and f[0] in (DATA, HEADERS) for f in seen)]
    print("answered=%d" % len(done))
    h2_report(seen, ended)


def h2noack(port, host, d):
    s = h2_open(port)
    open(os.path.join(d, "ready"), "w").close()
    wait_for(os.path.join(d, "go"))
    stop = threading.Event()

    def send():
        i = 1
        end = time.time() + 3
        while not stop.is_set() and time.time() < end:
            block = literal(":method", "GET") + literal(":scheme", "http") + literal(":authority", host) + literal(":path", "/obj/n%d" % i)
            try:
                s.sendall(frame(HEADERS, 0x4 | 0x1, i, block))
            except OSError:
                return
            i += 2
            time.sleep(0.2)

    t = threading.Thread(target=send)
    t.start()
    t0 = time.time()
    seen, ended = h2_frames(s, t0, ack_pings=False)
    stop.set()
    t.join()
    goaways = [f for f in seen if f[0] == GOAWAY]
    if len(goaways) >= 2:
        print("second_goaway_after=%.2f" % goaways[1][4])
    h2_report(seen, ended)


def h1loop(port, host, seconds):
    s = socket.create_connection(("127.0.0.1", port))
    f = s.makefile("rb")
    end = time.time() + seconds
    told = False
    n = 0
    while time.time() < end:
        try:
            h1_request(s, host, "/obj/loop")
            status, headers = h1_response(f)
        except OSError:
            status, headers = None, {}
        if status is None:
            # Closed with no answer: was it told?
            print("closed=1")
            print("told=%d" % int(told))
            print("requests=%d" % n)
            return
        n += 1
        if headers.get("connection", "").lower() == "close":
            told = True
            t = closed_after(s, time.time(), 5)
            print("closed=1")
            print("told=1")
            print("requests=%d" % n)
            return
        time.sleep(0.05)
    print("closed=0")
    print("told=0")
    print("requests=%d" % n)


if __name__ == "__main__":
    mode, port, host = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    rest = sys.argv[4:]
    if mode == "h1idle":
        h1idle(port, host)
    elif mode == "h1first":
        h1first(port, host, float(rest[0]))
    elif mode == "h1two":
        h1two(port, host, rest[0])
    elif mode == "h2idle":
        h2idle(port, host)
    elif mode == "h2stream":
        h2stream(port, host, rest[0])
    elif mode == "h2multi":
        h2multi(port, host, rest[0])
    elif mode == "h2noack":
        h2noack(port, host, rest[0])
    elif mode == "h1loop":
        h1loop(port, host, float(rest[0]))
    else:
        sys.exit("unknown mode " + mode)
