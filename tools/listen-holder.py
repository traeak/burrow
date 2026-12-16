#!/usr/bin/env python3
"""Socket activation as systemd does it (sd_listen_fds(3)), for tests:
binds and listens on the ports, then runs the command with them as fds
3, 4, ... and LISTEN_FDS / LISTEN_PID set, and runs it again each time it
exits, until the file STOP exists. With --no-pass it passes nothing (the
command binds its own ports): the control. Each start is logged to LOG.

    listen-holder.py [--no-pass] STOP LOG PORT[:lo] ... -- COMMAND ...

PORT listens on [::] (IPv4 too); PORT:lo on 127.0.0.1.
"""
import os
import socket
import subprocess
import sys
import time

args = sys.argv[1:]
no_pass = args[0] == "--no-pass"
if no_pass:
    args = args[1:]
stop, log = args[0], args[1]
sep = args.index("--")
ports, command = args[2:sep], args[sep + 1:]

held = []  # high fds, out of the way of 3, 4, ...
if not no_pass:
    for spec in ports:
        port, _, lo = spec.partition(":")
        if lo:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            addr = ("127.0.0.1", int(port))
        else:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            addr = ("::", int(port))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(addr)
        s.listen(4096)
        fd = os.dup(s.fileno())
        hi = 100 + len(held)
        os.dup2(fd, hi)
        os.close(fd)
        s.close()
        held.append(hi)


def place():
    # In the child: the sockets at 3, 4, ... (dup2 clears CLOEXEC there),
    # and LISTEN_PID naming it.
    for i, hi in enumerate(held):
        os.dup2(hi, 3 + i)
    for hi in held:
        os.close(hi)
    os.environ["LISTEN_FDS"] = str(len(held))
    os.environ["LISTEN_PID"] = str(os.getpid())


with open(log, "a") as lf:
    while not os.path.exists(stop):
        lf.write("start %f\n" % time.time())
        lf.flush()
        p = subprocess.Popen(command, preexec_fn=place if held else None,
                             pass_fds=tuple(range(3, 3 + len(held))),
                             stdout=lf, stderr=lf)
        while p.poll() is None:
            if os.path.exists(stop):
                p.terminate()
                p.wait()
                break
            time.sleep(0.01)
        lf.write("exit %s %f\n" % (p.returncode, time.time()))
        lf.flush()
