#!/usr/bin/env python3
"""Drops the page cache of the devices or files named (posix_fadvise
DONTNEED, after fsync), as tools/bench-slice.sh's cold reads need. No root:
only read access to each. Prints the MiB in /proc/meminfo's Buffers (where
a block device's page cache is counted) before and after.

usage: drop-cache.py PATH...
"""
import os
import sys


def held():
    m = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":")
        m[k] = int(v.split()[0]) // 1024
    return m["Buffers"]


before = held()
for p in sys.argv[1:]:
    fd = os.open(p, os.O_RDONLY)
    try:
        os.fsync(fd)
    except OSError:
        pass
    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    os.close(fd)
print(before, held())
