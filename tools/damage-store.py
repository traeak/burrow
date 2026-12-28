#!/usr/bin/env python3
"""Damages a burrow disk store, stopped, as a CRC does not show: the values
are changed and every CRC over them made again (tools/check-damage.sh).

    damage-store.py STORE same|WHAT

same          nothing changed, all the CRCs made again (the control: the
              store must read as before)
slot-before   the index entries of both checkpoints lead before the log
slot-past     they lead a block past the log's end, in the lap that makes
              that a live record (in a store not yet one lap old)
head-pos, next-seq, gen
              that count of both checkpoints' headers, near 2^64
mark          the seq of the last open's mark, 2^64-1
mark-serial   its serial, 2^64-1
set           the set's generation and serial, 2^64-1
length        every sliced object's length, 2^64-1
time          every response's response_time, -2^63
code          every response's status, 65535
code-100      every response's status, 100

The layout is src/disk/format.zig's, table.zig's and meta.zig's.
"""
import struct
import sys

BLOCK = 4096
TOP = 2**64 - 1


def crc_table():
    out = []
    for n in range(256):
        for _ in range(8):
            n = n >> 1 ^ (0x82F63B78 if n & 1 else 0)
        out.append(n)
    return out


TABLE = crc_table()


def crc(data):
    """CRC-32C."""
    c = 0xFFFFFFFF
    for x in data:
        c = TABLE[(c ^ x) & 255] ^ c >> 8
    return c ^ 0xFFFFFFFF


def get(b, at, form="<Q"):
    return struct.unpack_from(form, b, at)[0]


def put(b, at, v, form="<Q"):
    struct.pack_into(form, b, at, v)


def checkpoints(b, what):
    log_start, log_end = get(b, 80), get(b, 88)
    lap = log_end - log_start
    n = 0
    for at in (get(b, 56), get(b, 64)):
        if b[at : at + 4] != b"BCkp":
            continue
        if what == "head-pos":
            # Where it puts the head in the log stays as it was.
            put(b, at + 64, get(b, at + 64) + (TOP - get(b, at + 64)) // lap * lap)
        elif what == "next-seq":
            put(b, at + 40, TOP)
        elif what == "gen":
            put(b, at + 24, TOP)
        put(b, at + 124, crc(b[at : at + 124]), "<I")
        n += 1
        for i in range(get(b, at + 48) // 16):
            page = at + BLOCK + i * BLOCK
            if get(b, page + 252, "<I") == 0:
                continue  # never written
            for slot in (page + k * 256 + s * 12 for k in range(16) for s in range(21)):
                v = int.from_bytes(b[slot : slot + 12], "little")
                if v == 0 or what not in ("slot-before", "slot-past"):
                    continue
                to = 1 if what == "slot-before" else log_end // BLOCK + 1
                v = v >> 34 << 34 | to
                v = v & ~(3 << 74) | 1 << 74
                b[slot : slot + 12] = v.to_bytes(12, "little")
            put(b, page + 252, 0, "<I")
            put(b, page + 252, crc(b[page : page + BLOCK]), "<I")
    return n


def notes(b, what):
    """The last open's marks and the set's states, in block 0."""
    n = 0
    for at in (2560, 3584):
        if b[at : at + 4] == b"BOpn":
            if what == "mark":
                put(b, at + 40, TOP)
            elif what == "mark-serial":
                put(b, at + 24, TOP)
            put(b, at + 56, crc(b[at : at + 56]), "<I")
            n += what.startswith("mark")
    for at in (2048, 3072):
        if b[at : at + 4] == b"BSET":
            if what == "set":
                put(b, at + 8, TOP)
                put(b, at + 16, TOP)
            put(b, at + 32, crc(b[at : at + 32]), "<I")
            n += what == "set"
    return n


def records(b, what):
    n = 0
    for at in range(get(b, 80), get(b, 88), BLOCK):
        if b[at : at + 4] != b"BRec" or b[at + 8 : at + 24] != b[16:32]:
            continue
        kind = b[at + 6]
        key_len, meta_len = get(b, at + 32, "<I"), get(b, at + 36, "<I")
        meta = at + 96 + key_len
        body = meta + meta_len
        if meta_len != 0 and get(b, meta + 1, "<H") != 0:  # (a block's status is 0)
            if what == "time":
                put(b, meta + 14, -(2**63), "<q")
            elif what.startswith("code"):
                put(b, meta + 1, 100 if what == "code-100" else 65535, "<H")
            n += what in ("time", "code", "code-100")
        if kind == 7:  # a sliced object's head: its body is its shape
            if what == "length":
                put(b, body, TOP)
                n += 1
            put(b, at + 68, crc(b[body : body + get(b, at + 40)]), "<I")
        put(b, at + 64, 0, "<I")
        put(b, at + 64, crc(b[at:body]), "<I")
    return n


def main():
    path, what = sys.argv[1:]
    with open(path, "rb") as f:
        b = bytearray(f.read())
    if b[:8] != b"BURROWD1":
        sys.exit("%s is not a burrow store" % path)
    done = {"slot-before": checkpoints, "slot-past": checkpoints, "head-pos": checkpoints, "next-seq": checkpoints, "gen": checkpoints,
            "mark": notes, "mark-serial": notes, "set": notes,
            "length": records, "time": records, "code": records, "code-100": records, "same": None}[what]
    n = {f: f(b, what) for f in (checkpoints, notes, records)}
    if done and n[done] == 0:
        sys.exit("nothing in %s to damage: %s" % (path, what))
    with open(path, "r+b") as f:
        f.write(b)


main()
