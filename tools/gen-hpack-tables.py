"""Generates src/h2/hpack_tables.zig from RFC 7541's text: Appendix A
(static table), Appendix B (Huffman code), and the Appendix C.3-C.6
examples as test vectors.

usage: curl -sO https://www.rfc-editor.org/rfc/rfc7541.txt
       python3 tools/gen-hpack-tables.py rfc7541.txt src/h2/hpack_tables.zig
"""
import re, sys
t = open(sys.argv[1]).read()
lines = t.split("\n")
# Page breaks: drop footers/headers.
clean = [l for l in lines if not re.match(r"^(Peon & Ruellan|RFC 7541  )", l) and "\f" not in l]
text = "\n".join(clean)

a = text[text.index("Appendix A.  Static Table Definition"):text.index("Appendix B.  Huffman Code")]
static = []
for m in re.finditer(r"^\s+\| (\d+)\s+\| (\S+)\s+\| ?(.*?)\s*\|\s*$", a, re.M):
    static.append((int(m.group(1)), m.group(2), m.group(3).strip()))
assert [s[0] for s in static] == list(range(1, 62)), static[:3]

b = text[text.index("Appendix B.  Huffman Code"):text.index("Appendix C.  Examples")]
huff = {}
for m in re.finditer(r"^\s+(?:'.'\s+)?\(\s*(\d+)\)\s+\|[01|]+\s+([0-9a-f]+)\s+\[\s*(\d+)\]", b, re.M):
    huff[int(m.group(1))] = (int(m.group(2), 16), int(m.group(3)))
m = re.search(r"EOS \(256\)\s+\|[01|]+\s+([0-9a-f]+)\s+\[\s*(\d+)\]", b)
huff[256] = (int(m.group(1), 16), int(m.group(2)))
assert sorted(huff) == list(range(257)), len(huff)
# Kraft: a complete prefix code sums to exactly 1.
assert sum(2.0 ** -l for _, l in huff.values()) == 1.0

def section(name, nxt):
    i = text.index(name)
    return text[i:text.index(nxt, i)]
vectors = []
for sec, nxt in [("C.3.  Request Examples without Huffman Coding", "C.4.  Request Examples with Huffman"),
                 ("C.4.  Request Examples with Huffman Coding", "C.5.  Response Examples without Huffman"),
                 ("C.5.  Response Examples without Huffman Coding", "C.6.  Response Examples with Huffman"),
                 ("C.6.  Response Examples with Huffman Coding", "Acknowledgments")]:
    s = section(sec, nxt)
    steps = []
    for part in re.split(r"\nC\.\d\.\d\.  ", s)[1:]:
        hexdump = part[part.index("Hex dump of encoded data:"):part.index("Decoding process:")]
        data = "".join(re.findall(r"^\s+((?:[0-9a-f]{2,4} ?)+)\s*\|", hexdump, re.M)).replace(" ", "")
        dec = part[part.index("Decoded header list:"):]
        hdrs = []
        for l in dec.split("\n")[1:]:
            if not l.strip(): 
                if hdrs: break
                continue
            if not l.startswith("   ") or l.startswith("C."): break
            name, _, value = l.strip().partition(": ")
            if l.strip().endswith(":"): name, value = l.strip()[:-1], ""
            hdrs.append((name, value))
        size = int(re.findall(r"Table size:\s+(\d+)", part)[-1])
        steps.append((bytes.fromhex(data), hdrs, size))
    vectors.append((sec.split("  ")[0], steps))

def zs(b): return '"' + "".join("\\x%02x" % c for c in b) + '"'
def zstr(s): return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
o = []
o.append("//! RFC 7541's tables (Appendices A and B) and examples (C.3 to C.6),")
o.append("//! generated from the RFC's text by tools/gen-hpack-tables.py: do not")
o.append("//! edit by hand.\n")
o.append("pub const Entry = struct { name: []const u8, value: []const u8 };\n")
o.append("/// Appendix A: index 1 is `static[0]`.")
o.append("pub const static = [_]Entry{")
for i, n, v in static: o.append("    .{ .name = %s, .value = %s }," % (zstr(n), zstr(v)))
o.append("};\n")
o.append("/// Appendix B: each symbol's code, aligned to the least significant bit,")
o.append("/// and its length in bits. Symbol 256 is EOS.")
o.append("pub const Code = struct { code: u32, len: u8 };")
o.append("pub const huffman = [257]Code{")
for i in range(257): o.append("    .{ .code = 0x%x, .len = %d }," % huff[i])
o.append("};\n")
o.append("pub const Step = struct { block: []const u8, fields: []const Entry, table_size: usize };")
o.append("pub const Example = struct { section: []const u8, steps: []const Step };\n")
o.append("/// Appendices C.3 to C.6: header blocks decoded in turn on one table")
o.append("/// (C.5 and C.6 with a table of 256 bytes), each with its header list")
o.append("/// and the table's size after.")
o.append("pub const examples = [_]Example{")
for name, steps in vectors:
    o.append("    .{ .section = %s, .steps = &.{" % zstr(name))
    for data, hdrs, size in steps:
        o.append("        .{ .block = %s, .table_size = %d, .fields = &.{" % (zs(data), size))
        for n, v in hdrs: o.append("            .{ .name = %s, .value = %s }," % (zstr(n), zstr(v)))
        o.append("        } },")
    o.append("    } },")
o.append("};")
open(sys.argv[2], "w").write("\n".join(o) + "\n")
print("static", len(static), "huffman", len(huff), "examples", [(n, len(s), [len(x[1]) for x in s], [x[2] for x in s]) for n, s in vectors])
