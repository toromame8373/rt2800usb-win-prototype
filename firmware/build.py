#!/usr/bin/env python3
"""Tiny two-pass 8051 assembler for rt2870-custom.asm.

Supports only the instruction subset used by that source. No external
dependencies (sdcc/as8051 were not installed; this avoids a network
install for a ~400-byte image).

Usage: python3 build.py [rt2870-custom.asm] [rt2870-custom.bin]
Image: code base 0x1000, padded with 0x00 to exactly 4096 bytes.
"""
import re
import sys

BASE = 0x1000
SIZE = 4096


def parse_num(tok, symbols):
    tok = tok.strip()
    if tok in symbols:
        return symbols[tok]
    if tok.upper().startswith("0X"):
        return int(tok, 16)
    return int(tok, 10)


def split_operands(s):
    return [o.strip() for o in s.split(",")] if s.strip() else []


def encode(mnemonic, ops, addr, symbols, final):
    """Return bytes for one instruction. In pass 1 (final=False) label
    values may be placeholders; only the length must be right."""
    m = mnemonic.upper()
    o = [x.upper() if x.upper() in ("A", "C", "DPTR", "@DPTR", "@R0", "R0")
         else x for x in ops]

    def num(tok):
        return parse_num(tok, symbols)

    def rel(target):
        if not final:
            return 0
        r = num(target) - (addr + size)
        if not -128 <= r <= 127:
            raise ValueError(f"relative jump out of range at {addr:#06x}: {r}")
        return r & 0xFF

    # Determine size first (needed by rel()).
    if m in ("RET", "NOP"):
        size = 1
    elif m in ("LJMP", "LCALL"):
        size = 3
    elif m in ("SJMP", "JZ", "JNZ"):
        size = 2
    elif m == "JNB":
        size = 3
    elif m == "CJNE":
        size = 3
    elif m == "MOV":
        if o[0] == "DPTR":
            size = 3
        elif o[1].startswith("#") and o[0] not in ("A", "R0"):
            size = 3  # MOV direct,#imm
        else:
            size = 2
    elif m in ("MOVX", "CLR", "SETB", "INC"):
        size = 1
    elif m in ("ANL", "ORL", "XRL"):
        size = 2
    else:
        raise ValueError(f"unsupported mnemonic: {mnemonic}")

    if m == "RET":
        return bytes([0x22])
    if m == "NOP":
        return bytes([0x00])
    if m in ("LJMP", "LCALL"):
        t = num(o[0]) if final else 0
        return bytes([0x02 if m == "LJMP" else 0x12, t >> 8, t & 0xFF])
    if m in ("SJMP", "JZ", "JNZ"):
        op = {"SJMP": 0x80, "JZ": 0x60, "JNZ": 0x70}[m]
        return bytes([op, rel(o[0])])
    if m == "JNB":
        bit = 0xE7 if o[0].upper() == "ACC.7" else num(o[0])
        return bytes([0x30, bit, rel(o[1])])
    if m == "CJNE":  # CJNE A,#imm,label
        assert o[0] == "A" and o[1].startswith("#")
        return bytes([0xB4, num(o[1][1:]) & 0xFF, rel(o[2])])
    if m == "MOV":
        dst, src = o
        if dst == "DPTR":
            v = num(src[1:])
            return bytes([0x90, v >> 8, v & 0xFF])
        if dst == "A" and src.startswith("#"):
            return bytes([0x74, num(src[1:]) & 0xFF])
        if dst == "A":  # MOV A,direct
            return bytes([0xE5, num(src) & 0xFF])
        if dst == "R0":
            return bytes([0x78, num(src[1:]) & 0xFF])
        if dst == "@R0":
            assert src == "A"
            return bytes([0xF6])
        if src == "A":  # MOV direct,A
            return bytes([0xF5, num(dst) & 0xFF])
        if src.startswith("#"):  # MOV direct,#imm
            return bytes([0x75, num(dst) & 0xFF, num(src[1:]) & 0xFF])
        raise ValueError(f"unsupported MOV form: {ops}")
    if m == "MOVX":
        if o == ["A", "@DPTR"]:
            return bytes([0xE0])
        if o == ["@DPTR", "A"]:
            return bytes([0xF0])
        raise ValueError(f"unsupported MOVX form: {ops}")
    if m == "CLR":
        assert o == ["A"]
        return bytes([0xE4])
    if m == "SETB":
        assert o == ["C"]
        return bytes([0xD3])
    if m == "INC":
        assert o == ["R0"]
        return bytes([0x08])
    if m in ("ANL", "ORL", "XRL"):
        assert o[0] == "A"
        if o[1].startswith("#"):
            op = {"ANL": 0x54, "ORL": 0x44, "XRL": 0x64}[m]
            return bytes([op, num(o[1][1:]) & 0xFF])
        op = {"ORL": 0x45, "XRL": 0x65}.get(m)
        if op is None:
            raise ValueError(f"unsupported {m} form: {ops}")
        return bytes([op, num(o[1]) & 0xFF])
    raise AssertionError(m)


def assemble(src_text):
    symbols = {}
    lines = []
    for raw in src_text.splitlines():
        line = raw.split(";")[0].strip()
        if not line:
            continue
        m = re.match(r"^(\w+)\s+EQU\s+(\S+)$", line, re.IGNORECASE)
        if m:
            symbols[m.group(1)] = parse_num(m.group(2), symbols)
            continue
        lines.append(line)

    # Pass 1: assign label addresses.
    addr = BASE
    parsed = []
    for line in lines:
        while True:
            m = re.match(r"^(\w+):\s*(.*)$", line)
            if not m:
                break
            symbols[m.group(1)] = addr
            line = m.group(2).strip()
            if not line:
                break
        if not line:
            continue
        parts = line.split(None, 1)
        mnemonic = parts[0]
        ops = split_operands(parts[1]) if len(parts) > 1 else []
        if mnemonic.upper() == "ORG":
            addr = parse_num(ops[0], symbols)
            continue
        code = encode(mnemonic, ops, addr, symbols, final=False)
        parsed.append((addr, mnemonic, ops))
        addr += len(code)

    # Pass 2: emit.
    image = bytearray(SIZE)
    end = BASE
    for addr, mnemonic, ops in parsed:
        code = encode(mnemonic, ops, addr, symbols, final=True)
        off = addr - BASE
        if off < 0 or off + len(code) > SIZE:
            raise ValueError(f"code out of image at {addr:#06x}")
        image[off:off + len(code)] = code
        end = max(end, addr + len(code))
    return bytes(image), end - BASE, symbols


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "rt2870-custom.asm"
    dst = sys.argv[2] if len(sys.argv) > 2 else "rt2870-custom.bin"
    with open(src, encoding="utf-8") as f:
        image, code_len, symbols = assemble(f.read())
    assert len(image) == SIZE
    with open(dst, "wb") as f:
        f.write(image)
    print(f"built {dst}: {len(image)} bytes, code {code_len} bytes "
          f"(0x{BASE:04X}-0x{BASE + code_len - 1:04X}), "
          f"zero padding {SIZE - code_len} bytes")


if __name__ == "__main__":
    main()
