#!/usr/bin/env python3
"""Verification for rt2870-custom.bin.

1. Image size is exactly 4096 bytes.
2. Vector slots decode to LJMP/RET as intended.
3. A minimal 8051 interpreter (only the opcodes this firmware uses)
   executes the command-entry path for cmds 0x72, 0x52, 0x54, 0x50
   (on/off), 0x56 and unknown 0x99, asserting mailbox-release writes
   (0x0414=0x80, 0x7013=0, 0x7025 bit0 by token) and LED writes.
4. Originality: longest common byte substring between this image
   (zero padding excluded) and the genuine firmware's first 4096
   bytes, if that file is available locally. Only the length and the
   offset in OUR image are reported; no genuine bytes are printed.

Usage: python3 verify.py [rt2870-custom.bin] [genuine_rt2870.bin]
"""
import os
import sys

BASE = 0x1000
FAILURES = []


def check(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))
    if not cond:
        FAILURES.append(name)


class CPU:
    """Minimal 8051 interpreter for the opcode subset in the source."""

    def __init__(self, image):
        self.code = image
        self.ram = bytearray(256)
        self.xdata = {}
        self.a = 0
        self.c = 0
        self.dptr = 0
        self.r0 = 0
        self.pc = BASE
        self.stack = []
        self.xwrites = []  # (addr, value) trace

    def fetch(self):
        b = self.code[self.pc - BASE]
        self.pc += 1
        return b

    def xread(self, addr):
        return self.xdata.get(addr, 0)

    def xwrite(self, addr, val):
        self.xdata[addr] = val & 0xFF
        self.xwrites.append((addr, val & 0xFF))

    def rel_jump(self, cond):
        r = self.fetch()
        if r >= 0x80:
            r -= 0x100
        if cond:
            self.pc += r

    def run_until_ret(self, max_steps=10000):
        """Run until a RET with an empty stack (return to ROM)."""
        for _ in range(max_steps):
            op = self.fetch()
            if op == 0x00:      # NOP
                pass
            elif op == 0x02:    # LJMP
                self.pc = (self.fetch() << 8) | self.fetch()
            elif op == 0x12:    # LCALL
                target = (self.fetch() << 8) | self.fetch()
                self.stack.append(self.pc)
                self.pc = target
            elif op == 0x22:    # RET
                if not self.stack:
                    return
                self.pc = self.stack.pop()
            elif op == 0x30:    # JNB bit,rel (only ACC.7 used)
                bit = self.fetch()
                assert bit == 0xE7, f"unexpected bit {bit:#x}"
                self.rel_jump(not (self.a & 0x80))
            elif op == 0x60:    # JZ
                self.rel_jump(self.a == 0)
            elif op == 0x70:    # JNZ
                self.rel_jump(self.a != 0)
            elif op == 0x80:    # SJMP
                self.rel_jump(True)
            elif op == 0xB4:    # CJNE A,#imm,rel
                imm = self.fetch()
                self.c = 1 if self.a < imm else 0
                self.rel_jump(self.a != imm)
            elif op == 0x74:    # MOV A,#imm
                self.a = self.fetch()
            elif op == 0xE5:    # MOV A,direct
                self.a = self.ram[self.fetch()]
            elif op == 0xF5:    # MOV direct,A
                self.ram[self.fetch()] = self.a
            elif op == 0x75:    # MOV direct,#imm
                d = self.fetch()
                self.ram[d] = self.fetch()
            elif op == 0x90:    # MOV DPTR,#imm16
                self.dptr = (self.fetch() << 8) | self.fetch()
            elif op == 0x78:    # MOV R0,#imm
                self.r0 = self.fetch()
            elif op == 0xF6:    # MOV @R0,A
                self.ram[self.r0] = self.a
            elif op == 0x08:    # INC R0
                self.r0 = (self.r0 + 1) & 0xFF
            elif op == 0xE0:    # MOVX A,@DPTR
                self.a = self.xread(self.dptr)
            elif op == 0xF0:    # MOVX @DPTR,A
                self.xwrite(self.dptr, self.a)
            elif op == 0x54:    # ANL A,#imm
                self.a &= self.fetch()
            elif op == 0x44:    # ORL A,#imm
                self.a |= self.fetch()
            elif op == 0x64:    # XRL A,#imm
                self.a ^= self.fetch()
            elif op == 0x45:    # ORL A,direct
                self.a |= self.ram[self.fetch()]
            elif op == 0x65:    # XRL A,direct
                self.a ^= self.ram[self.fetch()]
            elif op == 0xE4:    # CLR A
                self.a = 0
            elif op == 0xD3:    # SETB C
                self.c = 1
            else:
                raise AssertionError(f"unimplemented opcode {op:#04x} "
                                     f"at {self.pc - 1:#06x}")
        raise AssertionError("step limit exceeded (possible infinite loop)")


def send_command(cpu, cmd, token, arg0=0, arg1=0):
    """Preset the mailbox as the host driver would, enter via the
    0x1009 vector slot, run to RET. Returns the XDATA write trace."""
    cpu.xdata[0x0414] = 0x80        # command pending
    cpu.xdata[0x7012] = token
    cpu.xdata[0x0404] = cmd
    cpu.xdata[0x7010] = arg0
    cpu.xdata[0x7011] = arg1
    cpu.xdata[0x7013] = 1           # OWNER claimed by host
    cpu.xwrites = []
    cpu.pc = 0x1009
    cpu.stack = []
    cpu.run_until_ret()
    return list(cpu.xwrites)


def check_release(name, writes, token, notify_before):
    check(f"{name}: 0x0414=0x80 written", (0x0414, 0x80) in writes)
    check(f"{name}: OWNER 0x7013=0 written", (0x7013, 0x00) in writes)
    notify = [v for a, v in writes if a == 0x7025]
    if token == 0xFF:
        check(f"{name}: token 0xFF -> no 0x7025 notify write", not notify)
    else:
        check(f"{name}: token {token:#04x} -> 0x7025 bit0 set",
              bool(notify) and (notify[-1] & 1) == 1,
              f"writes={notify}, before={notify_before:#04x}")


def longest_common_substring(a, b):
    """Suffix automaton over b; returns (length, offset_in_a)."""
    link = [-1]
    length = [0]
    nxt = [{}]
    last = 0
    for ch in b:
        cur = len(length)
        length.append(length[last] + 1)
        link.append(0)
        nxt.append({})
        p = last
        while p != -1 and ch not in nxt[p]:
            nxt[p][ch] = cur
            p = link[p]
        if p == -1:
            link[cur] = 0
        else:
            q = nxt[p][ch]
            if length[p] + 1 == length[q]:
                link[cur] = q
            else:
                clone = len(length)
                length.append(length[p] + 1)
                link.append(link[q])
                nxt.append(dict(nxt[q]))
                while p != -1 and nxt[p].get(ch) == q:
                    nxt[p][ch] = clone
                    p = link[p]
                link[q] = link[cur] = clone
        last = cur
    best = best_end = 0
    v = run = 0
    for i, ch in enumerate(a):
        if ch in nxt[v]:
            v = nxt[v][ch]
            run += 1
        else:
            while v != -1 and ch not in nxt[v]:
                v = link[v]
            if v == -1:
                v = run = 0
                continue
            run = length[v] + 1
            v = nxt[v][ch]
        if run > best:
            best, best_end = run, i
    return best, best_end - best + 1


def main():
    bin_path = sys.argv[1] if len(sys.argv) > 1 else "rt2870-custom.bin"
    genuine_path = sys.argv[2] if len(sys.argv) > 2 else None
    image = open(bin_path, "rb").read()

    check("image size == 4096", len(image) == 4096, f"{len(image)} bytes")
    code = image.rstrip(b"\x00")
    print(f"      code (non-padding) length: {len(code)} bytes")

    # Vector slots: (slot addr, expected kind)
    slots = [(0x1000, "RET"), (0x1003, "LJMP"), (0x1006, "LJMP"),
             (0x1009, "LJMP"), (0x100C, "LJMP"), (0x100F, "LJMP"),
             (0x1012, "LJMP"), (0x1015, "LJMP"), (0x1018, "LJMP"),
             (0x101C, "LJMP"), (0x101F, "LJMP"), (0x1022, "LJMP"),
             (0x1025, "LJMP")]
    for addr, kind in slots:
        op = image[addr - BASE]
        want = 0x22 if kind == "RET" else 0x02
        detail = kind
        if kind == "LJMP":
            target = (image[addr - BASE + 1] << 8) | image[addr - BASE + 2]
            detail = f"LJMP {target:#06x}"
            check(f"vector {addr:#06x} target inside image",
                  BASE <= target < BASE + len(code), detail)
        check(f"vector {addr:#06x} is {kind}", op == want, detail)
    check("pad byte 0x101B is NOP", image[0x101B - BASE] == 0x00)

    cpu = CPU(image)
    cpu.xdata[0x7025] = 0x00

    # No command pending -> immediate RET, no writes.
    cpu.xdata[0x0414] = 0x00
    cpu.xwrites = []
    cpu.pc = 0x1009
    cpu.stack = []
    cpu.run_until_ret()
    check("no pending command -> RET with no XDATA writes",
          cpu.xwrites == [])

    # cmd 0x72 BOOT_SIGNAL, token 0 (as our driver sends).
    w = send_command(cpu, 0x72, token=0x00)
    check_release("cmd 0x72", w, 0x00, 0x00)
    check("cmd 0x72: args stored at RAM 0x54/0x55",
          cpu.ram[0x54] == 0 and cpu.ram[0x55] == 0)

    # cmd 0x52 LED_AG_CONF, token 0xFF (as our driver sends).
    cpu.xdata[0x7025] = 0x00
    w = send_command(cpu, 0x52, token=0xFF, arg0=0x11, arg1=0x22)
    check_release("cmd 0x52", w, 0xFF, 0x00)
    check("cmd 0x52: args stored at RAM 0x46/0x47",
          cpu.ram[0x46] == 0x11 and cpu.ram[0x47] == 0x22)

    # cmd 0x50 LED on (ARG1=0x20), token 0xFF, polarity still 0.
    w = send_command(cpu, 0x50, token=0xFF, arg0=0x02, arg1=0x20)
    check_release("cmd 0x50 on", w, 0xFF, 0x00)
    check("cmd 0x50 on: XDATA 0x0228 bit0 = 1",
          cpu.xread(0x0228) & 1 == 1, f"0x0228={cpu.xread(0x0228):#04x}")
    check("cmd 0x50 on: XDATA 0x0229 mask bit0 = 1",
          cpu.xread(0x0229) & 1 == 1, f"0x0229={cpu.xread(0x0229):#04x}")

    # cmd 0x50 LED off (ARG1=0x00).
    w = send_command(cpu, 0x50, token=0xFF, arg0=0x02, arg1=0x00)
    check_release("cmd 0x50 off", w, 0xFF, 0x00)
    check("cmd 0x50 off: XDATA 0x0228 bit0 = 0",
          cpu.xread(0x0228) & 1 == 0, f"0x0228={cpu.xread(0x0228):#04x}")

    # cmd 0x54 LED_POLARITY with ARG0 bit2 set, then LED on -> inverted.
    w = send_command(cpu, 0x54, token=0xFF, arg0=0x04, arg1=0x00)
    check_release("cmd 0x54", w, 0xFF, 0x00)
    w = send_command(cpu, 0x50, token=0xFF, arg0=0x02, arg1=0x20)
    check("cmd 0x50 on + polarity bit2: XDATA 0x0228 bit0 = 0 (inverted)",
          cpu.xread(0x0228) & 1 == 0, f"0x0228={cpu.xread(0x0228):#04x}")
    # Restore polarity 0; re-drive on polarity change alone.
    w = send_command(cpu, 0x54, token=0xFF, arg0=0x00, arg1=0x00)
    check("cmd 0x54 polarity cleared while on: 0x0228 bit0 back to 1",
          cpu.xread(0x0228) & 1 == 1, f"0x0228={cpu.xread(0x0228):#04x}")

    # cmd 0x56 STATUS write + LED reflect.
    w = send_command(cpu, 0x56, token=0xFF, arg0=0x01, arg1=0xAB)
    check_release("cmd 0x56", w, 0xFF, 0x00)
    check("cmd 0x56: STATUS 0x7018/0x7019 written",
          cpu.xread(0x7018) == 0x01 and cpu.xread(0x7019) == 0xAB)

    # Unknown cmd 0x99, token 0x00: must still release + notify.
    cpu.xdata[0x7025] = 0x00
    w = send_command(cpu, 0x99, token=0x00, arg0=0x55, arg1=0x66)
    check_release("cmd 0x99 (unknown)", w, 0x00, 0x00)
    check("cmd 0x99: recorded at RAM 0x60-0x62",
          cpu.ram[0x60] == 0x99 and cpu.ram[0x61] == 0x55
          and cpu.ram[0x62] == 0x66)

    # Predicate slot returns carry=1.
    cpu.pc = 0x1018
    cpu.stack = []
    cpu.c = 0
    cpu.run_until_ret()
    check("predicate 0x1018 returns carry=1", cpu.c == 1)

    # Originality vs genuine first 4096 bytes (length only reported).
    if genuine_path and os.path.exists(genuine_path):
        genuine = open(genuine_path, "rb").read()[:4096]
        n, off = longest_common_substring(code, genuine)
        print(f"      longest common substring with genuine first 4096B: "
              f"{n} bytes (at offset {off} / addr {BASE + off:#06x} "
              f"in our image)")
        check("originality: longest common substring <= 8 bytes", n <= 8,
              f"{n} bytes")
    else:
        print("      originality check skipped (genuine file not given)")

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {FAILURES}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
