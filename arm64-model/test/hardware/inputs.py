#!/usr/bin/env python3
# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Write inputs for record.c: every instruction of the model, each with many operands and states.

    python3 -B inputs.py [COUNT]    COUNT cases of each instruction (1000)

The output is the same each time. Where the architecture lets a processor choose, or where the access
would fault, there is no case: a pair that loads one register twice or writes back to a register that it
transfers, a stack pointer that isn't a multiple of 16 under a load or store, and unaligned addresses.
"""
import random
import sys

MASK = (1 << 64) - 1
SLOT = 0x200000000800
PAGE = 0x200000000000
WINDOW = 0x300000001000
WINDOW_BYTES = 256
EDGES = [0, 1, 2, 7, 8, 15, 16, 31, 32, 63, 64, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF,
         0x80000000, 0xFFFFFFFF, 1 << 32, (1 << 63) - 1, 1 << 63, MASK - 1, MASK]


class Case:
    def __init__(self, r):
        self.r = r
        self.x = {}
        self.sp = None
        self.memory = None

    def value(self):
        kind = self.r.randrange(4)
        if kind == 0:
            return self.r.choice(EDGES)
        x = self.r.getrandbits(64)
        if kind == 1:
            return x
        x >>= self.r.randrange(64)
        return x if kind == 2 else -x & MASK

    def reg(self, stack=False):
        """A register for a field where 31 is the zero register, or with `stack` the stack pointer."""
        n = 31 if self.r.randrange(8) == 0 else self.r.randrange(31)
        if n != 31:
            self.x.setdefault(n, self.value())
        elif stack and self.sp is None:
            self.sp = self.value()
        return n

    def same(self, a, b):
        """Now and then the operands are equal, so that flags see a zero."""
        if a in self.x and b in self.x and self.r.randrange(8) == 0:
            self.x[a] = self.x[b]

    def base(self, offset, reach, but=()):
        """A base register from which `offset` leads into the window, to `reach` bytes there."""
        at = WINDOW + 8 * self.r.randrange((WINDOW_BYTES - reach) // 8 + 1)
        self.memory = [self.value() for _ in range(WINDOW_BYTES // 8)]
        n = 31 if self.r.randrange(4) == 0 else self.r.choice([i for i in range(31) if i not in but])
        address = at - offset
        if n == 31:
            if address % 16:
                address += 8 if at + 8 + reach <= WINDOW + WINDOW_BYTES else -8
            self.sp = address
            return n
        if self.r.randrange(4) == 0:  # a tag, which Linux lets the processor ignore
            address = (address & ~(0xFF << 56)) | self.r.getrandbits(8) << 56
        self.x[n] = address & MASK
        return n

    def target(self, bits):
        """A distance in words: to near by, or as far as the field reaches, where nothing is mapped."""
        if self.r.randrange(2):
            return self.r.choice([i for i in range(-512, 512) if i]) & (1 << bits) - 1
        while True:
            far = self.r.getrandbits(bits)
            if far:
                return far


def arithmetic_immediate(base, flags):
    def make(c):
        rn = c.reg(stack=True)
        rd = c.reg(stack=not flags)
        imm = c.r.choice([0, 1, 0x7FF, 0x800, 0xFFF, c.r.getrandbits(12)])
        if flags and rn in c.x and c.r.randrange(8) == 0:
            c.x[rn] = imm
        return base | imm << 10 | rn << 5 | rd
    return make


def shifted(base):
    def make(c):
        rd, rn, rm = c.reg(), c.reg(), c.reg()
        c.same(rn, rm)
        amount = 0 if c.r.randrange(3) == 0 else c.r.randrange(64)
        return base | rm << 16 | amount << 10 | rn << 5 | rd
    return make


def extended(base, flags):
    def make(c):
        rn = c.reg(stack=True)
        rd = c.reg(stack=not flags)
        rm = c.reg()
        c.same(rn, rm)
        return base | rm << 16 | c.r.randrange(8) << 13 | c.r.randrange(5) << 10 | rn << 5 | rd
    return make


def move(base):
    return lambda c: base | c.r.randrange(4) << 21 | c.r.choice([0, 1, 0xFFFF, c.r.getrandbits(16)]) << 5 | c.reg()


def logical_immediate(base, flags):
    def make(c):
        rn = c.reg()
        rd = c.reg(stack=not flags)
        size = c.r.choice([2, 4, 8, 16, 32, 64])
        ones = c.r.randrange(size - 1)  # one less than their number; all ones isn't a mask
        imms = ones if size == 64 else (-2 * size & 0x3F) | ones
        return base | (size == 64) << 22 | c.r.randrange(64) << 16 | imms << 10 | rn << 5 | rd
    return make


def one(base):
    def make(c):
        imm = c.r.choice([0, 1, 31, 0x7FF, 0x800, 0xFFF, c.r.getrandbits(12)])
        rn = c.base(8 * imm, 8)
        rt = c.reg()
        return base | imm << 10 | rn << 5 | rt
    return make


def pair(base, load):
    def make(c):
        index = c.r.randrange(1, 4)
        imm = c.r.choice([-64, -1, 0, 1, 63, c.r.randrange(-64, 64)])
        rt, rt2 = c.reg(), c.reg()
        while load and rt == rt2:
            rt2 = c.reg()
        rn = c.base(0 if index == 1 else 8 * imm, 16, but=() if index == 2 else (rt, rt2))
        return base | index << 23 | (imm & 0x7F) << 15 | rt2 << 10 | rn << 5 | rt
    return make


def zero_branch(base):
    def make(c):
        rt = c.reg()
        if rt != 31 and c.r.randrange(2):
            c.x[rt] = c.r.choice([0, 1 << c.r.randrange(64)])
        return base | c.target(19) << 5 | rt
    return make


def bit_branch(base):
    def make(c):
        bit = c.r.randrange(64)
        return base | bit >> 5 << 31 | (bit & 31) << 19 | c.target(14) << 5 | c.reg()
    return make


def ret(c):
    rn = c.r.randrange(31)
    c.x[rn] = PAGE + 4 * c.r.choice([i for i in range(1024) if PAGE + 4 * i != SLOT])
    if c.r.randrange(2):
        c.x[rn] |= c.r.getrandbits(8) << 56
    return 0xD65F0000 | rn << 5


# By the names of the model's constructors; A64Compare.lean refuses a recording that lacks one.
FORMS = {
    "addImm": arithmetic_immediate(0x91000000, False),
    "subImm": arithmetic_immediate(0xD1000000, False),
    "addReg": shifted(0x8B000000),
    "subReg": shifted(0xCB000000),
    "movZ": move(0xD2800000),
    "movK": move(0xF2800000),
    "ldr": one(0xF9400000),
    "str": one(0xF9000000),
    "b": lambda c: 0x14000000 | c.target(26),
    "bl": lambda c: 0x94000000 | c.target(26),
    "ret": ret,
    "addsImm": arithmetic_immediate(0xB1000000, True),
    "subsImm": arithmetic_immediate(0xF1000000, True),
    "addsReg": shifted(0xAB000000),
    "subsReg": shifted(0xEB000000),
    "andReg": shifted(0x8A000000),
    "orrReg": shifted(0xAA000000),
    "eorReg": shifted(0xCA000000),
    "andsReg": shifted(0xEA000000),
    "bCond": lambda c: 0x54000000 | c.target(19) << 5 | c.r.randrange(16),
    "cbz": zero_branch(0xB4000000),
    "cbnz": zero_branch(0xB5000000),
    "addExt": extended(0x8B200000, False),
    "subExt": extended(0xCB200000, False),
    "addsExt": extended(0xAB200000, True),
    "subsExt": extended(0xEB200000, True),
    "tbz": bit_branch(0x36000000),
    "tbnz": bit_branch(0x37000000),
    "andImm": logical_immediate(0x92000000, False),
    "orrImm": logical_immediate(0xB2000000, False),
    "eorImm": logical_immediate(0xD2000000, False),
    "andsImm": logical_immediate(0xF2000000, True),
    "stp": pair(0xA8000000, False),
    "ldp": pair(0xA8400000, True),
}
BRANCHES = {"b", "bl", "ret", "bCond", "cbz", "cbnz", "tbz", "tbnz"}


def case(name, number):
    c = Case(random.Random(f"{name} {number}"))
    word = FORMS[name](c)
    c.x.setdefault(c.r.randrange(31), c.value())  # one that the instruction may well not name
    state = [f"x{n}={v:016x}" for n, v in sorted(c.x.items())]
    if c.sp is not None:
        state.append(f"sp={c.sp:016x}")
    state += [f"nzcv={c.r.randrange(16):x}", f"pc={SLOT:016x}"]
    kind = "memory" if c.memory else "control" if name in BRANCHES else "integer"
    memory = "-"
    if c.memory:
        memory = f"{WINDOW:x}:" + b"".join(w.to_bytes(8, "little") for w in c.memory).hex()
    return "\t".join([f"{name}-{number}", kind, name, "-", f"{word:08x}", " ".join(state), memory])


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    for name in FORMS:
        for number in range(count):
            print(case(name, number))


if __name__ == "__main__":
    main()
