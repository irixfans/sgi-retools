#!/usr/bin/env python3
"""A three-case switch whose bound check has another compare in its delay slot, assembled by hand.

Usage: synthetic.py OUT.bin   (load at 0x88000000, the routine is at its start)
"""
import struct
import sys

BASE = 0x88000000
AT, V0, A0, A1, A2, T7, RA = 1, 2, 4, 5, 6, 15, 31


def i_type(op, rs, rt, imm):
    return op << 26 | rs << 21 | rt << 16 | imm & 0xFFFF


def r_type(rs, rt, rd, shamt, funct):
    return rs << 21 | rt << 16 | rd << 11 | shamt << 6 | funct


def jr(rs):
    return r_type(rs, 0, 0, 0, 8)


CASES, DEFAULT, TABLE = 10, 16, 18
words = [
    i_type(0x0B, A0, AT, 3),                       # sltiu at, a0, 3
    i_type(0x04, AT, 0, DEFAULT - 2),              # beqz at, default
    i_type(0x0B, A1, A2, 1),                       # sltiu a2, a1, 1 (delay slot, not the bound)
    r_type(0, A0, T7, 2, 0),                       # sll t7, a0, 2
    i_type(0x0F, 0, AT, BASE >> 16),               # lui at, %hi(table)
    r_type(AT, T7, AT, 0, 0x21),                   # addu at, at, t7
    i_type(0x23, AT, T7, TABLE * 4),               # lw t7, %lo(table)(at)
    0,
    jr(T7),
    0,
]
for value in (10, 11, 12):
    words += [jr(RA), i_type(9, 0, V0, value)]
words += [jr(RA), i_type(9, 0, V0, 0)]
words += [BASE + 4 * (CASES + 2 * n) for n in range(3)]
assert len(words) == TABLE + 3

with open(sys.argv[1], "wb") as out:
    out.write(struct.pack(f">{len(words)}I", *words))
