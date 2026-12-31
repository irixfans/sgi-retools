"""Two calls through pointers in a loop; the second passes a stack buffer set in its delay slot.

    python3 synthetic.py DIR      writes calls.bin, calls.tsv and variadics.tsv there
"""
import pathlib
import struct
import sys

ZERO, AT, V0, A0, A1, A2, S2, T8, GP, SP, RA = 0, 1, 2, 4, 5, 6, 18, 24, 28, 29, 31


def itype(op):
    return lambda rs, rt, imm: op << 26 | rs << 21 | rt << 16 | imm & 0xFFFF


ld, sd, addiu, daddiu, bne = map(itype, (55, 63, 9, 25, 5))


def move(rd, rs):
    return rs << 21 | rd << 11 | 45


def jalr(rs):
    return rs << 21 | RA << 11 | 9


words = [daddiu(SP, SP, -48), sd(SP, RA, 40), move(S2, A0), addiu(ZERO, A2, 6)]
loop = len(words)
words += [ld(GP, AT, -0x7A40), move(A0, ZERO), jalr(AT), move(A1, S2)]
words += [ld(GP, T8, -0x7A38), move(A0, ZERO), move(A1, S2), jalr(T8), daddiu(SP, A2, 0)]
words += [bne(V0, ZERO, loop - len(words) - 1), 0, ld(SP, RA, 40), RA << 21 | 8, daddiu(SP, SP, 48)]

out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
(out / "calls.bin").write_bytes(struct.pack(f">{len(words)}I", *words))
calls = [f"{0x88000000 + 4 * n:x}\t3\n" for n, w in enumerate(words) if w >> 26 == 0 and w & 63 == 9]
(out / "calls.tsv").write_text("".join(calls))
(out / "variadics.tsv").write_text("")
