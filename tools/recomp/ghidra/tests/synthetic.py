"""Indirect calls that pass a stack buffer or a sign-extended halfword.

    python3 synthetic.py DIR      writes calls.bin, calls.tsv and variadics.tsv there
"""
import pathlib
import struct
import sys

ZERO, AT, V0, A0, A1, A2, S0, S2, T8, GP, SP, RA = 0, 1, 2, 4, 5, 6, 16, 18, 24, 28, 29, 31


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

signed = out / "signed"
signed.mkdir(exist_ok=True)
words = [daddiu(SP, SP, -32), sd(SP, RA, 24), sd(SP, S0, 16), move(S0, A1), jalr(A0), move(A0, ZERO)]
# dsll32 and dsra32 by 16 preserve the sign of the low halfword.
words += [0x00022c3c, jalr(S0), 0x0005243f, ld(SP, S0, 16), ld(SP, RA, 24), RA << 21 | 8, daddiu(SP, SP, 32)]
(signed / "calls.bin").write_bytes(struct.pack(f">{len(words)}I", *words))
(signed / "calls.tsv").write_text("88000010\t0\n8800001c\t1\n")
(signed / "variadics.tsv").write_text("")
