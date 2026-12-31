"""The zero-filled memory that follows a unit's bytes: the region its file declares, or the one its code zeroes by
calling a routine whose stores all write $zero with constant bounds."""
from .binary import M64, MASK32, _ALU, _SHIFTS, _sx32
from .bounds import _simm
from .regions import _decode

STORES = {0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x3f}     # sb sh swl sw sdl sdr swr sd
REACH = 24          # instructions before a call in which its arguments are built
ALIGN = 16          # a zeroed region that starts this close past the last byte is the one that follows it


def _zeroing(words, low, high):
    """True when the routine in words [low, high) stores, and every store of it writes $zero."""
    rts = [(w >> 16) & 31 for w in words[low:high] if w >> 26 in STORES]
    return bool(rts) and not any(rts)


def constants(words, run, mask):
    """{register: value} after the straight run of the words at run: what they build from constants."""
    reg = {0: 0}
    for i in run:
        w = words[i]
        op, rs, rt, rd, fn = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63
        new, dest = None, _decode(w)[1]
        if op == 0xf:
            new, dest = _sx32((w & 0xffff) << 16) & mask, rt
        elif op in (8, 9, 0x18, 0x19):
            new, dest = (reg[rs] + _simm(w)) & mask if rs in reg else None, rt
        elif op in (0xc, 0xd):
            new, dest = (reg[rs] & (w & 0xffff) if op == 0xc else reg[rs] | (w & 0xffff)) if rs in reg else None, rt
        elif op == 0 and fn in _SHIFTS:
            new, dest = _SHIFTS[fn](reg[rt], (w >> 6) & 31) & mask if rt in reg else None, rd
        elif op == 0 and fn in _ALU:
            new, dest = _ALU[fn](reg[rs], reg[rt]) & mask if rs in reg and rt in reg else None, rd
        if dest:
            reg.pop(dest, None)
            if new is not None:
                reg[dest] = new
    return reg


def region(img, funcs):
    """(low, high) of the zero-filled data after img's bytes, in the unit's spelling, or None when nothing shows one.
    funcs is [(start offset, size)]."""
    end = img.base + img.size
    wide = img.base >> 32 != 0
    mask = M64 if wide else MASK32
    fold = (lambda a: a) if wide else (lambda a: a & 0x1fffffff)        # kseg0 and kseg1 name the same memory
    declared = img.unit.bss
    high = declared['address'] + declared['length'] if declared else end
    words = img.words
    zero = {s for s, z in funcs if _zeroing(words, s // 4, (s + z) // 4)}
    for s, z in funcs:
        for i in range(s // 4, (s + z) // 4 - 1):
            w = words[i]
            if w >> 26 != 3 or img.offset(((img.base + 4 * i + 4) & ~0x0fffffff | (w & 0x3ffffff) << 2) & mask) not in zero:
                continue
            reg = constants(words, [*range(max(s // 4, i - REACH), i), i + 1], mask)      # and the delay slot
            if 4 in reg and 5 in reg and 0 <= fold(reg[4]) - fold(end) < ALIGN and 0 < reg[5] < 1 << 29:
                high = max(high, end + fold(reg[4]) - fold(end) + reg[5])
    return (end, high) if high > end else None
