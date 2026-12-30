"""Every instruction that takes a given constant, or stores into a given range: how each routine builds bus addresses
and which of them write a buffer a device reads. Constants are followed within a routine, as access.py follows them."""
from .abi import effect
from .access import STORES, _Routine, _add, _transfers
from .bounds import _simm


def _states(img, start, end):
    """{word index: (registers, stack slots) before it}, delay slots included."""
    run = _Routine(img, start, end).run()
    states = dict(run.states)
    for i in sorted(run.states):
        if _transfers(img.words[i]) and i + 1 < end and i + 1 not in states:
            states[i + 1] = run.step(i, run.states[i])
    return run, states


def _known(regs, r):
    v = regs.get(r) if r else (None, 0, 0)
    return v[1] if v is not None and v[0] is None and v[2] == 0 else None


def sites(img, funcs, value=None, ranges=()):
    """[(address, routine address, kind, detail)] in address order. funcs is [(address, size)]. kind: build (the lui of
    value's high half), combine (or, addu or xor takes value), store-value (value is stored), pass (value is an argument
    of a call), store-at (a store at a constant base in one of ranges [(low, high)); detail is the address)."""
    out = []
    for addr, size in funcs:
        start = (addr - img.base) // 4
        run, states = _states(img, start, min(start + size // 4, len(img.words)))
        for i in range(start, min(start + size // 4, len(img.words))):
            w = img.words[i]
            op, rs, rt, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, w & 63
            at = img.base + 4 * i
            if value is not None and op == 0xf and (w & 0xffff) == value >> 16 and value >> 16:
                out.append((at, addr, 'build', ''))
            if i not in states:
                continue
            regs = states[i][0]
            if value is not None:
                used = effect(w)[0]
                if any(used >> r & 1 and _known(regs, r) == value for r in range(1, 32)):
                    if op == 0 and f in (0x21, 0x25, 0x26, 0x2d):
                        out.append((at, addr, 'combine', ''))
                    elif op in STORES and _known(regs, rt) == value:
                        out.append((at, addr, 'store-value', ''))
            if op in STORES and rs != 29:
                base = regs.get(rs)
                if base is not None and base[0] is None:
                    to = (base[1] + _simm(w)) & 0xffffffff
                    if any(lo <= to < hi for lo, hi in ranges):
                        out.append((at, addr, 'store-at', '0x%x' % to))
        if value is not None:
            for i, (target, _) in sorted(run.calls.items()):
                if i not in states:
                    continue
                after = run.step(i + 1, run.step(i, states[i]))[0]
                for k in range(4):
                    if _known(after, 4 + k) == value:
                        out.append((img.base + 4 * i, addr, 'pass', 'a%d to 0x%x' % (k, target)))
    return sorted(out)
