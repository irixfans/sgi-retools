"""Rows of a code map that are pieces of one routine: a branch from one row into the middle of another, and rows after
a computed jump that nothing else reaches."""
from bisect import bisect

from . import binary, jumptables, prepare, settle, units
from .bounds import _simm


def _branch(img, i):
    """The byte offset the branch or j at word i goes to, else None."""
    w = img.words[i]
    op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
    if op == 2:
        return img.offset28((w & 0x3ffffff) << 2, 4 * i)
    if op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 1 and rt in (0, 1, 2, 3, 0x10, 0x11, 0x12, 0x13) or op == 0x11 and rs == 8:
        return 4 * (i + 1 + _simm(w))
    return None


def _runs_off(words, lo, hi):
    """True when control leaves the words [lo, hi) past their end: no jr, j, b or eret ends them, padding aside."""
    ends = lambda w: w >> 26 == 2 or w >> 26 == 0 and w & 63 == 8 or w >> 16 == 0x1000
    while hi - lo > 2 and not words[hi - 1] and not ends(words[hi - 2]):
        hi -= 1
    return hi - lo < 2 or not (ends(words[hi - 2]) or words[hi - 1] == 0x42000018)


def find(an, doc, rows, alone=False):
    """[{segment, kind, address, target}] over doc's routines. rows are its pointer rows. kind is 'middle' (the
    instruction at address goes into the middle of the row that starts before target), 'falls' (the row that ends at
    address runs on into the one at target, which nothing else reaches) or 'unreached' (the row at
    target follows a computed jump at address, and no call, jump or sure pointer reaches it)."""
    out = []
    ready = [(unit, prepare(unit, None, alone)) for unit, _ in units(an, alone)]
    settle([img for _, img in ready if img])
    for unit, img in ready:
        if img is None:
            continue
        seg = unit.segment
        funcs = sorted((img.locate(int(f['address']['address'], 16)), int(f['size'], 16), f.get('kind')) for f in doc['functions']
                       if f['address']['segment'] == seg and f.get('size'))
        if not funcs:
            continue
        starts = [s for s, _, _ in funcs]
        spans = [(s // 4, (s + z) // 4, kind == 'tail') for s, z, kind in funcs]
        executed = img.flow.learn([(a, b) for a, b, _ in spans], {a for a, _, _ in spans}, jumptables.blocks(spans))
        reached, computed = set(), {}
        for s, z, _ in funcs:
            for i in range(s // 4, (s + z) // 4):
                if i not in executed:
                    continue
                w = img.words[i]
                if w >> 26 == 3:
                    reached.add(img.offset28((w & 0x3ffffff) << 2, 4 * i))
                if w >> 26 == 0 and w & 63 == 8 and (w >> 21) & 31 != 31 and any(       # a switch: the jr takes a loaded address
                        img.words[k] >> 26 in (0x23, 0x27, 0x37) and (img.words[k] >> 16) & 31 == (w >> 21) & 31 for k in range(max(0, i - 4), i)):
                    computed[s] = i
                to = _branch(img, i)
                if to is None or s <= to < s + z:
                    continue
                k = bisect(starts, to) - 1
                if k >= 0 and starts[k] < to < starts[k] + funcs[k][1]:
                    out.append({'segment': seg, 'kind': 'middle', 'address': hex(img.base + 4 * i), 'target': hex(img.base + to)})
                reached.add(to)
        reached |= {img.locate(int(p['target_row'], 16)) for p in rows if p['sure'] and p['segment'] == seg and p['target_kind'] == 'routine'}
        reached |= {o for o, _ in img.vector_slots} | img.vector_starts
        for k, (s, z, _) in enumerate(funcs[:-1]):
            if funcs[k + 1][0] == s + z and s + z not in reached and _runs_off(img.words, s // 4, (s + z) // 4):
                out.append({'segment': seg, 'kind': 'falls', 'address': hex(img.base + s), 'target': hex(img.base + s + z)})
        at = None       # the computed jump that the unbroken run of rows follows
        for k, (s, z, _) in enumerate(funcs):
            if at is not None and funcs[k - 1][0] + funcs[k - 1][1] == s and s not in reached \
                    and not any(binary.is_prologue(img.words[i]) for i in range(s // 4, (s + z) // 4)):
                out.append({'segment': seg, 'kind': 'unreached', 'address': hex(img.base + 4 * at), 'target': hex(img.base + s)})
            else:
                at = computed.get(s)
    return out
