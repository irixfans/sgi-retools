"""The width of every data byte the code reads or writes. Each routine is run over its control flow with registers that
are a constant, an argument, a call's result or a stack address, plus a stride when the address walks; accesses through
an argument are carried to the callers that pass an address, and through a block copy to what was copied. apply() gives those bytes data rows of the width the instructions use."""
from bisect import bisect_left
from collections import defaultdict
from math import gcd

from .abi import effect
from .bounds import _simm

LOADS = {0x20: 1, 0x24: 1, 0x21: 2, 0x25: 2, 0x23: 4, 0x27: 4, 0x30: 4, 0x31: 4, 0x34: 8, 0x35: 8, 0x37: 8}
STORES = {0x28: 1, 0x29: 2, 0x2b: 4, 0x38: 4, 0x39: 4, 0x3c: 8, 0x3d: 8, 0x3f: 8}
TYPES = {1: 'unsigned char', 2: 'unsigned short', 4: 'unsigned int', 8: 'unsigned long long'}
CALLER_SAVED = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 31)
FAR = 0x2000            # past this an offset from an argument is not a field
WIDEN = 16              # changes of one instruction's state before what still changes is forgotten
COPY = 'copy'             # a use's weak flag when only a copy of the block was read that way
ROUNDS = 8              # call depth accesses are carried through
KEPT = ('void', 'char[')        # pointers and text are typed already


def _join(a, b):
    """The value that covers a and b: (sym, offset, stride), or ('idx', origin, factor) for an unknown index."""
    if a == b:
        return a
    if a == (None, 0, 0) and b[0] is not None and b[0] != 'idx':       # a null is no other object
        return b
    if b == (None, 0, 0) and a[0] is not None and a[0] != 'idx':
        return a
    if a[0] == 'idx' or b[0] == 'idx' or a[0] != b[0]:
        return None
    return a[0], min(a[1], b[1]), gcd(a[2], b[2], abs(a[1] - b[1]))


def _merge(old, new, widen):
    regs, slots = ({k: v for k, v in ((k, _join(x[k], y[k])) for k in x.keys() & y.keys()) if v is not None} for x, y in zip(old, new))
    if widen:
        regs, slots = ({k: v for k, v in m.items() if o.get(k) == v} for m, o in ((regs, old[0]), (slots, old[1])))
    return regs, slots


def _add(a, b, sign=1):
    """a + b, or a - b with sign -1, or None."""
    if a[0] == 'idx' and b[0] == 'idx':
        return ('idx', a[1], a[2] + sign * b[2]) if a[1] == b[1] else ('idx', a[1], gcd(a[2], b[2]))
    if b[0] is None and b[2] == 0 and not (sign > 0 and a[0] == 'idx'):      # an index plus a base is below
        return None if a[0] == 'idx' else (a[0], (a[1] + sign * b[1]) & 0xffffffff if a[0] is None else a[1] + sign * _signed(b[1]), a[2])
    if sign > 0 and a[0] is None and a[2] == 0 and b[0] != 'idx':
        return _add(b, a)
    if b[0] == 'idx' and a[0] != 'idx':
        return a[0], a[1], gcd(a[2], b[2])
    if sign > 0 and a[0] == 'idx':
        return b[0], b[1], gcd(a[2], b[2])
    return None


def _transfers(w):
    """True for a branch or jump, which has a delay slot."""
    op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
    return (op in (2, 3, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 1 and rt in (0, 1, 2, 3, 0x10, 0x11)
            or op in (0x11, 0x12) and rs == 8 or op == 0 and w & 63 in (8, 9))


def _signed(v):
    return v - (1 << 32) if v & 0x80000000 else v


class _Routine:
    sealed = False      # code nothing reaches does not join back into code something does
    cells = {}          # address: the one constant address the image stores there

    def __init__(self, img, start, end):
        self.img, self.start, self.end = img, start, end
        self.accesses = {}      # instruction index: (value, width, stored register or loaded register, is store)
        self.calls = {}         # instruction index: (target address, {argument: value})
        self.bases = set()      # constants built from a lui: where an object starts
        self.returns = set()    # the values v0 holds at a return
        self.stores = {}        # instruction index: (fixed address, value) of a word stored there

    def step(self, i, state):
        """The state after word i."""
        img = self.img
        regs, slots = dict(state[0]), dict(state[1])
        w = img.words[i]
        op, rs, rt, rd, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63
        zero = (None, 0, 0)
        a, b = (zero if r == 0 else regs.get(r) for r in (rs, rt))
        out, dest = None, None
        if op == 0xf:
            dest, out = rt, (None, (w & 0xffff) << 16, 0)
            self.bases.add(out[1])
        elif op in (8, 9, 0x18, 0x19):
            dest = rt
            if a is not None:
                out = _add(a, (None, _simm(w) & 0xffffffff, 0))
                if a[0] is None and a[2] == 0 and a[1] in self.bases and not a[1] & 0xffff:
                    self.bases.add(out[1])
        elif op == 0xd:
            dest = rt
            if a is not None and a[0] is None and a[2] == 0:
                out = (None, a[1] | w & 0xffff, 0)
                if a[1] in self.bases:
                    self.bases.add(out[1])
        elif op == 0 and f in (0x21, 0x2d, 0x25, 0x23, 0x2f) and (f != 0x25 or not rs or not rt):
            dest = rd
            if f in (0x23, 0x2f):
                out = _add(a, b, -1) if a is not None and b is not None else None
            elif a is None or b is None:
                known = a if b is None else b
                if known is not None:           # a pointer plus an index nothing is known of
                    out = ('idx', known[1], known[2]) if known[0] == 'idx' else (known[0], known[1], 1)
            else:
                out = _add(a, b)
        elif op == 0 and f in (0, 0x38):
            sa = (w >> 6) & 31
            dest = rd
            if b is not None and b[0] == 'idx':
                out = 'idx', b[1], b[2] << sa
            elif b is not None and b[0] is None and b[2] == 0:
                out = None, (b[1] << sa) & 0xffffffff, 0
            elif sa:
                out = 'idx', i, 1 << sa
        elif op in LOADS or op in STORES:
            width = LOADS.get(op) or STORES[op]
            if a is not None and a[0] != 'idx':
                at = _add(a, (None, _simm(w) & 0xffffffff, 0))
                if at[0] == 'sp':
                    if op in STORES and width == 4:
                        if b is None:
                            slots.pop(at[1], None)
                        else:
                            slots[at[1]] = b
                    elif op == 0x23:
                        dest, out = rt, slots.get(at[1])
                else:
                    self.accesses[i] = (at, width, rt, op in STORES)
                    if at[0] is None and not at[2] and width == 4:
                        if op in STORES:
                            self.stores[i] = at[1], b
                        elif img.canon(at[1]) in self.cells:
                            dest, out = rt, (None, self.cells[img.canon(at[1])], 0)
            if op in LOADS and dest is None:
                dest = rt
        elif op == 3:
            self.calls[i] = (((img.base + 4 * i) & 0xf0000000) | (w & 0x3ffffff) << 2, {})

        written = effect(w)[1]
        for r in range(1, 32):
            if written >> r & 1:
                regs.pop(r, None)
        if dest:
            if out is None and dest != 29:
                out = 'idx', i, 1
            if out is None:
                regs.pop(dest, None)
            else:
                regs[dest] = out
        return regs, slots

    def _call(self, i, state):
        """Note the arguments a call passes and forget what it may change."""
        self.calls[i] = (self.calls[i][0], {k: state[0][4 + k] for k in range(4) if 4 + k in state[0] and state[0][4 + k][0] != 'idx'})
        return self._result(i, state)

    def _result(self, i, state):
        regs = {r: v for r, v in state[0].items() if r not in CALLER_SAVED}
        regs[2] = ('r', i), 0, 0
        return regs, state[1]

    def entry(self):
        return {4 + k: (('a', k), 0, 0) for k in range(4)}

    def run(self):
        entry = {29: ('sp', 0, 0)}
        entry.update(self.entry())
        states, changes = {self.start: (entry, {})}, defaultdict(int)
        self.states = states
        todo, pending = [self.start], iter(range(self.start, self.end))
        reached = ()
        while True:
            if not todo:        # code only a jump table reaches starts with nothing known but the frame
                i = next((i for i in pending if i not in states and not (i > self.start and _transfers(self.img.words[i - 1]))), None)
                if i is None:
                    return self
                if self.sealed:
                    reached = set(states)
                states[i] = ({}, {})
                todo.append(i)
            i = todo.pop()
            for j, s in self._successors(i, states[i]):
                if not self.start <= j < self.end or j in reached:
                    continue
                if j in states:
                    new = _merge(states[j], s, changes[j] > WIDEN)
                    if new == states[j]:
                        continue
                    changes[j] += 1
                    states[j] = new
                else:
                    states[j] = s
                todo.append(j)

    def _successors(self, i, state):
        w = self.img.words[i]
        op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
        if not _transfers(w):
            return [(i + 1, self.step(i, state))]
        here = self.step(i, state)
        slot = self.step(i + 1, here) if i + 1 < self.end else here
        if op == 3 or op == 0 and w & 63 == 9:
            if op == 3:
                return [(i + 2, self._call(i, slot))]
            return [(i + 2, self._result(i, slot))]
        if op == 0:
            if rs == 31 and 2 in slot[0]:
                self.returns.add(slot[0][2])
            return []
        if op == 2:
            return [(((w & 0x3ffffff) - ((self.img.base & 0x0fffffff) >> 2)), slot)]
        likely = op in (0x14, 0x15, 0x16, 0x17) or op == 1 and rt in (2, 3) or op in (0x11, 0x12) and rt & 2
        out = [(i + 1 + _simm(w), slot)]
        if not (op in (4, 0x14) and rs == rt):
            out.append((i + 2, here if likely else slot))
        return out

    def facts(self):
        """[(value, width, weak)] of the accesses. A load that is only stored again, and that store, say how the bytes
        were moved, not what they are: weak."""
        copies = set()
        for i, (_, _, rt, store) in self.accesses.items():
            if store or not rt:
                continue
            for j in range(i + 1, min(i + 8, self.end)):
                uses, defs = effect(self.img.words[j])
                if uses >> rt & 1:
                    s = self.accesses.get(j)
                    if s and s[3] and s[2] == rt:
                        copies |= {i, j}
                    break
                if defs >> rt & 1:
                    break
        return [(at, width, i in copies) for i, (at, width, _, _) in sorted(self.accesses.items())]


def _cells(img, routines):
    """{address: constant} of the words every store to gives the same address of the image, nulls aside."""
    held = defaultdict(set)
    for r in routines:
        for addr, value in r.stores.values():
            if value != (None, 0, 0):
                held[img.canon(addr)].add(value)
    out = {}
    for addr, values in held.items():
        v = next(iter(values))
        if len(values) == 1 and v is not None and v[0] is None and not v[2] and img.base <= img.canon(v[1]) < img.base + img.size:
            out[addr] = v[1]
    return out


def gather(img, funcs, declared=None):
    """(uses, bases, block) of one unit: uses is {(address, stride, width, weak)} of the accesses at addresses the code works
    out, stride 0 for one place, and bases the addresses it builds. funcs is [(address, size, link address)], declared
    {address: {argument: [(offset, width)]}} from the prototypes, block the (routine, argument) pairs that move
    blocks."""
    runs, entry = {}, {}
    for addr, size, link in funcs:
        start = (addr - img.base) // 4
        runs[addr] = _Routine(img, start, min(start + size // 4, len(img.words))).run()
        entry[addr & 0xffffffff] = entry[link & 0xffffffff] = addr
    cells = _cells(img, runs.values())     # a table reached through a global is read at the widths of its loads
    for addr, r in list(runs.items()):
        if any(not store and at[0] is None and width == 4 and img.canon(at[1]) in cells for at, width, _, store in r.accesses.values()):
            again = _Routine(img, r.start, r.end)
            again.cells = cells
            runs[addr] = again.run()
    uses, bases, summary = set(), set(), defaultdict(set)
    block = set()
    alias = {}      # (routine, call): (value, length) the call's result holds a copy of
    returns = {}    # routine: (argument, offset, length) its result is a copy of

    def note(owner, at, stride, width, weak):
        sym, off = at
        if sym is not None and sym[0] == 'r':
            copy = alias.get((owner, sym[1]))
            if copy is None or not 0 <= off < copy[1]:
                return
            sym, off = copy[0][0], copy[0][1] + off
        if sym is None:
            uses.add((img.canon(off & 0xffffffff), stride, width, weak))
        elif sym != 'sp' and sym[0] == 'a' and -FAR < off < FAR:
            summary[owner].add((sym[1], off, stride, width, weak))
    for addr, args in (declared or {}).items():
        summary[addr] |= {(k, off, 0, width, False) for k, fields in args.items() for off, width in fields}
    facts = {addr: r.facts() for addr, r in runs.items()}
    for addr, r in runs.items():
        bases |= {img.canon(a) for a in r.bases}
        for (sym, off, stride), width, weak in facts[addr]:
            note(addr, (sym, off), stride, width, weak)
    for _ in range(ROUNDS):
        # a routine that steps through one argument by bytes and by words moves blocks: its walk types nothing
        block = {(f, k) for f, s in summary.items() for k in {x[0] for x in s}
                 if {1} < {x[3] for x in s if x[0] == k and x[2]}}
        before = len(uses), sum(map(len, summary.values())), len(alias), len(returns)
        for addr, r in runs.items():
            for i, (target, args) in r.calls.items():
                callee = entry.get(target)
                if callee in returns:
                    k, off, length = returns[callee]
                    if k in args:
                        alias[addr, i] = (args[k][0], args[k][1] + off), length
                # bcopy and memcpy: two blocks and a constant length; a call's result takes the other side's layout
                size = args.get(2)
                if (callee, 0) in block and (callee, 1) in block and size and size[0] is None and 0 < size[1] < FAR:
                    for x, y in ((0, 1), (1, 0)):
                        if x in args and y in args and args[x][0] is not None and args[x][0][0] == 'r' and \
                                (args[y][0] is None or args[y][0][0] == 'a'):
                            alias[addr, args[x][0][1]] = (args[y][0], args[y][1]), size[1]
                for k, off, stride, width, weak in list(summary.get(callee, ())):
                    if k not in args or stride and (callee, k) in block:
                        continue
                    sym, base, step = args[k]
                    note(addr, (sym, base + off), gcd(step, stride), width, weak)
            for (sym, off, stride), width, weak in facts[addr]:
                note(addr, (sym, off), stride, width, weak)
            for sym, off, _ in r.returns:
                copy = sym is not None and sym[0] == 'r' and alias.get((addr, sym[1]))
                if copy and copy[0][0] is not None and copy[0][0][0] == 'a' and not off:
                    returns[addr] = copy[0][0][1], copy[0][1], copy[1]
        if before == (len(uses), sum(map(len, summary.values())), len(alias), len(returns)):
            break
    return uses, bases, block


def items(uses, lo, hi, edges, closed):
    """{address: width} of the items in [lo, hi). A walk repeats up to the next of edges (sorted); closed(address,
    width) says a row there is not to be retyped. Where two accesses disagree the direct one beats a walk, a real use
    beats a copy and a wider one beats bytes; two direct uses of different widths above a byte leave it unknown."""
    found = defaultdict(set)        # (address, width): the ranks that claim it
    for addr, stride, width, weak in uses:
        if not lo <= addr < hi:
            continue
        step = max(stride, width) if stride else 0
        end = next((e for e in edges if e > addr), hi) if stride else addr + width
        for a in range(addr, min(end, hi) - width + 1, step or width):
            if not a % width and not closed(a, width):
                # a block read only after a copy ranks with a walk: under a direct use, over bytes, never a conflict
                found[(a, width)].add((False, True) if weak == COPY and width > 1 else (bool(weak), bool(stride)))
    out, taken, unknown = {}, {}, set()
    for (a, width), ranks in sorted(found.items(), key=lambda kv: (min(kv[1]), -kv[0][1], kv[0][0])):
        over = {taken[x] for x in range(a, a + width) if x in taken}
        if not over:
            out[a] = width
            taken.update({x: (a, width, min(ranks)) for x in range(a, a + width)})
        else:
            unknown |= {b for b, w, rank in over if width > 1 and w > 1 and w != width and rank == min(ranks) == (False, False)}
    return {a: w for a, w in out.items() if a not in unknown}


def _runs(found, lo, hi):
    """[(address, size, width)] of the maximal runs of items of one width inside [lo, hi)."""
    out = []
    for a in sorted(a for a in found if lo <= a and a + found[a] <= hi):
        w = found[a]
        if out and out[-1][2] == w and out[-1][0] + out[-1][1] == a:
            out[-1][1] += w
        else:
            out.append([a, w, w])
    return [tuple(x) for x in out]


def _cut_strings(img, uses, starts, targets):
    """Word slots holding a short string that a byte walk reads, where only the walk's own advanced pointer (targets)
    lands inside: that is no object's start, and would leave the string one byte long."""
    out, wide = [], {x for a, _, width, _ in uses if width > 1 for x in range(a, a + width)}
    for a in sorted({a for a, stride, width, _ in uses if stride == width == 1 and not a % 4}):
        word = img.data[a - img.base:a - img.base + 4]
        inner = range(a + 1, a + 4)
        if not wide & {a, *inner} and len(word) == 4 and word[0] and not word[-1] and _texts(word) and not any(word[word.index(0):]) \
                and any(x in targets for x in inner) and not any(x in starts for x in inner):
            out.append(a)
    return out


def _join_rows(rows, starts):
    """One table from placeholder rows that abut, agree in width and have no object starting between them."""
    out = []
    for r in sorted(rows, key=lambda r: int(r['address']['address'], 16)):
        p = out[-1] if out else None
        at = int(r['address']['address'], 16)
        typ = r['type'].partition('[')[0]
        if (p and r.get('accessed') and p.get('accessed') and r['name_kind'] == p['name_kind'] == 'placeholder' and at not in starts
                and p['type'].partition('[')[0] == typ and int(p['address']['address'], 16) + int(p['size'], 16) == at
                and p.get('writable') == r.get('writable')):
            size = int(p['size'], 16) + int(r['size'], 16)
            out[-1] = dict(p, size='0x%x' % size, type='%s[%d]' % (typ, size // next(w for w, t in TYPES.items() if t == typ)))
        else:
            out.append(r)
    return out


def _texts(data):
    """Whether the bytes are nothing but NUL-terminated strings, as short as one character."""
    return data[-1:] == b'\0' and all(c == 0 or 32 <= c < 127 or c in (9, 10, 13, 27) for c in data)


def _slots(addr, data):
    """Whether data, from its first word boundary, is 4-byte slots that are each zero or a NUL-padded string of any
    Latin-1 characters, the first a string. Bytes before the boundary must be zero."""
    head = -addr % 4
    words = [data[i:i + 4] for i in range(head, len(data), 4)]
    short = lambda w: not w[-1] and all(c < 128 or c >= 0xa0 for c in w) and b'\0' not in w.rstrip(b'\0')
    return bool(words) and not any(data[:head]) and not (len(data) - head) % 4 and any(words[0]) and all(map(short, words))


def pad(doc, ready, refs, pointed=()):
    """Mark the bytes that need no swap: all zeros, the tail a string leaves before a word boundary, and the strings too
    short to have a row that follow another string.
    pointed is {(segment, address)} of the pointers' targets and the pointer words."""
    for unit, img in ready:
        seg = unit.segment
        ends = [int(f['address']['address'], 16) + int(f['size'], 16) for f in doc['functions']
                if f['address']['segment'] == seg and f.get('size')] if img is not None else []
        if not ends:
            continue
        mine = sorted((r for r in doc['data'] if r['address']['segment'] == seg), key=lambda r: int(r['address']['address'], 16))
        aimed = sorted(a for s, a in pointed if s == seg)
        used = lambda a, e: bisect_left(aimed, a) != bisect_left(aimed, e)
        at, text, fresh = max(ends), False, []
        for r in mine + [None]:
            a = int(r['address']['address'], 16) if r else img.base + img.size
            e = a + int(r['size'], 16) if r else a
            spans = [(at, a, None)] if at < a else []
            if r and r['type'].startswith('unsigned char') and r['name_kind'] == 'placeholder':
                spans.append((a, e, r))
            for x, y, row in spans:
                zero = not any(img.data[x - img.base:y - img.base])
                tail = text and y - x < 4 and not y % 4
                if y <= img.base + img.size and (zero or tail) and not (tail and not zero and used(x, y)):
                    if row is None:
                        row = {'address': {'segment': seg, 'address': '0x%x' % x}, 'size': '0x%x' % (y - x), 'name': 'pad_%08x' % x,
                               'name_kind': 'placeholder'}
                        fresh.append(row)
                    row.update(type='char[%d]' % (y - x), padding=True)
                    row.pop('accessed', None)
                    text = img.derived and text and zero        # zeros do not end a run of strings
                elif text and y <= img.base + img.size and (_texts(img.data[x - img.base:y - img.base]) or img.derived and _slots(x, img.data[x - img.base:y - img.base])):
                    if row is None:
                        row = {'address': {'segment': seg, 'address': '0x%x' % x}, 'size': '0x%x' % (y - x), 'name': 'str_%08x' % x,
                               'name_kind': 'placeholder'}
                        fresh.append(row)
                    row.update(type='char[%d]' % (y - x))
                    row.pop('accessed', None)
                else:
                    text = False
            if r:
                read = img.derived and r['type'].startswith('unsigned char') and r.get('accessed') and _texts(img.data[a - img.base:e - img.base])
                text = read or r['type'].startswith('char[') and (img.derived and text or not r.get('padding'))
                at = max(at, e)
        doc['data'] += fresh
    doc['data'].sort(key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))


def apply(doc, ready, refs, pointed=(), declared=None, follow=False):
    """Retype the data rows of the code file from the accesses, splitting a row whose parts differ and adding rows for
    accessed bytes that have none. ready is [(unit, image)], pointed {(segment, address)} of other objects' starts. A
    row the accesses prove carries accessed: true. follow fills only what that left, with what chains of pointers reach."""
    from . import pointsto       # it builds on this module's routine walk
    rows = defaultdict(list)
    for r in doc['data']:
        rows[r['address']['segment']].append(r)
    for unit, img in ready:
        seg = unit.segment
        if img is None or img.base >> 32:
            continue
        funcs = [(int(f['address']['address'], 16), int(f['size'], 16), int(f.get('link_address') or f['address']['address'], 16))
                 for f in doc['functions'] if f['address']['segment'] == seg and f.get('size')]
        if not funcs:
            continue
        uses, bases, block = gather(img, funcs, declared)
        mine = sorted(rows[seg], key=lambda r: int(r['address']['address'], 16))
        span = lambda r: (int(r['address']['address'], 16), int(r['address']['address'], 16) + int(r['size'], 16))
        lo, hi = max(a + z for a, z, _ in funcs), img.base + img.size
        # with follow, pointed are the pointer words: fields of records a walk runs across, not where objects start
        edges = sorted(bases | {a for s, a in pointed if s == seg and not (follow and img.derived)} | {span(r)[0] for r in mine if r['name_kind'] != 'placeholder'} | {hi})
        shut, cut = set(), []
        edges = sorted(set(edges) | {span(r)[0] for r in mine if r['type'].startswith('char[')})        # a walk ends at text
        for r in mine:
            if r['name_kind'] == 'own' or r['type'].startswith(KEPT):
                shut.update(range(*span(r)))
        if follow:
            uses, targets = pointsto.gather(img, funcs, lo, edges, block)
            cut = _cut_strings(img, uses, edges, targets)
            edges = sorted(set(edges) | targets)
            shut.update(x for r in mine if r.get('accessed') for x in range(*span(r)))
            shut.update(x for s, a in pointed if s == seg for x in range(a, a + 4))
        covered = {x for r in mine for x in range(*span(r))}
        cut = [a for a in cut if not any(x in shut or x in covered for x in range(a, a + 4))]
        shut.update(x for a in cut for x in range(a, a + 4))
        found = items(uses, lo, hi, edges, lambda a, w: any(x in shut for x in range(a, a + w)))
        out = []

        def row(a, size, typ, name, kind, accessed):
            n = size // next(w for w, t in TYPES.items() if t == typ)
            r = {'address': {'segment': seg, 'address': '0x%x' % a}, 'size': '0x%x' % size,
                 'type': typ if n == 1 else '%s[%d]' % (typ, n), 'name': name, 'name_kind': kind}
            flag = refs[seg].writable(a, size, False) if seg in refs else None
            if flag is not None:
                r['writable'] = flag
            if accessed:
                r['accessed'] = True
            out.append(r)
        for a in cut:
            flag = refs[seg].writable(a, 4, True) if seg in refs else None
            r = {'address': {'segment': seg, 'address': '0x%x' % a}, 'size': '0x4', 'type': 'char[4]', 'name': 'str_%08x' % a,
                 'name_kind': 'placeholder'}
            out.append(r if flag is None else dict(r, writable=flag))
        for r in mine:
            a, e = span(r)
            typ = r['type'].partition('[')[0]
            runs = _runs(found, a, e)
            if r['name_kind'] == 'own' or r['type'].startswith(KEPT) or typ not in TYPES.values() or not runs:
                out.append(r)
                continue
            old = next(w for w, t in TYPES.items() if t == typ)
            at = a
            pieces = []
            for b, n, w in runs + [(e, 0, 0)]:
                if b > at:          # what no access shows keeps what was known of it, where whole elements are left
                    up, down = min(at + -at % old, b), b - b % old
                    down = max(down, up)
                    pieces += [(x, y - x, t, False) for x, y, t in ((at, up, 'unsigned char'), (up, down, typ), (down, b, 'unsigned char')) if y > x]
                if n:
                    pieces.append((b, n, TYPES[w], True))
                at = b + n
            for b, n, t, seen in pieces:
                name = r['name'] if b == a else 'data_%08x' % b if r['name_kind'] == 'placeholder' else '%s_%x' % (r['name'], b - a)
                row(b, n, t, name, r['name_kind'], seen)
        free = {a: w for a, w in found.items() if not any(x in covered for x in range(a, a + w))}
        for a, n, w in _runs(free, lo, hi):
            row(a, n, TYPES[w], 'data_%08x' % a, 'placeholder', True)
        rows[seg] = _join_rows(out, set(edges))
    doc['data'] = sorted((r for rs in rows.values() for r in rs), key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))
