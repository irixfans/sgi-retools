"""What the pointers lead to. Registers and memory cells hold sets of places: image data, a routine's frame or a
call's result. Pointers follow stores, loads, arguments, results, block copies and indirect calls, whatever the
context, so an access through one says how each of its targets is read."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from math import gcd

from .abi import effect
from .access import CALLER_SAVED, LOADS, STORES, WIDEN, _Routine, _transfers
from .bounds import _simm

# a region's tag is a number: a string's hash changes from run to run, and with it the order sets are walked in
FRAME, HEAP = 0, 1
MANY = 64           # a pointer with more targets than this says nothing
ROUNDS = 10         # how far a pointer is carried
ZEROED = 0x100000   # zero-filled data past the image's bytes


def _union(a, b):
    """The value that covers a and b, or None."""
    if a is None or b is None or a[0] != b[0]:
        return a if b is None or b[0] == 'i' else b
    if a[0] == 'i':
        return ('i', a[1], gcd(a[2], b[2]))
    s = a[1] | b[1]
    return ('p', s) if len(s) <= MANY else None


class _Flow(_Routine):
    """One routine run over sets of places; world holds what every routine has put where."""

    def __init__(self, world, addr, start, end):
        super().__init__(world.img, start, end)
        self.world, self.addr = world, addr
        self.loops = set()
        for i in range(start, end):
            w = self.img.words[i]
            op = w >> 26
            if (op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 1) and _simm(w) < 0:
                self.loops.update(range(i + 1 + _simm(w), i + 2))

    def step(self, i, state):
        world, img = self.world, self.img
        regs = dict(state[0])
        w = img.words[i]
        op, rs, rt, rd, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63
        zero = ('p', frozenset({(None, 0, 0)}))
        a, b = (zero if r == 0 else regs.get(r) for r in (rs, rt))
        imm = _simm(w)
        out, dest = None, None
        if op == 0xf:
            dest, out = rt, ('p', frozenset({(None, (w & 0xffff) << 16, 0)}))
        elif op in (8, 9, 0x18, 0x19):
            dest = rt
            if a and a[0] == 'p':
                out = ('p', frozenset(self._moved(p, imm, i in self.loops and rs == rt) for p in a[1]))
            else:
                out = a
        elif op == 0xd:
            dest = rt
            if a and a[0] == 'p':
                out = ('p', frozenset((r, o | w & 0xffff if r else img.canon(o | w & 0xffff), s) for r, o, s in a[1]))
        elif op == 0 and f in (0x21, 0x2d, 0x25) and (not rs or not rt):
            dest, out = rd, b if not rs else a
        elif op == 0 and f in (0x21, 0x2d, 0x23, 0x2f):
            dest, out = rd, self._sum(a, b, f in (0x23, 0x2f))
        elif op == 0 and f in (0, 0x38):
            dest, sa = rd, (w >> 6) & 31
            if sa and (not b or b[0] == 'p' and all(r is None and o < 0x10000 for r, o, _ in b[1])):
                b = regs[rt] = 'i', i, 1       # a number: x * 12 is (x << 2) - x, so the subtraction must know x
            out = ('i', b[1], b[2] << sa) if b and b[0] == 'i' else ('i', i, 1 << sa) if sa else None
        elif (op in LOADS or op in STORES) and a and a[0] == 'p':
            width = LOADS.get(op) or STORES[op]
            places = [(r, o + imm if r else img.canon((o + imm) & 0xffffffff), s) for r, o, s in a[1]]
            for r, o, s in places:
                world.access(self.addr, r, o, s, width)
            if op == 0x2b and b and b[0] == 'p':
                for r, o, s in places:
                    world.store((r, o), b[1])
            if op == 0x23:
                got = set().union(*(world.load(p) for p in places)) if places else set()
                dest, out = rt, ('p', frozenset(got)) if 0 < len(got) <= MANY else None
        if op in LOADS and dest is None:
            dest = rt
        written = effect(w)[1]
        for r in range(1, 32):
            if written >> r & 1:
                regs.pop(r, None)
        if dest:
            if out is None and dest != 29:
                out = 'i', i, 1
            if out is not None:
                regs[dest] = out
        return regs, {}

    def _moved(self, place, imm, stepping):
        """A place plus a constant: in a loop, a pointer that advances itself walks by it."""
        r, o, s = place
        if stepping and not (r and r[0] == FRAME):
            return (r, o, gcd(s, imm)) if imm > 0 else place
        return r, o + imm if r else self.img.canon((o + imm) & 0xffffffff), s

    def _sum(self, a, b, subtract):
        if a and b and a[0] == 'i' and b[0] == 'i':
            return 'i', a[1], a[2] + (-b[2] if subtract else b[2]) if a[1] == b[1] else gcd(a[2], b[2])
        if a and a[0] == 'i' and not subtract:
            a, b = b, a
        if not a or a[0] != 'p':
            return None
        if b and b[0] == 'p':       # a small constant in a register is an offset
            k = next(iter(b[1]))
            if len(b[1]) == 1 and k[0] is None and not k[2] and k[1] < 0x10000:
                return 'p', frozenset(self._moved(p, -k[1] if subtract else k[1], False) for p in a[1])
            return a if len(b[1]) == 1 and k[0] is None else None
        if subtract:
            return None
        by = abs(b[2]) if b else 1
        return 'p', frozenset((r, o, gcd(s, by)) for r, o, s in a[1])

    def _call(self, i, state):
        w = self.img.words[i]
        if w >> 26 == 3:
            targets = [((self.img.base + 4 * i) & 0xf0000000) | (w & 0x3ffffff) << 2]
        else:
            v = state[0].get((w >> 21) & 31)
            targets = [o for r, o, _ in v[1] if r is None] if v and v[0] == 'p' else []
        args = {k: state[0][4 + k][1] for k in range(4) if 4 + k in state[0] and state[0][4 + k][0] == 'p'}
        got = self.world.call((self.addr, i), targets, args)
        regs = {r: v for r, v in state[0].items() if r not in CALLER_SAVED}
        if got:
            regs[2] = 'p', frozenset(got)
        return regs, {}

    _result = _call         # an indirect call is followed like any other

    def run(self):
        entry = {29: ('p', frozenset({((FRAME, self.addr), 0, 0)}))}
        for k in range(4):
            got = self.world.args.get((self.addr, k))
            if got and len(got) <= MANY:
                entry[4 + k] = 'p', frozenset(got)
        states, changes = {self.start: (entry, {})}, defaultdict(int)
        todo, pending = [self.start], iter(range(self.start, self.end))
        while True:
            if not todo:
                i = next((i for i in pending if i not in states and not (i > self.start and _transfers(self.img.words[i - 1]))), None)
                if i is None:
                    for v in self.returns:
                        if v[0] == 'p':
                            self.world.returns[self.addr] |= v[1]
                    return
                states[i] = ({29: entry[29]}, {})
                todo.append(i)
            i = todo.pop()
            for j, s in self._successors(i, states[i]):
                if not self.start <= j < self.end:
                    continue
                if j in states:
                    old = states[j][0]
                    new = dict(old)
                    for r, v in s[0].items():
                        u = _union(old.get(r), v)
                        if u is None:
                            new.pop(r, None)
                        else:
                            new[r] = u
                    if new == old or changes[j] > WIDEN:
                        continue
                    changes[j] += 1
                    states[j] = new, {}
                else:
                    states[j] = s
                todo.append(j)


class _World:
    def __init__(self, img, funcs, lo, edges, block):
        self.img, self.lo, self.block = img, lo, block
        self.blocked = {f for f, _ in block}
        self.edges = edges      # sorted addresses where an object starts
        self.entry = {}
        for addr, _, link in funcs:
            self.entry[addr & 0xffffffff] = self.entry[link & 0xffffffff] = addr
        self.cells, self.args, self.returns = defaultdict(set), defaultdict(set), defaultdict(set)
        self.stored = defaultdict(set)      # region: offsets a pointer was put at
        self.seen, self.copies, self.targets = set(), set(), set()
        self.words = [img.base + 4 * k for k, w in enumerate(img.words) if self.pointer(img.canon(w))]

    def pointer(self, v):
        return self.img.base <= v < self.img.base + self.img.size + ZEROED

    def access(self, routine, region, off, stride, width):
        if routine not in self.blocked:
            self.seen.add((region, off, stride, width))

    def store(self, cell, places):
        have = self.cells[cell]
        if len(have) <= MANY:
            have |= places
        self.stored[cell[0]].add(cell[1])

    def load(self, place):
        region, off, stride = place
        offs = [off]
        if stride:
            k = bisect_right(self.edges, off)
            end = self.edges[k] if region is None and k < len(self.edges) else off + 0x1000
            offs = [o for o in self.stored.get(region, ()) if off <= o < end and not (o - off) % stride]
            if region is None:        # of the image's words, only a pointer can add anything
                step = max(stride, 4)
                held = self.words[bisect_left(self.words, off):bisect_left(self.words, end)]
                offs = set(offs) | {o for o in held if not (o - off) % step}
        got = set()
        for o in offs:
            got |= self.cells.get((region, o), set())
            k = (o - self.img.base) // 4 if region is None else -1
            v = self.img.canon(self.img.words[k]) if 0 <= k < len(self.img.words) and not o % 4 else None
            if v is not None and self.pointer(v):
                got.add((None, v, 0))
                self.targets.add(v)
        return got

    def call(self, site, targets, args):
        got = set()
        for t in targets:
            f = self.entry.get(t & 0xffffffff)
            if f is None:
                continue
            for k, places in args.items():
                have = self.args[f, k]
                if len(have) <= MANY:
                    have |= places
            got |= self.returns[f]
            length = args.get(2)
            if (f, 0) in self.block and (f, 1) in self.block and length and len(length) == 1:
                r, n, _ = next(iter(length))
                if r is None and 0 < n < 0x2000:
                    self._copy(args.get(0, ()), args.get(1, ()), n)
        # a result that is no place in the image is a place of its own, such as a new allocation
        if not any(r is None and o >= self.lo for r, o, _ in got):
            got = got | {((HEAP, site), 0, 0)}
        return got

    def _copy(self, x, y, n):
        """Note two blocks of n bytes that hold the same things; the side in the image is what the other copies."""
        for p in x:
            for q in y:
                for to, frm in ((p, q), (q, p)):
                    # the other side is a frame, an allocation or memory outside the image
                    below = self.img.derived and to[1] < self.img.base
                    if to[0] is not None or below or to[1] >= self.img.base + self.img.size:
                        self.copies.add((to[0], to[1], n, frm[0], frm[1]))
                        for k in range(0, n, 4):
                            held = self.load((frm[0], frm[1] + k, 0))
                            if held:
                                self.store((to[0], to[1] + k), held)


def gather(img, funcs, lo, edges, block):
    """(uses, targets) of one unit: uses is {(address, stride, width, weak)} of the accesses through pointers to image data at
    or past lo, targets the addresses those pointers aim at. funcs is [(address, size, link address)], block the
    (routine, argument) pairs that move blocks and type nothing."""
    world = _World(img, funcs, lo, edges, block)
    flows = []
    for addr, size, _ in funcs:
        start = (addr - img.base) // 4
        flows.append((addr, start, min(start + size // 4, len(img.words))))
    for _ in range(ROUNDS):
        before = len(world.seen), sum(map(len, world.cells.values())), sum(map(len, world.args.values())), sum(map(len, world.returns.values()))
        for addr, start, end in flows:
            _Flow(world, addr, start, end).run()
        if before == (len(world.seen), sum(map(len, world.cells.values())), sum(map(len, world.args.values())), sum(map(len, world.returns.values()))):
            break
    copied = set()
    for region, off, n, to_region, to_off in world.copies:
        copied |= {(to_region, to_off + o - off, s, w) for r, o, s, w in world.seen if r == region and off <= o < off + n}
    # a block read one way after a copy says less than the word or halfword the code reads in place: leave it out there
    held = defaultdict(set)
    for r, o, s, w in world.seen:
        if r is None and not s and w > 1:
            for k in range(w):
                held[o + k].add(w)
    copied = {(r, o, s, w) for r, o, s, w in copied if s or w == 1 or not any(held.get(o + k, set()) - {w} for k in range(w))}
    inside = lambda o: lo <= o < img.base + img.size
    # a stride shorter than the access is an unknown index, which says nothing of the neighbours
    uses = {(o, s if s >= w else 0, w, False) for r, o, s, w in world.seen | copied if r is None and inside(o)}
    targets = {o for o in world.targets if inside(o)}
    for have in (*world.args.values(), *world.cells.values()):
        targets |= {o for r, o, _ in have if r is None and inside(o)}
    return uses, targets
