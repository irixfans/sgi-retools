"""Pointer-to-struct types carried from the few places the facts declare one. A parameter, result, call result,
global or struct member that holds the same pointer gets the same type, and void * or unknown-word slots are narrowed
to it. A parameter takes a type from its callers only when every direct call (jal or tail j) passes that type; calls
through a register are not followed."""
import re
from collections import defaultdict

from . import prepare, protos, settle, units
from .access import LOADS, STORES, _Routine, _add, _transfers
from .bounds import _simm

ROUNDS = 12         # call and load depth a type is carried through
LW, SW = 0x23, 0x2b
NULL = (None, 0, 0)


def _origin(v):
    """The slot a value is the unchanged pointer of, or None."""
    return v[0][1] if v is not None and type(v[0]) is tuple and v[0][0] == 'o' and v[1] == 0 and v[2] == 0 else None


def _end(members):
    return members[-1][1] + members[-1][2] * members[-1][3]


class _Typed(_Routine):
    """One routine run with every value remembering which slot it came from."""
    sealed = True

    def __init__(self, img, start, end, key, world):
        super().__init__(img, start, end)
        self.key, self.world = key, world

    def entry(self):
        return {4 + k: (('o', ('p',) + self.key + (k,)), 0, 0) for k in range(4)}

    def slot(self, i, state):
        """The global or member a load or store at word i reaches, or None."""
        w = self.img.words[i]
        rs = (w >> 21) & 31
        base = NULL if rs == 0 else state[0].get(rs)
        if base is None or base[0] == 'idx':
            return None
        at = _add(base, (None, _simm(w) & 0xffffffff, 0))
        if at[0] is None:
            return self.world.global_at(self.key[0], at[1])
        if type(at[0]) is tuple and at[0][0] == 'o':
            return self.world.member_at(at[0][1], at[1])
        return None

    def step(self, i, state):
        regs, slots = super().step(i, state)
        w = self.img.words[i]
        rt = (w >> 16) & 31
        if w >> 26 == LW and rt and (w >> 21) & 31 != 29:
            slot = self.slot(i, state)
            if slot:
                regs[rt] = ('o', slot), 0, 0
            elif self.world.past_end(state[0].get((w >> 21) & 31), w):
                # An index that is still the constant of the path that never loads: nothing, so a later index can supply.
                regs[rt] = NULL
        elif w >> 26 == 0 and w & 63 in (0x21, 0x2d):       # index + table base, which access.py forgets in this order
            a, b = state[0].get((w >> 21) & 31), state[0].get(rt)
            if a and b and a[0] == 'idx' and b[0] is None and b[2] == 0:
                regs[(w >> 11) & 31] = None, b[1], a[2]
        return regs, slots

    def _result(self, i, state):
        regs, slots = super()._result(i, state)
        target = self.calls[i][0] if i in self.calls else None
        regs[2] = ('o', ('c',) + self.key + (i, target)), 0, 0
        return regs, slots


class _World:
    def __init__(self, header, rows):
        """rows is {segment: [(address, size, row)]} of the data list."""
        self.header, self.rows, self.types = header, rows, {}

    def global_at(self, segment, address):
        for lo, size, row in self.rows.get(segment, ()):
            # Words merged into one row for their width may be unrelated, so only a pointer or a declared array is a slot.
            if lo <= address < lo + size and (size <= 4 or '*' in row['type']):
                return ('g', segment, lo)
        return None

    def past_end(self, base, word):
        """True when a load is at a constant offset beyond the struct its typed base points at."""
        if base is None or type(base[0]) is not tuple or base[0][0] != 'o':
            return False
        at = _add(base, (None, _simm(word) & 0xffffffff, 0))
        members = self.header.layout(self.types.get(at[0][1]))
        return bool(members) and at[2] == 0 and at[1] >= _end(members)

    def member_at(self, slot, offset):
        tag = self.types.get(slot)
        for name, at, width, count, _ in (self.header.layout(tag) or ()) if tag else ():
            if at <= offset < at + width * count:
                return ('f', tag, at)
        return None


def _narrowable(spec, stars, word=('undefined4',)):
    """True for void *, or a word nothing gave a type."""
    return stars == 1 and spec == ['void'] or stars == 0 and ' '.join(spec) in word


def _struct(spec, stars, header):
    spec = header.flat(spec)
    return spec[1] if stars == 1 and spec and spec[0] == 'struct' else None


def _anchors(protos_, rows, header):
    """(types, fixed) from what the facts declare: slot -> struct tag, and the slots no type may be derived for."""
    types, fixed = {}, set()

    def note(slot, spec, stars, narrow):
        tag = _struct(spec, stars, header)
        if tag:
            types[slot] = tag
        elif not narrow:
            fixed.add(slot)
    for key, proto in protos_.items():
        for k, p in enumerate(proto.params[:4]):
            note(('p',) + key + (k,), p.spec, p.stars, not p.func and _narrowable(p.spec, p.stars))
        note(('r',) + key, proto.ret.spec, proto.ret.stars, _narrowable(proto.ret.spec, proto.ret.stars))
    for segment, got in rows.items():
        for lo, _, row in got:
            spec = re.findall(r'\w+', row['type'].split('[')[0])
            stars = row['type'].count('*')
            note(('g', segment, lo), spec, stars, _narrowable(spec, stars, ('undefined4', 'unsigned int')))
    for tag in header.bodies:
        for _, at, _, _, (spec, stars) in header.layout(tag) or ():
            note(('f', tag, at), spec, stars, stars == 1 and spec == ['void'])
    return types, fixed


def _runs(world, imgs, funcs):
    """Each routine run, with the states of its delay slots."""
    for segment, img in imgs.items():
        for addr, size in funcs[segment]:
            start = (addr - img.base) // 4
            end = min(start + size // 4, len(img.words))
            run = _Typed(img, start, end, (segment, addr), world)
            run.run()
            states = dict(run.states)
            for i in sorted(run.states):
                if _transfers(img.words[i]) and i + 1 < end and i + 1 not in states:
                    states[i + 1] = run.step(i, run.states[i])
            yield segment, addr, size, img, run, states, end


def _mixed(world, imgs, funcs):
    """{struct tag: {(offset, width): [instruction address]}} of the loads and stores through a typed pointer whose
    width is not that of the field at the offset."""
    out = defaultdict(lambda: defaultdict(list))
    for _, _, _, img, _, states, _ in _runs(world, imgs, funcs):
        for i in sorted(states):
            w = img.words[i]
            width, rs = LOADS.get(w >> 26) or STORES.get(w >> 26), (w >> 21) & 31
            base = width and states[i][0].get(rs)
            if not base or type(base[0]) is not tuple or base[0][0] != 'o':
                continue
            tag, offset = world.types.get(base[0][1]), _add(base, (None, _simm(w) & 0xffffffff, 0))[1]
            for _, at, size, count in world.header.leaves(tag) or ():
                if at <= offset < at + size * count and (width != size or (offset - at) % size):
                    out[tag]['0x%x' % offset, width].append('0x%x' % (img.base + 4 * i))
    return out


def _edges(world, imgs, funcs, arity):
    """(equal, sites, returns) of one pass: slot pairs that hold one pointer, {parameter: {argument slot, None for
    anything else}} over every call, and {result: the same} over every return."""
    starts = {seg: {a for a, _ in f} for seg, f in funcs.items()}
    equal, sites, returns = set(), defaultdict(set), defaultdict(set)

    def source(v):
        return () if v == NULL else (_origin(v),)
    for segment, addr, size, img, run, states, end in _runs(world, imgs, funcs):
        for i in sorted(states):
            w = img.words[i]
            op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
            if op == SW and rs != 29 and rt:
                held = _origin(states[i][0].get(rt))
                to = run.slot(i, states[i])
                if held and to:
                    equal.add((held, to))
            target = (((img.base + 4 * i) & 0xf0000000) | (w & 0x3ffffff) << 2) if op in (2, 3) else None
            jr = op == 0 and w & 63 == 8 and rs == 31
            if not (jr or target in starts[segment] and (op == 3 or not addr <= target < addr + size)):
                continue
            after = run.step(i, states[i])
            if i + 1 < end:
                after = run.step(i + 1, after)
            if jr:
                returns[('r', segment, addr)].update(source(after[0].get(2)))
            else:
                for k in range(arity.get((segment, target), 4)):
                    sites[('p', segment, target, k)].update(source(after[0].get(4 + k)))
    return equal, sites, returns


def _solve(anchors, fixed, equal, sites, returns, reach):
    """Grow reach, {slot: the types that arrive at it}, along one pass's edges until nothing more does."""
    for slot, tag in anchors.items():
        reach[slot].add(tag)
    links = {pair for a, b in equal for pair in ((a, b), (b, a))}
    slots = {s for e in equal for s in e} | {s for c in (sites, returns) for f in c.values() for s in f if s}
    results = [(('r', s[1], s[4]), s) for s in sorted(slots, key=repr) if s[0] == 'c']
    grew = True

    def flow(a, b):
        nonlocal grew
        if b not in fixed and not reach.get(a, set()) <= reach.get(b, set()):
            reach[b] |= reach[a]
            grew = True
    while grew:
        grew = False
        for a, b in sorted(links, key=repr) + results:
            flow(a, b)
        if grew:
            continue
        # A parameter or result is one pointer with its sources once it has a type, or they all agree on one.
        for consensus in (sites, returns):
            for slot, from_ in sorted(consensus.items()):
                got = [reach.get(s) for s in from_]
                if slot not in fixed and (reach.get(slot) or got and all(got) and len(set().union(*got)) == 1):
                    for s in from_:
                        if s and (slot, s) not in links:
                            links |= {(slot, s), (s, slot)}
                            grew = True


def images(an):
    ready = [(unit, prepare(unit)) for unit, _ in units(an)]
    settle([img for _, img in ready if img])
    return {unit.segment: img for unit, img in ready if img}


def propagate(imgs, functions, data, header):
    """(types, conflicts, mixed-width accesses) for the prototypes of functions and the data list. conflicts is {slot: the types that reach
    it}, and such a slot gets no type."""
    rows = defaultdict(list)
    for r in data:
        rows[r['address']['segment']].append((int(r['address']['address'], 16), int(r['size'], 16), r))
    protos_, funcs = {}, defaultdict(list)
    for f in functions:
        seg, addr = f['address']['segment'], int(f['address']['address'], 16)
        if f.get('size'):
            funcs[seg].append((addr, int(f['size'], 16)))
        if 'prototype' in f:
            protos_[(seg, addr)] = protos.parse(f['prototype'], header)
    anchors, fixed = _anchors(protos_, rows, header)
    arity = {k: min(len(p.params), 4) for k, p in protos_.items() if not p.variadic}
    imgs = {s: img for s, img in imgs.items() if s in funcs}
    world = _World(header, rows)
    world.types, reach, seen = dict(anchors), defaultdict(set), None
    for _ in range(ROUNDS):
        _solve(anchors, fixed, *_edges(world, imgs, funcs, arity), reach)
        world.types = {slot: min(tags) for slot, tags in reach.items() if len(tags) == 1}
        world.types.update(anchors)
        got = {slot: len(tags) for slot, tags in reach.items() if tags}
        if got == seen:
            break
        seen = got
    conflicts = {slot: sorted(tags) for slot, tags in reach.items() if len(tags) > 1}
    world.types = {slot: tag for slot, tag in world.types.items() if slot not in conflicts}
    return world.types, conflicts, _mixed(world, imgs, funcs)


def _retype(text, header, types, key):
    """The prototype with the parameters and result types gives it."""
    proto = protos.parse(text, header)
    head, _, rest = text.partition('(')
    inner, params, depth = rest.rpartition(')')[0], [''], 0
    for c in inner:
        depth += (c == '(') - (c == ')')
        if c == ',' and not depth:
            params.append('')
        else:
            params[-1] += c
    params = [p.strip() for p in params]
    for k, p in enumerate(proto.params[:4]):
        tag = types.get(('p',) + key + (k,))
        if tag and not p.func and _narrowable(p.spec, p.stars):
            params[k] = 'struct %s *%s' % (tag, p.name or '')
    tag = types.get(('r',) + key)
    if tag and _narrowable(proto.ret.spec, proto.ret.stars):
        head = 'struct %s *%s' % (tag, proto.name)
    return '%s(%s)' % (head, ', '.join(params))


def apply(imgs, code, stats, held, header_text):
    """Narrow the code document's prototypes and data in place; returns (header text, conflicts). A held-out
    routine that gets a type is given the prototype its instructions say, never the withheld one."""
    header = protos.Header(header_text)
    evidence = {(s['segment'], a): (e, s['abi']) for s in stats for a, e in s['evidence'].items()}
    hidden = {e['address'] for e in held}
    bare = {}
    for f in code['functions']:
        if f['address']['address'] in hidden and 'prototype' not in f:
            key = (f['address']['segment'], int(f['address']['address'], 16))
            text, _ = protos.derive(f['name'], *evidence[key], guess=True)
            if text:
                bare[key] = f
                f.update(prototype=text, prototype_basis='binary')
    types, conflicts, mixed = propagate(imgs, code['functions'], code['data'], header)
    for row in code.get('types', ()):
        got = mixed.get(row['type'].split()[-1])
        if got:
            row['mixed'] = [{'offset': o, 'width': w, 'at': sorted(set(at))} for (o, w), at in sorted(got.items(), key=lambda g: (int(g[0][0], 16), g[0][1]))]
    for f in code['functions']:
        if 'prototype' not in f:
            continue
        key = (f['address']['segment'], int(f['address']['address'], 16))
        text = _retype(f['prototype'], header, types, key)
        if text != f['prototype']:
            f['prototype'] = text
        elif key in bare:
            del f['prototype'], f['prototype_basis']
    for r in code['data']:
        tag = types.get(('g', r['address']['segment'], int(r['address']['address'], 16)))
        if tag and '*' not in r['type'].partition('[')[0].replace('void *', ''):
            size = int(r['size'], 16)
            r['type'] = 'struct %s *%s' % (tag, '[%d]' % (size // 4) if size > 4 else '')
    for name in header.bodies:
        for member, at, _, _, (spec, stars) in header.layout(name) or ():
            tag = types.get(('f', name, at))
            if tag and stars == 1 and spec == ['void']:
                header_text = re.sub(r'(struct\s+%s\s*\{[^{}]*?)\bvoid\s*\*\s*(%s)\b' % (name, member),
                                     r'\1struct %s *\2' % tag, header_text, count=1)
    return header_text, conflicts
