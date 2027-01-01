"""Pointers an image stores in its own data: words that hold the address of a routine or of a data row, which a link
step that moves code has to rewrite. A word is a candidate when it is not an instruction, is spelled as an address
of the image's kind (kseg0 or kseg1 in a 32-bit unit; the unit's own, xkphys or sign-extended spelling in a 64-bit
one) and lands on a routine start, an instruction inside a routine or inside a data row. It is sure only with evidence beyond the value: it sits in a
table (three or more candidates a constant stride apart, aiming at the same kind of thing), or code loads it from its
address, or through a pointer that steps along its table, and calls, jumps or loads and stores through the result, or code loads
it from its address and its value is exactly a routine start, or it is an 8-byte word that spells a routine start in the unit's own
high word. Everything else is listed as doubtful, with what is
missing. A value that lands on an instruction inside a routine is a candidate too, a label until the code map enters it,
whether or not the walk from the routine's entry reaches it: a relink moves it either way.
A word inside a routine's range that no instruction reaches (a literal pool) is a candidate only when code
loads it."""
from bisect import bisect
from collections import defaultdict

from . import binary, data_span, jumptables, prepare, settle, units, zerofill
from .abi import effect
from .binary import M64, MASK32, _ALU, _SHIFTS, _sx32
from .bounds import _simm
from .regions import _decode

MAX_STRIDE = 64         # bytes between the entries of a table of structures
MIN_TABLE = 3
XKPHYS = (0x98000000, 0xa8000000)      # the high word of the cached and uncached xkphys spellings
LOADS = {0x23: 4, 0x27: 4, 0x37: 8}     # lw lwu ld: the loads that can fetch a stored pointer
MEMORY = set(range(0x20, 0x40))         # loads and stores: a pointer in rs is the base of the access
KEPT = frozenset(range(16, 24)) | {30}      # the registers a call leaves alone


def _hex(a):
    return '0x%x' % a


def _spelled(img, v, wide):
    """True when v is spelled the way this unit's addresses are."""
    if wide:
        return v >> 32 in (img.base >> 32, *XKPHYS) or v >> 32 == 0xffffffff and v >> 29 & 7 in (4, 5)
    return v >> 29 in (4, 5)


def _after_jump(words, i):
    """True when word i follows an unconditional branch or jump and its delay slot, so no instruction falls into it."""
    w = words[i - 2] if i >= 2 else 0xffffffff
    return w >> 26 == 2 or w >> 26 == 4 and (w >> 21) & 31 == (w >> 16) & 31 or w >> 26 == 0 and w & 63 == 8


def _uses(img, low, high, executed, loads, wide):
    """{word address: [(kind, instruction address)]}: where the routine f loads the word at a constant address
    (lw, lwu or ld at the width the unit holds a pointer in) and uses the result as a call or jump target
    ('call', 'jump') or as the base of a load or store ('base'); loads maps a word address to the instruction
    addresses that load it. A saved register the routine sets to one constant and otherwise only steps by a constant
    (addiu r, r, n) walks a table: a load through it, at an offset, reaches the word at the constant plus the offset plus
    any number of steps, and the key ('walk', first word address, step) says so, for the loads and the uses of the result."""
    words, mask = img.words, M64 if wide else MASK32
    reg, ptr = ({28: img.gp & mask} if img.gp is not None else {}), {}
    out = defaultdict(list)
    const, step, other, through = defaultdict(set), defaultdict(set), set(), []      # what each register is set to in the routine
    stops, edges, branch, saved = set(), defaultdict(int), {}, {}
    dispatch = False
    for i in range(low, high):
        w = words[i]
        op = w >> 26
        if i in executed and (op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 1 and (w >> 16) & 31 in (0, 1, 2, 3)):
            stops.add(i + 1 + _simm(w))
            edges[i + 1 + _simm(w)] += 1
            branch[i] = i + 1 + _simm(w)
        dispatch = dispatch or i in executed and op == 0 and w & 63 == 8 and (w >> 21) & 31 != 31
    clear, prev = -1, -2
    for i in sorted(x for x in executed if low <= x < high):
        if i != prev + 1 or i in stops:
            for r in [r for r in reg if r != 28]:
                del reg[r]
            ptr.clear()
            if i in saved and edges[i] == 1 and not dispatch and _after_jump(words, i):
                reg.update(saved[i][0])     # the branch is the only way in: its delay slot's results are known here
                ptr.update(saved[i][1])
        prev = i
        if i == clear:
            for r in [r for r in list(reg) + list(ptr) if r not in (16, 17, 18, 19, 20, 21, 22, 23, 26, 27, 28, 29, 30, 31)]:
                reg.pop(r, None)
                ptr.pop(r, None)
        w = words[i]
        op, rs, rt, rd = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
        at = _hex(img.base + 4 * i)
        _, dest, kind = _decode(w)
        if op == 0 and w & 63 in (8, 9) and rs in ptr and rs != 31:
            out[ptr[rs]].append(('call' if w & 63 == 9 else 'jump', at))
        elif op in MEMORY and rs in ptr:
            out[ptr[rs]].append(('base', at))
        new, newptr = None, None
        if op == 0xf:
            new = _sx32((w & 0xffff) << 16) & mask
        elif op in (9, 0x19, 8, 0x18) and rs in reg:
            new = (reg[rs] + _simm(w)) & mask
        elif op == 0xd and rs in reg:
            new = reg[rs] | (w & 0xffff)
        elif op == 0 and wide and w & 63 in _SHIFTS and rt in reg:
            new, dest = _SHIFTS[w & 63](reg[rt], (w >> 6) & 31) & mask, rd
        elif op == 0 and wide and w & 63 in _ALU and rs in reg and rt in reg:
            new, dest = _ALU[w & 63](reg[rs], reg[rt]) & mask, rd
        elif op == 0 and w & 63 in (0x21, 0x25, 0x2d) and rt == 0 and (rs in reg or rs in ptr):
            new, newptr, dest = reg.get(rs), ptr.get(rs), rd
        elif op in LOADS and rs in reg:
            off = img.locate((reg[rs] + _simm(w)) & mask)
            if LOADS[op] == (8 if wide else 4) and off is not None:
                newptr = img.base + off
                loads[newptr].append(at)
        elif op in LOADS and LOADS[op] == (8 if wide else 4) and rs in KEPT:
            newptr = ('through', rs, _simm(w))
            through.append((rs, _simm(w), at))
        defs = effect(w)[1]
        for r in KEPT:
            if defs >> r & 1:
                if op in LOADS and rs == 29:
                    continue            # the restore of a saved register before the routine returns
                if op in (9, 0x19) and rs == rt == r and r not in reg and _simm(w) > 0:
                    step[r].add(_simm(w))
                elif new is not None and r == dest:
                    if rs == r and r in reg:        # lui then addiu on one register: the pair is the constant, not the half
                        const[r].discard(reg[r])
                    const[r].add(new)
                else:
                    other.add(r)
        if dest:
            reg.pop(dest, None)
            ptr.pop(dest, None)
            if new is not None:
                reg[dest] = new
            if newptr is not None:
                ptr[dest] = newptr
        if kind == 'call':
            clear = i + 2
        if i - 1 in branch and branch[i - 1] > i:
            saved[branch[i - 1]] = (dict(reg), dict(ptr))
    walks = {r: (next(iter(const[r])), next(iter(step[r]))) for r in KEPT if r not in other and len(const[r]) == 1 and len(step[r]) == 1}
    for key in [k for k in out if isinstance(k, tuple)]:
        evs = out.pop(key)
        if key[1] in walks:
            out[('walk', img.base + (img.locate((walks[key[1]][0] + key[2]) & mask) or 0), walks[key[1]][1])] += evs
    for r, off, at in through:
        if r in walks and img.locate((walks[r][0] + off) & mask) is not None:
            loads[('walk', img.base + img.locate((walks[r][0] + off) & mask), walks[r][1])].append(at)
    return out


def _value(img, i, wide):
    return img.words[i] << 32 | img.words[i + 1] if wide else img.words[i]


def _target(img, v, wide, starts, rdata, span=None, bss=None):
    """(kind, row address, target address, fresh) of the routine start or data row the stored value v aims at, else None.
    With span (low, high), the unit's data and zero-filled data, a value that aims there outside every row is a data
    target with no row yet: fresh is true and the row address is the target. bss is the zero-filled region after the
    unit's bytes, where a value is a data target whether or not a row covers it."""
    if v <= 0x10000 or not _spelled(img, v, wide):
        return None
    off = img.locate(v)
    at = _in_bss(img, v, bss)
    if at is not None:
        k = next((a for a, n in rdata if a <= at < a + n), None)
        return 'data', at if k is None else k, at, k is None
    if off is None:
        at = v if v >> 32 == img.base >> 32 else None
        return ('data', at, at, True) if span and at is not None and span[0] <= at < span[1] else None
    if off in starts:
        return 'routine', img.base + off, img.base + off, False
    k = next((a for a, n in rdata if a <= img.base + off < a + n), None)
    if k is not None:
        return 'data', k, img.base + off, False
    return ('data', img.base + off, img.base + off, True) if span and span[0] <= img.base + off < span[1] else None


def _in_bss(img, v, bss):
    """The unit's spelling of v when it lands in the zero-filled region bss, else None."""
    if not bss:
        return None
    at = v if img.base >> 32 else bss[0] + (v & 0x1fffffff) - (bss[0] & 0x1fffffff)
    return at if bss[0] <= at < bss[1] else None


def _tables(order, cands, width):
    """{word offset: (position, length, stride, first offset)} for the runs of MIN_TABLE or more candidates of one kind a
    constant stride (at most MAX_STRIDE) apart, with no other candidate of that kind between two entries. Candidates of
    another kind may sit between them, as in a table of records that hold a routine and a data pointer each."""
    out, nxt, last = {}, {}, {}
    for off in reversed(order):
        nxt[off] = last.get(cands[off][1])
        last[cands[off][1]] = off

    def follows(a, d):
        """True when a + d is the next entry of a's column: any candidates of its kind between them abut a or a + d,
        as the other pointer fields of the two records do."""
        kind = cands[a][1]
        if kind == 'routine':       # _records groups what tables leave, so a routine column takes no more than it must
            return nxt[a] == a + d and a + d not in out
        same = lambda o: cands.get(o, (0, None))[1] == kind
        if not same(a + d):
            return False
        low, high = a + width, a + d - width
        while low <= high and same(low):
            low += width
        while high >= low and same(high):
            high -= width
        return not any(same(o) for o in range(low, high + 1, width))
    for d in range(width, MAX_STRIDE + 1, width):      # the smallest stride claims an entry first
        for off in order:
            if off in out:
                continue
            chain = [off]
            while follows(chain[-1], d):
                chain.append(chain[-1] + d)
            if len(chain) >= MIN_TABLE:     # a column may cross a run a smaller stride claimed
                for n, a in enumerate(chain):
                    out.setdefault(a, (n + 1, len(chain), d, off))
    return out


def _records(order, cands, table):
    """{word offset: (position, length, first offset)} for the runs of MIN_TABLE or more routine pointers outside any
    table, each at most MAX_STRIDE from the one before: records of mixed width that hold a routine pointer each."""
    out, chain = {}, []
    for off in [o for o in order if cands[o][1] == 'routine' and o not in table] + [None]:
        if chain and (off is None or off - chain[-1] > MAX_STRIDE):
            if len(chain) >= MIN_TABLE:
                out.update((a, (n + 1, len(chain), chain[0])) for n, a in enumerate(chain))
            chain = []
        chain.append(off)
    return out


def find(an, doc, alone=False, fresh=None, tables=None, only=None, zeroed=True, entered=None, dispatched=None,
         unreached=True):
    """(rows, left) for an analysed image and its code document: the sorted pointer rows, and counts of the words left
    out because they aim inside a routine but at no instruction of it ({'inside a routine': n}). only is one settled
    Image to read instead of the image's units. With a list as fresh, a word that aims at the unit's data outside every data
    row is a candidate too; the ones that are sure add (segment, address) of their target to it, and the others are left
    out ({'at no data row': n}); one into the zero-filled memory after the unit's bytes is listed as 'bss' either way, unless zeroed is False. The switch tables the routines index and jump through (jumptables.py) give a sure row for
    each entry, aimed at a routine start or, as a label, inside the
    routine; with a list as tables, each one's (segment, address, size, width) is added to it. With a set as entered,
    each value that code calls or jumps through is added to it, and with a set as dispatched each slot's value of a
    table that mostly holds routine starts. unreached false leaves out the labels no walk reaches, which prove no entry."""
    rows, left = [], defaultdict(int)
    if only:
        ready = [(only.unit, only)]
    else:
        ready = [(unit, prepare(unit, None, alone)) for unit, _ in units(an, alone)]
        settle([img for _, img in ready if img])
    for unit, img in ready:
        if img is None:
            continue
        seg, wide = unit.segment, img.base >> 32 != 0
        width, step = (8, 2) if wide else (4, 1)
        funcs = sorted((int(f['address']['address'], 16) - img.base, int(f['size'], 16)) for f in doc['functions']
                       if f['address']['segment'] == seg and f.get('size'))
        starts = {s for s, _ in funcs}
        block = jumptables.blocks([(int(f['address']['address'], 16) // 4 - img.base // 4, (int(f['address']['address'], 16) + int(f['size'], 16)) // 4 - img.base // 4,
                                    f.get('kind') == 'tail') for f in doc['functions'] if f['address']['segment'] == seg and f.get('size')])
        rdata = sorted((int(r['address']['address'], 16), int(r['size'], 16)) for r in doc.get('data', []) if r['address']['segment'] == seg)
        bss = zerofill.region(img, funcs) if zeroed else None
        span = data_span(an, img, seg, img.base + max((s + z for s, z in funcs), default=0)) if fresh is not None else None
        entry = {s // 4 for s in starts}
        executed = img.flow.learn([(s // 4, (s + z) // 4) for s, z in funcs], entry, block)
        found = {}
        for lo, t in img.flow.switches:
            found.setdefault(lo * 4, []).append(t)
        spans = []
        for s, z in funcs:
            seen = [i for i in range(s // 4, (s + z) // 4) if i in executed]
            if seen:
                spans.append((min(seen), max(seen)))
        pool = bytearray(len(img.words))        # words between a routine's first and last instruction that none runs
        for lo, hi in spans:
            pool[lo:hi + 1] = b'\1' * (hi + 1 - lo)
        loads, used = defaultdict(list), defaultdict(list)
        switch, entry = [], {}
        for s, z in funcs:
            for a, evs in _uses(img, s // 4, (s + z) // 4, executed, loads, wide).items():
                used[a] += evs
            for t in found.get(s, ()):
                switch.append((s, t))
                for k, (v, to) in enumerate(zip(t['entries'], t['targets'])):
                    # an entry wider than the unit's pointer holds it sign-extended: the pointer is its low (last) word
                    low = max(t['width'] - width, 0)
                    entry.setdefault(t['address'] - img.base + k * t['width'] + low, (k, t, s, v & (1 << 8 * (t['width'] - low)) - 1, to))
                if tables is not None:
                    tables.append((seg, t['address'], t['count'] * t['width'], t['width']))
        cands, extra, wild = {}, set(), set()     # extra: aim into the zero-filled region; wild: at labels no walk reaches
        for i in range(0, len(img.words) - step + 1, step):
            if 4 * i in entry:
                continue
            if i in executed or any(j in executed for j in range(i, i + step)):
                continue
            hit = _target(img, _value(img, i, wide), wide, starts, rdata, span, bss)
            if hit and _in_bss(img, _value(img, i, wide), bss) is not None:
                extra.add(4 * i)
            if hit is None:
                v = _value(img, i, wide)
                off = img.locate(v) if v > 0x10000 and _spelled(img, v, wide) else None
                if off is None or not any(s < off < s + z for s, z in funcs):
                    continue
                if off % 4 or off // 4 not in executed and not (unreached and binary.is_insn(img.words[off // 4])):
                    left['inside a routine'] += 1
                    continue
                if off // 4 not in executed:
                    wild.add(4 * i)
                hit = 'routine', img.base + off, img.base + off, False
            if not pool[i] or img.base + 4 * i in loads:      # a word among the instructions counts only when code loads it
                cands[4 * i] = (_value(img, i, wide), *hit[:3], hit[3])
        def evidence(cands):
            order = sorted(cands)
            # labels only add evidence: what the routine starts alone show still holds
            plain = {o: c for o, c in cands.items() if o not in extra and (c[1] != 'routine' or c[2] - img.base in starts)}
            first_table = _tables(sorted(plain), plain, width)
            known = {o: c for o, c in cands.items() if o not in extra}         # and so do values into bss
            table = {**_tables(order, cands, width), **first_table, **_tables(sorted(known), known, width)}
            # a switch table's entries are not candidates, but pointers after one still share its table or record
            joined = {**known, **{o: (v, 'routine', to, to, False) for o, (_, _, _, v, to) in entry.items()}}
            for o, r in _tables(sorted(joined), joined, width).items():
                if o in cands:
                    table.setdefault(o, r)
            rowless = {o: c for o, c in cands.items() if c[1] != 'data' or o in extra}      # and what holds with no data rows
            for o, r in _tables(sorted(rowless), rowless, width).items():
                table.setdefault(o, r)
            records = {**_records(sorted(plain), plain, first_table), **_records(order, cands, table)}
            # a table's label still holds a record together: a start beside it stays sure though no routine begins there
            computed = [(s, s + z) for s, z in funcs if any(w >> 26 == 0 and w & 63 == 8 and w >> 21 & 31 != 31 for w in img.words[s // 4:(s + z) // 4])]
            held = {o: c for o, c in cands.items() if o in plain or o in table and c[1] == 'routine' and not any(s < c[2] - img.base < e for s, e in computed)}
            for o, r in _records(sorted(held), held, _tables(sorted(held), held, width)).items():
                if o in plain:
                    records.setdefault(o, r)
            for o, r in _records(sorted(joined), joined, {o: t for o, t in table.items() if o in cands}).items():
                if o in cands:
                    records.setdefault(o, r)
            return table, records
        order = sorted(cands)
        table, records = evidence(cands)
        if wild:        # labels no walk reaches add evidence and take none away
            seen = evidence({o: c for o, c in cands.items() if o not in wild})
            table, records = {**table, **seen[0]}, {**records, **seen[1]}
        walked = {}     # a table walked by a stepping pointer: its entries from the first word up to the first that is no pointer
        for key, evs in used.items():
            if isinstance(key, tuple) and evs:
                first, at = key[1] - img.base, sorted(evs, key=lambda e: (e[0] != 'call', e[0] != 'jump', e[1]))[0]
                for o in range(first, 4 * len(img.words), key[2]):
                    if o not in cands:
                        break
                    walked.setdefault(o, (at, key[1], key[2]))
        if dispatched is not None:      # a table that mostly holds routine starts may dispatch through its other slots
            runs = defaultdict(list)
            for o in order:
                if cands[o][1] == 'routine':
                    if o in table:
                        runs['table', table[o][2], table[o][3]].append(cands[o])
                    if o in records:
                        runs['records', records[o][2]].append(cands[o])
            for run in runs.values():
                begun = [c[2] for c in run if c[2] - img.base in starts]
                if len(set(begun)) >= MIN_TABLE and 2 * len(begun) > len(run):
                    dispatched.update(c[0] for c in run)
        proof = {}
        for off in order:
            v, tk, row, _, new = cands[off]
            addr = img.base + off
            facts = []
            if off in records:
                n, total, first = records[off]
                facts.append('entry %d of %d routine pointers in records at most %d bytes apart from %s' % (n, total, MAX_STRIDE, _hex(img.base + first)))
            if off in table:
                n, total, d, first = table[off]
                facts.append('entry %d of %d %s pointers %d bytes apart from %s' % (n, total, 'routine' if tk == 'routine' else 'data', d, _hex(img.base + first)))
            ev = sorted(used.get(addr, []), key=lambda e: (e[0] != 'call', e[0] != 'jump', e[1]))
            if ev:
                facts.append('code at %s loads it and %s' % (ev[0][1], {'call': 'calls through it', 'jump': 'jumps through it',
                                                                            'base': 'reads or writes through it'}[ev[0][0]]))
            elif off in walked:
                (kind_, at_), first, d = walked[off]
                facts.append('code at %s loads it through a pointer that starts at %s and steps %d bytes, and %s' % (
                    at_, _hex(first), d, {'call': 'calls through it', 'jump': 'jumps through it', 'base': 'reads or writes through it'}[kind_]))
            if not ev and not facts and tk == 'routine' and row - img.base in starts and addr in loads:
                facts.append('code at %s loads it and its value is a routine start' % loads[addr][0])
            proof[off] = facts
            if entered is not None and (ev and ev[0][0] != 'base' or not ev and off in walked and walked[off][0][0] != 'base'):
                entered.add(v)
        for off in order:       # a slot beside a sure one, in a table of three or more, shares its evidence
            if not proof[off]:
                side = next((o for o in (off - width, off + width) if proof.get(o) and cands[o][1] == cands[off][1] and o in table), None)
                if side is not None:
                    proof[off] = ['beside the sure pointer at %s' % _hex(img.base + side)]
        for off in order:
            v, tk, row, at, new = cands[off]
            addr, facts = img.base + off, proof[off]
            into_bss = tk == 'data' and _in_bss(img, v, bss) is not None
            if new and not facts and not into_bss:      # a value into bss is listed even with no row to name
                left['at no data row'] += 1
                continue
            # nothing but a pointer holds a 64-bit unit's own spelling of a routine start, whatever sits around it
            if not facts and wide and tk == 'routine' and v >> 32 == img.base >> 32 and row - img.base in starts:
                facts = ['an 8-byte word that holds the address of a routine start']
            near = (off - width in cands) + (off + width in cands)
            what = 'inside a data row'
            if tk == 'routine':
                what = 'a routine start' if row - img.base in starts else 'inside a routine'
            if facts:
                why = '; '.join(facts)
            elif pool[off // 4]:
                why = 'among the instructions, loaded by code at %s, which does not call, jump or read through the result' % loads[addr][0]
            elif near:
                why = 'value is %s; the next word is a pointer too, but that is a run of two and no code loads it' % what
            else:
                why = 'value is %s; no table around it and no code loads it' % what
            if new and facts and fresh is not None:
                fresh.append((seg, row))
            if tk == 'routine' and row - img.base not in starts:
                tk, row = 'label', img.base + max(s for s, z in funcs if s < row - img.base < s + z)
            rows.append({'segment': seg, 'address': _hex(addr), 'width': width, 'target': _hex(v), 'target_kind': 'bss' if into_bss else tk, 'target_row': _hex(row),
                         'sure': bool(facts), 'in_code': bool(pool[off // 4]), 'why': why})
        order_ = sorted(starts)
        for off, (k, t, home, v, to) in sorted(entry.items()):
            tk = 'routine' if to - img.base in starts else 'label'
            if entered is not None:
                entered.add(v)
            rows.append({'segment': seg, 'address': _hex(img.base + off), 'width': min(t['width'], width), 'target': _hex(v), 'target_kind': tk,
                         'target_row': _hex(to if tk == 'routine' else img.base + order_[bisect(order_, to - img.base) - 1]), 'sure': True, 'in_code': bool(pool[off // 4]),
                         'why': 'entry %d of %d of the switch table at %s that code at %s indexes and jumps through' % (
                             k + 1, t['count'], _hex(t['address']), _hex(t['jump']))})
    rows.sort(key=lambda r: (r['segment'], int(r['address'], 16)))
    return rows, dict(left)
