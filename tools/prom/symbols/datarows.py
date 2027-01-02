"""Data rows beyond the ones the routines' constants lead to: a row at the target of each pointer the image stores to its own
data, an element type for a byte array that holds words, pointers or text, a typed row for each table facts decodes, and
a string row for each NUL-terminated string in a gap. Sure stored pointers and long zero runs no row covers get rows
too; the report counts what a size limit leaves out. Everything comes from the image's bytes and the routines'
accesses; names stay placeholders."""
import struct
from bisect import bisect, bisect_left
from collections import defaultdict

from .. import layouts
from ..assets import arcs, glyphs
from . import access, components, corrections, data_span, formats, pointers, prepare, protos, regions, settle, units
from .abi import effect
from .bounds import _simm

CAP = 0x100             # bytes a row at a pointer target takes when nothing after it says where it ends
MIN_TEXT = 4            # characters of a string a gap is searched for
PRINTABLE = frozenset(range(32, 127)) | {9, 10, 13, 27}        # escape sequences are text


def _text(b):
    """True when the bytes are NUL-separated printable text: no other byte, at least MIN_TEXT characters in a run."""
    if not b or b[-1] != 0 and len(b) > 1 and b[-1] not in PRINTABLE:
        return False
    run = best = 0
    for x in b:
        if x in PRINTABLE:
            run += 1
            best = max(best, run)
        elif x == 0:
            run = 0
        else:
            return False
    return best >= MIN_TEXT


def infer(img, addr, size, widths, ptrs):
    """The type of the bytes at [addr, addr + size) of the unit: char for text; a pointer, short, int or doubleword array
    when the address and size are aligned and the code accesses it at that width or the words are pointers; else bytes."""
    wide = img.base >> 32 != 0
    step = 8 if wide else 4
    off = addr - img.base
    b = img.data[off:off + size] if 0 <= off and off + size <= img.size else b''
    bytes_ = 'unsigned char[%d]' % size
    if not b:
        return bytes_
    if _text(b):
        return 'char[%d]' % size
    if img.derived and not widths and access._slots(addr, b):      # words no code reads as numbers, each a short string
        return 'char[%d]' % size
    if size == step and not addr % step and not (widths and max(widths) < 4):      # one aligned word
        return 'unsigned long long' if wide else 'unsigned int'
    if addr % 4 or size % 4:
        return 'unsigned short[%d]' % (size // 2) if widths == {2} and not addr % 2 and not size % 2 else bytes_
    words = [b[i:i + step] for i in range(0, size - step + 1, step)] if not size % step and not addr % step else []
    mine = {a for a in ptrs if addr <= a < addr + size}
    if words and mine and all(not any(w) or addr + i * step in mine for i, w in enumerate(words)):
        return 'void *[%d]' % len(words)
    if widths and max(widths) == 8 and words:
        return 'unsigned long long[%d]' % len(words)
    if widths and max(widths) >= 4 or mine:
        return 'unsigned int[%d]' % (size // 4)
    return 'unsigned short[%d]' % (size // 2) if widths == {2} else bytes_


def _table_type(table, wide):
    """The array type of a table's records, from the layout's field sizes, or None when the layout is unknown."""
    unit, _, name = (table.get('layout') or '').partition('.')
    try:
        st = next(u for u in layouts.units() if u.name == unit).struct(name)
    except StopIteration:
        return None
    n = table['count'] * st.size
    if all(f.type == 'ptr' for f in st.fields):
        return 'void *[%d]' % (n // st.ptr_size)
    if all(f.type in ('ptr', 'u32') for f in st.fields) and st.ptr_size == 4:
        return 'unsigned int[%d]' % (n // 4)
    return 'unsigned char[%d]' % n


def _strings(img, lo, hi, taken):
    """[(address, size)] of the NUL-terminated strings of at least MIN_TEXT characters in [lo, hi) that start at a word
    boundary or right after a NUL."""
    out, off = [], lo - img.base
    end = min(hi - img.base, img.size)
    i = max(off, 0)
    while i < end:
        j = i
        while j < end and (img.data[j] in PRINTABLE or j > i and 0 < img.data[j] < 32):    # a control code a print routine reads
            j += 1
        if j < end and img.data[j] == 0 and j - i >= MIN_TEXT and _text(img.data[i:i + MIN_TEXT]) and (i % 4 == 0 or i == 0 or img.data[i - 1] == 0):
            out.append((img.base + i, j - i + 1))
            i = j + 1
        else:
            i += 1
    return out


MIN_ZEROS = 16          # bytes of zeros in a gap before they are a row of their own


def _gaps(rows, lo, hi):
    """[(low, high)] of [lo, hi) that no row covers, given the (low, high) of each row."""
    out, at = [], lo
    for x, y in sorted(rows):
        if x > at:
            out.append((at, min(x, hi)))
        at = max(at, y)
    return out + ([(at, hi)] if at < hi else [])


def _zeros(img, lo, hi):
    """[(address, size)] of the runs of zero bytes of at least MIN_ZEROS in [lo, hi), from a word boundary to one."""
    out, i, end = [], max(lo - img.base, 0) + 3 & ~3, min(hi - img.base, img.size) & ~3
    while i < end:
        j = i
        while j < end and img.data[j:j + 4] == b'\0\0\0\0':
            j += 4
        if j - i >= MIN_ZEROS:
            out.append((img.base + i, j - i))
        i = max(j, i + 4)
    return out


def _runs(slots, width):
    """[(first, count)] of the maximal runs of consecutive pointer slots (addresses, sorted)."""
    out = []
    for a in slots:
        if out and out[-1][0] + out[-1][1] * width == a:
            out[-1][1] += 1
        else:
            out.append([a, 1])
    return [tuple(x) for x in out]


MAX_TABLE = 4 * CAP     # bytes a table the code loads as words may span before it is left to the pointers


def word_tables(img, rows, access, bases, limit, over=None):
    """[(address, size, width)] of the tables the code loads as words. A table runs from an address the code takes (or a
    pointer targets) to the next such address or row. It is a word table when it holds no text, every load the code
    makes in it resolves to a constant address and is the same width (4 or 8), aligned, and there are at least two. A
    neighbour that abuts a word table, is aligned, holds no text and has no load of its own is one too, with the same
    width: the code that walks one walks the others, and its bytes would swap wrongly in an image of the other byte
    order if left as bytes."""
    spans = lambda r: (int(r['address']['address'], 16), int(r['address']['address'], 16) + int(r['size'], 16))
    edges = sorted({a for a, _ in map(spans, (r for r in rows if r['name_kind'] != 'placeholder'))} | set(bases) | {limit})
    kinds = []
    for a in sorted(bases):
        e = next(x for x in edges if x > a)
        off = a - img.base
        if img.derived:     # text no load reaches ends a table
            e = next((s for s, n in _strings(img, a, e, ()) if not any(s <= k < s + n for k in access)), e)
        loads = {k: w for k, w in access.items() if a <= k < e}
        widths = {x for w in loads.values() for x in w}
        body = img.data[off:off + e - a]
        if over is not None and loads and e - a > MAX_TABLE:
            over.append(e - a)
        ok = (not any(x < e and a < y and r['name_kind'] != 'placeholder' for r in rows for x, y in [spans(r)]) and 0 < e - a <= MAX_TABLE
              and not a % 4 and not (e - a) % 4 and len(body) == e - a and not _text(body))
        if not ok:
            kinds.append((a, e, None, 0))
        elif not loads:
            kinds.append((a, e, 'quiet', 0))
        elif len(widths) == 1 and min(widths) in (4, 8) and len(loads) >= 2 and not a % min(widths) and not (e - a) % min(widths) \
                and all(not k % min(widths) for k in loads):
            kinds.append((a, e, 'word', min(widths)))
        else:
            kinds.append((a, e, None, 0))
    out, run = [], []
    for k in kinds + [(0, 0, None, 0)]:
        if run and (k[2] is None or k[0] != run[-1][1]):
            widths = {w for _, _, kind, w in run if kind == 'word'}
            if len(widths) == 1:
                out += [(a, e - a, next(iter(widths))) for a, e, _, _ in run]
            run = []
        if k[2] is not None:
            run.append(k)
    return out


NARROW = ('unsigned int', 'unsigned short', 'unsigned char')   # element types a 64-bit pointer would straddle


def fit_pointers(img, addr, size, typ, ptrs):
    """[(address, size, type)] that replace a row of narrow elements holding 8-byte pointers (ptrs: addresses of the sure
    ones), or None when it holds none. A run of pointer slots, with the zero slots between them, becomes void *[n]; the
    stretches between runs keep the row's element type, so no element straddles a pointer."""
    elem = typ.partition('[')[0]
    if elem not in NARROW:
        return None
    first = -(-addr // 8) * 8
    slots = [a for a in range(first, addr + size - 7, 8)]
    if not any(a in ptrs for a in slots):
        return None
    zero = lambda a: not any(img.data[a - img.base:a - img.base + 8])
    kind = ['P' if a in ptrs else 'Z' if zero(a) else 'O' for a in slots]
    for i, k in enumerate(kind):        # a zero slot counts as a pointer only between two pointers
        if k == 'Z':
            j, m = i, i
            while j >= 0 and kind[j] == 'Z':
                j -= 1
            while m < len(kind) and kind[m] == 'Z':
                m += 1
            kind[i] = 'p' if j >= 0 and m < len(kind) and kind[j] in 'Pp' and kind[m] == 'P' else 'O'
    runs, at = [], addr
    for a, k in zip(slots, kind):
        k = 'P' if k in 'Pp' else 'O'
        if k == 'P' and (not runs or runs[-1][0] != 'P' or runs[-1][2] != a):
            if a > at:
                runs.append(('O', at, a))
            runs.append(('P', a, a + 8))
        elif k == 'P':
            runs[-1] = ('P', runs[-1][1], a + 8)
        at = a + 8 if k == 'P' else at
    if at < addr + size:
        runs.append(('O', at, addr + size))
    width = {'unsigned int': 4, 'unsigned short': 2, 'unsigned char': 1}[elem]
    out = []
    for k, a, e in runs:
        n = (e - a) // (8 if k == 'P' else width)
        out.append((a, e - a, ('void *' if n == 1 else 'void *[%d]' % n) if k == 'P' else elem if n == 1 else '%s[%d]' % (elem, n)))
    return out


def refit(doc, ready, refs, found):
    """True when it replaced a data row whose narrow elements straddle a sure 8-byte pointer of found (the pointer rows)
    with the rows fit_pointers gives. The first piece keeps the row's name; the others take placeholder names, or the
    name and the piece's offset."""
    sure = defaultdict(set)
    for r in found:
        if r['sure'] and r['width'] == 8:
            sure[r['segment']].add(int(r['address'], 16))
    imgs = {unit.segment: img for unit, img in ready if img is not None}
    starts = defaultdict(list)
    for r in doc['data']:
        starts[r['address']['segment']].append(int(r['address']['address'], 16))
    for seg in starts:
        starts[seg].sort()
    changed, out = False, []
    for r in doc['data']:
        seg, a, z = r['address']['segment'], int(r['address']['address'], 16), int(r['size'], 16)
        k = bisect(starts[seg], a)
        nxt = starts[seg][k] if k < len(starts[seg]) else 1 << 64
        last = (a + z - 1) & ~7         # a narrow row that ends inside a sure pointer grows to hold all of it
        if r['type'].startswith(NARROW) and r['name_kind'] != 'own' and last >= a and (a + z) % 8 and last in sure[seg] and nxt >= last + 8:
            z = last + 8 - a
            r = dict(r, size='0x%x' % z)
        pieces = fit_pointers(imgs[seg], a, z, r['type'], sure[seg]) if seg in imgs and r['name_kind'] != 'own' and sure[seg] else None
        if pieces is None:
            out.append(r)
            continue
        changed = True
        for b, n, typ in pieces:
            name = r['name'] if b == a else 'data_%08x' % b if r['name_kind'] == 'placeholder' else '%s_%x' % (r['name'], b - a)
            row = {'address': {'segment': seg, 'address': '0x%x' % b}, 'size': '0x%x' % n, 'type': typ, 'name': name, 'name_kind': r['name_kind']}
            flag = refs[seg].writable(b, n, False) if seg in refs else None
            out.append(row if flag is None else dict(row, writable=flag))
    doc['data'] = sorted(out, key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))
    return changed


def carve(doc, pointers_):
    """A sure pointer wins over byte and string placeholders in its slot: they are cut around a pointer row."""
    out, rows = [], defaultdict(list)
    for r in doc['data']:
        rows[r['address']['segment']].append((int(r['address']['address'], 16), int(r['size'], 16), r))
    for seg, mine in rows.items():
        slots = sorted({int(p['address'], 16) for p in pointers_ if p['sure'] and p['segment'] == seg and p['width'] == 4})
        weak = lambda r: r['name_kind'] == 'placeholder' and r['type'].partition('[')[0] in ('char', 'unsigned char')
        cut = set()
        for p in slots:
            hit = [(a, z, r) for a, z, r in mine if a < p + 4 and p < a + z]
            if hit and all(weak(r) for _, _, r in hit):
                cut.add(p)
        for a, z, r in mine:
            inside = [p for p in slots[bisect(slots, a - 4):bisect(slots, a + z - 1)] if p in cut]
            if not inside:
                out.append(r)
                continue
            at = a
            for p in inside + [a + z]:
                if p > at:
                    base = r['type'].partition('[')[0]
                    out.append(dict(r, address={'segment': seg, 'address': '0x%x' % at}, size='0x%x' % (p - at),
                                    type='%s[%d]' % (base, p - at), name='data_%08x' % at))
                at = max(at, p + 4)
        out += [{'address': {'segment': seg, 'address': '0x%x' % p}, 'size': '0x4', 'type': 'void *', 'name': 'data_%08x' % p,
                 'name_kind': 'placeholder'} for p in sorted(cut)]
    doc['data'] = sorted(out, key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))


def code_pointers(doc, pointers_):
    """A pointer row whose sure pointers all land on routine starts holds code pointers: a call through void * is no C."""
    kinds = defaultdict(dict)
    for p in pointers_:
        kinds[p['segment']][int(p['address'], 16)] = p['sure'] and p['target_kind'] == 'routine'
    slots = {seg: sorted(m) for seg, m in kinds.items()}
    for r in doc['data']:
        if r['name_kind'] == 'placeholder' and r['type'].startswith('void *'):
            seg, a, mine = r['address']['segment'], int(r['address']['address'], 16), slots.get(r['address']['segment'], [])
            held = mine[bisect_left(mine, a):bisect_left(mine, a + int(r['size'], 16))]
            if held and all(kinds[seg][x] for x in held):
                r['type'] = 'code *' + r['type'][len('void *'):]


def retarget(doc, rows):
    """Point each pointer row's target_row at the data row that now holds its target."""
    starts, ends = defaultdict(list), {}
    for r in doc['data']:
        seg, a = r['address']['segment'], int(r['address']['address'], 16)
        starts[seg].append(a)
        ends[seg, a] = a + int(r.get('size') or '0x0', 16)
    for r in rows:
        if r['target_kind'] == 'data':
            mine = starts[r['segment']]
            k = bisect(mine, int(r['target'], 16))
            if k:
                r['target_row'] = '0x%x' % mine[k - 1]
        elif r['target_kind'] == 'bss':         # only a row that holds the target; a kseg1 spelling keeps its own
            mine, at = starts[r['segment']], int(r['target'], 16)
            k = bisect(mine, at)
            if k and at < ends[r['segment'], mine[k - 1]]:
                r['target_row'] = '0x%x' % mine[k - 1]


def cover(an, doc, ready, refs, pointers_):
    """A row for each run of sure pointers past the code that no row covers: a target entered late can make a table sure
    only after the rows are laid."""
    for unit, img in ready:
        seg = unit.segment
        ends = [int(f['address']['address'], 16) + int(f['size'], 16) for f in doc['functions']
                if f['address']['segment'] == seg and f.get('size')]
        if img is None or not ends:
            continue
        lo, hi = data_span(an, img, seg, max(ends))
        width = 8 if img.base >> 32 else 4
        rowed = [(int(r['address']['address'], 16), int(r['address']['address'], 16) + int(r['size'], 16))
                 for r in doc['data'] if r['address']['segment'] == seg]
        slots = sorted({int(p['address'], 16) for p in pointers_ if p['sure'] and p['segment'] == seg and p['width'] == width
                        and lo <= int(p['address'], 16) < min(hi, img.base + img.size)})
        for a, n in _runs([a for a in slots if not any(x < a + width and a < y for x, y in rowed)], width):
            row = {'address': {'segment': seg, 'address': '0x%x' % a}, 'size': '0x%x' % (n * width),
                   'type': 'void *' if n == 1 else 'void *[%d]' % n, 'name': 'data_%08x' % a, 'name_kind': 'placeholder'}
            flag = refs[seg].writable(a, n * width, False) if seg in refs else None
            doc['data'].append(row if flag is None else dict(row, writable=flag))
    doc['data'].sort(key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))


def _without(rows, seg, a, z):
    """(rows with [a, z) of the segment cut out of the rows that overlap it, the names of those that are not placeholders)."""
    out, named = [], []
    for old in rows:
        x = int(old['address']['address'], 16)
        y = x + int(old['size'], 16)
        if old['address']['segment'] != seg or y <= a or z <= x:
            out.append(old)
            continue
        if old['name_kind'] != 'placeholder':
            named.append(old['name'])
        base = old['type'].partition('[')[0]
        width = corrections.WIDTHS.get(base, 1)
        for p, q in ((x, a), (z, y)):
            if p < q:
                typ = base if width == 1 or not (p % width or q % width) else 'unsigned char'
                n = (q - p) // corrections.WIDTHS.get(typ, 1)
                out.append(dict(old, address={'segment': seg, 'address': '0x%x' % p}, size='0x%x' % (q - p),
                                type=typ if n == 1 and typ != 'unsigned char' else '%s[%d]' % (typ, n), name='data_%08x' % p))
    return out, named


def icon_rows(doc, ready, refs):
    """A halfword array for the bitmap of each icon layer the image's records describe: ceil(width/16) halfwords a line."""
    for unit, img in ready:
        seg = unit.segment
        found = img and arcs.find_dialog_table(img.data)
        if not found:
            continue
        icons = arcs.find_icons(img.data, found[2], found[1])
        for off, size in sorted({(l['bitmap_offset'], glyphs.stride(l['width']) * 2 * l['height']) for i in icons for l in i['layers']}):
            a = img.base + off
            rows, named = _without(doc['data'], seg, a, a + size)
            if named or a % 2:
                continue
            row = {'address': {'segment': seg, 'address': '0x%x' % a}, 'size': '0x%x' % size,
                   'type': 'unsigned short[%d]' % (size // 2), 'name': 'data_%08x' % a, 'name_kind': 'placeholder'}
            flag = refs[seg].writable(a, size, False) if seg in refs else None
            doc['data'] = rows + [row if flag is None else dict(row, writable=flag)]
    doc['data'].sort(key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))


def state(doc, fixes, refs):
    """Put the corrections' data rows in place of the placeholders they overlap."""
    for r in (r for k, r in fixes if k == 'data'):
        seg, a = r['segment'], int(r['address'], 16)
        z = a + int(r['size'], 16)
        out, named = _without(doc['data'], seg, a, z)
        if named:
            raise corrections.CorrectionError('[[data]] %s: overlaps %s' % (r['address'], named[0]))
        row = {'address': {'segment': seg, 'address': '0x%x' % a}, 'size': '0x%x' % (z - a), 'type': r['type'],
               'name': r.get('name', 'data_%08x' % a), 'name_kind': 'own', 'why': r['why']}
        flag = refs[seg].writable(a, z - a, False) if seg in refs else None
        if r['type'].startswith('unsigned char['):
            row['accessed'] = True        # stated bytes are bytes, not a table nothing has traced
        out.append(row if flag is None else dict(row, writable=flag))
        doc['data'] = sorted(out, key=lambda o: (o['address']['segment'], int(o['address']['address'], 16)))


INDEXED_LOADS = {0x20: 1, 0x24: 1, 0x21: 2, 0x25: 2, 0x23: 4, 0x27: 4}


def indexed_spans(img, funcs):
    """[(low, top, high, width)] of the tables the code indexes: a constant base plus a variable, loaded at constant
    offsets, width the element the loads take (1 when they differ). top is the highest offset loaded, and high adds the
    range of the index that an andi or a byte load, shifted, gives: it bounds the table and may overshoot it.
    funcs is [(address, size)]."""
    offsets, ranges, widths = defaultdict(set), {}, defaultdict(set)
    for addr, size in funcs:
        const, ranged, based, slot = {}, {}, {}, -1
        first = (addr - img.base) // 4
        for i in range(first, min(first + size // 4, len(img.words))):
            w = img.words[i]
            op, rs, rt, rd, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63
            new, table = None, None
            if op in INDEXED_LOADS and rs in based:
                base, n = based[rs]
                offsets[base].add(_simm(w))
                widths[base].add(INDEXED_LOADS[op])
                if n:
                    ranges[base] = max(n, ranges.get(base, 0))
            if op == 0xf:
                new = (rt, const, ((w & 0xffff) << 16) & 0xffffffff)
            elif op in (9, 0x19) and rs in const:
                new = (rt, const, (const[rs] + _simm(w)) & 0xffffffff)
            elif op == 0xd and rs in const:
                new = (rt, const, const[rs] | (w & 0xffff))
            elif op == 0xc and not (w & 0xffff) & ((w & 0xffff) + 1):
                new = (rt, ranged, (w & 0xffff) + 1)
            elif op == 0x24:
                new = (rt, ranged, 0x100)
            elif op == 0 and not f and rt in ranged:         # sll: a scaled index reaches that much farther
                new = (rd, ranged, ranged[rt] << ((w >> 6) & 31))
            elif op == 0 and f in (0x21, 0x2d):
                for a, b in ((rs, rt), (rt, rs)):
                    if a in const and b and b not in const and img.base <= img.canon(const[a]) < img.base + img.size:
                        new = (rd, based, (img.canon(const[a]), ranged.get(b, 0)))
            for r in range(1, 32):
                if effect(w)[1] >> r & 1:
                    for m in (const, ranged, based):
                        m.pop(r, None)
            if new and new[0]:
                new[1][new[0]] = new[2]
            if op in (2, 3) or op == 4 and rs == rt or op == 0 and f in (8, 9):
                slot = i + 1        # a call or an unconditional jump: nothing runs on past its delay slot
            elif i == slot:
                const, ranged, based = {}, {}, {}
    return sorted((b + min(offsets[b]), b + max(offsets[b]), b + max(offsets[b]) + ranges[b],
                   min(widths[b]) if len(widths[b]) == 1 else 1) for b in ranges)


def join_indexed(doc, ready):
    """One array over each indexed table the rows cut apart, strings a gap search found inside it among them."""
    for unit, img in ready:
        seg = unit.segment
        if img is None or img.base >> 32:
            continue
        funcs = [(int(f['address']['address'], 16), int(f['size'], 16)) for f in doc['functions']
                 if f['address']['segment'] == seg and f.get('size')]
        spans = []
        for x, t, y, w in indexed_spans(img, funcs):
            if spans and x <= spans[-1][1] + 1:       # loaded bytes touch: an index range overshoots
                spans[-1][1:] = max(spans[-1][1], t), max(spans[-1][2], y), min(spans[-1][3], w)
            else:
                spans.append([x, t, y, w])
        for x, top, y, width in spans:
            bounds = lambda r: (int(r['address']['address'], 16), int(r['address']['address'], 16) + int(r['size'], 16))
            # the index range overshoots a short table: text that starts past every loaded offset is its own
            y = min([y, *(bounds(r)[0] for r in doc['data'] if r['address']['segment'] == seg and r['name'].startswith('str_')
                          and top < bounds(r)[0] < y)])
            hit = [r for r in doc['data'] if r['address']['segment'] == seg and bounds(r)[0] < y and x < bounds(r)[1]]
            element = access.TYPES[width]
            narrow = lambda r: r['name_kind'] == 'placeholder' and r['type'].partition('[')[0] in ('char', 'unsigned char', element)
            zeros = lambda r: not any(img.data[bounds(r)[0] - img.base:bounds(r)[1] - img.base])
            if len(hit) < 2 or not all(map(narrow, hit)) or all(map(zeros, sorted(hit, key=bounds)[1:])):
                continue
            x, y = min(x, *(bounds(r)[0] for r in hit)), max(y, *(bounds(r)[1] for r in hit))
            if x % width or (y - x) % width:
                continue
            first = min(hit, key=lambda r: bounds(r)[0])
            for r in hit:
                doc['data'].remove(r)
            row = {k: v for k, v in first.items() if k not in ('padding', 'accessed')}
            row.update(address={'segment': seg, 'address': '0x%x' % x}, size='0x%x' % (y - x), type='%s[%d]' % (element, (y - x) // width),
                       name='data_%08x' % x, accessed=True)
            doc['data'].append(row)
    doc['data'].sort(key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))


def complete(an, doc, stats, tables, alone=False, header=None, fixes=()):
    """(pointer rows, left) for the code document, whose data list it extends in place: rows at the targets of the pointers the
    image stores to its data, typed rows for the tables, strings in the gaps and element types. tables is the prom
    file's. The pointers are found again against the final rows."""
    fresh = []
    switch = []
    first, left = pointers.find(an, doc, alone, fresh, switch, zeroed=False)
    sure = defaultdict(set)
    for r in first:
        if r['sure']:
            sure[r['segment']].add(int(r['address'], 16))
    cut, over = [], []         # what a size limit leaves without a row, for the report
    ready = [(unit, prepare(unit, None, alone)) for unit, _ in units(an, alone)]
    settle([img for _, img in ready if img])
    for _, img in ready:
        if img:
            img.derived = alone
    refs = {}
    for s in stats:
        refs.setdefault(s['segment'], regions.Refs()).pool(s['refs'])
    accessed, taken = defaultdict(lambda: defaultdict(set)), defaultdict(set)
    for s in stats:
        taken[s['segment']] |= s['refs'].taken
        for a, w in s['refs'].access.items():
            accessed[s['segment']][a] |= w
    rows = defaultdict(list)
    for r in doc['data']:
        rows[r['address']['segment']].append(r)
    for unit, img in ready:
        seg = unit.segment
        if img is None or seg not in refs:
            continue
        funcs = [(int(f['address']['address'], 16), int(f['size'], 16)) for f in doc['functions'] if f['address']['segment'] == seg and f.get('size')]
        code_end = max((a + z for a, z in funcs), default=img.base)
        lo, hi = data_span(an, img, seg, code_end)
        mine = rows[seg]
        wide = img.base >> 32 != 0

        def put(addr, size, typ, name, kind):
            row = {'address': {'segment': seg, 'address': '0x%x' % addr}, 'size': '0x%x' % size, 'type': typ, 'name': name, 'name_kind': kind}
            flag = refs[seg].writable(addr, size, typ.startswith('char['))
            mine.append(row if flag is None else dict(row, writable=flag))

        def span(r):
            a = int(r['address']['address'], 16)
            return a, a + int(r['size'], 16)
        for t in tables:
            if t['address']['segment'] != seg or 'run_time_address' in t or not t.get('stride') or not t.get('count'):
                continue
            a, typ = int(t['address']['address'], 16), _table_type(t, wide)
            n = t['stride'] * t['count']
            if typ is None or a < lo or a + n > min(hi, img.base + img.size):
                continue
            hit = [r for r in mine if span(r)[0] < a + n and a < span(r)[1]]
            if any(r['name_kind'] != 'placeholder' for r in hit):
                continue
            for r in hit:
                mine.remove(r)
            put(a, n, typ, t['name'].replace('.', '_'), 'working-label')
        limit = min(hi, img.base + img.size)
        bases = sorted({a for s_, a in fresh if s_ == seg and lo <= a < limit} | {a for a in taken[seg] if lo <= a < limit})
        for a, n, w in word_tables(img, mine, accessed[seg], bases, limit, over):
            for r in [r for r in mine if a <= span(r)[0] < a + n and span(r)[1] <= a + n]:
                mine.remove(r)
            typ = 'unsigned int' if w == 4 else 'unsigned long long'
            put(a, n, typ if n == w else '%s[%d]' % (typ, n // w), 'data_%08x' % a, 'placeholder')
        for seg_, a, n, w in switch:         # a switch table is an array of pointers, whatever the loads of it say
            if seg_ != seg:
                continue
            hit = [r for r in mine if span(r)[0] < a + n and a < span(r)[1]]
            if all(r['name_kind'] == 'placeholder' for r in hit):
                for r in hit:
                    mine.remove(r)
                typ = 'void *' if w == (8 if wide else 4) else 'unsigned long long' if w == 8 else 'unsigned int'
                put(a, n, typ if n == w else '%s[%d]' % (typ, n // w), 'data_%08x' % a, 'placeholder')
        for (a, z), (b, _) in zip(sorted(funcs), sorted(funcs)[1:]) if img.derived else ():     # text between two routines
            x, y = a + z, b
            body = img.data[x - img.base:y - img.base]
            if x < y and access._texts(body) and _text(body) and not any(span(r)[0] < y and x < span(r)[1] for r in mine):
                put(x, y - x, 'char[%d]' % (y - x), 'str_%08x' % x, 'placeholder')
        covered = sorted(span(r) for r in mine)
        at = max(lo, img.base)
        for x, y in covered + [(min(hi, img.base + img.size), 0)]:      # strings in the gaps
            if x > at:
                for a, z in _strings(img, at, x, ()):
                    if img.derived and a % 4 and accessed[seg].get(a - a % 4, set()) & {4, 8}:     # the tail of a word the code loads
                        continue
                    put(a, z, 'char[%d]' % z, 'str_%08x' % a, 'placeholder')
            at = max(at, y)
        starts = {a for s, a in fresh if s == seg} | {a for a in taken[seg] if lo <= a < min(hi, img.base + img.size)}
        edges = sorted({span(r)[0] for r in mine} | starts | {hi})
        covered = sorted(span(r) for r in mine)
        for a in sorted(starts):
            if any(x <= a < y for x, y in covered):
                continue
            end = next((e for e in edges if e > a), hi)
            have = img.base + img.size - a        # bytes the image holds there; none for zero-filled data past them
            size = min(end - a, CAP, have if have > 0 else max(accessed[seg].get(a) or {4}))
            if size == CAP and min(end - a, have) > CAP:
                cut.append(min(end - a, have) - CAP)
            put(a, size, 'unsigned char[%d]' % size, 'data_%08x' % a, 'placeholder')
            covered = sorted(span(r) for r in mine)
        width = 8 if wide else 4
        rowed = [span(r) for r in mine]
        slots = sorted({int(r['address'], 16) for r in first if r['sure'] and r['segment'] == seg and lo <= int(r['address'], 16) < limit
                        and not any(x <= int(r['address'], 16) < y for x, y in rowed)})
        for a, n in _runs(slots, width):         # stored pointers no row covers: an array of them
            put(a, n * width, 'void *' if n == 1 else 'void *[%d]' % n, 'data_%08x' % a, 'placeholder')
        for x, y in _gaps([span(r) for r in mine], lo, limit):         # zeros no row covers: nothing is known of them but their value
            for a, z in _zeros(img, x, y):
                put(a, z, 'unsigned char[%d]' % z, 'data_%08x' % a, 'placeholder')
        for r in mine:         # byte arrays that hold something wider, and rows the table pass or the pointers just made
            a, z = span(r)
            z -= a
            if r['type'].startswith('unsigned char[') and not (r['name_kind'] == 'own'):
                w = {x for k, v in accessed[seg].items() if a <= k < a + z for x in v}
                typ = infer(img, a, z, w, sure[seg])
                if typ != r['type']:
                    r['type'] = typ
    doc['data'] = sorted((r for rs in rows.values() for r in rs), key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))
    state(doc, fixes, refs)
    for unit, img in ready:
        if img:
            state(doc, components.rows(doc, unit.segment, img, header), refs)
    access.apply(doc, ready, refs, set(fresh), protos.declared(doc['functions'], header) if header else None)
    rows, final = pointers.find(an, doc, alone, zeroed=False)
    while refit(doc, ready, refs, rows):
        rows, final = pointers.find(an, doc, alone, zeroed=False)
    # after the pointers, so that what a pointer reaches never decides what is a pointer
    words = {(r['segment'], int(r['address'], 16)) for r in rows}
    access.apply(doc, ready, refs, words, follow=True)
    # pointers into bss shape no row above: they only cut what is still narrow around their own slots
    rows, final = pointers.find(an, doc, alone)
    while refit(doc, ready, refs, rows):
        rows, final = pointers.find(an, doc, alone)
    words |= {(r['segment'], int(r['address'], 16)) for r in rows}
    if alone:
        fields = formats.apply(doc, ready, refs)
        for r in rows:
            if not r['sure'] and (r['segment'], int(r['address'], 16)) in fields:
                r.update(sure=True, why='a pointer field of a table printf decodes')
        carve(doc, rows)
    cover(an, doc, ready, refs, rows)
    join_indexed(doc, ready)
    if alone:
        icon_rows(doc, ready, refs)
    retarget(doc, rows)
    access.pad(doc, ready, refs, {(r['segment'], int(r[k], 16)) for r in rows for k in ('address', 'target')
                                  if k == 'address' or r['target_kind'] != 'bss'})
    # a later pass can give a pointer's target its first row; list that pointer, too late to decide any type
    rows += [r for r in pointers.find(an, doc, alone)[0] if (r['segment'], int(r['address'], 16)) not in words]
    rows.sort(key=lambda r: (r['segment'], int(r['address'], 16)))
    code_pointers(doc, rows)
    final = dict(final, **{k: v for k, v in left.items() if k == 'at no data row'})
    if cut:
        final.update({'rows cut at %d bytes' % CAP: len(cut), 'bytes past a cut row': sum(cut)})
    if over:
        final.update({'loaded tables over %d bytes left to the pointers' % MAX_TABLE: len(over), 'bytes in them': sum(over)})
    return rows, final
