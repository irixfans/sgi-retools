"""The ARC COMPONENT templates a unit hands to AddChild: constant records, typed by the routine that takes them."""
from .zerofill import constants

REACH = 24      # instructions before a call in which its arguments are built
# (offset, size, type) of the fields by access width; the identifier pointer at 0x20 follows
FIELDS = ((0, 0xc, 'unsigned int[3]'), (0xc, 4, 'unsigned short[2]'), (0x10, 0x10, 'unsigned int[4]'))


def rows(doc, segment, img, header=None):
    """Data rows, as corrections state them, for the templates this unit's calls to AddChild pass by constant address.
    A template that overlaps a row with a name is left as it is."""
    words, wide = img.words, img.base >> 32 != 0
    mask = (1 << (64 if wide else 32)) - 1
    size = 0x28 if wide else 0x24
    funcs = [(int(f['address']['address'], 16), int(f['size'], 16), f.get('name')) for f in doc['functions']
             if f['address']['segment'] == segment and f.get('size')]
    takers = {a - img.base: a for a, _, n in funcs if n == 'AddChild'}
    named = [(a, a + int(r['size'], 16)) for r in doc['data'] if r['address']['segment'] == segment and r['name_kind'] != 'placeholder'
             for a in [int(r['address']['address'], 16)]]
    found = {}
    for start, z, _ in funcs:
        s = (start - img.base) // 4
        for i in range(s, s + z // 4 - 1):
            if words[i] >> 26 != 3:
                continue
            to = img.offset(((img.base + 4 * i + 4) & ~0x0fffffff | (words[i] & 0x3ffffff) << 2) & mask)
            if to not in takers:
                continue
            reg = constants(words, [*range(max(s, i - REACH), i), i + 1], mask)     # and the delay slot
            off = img.locate(reg[5]) if 5 in reg else None
            if off is not None and not off % (8 if wide else 4) and off + size <= img.size:
                found.setdefault(img.base + off, takers[to])
    out = []
    for a, taker in sorted(found.items()):
        if any(x < a + size and a < y for x, y in named):
            continue
        parts = [(0, size, 'COMPONENT')] if header and header.known('COMPONENT') else [*FIELDS, (0x20, size - 0x20, 'void *')]
        out += [('data', {'segment': segment, 'address': '0x%x' % (a + at), 'size': '0x%x' % n, 'type': typ,
                          'why': 'ARC component template, as 0x%x takes it (AddChild)' % taker}) for at, n, typ in parts]
    return out
