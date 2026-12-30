#!/usr/bin/env python3
"""The rules that give a derived image's data a byte order: kseg0 spellings, decoded formats, pointer columns, strings.
MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_typing.py
"""
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom.symbols import binary, pointers, regions  # noqa: E402
from test_bounds import lw, T0  # noqa: E402

PROM, KSEG0 = 0xbfc00000, 0x9fc00000
LUI_T0, LW = 0x3c080000, lw(9, 0x20, T0)


def img(words, base=PROM):
    return binary.Image(binary.Unit('seg', base, struct.pack('>%dI' % len(words), *words), None))


def row(at, size, typ, **kw):
    return dict({'address': {'segment': 'seg', 'address': '0x%x' % at}, 'size': '0x%x' % size, 'type': typ,
                 'name': 'data_%08x' % at, 'name_kind': 'placeholder'}, **kw)


def shapes(rows):
    return [(int(r['address']['address'], 16) - PROM, r['type']) for r in rows]



class Kseg0(unittest.TestCase):
    def test_the_kseg0_spelling_of_a_kseg1_prom_names_the_prom(self):
        i = img([0] * 16)
        self.assertEqual(i.canon(KSEG0 + 0x20), PROM + 0x20)
        self.assertEqual(i.canon(0xa8740000), 0xa8740000)

    def test_a_load_through_the_alias_is_an_access_to_the_prom(self):
        i = img([LUI_T0 | KSEG0 >> 16, LW, 0x03e00008, 0, 0, 0, 0, 0, 1])
        refs = regions.gather(i, [type('F', (), {'address': PROM, 'start': 0, 'size': 16})()])
        self.assertIn(PROM + 0x20, refs.access)


class Columns(unittest.TestCase):
    def test_a_column_is_followed_past_the_other_fields_of_its_record(self):
        order = [0, 4, 12, 16, 24, 28]
        cands = {o: (0, 'data') for o in order}
        got = pointers._tables(order, cands, 4)
        self.assertEqual([got[o][2] for o in (0, 12, 24)], [12] * 3)


if __name__ == '__main__':
    unittest.main()
