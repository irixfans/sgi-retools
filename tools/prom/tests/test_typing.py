#!/usr/bin/env python3
"""The rules that give a derived image's data a byte order: kseg0 spellings, decoded formats, pointer columns, strings.
MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_typing.py
"""
import os
import struct
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom.symbols import access, binary, datarows, pointers, regions  # noqa: E402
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


class Strings(unittest.TestCase):
    def test_a_short_string_a_pointer_names_is_char_unless_the_code_loads_it(self):
        i = img([0x41000000])
        self.assertEqual(datarows.infer(i, PROM, 4, set(), set()), 'char[4]')
        self.assertEqual(datarows.infer(i, PROM, 4, {4}, set()), 'unsigned int')

    def test_a_word_table_ends_where_text_no_load_reaches_begins(self):
        i = img([1, 2, 0x68656c6c, 0x6f000000, PROM, PROM])
        loads = {PROM: {4}, PROM + 4: {4}}
        self.assertEqual(datarows.word_tables(i, [], loads, [PROM], PROM + 24), [(PROM, 8, 4)])

    def test_zeros_do_not_end_a_run_of_strings(self):
        i = img([0, 0x68656c6c, 0x6f000000, 0, 0x61006200])
        doc = {'functions': [{'address': {'segment': 'seg', 'address': '0x%x' % PROM}, 'size': '0x4'}],
               'data': [row(PROM + 4, 8, 'char[8]'), row(PROM + 12, 4, 'unsigned char[4]')]}
        access.pad(doc, [(i.unit, i)], {})
        self.assertEqual(shapes(doc['data'])[1:], [(12, 'char[4]'), (16, 'char[4]')])


class Columns(unittest.TestCase):
    def test_a_column_is_followed_past_the_other_fields_of_its_record(self):
        order = [0, 4, 12, 16, 24, 28]
        cands = {o: (0, 'data') for o in order}
        got = pointers._tables(order, cands, 4)
        self.assertEqual([got[o][2] for o in (0, 12, 24)], [12] * 3)


class Walks(unittest.TestCase):
    def test_pointer_words_do_not_end_a_walk_when_following(self):
        i = img([0] * 8)
        doc = {'functions': [{'address': {'segment': 'seg', 'address': '0x%x' % PROM}, 'size': '0x4'}], 'data': []}
        with mock.patch.object(access, 'gather', return_value=(set(), set(), None)), \
                mock.patch('prom.symbols.pointsto.gather', return_value=(set(), set())) as walk:
            access.apply(doc, [(i.unit, i)], {}, {('seg', PROM + 8)}, follow=True)
        self.assertNotIn(PROM + 8, walk.call_args.args[3])


if __name__ == '__main__':
    unittest.main()
