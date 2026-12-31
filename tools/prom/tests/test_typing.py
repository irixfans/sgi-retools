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
from prom.symbols import access, binary, corrections, datarows, formats, pointers, pointsto, regions  # noqa: E402
from test_bounds import JR_RA, T0, addiu, i_type, lui, lw, sw  # noqa: E402

PROM, KSEG0 = 0xbfc00000, 0x9fc00000
LUI_T0, LW = 0x3c080000, lw(9, 0x20, T0)


def img(words, base=PROM):
    got = binary.Image(binary.Unit('seg', base, struct.pack('>%dI' % len(words), *words), None))
    got.derived = True
    return got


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


class Flows(unittest.TestCase):
    def test_an_index_plus_a_base_walks_from_the_base_in_either_order(self):
        base, index = (None, 0x100, 0), ('idx', 1, 20)
        self.assertEqual(access._add(index, base), (None, 0x100, 20))
        self.assertEqual(access._add(base, index), (None, 0x100, 20))

    def test_an_address_built_across_the_end_of_the_alias_names_the_prom(self):
        i = img([0] * 4)
        flow = pointsto._Flow(pointsto._World(i, [], PROM, [], set()), PROM, 0, 4)
        self.assertEqual(flow._moved((None, KSEG0 + 0x1000, 0), -0x1000 + 8, False), (None, PROM + 8, 0))

    def test_a_block_copied_out_of_the_image_keeps_its_source(self):
        i = img([0] * 4)
        world = pointsto._World(i, [], PROM, [], set())
        world._copy([(None, PROM, 0)], [(None, 0xa8740000, 0)], 8)
        self.assertEqual(world.copies, {(None, 0xa8740000, 8, None, PROM)})


class Stored(unittest.TestCase):
    def test_a_load_through_a_global_that_holds_a_table_reads_the_table_at_its_width(self):
        lui_t0, t1 = LUI_T0 | PROM >> 16, 9
        i = img([lui_t0, addiu(t1, T0, 0x40), lui(T0, 0x8000), sw(t1, 0x100, T0), JR_RA, 0,
                 lui(T0, 0x8000), lw(t1, 0x100, T0), i_type(0x25, t1, 2, 6), JR_RA, 0] + [0] * 21)
        uses, _, _ = access.gather(i, [(PROM, 24, PROM), (PROM + 24, 20, PROM + 24)])
        self.assertIn((PROM + 0x46, 0, 2, False), uses)


class Scaled(unittest.TestCase):
    def test_an_index_times_twelve_made_by_shifts_keeps_the_fields_of_a_record_apart(self):
        a0, t1, hi = 4, 9, PROM >> 16
        code = [lui(T0, hi), addiu(T0, T0, 0x40), a0 << 16 | t1 << 11 | 2 << 6, t1 << 21 | a0 << 16 | t1 << 11 | 0x23,
                t1 << 16 | t1 << 11 | 2 << 6, t1 << 21 | T0 << 16 | t1 << 11 | 0x21, lw(t1, 4, t1), i_type(0x24, t1, 2, 0), JR_RA, 0]
        table = [PROM + 0x80, PROM + 0x90, 0, PROM + 0xa0, PROM + 0xb0, 0]
        words = code + [0] * (16 - len(code)) + table + [0] * 26
        uses, _ = pointsto.gather(img(words), [(PROM, 4 * len(code), PROM)], PROM + 0x40, [], set())
        self.assertEqual({a - PROM for a, _, w, _ in uses if w == 1}, {0x90, 0xb0})


class Copied(unittest.TestCase):
    def types(self, direct, copied):
        here, copy = PROM + 0x20, ('h', 1)
        def run(flow):
            flow.world.seen |= {(None, here, s, w) for s, w in direct} | {(copy, 0, 0, copied)}
            flow.world.copies.add((copy, 0, 8, None, here))
        with mock.patch.object(pointsto._Flow, 'run', run):
            uses, _ = pointsto.gather(img([0] * 16), [(PROM, 16, PROM)], PROM, [], set())
        return access.items(uses, PROM + 0x20, PROM + 0x24, [PROM + 0x24], lambda a, w: False)

    def test_a_use_seen_only_through_a_copy_does_not_contest_a_direct_one(self):
        self.assertEqual(self.types([(0, 4)], 2), {PROM + 0x20: 4})

    def test_two_widths_seen_only_through_copies_leave_the_wider_one(self):
        here = PROM + 0x20
        uses = {(here, 0, 4, access.COPY), (here, 0, 2, access.COPY)}
        self.assertEqual(access.items(uses, here, here + 4, [], lambda a, w: False), {here: 4})

    def test_a_word_seen_through_a_copy_still_outweighs_a_walk_by_bytes(self):
        self.assertEqual(self.types([(1, 1)], 4), {PROM + 0x20: 4})


class Stated(unittest.TestCase):
    def test_a_data_correction_replaces_the_placeholders_it_overlaps(self):
        text = 'sha256 = "x"\n[[data]]\nsegment = "seg"\naddress = "0x%x"\nsize = "0x8"\ntype = "unsigned int[2]"\ngrade = "inferred"\nwhy = "w"\n' % (PROM + 4)
        fixes = corrections.load(text, 'x')
        self.assertEqual(corrections.load(corrections.dump('x', fixes)), fixes)
        self.assertEqual(corrections.apply(img([0]), [], fixes, 'seg'), [])
        doc = {'data': [row(PROM, 16, 'unsigned char[16]')]}
        datarows.state(doc, fixes, {})
        self.assertEqual(shapes(doc['data']), [(0, 'unsigned char[4]'), (4, 'unsigned int[2]'), (12, 'unsigned char[4]')])
        with self.assertRaises(corrections.CorrectionError):
            datarows.state(doc, fixes, {})
        with self.assertRaises(corrections.CorrectionError):
            corrections.load(text.replace('0x8', '0x6'))


class RegisterTables(unittest.TestCase):
    def test_a_table_printf_decodes_gives_its_records_and_value_lists(self):
        name = PROM + 60
        words = ([0xf0, 4, name, 0, PROM + 40] + [0] * 5 +        # one record and the zero record
                 [1, name, 0, 0, 0] +                             # its value list
                 [0x6f6e0000])                                    # "on"
        got = formats.register_tables(struct.pack('>%dI' % len(words), *words), PROM)
        self.assertEqual(got, [(0, 'unsigned int', 2), (8, 'void *', 3), (40, 'unsigned int', 1), (44, 'void *', 1),
                               (48, 'unsigned int', 2), (20, 'unsigned int', 5)])


class Carve(unittest.TestCase):
    def test_a_sure_pointer_cuts_a_byte_row_but_not_a_typed_one(self):
        sure = [{'segment': 'seg', 'sure': True, 'width': 4, 'address': '0x%x' % (PROM + a)} for a in (4, 16)]
        doc = {'data': [row(PROM, 12, 'unsigned char[12]'), row(PROM + 16, 4, 'unsigned int')]}
        datarows.carve(doc, sure)
        self.assertEqual(shapes(doc['data']), [(0, 'unsigned char[4]'), (4, 'void *'), (8, 'unsigned char[4]'), (16, 'unsigned int')])


class Strings(unittest.TestCase):
    def test_slots_of_latin_1_strings_are_char_and_a_word_with_a_hole_is_not(self):
        i = img([0xe7000000, 0x1b5b4400])
        self.assertEqual(datarows.infer(i, PROM, 8, set(), set()), 'char[8]')
        self.assertFalse(access._slots(PROM, bytes.fromhex('41004200')))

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


class Parsed(unittest.TestCase):
    def test_a_map_with_facts_is_not_guessed_at(self):
        i = img([0xe7000000, 0x1b5b4400])
        i.derived = False
        self.assertEqual(datarows.infer(i, PROM, 8, set(), set()), 'unsigned char[8]')


class Columns(unittest.TestCase):
    def test_a_column_is_followed_past_the_other_fields_of_its_record(self):
        order = [0, 4, 12, 16, 24, 28]
        cands = {o: (0, 'data') for o in order}
        got = pointers._tables(order, cands, 4)
        self.assertEqual([got[o][2] for o in (0, 12, 24)], [12] * 3)


class Records(unittest.TestCase):
    def test_every_pointer_field_of_a_record_with_gaps_has_its_column(self):
        order = [0, 4, 20, 24, 40, 44]
        got = pointers._tables(order, {o: (0, 'data') for o in order}, 4)
        self.assertEqual([got[o][2] for o in (4, 24, 44)], [20] * 3)


class RoutineColumns(unittest.TestCase):
    def test_a_routine_column_does_not_cross_a_null_field(self):
        order = [0, 4, 20, 24, 40, 44]
        got = pointers._tables(order, {o: (0, 'routine') for o in order}, 4)
        self.assertNotIn(4, got)


class Walks(unittest.TestCase):
    def test_pointer_words_do_not_end_a_walk_when_following(self):
        i = img([0] * 8)
        doc = {'functions': [{'address': {'segment': 'seg', 'address': '0x%x' % PROM}, 'size': '0x4'}], 'data': []}
        with mock.patch.object(access, 'gather', return_value=(set(), set(), None)), \
                mock.patch('prom.symbols.pointsto.gather', return_value=(set(), set())) as walk:
            access.apply(doc, [(i.unit, i)], {}, {('seg', PROM + 8)}, follow=True)
        self.assertNotIn(PROM + 8, walk.call_args.args[3])


class CutStrings(unittest.TestCase):
    def test_a_walk_s_own_pointer_does_not_leave_its_short_string_one_byte_long(self):
        i = img([0, struct.unpack('>I', b'A3\0\0')[0], 0])
        doc = {'functions': [{'address': {'segment': 'seg', 'address': '0x%x' % PROM}, 'size': '0x4'}], 'data': []}
        walk = {(PROM + 4, 1, 1, False)}, {PROM + 4, PROM + 5}
        with mock.patch.object(access, 'gather', return_value=(set(), set(), None)), \
                mock.patch('prom.symbols.pointsto.gather', return_value=walk):
            access.apply(doc, [(i.unit, i)], {}, follow=True)
        self.assertEqual(shapes(doc['data']), [(4, 'char[4]')])


class Formats(unittest.TestCase):
    def test_a_decoded_object_replaces_byte_rows_and_leaves_typed_ones(self):
        i = img([0] * 8)
        doc = {'data': [row(PROM, 16, 'unsigned char[16]'), row(PROM + 16, 4, 'unsigned int')]}
        with mock.patch.object(formats, 'spans', return_value=[(4, 'unsigned short', 4), (16, 'unsigned short', 2)]):
            formats.apply(doc, [(i.unit, i)], {})
        self.assertEqual(shapes(doc['data']),
                         [(0, 'unsigned char[4]'), (4, 'unsigned short[4]'), (12, 'unsigned char[4]'), (16, 'unsigned int')])

    def test_a_timing_descriptor_is_found_by_its_table_counts(self):
        short, byte, frame, line = 0x10, 0x18, 0x20, 0x28        # 4 frame and 2 line halfwords
        at = line + 4
        data = bytearray(at + 40)
        struct.pack_into('>12xIH2xIH2x2I', data, at, PROM + frame, 4, PROM + line, 2, PROM + short, PROM + byte)
        found = formats._timings(bytes(data), PROM)
        self.assertIn((frame, 'unsigned short', 4), found)
        self.assertIn((line, 'unsigned short', 2), found)
        struct.pack_into('>H', data, at + 16, 6)
        self.assertEqual(formats._timings(bytes(data), PROM), [])


if __name__ == '__main__':
    unittest.main()
