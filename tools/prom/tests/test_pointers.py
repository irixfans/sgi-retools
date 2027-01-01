#!/usr/bin/env python3
"""The pointers promkit build finds in an image's data: sure with a table or a use by code, doubtful otherwise. MIPS
words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_pointers.py
"""
import json
import os
import struct
import sys
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze, build  # noqa: E402
from prom.schema import SchemaError, validate_pointers  # noqa: E402
from prom.symbols import binary, enter_pointed, pointers  # noqa: E402
from test_bounds import BASE, JR_RA, NOP, T0, T1, addiu, assemble, i_type, lw, main_calling, pop, push, unit  # noqa: E402

T9 = 25
JALR_T9 = T9 << 21 | 31 << 11 | 9
S1 = 17


def image():
    items = [*main_calling('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k'),
             ('label', 'a'), *push(), addiu(T0, T0, 1), ('label', 'a_mid'), addiu(T0, T0, 2), *pop(),
             ('label', 'b'), *push(), addiu(T0, T0, 3), *pop(),
             ('label', 'c'), *push(), addiu(T0, T0, 4), *pop(),
             ('label', 'd'), *push(), addiu(T0, T0, 5), *pop(),
             ('label', 'e'), *push(), ('la', T0, 'slot'), lw(T9, 0, T0), JALR_T9, NOP, *pop(),
             ('label', 'f'), *push(), ('la', 8, 'text'), i_type(0x24, 8, 9, 0), *pop(),
             ('label', 'g'), *push(), ('la', T0, 'lit'), lw(T9, 0, T0), JALR_T9, NOP, ('b', 'g_end'), NOP, ('label', 'lit'), ('word', 'b'),
             ('label', 'g_end'), *pop(),
             ('label', 'h'), *push(), ('la', T0, 'lit2'), lw(9, 0, T0), ('b', 'h_end'), NOP, ('label', 'lit2'), ('word', 'c'),
             ('label', 'h_end'), *pop(),
             ('label', 'i'), *push(), ('la', S1, 'walk'), ('label', 'i_loop'), lw(T9, 0, S1), JALR_T9, NOP, addiu(S1, S1, 8), ('b', 'i_loop'), NOP, *pop(),
             ('label', 'j'), *push(), ('la', T0, 'lit3'), lw(9, 0, T0), ('b', 'j_end'), NOP, ('label', 'lit3'), ('word', 'text'),
             ('label', 'j_end'), *pop(),
             ('label', 'k'), *push(), ('la', T1, 'walk2'), ('bnez', T0, 'k_set'), NOP, ('b', 'k_end'), NOP,
             ('label', 'k_set'), addiu(S1, T1, 0), ('label', 'k_loop'), lw(T9, 4, S1), JALR_T9, NOP, addiu(S1, S1, 12), ('b', 'k_loop'), NOP,
             ('label', 'k_end'), *pop(),
             *[NOP] * 8,
             ('label', 'table'), ('word', 'a'), ('word', 'b'), ('word', 'c'), 0, 0,
             ('label', 'lone'), ('word', 'd'), *[0] * 18,
             ('label', 'pair'), ('word', 'b'), ('word', 'text'), *[0] * 18,
             ('label', 'slot'), ('word', 'b'), *[0] * 18,
             ('label', 'walk'), ('word', 'b'), 0, ('word', 'd'), 0, 0, 0, *[0] * 18,
             ('label', 'walk2'), 0, ('word', 'b'), 0, 0, ('word', 'd'), 0, 0, 0, 0, *[0] * 18,
             ('label', 'recs'), ('word', 'a'), 0, ('word', 'b'), 0, 0, ('word', 'c'), 0, *[0] * 18,
             ('label', 'middle'), ('word', 'a_mid'), 0, 0,
             ('label', 'plain'), 0x00000040, BASE + 0x1000000, 0x1fc00000 + 8, 0,
             ('label', 'text'), 0x68656c6c, 0x6f20776f, 0x726c6400, 0]
    data, at = assemble(items)
    return data, at


def run():
    data, at = image()
    out, rep = build.build(data, 'blob.img', None, [], None)
    rows = json.loads(out['blob.img.pointers.json'])
    return rows, at, rep, json.loads(out['blob.img.code.json'])


class Bss(unittest.TestCase):
    def test_a_pointer_into_the_memory_the_code_clears_past_the_image_is_bss_and_only_evidence_makes_it_sure(self):
        def items(end):
            return [*main_calling('start'), ('label', 'start'), *push(), ('la', 4, 'end'), ('jal', 'clear'), addiu(5, 0, 0x100), *pop(),
                    ('label', 'clear'), i_type(0x2b, 4, 0, 0), JR_RA, NOP,
                    *[NOP] * 8,
                    ('label', 'table'), end + 4, end + 12, end + 20, *[0] * 18,
                    ('label', 'lone'), end + 0x40, *[0] * 18,
                    ('label', 'past'), end + 0x100, 0, ('label', 'end')]
        end = BASE + assemble(items(0))[1]['end']
        data, at = assemble(items(end))
        out, _ = build.build(data, 'blob.img', None, [], None)
        rows = json.loads(out['blob.img.pointers.json'])
        validate_pointers(rows)
        got = {int(r['address'], 16) - BASE: (r['target_kind'], r['sure']) for r in rows if int(r['target'], 16) >= end}
        self.assertEqual(got, {**{at['table'] + 4 * n: ('bss', True) for n in range(3)}, at['lone']: ('bss', False)})

    def test_data_rows_between_its_entries_leave_a_bss_column_sure(self):
        def items(end):
            return [*main_calling('start'), ('label', 'start'), *push(), ('la', 4, 'end'), ('jal', 'clear'), addiu(5, 0, 0x100), *pop(),
                    ('label', 'clear'), i_type(0x2b, 4, 0, 0), JR_RA, NOP,
                    *[NOP] * 8,
                    ('label', 'table'), end + 4, 0, ('word', 'text'), 0, ('word', 'text'), 0, end + 12, *[0] * 5, end + 20, *[0] * 18,
                    ('label', 'text'), 0x68656c6c, 0x6f000000, ('label', 'end')]
        end = BASE + assemble(items(0))[1]['end']
        data, at = assemble(items(end))
        doc = json.loads(build.build(data, 'blob.img', None, [], None)[0]['blob.img.code.json'])
        segment = doc['functions'][0]['address']['segment']
        doc['data'] = [{'address': {'segment': segment, 'address': hex(BASE + at['text'])}, 'size': '0x8'}]
        rows = pointers.find(analyze(data), doc)[0]
        self.assertTrue(next(r for r in rows if int(r['address'], 16) == BASE + at['table'] + 48)['sure'])



class Wide(unittest.TestCase):
    def test_a_routine_start_in_a_64_bit_unit_is_sure_beside_a_null_slot_and_alone(self):
        base = 0xc000000010100000
        a, b = base + 0, base + 8
        words = [JR_RA, NOP, JR_RA, NOP, 0x0b, 0, a >> 32, a & 0xffffffff, 0, 0, b >> 32, b & 0xffffffff]
        img = binary.Image(binary.Unit('seg', base, struct.pack('>%dI' % len(words), *words), [(0, 16)]))
        doc = {'functions': [{'address': {'segment': 'seg', 'address': hex(x)}, 'size': '0x8'} for x in (a, b)], 'data': []}
        rows = pointers.find(None, doc, only=img, zeroed=False)[0]
        self.assertEqual([(r['target'], r['sure']) for r in rows], [(hex(a), True), (hex(b), True)])


class Pointers(unittest.TestCase):
    def setUp(self):
        self.rows, self.at, self.rep, self.code = run()
        self.by = {int(r['address'], 16): r for r in self.rows}

    def row(self, label):
        return self.by[BASE + self.at[label]]

    def test_a_table_of_routine_pointers_is_sure_and_says_which_entry(self):
        for n, label in enumerate(('table', 'table+4', 'table+8'), 1):
            at = BASE + self.at['table'] + 4 * (n - 1)
            r = self.by[at]
            self.assertEqual((r['sure'], r['target_kind'], r['width'], r['in_code']), (True, 'routine', 4, False))
            self.assertIn('entry %d of 3 routine pointers 4 bytes apart' % n, r['why'])
        self.assertEqual(self.by[BASE + self.at['table']]['target'], hex(BASE + self.at['a']))
        self.assertEqual(self.by[BASE + self.at['table']]['target_row'], hex(BASE + self.at['a']))

    def test_a_pointer_that_code_loads_and_calls_through_is_sure_without_a_table(self):
        r = self.row('slot')
        self.assertEqual((r['sure'], r['target'], r['target_kind']), (True, hex(BASE + self.at['b']), 'routine'))
        self.assertRegex(r['why'], r'code at 0x[0-9a-f]+ loads it and calls through it')

    def test_a_lone_value_that_matches_is_doubtful_and_says_what_is_missing(self):
        r = self.row('lone')
        self.assertEqual((r['sure'], r['target'], r['target_kind']), (False, hex(BASE + self.at['d']), 'routine'))
        self.assertIn('no table around it and no code loads it', r['why'])

    def test_a_pointer_into_a_data_row_names_the_row_and_a_pair_is_not_a_table(self):
        r = self.by[BASE + self.at['pair'] + 4]
        self.assertEqual((r['sure'], r['target_kind'], r['target_row']), (False, 'data', hex(BASE + self.at['text'])))
        self.assertIn('run of two', r['why'])

    def test_a_literal_pool_word_among_the_instructions_is_listed_only_because_code_loads_it(self):
        used, idle = self.row('lit'), self.row('lit3')
        self.assertEqual((used['in_code'], used['sure'], used['target']), (True, True, hex(BASE + self.at['b'])))
        self.assertEqual((idle['in_code'], idle['sure'], idle['target_kind']), (True, False, 'data'))
        self.assertIn('loaded by code at', idle['why'])
        self.assertEqual({r['address'] for r in self.rows if r['in_code']}, {used['address'], idle['address'], self.row('lit2')['address']})

    def test_a_loaded_word_that_is_exactly_a_routine_start_is_sure_with_no_call_through_it(self):
        r = self.row('lit2')
        self.assertEqual((r['sure'], r['target_kind']), (True, 'routine'))
        self.assertRegex(r['why'], r'code at 0x[0-9a-f]+ loads it and its value is a routine start')

    def test_the_entries_of_a_table_a_stepping_pointer_walks_are_sure_up_to_the_first_that_is_not_a_pointer(self):
        first, second = self.row('walk'), self.by[BASE + self.at['walk'] + 8]
        for r in (first, second):
            self.assertEqual(r['sure'], True)
            self.assertRegex(r['why'], r'loads it through a pointer that starts at 0x[0-9a-f]+ and steps 8 bytes, and calls through it')
        self.assertEqual(first['why'][first['why'].index('starts'):], second['why'][second['why'].index('starts'):])

    def test_a_walked_table_is_found_when_a_branch_that_is_the_only_way_in_sets_the_register_up(self):
        for k, name in enumerate(('b', 'd')):
            r = self.by[BASE + self.at['walk2'] + 4 + 12 * k]
            self.assertEqual((r['sure'], r['target']), (True, hex(BASE + self.at[name])))
            self.assertRegex(r['why'], r'steps 12 bytes, and calls through it')

    def test_routine_pointers_in_records_of_different_widths_are_sure_when_three_lie_within_64_bytes(self):
        for k, (off, name) in enumerate(((0, 'a'), (8, 'b'), (20, 'c')), 1):
            r = self.by[BASE + self.at['recs'] + off]
            self.assertEqual((r['sure'], r['target']), (True, hex(BASE + self.at[name])))
            self.assertIn('entry %d of 3 routine pointers in records at most 64 bytes apart from %s' % (k, hex(BASE + self.at['recs'])), r['why'])

    def test_values_that_are_not_pointers_are_not_listed(self):
        for label in ('plain',):
            for k in range(4):
                self.assertNotIn(BASE + self.at[label] + 4 * k, self.by, label)

    def test_a_doubtful_value_inside_a_routine_is_listed_as_a_label_of_it(self):
        r = self.row('middle')
        self.assertEqual((r['sure'], r['target'], r['target_kind'], r['target_row']),
                         (False, hex(BASE + self.at['a_mid']), 'label', hex(BASE + self.at['a'])))

    def test_a_label_table_taking_one_record_leaves_the_others_sure(self):
        items = [*main_calling('a', 'b', 'c'), ('label', 'a'), *push(), addiu(T0, T0, 1), ('label', 'a_mid'), addiu(T0, T0, 2), *pop(),
                 ('label', 'b'), *push(), *pop(), ('label', 'c'), *push(), *pop(), *[NOP] * 8,
                 ('label', 'recs'), ('word', 'a'), 0, ('word', 'b'), 0, 0, ('word', 'c'), ('word', 'a_mid'), ('word', 'a_mid'), 0]
        data, at = assemble(items)
        code = json.loads(build.build(data, 'blob.img', None, [], None)[0]['blob.img.code.json'])
        sure = {int(r['address'], 16) - BASE - at['recs']: r['sure'] for r in pointers.find(analyze(data), code)[0]}
        self.assertEqual((sure[0], sure[8]), (True, True))

    def test_sure_pointers_at_a_delay_slot_make_it_an_entry_that_overlaps_the_routine_owning_it(self):
        items = [*main_calling('a', 'b'), ('label', 'a'), addiu(T0, T0, 1), JR_RA, ('label', 'slot'), addiu(T0, T0, 2),
                 ('label', 'b'), *push(), addiu(T0, T0, 3), *pop(), *[NOP] * 8,
                 ('label', 'table'), ('word', 'a'), ('word', 'slot'), ('word', 'b'), 0]
        data, at = assemble(items)
        out, _ = build.build(data, 'blob.img', None, [], None)
        sizes = {int(f['address']['address'], 16) - BASE: int(f['size'], 16) for f in json.loads(out['blob.img.code.json'])['functions']}
        self.assertEqual((sizes[at['a']], sizes[at['slot']]), (12, 4))
        r = next(r for r in json.loads(out['blob.img.pointers.json']) if int(r['address'], 16) == BASE + at['table'] + 4)
        self.assertEqual((r['sure'], r['target_kind'], r['target_row']), (True, 'routine', hex(BASE + at['slot'])))

    def test_only_a_value_code_calls_through_cuts_a_routine_in_its_middle(self):
        items = [*main_calling('a', 'b'),
                 ('label', 'a'), *push(), ('label', 'loop'), addiu(T0, T0, 1), ('label', 'back'), ('bnez', T0, 'loop'), ('label', 'ds'), NOP, *pop(),
                 ('label', 'b'), *push(), ('la', T0, 'slot'), lw(T9, 0, T0), JALR_T9, NOP, ('label', 'used'), addiu(T0, T0, 2), *pop(),
                 *[NOP] * 8,
                 ('label', 'table'), ('word', 'a'), ('word', 'back'), ('word', 'b'), ('word', 'ds'), *[0] * 17,
                 ('label', 'slot'), ('word', 'used'), 0]
        data, at = assemble(items)
        code = json.loads(build.build(data, 'blob.img', None, [], None)[0]['blob.img.code.json'])
        starts = {int(f['address']['address'], 16) - BASE for f in code['functions']}
        self.assertEqual((at['back'] in starts, at['ds'] in starts, at['used'] in starts), (False, False, True))

    def test_a_slot_of_a_table_of_routines_cuts_the_routine_it_lands_in(self):
        items = [*main_calling('a', 'b', 'c'), ('label', 'a'), *push(), addiu(T0, T0, 1), ('label', 'mid'), addiu(T0, T0, 2), *pop(),
                 ('label', 'b'), *push(), *pop(), ('label', 'c'), *push(), *pop(), *[NOP] * 8,
                 ('label', 'table'), ('word', 'a'), ('word', 'b'), ('word', 'mid'), ('word', 'c'), 0]
        data, at = assemble(items)
        code = json.loads(build.build(data, 'blob.img', None, [], None)[0]['blob.img.code.json'])
        self.assertIn(at['mid'], {int(f['address']['address'], 16) - BASE for f in code['functions']})

    def test_a_slot_of_a_table_of_routines_is_an_entry_in_a_routine_with_a_computed_jump_too(self):
        items = [*main_calling('a', 'b', 'c'), ('label', 'a'), *push(), ('bnez', T0, 'mid'), NOP, T0 << 21 | 8, NOP,
                 ('label', 'mid'), addiu(T0, T0, 2), *pop(), ('label', 'b'), *push(), *pop(), ('label', 'c'), *push(), *pop(), *[NOP] * 8,
                 ('label', 'table'), ('word', 'a'), ('word', 'b'), ('word', 'mid'), ('word', 'c'), 0]
        data, at = assemble(items)
        code = json.loads(build.build(data, 'blob.img', None, [], None)[0]['blob.img.code.json'])
        self.assertIn(at['mid'], {int(f['address']['address'], 16) - BASE for f in code['functions']})

    def test_a_switch_default_stays_inside_its_dispatcher(self):
        sll = 4 << 16 | T1 << 11 | 2 << 6
        addu = T0 << 21 | T1 << 16 | T0 << 11 | 0x21
        items = [*main_calling('sw', 'a', 'b', 'c'), ('label', 'sw'), *push(), i_type(0xb, 4, T1, 4), ('b0', T1, 'default'), NOP,
                 sll, ('la', T0, 'table'), addu, lw(T0, 0, T0), ('label', 'jump'), T0 << 21 | 8, NOP, ('label', 'default'), *pop(),
                 ('label', 'a'), *push(), *pop(), ('label', 'b'), *push(), *pop(), ('label', 'c'), *push(), *pop(), *[NOP] * 8,
                 ('label', 'table'), ('word', 'a'), ('word', 'default'), ('word', 'b'), ('word', 'c'), 0]
        img, spans, at = unit(items, ('sw', 'a', 'b', 'c'))
        funcs = [binary.Func(start, size, (), [], (), 0, False) for start, size in spans]
        target = BASE + at['default']
        self.assertIn(at['default'] // 4, img.flow.table(at['jump'] // 4, at['sw'] // 4))

        def candidate(*args, dispatched, **kwargs):
            dispatched.add(target)
            return [{'sure': True, 'target_kind': 'label', 'target': hex(target)}], {}

        with patch.object(pointers, 'find', side_effect=candidate):
            sizes = {f.start: f.size for f in enter_pointed(analyze(assemble(items)[0]), img, funcs, 'seg')}
        self.assertNotIn(at['default'], sizes)
        self.assertEqual(sizes[at['sw']], at['a'] - at['sw'])

    def test_a_start_in_a_record_with_a_table_label_is_still_sure(self):
        items = [*main_calling('a', 'b', 's'), ('label', 'a'), *push(), addiu(T0, T0, 1), ('label', 'x'), addiu(T0, T0, 2), *pop(),
                 ('label', 'b'), *push(), *pop(), ('label', 's'), ('bnez', T0, 'p'), NOP, T0 << 21 | 8, NOP, ('label', 'p'), addiu(T0, T0, 3), JR_RA, NOP, *[NOP] * 8,
                 ('label', 'recs'), ('word', 'b'), *[0] * 7, ('word', 'p'), 0, ('word', 'x'), 0, ('word', 'p'), 0, ('word', 'p'), 0, ('word', 'b'), 0]
        data, at = assemble(items)
        rows = json.loads(build.build(data, 'blob.img', None, [], None)[0]['blob.img.pointers.json'])
        self.assertTrue(next(r for r in rows if int(r['address'], 16) == BASE + at['recs'])['sure'])

    def test_a_table_of_case_blocks_no_walk_reaches_is_sure_labels(self):
        items = [*main_calling('sw', 'a', 'b'), ('label', 'a'), *push(), *pop(), ('label', 'b'), *push(), *pop(), ('label', 'sw'), *push(), T0 << 21 | 8, NOP, ('label', 'x'), addiu(T0, T0, 1), ('b', 'out'), NOP,
                 ('label', 'y'), addiu(T0, T0, 2), ('b', 'out'), NOP, ('label', 'z'), addiu(T0, T0, 3), ('label', 'out'), *pop(),
                 *[NOP] * 8, ('label', 'table'), ('word', 'x'), ('word', 'y'), ('word', 'z'), 0]
        data, at = assemble(items)
        rows = json.loads(build.build(data, 'blob.img', None, [], None)[0]['blob.img.pointers.json'])
        got = [(r['sure'], r['target_kind'], r['target_row']) for r in rows if int(r['address'], 16) >= BASE + at['table']]
        self.assertEqual(got, [(True, 'label', hex(BASE + at['sw']))] * 3)

    def test_labels_no_walk_reaches_leave_a_record_of_starts_sure(self):
        items = [*main_calling('a', 'b', 'sw'), ('label', 'a'), *push(), *pop(), ('label', 'b'), *push(), *pop(),
                 ('label', 'sw'), *push(), ('bnez', T0, 'l1'), NOP, ('bnez', T1, 'l2'), NOP, T0 << 21 | 8, NOP,
                 ('label', 'x1'), addiu(T0, T0, 1), ('b', 'out'), NOP, ('label', 'x2'), addiu(T0, T0, 2), ('b', 'out'), NOP,
                 ('label', 'l1'), addiu(T0, T0, 3), ('b', 'out'), NOP, ('label', 'l2'), addiu(T0, T0, 4), ('label', 'out'), *pop(), *[NOP] * 8,
                 ('label', 'recs'), ('word', 'l1'), 0, ('word', 'x1'), 0, ('word', 'l2'), 0, ('word', 'x2'), 0, 0, 0, 0, ('word', 'a'), 0, ('word', 'b'), 0]
        data, at = assemble(items)
        rows = json.loads(build.build(data, 'blob.img', None, [], None)[0]['blob.img.pointers.json'])
        sure = {int(r['address'], 16) - BASE - at['recs']: r['sure'] for r in rows}
        self.assertEqual((sure[44], sure[52]), (True, True))

    def test_no_instruction_is_listed_and_every_row_validates(self):
        validate_pointers(self.rows)
        self.assertEqual([r for r in self.rows if int(r['address'], 16) < BASE + self.at['table'] and not r['in_code']], [])
        self.assertEqual([int(r['address'], 16) for r in self.rows], sorted(int(r['address'], 16) for r in self.rows))
        with self.assertRaises(SchemaError):
            validate_pointers([dict(self.rows[0], width=2)])

    def test_two_runs_write_the_same_bytes(self):
        data, _ = image()
        a = build.build(data, 'blob.img', None, [], None)[0]['blob.img.pointers.json']
        b = build.build(data, 'blob.img', None, [], None)[0]['blob.img.pointers.json']
        self.assertEqual(a, b)

    def test_a_map_a_corrections_file_fixes_lists_the_same_pointers(self):
        data, _ = image()
        rows, _ = pointers.find(analyze(data), self.code, alone=False)
        self.assertEqual([(r['address'], r['sure']) for r in rows], [(r['address'], r['sure']) for r in self.rows])


if __name__ == '__main__':
    unittest.main()
