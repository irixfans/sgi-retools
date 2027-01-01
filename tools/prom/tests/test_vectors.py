#!/usr/bin/env python3
"""The vector table at the head of a unit: its slots are vectors, no routine holds them. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_vectors.py
"""
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze  # noqa: E402
from prom.schema import validate  # noqa: E402
from prom.symbols import binary, code_document, jumped, source, split_at, vector_roles  # noqa: E402
from test_bounds import BASE, JR_RA, NOP, T0, T1, addiu, assemble, lw, pop, push, unit  # noqa: E402

SLOTS = 6


def table(extra=()):
    """A unit that begins with a j to its reset code, SLOTS j-and-nop slots (the first is that j), a header of words, a
    run of zeros, then the reset code and two routines it calls."""
    slots = [('j', 'reset'), NOP] + [x for k in range(1, SLOTS) for x in (('j', 'one' if k % 2 else 'two'), NOP)]
    return [*slots, 0x61626364, 0x65666768, *[NOP] * 6, ('label', 'reset'), *push(), ('jal', 'one'), NOP, ('jal', 'two'), NOP, *pop(),
            *extra, ('label', 'one'), addiu(T0, T0, 1), JR_RA, NOP, ('label', 'two'), addiu(T1, T1, 2), JR_RA, NOP, *[NOP] * 4]


def doc_of(items, **kw):
    data, at = assemble(items)
    an = analyze(data)
    doc, stats = code_document(an, 'blob.bin', source.Index().finish(), 'test', BASE, alone=True, **kw)
    return an, doc, stats, at


class Vectors(unittest.TestCase):
    def test_a_run_of_jump_and_nop_slots_at_the_head_is_the_vector_table_and_a_shorter_one_is_not(self):
        data, at = assemble(table())
        img = binary.Image(binary.Unit('seg', BASE, data, None), True)
        binary.find_functions(img, [0])
        self.assertEqual([o for o, _ in img.vector_slots], [8 * k for k in range(SLOTS)])
        self.assertEqual(img.vector_slots[0][1], at['reset'])
        short = [('j', 'reset'), NOP, ('j', 'one'), NOP, ('j', 'two'), NOP, 0x61626364, ('label', 'reset'), *push(), *pop(),
                 ('label', 'one'), JR_RA, NOP, ('label', 'two'), JR_RA, NOP]
        img = binary.Image(binary.Unit('seg', BASE, assemble(short)[0], None), True)
        binary.find_functions(img, [0])
        self.assertFalse(img.vector_slots)

    def test_the_code_file_lists_the_slots_as_vectors_and_no_routine_holds_them(self):
        an, doc, _, at = doc_of(table())
        validate(doc)
        self.assertEqual([(int(v['address']['address'], 16) - BASE, v['size']) for v in doc['vectors']], [(8 * k, '0x8') for k in range(SLOTS)])
        self.assertEqual(doc['vectors'][0]['target'], hex(BASE + at['reset']))
        self.assertEqual(doc['vectors'][1]['target'], hex(BASE + at['one']))
        starts = [int(f['address']['address'], 16) - BASE for f in doc['functions']]
        self.assertEqual(starts[:3], [at['reset'], at['one'], at['two']])

    def test_a_later_table_of_j_slots_past_a_header_is_a_vector_table_too(self):
        later = [('j', 'one'), NOP, ('j', 'two'), NOP] * 2
        _, doc, _, at = doc_of(table((0xffffffff, ('label', 'later'), *later)))
        self.assertEqual([int(v['address']['address'], 16) - BASE for v in doc['vectors']][SLOTS:], [at['later'] + 8 * k for k in range(4)])

    def test_a_unit_with_no_table_has_no_vectors_list(self):
        _, doc, _, _ = doc_of([*push(), *pop(), *push(), *pop(), *push(), *pop(), *[NOP] * 4])
        self.assertNotIn('vectors', doc)

    def test_each_firmware_vector_target_is_a_routine_named_by_its_slot(self):
        items = [*push(), *pop(), *push(), *pop(), ('label', 'halt'), addiu(T0, 0, 1), ('label', 'down'), addiu(T0, T0, 1), JR_RA, NOP, *[NOP] * 4]
        at = assemble(items)[1]
        slots = [{'target': hex(BASE - 0x20000000 + at[n]), 'role': r} for n, r in (('halt', 'Halt'), ('down', 'PowerDown'))]
        roles = vector_roles([{'name': 'arcs.firmware_vector', 'grade': 'established', 'address': {'segment': 'image'}, 'entries': slots}])
        _, doc, _, _ = doc_of(items, roles=roles)
        rows = {int(f['address']['address'], 16) - BASE: (f.get('name'), f['size']) for f in doc['functions']}
        self.assertEqual((rows[at['halt']], rows[at['down']]), (('Halt', '0x4'), ('PowerDown', '0xc')))
        _, doc, _, _ = doc_of(items, roles={'other': roles['image']})      # another unit's vector is not this one's
        self.assertNotIn('Halt', [f.get('name') for f in doc['functions']])

    def test_a_jump_into_the_middle_of_another_routine_gets_a_tail_entry_there(self):
        items = [('label', 'main'), *push(), ('jal', 'other'), NOP, ('jal', 'stub'), NOP, *pop(), ('label', 'other'), addiu(T0, 0, 1), ('label', 'body'),
                 addiu(T0, T0, 1), JR_RA, NOP, ('label', 'stub'), ('j', 'body'), NOP, *[NOP] * 4]
        img, spans, at = unit(items, ('main', 'other', 'stub'))
        funcs = binary.analyse(img, [s for s, _ in spans])
        got = {f.start: (f.size, f.tail) for f in split_at(img, funcs, jumped(img, funcs), tail=True)}
        self.assertEqual((got[at['other']], got[at['body']]), ((4, False), (12, True)))

    def test_a_branch_into_the_middle_of_another_routine_marks_a_shared_tail(self):
        items = [('label', 'main'), JR_RA, NOP, ('label', 'other'), addiu(T0, 0, 1), ('label', 'body'), addiu(T0, T0, 1), JR_RA, NOP,
                 ('label', 'stub'), ('b', 'body'), NOP, *[NOP] * 4]
        img, spans, at = unit(items, ('main', 'other', 'stub'))
        self.assertEqual(jumped(img, binary.analyse(img, [s for s, _ in spans])), {at['body']})

    def test_a_shared_tail_a_vector_slot_targets_is_a_routine(self):
        items = [('j', 'reset'), NOP, *[('j', 'body'), NOP] * (SLOTS - 1), 0x61626364, 0x65666768, *[NOP] * 6, ('label', 'reset'), *push(), ('jal', 'other'), NOP,
                 ('jal', 'stub'), NOP, *pop(), ('label', 'other'), addiu(T0, 0, 1), ('label', 'body'), addiu(T0, T0, 1), JR_RA, NOP,
                 ('label', 'stub'), ('j', 'body'), NOP, *pop(), *pop(), *pop(), *[NOP] * 4]
        _, doc, _, at = doc_of(items)
        kinds = {int(f['address']['address'], 16) - BASE: f['kind'] for f in doc['functions']}
        self.assertEqual(kinds[at['body']], 'function')

    def test_a_routine_that_dispatches_through_a_table_is_not_split(self):
        items = [('label', 'main'), *push(), ('jal', 'other'), NOP, ('jal', 'stub'), NOP, *pop(), ('label', 'other'), lw(T1, 0, T0),
                 T1 << 21 | 8, ('label', 'body'), addiu(T0, T0, 1), JR_RA, NOP, ('label', 'stub'), ('j', 'body'), NOP, *[NOP] * 4]
        img, spans, at = unit(items, ('main', 'other', 'stub'))
        funcs = [binary.Func(s, z, (), [], (), 0, False) for s, z in spans]
        self.assertEqual(jumped(img, funcs), set())


if __name__ == '__main__':
    unittest.main()
