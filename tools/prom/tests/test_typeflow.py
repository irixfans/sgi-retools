#!/usr/bin/env python3
"""Struct pointer types carried between routines, members and globals, against MIPS words assembled here.

Run: python3 tools/prom/tests/test_typeflow.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom.symbols import binary, protos, typeflow  # noqa: E402
from test_bounds import A0, A1, BASE, JR_RA, NOP, T0, T1, addiu, assemble, lui, lw, pop, push, sw  # noqa: E402

V0, A2 = 2, 6


def sll(rd, rt, n):
    return rt << 16 | rd << 11 | n << 6


def addu(rd, rs, rt):
    return rs << 21 | rt << 16 | rd << 11 | 0x21

HEADER = '''struct sg { unsigned int address; };
struct unit { unsigned int id; struct sg *list; void *copy; };
'''


def program(items, prototypes, rows=(), header=HEADER):
    """(types, conflicts, key) of routines assembled here: prototypes is {label: prototype} in address order, and
    key(label, k) names a parameter's slot."""
    data, at = assemble(items)
    img = binary.Image(binary.Unit('seg', BASE, data, None))
    ends = [at[n] for n in list(prototypes)[1:]] + [len(data)]
    functions = [{'address': {'segment': 'seg', 'address': '0x%x' % (BASE + at[n])}, 'size': '0x%x' % (end - at[n]), 'prototype': p}
                 for (n, p), end in zip(prototypes.items(), ends)]
    data_rows = [{'address': {'segment': 'seg', 'address': '0x%x' % a}, 'size': '0x4', 'type': t} for a, t in rows]
    types, clashes, _ = typeflow.propagate({'seg': img}, functions, data_rows, protos.Header(header))
    return types, clashes, lambda n, k: ('p', 'seg', BASE + at[n], k)


class Propagation(unittest.TestCase):
    def test_a_typed_global_types_the_parameters_and_the_member_its_pointer_reaches(self):
        types, clashes, p = program(
            [('label', 'main'), *push(), lui(T0, 0x8011), lw(A0, 0, T0), lw(A1, 4, A0), ('jal', 'f'), NOP, *pop(),
             ('label', 'f'), sw(A1, 8, A0), *pop(0)],
            {'main': 'void main(void)', 'f': 'void f(void *a0, void *a1)'}, [(0x80110000, 'struct unit *')])
        self.assertEqual((types[p('f', 0)], types[p('f', 1)], types[('f', 'unit', 8)], clashes), ('unit', 'sg', 'sg', {}))

    def test_a_declared_result_reaches_the_parameter_it_is_passed_to(self):
        types, _, p = program(
            [('label', 'main'), *push(), ('jal', 'g'), NOP, ('jal', 'f'), addu(A0, V0, 0), *pop(),
             ('label', 'g'), JR_RA, NOP, ('label', 'f'), JR_RA, NOP],
            {'main': 'void main(void)', 'g': 'struct unit *g(void)', 'f': 'void f(void *a0)'})
        self.assertEqual(types[p('f', 0)], 'unit')

    def test_two_types_joined_through_untyped_members_leave_every_slot_between_them_untyped(self):
        types, clashes, _ = program(   # x -> pair.m -> pair.n <- y
            [('label', 'main'), *push(), lui(T0, 0x8011), lw(A0, 0, T0), lw(A1, 4, T0), lw(A2, 8, T0),
             sw(A0, 0, A2), lw(T1, 0, A2), sw(T1, 4, A2), sw(A1, 4, A2), *pop()],
            {'main': 'void main(void)'}, [(0x80110000, 'struct sg *'), (0x80110004, 'struct unit *'), (0x80110008, 'struct pair *')],
            HEADER + 'struct pair { void *m; void *n; };\n')
        both = ['sg', 'unit']
        self.assertEqual((clashes[('f', 'pair', 0)], clashes[('f', 'pair', 4)]), (both, both))
        self.assertNotIn(('f', 'pair', 0), types)
        self.assertNotIn(('f', 'pair', 4), types)

    def test_two_declared_slots_that_hold_one_pointer_are_reported(self):
        _, clashes, _ = program(
            [('label', 'main'), *push(), lui(T0, 0x8011), lw(A0, 0, T0), sw(A0, 4, T0), *pop()],
            {'main': 'void main(void)'}, [(0x80110000, 'struct sg *'), (0x80110004, 'struct unit *')])
        self.assertEqual(sorted(clashes.values()), [['sg', 'unit'], ['sg', 'unit']])

    def test_a_function_pointer_parameter_keeps_its_own_commas(self):
        got = typeflow._retype('void h(void (*cb)(int, int), void *a1)', protos.Header(HEADER), {('p', 'seg', 0, 1): 'unit'}, ('seg', 0))
        self.assertEqual(got, 'void h(void (*cb)(int, int), struct unit *a1)')

    def test_a_pointer_loaded_from_an_indexed_member_survives_the_path_that_skips_the_load(self):
        types, _, p = program(
            [('label', 'main'), *push(), lui(T0, 0x8011), lw(A1, 0, T0),
             addiu(T1, 0, 255), ('bnez', A0, 'load'), NOP, ('b', 'go'), NOP,
             ('label', 'load'), lui(T1, 0), ('label', 'go'), sll(T1, T1, 2), addu(T1, A1, T1), lw(A0, 4, T1),
             ('jal', 'f'), NOP, *pop(), ('label', 'f'), JR_RA, NOP],
            {'main': 'void main(unsigned int a0)', 'f': 'void f(void *a0)'}, [(0x80110000, 'struct table *')],
            HEADER + 'struct table { unsigned int n; struct unit *units[4]; };\n')
        self.assertEqual(types[p('f', 0)], 'unit')

    def test_callers_that_disagree_give_a_parameter_nothing_and_no_conflict(self):
        types, clashes, p = program(
            [('label', 'main'), *push(), lui(T0, 0x8011), ('jal', 'f'), lw(A0, 0, T0), lui(T0, 0x8011), ('jal', 'f'), lw(A0, 4, T0), *pop(),
             ('label', 'f'), JR_RA, NOP],
            {'main': 'void main(void)', 'f': 'void f(void *a0)'}, [(0x80110000, 'struct sg *'), (0x80110004, 'struct unit *')])
        self.assertNotIn(p('f', 0), types)
        self.assertEqual(clashes, {})

    def test_code_nothing_reaches_does_not_wipe_the_stack_of_the_code_after_it(self):
        types, _, p = program(
            [('label', 'main'), *push(), lui(T0, 0x8011), lw(A0, 0, T0), sw(A0, 16), ('b', 'go'), NOP,
             addiu(T1, 0, 1), ('label', 'go'), ('jal', 'f'), lw(A0, 16), *pop(), ('label', 'f'), JR_RA, NOP],
            {'main': 'void main(void)', 'f': 'void f(void *a0)'}, [(0x80110000, 'struct unit *')])
        self.assertEqual(types[p('f', 0)], 'unit')

    def test_one_word_of_a_merged_row_does_not_type_the_others(self):
        data, at = assemble([('label', 'main'), *push(), lui(T0, 0x8011), lw(A0, 0, T0), sw(A0, 8, T0), *pop()])
        img = binary.Image(binary.Unit('seg', BASE, data, None))
        code = {'functions': [{'address': {'segment': 'seg', 'address': '0x%x' % BASE}, 'size': '0x%x' % len(data), 'prototype': 'void main(void)'}],
                'data': [{'address': {'segment': 'seg', 'address': '0x80110000'}, 'size': '0x4', 'type': 'struct unit *'},
                         {'address': {'segment': 'seg', 'address': '0x80110008'}, 'size': '0x8', 'type': 'unsigned int[2]'}]}
        typeflow.apply({'seg': img}, code, [], [], HEADER)
        self.assertEqual(code['data'][1]['type'], 'unsigned int[2]')

    def test_a_word_loaded_over_byte_fields_is_recorded(self):
        data, at = assemble([('label', 'main'), *push(), lui(T0, 0x8011), lw(A0, 0, T0), lw(T1, 4, A0), *pop()])
        img = binary.Image(binary.Unit('seg', BASE, data, None))
        code = {'functions': [{'address': {'segment': 'seg', 'address': '0x%x' % BASE}, 'size': '0x%x' % len(data), 'prototype': 'void main(void)'}],
                'data': [{'address': {'segment': 'seg', 'address': '0x80110000'}, 'size': '0x4', 'type': 'struct flags *'}],
                'types': [{'type': 'struct flags'}]}
        typeflow.apply({'seg': img}, code, [], [], 'struct flags { unsigned int word; unsigned char byte[4]; };\n')
        self.assertEqual(code['types'][0]['mixed'], [{'offset': '0x4', 'width': 4, 'at': ['0x%x' % (BASE + 16)]}])


class Apply(unittest.TestCase):
    def test_a_held_out_routine_gets_its_derived_prototype_typed_and_the_header_member_is_narrowed(self):
        data, at = assemble([('label', 'main'), *push(), lui(T0, 0x8011), lw(A0, 0, T0), lw(A1, 4, A0),
                             ('jal', 'f'), NOP, ('jal', 'g'), NOP, *pop(),
                             ('label', 'f'), JR_RA, sw(A1, 8, A0), ('label', 'g'), JR_RA, NOP])
        ends = {'main': at['f'], 'f': at['g'], 'g': len(data)}
        evidence = {'other_regs': [], 'returns': 'void', 'unresolved': False, 'stack_args': 0, 'args_used': 0, 'varargs': False}
        code = {'functions': [{'address': {'segment': 'seg', 'address': '0x%x' % (BASE + at[n])}, 'size': '0x%x' % (ends[n] - at[n]),
                               'name': n, **({'prototype': 'void main(void)'} if n == 'main' else {})} for n in ends],
                'data': [{'address': {'segment': 'seg', 'address': '0x80110000'}, 'size': '0x4', 'type': 'struct unit *'}]}
        stats = [{'segment': 'seg', 'abi': 'o32', 'evidence': {BASE + at['f']: dict(evidence, args_used=2), BASE + at['g']: evidence}}]
        held = [{'address': '0x%x' % (BASE + at[n]), 'prototype': 'void %s(int secret)' % n} for n in 'fg']
        img = binary.Image(binary.Unit('seg', BASE, data, None))
        header, clashes = typeflow.apply({'seg': img}, code, stats, held, HEADER)
        _, f, g = code['functions']
        self.assertEqual((f['prototype'], f['prototype_basis']), ('void f(struct unit *a0, struct sg *a1)', 'binary'))
        self.assertNotIn('prototype', g)        # nothing typed it, so it stays withheld
        self.assertIn('struct sg *copy;', header)
        self.assertEqual(clashes, {})


if __name__ == '__main__':
    unittest.main()
