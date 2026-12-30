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
from test_bounds import A0, A1, BASE, JR_RA, NOP, T0, assemble, lui, lw, pop, push, sw  # noqa: E402

V0 = 2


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
    types, clashes = typeflow.propagate({'seg': img}, functions, data_rows, protos.Header(header))
    return types, clashes, lambda n, k: ('p', 'seg', BASE + at[n], k)


class Propagation(unittest.TestCase):
    def test_a_typed_global_types_the_parameters_and_the_member_its_pointer_reaches(self):
        types, clashes, p = program(
            [('label', 'main'), *push(), lui(T0, 0x8011), lw(A0, 0, T0), lw(A1, 4, A0), ('jal', 'f'), NOP, *pop(),
             ('label', 'f'), sw(A1, 8, A0), *pop(0)],
            {'main': 'void main(void)', 'f': 'void f(void *a0, void *a1)'}, [(0x80110000, 'struct unit *')])
        self.assertEqual((types[p('f', 0)], types[p('f', 1)], types[('f', 'unit', 8)], list(clashes)), ('unit', 'sg', 'sg', []))

    def test_a_declared_result_reaches_the_parameter_it_is_passed_to(self):
        types, _, p = program(
            [('label', 'main'), *push(), ('jal', 'g'), NOP, ('jal', 'f'), addu(A0, V0, 0), *pop(),
             ('label', 'g'), JR_RA, NOP, ('label', 'f'), JR_RA, NOP],
            {'main': 'void main(void)', 'g': 'struct unit *g(void)', 'f': 'void f(void *a0)'})
        self.assertEqual(types[p('f', 0)], 'unit')


if __name__ == '__main__':
    unittest.main()
