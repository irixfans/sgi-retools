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
from test_bounds import A0, A1, BASE, NOP, T0, assemble, lui, lw, pop, push, sw  # noqa: E402

HEADER = '''struct sg { unsigned int address; };
struct unit { unsigned int id; struct sg *list; void *copy; };
'''


class Propagation(unittest.TestCase):
    def test_a_typed_global_types_the_parameters_and_the_member_its_pointer_reaches(self):
        data, at = assemble([('label', 'main'), *push(),
                             lui(T0, 0x8011), lw(A0, 0, T0), lw(A1, 4, A0), ('jal', 'f'), NOP,
                             *pop(),
                             ('label', 'f'), sw(A1, 8, A0), *pop(0)])
        img = binary.Image(binary.Unit('seg', BASE, data, None))

        def function(name, end, prototype):
            return {'address': {'segment': 'seg', 'address': '0x%x' % (BASE + at[name])},
                    'size': '0x%x' % (end - at[name]), 'prototype': prototype}
        functions = [function('main', at['f'], 'void main(void)'), function('f', len(data), 'void f(void *a0, void *a1)')]
        rows = [{'address': {'segment': 'seg', 'address': '0x80110000'}, 'size': '0x4', 'type': 'struct unit *'}]
        types, clashes = typeflow.propagate({'seg': img}, functions, rows, protos.Header(HEADER))
        f = ('seg', BASE + at['f'])
        self.assertEqual((types[('p',) + f + (0,)], types[('p',) + f + (1,)], types[('f', 'unit', 8)], clashes),
                         ('unit', 'sg', 'sg', set()))


if __name__ == '__main__':
    unittest.main()
