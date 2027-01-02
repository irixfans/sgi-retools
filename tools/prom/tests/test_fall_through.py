#!/usr/bin/env python3
"""A routine runs on past a conditional branch. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_fall_through.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom.symbols import binary, join_fall_through, jumped  # noqa: E402
from test_bounds import NOP, T0, addiu, pop, push, unit  # noqa: E402


class FallThrough(unittest.TestCase):
    def joined(self, items, rows, calls=()):
        img, spans, at = unit([*items, *[NOP] * 8], rows)
        funcs = [binary.Func(start, size, (), [at[c] for c in calls] if not start else (), (), 0, False) for start, size in spans]
        return {f.start: f.size for f in join_fall_through(img, funcs)}, at

    ITEMS = [('label', 'a'), *push(), ('bnez', T0, 'a'), NOP, ('label', 'rest'), addiu(T0, T0, 1), *pop(),
             ('label', 'z'), *push(), *pop()]

    def test_the_fall_through_of_a_conditional_branch_is_no_routine(self):
        sizes, at = self.joined(self.ITEMS, ('a', 'rest', 'z'))
        self.assertEqual(sorted(sizes), [at['a'], at['z']])

    def test_a_called_fall_through_stays_a_routine(self):
        sizes, at = self.joined(self.ITEMS, ('a', 'rest', 'z'), calls=('rest',))
        self.assertIn(at['rest'], sizes)

    def test_a_jump_from_elsewhere_to_a_fall_through_cuts_no_tail(self):
        items = [*self.ITEMS, ('label', 'far'), *push(), ('b', 'rest'), NOP, *pop()]
        img, spans, at = unit([*items, *[NOP] * 8], ('a', 'z', 'far'))
        funcs = [binary.Func(start, size, (), [], (), 0, False) for start, size in spans]
        self.assertNotIn(at['rest'], jumped(img, funcs))


if __name__ == '__main__':
    unittest.main()
