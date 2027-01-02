#!/usr/bin/env python3
"""Rows of a code map that are pieces of one routine. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_splits.py
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze, build  # noqa: E402
from prom.symbols import splits  # noqa: E402
from test_bounds import BASE, NOP, T0, addiu, assemble, main_calling, pop, push  # noqa: E402


def image():
    items = [*main_calling('a', 'b', 'c'),
             ('label', 'a'), *push(), ('bnez', T0, 'far'), NOP, *pop(),
             ('label', 'far'), addiu(T0, T0, 1), ('label', 'done'), *pop(),
             ('label', 'b'), *push(), *pop(), ('label', 'c'), *push(), *pop(), *[NOP] * 8]
    return assemble(items)


class Splits(unittest.TestCase):
    def setUp(self):
        self.data, self.at = image()
        out, _ = build.build(self.data, 'blob.img', None, [], None)
        self.doc = json.loads(out['blob.img.code.json'])
        self.segment = self.doc['functions'][0]['address']['segment']

    def test_a_branch_within_a_routine_is_not_found(self):
        starts = {int(f['address']['address'], 16) - BASE for f in self.doc['functions']}
        self.assertNotIn(self.at['far'], starts)
        self.assertEqual(splits.find(analyze(self.data), self.doc, [], True), [])

    def test_a_branch_into_the_middle_of_another_row_is_found(self):
        home = next(f for f in self.doc['functions'] if int(f['address']['address'], 16) == BASE + self.at['a'])
        home['size'] = hex(self.at['far'] - 4 - self.at['a'])
        cut = {'kind': 'function', 'address': {'segment': self.segment, 'address': hex(BASE + self.at['far'] - 4)}, 'size': '0x18'}
        self.doc['functions'].append(cut)
        got = splits.find(analyze(self.data), self.doc, [], True)
        self.assertEqual([int(g['target'], 16) - BASE for g in got if g['kind'] == 'middle'], [self.at['far']])

    def test_a_row_that_runs_on_into_one_nothing_reaches_is_found(self):
        home = next(f for f in self.doc['functions'] if int(f['address']['address'], 16) == BASE + self.at['a'])
        whole = int(home['size'], 16)
        home['size'] = '0x8'
        self.doc['functions'].append({'kind': 'function', 'address': {'segment': self.segment, 'address': hex(BASE + self.at['a'] + 8)},
                                      'size': hex(whole - 8)})
        got = splits.find(analyze(self.data), self.doc, [], True)
        self.assertIn(('falls', self.at['a'] + 8), [(g['kind'], int(g['target'], 16) - BASE) for g in got])


if __name__ == '__main__':
    unittest.main()
