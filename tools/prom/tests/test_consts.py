#!/usr/bin/env python3
"""promkit consts, against MIPS words assembled here (no SGI bytes).

Run: python3 tools/prom/tests/test_consts.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom.symbols import binary, consts  # noqa: E402
from test_bounds import A0, A1, BASE, T0, T1, assemble, i_type, pop, push, sw  # noqa: E402


class ConstSites(unittest.TestCase):
    def test_the_constant_is_followed_to_an_or_a_store_an_argument_and_a_store_range(self):
        data, _ = assemble([('label', 'main'), *push(),
                            i_type(0xf, 0, T0, 0x4000),             # lui t0,0x4000
                            T0 << 21 | A1 << 16 | T1 << 11 | 0x25,  # or t1,a1,t0
                            sw(T0, 0, A0),
                            i_type(0xf, 0, T1, 0xa0d6),
                            sw(T1, 8, T1),
                            *pop()])
        img = binary.Image(binary.Unit('seg', BASE, data, None))
        got = consts.sites(img, [(BASE, len(data))], 0x40000000, [(0xa0d60000, 0xa0d70000)])
        self.assertEqual([k for _, _, k, _ in got], ['build', 'combine', 'store-value', 'store-at'])
        self.assertEqual(got[-1][3], '0xa0d60008')


if __name__ == '__main__':
    unittest.main()
