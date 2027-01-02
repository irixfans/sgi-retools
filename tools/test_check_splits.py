#!/usr/bin/env python3
"""check-splits fails on a finding the allow file does not cover.

Run: python3 tools/test_check_splits.py
"""
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'check-splits')


class CheckSplits(unittest.TestCase):
    def test_a_new_finding_fails_until_allowed(self):
        with tempfile.TemporaryDirectory() as root:
            subprocess.run(['git', 'init', '-q', root], check=True)
            maps = os.path.join(root, 'software', 'firmware', 'ip0', 'generated')
            os.makedirs(maps)
            with open(os.path.join(maps, 'a.splits.json'), 'w') as f:
                f.write('[\n{"segment":"s","kind":"falls","address":"0x10","target":"0x20"}\n]\n')
            run = lambda *a: subprocess.run([sys.executable, TOOL, '--repo', root, *a], capture_output=True).returncode
            self.assertEqual((run(), run('--write-allow'), run()), (1, 0, 0))


if __name__ == '__main__':
    unittest.main()
