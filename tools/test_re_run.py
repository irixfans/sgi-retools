"""re-run's pruning of superseded images, against a stand-in engine."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RE_RUN = Path(__file__).parent / "re-run"
ENGINE = """#!/bin/sh
echo "$*" >> "$LOG"
case "$1 $2" in
    "image exists") exit 1 ;;
    "images --format") printf 'localhost/re-toolchain %s\\n' aaaaaaaaaaaa bbbbbbbbbbbb cccccccccccc ;;
    "ps -a") case "$*" in *bbbbbbbbbbbb*) ;; *cccccccccccc*) echo boxed ;; esac ;;
    "inspect --format") echo "$CONMON" ;;
esac
"""


class Prune(unittest.TestCase):
    def calls(self, conmon):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as directory:
            engine, log = Path(directory, "engine"), Path(directory, "log")
            engine.write_text(ENGINE)
            engine.chmod(0o755)
            env = dict(os.environ, RE_ENGINE=str(engine), LOG=str(log), CONMON=str(conmon))
            subprocess.run([str(RE_RUN), "--workspace", directory, "--", "true"], env=env, check=True)
            return log.read_text().splitlines()

    @unittest.skipUnless(sys.platform == "linux", "needs /proc")
    def test_a_container_whose_monitor_is_gone_does_not_pin_its_image(self):
        gone = subprocess.Popen(["true"])
        gone.wait()
        self.assertIn("rm -f boxed", self.calls(gone.pid))

    def test_a_container_that_is_running_is_left_alone(self):
        self.assertNotIn("rm -f boxed", self.calls(os.getpid()))


if __name__ == "__main__":
    unittest.main()
