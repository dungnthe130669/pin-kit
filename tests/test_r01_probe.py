"""scripts/r01_exec_window_probe.py counts what it claims to count: in focus mode every ABSENT verdict on a live agent is a miss."""
import contextlib, io, os, re, sys, unittest
from unittest import mock

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "scripts"))
import r01_exec_window_probe as probe  # noqa: E402
from core import run_lifecycle as rl  # noqa: E402


class Focus(unittest.TestCase):
    def counts(self):
        out = io.StringIO()
        with mock.patch.object(rl, "_classify", return_value=rl.ABSENT), contextlib.redirect_stdout(out):
            probe.main(["--spawns", "1", "--focus", "--window", "0.2"])
        samples = int(re.search(r"samples=(\d+)", out.getvalue()).group(1))
        missed = int(re.search(r"missed-tri-state:\s+scans=(\d+)", out.getvalue()).group(1))
        self.assertGreater(samples, 0)
        return samples, missed

    def test_focus_counts_every_absent_verdict(self):
        samples, missed = self.counts()
        self.assertEqual(missed, samples)

    def test_focus_counts_absent_when_the_raw_read_fails(self):
        with mock.patch.object(rl, "_read_environ", side_effect=PermissionError(13, "denied")):
            samples, missed = self.counts()
        self.assertEqual(missed, samples)


if __name__ == "__main__":
    unittest.main()
