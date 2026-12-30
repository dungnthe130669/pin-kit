"""scripts/speed_gate.py: replay speed of this tree against a base run on the same host. Synthetic data only."""
import atexit, contextlib, io, json, os, shutil, subprocess, sys, tempfile, unittest
from unittest import mock

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(KIT, "scripts"))
import speed_gate as sg  # noqa: E402

_ROOT = tempfile.mkdtemp(prefix="speedgate-test-")
atexit.register(shutil.rmtree, _ROOT, True)


def run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = sg.main(argv)
        except SystemExit as ex:
            rc = ex.code
    return rc, out.getvalue(), err.getvalue()


def fake_tree(body):
    """A base directory whose core.shadow_replay.replay has the given body."""
    d = tempfile.mkdtemp(dir=_ROOT)
    os.mkdir(os.path.join(d, "core"))
    open(os.path.join(d, "core", "__init__.py"), "w").close()
    with open(os.path.join(d, "core", "shadow_replay.py"), "w") as fh:
        fh.write("def replay(dirs, fsync=False):\n" + "".join("    %s\n" % x for x in body.split("\n")))
    return d


def doc(calls=216, profiles=4, complete=True):
    return "return {'corpus': {'tool_calls': %r}, 'profiles': %r, 'complete': %r}" % (calls, list(range(profiles)), complete)


def fixed(*samples):
    """Replace the measurement by (tool_calls, seconds) samples, consumed in the order base, new, base, new, ..."""
    it = iter([(n, 4, s) for n, s in samples])
    return mock.patch.object(sg, "measure", lambda *a: next(it))


class Verdict(unittest.TestCase):
    def test_01_exactly_the_allowed_slowdown_passes_and_more_fails(self):
        for base in (100.0, 30.0, 27.3, 3.7, 61.0):
            self.assertEqual(sg.verdict(base, base * 0.8, 0.20), 0, base)
            self.assertEqual(sg.verdict(base, base * 0.799, 0.20), 1, base)
        self.assertEqual(sg.verdict(30.0, 24.0, 0.20), 0)
        self.assertEqual(sg.verdict(10.0, 10.0, 0.0), 0)
        self.assertEqual(sg.verdict(10.0, 9.99, 0.0), 1)
        self.assertEqual(sg.verdict(10.0, 30.0, 0.0), 0)

    def test_02_medians_of_alternating_rounds_are_compared_and_printed(self):
        # base rates 100, 10, 100 -> median 100; new rates 80, 80, 1 -> median 80
        with fixed((200, 2.0), (200, 2.5), (200, 20.0), (200, 2.5), (200, 2.0), (200, 200.0)):
            rc, out, _ = run_main(["--base", KIT, "--rounds", "3"])
        self.assertEqual(rc, 0, out)
        self.assertIn("base 100.0 calls/s", out)
        self.assertIn("new 80.0 calls/s", out)
        self.assertIn("ratio 0.800", out)

    def test_03_slower_exits_1_and_still_prints(self):
        with fixed((200, 2.0), (200, 4.0)):
            rc, out, _ = run_main(["--base", KIT, "--rounds", "1"])
        self.assertEqual(rc, 1)
        self.assertIn("ratio 0.500", out)


class FailClosed(unittest.TestCase):
    def refused(self, argv):
        rc, out, err = run_main(argv)
        self.assertEqual(rc, 2, out + err)
        self.assertNotIn("ratio", out)
        return err

    def test_10_bad_arguments(self):
        for extra in (["--rounds", "0"], ["--rounds", "-1"], ["--rounds", "x"], ["--max-slowdown", "1"], ["--max-slowdown", "-0.1"],
                      ["--max-slowdown", "nan"], ["--max-slowdown", "inf"]):
            with mock.patch.object(sg, "measure", side_effect=AssertionError("must not measure")):
                self.refused(["--base", KIT] + extra)
        self.refused([])
        self.refused(["--base", ""])

    def test_11_bad_ref(self):
        for ref in ("no-such-ref-zz", "--output=/dev/null"):
            self.assertIn("speed-gate:", self.refused(["--base=" + ref]))

    def test_12_base_directory_without_core(self):
        d = tempfile.mkdtemp(dir=_ROOT)
        self.refused(["--base", d, "--rounds", "1"])

    def test_13_child_failures(self):
        for body in ("raise RuntimeError('boom')", "raise SystemExit(0)", "print('noise')\n" + doc(), doc(calls=0),
                     "return {}", doc(calls=True), doc(complete=False)):
            self.refused(["--base", fake_tree(body), "--rounds", "1"])

    def test_14_child_timeout(self):
        with mock.patch.object(sg, "CHILD_TIMEOUT_S", 0.5):
            self.assertIn("timed out", self.refused(["--base", fake_tree("import time\ntime.sleep(30)\n" + doc()), "--rounds", "1"]))

    def test_15_child_output(self):
        for text in ("", "x", "[]", "{}", '{"tool_calls": 216}', '{"tool_calls": 216, "profiles": 4, "seconds": 0}',
                     '{"tool_calls": 216, "profiles": 4, "seconds": -1}', '{"tool_calls": 216, "profiles": 4, "seconds": NaN}',
                     '{"tool_calls": 216, "profiles": 4, "seconds": Infinity}', '{"tool_calls": 0, "profiles": 4, "seconds": 1}',
                     '{"tool_calls": 216, "profiles": 4, "seconds": 1e-320}', '{"tool_calls": 2.5, "profiles": 4, "seconds": 1}'):
            with self.assertRaises(sg.Refused, msg=text):
                sg.parse_child(text)
        self.assertEqual(sg.parse_child('{"tool_calls": 216, "profiles": 4, "seconds": 2}\n'), (216, 4, 2.0))

    def test_16_sides_that_did_different_work(self):
        for other in ((215, 4, 1.0), (216, 5, 1.0)):
            with mock.patch.object(sg, "measure", side_effect=[(216, 4, 1.0), other]):
                self.refused(["--base", KIT, "--rounds", "1"])

    def test_17_unexpected_error_is_2_not_1(self):
        with mock.patch.object(sg, "measure", side_effect=KeyError("x")):
            self.refused(["--base", KIT])


class EndToEnd(unittest.TestCase):
    """Real children. One round and a 0.5 limit keep a loaded host from deciding the result; the delay is far past the limit."""

    def gate(self, tree, base):
        return subprocess.run([sys.executable, os.path.join(tree, "scripts", "speed_gate.py"), "--base", base, "--rounds", "1",
                               "--max-slowdown", "0.5"], capture_output=True, text=True, timeout=600)

    def test_20_same_tree_passes(self):
        p = self.gate(KIT, KIT)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertRegex(p.stdout, r"base \d+\.\d calls/s, new \d+\.\d calls/s, ratio \d+\.\d{3}")

    def test_21_delay_in_the_replay_path_fails(self):
        slow = os.path.join(tempfile.mkdtemp(dir=_ROOT), "kit")
        for sub in ("core", "adapters", "providers", "schemas", "scripts", os.path.join("tests", "fixtures", "transcripts")):
            shutil.copytree(os.path.join(KIT, sub), os.path.join(slow, sub), ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(os.path.join(KIT, "tests", "shadow_bench.py"), os.path.join(slow, "tests"))
        with open(os.path.join(slow, "core", "shadow_replay.py"), "a") as fh:
            fh.write("\n\n_fast = replay\n\n\ndef replay(*a, **k):\n    time.sleep(20)\n    return _fast(*a, **k)\n")
        p = self.gate(slow, KIT)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("SLOWER", p.stdout)


if __name__ == "__main__":
    unittest.main()
