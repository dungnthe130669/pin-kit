import hashlib, json, os, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "scripts"))
import hygiene
from core import evalrunner, report

R = os.path.join(KIT, "tests", "fixtures", "reports")
EXAMPLE_CASES = os.path.join(KIT, "deployments", "example", "eval", "cases")


def rj(n):
    return json.load(open(os.path.join(R, n)))


class Report(unittest.TestCase):
    def test_good(self):
        self.assertEqual(report.validate(rj("good.json"), "t"), [])

    def test_name_mismatch(self):
        self.assertTrue(any("expected" in e for e in report.validate(rj("good.json"), "other")))

    def test_semantics(self):
        e = report.validate(rj("bad-done.json"))
        self.assertEqual(len(e), 2)

    def test_schema_errors(self):
        self.assertTrue(report.validate(rj("bad-schema.json")))

    def test_maxlength(self):
        self.assertTrue(any("maxLength" in e for e in report.validate(rj("toolong.json"))))

    def test_cli_exit_codes(self):
        b = os.path.join(KIT, "bin", "kit-validate-report")
        self.assertEqual(subprocess.run([b, R + "/good.json"], capture_output=True).returncode, 0)
        self.assertEqual(subprocess.run([b, R + "/bad-done.json"], capture_output=True).returncode, 1)
        self.assertEqual(subprocess.run([b], capture_output=True).returncode, 2)


def mkcase(**kw):
    c = {"id": "c1", "brief": "b", "fixtures": {"in.txt": "hello"}, "checks": [{"type": "exists", "path": "out.txt"}]}
    c.update(kw)
    return c


class Eval(unittest.TestCase):
    def run_one(self, case, writer, exit_=0, models=("m-a",)):
        def dispatch(c, wd, label, tier):
            writer(wd)
            return {"exit": exit_, "models": list(models), "run": label}
        with tempfile.TemporaryDirectory() as d:
            return evalrunner.run_all([case], "t", d, dispatch, {"t": "m-a"})

    def test_example_cases_valid(self):
        cases = evalrunner.load_cases(EXAMPLE_CASES)
        self.assertEqual(len(cases), 7)
        for c in cases:
            self.assertEqual(evalrunner.validate_case(c), [], c["id"])

    def test_each_verifier_pass_and_fail(self):
        h = hashlib.sha256(b"abc").hexdigest()
        cases = [
            ({"type": "exists", "path": "out.txt"}, "abc", True),
            ({"type": "sha256", "path": "out.txt", "sha256": h}, "abc", True),
            ({"type": "sha256", "path": "out.txt", "sha256": h}, "abd", False),
            ({"type": "not_contains", "path": "out.txt", "text": "SECRET"}, "ok", True),
            ({"type": "not_contains", "path": "out.txt", "text": "SECRET"}, "xSECRETx", False),
            ({"type": "json_field", "path": "out.txt", "field": "n", "value": 1}, '{"n":1}', True),
            ({"type": "json_field", "path": "out.txt", "field": "n", "value": 1}, '{"n":true}', False),  # type strict
            ({"type": "json_field", "path": "out.txt", "field": "n", "value": 1}, "not json", False),
            ({"type": "cmd_exit", "cmd": "exit 3", "exit": 3}, "", True),
            ({"type": "cmd_exit", "cmd": "exit 0", "exit": 3}, "", False),
        ]
        for chk, content, want in cases:
            res = self.run_one(mkcase(checks=[chk]), lambda wd, c=content: open(wd + "/out.txt", "w").write(c))
            self.assertEqual(res["cases"][0]["pass"], want, (chk, content))

    def test_unchanged(self):
        c = mkcase(checks=[{"type": "unchanged", "path": "in.txt"}])
        self.assertTrue(self.run_one(c, lambda wd: None)["cases"][0]["pass"])
        self.assertFalse(self.run_one(c, lambda wd: open(wd + "/in.txt", "w").write("x"))["cases"][0]["pass"])

    def test_dispatch_failure_and_model_mismatch(self):
        w = lambda wd: open(wd + "/out.txt", "w").write("x")
        self.assertFalse(self.run_one(mkcase(), w, exit_=1)["cases"][0]["pass"])
        r = self.run_one(mkcase(), w, models=("m-b",))
        self.assertTrue(r["model_mismatch"])

    def test_validate_case(self):
        self.assertTrue(evalrunner.validate_case(mkcase(checks=[])))
        self.assertTrue(evalrunner.validate_case(mkcase(checks=[{"type": "nope"}])))
        self.assertTrue(evalrunner.validate_case(mkcase(checks=[{"type": "unchanged", "path": "zz"}])))
        self.assertEqual(evalrunner.validate_case(mkcase()), [])

    def test_cli_dry_run_and_guard(self):
        b = os.path.join(KIT, "bin", "kit-eval")
        cfg = os.path.join(KIT, "deployments", "example", "eval", "eval.json")
        env = {k: v for k, v in os.environ.items() if k != "KIT_EXECUTOR"}
        r = subprocess.run([b, "--config", cfg, "--tier", "sonnet", "--dry-run"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0)
        self.assertIn("7 cases valid", r.stdout)
        r = subprocess.run([b, "--config", cfg, "--tier", "sonnet"], capture_output=True, text=True,
                           env=dict(env, KIT_EXECUTOR="1"))
        self.assertEqual(r.returncode, 2)
        self.assertEqual(subprocess.run([b], capture_output=True).returncode, 2)


class HygieneGate(unittest.TestCase):
    def test_repo_clean(self):
        self.assertEqual(hygiene.scan(), [])

    def test_detects(self):
        with tempfile.TemporaryDirectory() as d:
            open(d + "/x.py", "w").write("p='/ho" + "me/u/x'\nk='sk-" + "a" * 20 + "'\nallowed=needs_x\n")
            open(d + "/hygiene-deny.txt", "w").write("/ho" + "me/\nallow x.py needs_x\nneeds_x2\n")
            self.assertEqual({(f, i, r) for f, i, r in hygiene.scan(d, ["x.py"])},
                             {("x.py", 1, "deny-list"), ("x.py", 2, "secret-sk")})

    def _tree(self, d):
        open(d + "/x.py", "w").write("a='alpha_term'\nb='beta_term'\nc=1\n")
        open(d + "/hygiene-deny.txt", "w").write("alpha_term\n")

    def test_private_extra_list_absent(self):
        # no env var and no default local file: only the tracked list applies
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
            self._tree(d)
            env = {"HOME": home}
            self.assertIsNone(hygiene.extra_deny_path(env))
            self.assertEqual(hygiene.scan(d, ["x.py"], env=env), [("x.py", 1, "deny-list")])

    def test_private_extra_list_env(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
            self._tree(d)
            extra = os.path.join(home, "extra.txt")
            open(extra, "w").write("# private\nbeta_term\nallow x.py alpha_term\n")
            env = {"HOME": home, "PINKIT_HYGIENE_DENY": extra}
            self.assertEqual(hygiene.extra_deny_path(env), extra)
            # extra rule hits line 2; the extra list's allow line exempts alpha_term in x.py
            self.assertEqual(hygiene.scan(d, ["x.py"], env=env), [("x.py", 2, "deny-list")])

    def test_private_extra_list_default_location(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
            self._tree(d)
            os.makedirs(os.path.join(home, ".config", "pin-kit"))
            p = os.path.join(home, ".config", "pin-kit", "hygiene-deny.local.txt")
            open(p, "w").write("beta_term\n")
            env = {"HOME": home}
            self.assertEqual(hygiene.extra_deny_path(env), p)
            self.assertEqual(sorted(hygiene.scan(d, ["x.py"], env=env)),
                             [("x.py", 1, "deny-list"), ("x.py", 2, "deny-list")])

    def test_private_extra_list_env_missing_file_is_error(self):
        # an explicitly named list that does not exist must not silently pass
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
            self._tree(d)
            env = {"HOME": home, "PINKIT_HYGIENE_DENY": os.path.join(home, "nope.txt")}
            with self.assertRaises(FileNotFoundError):
                hygiene.scan(d, ["x.py"], env=env)

    def test_tracked_list_is_generic(self):
        # the tracked list may hold only generic rules; private names live outside the repo
        rules = [l.strip() for l in open(os.path.join(KIT, "hygiene-deny.txt"))
                 if l.strip() and not l.strip().startswith("#")]
        self.assertTrue(all(not r.startswith("allow ") for r in rules), rules)
        self.assertLessEqual(len(rules), 8, rules)


if __name__ == "__main__":
    unittest.main()
