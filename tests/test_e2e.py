"""End-to-end on mocks only: kit-sim -> kit-kpi (exact numbers from a seed); mock-agent + kit-eval + tier-smoke core."""
import glob, json, os, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import report, tier_smoke
from adapters import claude_code
import adapters

B = lambda n: os.path.join(KIT, "bin", n)
EX = os.path.join(KIT, "deployments", "example")


def run(*argv, env=None):
    return subprocess.run(list(argv), capture_output=True, text=True, env=dict(os.environ, **(env or {})))


class SimKpi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        r = run(B("kit-sim"), "--out", cls.d, "--seed", "7", "--n", "500")
        assert r.returncode == 0, r.stderr
        cls.runs = os.path.join(cls.d, "runs")

    def kpi(self, *extra):
        r = run(B("kit-kpi"), "--records", self.runs, "--json", *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_default_excludes_synthetic(self):
        R = self.kpi()
        self.assertEqual((R["total"], R["synthetic_excluded"]), (0, 500))
        self.assertIn("synthetic records excluded: 500", run(B("kit-kpi"), "--records", self.runs).stdout)

    def test_exact_numbers_for_seed(self):
        R = self.kpi("--include-synthetic")
        self.assertEqual((R["total"], R["synthetic_excluded"], R["synthetic_included"]), (500, 0, 500))
        self.assertEqual(R["outcomes"], {"done": 310, "partial": 70, "failed": 49, "blocked": 13, "aborted": 10, "unknown": 48, "policy_violation": 0})
        self.assertEqual(R["tiers"], {"t1-small": 158, "t2-large": 110, "t3-medium": 232})
        self.assertEqual(R["model_mismatch"], {"checked": 500, "mismatch": 24})
        self.assertEqual(R["success_rate"]["done"], 310)
        self.assertEqual(R["success_rate"]["known"], 452)
        self.assertEqual((R["wall_seconds"]["median"], R["wall_seconds"]["p90"]), (113.5, 319.0))
        t = R["tokens"]
        self.assertEqual((t["records_with_tokens"], t["input"], t["cache_creation"], t["cache_read"], t["output"]),
                         (478, 1113004, 2960463, 44349351, 898525))

    def test_deterministic(self):
        with tempfile.TemporaryDirectory() as d2:
            run(B("kit-sim"), "--out", d2, "--seed", "7", "--n", "500")
            for f in sorted(glob.glob(self.runs + "/*.json"))[:50]:
                self.assertEqual(open(f).read(), open(os.path.join(d2, "runs", os.path.basename(f))).read())

    def test_records_and_reports_valid_and_labelled(self):
        for f in glob.glob(self.runs + "/*.json"):
            d = json.load(open(f))
            self.assertTrue(d["synthetic"] and d["scenario"] == "default")
        self.assertEqual(run(B("kit-validate-record"), *glob.glob(self.runs + "/*.json")).returncode, 0)
        reps = glob.glob(self.d + "/reports/*.json")
        self.assertGreater(len(reps), 300)
        self.assertEqual(run(B("kit-validate-report"), *reps).returncode, 0)

    def test_failure_modes_scenario(self):
        sc = os.path.join(self.d, "crashy.json")
        json.dump({"name": "crashy", "failure_modes": {"crashed": 1.0}}, open(sc, "w"))
        o = os.path.join(self.d, "crashy")
        run(B("kit-sim"), "--out", o, "--n", "20", "--scenario", sc)
        recs = [json.load(open(f)) for f in glob.glob(o + "/runs/*.json")]
        self.assertTrue(all(r["outcome"] == "failed" and r["exit_code"] == 137 and r["tokens"] is None for r in recs))
        self.assertFalse(glob.glob(o + "/reports/*.json"))


class MockEval(unittest.TestCase):
    CFG = os.path.join(EX, "eval", "eval.json")

    def ev(self, scenario, tier="sonnet"):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            r = run(B("kit-eval"), "--config", self.CFG, "--tier", tier, "--workdir-root", d, "--out", out,
                    env={"KIT_MOCK_SCENARIO": scenario, "KIT_EXECUTOR": ""})
            return r, json.load(open(out)) if os.path.exists(out) else None

    def test_all_pass(self):
        r, R = self.ev("all-pass")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((R["passed"], R["total"], R["model_mismatch"]), (7, 7, False))

    def test_failure_detected(self):
        r, R = self.ev("one-wrong")
        self.assertEqual(r.returncode, 1)
        self.assertEqual([c["id"] for c in R["cases"] if not c["pass"]], ["sum-numbers"])

    def test_model_mismatch_detected(self):
        r, R = self.ev("model-mismatch")
        self.assertEqual(r.returncode, 1)
        self.assertTrue(R["model_mismatch"])
        self.assertEqual(R["models_seen"], ["model-WRONG"])

    def test_crash_blocked_timeout_modes(self):
        for sc, bad in (("crash", 137), ("blocked", 3)):
            r, R = self.ev(sc)
            self.assertEqual(r.returncode, 1)
            self.assertTrue(all(c["exit"] == bad and not c["pass"] for c in R["cases"]), sc)

    def test_timeout_mode(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("d", os.path.join(EX, "eval", "dispatch.py"))
        m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        m.subprocess = type("S", (), {"run": staticmethod(lambda *a, **k: subprocess.run(*a, **dict(k, timeout=0.5))),
                                      "TimeoutExpired": subprocess.TimeoutExpired})
        os.environ["KIT_MOCK_SCENARIO"] = "timeout"
        try:
            with tempfile.TemporaryDirectory() as d:
                r = m.dispatch({"id": "x"}, d, "lbl", "sonnet")
        finally:
            del os.environ["KIT_MOCK_SCENARIO"]
        self.assertEqual(r["exit"], 124)


class MockTierSmoke(unittest.TestCase):
    def smoke(self, scenario):
        with tempfile.TemporaryDirectory() as d:
            cfg = json.load(open(os.path.join(EX, "tier-smoke.json")))
            cfg.update(tool=os.path.join(KIT, "bin", "mock-agent"), state_dir=d + "/s", projects_dir=d + "/p", cwd=d + "/c")
            cfg["vars"] = {"scenario": os.path.join(EX, "mock", scenario + ".json")}
            out, err = [], []
            rc = tier_smoke.run(cfg, lambda s: claude_code.models_in(cfg["projects_dir"], s), env={}, out=out.append, err=err.append)
            return rc, out, err

    def test_ok(self):
        rc, out, _ = self.smoke("all-pass")
        self.assertEqual(rc, 0)

    def test_mismatch_flagged(self):
        rc, out, err = self.smoke("model-mismatch")
        self.assertEqual(rc, 1)
        self.assertTrue(any("model-WRONG" in e for e in err))


class PerAdapterE2E(unittest.TestCase):
    """tier-smoke core + kit-eval through each mock adapter (mock-agent --profile emulates the tool's log shape)."""
    GEN = os.path.join(EX, "generic-mapping.json")
    NAMES = ("claude-code", "codex", "gemini-cli", "aider", "opencode", "generic-jsonl")

    def ad(self, n):
        return adapters.get(n, mapping=self.GEN if n == "generic-jsonl" else None)

    def smoke(self, name, scenario):
        prof = {"generic-jsonl": "generic"}.get(name, name)
        with tempfile.TemporaryDirectory() as d:
            cfg = json.load(open(os.path.join(EX, "tier-smoke.json")))
            cfg.update(tool=os.path.join(KIT, "bin", "mock-agent"), state_dir=d + "/s", projects_dir=d + "/p", cwd=d + "/c")
            cfg["dispatch_cmd"] = cfg["dispatch_cmd"] + ["--profile", prof]
            cfg["vars"] = {"scenario": os.path.join(EX, "mock", scenario + ".json")}
            cfg["dispatch_cmd"] = [a.replace("sid-{name}", "{uuid}") for a in cfg["dispatch_cmd"]]
            out, err = [], []
            ad = self.ad(name)
            rc = tier_smoke.run(cfg, lambda sid: ad.models_in(cfg["projects_dir"], sid), env={}, out=out.append, err=err.append)
            return rc, out, err

    def test_tier_smoke_ok_each_adapter(self):
        for n in self.NAMES:
            with self.subTest(adapter=n):
                rc, out, err = self.smoke(n, "all-pass")
                self.assertEqual(rc, 0, err)

    def test_tier_smoke_mismatch_each_adapter(self):
        for n in self.NAMES:
            with self.subTest(adapter=n):
                rc, out, err = self.smoke(n, "model-mismatch")
                self.assertEqual(rc, 1)
                self.assertTrue(any("model-WRONG" in e for e in err))

    def test_eval_each_adapter(self):
        for n in self.NAMES:
            with self.subTest(adapter=n):
                with tempfile.TemporaryDirectory() as d:
                    cfg = json.load(open(os.path.join(EX, "eval", "eval.json")))
                    cfg["workdir_root"] = d
                    json.dump(cfg, open(os.path.join(EX, "eval", "_tmp-eval.json"), "w"))
                    try:
                        r = run(B("kit-eval"), "--config", os.path.join(EX, "eval", "_tmp-eval.json"), "--tier", "sonnet",
                                env={"KIT_ADAPTER": n})
                    finally:
                        os.remove(os.path.join(EX, "eval", "_tmp-eval.json"))
                self.assertEqual(r.returncode, 0, r.stdout[-400:] + r.stderr[-400:])


class ReportValidator(unittest.TestCase):
    R = os.path.join(KIT, "tests", "fixtures", "reports")

    def test_good_bad(self):
        self.assertEqual(run(B("kit-validate-report"), self.R + "/good.json").returncode, 0)
        self.assertEqual(run(B("kit-validate-report"), self.R + "/bad-done.json").returncode, 1)

    def test_old_shape_rejected(self):
        r = run(B("kit-validate-report"), self.R + "/old-shape.json")
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
