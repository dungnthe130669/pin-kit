import hashlib, json, os, shutil, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import bench, bench_cases, run_record  # noqa: E402

SCHEMA = os.path.join(KIT, "schemas", "bench-result.schema.json")


ARGS = ("claude-code", "haiku", "claude-haiku-5-5", "anthropic")


class Bench(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="kit-bench-t-")
        cls.cases = os.path.join(cls.root, "cases")
        bench.build_cases(cls.cases)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_twelve_cases_graded(self):
        self.assertEqual(len(bench_cases.CASES), 12)
        self.assertGreaterEqual(len({c["difficulty"] for c in bench_cases.CASES}), 4)
        self.assertGreaterEqual(len({c["kind"] for c in bench_cases.CASES}), 6)

    def test_build_is_deterministic(self):
        other = os.path.join(self.root, "again")
        bench.build_cases(other)
        for c in bench_cases.CASES:
            a = open(os.path.join(self.cases, c["id"], "repo.tar"), "rb").read()
            b = open(os.path.join(other, c["id"], "repo.tar"), "rb").read()
            self.assertEqual(hashlib.sha256(a).digest(), hashlib.sha256(b).digest())

    def test_hidden_and_oracle_not_in_agent_repo(self):
        for c in bench_cases.CASES:
            self.assertNotIn("tests/test_hidden.py", c["repo"])
            for p in c["solution"]:
                if p in c["repo"]:
                    self.assertNotEqual(c["repo"][p], c["solution"][p])

    def test_solvers_and_schema(self):
        only = ["c01-off-by-one", "c12-lru-recency"]
        docs = {s: bench.run_bench(self.cases, os.path.join(self.root, "r-" + s), s, *ARGS, only=only) for s in bench.SOLVERS}
        sch = run_record.load_schema(SCHEMA)
        for d in docs.values():
            self.assertEqual(run_record.validate(d, sch), [])
        self.assertEqual(docs["oracle"]["aggregate"]["solved"], 2)
        self.assertEqual(docs["noop"]["aggregate"]["solved"], 0)
        self.assertIsNone(docs["noop"]["aggregate"]["cost_per_solved_usd"])
        self.assertEqual(docs["wrong"]["aggregate"]["solved"], 0)
        self.assertTrue(all(c["visible_pass"] and not c["hidden_pass"] for c in docs["wrong"]["cases"]))

    def test_invalid_case_detected(self):
        d = os.path.join(self.root, "inv")
        bench.build_cases(d)
        cj = os.path.join(d, "c01-off-by-one", "case.json")
        c = json.load(open(cj)); c["test_cmd"] = ["python3", "-c", "pass"]
        json.dump(c, open(cj, "w"))
        r = bench.run_bench(d, os.path.join(self.root, "r-inv"), "oracle", *ARGS, only=["c01-off-by-one"])
        self.assertIn("invalid case", r["cases"][0]["error"])
        self.assertFalse(r["cases"][0]["resolved"])

    def test_editing_tests_does_not_help(self):
        # a solver that "fixes" the visible test instead of the code must still fail the hidden tests
        d = os.path.join(self.root, "tamper")
        bench.build_cases(d)
        cj = os.path.join(d, "c02-median-empty", "case.json")
        c = json.load(open(cj))
        c["wrong_fix"] = {"tests/test_visible.py": "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_x(self):\n        pass\n"}
        json.dump(c, open(cj, "w"))
        r = bench.run_bench(d, os.path.join(self.root, "r-tamper"), "wrong", *ARGS, only=["c02-median-empty"])
        self.assertTrue(r["cases"][0]["tests_modified"])
        self.assertFalse(r["cases"][0]["resolved"])

    def test_aggregate_math(self):
        mk = lambda ok, cost: {"resolved": ok, "cost_usd": cost, "wall_s": 2.0, "difficulty": 1, "patch": {"added": 1, "deleted": 1}}
        a = bench.aggregate([mk(True, 0.2), mk(False, 0.4), mk(True, 0.0), mk(False, None)])
        self.assertEqual((a["n"], a["solved"], a["pass_at_1"]), (4, 2, 0.5))
        self.assertAlmostEqual(a["total_cost_usd"], 0.6)
        self.assertAlmostEqual(a["cost_per_solved_usd"], 0.3)
        self.assertIsNone(bench.aggregate([mk(False, 0.1)])["cost_per_solved_usd"])


if __name__ == "__main__":
    unittest.main()
