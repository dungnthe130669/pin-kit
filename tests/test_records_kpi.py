import os, sys, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import records_kpi

D = os.path.join(KIT, "tests", "fixtures", "records")


class RecordsKpi(unittest.TestCase):
    def setUp(self):
        recs, bad = records_kpi.load_records(D)
        self.R = records_kpi.compute(recs, bad)

    def test_counts(self):
        R = self.R
        self.assertEqual((R["total"], R["unreadable_files"]), (4, 1))
        self.assertEqual(R["per_day"], {"2026-01-01": 2, "2026-01-02": 2})
        self.assertEqual(R["outcomes"], {"done": 1, "partial": 0, "failed": 1, "blocked": 1, "aborted": 0, "unknown": 1, "policy_violation": 0})
        self.assertEqual(R["tiers"], {"sonnet": 3, "haiku": 1})

    def test_success_range(self):
        s = self.R["success_rate"]
        self.assertAlmostEqual(s["unknown_excluded"], 1 / 3)
        self.assertAlmostEqual(s["unknown_included"], 1 / 4)

    def test_mismatch_ignores_synthetic(self):
        self.assertEqual(self.R["model_mismatch"], {"checked": 2, "mismatch": 1})

    def test_wall_tokens(self):
        w = self.R["wall_seconds"]
        self.assertEqual((w["n"], w["median"], w["p90"]), (3, 30.0, 60.0))
        t = self.R["tokens"]
        self.assertEqual((t["records_with_tokens"], t["input"], t["output"]), (2, 11, 9))

    def test_nulls_and_render(self):
        self.assertEqual(self.R["null_counts"]["parent"], 4)
        self.assertEqual(self.R["null_counts"]["tokens"], 2)
        out = records_kpi.render(self.R)
        self.assertIn("range: 25.0% .. 33.3%", out)

    def test_empty(self):
        R = records_kpi.compute([])
        self.assertIsNone(R["success_rate"]["unknown_excluded"])
        self.assertIn("n/a", records_kpi.render(R))


if __name__ == "__main__":
    unittest.main()
