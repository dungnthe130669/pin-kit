import json, math, os, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import calibrate, records_kpi, sim

PROFILE = os.path.join(KIT, "deployments", "example", "calibration.json")


class Calibrated(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cal = json.load(open(PROFILE))
        sc = sim.apply_calibration(sim.load_scenario(), cls.cal)
        cls.items = sim.generate(sc, 11, 4000, 30)
        cls.recs = [r for r, _ in cls.items]

    def test_deterministic(self):
        sc = sim.apply_calibration(sim.load_scenario(), self.cal)
        self.assertEqual(json.dumps(sim.generate(sc, 11, 50, 30)), json.dumps(self.items[:50]))

    def test_mixes_within_tolerance(self):
        n = len(self.recs)
        for key, field in (("tier_mix", "tier"), ("outcome_mix", "outcome")):
            got = {}
            for r in self.recs:
                k = r[field] if r[field] is not None else "null"
                got[k] = got.get(k, 0) + 1
            for k, want in self.cal[key].items():
                self.assertAlmostEqual(got.get(k, 0) / n, want, delta=0.03, msg=(key, k))

    def test_duration_tokens_coverage(self):
        P = calibrate.build(self.recs)
        self.assertAlmostEqual(math.log(P["duration"]["median"] / self.cal["duration"]["median"]), 0, delta=0.12)
        for k in ("cache_creation", "cache_read", "output"):
            self.assertAlmostEqual(math.log(P["tokens"][k]["median"] / self.cal["tokens"][k]["median"]), 0, delta=0.15, msg=k)
            self.assertAlmostEqual(P["tokens"][k]["sigma"], self.cal["tokens"][k]["sigma"], delta=0.15, msg=k)
        self.assertAlmostEqual(P["transcript_coverage"], self.cal["transcript_coverage"], delta=0.03)

    def test_mismatch_rate_follows_profile(self):
        self.assertEqual(self.cal["mismatch"]["rate"], 0.0)
        R = records_kpi.compute(self.recs, 0, True)
        self.assertEqual(R["model_mismatch"]["mismatch"], 0)

    def test_nonzero_mismatch_profile(self):
        cal = dict(self.cal, mismatch={"checked": 10, "rate": 0.2})
        recs = [r for r, _ in sim.generate(sim.apply_calibration(sim.load_scenario(), cal), 3, 4000, 30)]
        m = records_kpi.compute(recs, 0, True)["model_mismatch"]
        self.assertAlmostEqual(m["mismatch"] / m["checked"], 0.2, delta=0.03)

    def test_profile_is_neutral(self):
        blob = open(PROFILE).read()
        self.assertNotIn("/", blob.replace("https://platform.claude.com/docs/en/about-claude/pricing", ""))


if __name__ == "__main__":
    unittest.main()
