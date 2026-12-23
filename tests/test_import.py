import json, os, subprocess, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Import(unittest.TestCase):
    def test_lane_state_import(self):
        out = tempfile.mkdtemp()
        r = subprocess.run([os.path.join(KIT, "bin", "kit-import"), "--format", "lane-state", "--config",
                            os.path.join(KIT, "deployments", "example", "import-lane-state.json"), "--out", out],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        rec = json.load(open(os.path.join(out, "runs", "a.json")))
        self.assertEqual((rec["tier"], rec["outcome"], rec["outcome_source"]), ("haiku", "done", "report_json"))
        self.assertEqual(rec["models_seen"], ["model-haiku-x"])
        self.assertEqual(rec["tokens"], {"input": 4, "cache_creation": 5, "cache_read": 6, "output": 7})
        self.assertEqual((rec["started_at"], rec["ended_at"]), ("2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z"))
        self.assertIsNone(rec["exit_code"])
        k = subprocess.run([os.path.join(KIT, "bin", "kit-kpi"), "--records", os.path.join(out, "runs"), "--json"],
                           capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(k.stdout)["total"], 1)

    def test_unknown_format(self):
        r = subprocess.run([os.path.join(KIT, "bin", "kit-import"), "--format", "nope", "--config", "x", "--out", "/tmp/x"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
