import collections, copy, json, os, shutil, sys, tempfile, unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from adapters import claude_code
from core import kpi, run_record, tier_smoke

FIX = os.path.join(KIT, "tests", "fixtures")
EXAMPLE = json.load(open(os.path.join(KIT, "schemas", "run-record.example.json")))


class SrcNoTierMap:
    """A sources plugin WITHOUT the optional tier_of_model mapping: core knows no model families, so the check is UNAVAILABLE."""
    def session_models(self):
        return {"s1": collections.Counter({"claude-sonnet-x": 2})}

    def tokens_by_lane(self):
        return {"lane": (1, 2, 3, 4)}

    def cost_rows(self):
        raise LookupError("no cost source")


class Src:
    def tier_of_model(self, model):       # injected by the deployment/adapter, never hard-coded in core
        return next((t for t in ("haiku", "sonnet", "opus") if t in (model or "")), None)

    def session_models(self):
        return {"s1": collections.Counter({"claude-sonnet-x": 2, "<synthetic>": 5})}

    def tokens_by_lane(self):
        return {"lane": (1, 2, 3, 4)}

    def cost_rows(self):
        return iter([{"caller": "a", "est_cost_usd": 1.5, "price_verified": False}, {"caller": "zzz", "est_cost_usd": 9}])


class Schema(unittest.TestCase):
    def test_example_valid(self):
        self.assertEqual(run_record.validate(EXAMPLE), [])

    def test_new_record_valid(self):
        r = run_record.new_record("n", "claude-code", "/w", "2026-01-01T00:00:00Z")
        self.assertEqual(run_record.validate(r), [])

    def mut(self, **kw):
        r = copy.deepcopy(EXAMPLE)
        r.update(kw)
        return run_record.validate(r)

    def test_missing_required(self):
        r = copy.deepcopy(EXAMPLE)
        del r["outcome"]
        self.assertTrue(any("outcome" in e and "required" in e for e in run_record.validate(r)))

    def test_bad_enum(self):
        self.assertTrue(self.mut(outcome="great"))
        self.assertTrue(self.mut(tier="bad tier"))        # tier is an OPEN identifier since 0.15.0 (pattern only)
        self.assertEqual(self.mut(tier="gpt"), [])
        self.assertEqual(self.mut(tier=None), [])

    def test_bad_name_pattern(self):
        self.assertTrue(self.mut(name="has space"))
        self.assertTrue(self.mut(name=""))

    def test_bad_types(self):
        self.assertTrue(self.mut(exit_code="0"))
        self.assertTrue(self.mut(exit_code=True))
        self.assertTrue(self.mut(models_seen="x"))
        self.assertTrue(self.mut(models_seen=[1]))
        self.assertTrue(self.mut(schema_version=6))
        self.assertTrue(self.mut(schema_version=2))
        self.assertTrue(self.mut(schema_version=1))   # v1 loads only through the upgrader

    def test_bad_timestamp(self):
        self.assertTrue(self.mut(started_at="1796631572"))
        self.assertTrue(self.mut(ended_at="yesterday"))
        self.assertEqual(self.mut(ended_at=None), [])

    def test_nested(self):
        r = copy.deepcopy(EXAMPLE)
        r["tokens"]["output"] = -1
        self.assertTrue(run_record.validate(r))
        r = copy.deepcopy(EXAMPLE)
        del r["cost"]["price_verified"]
        self.assertTrue(run_record.validate(r))


class Writer(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_roundtrip(self):
        p = run_record.write_record(self.d, copy.deepcopy(EXAMPLE))
        self.assertEqual(os.path.basename(p), "example-run-1.json")
        self.assertEqual(json.load(open(p)), EXAMPLE)
        self.assertEqual([f for f in os.listdir(self.d) if f.startswith(".tmp")], [])

    def test_invalid_not_written(self):
        r = copy.deepcopy(EXAMPLE)
        r["outcome"] = "bogus"
        with self.assertRaises(ValueError):
            run_record.write_record(self.d, r)
        self.assertEqual(os.listdir(self.d), [])

    def test_cost_requires_verified_price(self):
        r = copy.deepcopy(EXAMPLE)
        r["cost"]["usd"] = 1.0
        with self.assertRaises(ValueError):
            run_record.write_record(self.d, r)
        r["cost"]["price_verified"] = True
        run_record.write_record(self.d, r)

    def test_unknown_field_rejected(self):
        with self.assertRaises(ValueError):
            run_record.new_record("n", "a", "/w", "2026-01-01T00:00:00Z", bogus=1)

    def test_rfc3339(self):
        self.assertEqual(run_record.rfc3339(0), "1970-01-01T00:00:00Z")
        self.assertIsNone(run_record.rfc3339(None))


class Adapter(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        shutil.copy(os.path.join(FIX, "transcript.jsonl"), os.path.join(self.d, "sid.jsonl"))

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_models_and_tokens(self):
        seen, ti, to = claude_code.models_in(self.d, "sid")
        self.assertEqual((seen, ti, to), ({"m-one"}, 116, 9))
        self.assertEqual(claude_code.token_usage(self.d, "sid"),
                         {"input": 11, "cache_creation": 5, "cache_read": 100, "output": 9})

    def test_missing(self):
        self.assertEqual(claude_code.models_in(self.d, "nope"), (None, 0, 0))
        self.assertIsNone(claude_code.token_usage(self.d, "nope"))


class Kpi(unittest.TestCase):
    state = os.path.join(FIX, "state")

    def test_outcomes_and_briefs(self):
        R = kpi.collect(self.state, Src())
        self.assertEqual(R["outcome_total"], {"done": 1, "blocked": 1})
        self.assertEqual((R["n_reports"], R["briefs_reused"], R["briefs_no_report"], R["reports_no_brief"]), (2, 1, ["b"], 1))
        self.assertEqual(R["reports_no_terminal"], 0)
        self.assertEqual(R["words_any"], 1)

    def test_tier_check_ignores_synthetic(self):
        tc = kpi.collect(self.state, Src())["tier_check"]
        self.assertEqual((tc["checked"], tc["mismatch"]), (1, 1))
        self.assertEqual(tc["mismatch_pairs"], {"haiku->claude-sonnet-x": 1})

    def test_tier_check_unavailable_without_injected_mapping(self):
        tc = kpi.collect(self.state, SrcNoTierMap())["tier_check"]
        self.assertTrue(tc["unavailable"])
        self.assertEqual(tc["checked"], 0)
        self.assertIn("tier requested != model ran | UNAVAILABLE", kpi.render(kpi.collect(self.state, SrcNoTierMap())))

    def test_external_cost_matches_run_names(self):
        g = kpi.collect(self.state, Src())["gateway_cost"]
        self.assertEqual((g["calls"], g["calls_matching_lane_name"], g["est_usd_matching"], g["rows_price_not_verified"]), (2, 1, 1.5, 1))

    def test_no_sources_is_unavailable_not_guessed(self):
        R = kpi.collect(self.state)
        self.assertTrue(R["tier_check"].startswith("UNAVAILABLE"))
        self.assertTrue(R["gateway_cost"].startswith("UNAVAILABLE"))
        self.assertIn("UNAVAILABLE", kpi.render(R))

    def test_md_marker_parsing(self):
        rep = kpi.load_reports(self.state)
        self.assertEqual(rep["c"][0], "blocked")
        self.assertEqual(rep["a"][0], "done")

    def test_week_and_fam(self):
        self.assertEqual(kpi.week(0), "1970-W01")

    def test_outcome_buckets(self):
        O = kpi.outcome(self.state)
        self.assertEqual((O["n_reports"], O["done"], O["n_noterm"]), (2, 1, 0))
        self.assertIn("harness-kpi --outcome", kpi.render_outcome(O))


class TierSmoke(unittest.TestCase):
    def test_judge(self):
        self.assertEqual(tier_smoke.judge("t", "m", {"m"}), ("PASS", None))
        self.assertEqual(tier_smoke.judge("t", "m", {"m", "x"})[0], "FAIL")
        self.assertEqual(tier_smoke.judge("t", "m", None)[0], "FAIL")
        self.assertEqual(tier_smoke.judge("t", "m", set())[0], "FAIL")

    def test_drift(self):
        d = tempfile.mkdtemp()
        try:
            a, b = os.path.join(d, "a"), os.path.join(d, "b")
            open(a, "w").close(); open(b, "w").close()
            os.symlink(a, os.path.join(d, "ln"))
            ok = {"tool": os.path.join(d, "ln"), "tool_source": a}
            self.assertEqual(tier_smoke.check_drift(ok), [])
            self.assertEqual(len(tier_smoke.check_drift({"tool": os.path.join(d, "ln"), "tool_source": b})), 1)
            self.assertEqual(tier_smoke.check_drift({"tool": a, "tool_source": None}), [])
        finally:
            shutil.rmtree(d)

    def test_alert_dedupe(self):
        self.assertEqual(tier_smoke.should_alert(0, 1000, 0), (False, 0))
        self.assertEqual(tier_smoke.should_alert(1, 100000, 0), (True, 100000))
        self.assertEqual(tier_smoke.should_alert(1, 100100, 100000), (False, 100000))
        self.assertEqual(tier_smoke.should_alert(1, 186400, 100000), (True, 186400))

    def test_run_pass_fail_and_lane_guard(self):
        d = tempfile.mkdtemp()
        try:
            st, pj = os.path.join(d, "st"), os.path.join(d, "pj")
            os.makedirs(st); os.makedirs(pj)
            cfg = {"expect": {"a": "m-a", "b": "m-b"}, "tool": "t", "tool_source": None, "dispatch_cmd": ["{tool}", "{name}"],
                   "tier_env": "T", "executor_env": "EX", "state_dir": st, "cwd": os.path.join(d, "c"), "brief": "x"}
            models = {"a": "m-a", "b": "other"}

            def disp(argv, env):
                json.dump({"session_id": "s-" + env["T"]}, open(os.path.join(st, argv[1] + ".json"), "w"))
                open(os.path.join(pj, "s-" + env["T"] + ".jsonl"), "w").write(json.dumps({"message": {"model": models[env["T"]]}}) + "\n")
                return 0, ""
            out, err = [], []
            rd = lambda s: claude_code.models_in(pj, s)
            self.assertEqual(tier_smoke.run(cfg, rd, disp, "S", env={}, out=out.append, err=err.append), 1)
            self.assertTrue(any(" PASS " in l for l in out) and any(" FAIL " in l for l in out))
            models["b"] = "m-b"
            self.assertEqual(tier_smoke.run(cfg, rd, disp, "S2", env={}, out=out.append, err=err.append), 0)
            self.assertEqual(tier_smoke.run(cfg, rd, disp, "S3", env={"EX": "1"}, out=out.append, err=err.append), 2)
            self.assertEqual(tier_smoke.run(cfg, rd, lambda a, e: (7, "boom"), "S4", env={}, out=out.append, err=err.append), 1)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
