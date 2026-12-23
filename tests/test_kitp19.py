"""0.19.0: regression tests for independent re-review #5 (A1-A4 + M10/ABI3/N3/M9/M15 residuals). Each test fails on 0.18.0 and passes on
0.19.0. Mock-only, synthetic token shapes. Run with `make adversarial`."""
import json, os, random, subprocess, sys, tempfile, time, unittest
from fractions import Fraction
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402
import adapters  # noqa: F401,E402
from core import config, gate, hook_contract as hc, run_lifecycle as rl, safety, upgrade
BIN = os.path.join(KIT, "bin")
GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"   # synthetic


def gcfg(**kw):
    g = {"suite": "s", "min_pass_rate": 0.9, "results_dir": "res"}
    g.update(kw)
    return {"schema_version": 2, "policy": {"eval_gate": g}}


def put(d, name, **r):
    os.makedirs(os.path.join(d, "res"), exist_ok=True)
    base = {"schema_version": 1, "suite": "s"}
    base.update(r)
    json.dump(base, open(os.path.join(d, "res", name), "w"))


class A1ModelBinding(unittest.TestCase):
    def test_unresolved_model_denies_even_with_model_specific_pass(self):
        d = tempfile.mkdtemp()
        put(d, "a.json", tier="t", model="m-strong", passed=10, total=10, finished_at=time.time())
        self.assertEqual([c for c, _ in gate.evaluate(gcfg(), "t", None, d)], ["eval-gate-model-unresolved"])
        self.assertEqual(gate.evaluate(gcfg(), "t", "m-strong", d), [])            # exact model still allowed

    def test_evidence_for_another_model_does_not_bind(self):
        d = tempfile.mkdtemp()
        put(d, "a.json", tier="t", model="m-strong", passed=10, total=10, finished_at=time.time())
        self.assertEqual([c for c, _ in gate.evaluate(gcfg(), "t", "m-other", d)], ["eval-gate-missing"])

    def test_nulled_model_through_pre_launch_policy(self):
        d = tempfile.mkdtemp()
        put(d, "a.json", tier="t", model="m-strong", passed=10, total=10, finished_at=time.time())
        cfg = gcfg()
        est = {"usd_high": None}
        den = rl.pre_launch_policy(cfg, "claude-code", None, None, "workspace-write", est, tier="t", root=d)
        self.assertIn("eval-gate-model-unresolved", [c for c, _ in den])

    def test_result_naming_a_tier_does_not_bind_a_tierless_run(self):
        d = tempfile.mkdtemp()
        put(d, "a.json", tier="t", passed=10, total=10, finished_at=time.time())
        self.assertEqual([c for c, _ in gate.evaluate(gcfg(), None, "m", d)], ["eval-gate-missing"])


class A4TimestampOrdering(unittest.TestCase):
    NOW = 1900000000

    def iso(self, off, frac, sec=0):
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.NOW - 100 + sec)) + frac

    def test_fractional_seconds_order_beats_filename_order(self):
        d = tempfile.mkdtemp()
        put(d, "z-old-pass.json", model="m", passed=10, total=10, finished_at=self.iso(0, ".1Z"))
        put(d, "a-new-fail.json", model="m", passed=0, total=10, finished_at=self.iso(0, ".9Z"))
        den = gate.evaluate(gcfg(), None, "m", d, now=self.NOW)
        self.assertEqual([c for c, _ in den], ["eval-gate"])
        # reversed names: same verdict (no filename dependence)
        d2 = tempfile.mkdtemp()
        put(d2, "a-old-pass.json", model="m", passed=10, total=10, finished_at=self.iso(0, ".1Z"))
        put(d2, "z-new-fail.json", model="m", passed=0, total=10, finished_at=self.iso(0, ".9Z"))
        self.assertEqual([c for c, _ in gate.evaluate(gcfg(), None, "m", d2, now=self.NOW)], ["eval-gate"])

    def test_nanosecond_precision_and_offsets(self):
        a, b = gate.parse_exact("2030-01-01T00:00:00.000000001Z"), gate.parse_exact("2030-01-01T00:00:00.000000002Z")
        self.assertLess(a, b)
        self.assertEqual(gate.parse_exact("2030-01-01T05:30:00+05:30"), gate.parse_exact("2030-01-01T00:00:00Z"))
        self.assertEqual(gate.parse_exact("2029-12-31T19:00:00-05:00"), gate.parse_exact("2030-01-01T00:00:00Z"))
        for bad in ("2030-01-01T00:00:60Z", "2030-02-30T00:00:00Z", "2030-01-01T24:00:00Z", "2030-01-01T00:00:00+24:00", "2030-01-01 00:00:00Z", "x"):
            self.assertIsNone(gate.parse_exact(bad), bad)

    def test_offset_orders_correctly(self):
        d = tempfile.mkdtemp()
        # 12:00+14:00 is 22:00 the previous day UTC: OLDER than 00:00Z although the wall-clock string sorts later
        put(d, "a.json", model="m", passed=10, total=10, finished_at="2030-01-01T12:00:00+14:00")
        put(d, "b.json", model="m", passed=0, total=10, finished_at="2030-01-01T00:00:00Z")
        self.assertEqual([c for c, _ in gate.evaluate(gcfg(), None, "m", d, now=gate.parse_exact("2030-01-02T00:00:00Z"))], ["eval-gate"])

    def test_tie_with_different_outcomes_denies_both_orders(self):
        for names in (("a", "b"), ("b", "a")):
            d = tempfile.mkdtemp()
            put(d, names[0] + ".json", model="m", passed=10, total=10, finished_at="2030-01-01T00:00:00.5Z")
            put(d, names[1] + ".json", model="m", passed=0, total=10, finished_at="2030-01-01T00:00:00.5Z")
            den = gate.evaluate(gcfg(), None, "m", d, now=gate.parse_exact("2030-01-01T01:00:00Z"))
            self.assertEqual([c for c, _ in den], ["eval-gate-ambiguous"])

    def test_tie_with_same_outcome_is_fine(self):
        d = tempfile.mkdtemp()
        put(d, "a.json", model="m", passed=10, total=10, finished_at="2030-01-01T00:00:00.5Z")
        put(d, "b.json", model="m", passed=9, total=10, finished_at="2030-01-01T00:00:00.5Z")
        self.assertEqual(gate.evaluate(gcfg(), None, "m", d, now=gate.parse_exact("2030-01-01T01:00:00Z")), [])


class A3HookPermissions(unittest.TestCase):
    def dec(self, conf, tool="Bash"):
        return hc.decide_deny_tools({"tool_name": tool}, conf)["decision"]

    def test_empty_allow_allows_nothing(self):
        self.assertEqual(self.dec({"allow": []}), "deny")
        self.assertEqual(self.dec({"allow": [], "deny": []}), "deny")
        self.assertEqual(self.dec({"allow": ["Read"]}, "Read"), "allow")
        self.assertEqual(self.dec({"allow": [], "default": "allow"}), "allow")        # explicit default is honored
        self.assertEqual(self.dec({"deny": ["Bash"]}, "Read"), "allow")             # no allow key: historical default allow

    def test_explicit_null_is_a_config_error(self):
        for k in ("allow", "deny", "ask", "default"):
            self.assertEqual(self.dec({k: None}), "deny", k)
            self.assertEqual(self.dec({k: None}, "Read"), "deny", k)
        self.assertEqual(self.dec({"default": ["deny"]}), "deny")

    def test_real_executable_empty_allow_exits_2(self):
        d = tempfile.mkdtemp()
        for conf, code in (({"allow": []}, 2), ({"allow": None}, 2), ({"allow": ["Bash"]}, 0)):
            f = os.path.join(d, "c.json")
            json.dump(conf, open(f, "w"))
            ev = json.dumps({"tool_name": "Bash", "tool_input": {}, "phase": "pre", "run": None})
            r = subprocess.run([os.path.join(BIN, "kit-hook-deny-tools"), "--config", f, "--exit-style", "exit2-blocks"],
                               input=ev.encode(), capture_output=True)
            self.assertEqual(r.returncode, code, (conf, r.stdout, r.stderr))

    def test_fuzz_never_allows_on_invalid_or_empty_allow(self):
        rnd = random.Random(19)
        vals = [None, [], "x", 0, True, {}, ["Bash"], ["*"], [1], "allow", "deny", "ask"]
        for _ in range(2000):
            conf = {k: rnd.choice(vals) for k in rnd.sample(["allow", "deny", "ask", "default", "zzz"], rnd.randint(0, 5))}
            d = hc.decide_deny_tools({"tool_name": "Bash"}, conf)["decision"]
            if hc.deny_conf_problem(conf):
                self.assertEqual(d, "deny", conf)
            elif conf.get("allow") == [] and "default" not in conf and not conf.get("ask") and not conf.get("deny"):
                self.assertEqual(d, "deny", conf)


class A2ArtifactLabels(unittest.TestCase):
    CUSTOM = {"name": "corp", "pattern": r"CORP-[0-9]{6}-[A-Z]{4}"}

    def test_custom_secret_filename_is_opaque_even_when_plain_shaped(self):
        from core import secrets
        rules = secrets.compile_rules([self.CUSTOM])
        lab = rl._artifact_label("CORP-123456-ABCD", rules)
        self.assertNotIn("CORP-123456", lab)
        self.assertTrue(lab.startswith("art-"))

    def test_only_kit_artifact_names_stay_readable(self):
        self.assertEqual(rl._artifact_label("stdout.1.log"), "stdout.1.log")
        self.assertEqual(rl._artifact_label("report.round2.json"), "report.round2.json")
        self.assertTrue(rl._artifact_label("logs/notes.txt").startswith("art-"))
        self.assertNotIn("secret", rl._artifact_label("my-secret-plan.txt"))

    def test_end_to_end_status_and_audit_do_not_carry_custom_secret_name(self):
        d = tempfile.mkdtemp()
        p = rl.Paths(d, "x")
        os.makedirs(p.dir)
        st = rl._new_state("x", "claude-code", "t", "m", None, "/tmp", "workspace-write", 60, [], None, 0,
                           {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}, {}, p.default_logs())
        st["log_dir"] = os.path.join(p.dir, "logs")
        os.makedirs(st["log_dir"])
        leaked = "CORP-123456-ABCD"
        open(os.path.join(st["log_dir"], leaked), "w").write("hello " + leaked)
        cfg = {"schema_version": 2, "policy": {"secrets_policy": "scan-output"}, "secrets": {"rules": [self.CUSTOM]}}
        rl.secret_scan(d, "x", cfg, st, p)
        blob = json.dumps(st) + "".join(open(os.path.join(dp, f)).read() for dp, _, fs in os.walk(d) for f in fs if f.endswith((".jsonl", ".json")) and "logs" not in dp)
        self.assertNotIn(leaked, blob)


class M10OnePricing(unittest.TestCase):
    def test_cli_and_core_agree_on_mixed_model_trace(self):
        from adapters import neutral
        M = 1000000
        tr = neutral.build("claude-code", [neutral.turn(0.0, "claude-haiku-5-5", {"input": M, "output": 0}),
                                           neutral.turn(1.0, "claude-opus-5-5", {"input": 5 * M, "output": 0})])
        f = os.path.join(tempfile.mkdtemp(), "t.json")
        json.dump(tr, open(f, "w"))
        lo, hi = rl.price_by_model({}, tr)
        r = subprocess.run([os.path.join(BIN, "kit-cost"), "--trace", f, "--json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual((out["usd_low"], out["usd_high"]), (lo, hi))
        self.assertGreater(out["usd_high"], 19)                                            # was 3.0 (one model's price for everything)

    def test_cli_mixed_trace_with_unpriced_model_is_not_verified(self):
        from adapters import neutral
        tr = neutral.build("claude-code", [neutral.turn(0.0, "claude-haiku-5-5", {"input": 5}), neutral.turn(1.0, "no-such-model", {"input": 5})])
        f = os.path.join(tempfile.mkdtemp(), "t.json")
        json.dump(tr, open(f, "w"))
        r = subprocess.run([os.path.join(BIN, "kit-cost"), "--trace", f, "--json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 3)
        out = json.loads(r.stdout)
        self.assertIsNone(out["usd_high"])
        self.assertFalse(out["price_verified"])


class ABI3UpgradeNullsCost(unittest.TestCase):
    def test_v2_record_cost_is_nulled_and_unverified(self):
        rec = {"schema_version": 2, "tokens": {"input": 5, "cache_creation": 0, "cache_read": 0, "output": 1}, "usage_known": True,
               "cost": {"usd": 1.25, "currency": "USD", "price_table": "providers/catalog.json", "price_verified": True}}
        out, notes = upgrade.upgrade_record(rec)
        self.assertEqual(out["usage_complete"], False)
        self.assertIsNone(out["cost"]["usd"])
        self.assertFalse(out["cost"]["price_verified"])
        self.assertTrue(any("cost nulled" in n for n in notes))
        self.assertEqual(rec["cost"]["usd"], 1.25)                                         # input not mutated


class N3GluedTokensInNames(unittest.TestCase):
    def test_glued_token_run_name_refused_and_rule_name_refused(self):
        from core import secrets
        d = tempfile.mkdtemp()
        tf = os.path.join(d, "b.md")
        open(tf, "w").write("x")
        glued = "xxx" + GH
        with self.assertRaises(rl.LifecycleError):
            rl.start(d, glued, "claude-code", d, tf, {"schema_version": 2, "tier": "t", "models": {"t": "m"}})
        with self.assertRaises(ValueError):
            secrets.compile_rules([{"name": glued[:40], "pattern": "x"}])
        self.assertTrue(safety.token_shaped(glued))
        self.assertFalse(safety.token_shaped("plain-run-1"))


class M9SharedValidator(unittest.TestCase):
    def test_layer_accepts_exactly_what_resolved_accepts(self):
        cases = [{"secrets": {"rules": [], "zzz": 1}}, {"retention": {"days": 3, "zzz": 1}}, {"audit": {"zzz": 1}}, {"hooks": {"x": 1}},
                 {"agents": {"zzz": 1}}, {"models": {"t": 5}}, {"tags": "a"}, {"secrets": {"rules": [{"name": "a", "pattern": "b", "x": 1}]}},
                 {"unknown_top": 1}, {"retention": {"days": 0}}, {"default_model": 5}]
        for c in cases:
            layer = dict(c, schema_version=2)
            with self.assertRaises(config.ConfigError, msg=c):
                config.validate(layer, "layer")
            with self.assertRaises(config.ConfigError, msg=c):
                config.validate_resolved(layer)

    def test_documented_merge_only_nulls_still_accepted(self):
        config.validate({"schema_version": 2, "secrets": None, "retention": {"days": None}, "audit": None}, "layer")
        config.resolve([("org", {"schema_version": 2, "secrets": None, "tier": "t"})])


class M15VersionlessNaN(unittest.TestCase):
    def test_versionless_nan_refused(self):
        with self.assertRaises(upgrade.UpgradeError):
            upgrade.upgrade_config({"policy": {"max_cost_per_run": float("nan")}})
        with self.assertRaises(upgrade.UpgradeError):
            upgrade.upgrade_config({"policy": {"max_cost_per_run": float("inf")}})
        out, _ = upgrade.upgrade_config({"policy": {"max_cost_per_run": 3}})
        self.assertEqual(out["schema_version"], 2)


if __name__ == "__main__":
    unittest.main()
