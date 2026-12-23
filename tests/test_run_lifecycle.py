"""Unit tests for core.run_lifecycle (pure parts) + the allow_nested_runs policy rule. The process-level lifecycle is
covered by tests/e2e_run_matrix.py (wrapped in tests/test_run_e2e.py)."""
import json, os, random, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402  (test-only: stamps schema_version on version-less layer dicts)
import adapters  # noqa: F401,E402  (registers the adapter registry with core)
from core import config, run_lifecycle as rl, run_record


class Pure(unittest.TestCase):
    def test_render_command_drops_empty_bare_placeholders(self):
        out = rl.render_command(["x", "--m", "{model}", "{resume}", "a-{resume}"], {"model": "m1", "resume": ""})
        self.assertEqual(out, ["x", "--m", "m1", "a-"])
        self.assertEqual(rl.render_command(["{resume}"], {"resume": "--resume"}), ["--resume"])

    def test_atomic_write_roundtrip_and_no_tmp_left(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "sub", "x.json")
        rl.write_json_atomic(p, {"a": 1})
        self.assertEqual(rl.read_json(p), {"a": 1})
        self.assertEqual(os.listdir(os.path.dirname(p)), ["x.json"])
        self.assertIsNone(rl.read_json(os.path.join(d, "missing.json")))
        open(p, "w").write("{broken")
        self.assertEqual(rl.read_json(p, "dflt"), "dflt")

    def test_process_identity_includes_start_time(self):
        me = rl.ident(os.getpid())
        self.assertTrue(rl.is_alive(me))
        self.assertFalse(rl.is_alive({"pid": os.getpid(), "ticks": me["ticks"] + 1}))   # same pid, other incarnation
        self.assertFalse(rl.is_alive({"pid": 2 ** 22 + 12345, "ticks": 1}))
        self.assertFalse(rl.is_alive(None))

    def test_state_schema_rejects_bad_state(self):
        st = rl._new_state("n", "claude-code", "sonnet", "m", "p", "/tmp", "workspace-write", 1, [], None, 0,
                           {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}, {}, "/tmp/l")
        sch = run_record.load_schema(rl.SCHEMA_PATH)
        self.assertEqual(run_record.validate(st, sch), [])
        for k, v in (("state", "weird"), ("name", "bad name"), ("rounds", 0), ("tier", "bad tier")):
            bad = dict(st, **{k: v})
            self.assertTrue(run_record.validate(bad, sch), k)

    def test_every_lifecycle_state_maps_to_a_valid_outcome(self):
        enum = run_record.load_schema()["properties"]["outcome"]["enum"]
        self.assertEqual(set(rl.RECORD_OUTCOME), set(rl.TERMINAL))
        self.assertTrue(set(rl.RECORD_OUTCOME.values()) <= set(enum))

    def test_pre_launch_policy(self):
        cfg = {"policy": {"allowed_models": ["m1"], "allowed_providers": ["p1"], "max_cost_per_run": 1.0, "require_sandbox": True},
               "agents": {"allowed_adapters": ["a1"]}}
        est = {"usd_high": 0.5}
        ok = rl.pre_launch_policy(cfg, "a1", "m1", "p1", "workspace-write", est)
        self.assertEqual(ok, [])
        codes = lambda *a: sorted(c for c, _ in rl.pre_launch_policy(cfg, *a))
        self.assertEqual(codes("a2", "m1", "p1", "workspace-write", est), ["adapter-not-allowed"])
        self.assertEqual(codes("a1", "m2", "p1", "workspace-write", est), ["model-not-allowed"])
        self.assertEqual(codes("a1", "m1", "p2", "workspace-write", est), ["provider-not-allowed"])
        self.assertEqual(codes("a1", "m1", "p1", "full-access", est), ["sandbox-required"])
        self.assertEqual(codes("a1", "m1", "p1", "workspace-write", {"usd_high": 3.0}), ["cost-exceeds-ceiling"])
        self.assertEqual(codes("a1", "m1", "p1", "workspace-write", {"usd_high": None}), ["cost-unpriced"])   # fail closed
        self.assertEqual(codes("a1", None, "p1", "workspace-write", est), ["model-unresolved"])
        self.assertEqual(rl.pre_launch_policy({}, "any", None, None, "full-access", {"usd_high": None}), [])  # no policy = no gate

    def test_model_resolution_order(self):
        cfg = {"models": {"sonnet": "gen"}, "adapter_models": {"x": {"sonnet": "spec"}}}
        self.assertEqual(rl.resolve_model(cfg, "x", "sonnet"), "spec")
        self.assertEqual(rl.resolve_model(cfg, "y", "sonnet"), "gen")
        self.assertEqual(rl.resolve_model(cfg, "x", "sonnet", "explicit"), "explicit")
        self.assertIsNone(rl.resolve_model(cfg, "y", "haiku"))

    def test_estimate_never_guesses_unpriced(self):
        e = rl.estimate_cost({}, "no-such-model", None, rl.DEFAULT_ESTIMATE)
        self.assertEqual((e["usd_high"], e["priced"]), (None, False))
        e = rl.estimate_cost({}, "claude-sonnet-5-5", None, rl.DEFAULT_ESTIMATE)
        self.assertTrue(e["priced"] and e["usd_high"] > 0)


class NestedPolicyRule(unittest.TestCase):
    def test_and_semantics_and_violation(self):
        R = config.resolve([("org", {"policy": {"allow_nested_runs": False}}), ("team", {"policy": {"allow_nested_runs": True}})])
        self.assertIs(R["config"]["policy"]["allow_nested_runs"], False)
        self.assertEqual([v["key"] for v in R["violations"]], ["allow_nested_runs"])
        R = config.resolve([("org", {"policy": {"allow_nested_runs": True}}), ("team", {"policy": {"allow_nested_runs": False}})])
        self.assertIs(R["config"]["policy"]["allow_nested_runs"], False)
        self.assertEqual(R["violations"], [])                      # tightening is silent
        R = config.resolve([("org", {"policy": {}}), ("team", {"policy": {"allow_nested_runs": True}})])
        self.assertIs(R["config"]["policy"]["allow_nested_runs"], True)   # unset inherited = adopt
        with self.assertRaises(config.ConfigError):
            config.validate({"policy": {"allow_nested_runs": "yes"}})

    def test_never_looser_property(self):
        r = random.Random(11)
        for _ in range(200):
            vals = [r.choice([True, False]) for _ in range(r.randint(1, 4))]
            R = config.resolve([("l%d" % i, {"policy": {"allow_nested_runs": v}}) for i, v in enumerate(vals)])
            self.assertEqual(R["config"]["policy"]["allow_nested_runs"], all(vals))


if __name__ == "__main__":
    unittest.main()


class Settle(unittest.TestCase):
    """cancel/wait never report success while the recorded supervisor is still alive (0.14.0)."""
    def test_unsettled_when_supervisor_alive_and_exit_code_distinct(self):
        import subprocess
        root = tempfile.mkdtemp()
        os.environ.pop("KIT_RUN_PARENT", None)
        sleeper = subprocess.Popen(["sleep", "30"])
        try:
            p = rl.Paths(root, "r1")
            os.makedirs(p.dir)
            st = rl._new_state("r1", "claude-code", "sonnet", "m", "p", "/tmp", "workspace-write", 1, [], None, 0,
                               {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}, {}, "/tmp/l")
            st.update(state="cancelled", supervisor=rl.ident(sleeper.pid))
            rl.write_json_atomic(p.state, st)
            self.assertFalse(rl.settled(st))
            with self.assertRaises(rl.LifecycleError) as cm:
                rl.cancel(root, "r1", {}, timeout=0.3)
            self.assertEqual(cm.exception.code, rl.EXIT_UNSETTLED)
            self.assertEqual(rl.EXIT_UNSETTLED, 8)
            sleeper.terminate(); sleeper.wait()
            self.assertTrue(rl.settled(st))
            self.assertEqual(rl.cancel(root, "r1", {}, timeout=1)[0], rl.EXIT_OK)
        finally:
            sleeper.kill(); sleeper.wait()
