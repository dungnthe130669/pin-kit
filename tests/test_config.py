"""Layered config: merge semantics, monotonic policy, property-style cases (seeded random)."""
import copy, json, os, random, subprocess, sys, itertools, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402  (test-only: stamps schema_version on version-less layer dicts)
import adapters  # noqa: F401,E402  (registers the adapter registry with core)
from core import config
from core.config import resolve, ConfigError, SECRETS_ORDER

L = os.path.join(KIT, "deployments", "example", "layers")
KC = os.path.join(KIT, "bin", "kit-config")


def load(n):
    with open(os.path.join(L, n)) as f:
        return json.load(f)


class Merge(unittest.TestCase):
    def test_scalar_list_map(self):
        # layers are validated by the SAME strict validator as the resolved config (0.19.0), so the generic merge is exercised on known keys
        R = resolve([("o", {"default_model": "m1", "tags": ["1", "2"], "adapter_models": {"x": {"t": "1"}, "y": {"z": "1"}}}),
                     ("t", {"default_model": "m2", "tags": ["2", "3"], "adapter_models": {"y": {"w": "2"}}}),
                     ("p", {"tags": ["4"], "adapter_models": {"x": {"t": "9"}}})])["config"]
        self.assertEqual(R["default_model"], "m2")
        self.assertEqual(R["tags"], ["1", "2", "3", "4"])
        self.assertEqual(R["adapter_models"], {"x": {"t": "9"}, "y": {"z": "1", "w": "2"}})

    def test_provenance_and_type_warning(self):
        R = resolve([("o", {"default_model": "m", "models": {"t": "m"}}), ("p", {"default_model": "n", "models": {"t": None}})])
        self.assertEqual(R["provenance"]["default_model"], "p")
        self.assertEqual(len(R["warnings"]), 1)

    def test_layer_label_dropped(self):
        self.assertNotIn("layer", resolve([("o", {"layer": "org", "default_model": "m"})])["config"])

    def test_three_layer_example(self):
        R = resolve([("org", load("org.json")), ("team", load("team.json")), ("project", load("project.json"))])
        self.assertEqual(R["violations"], [])
        p = R["config"]["policy"]
        self.assertEqual(p["max_cost_per_run"], 1.0)
        self.assertEqual(p["allowed_providers"], ["anthropic", "openai"])
        self.assertEqual(p["allowed_models"], ["claude-haiku-5-5", "claude-sonnet-5-5"])
        self.assertEqual((p["secrets_policy"], p["eval_gate"]["min_pass_rate"]), ("deny-on-detect", 0.9))   # fixture uses the legacy name `block`
        self.assertTrue(p["require_sandbox"] and p["require_report"])
        self.assertEqual(R["config"]["tier"], "haiku")


class Policy(unittest.TestCase):
    def test_relaxing_attempt_detected_and_ignored(self):
        R = resolve([("org", load("org.json")), ("project", load("project-relaxing.json"))])
        self.assertEqual(sorted(v["key"] for v in R["violations"]),
                         ["allowed_providers", "eval_gate.min_pass_rate", "max_cost_per_run", "require_report",
                          "require_sandbox", "secrets_policy"])
        p = R["config"]["policy"]
        self.assertEqual((p["max_cost_per_run"], p["require_sandbox"], p["secrets_policy"], p["require_report"]),
                         (5.0, True, "scan-output", True))   # legacy `redact`
        self.assertEqual(p["eval_gate"]["min_pass_rate"], 0.8)
        self.assertEqual(p["allowed_providers"], ["anthropic"])      # intersection with org list

    def test_tightening_is_clean(self):
        self.assertEqual(resolve([("org", load("org.json")), ("team", load("team.json"))])["violations"], [])

    def test_unknown_or_bad_policy_rejected(self):
        for bad in ({"policy": {"nope": 1}}, {"policy": {"max_cost_per_run": -1}}, {"policy": {"secrets_policy": "x"}},
                    {"policy": {"require_sandbox": "yes"}}, {"policy": {"allowed_models": "a"}},
                    {"policy": {"eval_gate": {"min_pass_rate": 2}}}, {"policy": {"eval_gate": {"x": 1}}}, []):
            with self.assertRaises(ConfigError, msg=str(bad)):
                resolve([("o", bad)])

    def test_check_run(self):
        cfg = resolve([("org", load("org.json")), ("team", load("team.json"))])["config"]
        ok = {"provider": "anthropic", "model": "claude-sonnet-5-5", "cost_usd": 1.0, "sandbox": "workspace-write",
              "has_report": True, "eval_pass_rate": 0.95}
        self.assertEqual(config.check_run(cfg, ok), [])
        self.assertEqual(len(config.check_run(cfg, dict(ok, provider="google"))), 1)
        self.assertEqual(len(config.check_run(cfg, dict(ok, model="zzz"))), 1)
        bad = dict(ok, cost_usd=9, sandbox="full-access", has_report=False, eval_pass_rate=0.5, model="zzz")
        self.assertEqual(len(config.check_run(cfg, bad)), 5)


def rnd_policy(r):
    pool_p, pool_m = ["a", "b", "c", "d"], ["m1", "m2", "m3", "m4"]
    p = {}
    if r.random() < .7: p["allowed_providers"] = r.sample(pool_p, r.randint(0, 4))
    if r.random() < .7: p["allowed_models"] = r.sample(pool_m, r.randint(0, 4))
    if r.random() < .7: p["max_cost_per_run"] = r.choice([0, 0.5, 1, 5, 20])
    if r.random() < .7: p["require_sandbox"] = r.random() < .5
    if r.random() < .7: p["secrets_policy"] = r.choice(SECRETS_ORDER)
    if r.random() < .7: p["require_report"] = r.random() < .5
    if r.random() < .7: p["eval_gate"] = {"min_pass_rate": r.choice([0, 0.5, 0.8, 1])}
    return p


def strictness_ok(resolved, layer):
    """oracle: resolved policy is at least as strict as `layer` on every key the layer sets."""
    for k, v in layer.items():
        c = resolved.get(k)
        if k in ("allowed_providers", "allowed_models"):
            if not set(c) <= set(v): return False
        elif k == "max_cost_per_run":
            if not c <= v: return False
        elif k in ("require_sandbox", "require_report"):
            if v and not c: return False
        elif k == "secrets_policy":
            if SECRETS_ORDER.index(c) < SECRETS_ORDER.index(v): return False
        elif k == "eval_gate":
            if not c["min_pass_rate"] >= v.get("min_pass_rate", 0): return False
    return True


class Properties(unittest.TestCase):
    N = 300

    def test_idempotent(self):
        r = random.Random(1)
        for _ in range(self.N):
            layers = [("l%d" % i, {"policy": rnd_policy(r), "default_model": "m%d" % r.randint(0, 3), "tags": [str(x) for x in r.sample(range(5), 3)]}) for i in range(r.randint(1, 4))]
            R = resolve(layers)
            R2 = resolve([("flat", copy.deepcopy(R["config"]))])
            self.assertEqual(R2["config"], R["config"])
            self.assertEqual(R2["violations"], [])
            self.assertEqual(resolve(layers + [layers[-1]])["config"], R["config"])      # repeating a layer changes nothing

    def test_order_of_non_conflicting_layers_irrelevant(self):
        r = random.Random(2)
        for _ in range(self.N):
            n = r.randint(2, 4)
            layers = [("l%d" % i, {"policy": rnd_policy(r), "models": {"t%d" % i: "m%d" % r.randint(0, 9)}, "adapter_models": {"a%d" % i: {"t": "m%d" % i}},
                                   "adapter_providers": {"a%d" % i: "p"}}) for i in range(n)]       # disjoint generic keys
            base = resolve(layers)["config"]
            for perm in itertools.permutations(layers):
                self.assertEqual(resolve(list(perm))["config"], base)

    def test_resolved_never_looser_than_any_layer(self):
        r = random.Random(3)
        for _ in range(self.N):
            layers = [("l%d" % i, {"policy": rnd_policy(r)}) for i in range(r.randint(1, 4))]
            pol = resolve(layers)["config"].get("policy", {})
            for _, l in layers:
                self.assertTrue(strictness_ok(pol, l["policy"]), (layers, pol))

    def test_relaxing_always_detected(self):
        r = random.Random(4)
        for _ in range(self.N):
            org = rnd_policy(r)
            low = rnd_policy(r)
            R = resolve([("org", {"policy": org}), ("low", {"policy": low})])
            keys = {v["key"].split(".")[0] for v in R["violations"]}
            for k, v in low.items():
                if k not in org:
                    self.assertNotIn(k, keys); continue
                c = org[k]
                loose = {"allowed_providers": lambda: not set(v) <= set(c), "allowed_models": lambda: not set(v) <= set(c),
                         "max_cost_per_run": lambda: v > c, "require_sandbox": lambda: c and not v,
                         "require_report": lambda: c and not v,
                         "secrets_policy": lambda: SECRETS_ORDER.index(v) < SECRETS_ORDER.index(c),
                         "eval_gate": lambda: v.get("min_pass_rate", 1) < c.get("min_pass_rate", 0)}[k]()
                self.assertEqual(k in keys, bool(loose), (k, c, v))

    def test_tightened_layer_has_no_violations(self):
        r = random.Random(5)
        for _ in range(self.N):
            org = rnd_policy(r)
            low = {}
            for k, v in org.items():
                if k in ("allowed_providers", "allowed_models"): low[k] = v[: r.randint(0, len(v))]
                elif k == "max_cost_per_run": low[k] = v * r.random()
                elif k in ("require_sandbox", "require_report"): low[k] = True if v else r.random() < .5
                elif k == "secrets_policy": low[k] = r.choice(SECRETS_ORDER[SECRETS_ORDER.index(v):])
                elif k == "eval_gate": low[k] = {"min_pass_rate": min(1, v["min_pass_rate"] + r.random())}
            self.assertEqual(resolve([("org", {"policy": org}), ("low", {"policy": low})])["violations"], [])


class Cli(unittest.TestCase):
    def run_(self, *a):
        return subprocess.run([KC] + list(a), capture_output=True, text=True, cwd=L)

    def test_resolve_ok_and_violation_exit(self):
        r = self.run_("resolve", "--org", "org.json", "--team", "team.json", "--project", "project.json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["config"]["policy"]["max_cost_per_run"], 1.0)
        r = self.run_("resolve", "--org", "org.json", "--project", "project-relaxing.json")
        self.assertEqual(r.returncode, 1)
        self.assertIn("VIOLATION", r.stderr)

    def test_validate_and_missing(self):
        self.assertEqual(self.run_("validate", "org.json", "team.json", "project.json").returncode, 0)
        self.assertEqual(self.run_("resolve", "--org", "nope.json").returncode, 2)
        self.assertEqual(self.run_("resolve").returncode, 2)

    def test_check_command(self):
        res = os.path.join(L, "..", "state", "_resolved.json")
        os.makedirs(os.path.dirname(res), exist_ok=True)
        self.run_("resolve", "--org", "org.json", "--team", "team.json", "--out", res)
        try:
            self.assertEqual(self.run_("check", "--config", res, "--provider", "anthropic", "--cost", "1").returncode, 0)
            self.assertEqual(self.run_("check", "--config", res, "--provider", "google").returncode, 1)
            self.assertEqual(self.run_("check", "--config", res, "--sandbox", "full-access").returncode, 1)
        finally:
            os.remove(res)

    def test_schema_lists_exactly_the_policy_keys(self):
        with open(os.path.join(KIT, "schemas", "config.schema.json")) as f:
            sch = json.load(f)
        self.assertEqual(set(sch["properties"]["policy"]["properties"]), set(config.POLICY_RULES))


if __name__ == "__main__":
    unittest.main()
