"""0.15.0 ABI cleanup before freeze: neutral open tier ids, dependency inversion, neutral core, session-discovery ABI,
mandatory config schema_version + upgrade path, unknown usage = null + usage_known:false. Mock-only, no network.
Old (0.14.0) fixtures live in tests/fixtures/legacy/ and must keep loading through core.upgrade."""
import ast, glob, json, os, re, subprocess, sys, tempfile, time, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _cfgcompat  # noqa: F401,E402  (installs STRICT_resolve / STRICT_validate; the strict versions are used below)
import adapters  # noqa: E402
from adapters import codex  # noqa: E402
from core import adapter_port, config, conformance, hook_contract as hc, run_lifecycle as rl, run_record, scaffold, upgrade  # noqa: E402

BIN = os.path.join(KIT, "bin")
LEG = os.path.join(KIT, "tests", "fixtures", "legacy")
RUNL = os.path.join(KIT, "deployments", "example", "run", "layers")
VENDOR = re.compile(r"haiku|sonnet|opus|claude|anthropic|gemini|openai|\bgpt|codex|deepseek|qwen", re.I)


def jl(n):
    return json.load(open(os.path.join(LEG, n)))


# ------------------------------------------------------------------------------------------------ 1. tier vocabulary
class TierIsOpenIdentifier(unittest.TestCase):
    CFG = {"models": {"fast": "m-fast", "deep": None}, "adapter_models": {"codex": {"turbo": "m-turbo"}}}

    def test_tier_map_is_keys_of_models_and_adapter_models(self):
        self.assertEqual(config.tier_names(self.CFG), {"fast", "deep", "turbo"})
        for t in ("fast", "deep", "turbo"):
            config.check_tier(self.CFG, t)

    def test_unknown_or_malformed_tier_refused_with_the_map_in_the_message(self):
        with self.assertRaises(config.ConfigError) as c:
            config.check_tier(self.CFG, "haiku")          # no longer special: absent from this config's map
        self.assertIn("fast", str(c.exception))
        for bad in ("bad tier", "", None, 3, "x" * 65, "-lead", "a\n"):
            with self.assertRaises(config.ConfigError, msg=repr(bad)):
                config.check_tier(self.CFG, bad)
        with self.assertRaises(config.ConfigError) as c:
            config.check_tier({}, "fast")
        self.assertIn("no tiers", str(c.exception))

    def test_schemas_are_pattern_not_enum_and_vendor_free(self):
        for f in ("run-record.schema.json", "run-state.schema.json", "trace.schema.json", "config.schema.json", "report.schema.json",
                  "bench-result.schema.json"):
            text = open(os.path.join(KIT, "schemas", f)).read()
            self.assertIsNone(VENDOR.search(text), (f, VENDOR.search(text)))
        rec = run_record.new_record("n", "mock", "/w", "2026-01-01T00:00:00Z", tier="my.tier-1")
        self.assertEqual(run_record.validate(rec), [])
        self.assertTrue(run_record.validate(dict(rec, tier="my tier")))

    def test_start_accepts_a_custom_tier_and_refuses_an_undeclared_one(self):
        with tempfile.TemporaryDirectory() as d:
            cfg, _ = rl.load_config(layers=[(n, os.path.join(RUNL, n + ".json")) for n in ("org", "team", "project")])
            cfg["models"] = dict(cfg["models"], fast=cfg["models"]["haiku"])        # a policy-allowed model under a custom tier id
            task = os.path.join(d, "t.txt"); open(task, "w").write("x")
            code, st = rl.start(os.path.join(d, "s"), "r1", "codex", d, task, cfg, tier="fast")
            self.assertEqual(code, 0, st)
            self.assertEqual(st["tier"], "fast")
            code, st = rl.wait(os.path.join(d, "s"), "r1")
            rec = json.load(open(rl.Paths(os.path.join(d, "s"), "r1").record))
            self.assertEqual((rec["tier"], run_record.validate(rec)), ("fast", []))
            with self.assertRaises(rl.LifecycleError) as c:
                rl.start(os.path.join(d, "s"), "r2", "codex", d, task, cfg, tier="platinum")
            self.assertIn("tier map", str(c.exception))
            self.assertFalse(os.path.exists(os.path.join(d, "s", "runs", "r2")))      # refused BEFORE any run dir exists


# ------------------------------------------------------------------------------------------------ 2. dependency rule
class DependencyInversion(unittest.TestCase):
    def test_no_core_module_imports_adapters_anywhere(self):
        bad = []
        for f in glob.glob(os.path.join(KIT, "core", "*.py")):
            for n in ast.walk(ast.parse(open(f).read())):                    # includes imports inside functions
                mods = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""] if isinstance(n, ast.ImportFrom) else []
                bad += [(os.path.basename(f), m) for m in mods if m == "adapters" or m.startswith("adapters.")]
        self.assertEqual(bad, [])

    def test_core_asks_the_port_and_adapters_register_themselves(self):
        code = ("import sys\nfrom core import run_lifecycle as rl\n"
                "try:\n    rl.get_adapter({}, 'codex'); print('NOERR')\nexcept rl.LifecycleError as e:\n    print('ERR', e)\n"
                "import adapters\nprint('OK', rl.get_adapter({}, 'codex').name)\n"
                "print('LOADED', 'adapters' in sys.modules)")
        r = subprocess.run([sys.executable, "-c", code], cwd=KIT, capture_output=True, text=True)
        self.assertIn("ERR no adapter registry installed", r.stdout, r.stderr)
        self.assertIn("OK codex", r.stdout)

    def test_core_import_alone_does_not_load_adapters(self):
        r = subprocess.run([sys.executable, "-c", "import sys; import core.run_lifecycle, core.kpi, core.scaffold, core.conformance, core.bench; "
                            "print('adapters' in sys.modules)"], cwd=KIT, capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "False", r.stderr)

    def test_a_third_party_resolver_can_be_installed(self):
        prev = adapter_port._RESOLVER
        try:
            adapter_port.install(lambda name, mapping=None: ("fake", name))
            self.assertEqual(adapter_port.get("zz"), ("fake", "zz"))
        finally:
            adapter_port.install(prev)


# ------------------------------------------------------------------------------------------------ 3. core is vendor neutral
class CoreIsNeutral(unittest.TestCase):
    def test_no_vendor_or_model_family_names_in_core(self):
        hits = []
        for f in sorted(glob.glob(os.path.join(KIT, "core", "*.py"))):
            for i, line in enumerate(open(f), 1):
                if VENDOR.search(line):
                    hits.append("%s:%d: %s" % (os.path.basename(f), i, line.strip()[:90]))
        self.assertEqual(hits, [])

    def test_adapter_owns_its_vendor_data(self):
        cc = adapters.get("claude-code")
        self.assertEqual(set(cc.tier_models), {"haiku", "sonnet", "opus"})
        self.assertEqual((cc.hook_exit_style, cc.mock_profile), ("exit2-blocks", "claude-code"))
        self.assertEqual(adapters.get("codex").tier_models, {})
        self.assertEqual(hc.exit_style_for("claude-code"), "exit2-blocks")
        self.assertEqual(hc.exit_style_for("codex"), "neutral")
        self.assertEqual(hc.exit_style_for("no-such-adapter"), "neutral")

    def test_scaffold_without_injection_writes_one_neutral_tier(self):
        files = scaffold.plan("org", "strict")
        text = "".join(c for c, _ in files.values())
        self.assertIsNone(VENDOR.search(text), VENDOR.search(text))
        org = json.loads(files["org.json"][0])
        self.assertEqual((org["tier"], org["models"], org["schema_version"]), ("default", {"default": None}, 2))
        injected = json.loads(scaffold.plan("org", "minimal", tier_models={"a": "m1", "b": "m2", "c": "m3"})["org.json"][0])
        self.assertEqual((injected["tier"], injected["models"]), ("b", {"a": "m1", "b": "m2", "c": "m3"}))

    def test_kit_init_takes_the_map_from_the_adapter(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run([os.path.join(BIN, "kit-init"), "org", "--dir", d], check=True, capture_output=True)
            org = json.load(open(os.path.join(d, "org.json")))
            self.assertEqual(org["models"], adapters.get("claude-code").tier_models)
            self.assertEqual(config.resolve([("org", org)])["violations"], [])
            r = subprocess.run([os.path.join(BIN, "kit-init"), "org", "--dir", d + "/x", "--adapter", "codex"], capture_output=True, text=True)
            self.assertEqual(json.load(open(d + "/x/org.json"))["models"], {"default": None})
            self.assertEqual(subprocess.run([os.path.join(BIN, "kit-init"), "org", "--dir", d + "/y", "--adapter", "nope"], capture_output=True).returncode, 2)

    def test_bench_has_no_baked_in_defaults(self):
        from core import bench
        with self.assertRaises(TypeError):
            bench.run_bench("cases", "root", "oracle")

    def test_kpi_tier_check_needs_an_injected_mapping(self):
        from core import kpi
        self.assertFalse(hasattr(kpi, "fam") or hasattr(kpi, "FAMS"))


# ------------------------------------------------------------------------------------------------ 4. session discovery ABI
class SessionDiscovery(unittest.TestCase):
    def test_conformance_check_passes_for_every_adapter_and_is_registered(self):
        self.assertIn("session_discovery", conformance.CHECKS)
        res = conformance.run(list(adapters.registry().values()))
        for name, r in res.items():
            self.assertTrue(r["session_discovery"][0], (name, r["session_discovery"]))
        self.assertIn("0 / 1 / 2 candidates", res["codex"]["session_discovery"][1])
        self.assertIn("kit assigns", res["claude-code"]["session_discovery"][1])

    def test_conformance_fails_a_tool_assigned_adapter_that_guesses_or_cannot_be_tested(self):
        class Guesser(codex.CodexAdapter):
            def discover_session_id(self, log_dir, since_epoch, until_epoch=None, exclude=()):
                c = self.discover_sessions(log_dir, since_epoch, until_epoch, exclude)
                return c[0] if c else None                   # picks one of several: the exact bug the ABI forbids

        class NoFixture(codex.CodexAdapter):
            make_discovery_fixture = adapters.base.Adapter.make_discovery_fixture

        class IgnoresExclude(codex.CodexAdapter):
            def discover_sessions(self, log_dir, since_epoch, until_epoch=None, exclude=()):
                return codex.CodexAdapter.discover_sessions(self, log_dir, since_epoch, until_epoch, ())

        for cls, frag in ((Guesser, "never guess"), (NoFixture, "make_discovery_fixture"), (IgnoresExclude, "exclude")):
            with tempfile.TemporaryDirectory() as d:
                ok, why = conformance.check_session_discovery(cls(), d)
                self.assertFalse(ok)
                self.assertIn(frag, why)

    def test_codex_window_exclude_and_ambiguity(self):
        ad, now = codex.ADAPTER, time.time()
        with tempfile.TemporaryDirectory() as d:
            a, b = ad.make_discovery_fixture(d, now - 10), ad.make_discovery_fixture(d, now - 5)
            self.assertEqual(ad.discover_sessions(d, now - 60, now), [b, a])
            self.assertIsNone(ad.discover_session_id(d, now - 60, now))                 # ambiguous -> never guessed
            self.assertEqual(ad.discover_session_id(d, now - 60, now, exclude=(b,)), a)
            self.assertEqual(ad.discover_sessions(d, now - 60, now - 30), [])           # upper bound
            self.assertEqual(ad.discover_sessions(d, now - 1, now), [])                 # lower bound

    def _run(self, d, name, pre_seed=0, command=None, other=None):
        cfg, _ = rl.load_config(layers=[(n, os.path.join(RUNL, n + ".json")) for n in ("org", "team", "project")])
        if command:
            cfg["agents"]["command"] = {"*": command}
        logd = os.path.join(d, "logs-" + name)
        seeded = [codex.ADAPTER.make_discovery_fixture(logd, time.time()) for _ in range(pre_seed)]
        root = os.path.join(d, "state")
        if other:                                              # another run of the same adapter that owns session `other`
            os.makedirs(os.path.join(root, "runs", "someone"))
            json.dump({"name": "someone", "adapter": "codex", "session_id": other}, open(os.path.join(root, "runs", "someone", "state.json"), "w"))
        task = os.path.join(d, "t.txt"); open(task, "w").write("x")
        code, st = rl.start(root, name, "codex", d, task, cfg, tier="haiku", log_dir=logd)
        self.assertEqual(code, 0, st)
        return seeded, rl.wait(root, name)[1], root

    def test_exactly_one_candidate_is_assigned(self):
        with tempfile.TemporaryDirectory() as d:
            _, st, root = self._run(d, "one")
            self.assertEqual(st["state"], "succeeded", st)
            self.assertTrue(st["session_id"] and st["usage_known"])
            self.assertEqual(json.load(open(rl.Paths(root, "one").record))["session_id"], st["session_id"])

    def test_two_candidates_assign_nothing_and_flag_ambiguity(self):
        with tempfile.TemporaryDirectory() as d:
            seeded, st, root = self._run(d, "amb", pre_seed=1)
            self.assertIsNone(st["session_id"])
            self.assertIn("session-ambiguous", [v["code"] for v in st["violations"]])
            self.assertFalse(st["usage_known"])
            rec = json.load(open(rl.Paths(root, "amb").record))
            self.assertEqual((rec["usage_known"], rec["tokens"], run_record.validate(rec)), (False, None, []))

    def test_zero_candidates_flag_not_found_and_usage_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            _, st, _ = self._run(d, "none", command=["/bin/true"])
            self.assertIsNone(st["session_id"])
            self.assertIn("session-not-found", [v["code"] for v in st["violations"]])
            self.assertEqual((st["usage_known"], st["tokens"]), (False, None))

    def test_ids_owned_by_another_run_are_excluded(self):
        with tempfile.TemporaryDirectory() as d:
            ad, logd = codex.ADAPTER, os.path.join(d, "logs-ex")
            mine = ad.make_discovery_fixture(logd, time.time())
            _, st, _ = self._run(d, "ex", other=mine, pre_seed=0)
            # the pre-seeded id is not part of this run's logs dir (different dir name) - ownership logic itself:
            self.assertEqual(rl.other_session_ids(os.path.join(d, "state"), "ex", "codex"), {mine})
            self.assertEqual(rl.other_session_ids(os.path.join(d, "state"), "ex", "aider"), set())
            own = rl.read_json(rl.Paths(os.path.join(d, "state"), "ex").state)["session_id"]
            self.assertEqual(rl.other_session_ids(os.path.join(d, "state"), "someone", "codex"), {own} - {None})

    def test_kit_assigned_styles_never_discover(self):
        for n in ("claude-code", "aider", "gemini-cli", "opencode"):
            a = adapters.get(n)
            if a.session_id_style != "tool_assigned":
                self.assertEqual(a.discover_sessions("/nonexistent", 0, None, ()), [])


# ------------------------------------------------------------------------------------------------ 5. config schema_version
class ConfigVersion(unittest.TestCase):
    S = staticmethod(lambda d: config.STRICT_resolve([("org", d)]))

    def test_missing_is_refused_with_the_upgrade_hint(self):
        with self.assertRaises(config.ConfigError) as c:
            self.S({"tier": "x"})
        self.assertIn("schema_version is required", str(c.exception))
        self.assertIn("kit-config upgrade", str(c.exception))

    def test_legacy_unknown_and_malformed_versions_are_refused(self):
        for v, frag in ((1, "legacy"), (3, "unsupported"), (99, "unsupported"), (0, "unsupported"), (-1, "unsupported"),
                        ("2", "integer"), (2.0, "integer"), (True, "integer"), (None, "integer")):
            with self.assertRaises(config.ConfigError, msg=repr(v)) as c:
                self.S({"schema_version": v})
            self.assertIn(frag, str(c.exception), v)
        self.assertEqual(self.S({"schema_version": 2})["violations"], [])

    def test_validate_also_requires_it(self):
        with self.assertRaises(config.ConfigError):
            config.STRICT_validate({"policy": {}})

    def test_every_shipped_layer_file_is_versioned(self):
        for f in glob.glob(os.path.join(KIT, "deployments", "**", "layers", "*.json"), recursive=True):
            self.assertEqual(json.load(open(f)).get("schema_version"), 2, f)

    def test_upgrade_old_fixture_then_resolve(self):
        old = jl("config-v1.json")
        self.assertNotIn("schema_version", old)
        new, notes = upgrade.upgrade_config(old)
        self.assertEqual(new["schema_version"], 2)
        self.assertEqual({k: v for k, v in new.items() if k != "schema_version"}, old)       # nothing else touched
        self.assertNotIn("schema_version", old)                                               # input not mutated
        self.assertEqual(notes, [])                                                           # its tier IS declared
        R = config.STRICT_resolve([("org", new)])
        self.assertEqual(R["config"]["policy"]["max_cost_per_run"], 2.0)
        _, notes = upgrade.upgrade_config({"tier": "undeclared"})
        self.assertTrue(any("undeclared" in n for n in notes))
        self.assertEqual(upgrade.upgrade_config(new), (new, []))                              # idempotent at current
        v1, _ = upgrade.upgrade_config({"schema_version": 1, "tier": "t", "models": {"t": "m"}})
        self.assertEqual(v1["schema_version"], 2)
        with self.assertRaises(upgrade.UpgradeError):
            upgrade.upgrade_config({"schema_version": 3})

    def test_cli_upgrade_validate_and_refusal(self):
        kc = os.path.join(BIN, "kit-config")
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "org.json")
            json.dump(jl("config-v1.json"), open(p, "w"))
            r = subprocess.run([kc, "validate", p], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("kit-config upgrade", r.stderr)
            r = subprocess.run([kc, "upgrade", p, "--in-place"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(subprocess.run([kc, "validate", p], capture_output=True).returncode, 0)
            self.assertEqual(subprocess.run([kc, "resolve", "--org", p], capture_output=True).returncode, 0)
            json.dump({"schema_version": 7}, open(p, "w"))
            r = subprocess.run([kc, "upgrade", p], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("unsupported", r.stderr)
            r = subprocess.run([kc, "resolve", "--org", p], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("refusing to guess", r.stderr)


# ------------------------------------------------------------------------------------------------ 6. unknown usage != zeros
class UsageUnknown(unittest.TestCase):
    def test_trace_without_usage_is_null_and_flagged(self):
        t = adapters.get("claude-code").trace(os.path.join(KIT, "tests", "fixtures", "transcript.jsonl"))
        self.assertEqual((t["schema_version"], t["summary"]["usage_known"], t["summary"]["tokens"]), (3, False, None))
        self.assertIsNone(adapters.get("claude-code").usage(t))
        t2 = adapters.get("claude-code").trace(os.path.join(KIT, "tests", "fixtures", "transcripts", "claude-real-format.synthetic.jsonl"))
        self.assertTrue(t2["summary"]["usage_known"])
        self.assertEqual(t2["summary"]["tokens"]["output"], 34)

    def test_neutral_turn_distinguishes_missing_from_zero(self):
        from adapters import neutral
        self.assertIsNone(neutral.turn(1, "m", None)["usage"])
        self.assertIsNone(neutral.turn(1, "m", {})["usage"])
        self.assertIsNone(neutral.turn(1, "m", {"input": None, "output": None})["usage"])
        self.assertEqual(neutral.turn(1, "m", {"input": 0, "output": 0})["usage"]["input"], 0)      # a REPORTED zero stays zero
        tr = neutral.build("x", [neutral.turn(1, "m", None)])
        self.assertEqual((tr["summary"]["usage_known"], tr["summary"]["tokens"]), (False, None))
        tr = neutral.build("x", [neutral.turn(1, "m", None), neutral.turn(2, "m", {"input": 5, "output": 1})])
        self.assertEqual((tr["summary"]["usage_known"], tr["summary"]["tokens"]["input"]), (True, 5))

    def test_models_in_never_returns_zero_for_missing(self):
        ad = adapters.get("claude-code")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(ad.models_in(d, "nope"), (None, None, None))

    def test_record_rule_null_tokens_iff_unknown(self):
        r = run_record.new_record("n", "a", "/w", "2026-01-01T00:00:00Z")
        self.assertEqual((r["tokens"], r["usage_known"]), (None, False))
        self.assertEqual(run_record.validate(r), [])
        self.assertTrue(run_record.validate(dict(r, tokens={"input": 0, "cache_creation": 0, "cache_read": 0, "output": 0})))   # zeros while unknown
        self.assertTrue(run_record.validate(dict(r, usage_known=True)))                                                      # known but null
        self.assertEqual(run_record.validate(dict(r, usage_known=True, tokens={"input": 0, "cache_creation": 0, "cache_read": 0, "output": 0})), [])

    def test_kpi_does_not_sum_unknown_usage_as_zero(self):
        from core import records_kpi
        known = dict(run_record.new_record("a", "x", "/w", "2026-01-01T00:00:00Z"), usage_known=True,
                     tokens={"input": 10, "cache_creation": 0, "cache_read": 0, "output": 5})
        unk = run_record.new_record("b", "x", "/w", "2026-01-01T00:00:00Z")
        R = records_kpi.compute([known, unk])
        self.assertEqual((R["tokens"]["records_with_tokens"], R["tokens"]["records_usage_unknown"], R["tokens"]["input"]), (1, 1, 10))
        self.assertIn("usage unknown, NOT counted as zero: 1", records_kpi.render(R))

    def test_kit_cost_refuses_unknown_usage(self):
        kc = os.path.join(BIN, "kit-cost")
        with tempfile.TemporaryDirectory() as d:
            rec = run_record.new_record("n", "a", "/w", "2026-01-01T00:00:00Z", models_seen=["claude-sonnet-5-5"])
            p = os.path.join(d, "r.json"); json.dump(rec, open(p, "w"))
            r = subprocess.run([kc, "--record", p, "--provider", "anthropic", "--json"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3, r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual((out["usage_known"], out["usd_low"], out["usd_high"]), (False, None, None))
            self.assertIn("refusing to price it as zero", out["reason"])
            tr = os.path.join(d, "t.json")
            json.dump(adapters.get("claude-code").trace(os.path.join(KIT, "tests", "fixtures", "transcript.jsonl")), open(tr, "w"))
            r = subprocess.run([kc, "--trace", tr, "--model", "claude-sonnet-5-5", "--provider", "anthropic"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)
            self.assertIn("usage unknown", r.stderr)
            rec.update(usage_known=True, usage_complete=True, tokens={"input": 10, "cache_creation": 0, "cache_read": 0, "output": 5})
            json.dump(rec, open(p, "w"))
            self.assertEqual(subprocess.run([kc, "--record", p, "--provider", "anthropic"], capture_output=True).returncode, 0)

    def test_lifecycle_run_without_usage_records_null_and_flags_the_ceiling(self):
        with tempfile.TemporaryDirectory() as d:
            cfg, _ = rl.load_config(layers=[(n, os.path.join(RUNL, n + ".json")) for n in ("org", "team", "project")])
            cfg["agents"]["command"] = {"*": ["/bin/true"]}
            task = os.path.join(d, "t.txt"); open(task, "w").write("x")
            root = os.path.join(d, "s")
            self.assertEqual(rl.start(root, "nu", "aider", d, task, cfg, tier="haiku")[0], 0)
            st = rl.wait(root, "nu")[1]
            self.assertEqual((st["tokens"], st["usage_known"]), (None, False))
            self.assertIn("usage-unknown", [v["code"] for v in st["violations"]])     # org sets max_cost_per_run
            rec = json.load(open(rl.Paths(root, "nu").record))
            self.assertEqual((rec["tokens"], rec["usage_known"], rec["cost"]["usd"]), (None, False, None))

    def test_codex_event_without_usage_is_not_a_zero_turn(self):
        p = os.path.join(KIT, "tests", "fixtures", "transcripts", "codex-rollout.synthetic.jsonl")
        t = codex.ADAPTER.trace(p)
        self.assertTrue(t["summary"]["usage_known"])


# ------------------------------------------------------------------------------------------------ upgraders on OLD fixtures
class UpgradersOnOldFixtures(unittest.TestCase):
    def test_every_old_record_fixture_loads_through_the_upgrader(self):
        for f in sorted(glob.glob(os.path.join(KIT, "tests", "fixtures", "records", "r*.json"))):
            old = json.load(open(f))
            self.assertEqual(old["schema_version"], 1, f)
            self.assertTrue(run_record.validate(old), "a v1 record must NOT validate against the current schema: " + f)
            new, _ = run_record.read(old)
            self.assertEqual((new["schema_version"], run_record.validate(new)), (5, []), f)
            self.assertIs(new["usage_known"], old["tokens"] is not None and any(old["tokens"].values()))

    def test_v1_zero_tokens_become_unknown_not_zero(self):
        old = jl("record-v1-zero-tokens.json")
        new, notes = run_record.read(old)
        self.assertEqual((new["tokens"], new["usage_known"]), (None, False))
        self.assertTrue(any("all zero" in n for n in notes))
        self.assertEqual(old["tokens"]["input"], 0)                                           # input untouched

    def test_v1_record_with_real_tokens_stays_known(self):
        new, notes = run_record.read(json.load(open(os.path.join(KIT, "tests", "fixtures", "records", "r1.json"))))
        self.assertEqual((new["usage_known"], new["tokens"]["output"], notes), (True, 4, ["v1 records cannot tell partial from complete usage: usage_complete=false (tokens is a lower bound, not priced as a total)"]))

    def test_newer_or_unversioned_records_are_refused(self):
        r1 = json.load(open(os.path.join(KIT, "tests", "fixtures", "records", "r1.json")))
        for v in (3, 0, "1", None):
            with self.assertRaises(ValueError, msg=repr(v)):
                run_record.read(dict(r1, schema_version=v))
        bad = dict(r1); del bad["schema_version"]
        with self.assertRaises(ValueError):
            run_record.read(bad)

    def test_kpi_loads_a_directory_of_v1_records(self):
        from core import records_kpi
        recs, bad = records_kpi.load_records(os.path.join(KIT, "tests", "fixtures", "records"))
        self.assertTrue(recs and all(r["schema_version"] == 5 for r in recs))
        self.assertEqual(bad, 1)                                                              # corrupt.json only

    def test_old_trace_fixtures(self):
        z = jl("trace-v1-zeros.json")
        self.assertEqual((z["schema_version"], z["summary"]["tokens"]["input"]), (1, 0))
        nz, notes = upgrade.upgrade_trace(z)
        self.assertEqual((nz["schema_version"], nz["summary"]["usage_known"], nz["summary"]["tokens"]), (3, False, None))
        self.assertTrue(all(e["usage"] is None for e in nz["events"] if e["kind"] == "turn"))
        self.assertTrue(notes)
        k = jl("trace-v1-known.json")
        nk, notes = upgrade.upgrade_trace(k)
        self.assertEqual((nk["summary"]["usage_known"], nk["summary"]["tokens"]), (True, k["summary"]["tokens"]))
        self.assertEqual(notes, [])
        with self.assertRaises(upgrade.UpgradeError):
            upgrade.upgrade_trace(dict(k, schema_version=9))
        sch = run_record.load_schema(os.path.join(KIT, "schemas", "trace.schema.json"))
        for t in (nz, nk):
            self.assertEqual(run_record.validate(t, sch), [])
        self.assertTrue(run_record.validate(z, sch))                                          # v1 itself is not v2

    def test_trace_summary_and_kit_cost_read_old_traces(self):
        from core import trace_summary
        with tempfile.TemporaryDirectory() as d:
            for n in ("trace-v1-zeros.json", "trace-v1-known.json"):
                json.dump(jl(n), open(os.path.join(d, n), "w"))
            summ, bad = trace_summary.load(d)
            agg = trace_summary.aggregate(summ)
            self.assertEqual((bad, agg["traces_usage_known"]), (0, 1))
            self.assertEqual(agg["tokens"]["output"], jl("trace-v1-known.json")["summary"]["tokens"]["output"])
            r = subprocess.run([os.path.join(BIN, "kit-cost"), "--trace", os.path.join(d, "trace-v1-zeros.json"), "--model", "claude-sonnet-5-5"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)                                                  # zeros of a v1 trace are not priced as zero

    def test_cli_upgrade_record(self):
        vr = os.path.join(BIN, "kit-validate-record")
        p = os.path.join(LEG, "record-v1-zero-tokens.json")
        self.assertEqual(subprocess.run([vr, p], capture_output=True).returncode, 1)
        r = subprocess.run([vr, "--upgrade", p], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((json.loads(r.stdout)["schema_version"], json.loads(r.stdout)["usage_known"]), (5, False))
        with tempfile.TemporaryDirectory() as d:
            q = os.path.join(d, "f.json"); json.dump({"schema_version": 9}, open(q, "w"))
            self.assertEqual(subprocess.run([vr, "--upgrade", q], capture_output=True).returncode, 2)

    def test_archived_v1_schemas_exist_and_are_v1(self):
        for n in ("run-record.v1.schema.json", "trace.v1.schema.json"):
            s = json.load(open(os.path.join(KIT, "schemas", "archive", n)))
            self.assertEqual(s["properties"]["schema_version"]["enum"], [1])
        old = json.load(open(os.path.join(KIT, "tests", "fixtures", "records", "r1.json")))
        self.assertEqual(run_record.validate(old, run_record.load_schema(os.path.join(KIT, "schemas", "archive", "run-record.v1.schema.json"))), [])


if __name__ == "__main__":
    unittest.main()
