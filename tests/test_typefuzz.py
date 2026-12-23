"""Engineering guard (a): schema-driven type-confusion fuzz over EVERY surface that parses untrusted structured input
(config layers + resolved config, run records, reports, upgraders, gate results, hook events/decisions/configs, adapter traces, CLI
numeric arguments). Contract (tests/typefuzz.py): any value of any field -> success or a TYPED error, never an escaping
TypeError/AttributeError/OverflowError/KeyError. Paths come from the code's own declarations, so a new key is fuzzed by construction.
Review #7 R13/R14 (and the whole class behind reviews #2-#7). Mock-only."""
import json, os, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import adapters  # noqa: F401,E402
import typefuzz  # noqa: E402
from core import config, gate, hook_contract as hc, report as kit_report, retention, run_lifecycle as rl, run_record, upgrade  # noqa: E402

BIN = os.path.join(KIT, "bin")

# one value of the documented type for EVERY config key (completeness is asserted below against the code's key tables)
FULL_CONFIG = {
    "schema_version": 2, "tier": "t", "models": {"t": "m"}, "adapter_models": {"claude-code": {"t": "m"}},
    "adapter_providers": {"claude-code": "anthropic"}, "default_provider": "anthropic", "default_model": "m", "tags": ["a"],
    "agents": {"allowed_adapters": ["claude-code"], "headless": {"timeout_s": 5}, "estimate_tokens": {"input": 1, "cache_creation": 0, "cache_read": 0, "output": 1},
               "command": {"*": ["x", "{task}"]}, "vars": {"k": "v"}, "log_dir": "/tmp/x", "generic_mapping": "m.json", "catalog": "c.json"},
    "hooks": {"fail_mode": "closed"},
    "policy": {"allowed_providers": ["anthropic"], "allowed_models": ["m"], "max_cost_per_run": 1.0, "require_sandbox": True,
               "require_report": True, "allow_nested_runs": False, "secrets_policy": "deny-on-detect",
               "eval_gate": {"min_pass_rate": 0.5, "max_age_days": 3, "suite": "s", "results_dir": "r"}},
    "secrets": {"rules": [{"name": "n", "pattern": "x[0-9]"}]},
    "retention": {"days": 3, "max_bytes": 100}, "audit": {"max_bytes": 100, "keep_days": 3},
}
ALLOWED_CFG = (config.ConfigError,)
EST = {"provider": None, "usd_low": 0.0, "usd_high": 0.0, "priced": True, "assumption": None}


class Completeness(unittest.TestCase):
    def test_full_config_covers_every_declared_key(self):
        """Adding a key to the code without extending FULL_CONFIG fails here, so it can never escape the fuzz."""
        self.assertEqual(set(FULL_CONFIG) - {"schema_version"}, set(config.KNOWN_TOP))
        self.assertEqual(set(FULL_CONFIG["agents"]), set(config.AGENTS_KEYS))
        self.assertEqual(set(FULL_CONFIG["policy"]), set(config.POLICY_RULES))
        self.assertEqual(set(FULL_CONFIG["policy"]["eval_gate"]), set(config.EVAL_GATE_RULES))
        config.validate_resolved(FULL_CONFIG)
        config.validate(FULL_CONFIG)


class ConfigFuzz(unittest.TestCase):
    def consumers(self, cfg):
        """Everything the lifecycle does with a config that PASSED validation must not raise."""
        run = {"provider": "p", "model": "m", "cost_usd": 2.0, "sandbox": "full-access", "has_report": False, "eval_pass_rate": 0.1}
        config.check_run(cfg, run)
        config.tier_names(cfg)
        rl.agents_cfg(cfg)
        hc.resolve_fail_mode(cfg)
        rl.resolve_model(cfg, "claude-code", "t")
        rl.pre_launch_policy(cfg, "claude-code", "m", "p", "workspace-write", EST, tier="t", root=tempfile.gettempdir())
        retention.plan(tempfile.mkdtemp(), cfg, older_than="1")

    def test_resolved_validation_is_total_and_consumers_never_crash(self):
        def fn(v):
            config.validate_resolved(v)
            self.consumers(v)
        n, bad = typefuzz.run_all(fn, FULL_CONFIG, ALLOWED_CFG + (retention_noretention(),), label="validate_resolved")
        self.assertGreater(n, 500)
        self.assertEqual(bad, [])

    def test_layer_validate_and_resolve_are_total(self):
        n1, bad1 = typefuzz.run_all(lambda v: config.validate(v), FULL_CONFIG, ALLOWED_CFG, label="validate")
        n2, bad2 = typefuzz.run_all(lambda v: config.resolve([("org", FULL_CONFIG), ("p", v)]), FULL_CONFIG, ALLOWED_CFG, label="resolve")
        self.assertEqual(bad1 + bad2, [])
        self.assertGreater(n1 + n2, 1000)

    def test_specific_r13_vectors(self):
        for bad in ({"schema_version": 2, "policy": None}, {"schema_version": 2, "secrets": {"rules": 1}}):
            with self.assertRaises(config.ConfigError):
                config.validate_resolved(bad)
        self.assertEqual(config.check_run({"policy": {}}, {}), [])


def retention_noretention():
    return ValueError   # retention.plan refuses an unconfigured retention with a ValueError (documented, typed)


class RecordReportFuzz(unittest.TestCase):
    REC = json.load(open(os.path.join(KIT, "schemas", "run-record.example.json")))
    REP = json.load(open(os.path.join(KIT, "tests", "fixtures", "reports", "good.json")))

    def test_record_validators_never_raise(self):
        n, bad = typefuzz.run_all(lambda v: run_record.validate(v), self.REC, (), label="run_record.validate")
        self.assertEqual(bad, [])
        n2, bad2 = typefuzz.run_all(lambda v: run_record.read(v), self.REC, (ValueError,), label="run_record.read")
        n3, bad3 = typefuzz.run_all(lambda v: upgrade.upgrade_record(v), self.REC, (upgrade.UpgradeError,), label="upgrade_record")
        self.assertEqual(bad2 + bad3, [])
        self.assertGreater(n + n2 + n3, 800)

    def test_report_validator_never_raises(self):
        n, bad = typefuzz.run_all(lambda v: kit_report.validate(v, expected_name="x"), self.REP, (), label="report.validate")
        self.assertEqual(bad, [])
        self.assertGreater(n, 200)

    def test_state_schema_validation_never_raises(self):
        st = rl._new_state("a", "claude-code", "t", "m", "p", "/tmp", "workspace-write", 1, [], None, 0, EST, {}, "/tmp/l")
        n, bad = typefuzz.run_all(lambda v: run_record.validate(v, run_record.load_schema(rl.SCHEMA_PATH)), st, (), label="state")
        self.assertEqual(bad, [])
        self.assertGreater(n, 300)

    def test_trace_upgrader_never_raises(self):
        tr = adapters.get("claude-code").trace(os.path.join(KIT, "tests", "fixtures", "transcripts", "claude-real-format.synthetic.jsonl"))
        n, bad = typefuzz.run_all(lambda v: upgrade.upgrade_trace(v), tr, (upgrade.UpgradeError,), label="upgrade_trace")
        self.assertEqual(bad, [])
        self.assertGreater(n, 300)


class GateHookFuzz(unittest.TestCase):
    def test_gate_results_never_crash_evaluate(self):
        d = tempfile.mkdtemp()
        res = os.path.join(d, "r")
        os.makedirs(res)
        base = gate.write_result(os.path.join(res, "a.json"), "s", "t", "m", 9, 10)
        cfg = {"policy": {"eval_gate": {"min_pass_rate": 0.5, "suite": "s", "results_dir": res}}}

        def fn(v):
            with open(os.path.join(res, "a.json"), "w") as f:
                f.write(json.dumps(v))
            out = gate.evaluate(cfg, "t", "m", d)
            self.assertIsInstance(out, list)
        n, bad = typefuzz.run_all(fn, base, (), label="gate.evaluate")
        self.assertEqual(bad, [])
        self.assertGreater(n, 150)

    def test_gate_config_never_crashes_evaluate(self):
        d = tempfile.mkdtemp()
        gate.write_result(os.path.join(d, "a.json"), "s", "t", "m", 9, 10)
        gcfg = {"min_pass_rate": 0.5, "max_age_days": 3, "suite": "s", "results_dir": d}
        n, bad = typefuzz.run_all(lambda v: gate.evaluate({"policy": {"eval_gate": v}}, "t", "m", d), gcfg, (), label="gate cfg")
        self.assertEqual(bad, [])

    def test_hook_contract_surfaces_never_raise(self):
        ev = {"tool_name": "Bash", "phase": "pre", "tool_input": {"command": "ls"}, "run": "r1"}
        dec = hc.make_decision("allow", "ok", [{"rule": "r", "sha8": "abcd1234"}])
        conf = json.load(open(os.path.join(KIT, "tests", "fixtures", "hooks", "deny-tools.conf.json")))
        tot = 0
        for label, doc, fn in (
                ("validate_event", ev, lambda v: hc.validate_event(v)),
                ("validate_decision", dec, lambda v: hc.validate_decision(v)),
                ("audit_data", ev, lambda v: hc.audit_data("/x/h.py", v, dec)),
                ("audit_data(dec)", dec, lambda v: hc.audit_data("h", ev, v if isinstance(v, dict) and "decision" in v else dec)),
                ("decide_secret_scan", ev, lambda v: None if hc.validate_event(v) else hc.decide_secret_scan(v)),
                ("deny_conf_problem", conf, lambda v: hc.deny_conf_problem(v)),
                ("decide_deny_tools", ev, lambda v: None if hc.validate_event(v) else hc.decide_deny_tools(v, conf)),
                ("decide_deny_tools(conf)", conf, lambda v: hc.decide_deny_tools(ev, v)),
                ("resolve_fail_mode", {"hooks": {"fail_mode": "open"}}, lambda v: hc.resolve_fail_mode(v))):
            n, bad = typefuzz.run_all(fn, doc, (), label=label)
            tot += n
            self.assertEqual(bad, [], label)
        self.assertGreater(tot, 400)


class TraceFuzz(unittest.TestCase):
    """Every adapter's log parser, fed each fixture line with every field type-confused: trace() returns a dict (or None for no log)
    and NEVER raises; trace_for/safe_trace additionally map any residual failure to the typed unreadable result."""
    FIX = os.path.join(KIT, "tests", "fixtures", "transcripts")
    CASES = {"claude-code": "claude-real-format.synthetic.jsonl", "codex": "codex-rollout.synthetic.jsonl", "gemini-cli": "gemini-session.synthetic.jsonl",
             "aider": "aider-analytics.synthetic.jsonl", "generic-jsonl": "generic.synthetic.jsonl", "opencode": "opencode-run-events.synthetic.jsonl"}

    def run_adapter(self, name, fname, direct):
        ad = adapters.get(name, mapping=os.path.join(KIT, "adapters", "generic-mapping.json")) if name == "generic-jsonl" else adapters.get(name)
        src = os.path.join(self.FIX, fname)
        lines = []
        with open(src) as fh:
            for l in fh:
                try:
                    lines.append(json.loads(l))
                except ValueError:
                    continue
        lines = [x for x in lines if isinstance(x, dict)][:8]
        d = tempfile.mkdtemp()
        out = os.path.join(d, "t.jsonl")
        total, bad = 0, []
        for li, doc in enumerate(lines):
            def fn(v, li=li):
                ls = list(lines)
                ls[li] = v
                with open(out, "w") as f:
                    for x in ls:
                        f.write(json.dumps(x) + "\n")
                t = ad.trace(out) if direct else ad.safe_trace(out)
                assert t is None or isinstance(t, dict)
            n, b = typefuzz.run_all(fn, doc, (), label="%s line %d" % (name, li))
            total += n
            bad += b
        return total, bad

    def test_every_adapter_trace_never_raises_on_confused_fields(self):
        report = {}
        for name, fname in self.CASES.items():
            n, bad = self.run_adapter(name, fname, direct=True)
            report[name] = (n, bad[:5])
        fails = {k: v[1] for k, v in report.items() if v[1]}
        self.assertEqual(fails, {})
        self.assertGreater(sum(v[0] for v in report.values()), 2000)

    def test_trace_for_returns_typed_error_never_raises(self):
        n, bad = self.run_adapter("claude-code", self.CASES["claude-code"], direct=False)
        self.assertEqual(bad, [])

    def test_r14_named_vectors(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.jsonl")
        base = {"type": "assistant", "message": {"id": "a", "model": "m", "usage": {"input_tokens": 1, "output_tokens": 1}, "content": []}}
        for mut in ({"model": 7}, {"id": [1]}, {"usage": {"input_tokens": 10 ** 400, "output_tokens": 1}}, {"model": {"a": 1}}):
            doc = json.loads(json.dumps(base))
            doc["message"].update(mut)
            with open(p, "w") as f:
                f.write(json.dumps(doc) + "\n")
            t = adapters.get("claude-code").trace(p)
            self.assertIsInstance(t, dict)
            self.assertIsInstance(adapters.get("claude-code").trace_for(d, "s"), (dict, type(None)))


class CliNumericFuzz(unittest.TestCase):
    """R02: every numeric flag of every bin/ tool refuses NaN/inf/-1/1e999/0x10 (exit 2, no traceback, nothing destroyed)."""
    BAD = ["nan", "NaN", "inf", "-inf", "-1", "1e999", "0x10", "1_0", "", " 5", "+5", "1e", "١٢"]
    FLAGS = [  # (tool, fixed argv, flag, integer?)
        ("kit-run", ["wait", "x"], "--timeout"), ("kit-run", ["cancel", "x"], "--settle-timeout"),
        ("kit-run", ["send", "x", "f"], "--timeout"), ("kit-run", ["recover", "--interval", "1"], "--max-iterations"),
        ("kit-run", ["recover"], "--interval"), ("kit-run", ["gc", "--yes"], "--older-than"), ("kit-run", ["gc", "--yes"], "--keep-last"),
        ("kit-run", ["gc", "--yes"], "--max-bytes"), ("kit-audit", ["tail"], "-n"), ("kit-audit", ["compact", "--yes"], "--keep-days"),
        ("kit-gate", ["record", "--suite", "s", "--out", "{tmp}/o.json", "--total", "1"], "--passed"),
        ("kit-gate", ["record", "--suite", "s", "--out", "{tmp}/o.json", "--passed", "1"], "--total"),
        ("kit-gate", ["record", "--suite", "s", "--out", "{tmp}/o.json", "--passed", "1", "--total", "1"], "--finished"),
        ("kit-config", ["check", "--config", "{tmp}/c.json"], "--cost"), ("kit-config", ["check", "--config", "{tmp}/c.json"], "--pass-rate"),
        ("kit-sim", ["--out", "{tmp}/sim"], "--seed"), ("kit-sim", ["--out", "{tmp}/sim"], "--n"), ("kit-sim", ["--out", "{tmp}/sim"], "--days"),
        ("kit-trace-summary", ["{tmp}/t.jsonl"], "--stall-s"), ("kit-hook-test", ["true", "{tmp}/f.jsonl"], "--timeout"),
    ]

    def test_every_numeric_flag_refuses_nonfinite_negative_overflow_hex(self):
        d = tempfile.mkdtemp()
        json.dump({"schema_version": 2}, open(os.path.join(d, "c.json"), "w"))
        open(os.path.join(d, "t.jsonl"), "w").write("{}\n")
        open(os.path.join(d, "f.jsonl"), "w").write("{}\n")
        state = os.path.join(d, "state")
        os.makedirs(os.path.join(state, "audit"))
        n, bad = 0, []
        for tool, fixed, flag in self.FLAGS:
            for v in self.BAD:
                argv = [os.path.join(BIN, tool)] + [x.replace("{tmp}", d) for x in fixed] + [flag, v]
                if tool in ("kit-run", "kit-audit"):
                    argv.insert(1, "--state-dir"); argv.insert(2, state)
                r = subprocess.run(argv, capture_output=True, text=True, timeout=60, cwd=d)
                n += 1
                if r.returncode != 2 or "Traceback" in r.stderr:
                    bad.append("%s %s %r -> rc %s %s" % (tool, flag, v, r.returncode, r.stderr[-90:].replace("\n", " ")))
        self.assertEqual(bad, [])
        self.assertGreater(n, 200)


if __name__ == "__main__":
    unittest.main()
