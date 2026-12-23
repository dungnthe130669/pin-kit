"""0.23.0: regression tests for the open findings of independent re-review #8 (F03 F04 F09 F11 F13 F14 F17, X01 X02) and the maintainer shadow-run
findings K1 K2 K6. Each test fails on 0.22.0 and passes on 0.23.0 (G01-G04 are enforced by tests/test_guards.py and
tests/test_typefuzz_cover.py). Mock-only, synthetic token shapes. Run with `make adversarial`."""
import json, os, subprocess, sys, tempfile, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402
import adapters  # noqa: F401,E402
from core import audit, records_kpi, run_lifecycle as rl, run_record, safety, upgrade  # noqa: E402
from test_kitp18 import running_run  # noqa: E402
BIN = os.path.join(KIT, "bin")
GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"   # synthetic
M = 1000000


def cli(tool, *args, env=None, cwd=None):
    return subprocess.run([os.path.join(BIN, tool)] + list(args), capture_output=True, text=True, env=env, cwd=cwd, timeout=120)


def jload(p):
    with open(p) as f:
        return json.load(f)


def jdump(p, o):
    with open(p, "w") as f:
        json.dump(o, f)


def mixed_record():
    """Lifecycle record of a run with one named-model turn and one turn that reported usage but no model (F03)."""
    from adapters import neutral
    tr = neutral.build("claude-code", [neutral.turn(0.0, "claude-haiku-5-5", {"input": M, "output": 0}),
                                       neutral.turn(1.0, None, {"input": 5 * M, "output": 0})])
    d = tempfile.mkdtemp()
    running_run(d, "mx")
    cfg = {"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "claude-sonnet-5-5"}}
    with mock.patch.object(type(adapters.get("claude-code")), "trace_for", return_value=tr):
        rl.finalize(d, "mx", cfg, exit_code=0, stdout="")
    return d, tr, os.path.join(d, "records", "mx.json")


class F03F04Unattributed(unittest.TestCase):
    def test_lifecycle_record_marks_unattributed_tokens_and_is_not_priced(self):
        _, _, rp = mixed_record()
        rec = jload(rp)
        self.assertEqual(rec["unattributed_tokens"]["input"], 5 * M)
        self.assertIsNone(rec["cost"]["usd"])
        self.assertFalse(rec["cost"]["price_verified"])

    def test_kit_cost_record_refuses_unattributed_tokens(self):
        _, _, rp = mixed_record()
        r = cli("kit-cost", "--record", rp, "--json")
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        out = json.loads(r.stdout)
        self.assertIsNone(out["usd_low"])
        self.assertIn("name no model", out["reason"])

    def test_record_claiming_a_price_with_unattributed_tokens_is_invalid(self):
        _, _, rp = mixed_record()
        rec = jload(rp)
        rec["cost"] = {"usd": 1.0, "currency": "USD", "price_table": "t", "price_verified": True}
        self.assertTrue([e for e in run_record.validate(rec) if "unattributed" in e])

    def test_f04_usage_turn_without_model_key_is_kept(self):
        from adapters import claude_code_trace
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.jsonl")
        with open(p, "w") as f:
            for i, m in enumerate(({"id": "a", "model": "claude-haiku-5-5"}, {"id": "b"})):
                m.update(usage={"input_tokens": 10, "output_tokens": 1}, content=[])
                f.write(json.dumps({"type": "assistant", "timestamp": "2026-01-01T00:00:0%d.000Z" % i, "message": m}) + "\n")
        t = claude_code_trace.trace(p)
        turns = [e for e in t["events"] if e["kind"] == "turn"]
        self.assertEqual([e["model"] for e in turns], ["claude-haiku-5-5", None])
        self.assertEqual(t["summary"]["n_turns"], 2)
        self.assertEqual(t["summary"]["tokens"]["input"], 20)
        self.assertEqual(rl.unattributed_tokens(t)["input"], 10)
        self.assertEqual(rl.price_by_model({}, t), (None, None))                         # pricing refuses the unattributed turn


class F09OneValidator(unittest.TestCase):
    def rec(self, **kw):
        r = run_record.new_record("a", "x", "/c", "2026-01-01T00:00:00Z", usage_known=True, usage_complete=True,
                                  tokens={"input": 1, "cache_creation": 0, "cache_read": 0, "output": 1})
        r.update(kw)
        return r

    def test_reader_refuses_nonnull_cost_without_price_verified(self):
        r = self.rec(cost={"usd": 0.5, "currency": "USD", "price_table": None, "price_verified": False})
        self.assertTrue(run_record.validate(r))
        with self.assertRaises(ValueError):
            run_record.read(r)

    def test_writer_refuses_the_same_record_via_validate(self):
        r = self.rec(cost={"usd": 0.5, "currency": "USD", "price_table": None, "price_verified": False})
        with self.assertRaises(ValueError):
            run_record.write_record(tempfile.mkdtemp(), r)

    def test_empty_tokens_with_known_usage_and_verified_cost_is_invalid_both_ways(self):
        r = self.rec(tokens={}, cost={"usd": 0.5, "currency": "USD", "price_table": "t", "price_verified": True})
        self.assertTrue([e for e in run_record.validate(r) if "four buckets" in e])
        with self.assertRaises(ValueError):
            run_record.write_record(tempfile.mkdtemp(), r)

    def test_valid_record_still_round_trips(self):
        r = self.rec(cost={"usd": 0.5, "currency": "USD", "price_table": "t", "price_verified": True})
        d = tempfile.mkdtemp()
        run_record.write_record(d, r)
        run_record.read(jload(os.path.join(d, "a.json")))


class F11NoTokenEcho(unittest.TestCase):
    def test_kit_config_check_does_not_echo_a_token_shaped_model(self):
        d = tempfile.mkdtemp()
        cfg = os.path.join(d, "c.json")
        jdump(cfg, {"schema_version": 2, "policy": {"allowed_models": ["m1"]}})
        r = cli("kit-config", "check", "--config", cfg, "--model", GH)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(GH, r.stdout + r.stderr)
        self.assertIn("not in allowed_models", r.stderr)

    def test_check_run_message_is_redacted(self):
        from core import config
        v = config.check_run({"policy": {"allowed_models": ["m"], "allowed_providers": ["p"]}}, {"model": GH, "provider": GH})
        self.assertEqual(len(v), 2)
        self.assertNotIn(GH, " ".join(v))

    def test_kit_trace_redacts_a_token_shaped_model_name(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.jsonl")
        with open(p, "w") as f:
            f.write(json.dumps({"type": "assistant", "timestamp": "2026-01-01T00:00:00.000Z",
                                "message": {"id": "a", "model": GH, "usage": {"input_tokens": 1, "output_tokens": 1}, "content": []}}) + "\n")
        r = cli("kit-trace", p)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(GH, r.stdout)
        out = os.path.join(d, "o.json")
        cli("kit-trace", p, "--out", out)
        with open(out) as f:
            self.assertNotIn(GH, f.read())
        od = os.path.join(d, "outdir")
        cli("kit-trace", "--dir", d, "--out", od)
        for fn in os.listdir(od):
            with open(os.path.join(od, fn)) as f:
                self.assertNotIn(GH, f.read())


class F13AuditTypeTotal(unittest.TestCase):
    def fresh(self):
        d = tempfile.mkdtemp()
        for i in range(3):
            audit.append(d, "start", "r%d" % i, {})
        return d, audit.audit_dir(d)

    def ops(self, d):
        audit.verify(d, strict=True)
        audit.read(d)
        for f in (lambda: audit.append(d, "start", "z", {}), lambda: audit.rotate(d), lambda: audit.compact(d, 1, now=10 ** 10)):
            try:
                f()
            except audit.AuditTamperError:
                pass
        audit.safe_append(d, "start", "z", {})                                          # must not raise

    def test_malformed_head_objects(self):
        for blob in ("[]", '"x"', "null", '{"seq": "3", "hash": 5}', '{"seq": [1], "hash": "a"}', '{"seq": 1.5, "hash": "a"}', '{"seq": true, "hash": "a"}'):
            d, ad = self.fresh()
            with open(os.path.join(ad, "HEAD"), "w") as f:
                f.write(blob)
            res = audit.verify(d, strict=True)
            self.assertFalse(res["ok"], blob)
            self.ops(d)

    def test_malformed_checkpoint(self):
        for blob in ("[]", '{"seq": "1", "hash": "a"}', '{"seq": 1, "hash": 7}', '{"seq": 1, "hash": "a", "pruned_lines": "x"}', "null"):
            d, ad = self.fresh()
            with open(os.path.join(ad, "audit.checkpoint.json"), "w") as f:
                f.write(blob)
            audit.verify(d, strict=True)
            self.ops(d)

    def test_malformed_entry_lines(self):
        for line in ('{"seq": "2", "prev": "x"}', '{"seq": 2, "prev": 7}', '[1,2]', '"x"', '{"seq": [2], "prev": "x"}', "[" * 20000):
            d, ad = self.fresh()
            p = os.path.join(ad, "audit.jsonl")
            with open(p) as f:
                lines = f.read().splitlines()
            lines[-1] = line
            with open(p, "w") as f:
                f.write("\n".join(lines) + "\n")
            self.assertFalse(audit.verify(d)["ok"])
            self.ops(d)

    def test_safe_append_swallows_only_tamper_and_oserror(self):
        d, ad = self.fresh()
        with open(os.path.join(ad, "HEAD"), "w") as f:
            f.write("[]")
        self.assertIsNone(audit.safe_append(d, "start", "z", {}))                       # was AttributeError out of safe_append


class F14UnterminatedTail(unittest.TestCase):
    def test_append_after_missing_final_newline_is_tamper_not_concatenation(self):
        d = tempfile.mkdtemp()
        for i in range(3):
            audit.append(d, "start", "r%d" % i, {})
        p = os.path.join(audit.audit_dir(d), "audit.jsonl")
        with open(p, "rb") as f:
            data = f.read()
        with open(p, "wb") as f:
            f.write(data.rstrip(b"\n"))
        self.assertFalse(audit.verify(d)["ok"])
        with self.assertRaises(audit.AuditTamperError):
            audit.append(d, "start", "z", {})
        with open(p, "rb") as f:
            self.assertEqual(f.read(), data.rstrip(b"\n"), "nothing may be appended onto the unterminated line")
        self.assertTrue(os.path.exists(os.path.join(audit.audit_dir(d), "TAMPER")))
        self.assertIsNone(audit.safe_append(d, "start", "z", {}))
        with self.assertRaises(audit.AuditTamperError):
            audit.rotate(d)

    def test_normal_append_chain_unaffected(self):
        d = tempfile.mkdtemp()
        for i in range(5):
            audit.append(d, "start", "r%d" % i, {})
        self.assertTrue(audit.verify(d, strict=True)["ok"])


class F17DirectoryFsync(unittest.TestCase):
    def test_write_atomic_fsyncs_every_directory_it_created_and_the_existing_ancestor(self):
        base = tempfile.mkdtemp()
        synced = []
        real = safety._fsync_dir
        with mock.patch.object(safety, "_fsync_dir", side_effect=lambda d: (synced.append(os.path.abspath(d)), real(d))[1]):
            safety.write_atomic(os.path.join(base, "a", "b", "c", "f.json"), b"{}")
        for p in (os.path.join(base, "a"), os.path.join(base, "a", "b"), os.path.join(base, "a", "b", "c"), base):
            self.assertIn(p, synced)

    def test_existing_directory_costs_no_extra_ancestor_sync(self):
        base = tempfile.mkdtemp()
        synced = []
        real = safety._fsync_dir
        with mock.patch.object(safety, "_fsync_dir", side_effect=lambda d: (synced.append(os.path.abspath(d)), real(d))[1]):
            safety.write_atomic(os.path.join(base, "f.json"), b"{}")
        self.assertEqual(synced, [base])

    def test_audit_first_append_syncs_its_new_directory(self):
        root = tempfile.mkdtemp()
        synced = []
        real = safety._fsync_dir
        with mock.patch.object(safety, "_fsync_dir", side_effect=lambda d: (synced.append(os.path.abspath(d)), real(d))[1]):
            audit.append(os.path.join(root, "new", "state"), "start", "r", {})
        self.assertIn(os.path.join(root, "new", "state", "audit"), synced)
        self.assertIn(os.path.join(root, "new"), synced)


class X01X02Excluded(unittest.TestCase):
    def test_x01_conformance_explicit_generic_jsonl_builds_from_mapping(self):
        r = cli("kit-conformance", "--adapter", "generic-jsonl", "--generic-mapping", os.path.join(KIT, "adapters", "generic-mapping.json"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("CONFORMANCE OK (1 adapters", r.stdout)

    def test_x01_unknown_adapter_is_a_usage_error(self):
        r = cli("kit-conformance", "--adapter", "nope")
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)

    def test_x02_calibrate_refuses_empty_input(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "runs"))
        r = cli("kit-calibrate", "--records", os.path.join(d, "runs"), "--out", os.path.join(d, "p.json"))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(d, "p.json")))

    def test_x02_sim_refuses_profile_with_empty_mix(self):
        d = tempfile.mkdtemp()
        prof = os.path.join(d, "p.json")
        jdump(prof, {"schema_version": 1, "n_records": 0, "tier_mix": {}, "outcome_mix": {}, "duration": None, "tokens": {}, "mismatch": {}})
        r = cli("kit-sim", "--out", os.path.join(d, "o"), "--calibration", prof)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)


class K1HelpCreatesNothing(unittest.TestCase):
    def test_start_help_does_not_create_state_or_audit(self):
        home = tempfile.mkdtemp()
        env = dict(os.environ, HOME=home)
        env.pop("KIT_RUN_STATE", None)
        r = cli("kit-run", "start", "--help", env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kit-run", r.stdout)
        self.assertEqual(os.listdir(home), [], "help must not create ~/.pin-kit")

    def test_every_subcommand_help_is_side_effect_free(self):
        for sub in ("start", "send", "cancel", "recover", "gc", "status", "list", "wait"):
            home = tempfile.mkdtemp()
            r = cli("kit-run", sub, "--help", env=dict(os.environ, HOME=home))
            self.assertEqual((r.returncode, os.listdir(home)), (0, []), sub)

    def test_usage_error_creates_nothing(self):
        home = tempfile.mkdtemp()
        st = os.path.join(home, "st")
        r = cli("kit-run", "--state-dir", st, "start", "x", env=dict(os.environ, HOME=home))     # missing --adapter/--cwd/--task-file
        self.assertEqual(r.returncode, 2)
        self.assertFalse(os.path.exists(st))


def lane_state_cfg(model_key=None, model="model-haiku-x", with_reasons=False):
    d = tempfile.mkdtemp()
    sd = os.path.join(d, "state")
    os.makedirs(os.path.join(sd, "reports"))
    for name, extra in (("a", {"tier": "haiku"}), ("b", {})):
        doc = {"session_id": "s-" + name, "cwd": "/w"}
        doc.update(extra)
        if model_key and name == "a":
            doc[model_key] = model
        jdump(os.path.join(sd, name + ".json"), doc)
    with open(os.path.join(sd, "reports", "a.md"), "w") as f:
        f.write("all fine\nDONE\n")
    cfg = os.path.join(d, "cfg.json")
    jdump(cfg, {"state_dir": sd, "md_last_line": {"done": r"\bDONE\b"}})
    return d, cfg


class K2ImportModelRequested(unittest.TestCase):
    def run_import(self, cfg, d, *extra):
        out = os.path.join(d, "out")
        return cli("kit-import", "--format", "lane-state", "--config", cfg, "--out", out, *extra), os.path.join(out, "runs")

    def test_md_marker_lane_is_imported_not_silently_skipped(self):
        d, cfg = lane_state_cfg()
        r, runs = self.run_import(cfg, d)
        rec = jload(os.path.join(runs, "a.json"))
        self.assertEqual((rec["outcome"], rec["outcome_source"]), ("done", "md_marker"))
        self.assertIn("wrote 2 records", r.stdout)

    def test_model_requested_populated_from_state_file(self):
        for key in ("model", "model_requested"):
            d, cfg = lane_state_cfg(model_key=key)
            r, runs = self.run_import(cfg, d)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(jload(os.path.join(runs, "a.json"))["model_requested"], "model-haiku-x")
            self.assertIsNone(jload(os.path.join(runs, "b.json"))["model_requested"], "absent in the source = null, never guessed")

    def test_tier_mismatch_becomes_checkable_in_kpi(self):
        d, cfg = lane_state_cfg(model_key="model")
        r, runs = self.run_import(cfg, d)
        rec = jload(os.path.join(runs, "a.json"))
        rec["models_seen"] = ["model-other"]
        jdump(os.path.join(runs, "a.json"), rec)
        k = cli("kit-kpi", "--records", runs, "--json")
        mm = json.loads(k.stdout)["model_mismatch"]
        self.assertEqual((mm["checked"], mm["mismatch"]), (1, 1))

    def test_non_string_model_is_ignored(self):
        d, cfg = lane_state_cfg(model_key="model", model=["x"])
        r, runs = self.run_import(cfg, d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIsNone(jload(os.path.join(runs, "a.json"))["model_requested"])


class K6OutcomeReason(unittest.TestCase):
    def rec(self, **kw):
        r = run_record.new_record("a", "x", "/c", "2026-01-01T00:00:00Z", outcome="unknown")
        r.update(kw)
        return r

    def test_schema_version_is_4_and_default_is_null(self):
        self.assertEqual(run_record.SCHEMA_VERSION, 5)     # 0.24.0 moved it to 5; the v4 -> v5 step is tested in test_kitp24
        self.assertEqual(run_record.load_schema()["properties"]["schema_version"]["enum"], [5])
        r = run_record.new_record("a", "x", "/c", "2026-01-01T00:00:00Z")
        self.assertIsNone(r["outcome_reason"])
        self.assertEqual(run_record.validate(r), [])

    def test_schema_enum_is_the_documented_code_set(self):
        enum = run_record.load_schema()["properties"]["outcome_reason"]["enum"]
        self.assertEqual([c for c in enum if c is not None], list(run_record.OUTCOME_REASONS))
        for code in ("no-report-file", "timeout", "killed-or-crashed", "still-running", "md-marker-missing"):
            self.assertIn(code, run_record.OUTCOME_REASONS)
        with open(os.path.join(KIT, "docs", "OUTCOME-REASONS.md")) as f:
            doc = f.read()
        for code in run_record.OUTCOME_REASONS:
            self.assertIn("`%s`" % code, doc)

    def test_validator(self):
        self.assertEqual(run_record.validate(self.rec(outcome_reason="timeout")), [])
        self.assertTrue(run_record.validate(self.rec(outcome_reason="made-up")))
        self.assertTrue(run_record.validate(self.rec(outcome="failed", outcome_reason="timeout")))
        self.assertTrue(run_record.validate(self.rec(outcome_reason=7)))

    def test_upgrader_v3_to_v4_adds_nulls_and_keeps_meaning(self):
        v3 = {k: v for k, v in self.rec().items() if k not in ("outcome_reason", "unattributed_tokens")}
        v3["schema_version"] = 3
        out, notes = upgrade.upgrade_record(v3)
        self.assertEqual((out["schema_version"], out["outcome_reason"], out["unattributed_tokens"]), (5, None, None))
        self.assertEqual(run_record.read(v3)[0]["outcome"], "unknown")
        for k in v3:
            if k != "schema_version":
                self.assertEqual(out[k], v3[k])
        for old in (1, 2):
            o, _ = upgrade.upgrade_record(dict(v3, schema_version=old, usage_known=False))
            self.assertEqual(o["schema_version"], 5)
        with self.assertRaises(upgrade.UpgradeError):
            upgrade.upgrade_record(dict(v3, schema_version=6))

    def test_kpi_groups_unknown_by_reason(self):
        recs = [self.rec(name="u1", outcome_reason="timeout"), self.rec(name="u2", outcome_reason="timeout"), self.rec(name="u3", outcome_reason="no-report-file"),
                self.rec(name="u4"), self.rec(name="d", outcome="done")]
        R = records_kpi.compute(recs)
        self.assertEqual(R["unknown_reasons"], {"no-report-file": 1, "timeout": 2, "unspecified": 1})
        self.assertIn("timeout", records_kpi.render(R))

    def test_kit_kpi_records_cli_shows_reasons(self):
        d = tempfile.mkdtemp()
        run_record.write_record(d, self.rec(name="u1", outcome_reason="timeout"))
        k = cli("kit-kpi", "--records", d, "--json")
        self.assertEqual(json.loads(k.stdout)["unknown_reasons"], {"timeout": 1})
        self.assertIn("timeout", cli("kit-kpi", "--records", d).stdout)

    def test_import_reasons_sidecar(self):
        d, cfg = lane_state_cfg()
        side = os.path.join(d, "reasons.json")
        jdump(side, {"b": "no-report-file", "a": "timeout"})                      # a is done: its reason is ignored and counted
        out = os.path.join(d, "out")
        r = cli("kit-import", "--format", "lane-state", "--config", cfg, "--out", out, "--reasons", side)
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = os.path.join(out, "runs")
        self.assertEqual(jload(os.path.join(runs, "b.json"))["outcome_reason"], "no-report-file")
        self.assertIsNone(jload(os.path.join(runs, "a.json"))["outcome_reason"])
        self.assertIn("ignored", r.stdout)

    def test_import_reasons_rejects_codes_outside_the_closed_set(self):
        d, cfg = lane_state_cfg()
        side = os.path.join(d, "reasons.json")
        jdump(side, {"b": "my-custom-code"})
        out = os.path.join(d, "out")
        r = cli("kit-import", "--format", "lane-state", "--config", cfg, "--out", out, "--reasons", side)
        self.assertEqual(r.returncode, 2)
        self.assertFalse(os.path.exists(out), "nothing is written when the sidecar is refused")
        for bad in ("[]", "{", '{"b": 1}'):
            with open(side, "w") as f:
                f.write(bad)
            self.assertEqual(cli("kit-import", "--format", "lane-state", "--config", cfg, "--out", out, "--reasons", side).returncode, 2)

    def test_reference_doc_is_vendor_neutral(self):
        # the generic deny-list (plus a deployment's private extra list, when one is configured) finds nothing
        sys.path.insert(0, os.path.join(KIT, "scripts"))
        import hygiene
        self.assertEqual(hygiene.scan(KIT, ["docs/OUTCOME-REASONS.md"]), [])


if __name__ == "__main__":
    unittest.main()
