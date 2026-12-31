"""Fuzz COMPLETENESS (review #8 G02-G04, 0.23.0): the type-confusion surface is generated from the code's own declarations, and each suite
fails when a declared key / schema property / CLI flag has no mutation or classification case, so it cannot silently escape.
 G02  every nested config table (key tuples in core/config.py) + consumers (render_command, launch_argv, catalog, upgrade_config) + dynamic map keys
 G03  every property of the record / state / report / trace JSON schemas (recursively) is present in the fuzzed document; audit lines, HEAD,
      checkpoints, claim files, legacy upgrade bodies
 G04  every flag of core/argv.SPECS is classified; numeric flags are generated from the specs x a value corpus and must be REFUSED (exit 2) -
      each cell is paired with a control run that proves the fixed argv is otherwise valid (so exit 2 is the value's doing)
Mock/local only."""
import concurrent.futures, copy, json, os, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import adapters  # noqa: F401,E402
import typefuzz  # noqa: E402
import test_typefuzz as TF  # noqa: E402
from core import argv as kit_argv, audit, config, report as kit_report, run_lifecycle as rl, run_record, safety, upgrade  # noqa: E402

BIN = os.path.join(KIT, "bin")
FULL = TF.FULL_CONFIG


# ------------------------------------------------------------------------------------------------------------- G02
class ConfigSurface(unittest.TestCase):
    def test_every_nested_table_matches_the_code_key_tables(self):
        self.assertEqual(set(FULL["hooks"]), set(config.HOOKS_KEYS))
        self.assertEqual(set(FULL["agents"]["headless"]), set(config.HEADLESS_KEYS))
        self.assertEqual(set(FULL["agents"]["estimate_tokens"]), set(config._TOKENS))
        self.assertEqual(set(FULL["retention"]), set(config.RETENTION_KEYS))
        self.assertEqual(set(FULL["audit"]), set(config.AUDIT_KEYS))
        self.assertEqual(set(FULL["secrets"]), set(config.SECRETS_KEYS))
        self.assertEqual(set(FULL["secrets"]["rules"][0]), set(config.SECRET_RULE_KEYS))
        self.assertEqual(set(config.RETENTION_MIN), {("retention", "days"), ("retention", "max_bytes"), ("audit", "keep_days")})

    def test_every_key_table_entry_has_a_mutation_path(self):
        have = {p for p in typefuzz.paths(FULL)}
        want = {(t,) for t in config.KNOWN_TOP}
        want |= {("agents", k) for k in config.AGENTS_KEYS} | {("policy", k) for k in config.POLICY_RULES}
        want |= {("policy", "eval_gate", k) for k in config.EVAL_GATE_RULES}
        for sect, keys in (("hooks", config.HOOKS_KEYS), ("retention", config.RETENTION_KEYS), ("audit", config.AUDIT_KEYS), ("secrets", config.SECRETS_KEYS)):
            want |= {(sect, k) for k in keys}
        want |= {("agents", "headless", k) for k in config.HEADLESS_KEYS} | {("agents", "estimate_tokens", k) for k in config._TOKENS}
        want |= {("secrets", "rules", 0, k) for k in config.SECRET_RULE_KEYS}
        self.assertEqual(want - have, set())

    def test_dynamic_map_keys_are_mutated(self):
        """models / adapter_models / adapter_providers / agents.command / agents.vars take arbitrary keys: fuzz the KEYS, not only the values."""
        keys = ["", " ", "*", "..", "a/b", "ghp_" + "a" * 36, "x" * 5000, "{task}", "{", "__proto__", "é", "\n", "0"]
        for table in (("models",), ("adapter_models",), ("adapter_providers",), ("agents", "command"), ("agents", "vars")):
            base = copy.deepcopy(FULL)
            cur = base
            for k in table:
                cur = cur[k]
            sample = next(iter(cur.values()))
            for key in keys:
                doc = copy.deepcopy(base)
                tgt = doc
                for k in table:
                    tgt = tgt[k]
                tgt[key] = copy.deepcopy(sample)
                try:
                    config.validate_resolved(doc)
                    TF.ConfigFuzz("consumers").consumers(doc)
                    config.resolve([("org", FULL), ("p", doc)])
                except (config.ConfigError, ValueError):
                    pass

    def test_render_command_and_launch_argv_are_total(self):
        d = tempfile.mkdtemp()
        paths = rl.Paths(d, "r1")
        st = rl._new_state("r1", "claude-code", "t", "m", "p", d, "workspace-write", 1, [], None, 0, TF.EST, {}, d)
        ad = adapters.get("claude-code")

        def fn(cfg):
            config.validate_resolved(cfg)
            for resume in (False, True):
                rl.launch_argv(cfg, ad, st, "do it", resume, paths)
        # `{...}` templates with unknown/broken fields are the documented hazard: str.format may raise KeyError/IndexError/ValueError/AttributeError
        n, bad = typefuzz.run_all(fn, FULL, (config.ConfigError, rl.LifecycleError), label="launch_argv")
        self.assertGreater(n, 400)
        self.assertEqual(bad, [])

    def test_render_command_templates(self):
        for tmpl in (["{nope}"], ["{task.__class__}"], ["{"], ["}"], ["{0}"], ["{task!z}"], ["{task:>x}"], ["--resume", "{resume}"], [""]):
            try:
                rl.render_command(tmpl, {"task": "t", "resume": ""})
            except rl.LifecycleError:
                pass
        with self.assertRaises(rl.LifecycleError):
            rl.render_command(["{nope}"], {"task": "t"})

    def test_catalog_and_mapping_consumers_are_total(self):
        d = tempfile.mkdtemp()
        cat = os.path.join(d, "catalog.json")
        base = json.load(open(os.path.join(KIT, "providers", "catalog.json")))

        def fn(doc):
            with open(cat, "w") as f:
                json.dump(doc, f)
            rl.estimate_cost({"agents": {"catalog": cat}}, "claude-haiku-5-5", None, {"input": 1, "cache_creation": 0, "cache_read": 0, "output": 1})
        small = {"schema_version": base.get("schema_version"), "providers": {k: v for k, v in list(base["providers"].items())[:1]}}
        n, bad = typefuzz.run_all(fn, small, (ValueError, rl.LifecycleError), label="catalog")
        self.assertEqual([b for b in bad if "RecursionError" in b], [])
        self.assertEqual(bad, [], "catalog consumers must raise a typed error")

    def test_upgrade_config_is_total(self):
        v1 = {"tier": "t", "models": {"t": "m"}, "adapter_models": {"claude-code": {"t": "m"}}}
        n, bad = typefuzz.run_all(lambda v: upgrade.upgrade_config(v), v1, (upgrade.UpgradeError,), label="upgrade_config")
        self.assertEqual(bad, [])
        self.assertGreater(n, 100)


# ------------------------------------------------------------------------------------------------------------- G03
def schema_paths(schema, prefix=()):
    """All property paths of a JSON schema (objects recursively; arrays via `items`, marked with index 0)."""
    out = []
    for k, sub in (schema.get("properties") or {}).items():
        out.append(prefix + (k,))
        out += schema_paths(sub, prefix + (k,))
    if isinstance(schema.get("items"), dict):
        out += schema_paths(schema["items"], prefix + (0,))
    return out


def _has(doc, path):
    cur = doc
    for k in path:
        try:
            cur = cur[k]
        except (KeyError, IndexError, TypeError):
            return False
    return True


def full_record():
    rec = json.load(open(os.path.join(KIT, "schemas", "run-record.example.json")))
    rec.update(generation="g1", synthetic=False, scenario="s", outcome="unknown", outcome_reason="timeout", model_requested="model-x",
               models_seen=["model-x"], usage_by_model={"model-x": {"input": 1200, "cache_creation": 0, "cache_read": 30000, "output": 450}},
               turns_by_model={"model-x": [{"input": 1200, "cache_creation": 0, "cache_read": 30000, "output": 450}]},
               unattributed_tokens={"input": 0, "cache_creation": 0, "cache_read": 0, "output": 0},
               trace={"path": "trace.json", "bytes": 3, "tool_calls": 1},
               queued_at="2026-01-01T09:58:00Z", wait_kind="human_gate", wait_seconds=60)
    return rec


def full_state():
    st = rl._new_state("a", "claude-code", "t", "m", "p", "/tmp", "workspace-write", 1, ["b"], "par", 0, TF.EST, {"k": "v"}, "/tmp/l")
    st.update(started_epoch=1.0, started_at="x", ended_epoch=2.0, ended_at="y", exit_code=0, adapter_outcome="done", session_id="s",
              supervisor={"pid": 1, "ticks": 2}, agent={"pid": 3, "ticks": 4}, launch={"token": "a" * 32, "epoch": 1.0}, round_started_epoch=1.0,
              cost={"usd_low": 0}, tokens={"input": 1, "cache_creation": 0, "cache_read": 0, "output": 1}, usage_known=True, report={"path": None}, needs_human=["x"], model_mismatch=["m"], models_seen=["m"],
              violations=[{"run": "a", "stage": "s", "code": "c", "reason": "r"}], outcome="done")
    return st


class SchemaCompleteness(unittest.TestCase):
    """A schema property with no mutation case fails here: the fuzzed document must contain EVERY property of its schema, recursively."""

    def check(self, schema_file, doc):
        with open(os.path.join(KIT, "schemas", schema_file)) as f:
            sch = json.load(f)
        missing = [p for p in schema_paths(sch) if not _has(doc, p)]
        self.assertEqual(missing, [], "schema properties without a fuzz case in %s" % schema_file)

    def test_record_schema(self):
        self.check("run-record.schema.json", full_record())

    def test_state_schema(self):
        self.check("run-state.schema.json", full_state())

    def test_report_schema(self):
        self.check("report.schema.json", json.load(open(os.path.join(KIT, "tests", "fixtures", "reports", "good.json"))))

    def test_record_extras_beyond_the_schema_are_validated_by_code_not_ignored(self):
        """Every record field the lifecycle writes is a schema property (so the completeness check above covers it)."""
        rec = run_record.new_record("a", "x", "/c", "2026-01-01T00:00:00Z")
        props = set(json.load(open(os.path.join(KIT, "schemas", "run-record.schema.json")))["properties"])
        self.assertEqual(set(rec) - props, set())

    def test_full_documents_are_valid_baselines(self):
        self.assertEqual(run_record.validate(full_record()), [])
        self.assertEqual(run_record.validate(full_state(), run_record.load_schema(rl.SCHEMA_PATH)), [])

    def test_record_every_field_every_confusion_never_raises(self):
        n, bad = typefuzz.run_all(lambda v: run_record.validate(v), full_record(), (), label="validate")
        n2, bad2 = typefuzz.run_all(lambda v: run_record.read(v), full_record(), (ValueError,), label="read")
        n3, bad3 = typefuzz.run_all(lambda v: run_record.write_record(tempfile.mkdtemp(), v), full_record(), (ValueError,), label="write_record")
        self.assertEqual(bad + bad2 + bad3, [])
        self.assertGreater(n + n2 + n3, 1500)

    def test_state_every_field_every_confusion_never_raises(self):
        sch = run_record.load_schema(rl.SCHEMA_PATH)
        n, bad = typefuzz.run_all(lambda v: run_record.validate(v, sch), full_state(), (), label="state")
        self.assertEqual(bad, [])
        self.assertGreater(n, 700)

    def test_empty_collections_and_wrong_collection_types(self):
        for k in ("models_seen", "usage_by_model", "turns_by_model", "tokens", "trace", "verified", "cost"):
            for v in ([], {}, [[]], [{}], {"": {}}, None):
                rec = full_record()
                rec[k] = v
                run_record.validate(rec)
                try:
                    run_record.read(rec)
                except ValueError:
                    pass


class UpgradeBodies(unittest.TestCase):
    V1 = {"schema_version": 1, "name": "a", "adapter": "x", "cwd": "/c", "started_at": "2026-01-01T00:00:00Z", "outcome": "done", "outcome_source": "none",
          "tokens": {"input": 1, "cache_creation": 0, "cache_read": 0, "output": 1}, "cost": {"usd": 0.5, "currency": "USD", "price_verified": True}}

    def test_record_upgrade_bodies_for_every_legacy_version(self):
        v2 = dict(self.V1, schema_version=2, usage_known=True)
        v3 = dict(v2, schema_version=3, usage_complete=True)
        for label, doc in (("v1", self.V1), ("v2", v2), ("v3", v3)):
            n, bad = typefuzz.run_all(lambda v: upgrade.upgrade_record(v), doc, (upgrade.UpgradeError,), label="upgrade_record " + label)
            self.assertEqual(bad, [])
            n, bad = typefuzz.run_all(lambda v: run_record.read(v), doc, (ValueError,), label="read " + label)
            self.assertEqual(bad, [])

    def test_trace_upgrade_bodies(self):
        ev = [{"i": 0, "kind": "turn", "t": 1.0, "model": "m", "usage": {"input": 1, "cache_creation": 0, "cache_read": 0, "output": 1}}]
        for ver in (1, 2):
            doc = {"schema_version": ver, "source": "x", "events": ev, "summary": {"tokens": {"input": 1, "cache_creation": 0, "cache_read": 0, "output": 1}, "models": ["m"]}}
            n, bad = typefuzz.run_all(lambda v: upgrade.upgrade_trace(v), doc, (upgrade.UpgradeError,), label="upgrade_trace v%d" % ver)
            self.assertEqual(bad, [])


class AuditFuzz(unittest.TestCase):
    """Audit files are untrusted input to verify/append/rotate/compact/read: any shape -> a structured verify error / AuditTamperError, never
    AttributeError/TypeError/KeyError, and safe_append never lets anything but its documented None escape (F13)."""

    def fresh(self, n=3):
        d = tempfile.mkdtemp()
        for i in range(n):
            audit.append(d, "start", "r%d" % i, {"adapter": "a"})
        return d

    def ops(self, d):
        audit.verify(d)
        audit.verify(d, strict=True)
        audit.read(d)
        audit.read(d, 2)
        audit.read_head(audit.audit_dir(d))
        audit.read_checkpoint(audit.audit_dir(d))
        for f in (lambda: audit.append(d, "start", "z", {}), lambda: audit.rotate(d), lambda: audit.compact(d, 1, now=10 ** 10)):
            try:
                f()
            except audit.AuditTamperError:
                pass
        audit.safe_append(d, "start", "z", {})

    def test_every_audit_line_field_confused(self):
        base = json.load(open(os.path.join(KIT, "tests", "fixtures", "audit_line.json"))) if os.path.exists(os.path.join(KIT, "tests", "fixtures", "audit_line.json")) else None
        d0 = self.fresh()
        line = json.loads(open(os.path.join(audit.audit_dir(d0), "audit.jsonl")).read().splitlines()[1])
        tot, bad = 0, []
        for desc, v in typefuzz.variants(line):
            d = self.fresh()
            p = os.path.join(audit.audit_dir(d), "audit.jsonl")
            lines = open(p).read().splitlines()
            lines[1] = json.dumps(v)
            open(p, "w").write("\n".join(lines) + "\n")
            tot += 1
            try:
                self.ops(d)
            except BaseException as ex:  # noqa: BLE001
                bad.append("%s: %s: %s" % (desc, type(ex).__name__, str(ex)[:60]))
        self.assertGreater(tot, 150)
        self.assertEqual(bad[:5], [])

    def test_head_and_checkpoint_confused(self):
        d0 = self.fresh()
        head = json.load(open(os.path.join(audit.audit_dir(d0), "HEAD")))
        cp = {"seq": 1, "hash": "0" * 64, "pruned_lines": 1, "pruned_segments": 1, "ts": "2026-01-01T00:00:00Z", "prev_checkpoint": "0" * 64}
        bad = []
        for name, doc in (("HEAD", head), ("audit.checkpoint.json", cp)):
            for desc, v in typefuzz.variants(doc):
                d = self.fresh()
                with open(os.path.join(audit.audit_dir(d), name), "w") as f:
                    f.write(json.dumps(v))
                try:
                    self.ops(d)
                except BaseException as ex:  # noqa: BLE001
                    bad.append("%s %s: %s: %s" % (name, desc, type(ex).__name__, str(ex)[:60]))
        self.assertEqual(bad[:5], [])

    def test_raw_garbage_files(self):
        for name in ("HEAD", "audit.checkpoint.json", "audit.jsonl"):
            for blob in (b"", b"\x00\xff\xfe", b"[" * 100000, b"null", b"[]", b'"x"', b"{" * 5000, b'{"seq": "1", "prev": 5}\n'):
                d = self.fresh()
                with open(os.path.join(audit.audit_dir(d), name), "wb") as f:
                    f.write(blob)
                try:
                    self.ops(d)
                except BaseException as ex:  # noqa: BLE001
                    self.fail("%s <- %r...: %s: %s" % (name, blob[:12], type(ex).__name__, str(ex)[:80]))

    def test_claim_files_with_garbage_ownership(self):
        d = tempfile.mkdtemp()
        self.assertTrue(rl.claim_session(d, "a", "claude-code", "sess", "g1"))
        cdir = os.path.join(d, "claims", "claude-code")
        (claim,) = os.listdir(cdir)
        for blob in (b"\xff\xfe\x00", b"", b"a@g1\n", b"x" * 100000):
            with open(os.path.join(cdir, claim), "wb") as f:
                f.write(blob)
            self.assertIn(rl.claim_session(d, "a", "claude-code", "sess", "g1"), (True, False))
        self.assertFalse(rl.claim_session(d, "b", "claude-code", "sess", "g1"))


# ------------------------------------------------------------------------------------------------------------- G04
NUMERIC = {  # (tool, flag) generated cells: each needs a VALID control argv; value corpus applies to every one
    ("kit-run", "--timeout"): ["wait", "x"], ("kit-run", "--settle-timeout"): ["cancel", "x"], ("kit-run", "--interval"): ["recover", "--max-iterations", "1"],
    ("kit-run", "--max-iterations"): ["recover", "--interval", "1"], ("kit-run", "--older-than"): ["gc", "--dry-run"],
    ("kit-run", "--keep-last"): ["gc", "--dry-run"], ("kit-run", "--max-bytes"): ["gc", "--dry-run"],
    ("kit-audit", "-n"): ["tail"], ("kit-audit", "--keep-days"): ["compact", "--dry-run"],
    ("kit-gate", "--passed"): ["record", "--suite", "s", "--out", "{tmp}/o.json", "--total", "1"],
    ("kit-gate", "--total"): ["record", "--suite", "s", "--out", "{tmp}/o.json", "--passed", "1"],
    ("kit-gate", "--finished"): ["record", "--suite", "s", "--out", "{tmp}/o.json", "--passed", "1", "--total", "1"],
    ("kit-config", "--cost"): ["check", "--config", "{tmp}/c.json"], ("kit-config", "--pass-rate"): ["check", "--config", "{tmp}/c.json"],
    ("kit-shadow", "--max-files"): ["replay", "--transcripts", "{tmp}/shin", "--out", "{tmp}/shout/o.json"],
    ("kit-shadow", "--max-calls"): ["replay", "--transcripts", "{tmp}/shin", "--out", "{tmp}/shout/o.json"],
    ("kit-shadow", "--max-seconds"): ["replay", "--transcripts", "{tmp}/shin", "--out", "{tmp}/shout/o.json"],
    ("kit-shadow", "--progress-every"): ["replay", "--transcripts", "{tmp}/shin", "--out", "{tmp}/shout/o.json"],
    ("kit-sim", "--seed"): ["--out", "{tmp}/sim"], ("kit-sim", "--n"): ["--out", "{tmp}/sim"], ("kit-sim", "--days"): ["--out", "{tmp}/sim"],
    ("kit-trace-summary", "--stall-s"): ["{tmp}/t.jsonl"], ("kit-hook-test", "--timeout"): ["true", "{tmp}/f.jsonl"],
}
# kit-gated-run: `--cli` names a path that does not exist, so a valid control ends in `REFUSE [cli_missing]` (exit 3) before any
# process starts: no real CLI and no model call. The tool is started through its `-I` shebang (BIN/tool), so it runs isolated
# and reaches argument parsing (a `not_isolated` exit 3 would make the control pass vacuously: test_gated_run_cells_reach_parsing).
_GATED = ["--workdir", "{tmp}", "--model", "m", "--hook", "true", "--prompt", "p", "--cli", "{tmp}/no-such-cli"]
NUMERIC.update({("kit-gated-run", "--timeout"): _GATED, ("kit-gated-run", "--hook-timeout"): _GATED,
                ("kit-gated-run", "--max-turns"): _GATED})
# every OTHER valued flag of core.argv.SPECS must be classified here (new flag => this table fails until someone decides what it is)
OTHER_KIND = {
    "path": "--state-dir --config --org --team --project --cwd --task-file --log-dir --checkpoint-dir --out --records --traces --prices --cases --root --workdir-root --workdir "
            "--brief --transcript-dir --state-file --report-path --mapping --dir --importers-dir --sources --state --generic-mapping --reasons --catalog --trace "
            "--record --calibration --scenario --template --upgrade --transcripts --extra-read-root --request --cli --prompt-file --plugin-dir",
    "enum": "--tier --sandbox --adapter --provider --model --profile --case --mode --exit-style --fail-mode --report --solver --only --suite --format --name --session-id "
            "--after --var --on --only --profiles --since --until",
    "json": "--est-tokens --tokens",
    "list": "--tools",
    "text": "--hook --prompt",
}
SPECIAL = {("kit-run", "--est-tokens"), ("kit-cost", "--tokens")}
BAD = ["nan", "NaN", "inf", "-inf", "-1", "1e999", "0x10", "1_0", "", " 5", "+5", "1e", "١٢"]


def _all_valued():
    for tool, sp in kit_argv.SPECS.items():
        for f in sorted(sp["valued"] | sp["multi"] | sp["short"]):
            yield tool, f


class CliCompleteness(unittest.TestCase):
    def test_every_valued_flag_of_every_tool_is_classified(self):
        known = {f for ks in OTHER_KIND.values() for f in ks.split()}
        numeric = {(t, f) for (t, f) in NUMERIC}
        missing = [(t, f) for t, f in _all_valued() if (t, f) not in numeric and (t, f) not in SPECIAL and f not in known]
        self.assertEqual(missing, [], "valued flags with no numeric cell and no OTHER_KIND entry: classify them")

    def test_numeric_table_names_real_flags(self):
        valued = set(_all_valued())
        self.assertEqual([k for k in NUMERIC if k not in valued], [])


class CliNumericCells(unittest.TestCase):
    """Generated from NUMERIC x BAD. Control first: with a valid value the same argv must NOT be a usage error (rc != 2); then every bad value
    must be refused with exit 2 and no traceback, and a duplicated valued flag is refused too."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        json.dump({"schema_version": 2}, open(os.path.join(cls.d, "c.json"), "w"))
        for n in ("t.jsonl", "f.jsonl"):
            open(os.path.join(cls.d, n), "w").write("{}\n")
        os.makedirs(os.path.join(cls.d, "shin"))             # kit-shadow controls: an empty input dir and a separate output dir
        os.makedirs(os.path.join(cls.d, "shout"))
        cls.state = os.path.join(cls.d, "state")
        os.makedirs(os.path.join(cls.state, "audit"))
        audit.append(cls.state, "start", "r", {})

    def argv(self, tool, fixed, flag, value, dup=False):
        a = [os.path.join(BIN, tool)] + [x.replace("{tmp}", self.d) for x in fixed] + [flag, value] + ([flag, value] if dup else [])
        if tool == "kit-run":
            a[1:1] = ["--state-dir", self.state]
        elif tool == "kit-audit":
            a += ["--state-dir", self.state]
        return a

    def run_cell(self, args):
        r = subprocess.run(args, capture_output=True, text=True, timeout=60, cwd=self.d)
        return r.returncode, r.stderr

    def test_numeric_cells(self):
        valid = {"--finished": "1700000000"}
        cells, controls = [], []
        for (tool, flag), fixed in NUMERIC.items():
            controls.append((tool, flag, self.argv(tool, fixed, flag, valid.get(flag, "1"))))
            for v in BAD:
                cells.append((tool, flag, v, self.argv(tool, fixed, flag, v)))
            cells.append((tool, flag, "<dup>", self.argv(tool, fixed, flag, "1", dup=True)))
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            ctl = list(ex.map(lambda c: (c, self.run_cell(c[2])), controls))
            res = list(ex.map(lambda c: (c, self.run_cell(c[3])), cells))
        bad_ctl = ["%s %s control rc %s: %s" % (c[0], c[1], rc, err[-80:].replace("\n", " ")) for c, (rc, err) in ctl if rc == 2 or "Traceback" in err]
        self.assertEqual(bad_ctl, [], "fixed argv must be valid with a valid value, else exit 2 proves nothing")
        bad = ["%s %s %r -> rc %s %s" % (c[0], c[1], c[2], rc, err[-90:].replace("\n", " ")) for c, (rc, err) in res if rc != 2 or "Traceback" in err]
        self.assertEqual(bad, [])
        self.assertGreater(len(cells), 250)

    def test_gated_run_cells_reach_parsing(self):
        """The kit-gated-run control must end in the launcher's cli_missing refusal (it parsed and validated the argv), never
        in not_isolated (stopped before parsing) and never by starting a CLI."""
        fixed = NUMERIC[("kit-gated-run", "--timeout")]
        rc, err = self.run_cell(self.argv("kit-gated-run", fixed, "--timeout", "5"))
        self.assertEqual(rc, 3, err)
        self.assertIn("REFUSE [cli_missing]", err)
        self.assertNotIn("not_isolated", err)
        rc, err = self.run_cell(self.argv("kit-gated-run", fixed, "--timeout", "nan"))
        self.assertEqual(rc, 2, err)
        self.assertIn("usage error", err)

    def test_est_tokens_json_cells(self):
        base = [os.path.join(BIN, "kit-run"), "--state-dir", self.state, "start", "x", "--adapter", "claude-code", "--cwd", self.d, "--task-file", os.path.join(self.d, "t.jsonl")]
        vals = ["nan", "{", "[]", "null", '{"input": -1}', '{"input": NaN}', '{"input": 1e999}', '{"bogus": 1}', '{"input": true}', '{"input": "1"}', '{"input": 1e30}', "{}"]
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            res = list(ex.map(lambda v: (v, self.run_cell(base + ["--est-tokens", v])), vals))
        bad = ["%r -> rc %s %s" % (v, rc, err[-90:].replace("\n", " ")) for v, (rc, err) in res if rc != 2 or "Traceback" in err]
        self.assertEqual(bad, [])

    def test_start_timeout_cells(self):
        base = [os.path.join(BIN, "kit-run"), "--state-dir", self.state, "start", "x", "--adapter", "claude-code", "--cwd", self.d, "--task-file", os.path.join(self.d, "t.jsonl")]
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            res = list(ex.map(lambda v: (v, self.run_cell(base + ["--timeout", v])), BAD))
        bad = ["%r -> rc %s" % (v, rc) for v, (rc, err) in res if rc != 2 or "Traceback" in err]
        self.assertEqual(bad, [])

    def test_numeric_env_vars_are_refused(self):
        for env, extra in (("KIT_RUN_DEPTH", {"KIT_RUN_PARENT": "p"}), ("KIT_RUN_SETTLE_TIMEOUT", {})):
            for v in ("nan", "-1", "1e999", "0x10", "abc"):
                e = dict(os.environ, **extra)
                e[env] = v
                r = subprocess.run([os.path.join(BIN, "kit-run"), "--state-dir", self.state, "cancel", "nosuchrun"], capture_output=True, text=True, env=e, timeout=60)
                self.assertNotIn("Traceback", r.stderr, "%s=%r" % (env, v))

    def test_nonnumeric_flags_with_hostile_values_never_traceback(self):
        corpus = ["", "ghp_" + "a" * 36, "x" * 3000, "../../../etc/passwd", "--", "-"]
        cells = []
        for tool, f in _all_valued():
            if (tool, f) in NUMERIC or (tool, f) in SPECIAL or tool in ("mock-agent",):
                continue
            for v in corpus:
                cells.append((tool, f, v))

        def one(c):
            tool, f, v = c
            a = [os.path.join(BIN, tool)]
            if tool == "kit-run":
                a += ["--state-dir", self.state, "list"]
            a += [f, v]
            try:
                r = subprocess.run(a, capture_output=True, text=True, timeout=30, cwd=self.d, stdin=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                return c, None, ""
            return c, r.returncode, r.stderr + r.stdout
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            res = list(ex.map(one, cells))
        bad = ["%s %s %r rc %s" % (c[0], c[1], c[2][:20], rc) for c, rc, out in res if "Traceback" in out]
        leaks = ["%s %s" % (c[0], c[1]) for c, rc, out in res if rc not in (0, None) and "ghp_" + "a" * 36 in out]
        self.assertEqual(bad, [])
        self.assertEqual(leaks, [], "a token-shaped flag value must never be echoed")
        self.assertGreater(len(cells), 300)


if __name__ == "__main__":
    unittest.main()
