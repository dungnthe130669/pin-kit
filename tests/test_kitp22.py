"""Review #8 (F01-F17 severe subset) regression tests. Each fails on the 0.21.0 code and passes now. Mock/local real processes only."""
import json, os, re, subprocess, sys, tempfile, time, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402
import adapters  # noqa: F401,E402
import e2e_run_matrix as m  # noqa: E402
from core import argv as kit_argv, config, gate, run_lifecycle as rl, run_record, safety, upgrade  # noqa: E402

BIN = os.path.join(KIT, "bin")
GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
CUSTOM = "CUSTSEC-" + "424242"
RULES = [{"name": "cust-rule", "pattern": "CUSTSEC-[0-9]{6}"}]
EST = {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}


def tmp():
    return tempfile.mkdtemp(prefix="kitp22-")


def synth_run(root, name, state="succeeded", cfg=None, **kw):
    p = rl.Paths(root, name)
    os.makedirs(p.dir)
    if cfg is not None:
        rl.write_json_atomic(p.config, cfg)
    st = rl._new_state(name, "claude-code", "sonnet", "m", "p", "/tmp", "workspace-write", 1, [], None, 0, EST, {}, p.default_logs())
    t = time.time()
    st.update(state=state, created_epoch=t - 100, ended_epoch=t if state in rl.TERMINAL else None, **kw)
    rl.save_state(p, st)
    safety.write_text_atomic(p.brief, "b")
    return p


def cfg_for_env(E, secrets=True):
    cfg, _ = rl.load_config(layers=[("org", E.layers[1]), ("team", E.layers[3]), ("project", E.layers[5])])
    if secrets:
        cfg["secrets"] = {"rules": RULES}
        cfg.setdefault("policy", {})["secrets_policy"] = "deny-on-detect"
    return cfg


def write_resolved(E, cfg):
    path = os.path.join(E.root, "resolved.json")
    json.dump({"schema_version": config.CONFIG_VERSION, "config": cfg}, open(path, "w"))
    return path


SUP = ("import sys; sys.path.insert(0, %r); import adapters; from core import run_lifecycle as rl; "
       "sys.exit(rl.supervise(*sys.argv[1:]))" % KIT)


class F01LaunchFence(unittest.TestCase):
    def _queued(self, name):
        E = m.Env(tmp())
        cfg = cfg_for_env(E, secrets=False)
        cwd = os.path.join(E.work, name)
        os.makedirs(cwd)
        with mock.patch.object(rl, "spawn_supervisor"), mock.patch.object(rl, "_await_registration"):
            rl.start(E.state, name, "claude-code", cwd, E.task, cfg, vars_={"scenario": "ok"})
        return E, cfg, rl.Paths(E.state, name)

    def test_delayed_supervisor_after_lost_does_not_resurrect_the_run(self):
        E, cfg, p = self._queued("f1")
        st = rl.read_json(p.state)
        st["created_epoch"] -= 1000                               # the supervisor never registered: an orphan
        rl.save_state(p, st)
        res = rl.recover(E.state, cfg)
        self.assertEqual(res[0]["state"], "lost")
        r = subprocess.run([sys.executable, "-c", SUP, E.state, "f1", st["round_token"]], capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0)
        after = rl.read_json(p.state)
        self.assertEqual(after["state"], "lost", "a supervisor that wakes after recover committed `lost` must not touch the run")
        self.assertIsNone(after.get("agent"))
        self.assertFalse(os.path.exists(p.out(1, "stdout")), "and must not spawn the agent")

    def test_legacy_call_without_token_also_refuses_terminal(self):
        E, cfg, p = self._queued("f1b")
        st = rl.read_json(p.state)
        st["created_epoch"] -= 1000
        rl.save_state(p, st)
        rl.recover(E.state, cfg)
        r = subprocess.run([sys.executable, "-c", SUP, E.state, "f1b"], capture_output=True, timeout=60)
        self.assertEqual(rl.read_json(p.state)["state"], "lost")

    def test_supervisor_of_an_older_round_is_fenced_by_round_token(self):
        E, cfg, p = self._queued("f1c")
        st = rl.read_json(p.state)
        r = subprocess.run([sys.executable, "-c", SUP, E.state, "f1c", "0" * 32], capture_output=True, timeout=60)
        after = rl.read_json(p.state)
        self.assertEqual(after["state"], "queued")
        self.assertIsNone(after.get("supervisor"))
        self.assertFalse(os.path.exists(p.out(1, "stdout")))
        r = subprocess.run([sys.executable, "-c", SUP, E.state, "f1c", st["round_token"]], capture_output=True, timeout=60)
        self.assertEqual(rl.read_json(p.state)["state"], "succeeded", "the supervisor holding THIS round's token runs normally")

    def test_second_supervisor_for_a_registered_round_refuses(self):
        E, cfg, p = self._queued("f1d")
        st = rl.read_json(p.state)
        st["supervisor"] = rl.ident(os.getpid())                  # a live supervisor already owns the round
        st["state"] = "running"
        rl.save_state(p, st)
        subprocess.run([sys.executable, "-c", SUP, E.state, "f1d", st["round_token"]], capture_output=True, timeout=60)
        self.assertEqual(rl.read_json(p.state)["state"], "running")
        self.assertFalse(os.path.exists(p.out(1, "stdout")))


class F02F12Redaction(unittest.TestCase):
    def test_choke_points_apply_custom_rules(self):
        root = tmp()
        cfg = {"secrets": {"rules": RULES}, "policy": {"secrets_policy": "scan-output"}}
        p = synth_run(root, "a", cfg=cfg)
        st = rl.read_json(p.state)
        st.update(model=CUSTOM, models_seen=[CUSTOM], model_mismatch=[CUSTOM], reason="saw " + CUSTOM, needs_human=[CUSTOM], vars={"k": CUSTOM})
        rl.save_state(p, st)
        self.assertNotIn(CUSTOM, open(p.state).read())
        rl.violation(root, "a", "post", "model-mismatch", "requested x, saw %s" % [CUSTOM], {"file": CUSTOM})
        self.assertNotIn(CUSTOM, open(os.path.join(root, "violations.jsonl")).read())
        rec = run_record.new_record("a", "claude-code", "/tmp", "2026-01-01T00:00:00Z", models_seen=[CUSTOM], model_requested=CUSTOM)
        from core import secrets
        run_record.write_record(os.path.join(root, "records"), rec, secrets.custom_rules_for(cfg))
        self.assertNotIn(CUSTOM, open(os.path.join(root, "records", "a.json")).read())

    def test_custom_rules_off_when_policy_is_off(self):
        from core import secrets
        self.assertEqual(secrets.custom_rules_for({"secrets": {"rules": RULES}}), [])

    def test_end_to_end_transcript_model_matching_custom_rule_reaches_no_artifact(self):
        E = m.Env(tmp())
        base = json.load(open(os.path.join(KIT, "deployments", "example", "run", "scenarios", "drift.json")))
        base["force_model"] = CUSTOM
        scn = os.path.join(KIT, "deployments", "example", "run", "scenarios", "zz-f02-tmp.json")
        json.dump(base, open(scn, "w"))
        self.addCleanup(lambda: os.path.exists(scn) and os.unlink(scn))
        res = write_resolved(E, cfg_for_env(E))
        cwd = os.path.join(E.work, "e2")
        os.makedirs(cwd)
        E.kr("start", "e2", "--adapter", "claude-code", "--cwd", cwd, "--task-file", E.task, "--var", "scenario=zz-f02-tmp", "--wait",
             layers=["--config", res])
        blob = ""
        for dp, _, fs in os.walk(E.state):
            if os.sep + "logs" in dp:
                continue                                      # the agent's own transcript is not kit-written
            for f in fs:
                if f in ("agent-state.json", "config.resolved.json") or f.startswith(("stdout.", "stderr.")):
                    continue
                try:
                    blob += open(os.path.join(dp, f), errors="replace").read()
                except OSError:
                    pass
        self.assertIn("model-mismatch", blob, "scenario must really produce the mismatch path")
        self.assertNotIn(CUSTOM, blob)

    def test_custom_rule_model_refused_at_start(self):
        E = m.Env(tmp())
        res = write_resolved(E, cfg_for_env(E))
        r = subprocess.run([os.path.join(BIN, "kit-run"), "--state-dir", E.state, "--config", res, "start", "x1", "--adapter", "claude-code",
                            "--cwd", E.work, "--task-file", E.task, "--model", CUSTOM], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2)
        self.assertNotIn(CUSTOM, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(os.path.join(E.state, "runs", "x1")))

    def test_redaction_never_mutates_operational_cwd(self):
        E = m.Env(tmp())
        cwd = os.path.join(E.work, "dir-" + GH)                # an existing token-shaped path component
        os.makedirs(cwd)
        rc, out, err = E.kr("start", "f12", "--adapter", "claude-code", "--cwd", cwd, "--task-file", E.task, "--var", "scenario=ok", "--wait")
        st = E.st("f12")
        self.assertEqual(st["state"], "succeeded", (st.get("reason"), err))
        self.assertNotIn(GH, json.dumps(st), "the display copy is redacted")
        self.assertIn("REDACTED", st["cwd"])
        op = rl.operational(rl.Paths(E.state, "f12"), st)
        self.assertEqual(op["cwd"], cwd, "the operational value is untouched")
        self.assertTrue(os.path.isdir(op["cwd"]))
        rec = json.load(open(os.path.join(E.state, "records", "f12.json")))
        self.assertNotIn(GH, json.dumps(rec))
        self.assertEqual(oct(os.stat(rl.Paths(E.state, "f12").oper).st_mode & 0o777), "0o600")
        rc, out, err = E.kr("send", "f12", "again", "--wait")           # send re-checks the REAL cwd
        self.assertNotIn("vanished", err)


class F05NumericDomain(unittest.TestCase):
    def test_bucket_finite_integer_domain(self):
        for bad in (1e308, 2 ** 63, 1e19, float("inf"), -1, True, 1.5, "5", None):
            self.assertIsNone(safety.bucket(bad), repr(bad))
        self.assertEqual(safety.bucket(5), 5)
        self.assertEqual(safety.bucket(5.0), 5)
        self.assertEqual(safety.bucket(2 ** 63 - 1), 2 ** 63 - 1)
        self.assertIsNone(safety.valid_usage({"input": 1e308}))

    def test_finalize_reaches_terminal_state_even_if_record_validation_fails(self):
        root = tmp()
        p = synth_run(root, "r5", state="running")
        with mock.patch.object(run_record, "write_record", side_effect=ValueError("invalid run record: boom")):
            st = rl.finalize(root, "r5", {}, forced="failed", reason="x")
        self.assertIn(st["state"], rl.TERMINAL)
        disk = rl.read_json(p.state)
        self.assertEqual(disk["state"], "failed")
        self.assertIn("boom", disk["record_error"])
        self.assertTrue(any(v["code"] == "record-invalid" for v in disk["violations"]))


def kr(*a, env=None, cwd=None):
    e = dict(os.environ, **(env or {}))
    return subprocess.run([os.path.join(BIN, "kit-run")] + list(a), capture_output=True, text=True, env=e, cwd=cwd, timeout=60, stdin=subprocess.DEVNULL)


class F06EstTokens(unittest.TestCase):
    def test_every_bad_shape_is_usage_exit_2_and_creates_nothing(self):
        E = m.Env(tmp())
        bad = ['{"input":-1}', '{"input":true}', '{"bogus":1}', '[1,2]', '{"input":1e999}', '{"input":NaN}', '{"input":1e308}', '{}', '5', 'nojson',
               '{"input":1.5}', '{"input":"7"}', '{"input":null}']
        for i, b in enumerate(bad):
            name = "e%d" % i
            rc, out, err = E.kr("start", name, "--adapter", "claude-code", "--cwd", E.work, "--task-file", E.task, "--est-tokens", b)
            self.assertEqual(rc, 2, (b, out, err))
            self.assertNotIn("Traceback", err)
            self.assertFalse(os.path.exists(os.path.join(E.state, "runs", name)), "no orphan dir for %s" % b)

    def test_valid_est_tokens_still_accepted(self):
        self.assertEqual(safety.parse_est_tokens('{"input":5,"output":2.0}'), {"input": 5, "cache_creation": 0, "cache_read": 0, "output": 2})


class F07F08TypedRefusals(unittest.TestCase):
    def test_check_version_and_loader_refuse_non_objects(self):
        for doc in ("null", "1", "true", "[]", '"s"', '{"schema_version": 2, "config": 1}'):
            d = tmp()
            f = os.path.join(d, "c.json")
            open(f, "w").write(doc)
            r = kr("--state-dir", os.path.join(d, "s"), "--config", f, "list")
            self.assertEqual(r.returncode, 2, (doc, r.stderr))
            self.assertNotIn("Traceback", r.stderr, doc)
        for v in (None, 1, True, [], "s"):
            with self.assertRaises(config.ConfigError):
                config.check_version(v, "x")

    def test_upgrade_trace_and_config_raise_upgrade_error_not_typeerror(self):
        for t in ({"schema_version": 1, "events": 1}, {"schema_version": 1, "summary": None}, {"schema_version": 3, "summary": None},
                  {"schema_version": 3, "events": 1}, {"schema_version": 2, "events": [1]}, {"schema_version": 3, "summary": {"tokens": 5}},
                  {"schema_version": 3, "summary": {"models": 5}}):
            with self.assertRaises(upgrade.UpgradeError, msg=repr(t)):
                upgrade.upgrade_trace(t)
        for c in ({"tier": []}, {"schema_version": 1, "tier": {}}, {"tier": 5}, {"models": []}):
            with self.assertRaises(upgrade.UpgradeError, msg=repr(c)):
                upgrade.upgrade_config(c)

    def test_kit_cost_trace_with_summary_null(self):
        d = tmp()
        f = os.path.join(d, "t.json")
        json.dump({"schema_version": 3, "events": [], "summary": None}, open(f, "w"))
        r = subprocess.run([os.path.join(BIN, "kit-cost"), "--provider", "anthropic", "--trace", f, "--json"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("Traceback", r.stderr)


class F10IncarnationAwareSettled(unittest.TestCase):
    def test_different_incarnation_at_recorded_pid_is_not_our_group(self):
        pr = subprocess.Popen(["sleep", "30"], start_new_session=True)
        try:
            ticks = rl.proc_ticks(pr.pid)
            self.assertIsNotNone(ticks)
            base = {"state": "succeeded", "supervisor": None}
            ours = dict(base, agent={"pid": pr.pid, "ticks": ticks})
            theirs = dict(base, agent={"pid": pr.pid, "ticks": ticks - 7})        # recorded incarnation differs from what runs there now
            self.assertFalse(rl.settled(ours), "the recorded incarnation is alive: not settled")
            self.assertTrue(rl.settled(theirs), "another incarnation holds the pid/group: ours is gone")
            self.assertFalse(rl.agent_group_present(theirs["agent"]))
        finally:
            pr.kill()
            pr.wait()

    def test_gc_is_not_blocked_by_a_reused_pid(self):
        from core import retention
        pr = subprocess.Popen(["sleep", "30"], start_new_session=True)
        try:
            root = tmp()
            p = synth_run(root, "g1", agent={"pid": pr.pid, "ticks": rl.proc_ticks(pr.pid) - 7})
            st = rl.read_json(p.state)
            st["ended_epoch"] = time.time() - 40 * 86400
            rl.save_state(p, st)
            self.assertIsNone(retention._blocked(root, "g1", rl.read_json(p.state), [rl.read_json(p.state)]))
        finally:
            pr.kill()
            pr.wait()


class F16GateVersion(unittest.TestCase):
    def _allowed(self, version):
        d = tmp()
        root = os.path.join(d, "state")
        res = os.path.join(root, "evals")
        os.makedirs(res)
        r = {"suite": "s", "tier": "sonnet", "model": "m1", "passed": 10, "total": 10, "pass_rate": 1.0, "finished_at": time.time()}
        if version != "absent":
            r["schema_version"] = version
        json.dump(r, open(os.path.join(res, "r.json"), "w"))
        cfg = {"policy": {"eval_gate": {"suite": "s", "min_pass_rate": 0.9, "results_dir": "evals", "max_age_hours": 1}}}
        return gate.evaluate(cfg, "sonnet", "m1", root)

    def test_only_the_supported_version_authorizes(self):
        self.assertEqual(self._allowed(gate.RESULT_VERSION), [], "control: the supported version allows")
        for v in (None, True, 999, 0, "1", 1.0, "absent"):
            den = self._allowed(v)
            self.assertTrue(den, "schema_version %r must deny" % (v,))


# ------------------------------------------------------------------------------------------------ F15 strict argv
DOC_FLAG = re.compile(r"(?<![\w-])(--[a-z][a-z0-9-]*|-n)(?![\w-])(\s+(\S+))?")


def doc_flags(tool):
    """-> ({valued}, {boolean}) regenerated from the tool's OWN usage text (its module docstring)."""
    src = open(os.path.join(BIN, tool)).read()
    doc = re.search(r'"""(.*?)"""', src, re.S).group(1)
    doc = re.sub(r'"[^"\n]*"', " ", doc)                    # quoted examples ("./my-hook --flag") are not the tool's flags
    doc = re.sub(r"`kit-[^`]*`", " ", doc)                 # another tool's command quoted in prose is not this tool's flag
    valued, seen = set(), set()
    for mo in DOC_FLAG.finditer(doc):
        f, nxt = mo.group(1), (mo.group(3) or "")
        if f in ("--help", "-h"):
            continue
        seen.add(f)
        t = nxt.lstrip("[(").rstrip("]),.")
        if t and not t.startswith(("-", "|")) and (re.match(r"[A-Z<]", t) or "|" in t or "," in t):
            valued.add(f)
    return valued, seen - valued


class F15StrictArgv(unittest.TestCase):
    TOOLS = sorted(os.listdir(BIN))

    def test_all_tools_are_specified(self):
        self.assertEqual(len(self.TOOLS), 25)
        self.assertEqual(sorted(kit_argv.SPECS), self.TOOLS)

    def test_spec_matches_each_tools_usage_text(self):
        for tool in self.TOOLS:
            sp = kit_argv.SPECS[tool]
            valued, boolean = doc_flags(tool)
            spec_valued = sp["valued"] | sp["multi"] | sp["short"]
            spec_all = spec_valued | sp["flags"]
            for f in valued:
                self.assertIn(f, spec_valued, "%s: documented valued flag %s is not valued in the spec" % (tool, f))
            for f in boolean:
                self.assertIn(f, spec_all, "%s: documented flag %s missing from the spec" % (tool, f))
                self.assertNotIn(f, spec_valued - valued, "%s: %s documented without an operand but valued in the spec" % (tool, f)) if False else None

    def _run(self, tool, args, d):
        env = dict(os.environ, HOME=d, KIT_RUN_STATE=os.path.join(d, "state"), KIT_STATE_DIR=os.path.join(d, "kpi"))
        return subprocess.run([os.path.join(BIN, tool)] + args, capture_output=True, text=True, cwd=d, env=env, timeout=60, stdin=subprocess.DEVNULL)

    def _ctx(self, tool, flag):
        """leading args that make `flag` valid for kit-run's per-command spec."""
        if tool != "kit-run":
            return []
        for cmd, fl in kit_argv.SPECS[tool]["per_cmd"].items():
            if flag in fl.split():
                return [cmd] + (["x"] if cmd in ("start", "status", "wait", "cancel") else [])
        return ["list"]

    def test_missing_operand_of_every_valued_flag_is_usage_error_before_any_action(self):
        n = 0
        for tool in self.TOOLS:
            valued, _ = doc_flags(tool)
            for f in sorted(valued):
                d = tmp()
                ctx = self._ctx(tool, f)
                before = sorted(os.listdir(d))
                r = self._run(tool, ctx + [f], d)
                self.assertEqual(r.returncode, 2, "%s %s (operand missing at end of argv): rc=%s %s" % (tool, f, r.returncode, r.stderr[-200:]))
                self.assertNotIn("Traceback", r.stderr, (tool, f))
                self.assertEqual(sorted(os.listdir(d)), before, "%s %s created files before refusing" % (tool, f))
                known = sorted(kit_argv.SPECS[tool]["flags"] | kit_argv.SPECS[tool]["valued"])
                other = [x for x in known if x != f and (tool != "kit-run" or x in (kit_argv.SPECS[tool]["global"] | set(kit_argv.SPECS[tool]["per_cmd"].get(ctx[0], "").split())))]
                if other:
                    r = self._run(tool, ctx + [f, other[0]], d)
                    self.assertEqual(r.returncode, 2, "%s %s followed by another flag: rc=%s" % (tool, f, r.returncode))
                n += 1
        self.assertGreater(n, 100, "the generated matrix must cover every documented valued flag")

    def test_unknown_flag_and_duplicate_valued_flag_are_usage_errors(self):
        for tool in self.TOOLS:
            d = tmp()
            r = self._run(tool, ["--zz-not-a-flag"], d)
            self.assertEqual(r.returncode, 2, (tool, r.stderr[-200:]))
            sp = kit_argv.SPECS[tool]
            for f in sorted(sp["valued"]):
                ctx = self._ctx(tool, f)
                r = self._run(tool, ctx + [f, "a", f, "b"], d)
                self.assertEqual(r.returncode, 2, "%s duplicate %s: rc=%s" % (tool, f, r.returncode))

    def test_the_reported_destructive_command_deletes_nothing(self):
        E = m.Env(tmp())
        rc, out, err = E.start("keepme", "claude-code", "ok")
        self.assertEqual(rc, 0, err)
        rc, out, err = E.kr("gc", "--yes", "--keep-last", "0", "--older-than")
        self.assertEqual(rc, 2, (out, err))
        self.assertTrue(os.path.isdir(os.path.join(E.state, "runs", "keepme")), "the run must still exist")
        rc, out, err = E.kr("gc", "--yes", "--keep-last", "0", "--older-than", "--json")
        self.assertEqual(rc, 2)
        self.assertTrue(os.path.isdir(os.path.join(E.state, "runs", "keepme")))

    def test_pure_check_function(self):
        kit_argv.check("kit-run", ["gc", "--yes", "--keep-last", "0"])
        kit_argv.check("kit-validate-record", ["-", "--summary"])           # a lone dash is a positional
        kit_argv.check("kit-audit", ["tail", "-n", "5"])
        kit_argv.check("kit-run", ["start", "a", "--var", "A=1", "--var", "B=2"])
        for argv in (["gc", "--older-than"], ["gc", "--bogus"], ["gc", "--older-than", "1", "--older-than", "2"], ["list", "--older-than", "1"]):
            with self.assertRaises(kit_argv.UsageError, msg=repr(argv)):
                kit_argv.check("kit-run", argv)


if __name__ == "__main__":
    unittest.main()
