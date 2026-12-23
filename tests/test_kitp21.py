"""Review #7 (R01-R15) regression tests. Each fails on the 0.20.0 code and passes now. Mock/local real processes only."""
import fcntl, json, os, runpy, signal, subprocess, sys, tempfile, textwrap, threading, time, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402
import adapters  # noqa: F401,E402
import e2e_run_matrix as m  # noqa: E402
from core import audit, config, gate, hook_contract as hc, report as kit_report, retention, run_lifecycle as rl, run_record, safety  # noqa: E402

BIN = os.path.join(KIT, "bin")
GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
EST = {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}


def tmp():
    return tempfile.mkdtemp(prefix="kitp21-")


def synth_run(root, name, state="succeeded", age_days=0.0, **kw):
    p = rl.Paths(root, name)
    os.makedirs(p.dir)
    st = rl._new_state(name, "claude-code", "sonnet", "m", "p", "/tmp", "workspace-write", 1, [], None, 0, EST, {}, p.default_logs())
    t = time.time() - age_days * 86400
    st.update(state=state, created_epoch=t - 5, ended_epoch=t if state in rl.TERMINAL else None, **kw)
    rl.save_state(p, st)
    safety.write_text_atomic(p.brief, "b")
    return p


class R01LaunchHandshake(unittest.TestCase):
    CRASH = textwrap.dedent('''
        import os, sys
        sys.path.insert(0, %r)
        import adapters
        from core import run_lifecycle as rl
        real = rl.update_state
        def crashing(p, **kw):
            if "agent" in kw:
                os._exit(9)                      # SIGKILL-equivalent: agent already spawned, identity NOT yet persisted
            return real(p, **kw)
        rl.update_state = crashing
        rl.supervise(sys.argv[1], sys.argv[2])
    ''' % KIT)

    def test_crash_between_spawn_and_identity_persistence(self):
        E = m.Env(tmp())
        cfg, _ = rl.load_config(layers=[("org", E.layers[1]), ("team", E.layers[3]), ("project", E.layers[5])])
        cwd = os.path.join(E.work, "r1")
        os.makedirs(cwd)
        with mock.patch.object(rl, "spawn_supervisor"), mock.patch.object(rl, "_await_registration"):
            rl.start(E.state, "r1", "claude-code", cwd, E.task, cfg, vars_={"scenario": "hang"})
        r = subprocess.run([sys.executable, "-c", self.CRASH, E.state, "r1"], timeout=60)
        self.assertEqual(r.returncode, 9)
        p = rl.Paths(E.state, "r1")
        st = rl.read_json(p.state)
        token = (st.get("launch") or {}).get("token")
        try:
            self.assertTrue(token, "the launch token must be durable BEFORE the agent is spawned")
            self.assertIsNone(st.get("agent"))
            end = time.time() + 10                                  # a forked child's environ carries the token only once exec completed
            while time.time() < end and not rl.token_pids(token):
                time.sleep(0.05)
            self.assertTrue(rl.token_pids(token), "the agent is alive")
            fake = dict(st, state="succeeded")                      # a terminal state alone must NOT count as settled while the agent runs
            self.assertFalse(rl.settled(fake))
            res = rl.recover(E.state, cfg)
            self.assertEqual(res[0]["state"], "lost")
            self.assertEqual(rl.token_pids(token), [], "recover killed the untracked agent (found only via the recorded token)")
            self.assertTrue(rl.settled(rl.read_json(p.state)))
        finally:
            if token:
                rl.kill_token(token, grace=0.2)

    def test_token_scan_survives_the_empty_environ_exec_window(self):
        """A live agent behind a shebang indirection (bin/mock-agent -> env -> python3) has an EMPTY /proc/<pid>/environ while its
        second execve runs. Injected deterministically: the first environ read of every pid returns b'' (the kernel's mid-exec view);
        token_pids/settled must still see the agent (CI flake <private-ci-run>: settled() True while the agent ran)."""
        t = "c" * 32
        pr = subprocess.Popen(["sleep", "30"], env=dict(os.environ, KIT_LAUNCH_TOKEN=t))
        real, seen = rl._read_environ, set()

        def mid_exec(pid):
            if pid not in seen:
                seen.add(pid)
                return b""
            return real(pid)
        try:
            with mock.patch.object(rl, "_read_environ", mid_exec):
                self.assertEqual(rl.token_pids(t), [pr.pid])
            seen.clear()
            with mock.patch.object(rl, "_read_environ", mid_exec):
                self.assertFalse(rl.settled({"state": "succeeded", "launch": {"token": t}}))
        finally:
            pr.kill(); pr.wait()

    def test_token_scan_never_matches_by_name_or_foreign_token(self):
        t1, t2 = "a" * 32, "b" * 32
        pr = subprocess.Popen(["sleep", "30"], env=dict(os.environ, KIT_LAUNCH_TOKEN=t1))
        try:
            self.assertEqual(rl.token_pids(t1), [pr.pid])
            self.assertEqual(rl.token_pids(t2), [])
            self.assertEqual(rl.token_pids("not-a-token"), [])
        finally:
            pr.kill(); pr.wait()


class R02NumericArgs(unittest.TestCase):
    def test_parser_table(self):
        for bad in ("nan", "NaN", "inf", "-1", "1e999", "0x10", "1_0", " 5", "+5", "", "1e", "١"):
            with self.assertRaises(safety.NumberError, msg=bad):
                safety.parse_number(bad, "--x")
        for v in (float("nan"), float("inf"), True, None, [1]):
            with self.assertRaises(safety.NumberError):
                safety.parse_number(v, "--x")
        self.assertEqual(safety.parse_number("0.5", "--x"), 0.5)
        self.assertEqual(safety.parse_int("7", "--x"), 7)
        with self.assertRaises(safety.NumberError):
            safety.parse_int("1.5", "--x")
        with self.assertRaises(safety.NumberError):
            safety.parse_number("0", "--x", positive=True)

    def test_nan_max_bytes_destroys_nothing_and_default_is_dry_run(self):
        root = tmp()
        for i in range(3):
            synth_run(root, "r%d" % i, age_days=30)
        r = subprocess.run([os.path.join(BIN, "kit-run"), "--state-dir", root, "gc", "--yes", "--max-bytes", "NaN"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(len(os.listdir(os.path.join(root, "runs"))), 3)
        r = subprocess.run([os.path.join(BIN, "kit-run"), "--state-dir", root, "gc", "--older-than", "1"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("DRY RUN", r.stderr)
        self.assertEqual(len(os.listdir(os.path.join(root, "runs"))), 3, "no --yes: nothing removed")
        r = subprocess.run([os.path.join(BIN, "kit-run"), "--state-dir", root, "gc", "--yes", "--older-than", "1"], capture_output=True, text=True)
        self.assertEqual(len(os.listdir(os.path.join(root, "runs"))), 0)

    def test_nan_keep_days_prunes_nothing_and_compact_defaults_to_dry_run(self):
        root = tmp()
        for i in range(6):
            audit.append(root, "start", "a", {"adapter": "x"}, max_bytes=1, now=time.time() - 400 * 86400)
        before = sorted(os.listdir(os.path.join(root, "audit")))
        k = os.path.join(BIN, "kit-audit")
        r = subprocess.run([k, "compact", "--state-dir", root, "--keep-days", "NaN", "--yes"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        r = subprocess.run([k, "compact", "--state-dir", root, "--keep-days", "30"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("would prune", r.stdout)
        self.assertEqual(sorted(os.listdir(os.path.join(root, "audit"))), before)
        r = subprocess.run([k, "compact", "--state-dir", root, "--keep-days", "30", "--yes"], capture_output=True, text=True)
        self.assertIn("pruned", r.stdout)
        self.assertNotEqual(sorted(os.listdir(os.path.join(root, "audit"))), before)

    def test_nonfinite_est_tokens_refused(self):
        with self.assertRaises(ValueError):
            safety.loads_strict('{"input": NaN}')


class R03GcRecheck(unittest.TestCase):
    def test_run_resumed_and_recompleted_after_plan_is_not_deleted(self):
        root = tmp()
        p = synth_run(root, "a", age_days=30)
        pl = retention.plan(root, None, older_than="1")
        self.assertEqual([r["name"] for r in pl["remove"]], ["a"])
        st = rl.read_json(p.state)                                  # resumed + freshly completed under the SAME generation
        st.update(rounds=st["rounds"] + 1, ended_epoch=time.time())
        rl.save_state(p, st)
        with mock.patch.object(retention, "plan", return_value=pl):
            res = retention.gc(root, None, older_than="1")
        self.assertEqual(res["removed"], [])
        self.assertIn("resumed", res["skipped"][0]["reason"])
        self.assertTrue(os.path.isdir(p.dir))


class R04DerivedMetadataRedacted(unittest.TestCase):
    def test_choke_points_redact_every_persisted_string(self):
        root = tmp()
        p = synth_run(root, "a")
        st = rl.read_json(p.state)
        st.update(model=GH, models_seen=[GH], model_mismatch=[GH], reason="saw " + GH, needs_human=[GH])
        rl.save_state(p, st)
        self.assertNotIn(GH, open(p.state).read())
        rl.violation(root, "a", "post", "model-mismatch", "requested x, saw %s" % [GH], {"file": GH})
        self.assertNotIn(GH, open(os.path.join(root, "violations.jsonl")).read())
        rec = run_record.new_record("a", "claude-code", "/tmp", "2026-01-01T00:00:00Z", models_seen=[GH], model_requested=GH)
        run_record.write_record(os.path.join(root, "records"), rec)
        self.assertNotIn(GH, open(os.path.join(root, "records", "a.json")).read())

    def test_token_shaped_model_refused_before_anything_is_persisted(self):
        E = m.Env(tmp())
        rc, out, err = E.kr("start", "x1", "--adapter", "claude-code", "--cwd", E.work, "--task-file", E.task, "--model", GH)
        self.assertEqual(rc, 2)
        self.assertNotIn(GH, out + err)
        self.assertFalse(os.path.exists(os.path.join(E.state, "runs", "x1")))

    def test_model_mismatch_end_to_end_leaks_nothing(self):
        E = m.Env(tmp())
        base = json.load(open(os.path.join(KIT, "deployments", "example", "run", "scenarios", "drift.json")))
        base["force_model"] = GH
        scn = os.path.join(KIT, "deployments", "example", "run", "scenarios", "zz-r04-tmp.json")
        json.dump(base, open(scn, "w"))
        self.addCleanup(lambda: os.path.exists(scn) and os.unlink(scn))
        E.start("mm", "claude-code", "zz-r04-tmp")
        self.assertTrue(any(v["code"] == "model-mismatch" for v in E.violations("mm")), "scenario must really produce the mismatch path")
        blob = ""
        for dp, _, fs in os.walk(E.state):
            if os.sep + "logs" in dp:
                continue                                      # the agent's own transcript is not kit-written
            for f in fs:
                if f == "agent-state.json":
                    continue                                  # written by the (mock) agent itself
                try:
                    blob += open(os.path.join(dp, f), errors="replace").read()
                except OSError:
                    pass
        self.assertNotIn(GH, blob)


class R05HookNameRedactThenTruncate(unittest.TestCase):
    def test_token_crossing_char_60_leaves_no_prefix(self):
        name = "x" * 40 + GH + ".py"
        root = tmp()
        hc.run_hook(["/bin/true"], {"tool_name": "T", "tool_input": {}, "phase": "pre", "run": None}, state_root=root)   # warm the log
        d = hc.audit_data(name, {"tool_name": "T", "phase": "pre"}, hc.make_decision("allow"))
        e = audit.append(root, "hook-decision", None, d)
        self.assertNotIn(GH[:12], json.dumps(e))
        self.assertIn("REDACTED", e["data"]["hook"])


class R06OpaqueValidators(unittest.TestCase):
    def test_rejected_values_never_interpolated(self):
        errs = kit_report.validate({"schema_version": GH})
        self.assertNotIn(GH, " ".join(errs))
        rec = json.load(open(os.path.join(KIT, "schemas", "run-record.example.json")))
        rec["outcome"] = GH
        rec["name"] = GH + " bad"
        self.assertNotIn(GH, " ".join(run_record.validate(rec)))
        rep = json.load(open(os.path.join(KIT, "tests", "fixtures", "reports", "good.json")))
        rep["name"] = GH
        self.assertNotIn(GH, " ".join(kit_report.validate(rep, expected_name="x")))
        d = tmp()
        f = os.path.join(d, "r.json")
        json.dump({"schema_version": GH}, open(f, "w"))
        r = subprocess.run([os.path.join(BIN, "kit-validate-report"), f], capture_output=True, text=True)
        self.assertNotIn(GH, r.stdout + r.stderr)


class R07FutureEvidence(unittest.TestCase):
    def test_future_pass_cannot_shadow_newer_malformed_and_old_pass_must_not_authorize(self):
        d = tmp()
        now = time.time()
        gate.write_result(os.path.join(d, "old.json"), "s", "t", "m", 10, 10, finished_at=now - 3600)
        gate.write_result(os.path.join(d, "future.json"), "s", "t", "m", 10, 10, finished_at=now + 10 * 86400)
        json.dump({"schema_version": 1, "suite": "s", "tier": "t", "model": "m", "passed": 1, "total": 1, "pass_rate": float("nan") if False else "bad",
                   "finished_at": now - 60}, open(os.path.join(d, "bad.json"), "w"))
        cfg = {"policy": {"eval_gate": {"min_pass_rate": 0.5, "suite": "s", "results_dir": d}}}
        out = gate.evaluate(cfg, "t", "m", d)
        self.assertTrue(out and out[0][0] == "eval-gate-malformed", out)

    def test_malformed_future_evidence_is_a_deny(self):
        d = tmp()
        now = time.time()
        gate.write_result(os.path.join(d, "old.json"), "s", "t", "m", 10, 10, finished_at=now - 60)
        json.dump({"schema_version": 1, "suite": "s", "tier": "t", "model": "m", "passed": 1, "total": 1, "pass_rate": "x",
                   "finished_at": now + 10 * 86400}, open(os.path.join(d, "bad.json"), "w"))
        cfg = {"policy": {"eval_gate": {"min_pass_rate": 0.5, "suite": "s", "results_dir": d}}}
        out = gate.evaluate(cfg, "t", "m", d)
        self.assertTrue(out and out[0][0] == "eval-gate-malformed", out)


class R08R09R10AuditRotation(unittest.TestCase):
    def crash_gap(self, root):
        """append whose HEAD write never happened"""
        with mock.patch.object(audit, "_write_head", side_effect=OSError("crash")):
            with self.assertRaises(OSError):
                audit.append(root, "start", "a", {"adapter": "x"})

    def test_r08_rotation_heals_head_gap_then_chain_continues(self):
        root = tmp()
        audit.append(root, "start", "a", {"adapter": "x"})
        self.crash_gap(root)
        audit.rotate(root)
        audit.append(root, "finish", "a", {"state": "ok"})
        v = audit.verify(root, strict=True)
        self.assertTrue(v["ok"], v["errors"])
        seqs = [e["seq"] for e in audit.read(root)]
        self.assertEqual(seqs, list(range(1, len(seqs) + 1)))

    def test_r08_rotation_refuses_real_tamper(self):
        root = tmp()
        audit.append(root, "start", "a", {"adapter": "x"})
        audit.append(root, "start", "a", {"adapter": "x"})
        cur = os.path.join(root, "audit", "audit.jsonl")
        lines = open(cur).read().split("\n")
        open(cur, "w").write("\n".join(lines[:1]) + "\n")           # tail truncated vs HEAD
        with self.assertRaises(audit.AuditTamperError):
            audit.rotate(root)
        self.assertTrue(os.path.exists(cur))

    def test_r09_interrupted_hardlink_rotation_is_repaired_and_chain_continues(self):
        root = tmp()
        for _ in range(3):
            audit.append(root, "start", "a", {"adapter": "x"})
        d = os.path.join(root, "audit")
        os.link(os.path.join(d, "audit.jsonl"), os.path.join(d, "audit.000001.jsonl"))     # link done, unlink never ran
        v = audit.verify(root)
        self.assertFalse(v["ok"])
        self.assertTrue(any("same file" in e for e in v["errors"]))
        audit.append(root, "finish", "a", {"state": "ok"})
        v = audit.verify(root, strict=True)
        self.assertTrue(v["ok"], v["errors"])
        self.assertEqual([e["seq"] for e in audit.read(root)], [1, 2, 3, 4])
        self.assertFalse(audit._alias_pairs(d))

    def test_r10_crash_writing_first_head_is_recoverable_not_tamper(self):
        root = tmp()
        self.crash_gap(root)                                         # genesis written, HEAD missing
        v = audit.verify(root)
        self.assertTrue(v["ok"], v["errors"])
        self.assertTrue(any("crash gap" in w for w in v["warnings"]))
        self.assertFalse(audit.verify(root, strict=True)["ok"])      # strict cannot tell it from tampering: documented
        e = audit.safe_append(root, "start", "a", {"adapter": "x"})
        self.assertIsNotNone(e)
        self.assertFalse(os.path.exists(os.path.join(root, "audit", "TAMPER")))
        self.assertTrue(audit.verify(root, strict=True)["ok"])

    def test_r10_missing_head_with_more_than_genesis_is_still_tamper(self):
        root = tmp()
        audit.append(root, "start", "a", {"adapter": "x"})
        audit.append(root, "start", "a", {"adapter": "x"})
        os.unlink(os.path.join(root, "audit", "HEAD"))
        self.assertIsNone(audit.safe_append(root, "start", "a", {"adapter": "x"}))
        self.assertTrue(os.path.exists(os.path.join(root, "audit", "TAMPER")))


class R11AtomicConfigOutputs(unittest.TestCase):
    def run_cli(self, argv):
        calls = []
        real = safety.write_atomic

        def spy(path, data, mode=None):
            calls.append(path)
            return real(path, data, mode)
        old = sys.argv
        sys.argv = ["kit-config"] + argv
        try:
            with mock.patch.object(safety, "write_atomic", spy):
                with self.assertRaises(SystemExit) as c:
                    runpy.run_path(os.path.join(BIN, "kit-config"), run_name="__main__")
        finally:
            sys.argv = old
        return c.exception.code, calls

    def test_upgrade_and_resolve_outputs_use_the_atomic_writer(self):
        d = tmp()
        src = os.path.join(d, "old.json")
        json.dump({"tier": "t", "models": {"t": "m"}}, open(src, "w"))
        out = os.path.join(d, "up.json")
        rc, calls = self.run_cli(["upgrade", src, "--out", out])
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [out])
        rc, calls = self.run_cli(["upgrade", src, "--in-place"])
        self.assertEqual(calls, [src])
        self.assertEqual(json.load(open(src))["schema_version"], 2)
        res = os.path.join(d, "res.json")
        rc, calls = self.run_cli(["resolve", "--org", src, "--out", res])
        self.assertEqual(calls, [res])

    def test_interrupted_write_leaves_the_old_config_intact(self):
        d = tmp()
        src = os.path.join(d, "old.json")
        json.dump({"tier": "t", "models": {"t": "m"}}, open(src, "w"))
        before = open(src).read()
        with mock.patch("os.replace", side_effect=OSError("power loss")):
            old = sys.argv
            sys.argv = ["kit-config", "upgrade", src, "--in-place"]
            try:
                with self.assertRaises((SystemExit, OSError)):
                    runpy.run_path(os.path.join(BIN, "kit-config"), run_name="__main__")
            finally:
                sys.argv = old
        self.assertEqual(open(src).read(), before)


class R12CostRecordValidation(unittest.TestCase):
    def test_invalid_record_is_refused_not_priced(self):
        d = tmp()
        rec = run_record.new_record("a", "claude-code", "/tmp", "2026-01-01T00:00:00Z", models_seen=["claude-haiku-5-5"],
                                    tokens={"input": 1000000, "cache_creation": 0, "cache_read": 0, "output": 1}, usage_known=True, usage_complete=True)
        rec["usage_by_model"] = {"claude-haiku-5-5": {"input": 1, "cache_creation": 0, "cache_read": 0, "output": 1}}
        self.assertTrue(run_record.validate(rec))
        f = os.path.join(d, "r.json")
        json.dump(rec, open(f, "w"))
        r = subprocess.run([os.path.join(BIN, "kit-cost"), "--provider", "anthropic", "--record", f, "--json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("price_verified\": true", r.stdout)


class R15RecoverLock(unittest.TestCase):
    def test_recover_waits_on_the_lock_and_second_caller_cannot_restart(self):
        root = tmp()
        p = synth_run(root, "r1", state="running", supervisor={"pid": 2 ** 22 + 5, "ticks": 1}, session_id="s")
        st = rl.read_json(p.state)
        st["created_epoch"] = time.time() - 3600
        rl.save_state(p, st)
        os.makedirs(root, exist_ok=True)
        lk = open(os.path.join(root, ".recover.lock"), "a")
        fcntl.flock(lk, fcntl.LOCK_EX)
        self.assertIsNone(rl.recover(root, {}, wait=False))          # --loop iteration: skipped while held
        got = []
        t = threading.Thread(target=lambda: got.append(rl.recover(root, {})))
        t.start()
        time.sleep(0.5)
        self.assertTrue(t.is_alive(), "the one-shot recover must WAIT for the lock")
        fcntl.flock(lk, fcntl.LOCK_UN)
        t.join(20)
        self.assertEqual(got[0][0]["action"], "reconciled")
        lk.close()

    def test_stale_reconciliation_is_not_restart_authorization(self):
        root = tmp()
        p = synth_run(root, "r1", state="running", supervisor={"pid": 2 ** 22 + 5, "ticks": 1}, session_id="s")
        st = rl.read_json(p.state)
        st["created_epoch"] = time.time() - 3600
        rl.save_state(p, st)
        real = rl._reconcile

        def other_recoverer_first(root_, name, cfg, *a, **kw):
            real(root_, name, cfg, *a, **kw)                          # somebody else reconciled it between our check and our lock
            return real(root_, name, cfg, *a, **kw)                   # ... our call now sees a terminal state: did=False
        with mock.patch.object(rl, "_reconcile", side_effect=other_recoverer_first), mock.patch.object(rl, "send") as snd:
            rows = rl.recover(root, {}, restart=True)
        snd.assert_not_called()
        self.assertEqual(rows[0]["action"], "reconciled")

    def test_two_concurrent_one_shot_recover_restart_launch_one_round(self):
        E = m.Env(tmp())
        self.assertEqual(E.start("c1", "claude-code")[0], 0)
        st = E.st("c1")
        p = rl.Paths(E.state, "c1")
        st.update(state="running", supervisor={"pid": 2 ** 22 + 5, "ticks": 1}, ended_epoch=None, ended_at=None, outcome=None, agent=None)
        st["created_epoch"] = time.time() - 3600
        rl.save_state(p, st)
        procs = [subprocess.Popen([os.path.join(BIN, "kit-run"), "--state-dir", E.state] + E.layers + ["recover", "--restart"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(2)]
        outs = [pr.communicate(timeout=90) for pr in procs]
        E.kr("wait", "c1")
        self.assertEqual(E.st("c1")["rounds"], 2, outs)
        self.assertEqual(sum("restarted" in o[0] for o in outs), 1, outs)


if __name__ == "__main__":
    unittest.main()
