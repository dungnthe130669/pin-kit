"""0.18.0: regression tests for independent re-review #4 (M1-M15, ABI-5). Each test fails on 0.17.0 and passes on 0.18.0. Mock-only,
no network, synthetic token shapes only. Run with `make adversarial`."""
import contextlib, io, json, math, os, runpy, shutil, signal, stat, subprocess, sys, tempfile, time, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402
import adapters  # noqa: F401,E402
from core import audit, config, gate, hook_contract as hc, retention, run_lifecycle as rl, run_record, safety, secrets, upgrade
from test_retention import mk_run

GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
RUNST = {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}


def running_run(root, name, **cfgless):
    p = rl.Paths(root, name)
    os.makedirs(p.dir, exist_ok=True)
    st = rl._new_state(name, "claude-code", "sonnet", "claude-sonnet-5-5", "anthropic", "/tmp", "workspace-write", 60, [], None, 0, RUNST, {}, p.default_logs())
    st.update(state="running", started_epoch=time.time(), started_at=run_record.rfc3339(int(time.time())), session_id="s1", **cfgless)
    rl.save_state(p, st)
    return p


def sleeper(n=30):
    pr = subprocess.Popen(["sleep", str(n)])
    time.sleep(0.1)
    return pr


class M1SendRefusesLiveSupervisor(unittest.TestCase):
    def test_send_on_terminal_round_with_live_supervisor_is_refused(self):
        d = tempfile.mkdtemp()
        pr = sleeper(); self.addCleanup(lambda: (pr.kill(), pr.wait()))
        p = mk_run(d, "a", state="succeeded", supervisor=rl.ident(pr.pid))
        rl.update_state(p, session_id="s1")
        with mock.patch.dict(os.environ, {"KIT_RUN_SETTLE_TIMEOUT": "0.3"}), mock.patch.object(rl, "spawn_supervisor") as sp, \
                mock.patch.object(rl, "_await_registration"):
            with self.assertRaises(rl.LifecycleError) as cm:
                rl.send(d, "a", "again", {"schema_version": 2})
        self.assertEqual(cm.exception.code, rl.EXIT_UNSETTLED)
        sp.assert_not_called()
        self.assertEqual(rl.read_json(p.state)["supervisor"]["pid"], pr.pid)              # identity NOT overwritten


class M2WaitRereadsCurrentRound(unittest.TestCase):
    def test_wait_does_not_return_a_stale_round_snapshot(self):
        d = tempfile.mkdtemp()
        a, b = sleeper(), sleeper(); self.addCleanup(lambda: [(x.kill(), x.wait()) for x in (a, b)])
        p = mk_run(d, "w", state="succeeded", supervisor=rl.ident(a.pid))
        r1 = rl.read_json(p.state)
        r2 = dict(r1, state="running", rounds=2, outcome=None, ended_epoch=None, ended_at=None, supervisor=rl.ident(b.pid))
        real, calls = rl.settled, {"n": 0}

        def flip(st):
            calls["n"] += 1
            if calls["n"] == 1:
                rl.save_state(p, r2)                                                      # round 2 starts while round 1 "settles"
                return True
            return real(st)
        with mock.patch.object(rl, "settled", side_effect=flip):
            code, st = rl.wait(d, "w", timeout=0.6)
        self.assertEqual((code, st["rounds"]), (rl.EXIT_WAIT_TIMEOUT, 2))                 # was: (0, round-1 snapshot)


class M3DeadLeaderLiveDescendants(unittest.TestCase):
    def _group_with_dead_leader(self):
        lead = subprocess.Popen(["sh", "-c", "sleep 60 & read x"], stdin=subprocess.PIPE, start_new_session=True)
        time.sleep(0.3)
        ag = rl.ident(lead.pid)
        lead.stdin.close(); lead.wait()
        self.addCleanup(lambda: rl.group_exists(lead.pid) and os.killpg(lead.pid, signal.SIGKILL))
        self.assertTrue(rl.group_exists(lead.pid))
        return lead.pid, ag

    def test_recovery_kills_a_live_descendant_group(self):
        pid, ag = self._group_with_dead_leader()
        d = tempfile.mkdtemp()
        p = running_run(d, "r", supervisor={"pid": 2 ** 22 - 3, "ticks": 1}, agent=ag)
        fin = rl.reconcile_orphan(d, "r", {})
        self.assertEqual(fin["state"], "lost")
        deadline = time.time() + 5
        while rl.group_exists(pid) and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(rl.group_exists(pid))                                            # was: descendants left running

    def test_gc_does_not_consider_an_unsettled_group_removable(self):
        pid, ag = self._group_with_dead_leader()
        d = tempfile.mkdtemp()
        p = mk_run(d, "g", state="succeeded", age_days=9)
        rl.update_state(p, agent=ag)
        pl = retention.plan(d, {}, older_than=1)
        self.assertEqual(pl["remove"], [])
        self.assertEqual([x["name"] for x in pl["kept_protected"]], ["g"])


class M4GcRecordInterleavings(unittest.TestCase):
    def test_new_incarnation_record_survives_recreation_plus_concurrent_trash_wipe(self):
        d = tempfile.mkdtemp()
        p = mk_run(d, "a", age_days=9)
        os.makedirs(os.path.join(d, "records"))
        json.dump({"generation": rl.read_json(p.state)["generation"]}, open(p.record, "w"))
        real = os.rename

        def rename(src, dst, *a, **k):
            real(src, dst, *a, **k)
            if src == p.dir:                                                              # name recreated while GC deletes
                q = mk_run(d, "a", age_days=0)
                json.dump({"generation": rl.read_json(q.state)["generation"], "new": True}, open(q.record, "w"))
            if src == p.record:                                                           # another GC wipes the shared trash right now
                shutil.rmtree(os.path.join(d, retention.TRASH), ignore_errors=True)
        with mock.patch.object(retention.os, "rename", side_effect=rename):
            r = retention.gc(d, {}, older_than=1, prune_records=True)
        self.assertEqual(r["removed"], ["a"])
        self.assertTrue(json.load(open(p.record)).get("new"))                             # was: new incarnation's record destroyed

    def test_foreign_generation_record_is_never_deleted(self):
        d = tempfile.mkdtemp()
        p = mk_run(d, "a", age_days=9)
        os.makedirs(os.path.join(d, "records"))
        json.dump({"generation": "someone-else", "keep": 1}, open(p.record, "w"))
        retention.gc(d, {}, older_than=1, prune_records=True)
        self.assertTrue(json.load(open(p.record)).get("keep"))


class M5MatcherErrorInLabeling(unittest.TestCase):
    def test_matcher_timeout_is_a_skipped_scan_violation_not_an_escape(self):
        d = tempfile.mkdtemp()
        p = running_run(d, "m")
        open(p.out(1, "stdout"), "w").write("hello")
        cfg = {"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "m"},
               "policy": {"secrets_policy": "deny-on-detect"}, "secrets": {"rules": [{"name": "corp", "pattern": "corp_[a-z]{8}"}]}}
        with mock.patch.object(secrets.subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 5)):
            fin = rl.finalize(d, "m", cfg, exit_code=0, stdout="")                        # was: RegexBudgetExceeded escaped
        self.assertEqual(fin["state"], "policy_violation")
        self.assertTrue(any(v["code"] == "secret-scan-skipped" for v in fin["violations"]))


class M6TokenNeverEchoedInNameErrors(unittest.TestCase):
    def test_every_bad_name_error_is_value_free(self):
        d = tempfile.mkdtemp()
        for bad in (GH + "\n", GH + " x", "a/" + GH, GH + "/../x", "x " + GH):
            for fn in (lambda: rl.Paths(d, bad), lambda: rl.load_state(d, bad),
                       lambda: rl.start(d, bad, "claude-code", "/tmp", __file__, {"schema_version": 2})):
                with self.assertRaises(rl.LifecycleError) as cm:
                    fn()
                self.assertNotIn(GH[:12], str(cm.exception))


class M7AuditTruncatesAfterRedacting(unittest.TestCase):
    def test_token_straddling_the_cut_leaves_no_prefix(self):
        d = tempfile.mkdtemp()
        for off in (84, 100, 110, 118, 119):
            audit.append(d, "start", "r", {"model": "m" * off + " " + GH + " tail"})
        raw = open(os.path.join(d, "audit", "audit.jsonl")).read()
        self.assertNotIn(GH[:8], raw)                                                     # was: prefix survived the 120-char cut


class M8RuleNamesAreValidated(unittest.TestCase):
    def test_token_shaped_or_unsafe_rule_names_are_refused_without_echo(self):
        for name in (GH, 'a"b', "a b", "x" * 41, "a\nb"):
            with self.assertRaises(ValueError) as cm:
                secrets.compile_rules([{"name": name, "pattern": "zzz"}])
            self.assertNotIn(GH[:12], str(cm.exception))
        out, found = secrets.redact_text("corp_abcdefgh", secrets.compile_rules([{"name": "corp.v-1_x", "pattern": "corp_[a-z]{8}"}]))
        self.assertEqual(found[0]["rule"], "corp.v-1_x")
        self.assertTrue(out.startswith("[REDACTED:corp.v-1_x:"))


class M9M14StrictResolvedConfig(unittest.TestCase):
    def _load(self, cfg):
        f = os.path.join(tempfile.mkdtemp(), "c.json")
        json.dump(dict(cfg, schema_version=2), open(f, "w"))
        return rl.load_config(f)

    def test_unknown_enum_value_is_an_error_not_off(self):
        for bad in ("DENY-ON-DETECT", "deny_on_detect", "", "none", 3, None.__class__.__name__):
            with self.assertRaises(rl.LifecycleError, msg=repr(bad)):
                self._load({"policy": {"secrets_policy": bad}})

    def test_unknown_keys_and_types_anywhere_are_errors(self):
        for cfg in ({"polcy": {}}, {"policy": {"x": 1}}, {"agents": {"typo": 1}}, {"hooks": {"fail_mode": "maybe"}},
                    {"retention": {"days": 0}}, {"secrets": {"rules": [{"name": "a", "pattern": "b", "extra": 1}]}},
                    {"models": ["a"]}, {"tags": "x"}, {"audit": {"max_bytes": "9"}}):
            with self.assertRaises(rl.LifecycleError, msg=repr(cfg)):
                self._load(cfg)
        self.assertEqual(self._load({"tier": "t", "models": {"t": "m"}, "policy": {"secrets_policy": "block"}})[0]["tier"], "t")

    def test_finalize_with_an_invalid_mode_fails_closed(self):
        d = tempfile.mkdtemp()
        p = running_run(d, "z")
        open(p.out(1, "stdout"), "w").write("hi")
        fin = rl.finalize(d, "z", {"policy": {"secrets_policy": "DENY-ON-DETECT"}}, exit_code=0, stdout="")
        self.assertIn(fin["state"], ("policy_violation",))                                # was: silently off -> succeeded
        self.assertTrue(any(v["code"] == "secret-scan-misconfigured" for v in fin["violations"]))


class M10MultiModelPricing(unittest.TestCase):
    def test_each_model_priced_separately_and_ceiling_enforced(self):
        from adapters import neutral
        d = tempfile.mkdtemp()
        p = running_run(d, "mm")
        M = 1000000
        tr = neutral.build("claude-code", [neutral.turn(0.0, "claude-haiku-5-5", {"input": M, "output": 0}),
                                           neutral.turn(1.0, "claude-opus-5-5", {"input": 5 * M, "output": 0})])
        cfg = {"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "claude-sonnet-5-5"}, "policy": {"max_cost_per_run": 1.0}}
        with mock.patch.object(type(adapters.get("claude-code")), "trace_for", return_value=tr):
            fin = rl.finalize(d, "mm", cfg, exit_code=0, stdout="")
        self.assertGreater(fin["cost"]["usd_high"], 19)                                   # 0.1 + 5*4 = 20.1, was 0.6 (first model for all)
        self.assertEqual(fin["state"], "failed")                                          # was: succeeded under a $1 ceiling

    def test_a_model_less_or_unpriced_turn_makes_cost_unknown(self):
        from adapters import neutral
        tr = neutral.build("claude-code", [neutral.turn(0.0, "claude-haiku-5-5", {"input": 5}), neutral.turn(1.0, None, {"input": 5})])
        self.assertEqual(rl.price_by_model({}, tr), (None, None))
        tr = neutral.build("claude-code", [neutral.turn(0.0, "claude-haiku-5-5", {"input": 5}), neutral.turn(1.0, "no-such-model", {"input": 5})])
        self.assertEqual(rl.price_by_model({}, tr), (None, None))


class M11LegacyTraceUsage(unittest.TestCase):
    T = {"schema_version": 2, "events": [{"kind": "turn", "usage": {"input": None}}],
         "summary": {"tokens": {"input": 5, "cache_creation": 0, "cache_read": 0, "output": 0}, "usage_known": True, "models": ["claude-sonnet-5-5"], "n_turns": 1}}

    def test_upgrader_does_not_count_garbage_usage_as_known(self):
        out, _ = upgrade.upgrade_trace(self.T)
        self.assertEqual((out["summary"]["usage_known"], out["summary"]["usage_complete"], out["summary"]["tokens"]), (False, False, None))

    def test_kit_cost_refuses_it(self):
        f = os.path.join(tempfile.mkdtemp(), "t.json")
        json.dump(self.T, open(f, "w"))
        r = subprocess.run([sys.executable, os.path.join(KIT, "bin", "kit-cost"), "--trace", f, "--json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)                            # was: 0, cost 0, price_verified true

    def test_kit_cost_refuses_nonfinite_tokens(self):
        r = subprocess.run([sys.executable, os.path.join(KIT, "bin", "kit-cost"), "--model", "claude-sonnet-5-5", "--tokens", '{"input": NaN}'],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


class M12GateTimestampsAndUnreadable(unittest.TestCase):
    def test_trailing_garbage_timestamp_is_not_a_time(self):
        self.assertIsNone(gate.parse_time("1970-01-01T00:16:40.not-a-timestamp"))
        self.assertIsNone(gate.parse_time("2026-01-01T00:00:00Zjunk"))
        self.assertIsNone(gate.parse_time(float("nan")))
        self.assertEqual(gate.parse_time("1970-01-01T00:16:40.5Z"), 1000.5)                 # 0.19.0: fractional seconds are kept

    def _cfg(self):
        return {"policy": {"eval_gate": {"min_pass_rate": 0.5, "suite": "s", "results_dir": "res"}}}

    def test_malformed_timestamp_result_denies(self):
        d = tempfile.mkdtemp(); os.makedirs(os.path.join(d, "res"))
        json.dump({"suite": "s", "tier": "t", "passed": 9, "total": 10, "pass_rate": 0.9, "finished_at": "1970-01-01T00:16:40.not-a-timestamp"},
                  open(os.path.join(d, "res", "a.json"), "w"))
        self.assertEqual([c for c, _ in gate.evaluate(self._cfg(), "t", "m", d, now=1000.0)], ["eval-gate-malformed"])

    def test_unreadable_result_cannot_be_masked_by_an_older_pass(self):
        d = tempfile.mkdtemp(); os.makedirs(os.path.join(d, "res"))
        gate.write_result(os.path.join(d, "res", "old.json"), "s", tier="t", passed=10, total=10, finished_at=time.time() - 10)
        self.assertEqual(gate.evaluate(self._cfg(), "t", "m", d), [])
        open(os.path.join(d, "res", "new.json"), "w").write('{"suite": "s", "tier": "t", "pass_rate": 0.')       # truncated newest result
        self.assertEqual([c for c, _ in gate.evaluate(self._cfg(), "t", "m", d)], ["eval-gate-malformed"])    # was: [] (old pass decided)


class M13M14HookFailClosed(unittest.TestCase):
    SCRIPT = os.path.join(KIT, "bin", "kit-hook-deny-tools")

    def _run_script(self, argv, stdin, patches=()):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as es:
            es.enter_context(mock.patch.object(sys, "argv", [self.SCRIPT] + argv))
            es.enter_context(mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin))))
            es.enter_context(contextlib.redirect_stdout(out)); es.enter_context(contextlib.redirect_stderr(err))
            for pt in patches:
                es.enter_context(pt)
            try:
                runpy.run_path(self.SCRIPT, run_name="__main__")
                code = 0
            except SystemExit as ex:
                code = ex.code
        return code, out.getvalue()

    def test_memory_error_while_loading_config_is_a_deny_decision(self):
        cf = os.path.join(tempfile.mkdtemp(), "c.json"); open(cf, "w").write('{"deny": []}')
        ev = json.dumps({"tool_name": "Bash", "tool_input": {}, "phase": "pre"}).encode()
        code, out = self._run_script(["--config", cf, "--exit-style", "exit2-blocks"], ev, [mock.patch("json.load", side_effect=MemoryError)])
        self.assertEqual(code, 2)                                                         # was: MemoryError escaped, no decision
        self.assertEqual(json.loads(out.strip().splitlines()[-1])["decision"], "deny")

    def test_guarded_main_turns_anything_into_a_deny(self):
        out = io.StringIO()
        for exc in (MemoryError, RecursionError, KeyError, ZeroDivisionError):
            out.truncate(0); out.seek(0)
            self.assertEqual(hc.guarded_main(mock.Mock(side_effect=exc), [], out, io.StringIO()), 2)
            self.assertEqual(json.loads(out.getvalue())["decision"], "deny")

    def test_malformed_config_types_deny_instead_of_iterating_characters(self):
        ev = {"tool_name": "Bash"}
        for conf in ({"deny": "Bash"}, {"deny": [1]}, {"allow": "*"}, {"default": "bogus"}, {"denny": []}, [], {"ask": {"a": 1}}):
            self.assertEqual(hc.decide_deny_tools(ev, conf)["decision"], "deny", conf)    # was: allow for {"deny": "Bash"}
        self.assertEqual(hc.decide_deny_tools(ev, {"deny": ["Bash"]})["decision"], "deny")
        self.assertEqual(hc.decide_deny_tools({"tool_name": "Read"}, {"deny": ["Bash"]})["decision"], "allow")

    def test_script_malformed_config_exit_code(self):
        cf = os.path.join(tempfile.mkdtemp(), "c.json"); open(cf, "w").write('{"deny": "Bash"}')
        ev = json.dumps({"tool_name": "Bash", "tool_input": {}, "phase": "pre"}).encode()
        code, out = self._run_script(["--config", cf, "--exit-style", "exit2-blocks"], ev)
        self.assertEqual(code, 2)


class M15FiniteNumbers(unittest.TestCase):
    def _rec(self, usd):
        rec = run_record.new_record("n", "x", "/", "2026-01-01T00:00:00Z")
        rec.update(tokens={"input": 1, "cache_creation": 0, "cache_read": 0, "output": 1}, usage_known=True, usage_complete=True)   # 0.20.0: a verified total needs complete usage
        rec["cost"] = {"usd": usd, "currency": "USD", "price_table": "t", "price_verified": True}
        return rec

    def test_record_with_nan_or_inf_is_invalid_and_never_written(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            rec = self._rec(bad)
            self.assertTrue(run_record.validate(rec))
            with self.assertRaises(ValueError):
                run_record.write_record(tempfile.mkdtemp(), rec)
        self.assertEqual(run_record.validate(self._rec(1.5)), [])

    def test_nan_in_a_record_file_is_rejected_on_read(self):
        doc = json.loads(json.dumps(self._rec(1.0)))
        doc["cost"]["usd"] = float("nan")
        with self.assertRaises(ValueError):
            run_record.read(doc)

    def test_writers_refuse_nan(self):
        with self.assertRaises(ValueError):
            rl.write_json_atomic(os.path.join(tempfile.mkdtemp(), "x.json"), {"a": float("nan")})
        self.assertIsNone(audit.clean_data({"count": float("nan")})["count"])

    def test_config_numbers_must_be_finite(self):
        for v in (float("nan"), float("inf")):
            with self.assertRaises(config.ConfigError):
                config.validate({"schema_version": 2, "policy": {"max_cost_per_run": v}})
            with self.assertRaises(config.ConfigError):
                config.validate({"schema_version": 2, "retention": {"days": v}})


class ABI5Durability(unittest.TestCase):
    def test_record_and_state_writers_fsync_the_file_and_the_directory(self):
        for write in (lambda d: run_record.write_record(d, run_record.new_record("n", "x", "/", "2026-01-01T00:00:00Z")),
                      lambda d: rl.write_json_atomic(os.path.join(d, "s.json"), {"a": 1}),
                      lambda d: gate.write_result(os.path.join(d, "g.json"), "s", tier="t")):
            d = tempfile.mkdtemp()
            kinds = []
            real = os.fsync
            def spy(fd):
                kinds.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
                return real(fd)
            with mock.patch.object(os, "fsync", side_effect=spy):
                write(d)
            self.assertIn("file", kinds)
            self.assertEqual(kinds[-1], "dir")                                            # was: no fsync at all in write_record

    def test_audit_head_and_checkpoint_are_durable_writes(self):
        d = tempfile.mkdtemp()
        kinds = []
        real = os.fsync
        with mock.patch.object(os, "fsync", side_effect=lambda fd: (kinds.append(stat.S_ISDIR(os.fstat(fd).st_mode)), real(fd))[1]):
            audit.append(d, "start", "r", {"adapter": "x"})
        self.assertIn(True, kinds)                                                        # HEAD replace is followed by a directory fsync

    def test_power_loss_contract_is_documented(self):
        t = open(os.path.join(KIT, "docs", "SECURITY-MODEL.md")).read()
        self.assertIn("Durability", t)
        self.assertIn("power loss", t.lower())


if __name__ == "__main__":
    unittest.main()
