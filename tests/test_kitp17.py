"""0.17.0: regression tests for independent re-review #3 (F14/ABI4a, F15-6, A1b, ABI3, N1-N8, R2, docs scope). Each test fails on
0.16.0 and passes on 0.17.0. Mock-only, no network. Run with `make adversarial`."""
import json, math, os, re, shutil, subprocess, sys, tempfile, threading, time, unittest, fcntl
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402
import adapters  # noqa: F401,E402
from adapters import claude_code_trace
from core import audit, gate, hook_contract as hc, resources, retention, run_lifecycle as rl, run_record, secrets
from test_retention import mk_run

GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
DENY = {"policy": {"secrets_policy": "deny-on-detect"}}
HOOK = os.path.join(KIT, "bin", "kit-hook-secret-scan")


def _run_dir(root="", name="r1"):
    root = root or tempfile.mkdtemp()
    p = rl.Paths(root, name)
    os.makedirs(p.dir)
    return root, p


class F14CancelAnyRound(unittest.TestCase):
    def test_cancel_refuses_zero_while_a_later_round_supervisor_is_alive(self):
        root, p = _run_dir(name="r")
        a = subprocess.Popen(["sleep", "30"]); b = subprocess.Popen(["sleep", "30"])
        self.addCleanup(lambda: [x.kill() or x.wait() for x in (a, b)])
        time.sleep(0.1)
        base = dict(name="r", adapter="x", rounds=1, created_epoch=0, agent=None)
        r1_running = dict(base, state="running", supervisor=rl.ident(a.pid))
        r1_done = dict(base, state="cancelled", supervisor=None)
        r2_done = dict(base, state="failed", rounds=2, supervisor=rl.ident(b.pid))       # terminal round 2, supervisor STILL alive
        disk = {"st": r1_running}

        def fake_wait(*a, **k):
            disk["st"] = r2_done
            return 0, r1_done
        with mock.patch.object(rl, "nested_guard"), mock.patch.object(rl, "read_json", side_effect=lambda *a, **k: disk["st"]), \
                mock.patch.object(rl, "wait", side_effect=fake_wait), mock.patch.object(rl.kit_audit, "safe_append"):
            with self.assertRaises(rl.LifecycleError) as cm:
                rl.cancel(root, "r", {}, timeout=0.6)
        self.assertEqual(cm.exception.code, rl.EXIT_UNSETTLED)                           # was: returned (0, r2_done)


class F156UsageUnknown(unittest.TestCase):
    def _parse(self, usage):
        d = tempfile.mkdtemp()
        f = os.path.join(d, "t.jsonl")
        line = {"type": "assistant", "timestamp": "2026-01-01T00:00:00Z", "message": {"id": "m1", "model": "claude-sonnet-5-5", "content": [], "usage": usage}}
        open(f, "w").write(json.dumps(line) + "\n")
        return claude_code_trace.trace(f)["summary"]

    def test_null_or_unrecognized_buckets_are_unknown_not_zero_complete(self):
        for u in ({"input_tokens": None}, {"foo": 5}, {"input_tokens": "x", "output_tokens": -3}, {"output_tokens": True}, {"input_tokens": float("nan")}):
            s = self._parse(u)
            self.assertEqual((s["usage_known"], s["usage_complete"], s["tokens"]), (False, False, None), u)

    def test_real_buckets_still_known_and_missing_bucket_is_zero_inside_a_reported_turn(self):
        s = self._parse({"input_tokens": 7})
        self.assertEqual((s["usage_known"], s["usage_complete"], s["tokens"]["input"], s["tokens"]["output"]), (True, True, 7, 0))

    def test_neutral_builder_same_rule(self):
        from adapters import neutral
        self.assertIsNone(neutral.turn(0.0, "m", {"input": None, "output": "x"})["usage"])
        self.assertIsNone(neutral.turn(0.0, "m", {"mystery": 4})["usage"])


class A1bOldestSegmentDeletion(unittest.TestCase):
    def test_deleting_oldest_segment_does_not_let_compact_launder_it(self):
        root = tempfile.mkdtemp()
        for i in range(3):
            audit.append(root, "start", "r%d" % i, {"adapter": "a"}, now=1000 + i)
        audit.rotate(root)
        for i in range(3):
            audit.append(root, "start", "s%d" % i, {"adapter": "a"}, now=1010 + i)
        audit.rotate(root)
        audit.append(root, "start", "tail", {"adapter": "a"}, now=1100)
        d = audit.audit_dir(root)
        self.assertTrue(audit.verify(root, strict=True)["ok"])
        os.unlink(os.path.join(d, "audit.000001.jsonl"))                                 # delete the OLDEST segment
        self.assertFalse(audit.verify(root, strict=True)["ok"])
        out = audit.compact(root, 1, now=time.time() + 10 * 86400)
        self.assertIn("error", out)
        self.assertEqual(out["pruned"], [])
        self.assertFalse(os.path.exists(os.path.join(d, audit.CHECKPOINT)))              # no checkpoint advanced
        self.assertFalse(audit.verify(root, strict=True)["ok"])                          # was: strict verify flipped to passing


class ABI3PartialCost(unittest.TestCase):
    def test_partial_usage_record_has_null_cost_and_price_unverified(self):
        root, p = _run_dir(name="pc")
        st = rl._new_state("pc", "claude-code", "sonnet", "claude-sonnet-5-5", "anthropic", "/tmp", "workspace-write", 60, [], None, 0,
                           {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}, {}, p.default_logs())
        st.update(state="running", started_epoch=time.time(), started_at=run_record.rfc3339(int(time.time())), session_id="s1")
        rl.save_state(p, st)
        U = {"input": 1000, "cache_creation": 0, "cache_read": 0, "output": 500}
        from adapters import neutral
        tr = neutral.build("claude-code", [neutral.turn(0.0, "claude-sonnet-5-5", U), neutral.turn(1.0, "claude-sonnet-5-5", None)])
        tr["source"] = "claude-code"
        with mock.patch.object(type(adapters.get("claude-code")), "trace_for", return_value=tr):
            fin = rl.finalize(root, "pc", {"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "claude-sonnet-5-5"}}, exit_code=0, stdout="")
        rec = json.load(open(p.record))
        self.assertTrue(rec["usage_known"] and not rec["usage_complete"])
        self.assertIsNone(rec["cost"]["usd"])                                            # was: a number with price_verified=true
        self.assertFalse(rec["cost"]["price_verified"])

    def test_complete_usage_may_still_be_priced(self):
        root, p = _run_dir(name="cc")
        st = rl._new_state("cc", "claude-code", "sonnet", "claude-sonnet-5-5", "anthropic", "/tmp", "workspace-write", 60, [], None, 0,
                           {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}, {}, p.default_logs())
        st.update(state="running", started_epoch=time.time(), started_at=run_record.rfc3339(int(time.time())), session_id="s1")
        rl.save_state(p, st)
        U = {"input": 1000, "cache_creation": 0, "cache_read": 0, "output": 500}
        from adapters import neutral
        tr = neutral.build("claude-code", [neutral.turn(0.0, "claude-sonnet-5-5", U)])
        with mock.patch.object(type(adapters.get("claude-code")), "trace_for", return_value=tr):
            rl.finalize(root, "cc", {"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "claude-sonnet-5-5"}}, exit_code=0, stdout="")
        rec = json.load(open(p.record))
        self.assertTrue(rec["usage_complete"])
        self.assertEqual(rec["cost"]["price_verified"], rec["cost"]["usd"] is not None)


class N1HookFuzz(unittest.TestCase):
    def run_hook(self, data, *args, env=None):
        e = dict(os.environ, **(env or {}))
        r = subprocess.run([sys.executable, HOOK] + list(args), input=data, capture_output=True, env=e, timeout=60)
        return r

    def check(self, data, style="neutral", mode="closed"):
        args = ["--exit-style", style] + (["--fail-mode", mode] if mode != "closed" else [])
        r = self.run_hook(data, *args)
        self.assertNotIn(r.returncode, (1, -9), r.stderr[-300:])                          # never an uncaught crash
        d = json.loads(r.stdout)
        self.assertEqual(hc.validate_decision(d), [])
        if mode == "closed":
            self.assertEqual(d["decision"], "deny")
            self.assertEqual(r.returncode, 2 if style == "exit2-blocks" else 0)
        else:
            self.assertEqual((d["decision"], r.returncode), ("allow", 0))
        return d

    def bad_inputs(self):
        tok = GH
        deep = '{"tool_name":"x","phase":"pre","run":null,"tool_input":' + '{"a":' * 992 + '"%s"' % tok + "}" * 992 + "}"
        yield deep.encode()
        yield ('{"tool_name":"x","phase":"pre","run":null,"tool_input":' + "[" * 200000 + "]" * 200000 + "}").encode()
        yield b'{"tool_name":"x","phase":"pre","run":null,"tool_input":{"a":"' + b"A" * (2 * 1024 * 1024) + b'"}}'
        yield b'{"tool_name":"x","phase":"pre","run":null,"tool_input":{"a":"\xff\xfe\x80"}}'
        yield b"[1,2,3]"
        yield b'"just a string"'
        yield b"null"
        yield b""
        yield b"\x00\x01\x02"

    def test_never_crashes_and_fails_closed_in_both_styles(self):
        for data in self.bad_inputs():
            for style in ("neutral", "exit2-blocks"):
                self.check(data, style)

    def test_fail_open_is_explicit_only(self):
        for data in list(self.bad_inputs())[:4]:
            self.check(data, "exit2-blocks", "open")

    def test_deep_event_with_token_never_leaks_the_token(self):
        deep = '{"tool_name":"x","phase":"pre","run":null,"tool_input":' + '{"a":' * 992 + '"%s"' % GH + "}" * 992 + "}"
        r = self.run_hook(deep.encode(), "--exit-style", "exit2-blocks")
        self.assertEqual(r.returncode, 2)
        self.assertNotIn(GH.encode(), r.stdout + r.stderr)

    def test_normal_events_unchanged(self):
        ok = json.dumps({"tool_name": "x", "phase": "pre", "run": None, "tool_input": {"a": "hello"}}).encode()
        self.assertEqual(self.run_hook(ok).returncode, 0)
        bad = json.dumps({"tool_name": "x", "phase": "pre", "run": None, "tool_input": {"a": GH}}).encode()
        r = self.run_hook(bad, "--exit-style", "exit2-blocks")
        self.assertEqual(r.returncode, 2)

    def test_internal_error_in_policy_is_a_decision_not_a_crash(self):
        import io
        out, err = io.StringIO(), io.StringIO()
        ev = json.dumps({"tool_name": "x", "phase": "pre", "run": None, "tool_input": {}})
        rc = hc.reference_hook_main(lambda e: 1 / 0, io.StringIO(ev), out, err, "exit2-blocks", "closed")
        self.assertEqual((rc, json.loads(out.getvalue())["decision"]), (2, "deny"))

    def test_deny_tools_hook_also_bounded(self):
        d = tempfile.mkdtemp(); cfg = os.path.join(d, "c.json"); json.dump({"deny": ["Bash"]}, open(cfg, "w"))
        deep = b'{"tool_name":"x","phase":"pre","run":null,"tool_input":' + b'{"a":' * 5000 + b"1" + b"}" * 5000 + b"}"
        r = subprocess.run([sys.executable, os.path.join(KIT, "bin", "kit-hook-deny-tools"), "--config", cfg, "--exit-style", "exit2-blocks"],
                           input=deep, capture_output=True)
        self.assertEqual(r.returncode, 2)


class N2AuditRotateLock(unittest.TestCase):
    def test_rotate_waits_for_the_audit_lock(self):
        root = tempfile.mkdtemp()
        audit.append(root, "start", "r", {})
        d = audit.audit_dir(root)
        done = threading.Event()
        with open(os.path.join(d, ".lock"), "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            t = threading.Thread(target=lambda: (audit.rotate(root), done.set()))
            t.start()
            self.assertFalse(done.wait(0.5))                                              # was: rotated without the lock
            fcntl.flock(lk, fcntl.LOCK_UN)
        t.join(5)
        self.assertTrue(done.is_set())

    def test_interleaved_append_and_rotate_never_lose_a_segment(self):
        root = tempfile.mkdtemp()
        N, T = 25, 6
        def worker(k):
            for i in range(N):
                audit.append(root, "start", "w%d" % k, {"count": i})
                if i % 3 == 0:
                    audit.rotate(root)
        ts = [threading.Thread(target=worker, args=(k,)) for k in range(T)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len(audit.read(root)), N * T)
        v = audit.verify(root, strict=True)
        self.assertTrue(v["ok"], v["errors"][:3])

    def test_multiprocess_rotation_unique_names(self):
        root = tempfile.mkdtemp()
        code = ("import sys; sys.path.insert(0, %r); from core import audit\nr=sys.argv[1]\n"
                "for i in range(15):\n audit.append(r,'start','p',{'count':i})\n if i%%2==0: audit.rotate(r)\n") % KIT
        ps = [subprocess.Popen([sys.executable, "-c", code, root]) for _ in range(4)]
        [p.wait() for p in ps]
        self.assertEqual(len(audit.read(root)), 60)
        self.assertTrue(audit.verify(root, strict=True)["ok"])

    def test_rotate_never_overwrites_an_existing_destination(self):
        root = tempfile.mkdtemp()
        audit.append(root, "start", "r", {})
        d = audit.audit_dir(root)
        with mock.patch.object(audit.os, "listdir", return_value=[]):                     # stale listing: wants audit.000001.jsonl
            open(os.path.join(d, "audit.000001.jsonl"), "w").write("KEEP\n")
            dst = audit.rotate(root)
        self.assertNotEqual(os.path.basename(dst), "audit.000001.jsonl")
        self.assertEqual(open(os.path.join(d, "audit.000001.jsonl")).read(), "KEEP\n")


class N3AuditIdentifiers(unittest.TestCase):
    def test_token_shaped_run_id_is_opaque_in_audit(self):
        root = tempfile.mkdtemp()
        e = audit.append(root, "start", GH, {"adapter": "claude-code"})
        blob = open(os.path.join(audit.audit_dir(root), "audit.jsonl")).read()
        self.assertNotIn(GH, blob); self.assertNotIn(GH[:10], blob)
        self.assertTrue(e["run"].startswith("run-"))
        self.assertTrue(audit.verify(root)["ok"])

    def test_plain_run_ids_stay_readable_and_bad_stay_marked(self):
        root = tempfile.mkdtemp()
        self.assertEqual(audit.append(root, "start", "my-run.1", {})["run"], "my-run.1")
        self.assertEqual(audit.append(root, "start", "bad name!", {})["run"], "[bad-name]")

    def test_start_rejects_token_shaped_run_name_without_echoing_it(self):
        root = tempfile.mkdtemp(); t = os.path.join(root, "t.txt"); open(t, "w").write("x")
        with self.assertRaises(rl.LifecycleError) as cm:
            rl.start(root, GH, "claude-code", root, t, {})
        self.assertNotIn(GH[:10], str(cm.exception))
        self.assertFalse(os.path.exists(os.path.join(root, "runs", GH)))


class N4GateFiniteDomain(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.now = time.time()
        self.cfg = {"policy": {"eval_gate": {"suite": "s", "min_pass_rate": 0.9}}}
        os.makedirs(gate.results_dir(self.cfg, self.root))

    def put(self, **kw):
        r = {"schema_version": 1, "suite": "s", "tier": "haiku", "finished_at": self.now - 60}
        r.update(kw)
        json.dump(r, open(os.path.join(gate.results_dir(self.cfg, self.root), "r%d.json" % len(os.listdir(gate.results_dir(self.cfg, self.root)))), "w"))

    def codes(self):
        return [c for c, _ in gate.evaluate(self.cfg, "haiku", "m", self.root, self.now)]

    def test_each_malformed_shape_denies(self):
        shapes = [dict(pass_rate=float("nan")), dict(pass_rate=2), dict(pass_rate=-0.1), dict(pass_rate=float("inf")),
                  dict(passed=True, total=True), dict(passed=5, total=-1), dict(passed=-1, total=10), dict(passed=11, total=10),
                  dict(passed=float("nan"), total=10), dict(pass_rate=1.0, passed=1, total=10), dict(pass_rate="1"), dict(pass_rate=None)]
        for sh in shapes:
            d = gate.results_dir(self.cfg, self.root)
            for f in os.listdir(d):
                os.unlink(os.path.join(d, f))
            self.put(**sh)
            self.assertTrue(self.codes(), sh)                                              # was: [] (allowed) for NaN / 2 / booleans

    def test_malformed_newest_is_not_masked_by_an_older_pass(self):
        self.put(passed=20, total=20, finished_at=self.now - 3600)
        self.assertEqual(self.codes(), [])
        self.put(pass_rate=float("nan"), finished_at=self.now - 10)
        self.assertEqual(self.codes(), ["eval-gate-malformed"])

    def test_non_finite_threshold_denies(self):
        self.put(passed=20, total=20)
        for bad in (float("nan"), 2, -1):
            cfg = {"policy": {"eval_gate": {"suite": "s", "min_pass_rate": bad}}}
            self.assertEqual([c for c, _ in gate.evaluate(cfg, "haiku", "m", self.root, self.now)], ["eval-gate-misconfigured"])

    def test_valid_results_still_pass(self):
        self.put(passed=19, total=20)
        self.assertEqual(self.codes(), [])
        self.put(pass_rate=0.95, passed=19, total=20)
        self.assertEqual(self.codes(), [])


class N5GcGeneration(unittest.TestCase):
    def test_recreated_run_keeps_its_record_when_gc_prunes_the_old_one(self):
        d = tempfile.mkdtemp()
        p = mk_run(d, "a", age_days=9)
        os.makedirs(os.path.join(d, "records"))
        g1 = rl.read_json(p.state)["generation"]
        json.dump({"generation": g1}, open(p.record, "w"))
        real = os.rename
        def rename(src, dst, *a, **k):
            real(src, dst, *a, **k)
            if src == p.dir:                                                              # the name is recreated while GC is deleting
                q = mk_run(d, "a", age_days=0)
                json.dump({"generation": rl.read_json(q.state)["generation"], "new": True}, open(q.record, "w"))
        with mock.patch.object(retention.os, "rename", side_effect=rename):
            r = retention.gc(d, {}, older_than=1, prune_records=True)
        self.assertEqual(r["removed"], ["a"])
        self.assertTrue(os.path.isdir(os.path.join(d, "runs", "a")))
        self.assertTrue(json.load(open(p.record)).get("new"))                             # was: the NEW run's record was deleted

    def test_old_record_still_pruned_and_generation_mismatch_at_remove_skips(self):
        d = tempfile.mkdtemp()
        p = mk_run(d, "a", age_days=9)
        os.makedirs(os.path.join(d, "records"))
        json.dump({"generation": rl.read_json(p.state)["generation"]}, open(p.record, "w"))
        pl = retention.plan(d, {}, older_than=1)
        g = pl["remove"][0]["generation"]
        self.assertTrue(g)
        ok, why = retention._remove_one(d, "a", True, "some-other-generation")
        self.assertFalse(ok); self.assertIn("recreated", why)
        self.assertTrue(os.path.isdir(p.dir))
        self.assertEqual(retention._remove_one(d, "a", True, g), (True, None))
        self.assertFalse(os.path.exists(p.record))

    def test_generation_is_unique_per_incarnation_and_in_record(self):
        a = rl._new_state("n", "x", None, None, None, "/", "read-only", 1, [], None, 0, {}, {}, "/l")
        b = rl._new_state("n", "x", None, None, None, "/", "read-only", 1, [], None, 0, {}, {}, "/l")
        self.assertNotEqual(a["generation"], b["generation"])
        self.assertIn("generation", run_record.new_record("n", "x", "/", "2026-01-01T00:00:00Z"))


class R2ClaimsGeneration(unittest.TestCase):
    def test_a_reused_name_with_a_new_generation_cannot_inherit_the_claim(self):
        root = tempfile.mkdtemp()
        self.assertTrue(rl.claim_session(root, "a", "codex", "s1", "gen1"))
        self.assertTrue(rl.claim_session(root, "a", "codex", "s1", "gen1"))
        self.assertFalse(rl.claim_session(root, "a", "codex", "s1", "gen2"))              # was: True (same name)
        self.assertFalse(rl.claim_session(root, "b", "codex", "s1", "gen1"))


class N6RegexBudget(unittest.TestCase):
    EVIL = r"(a+)+$"

    def test_static_check_rejects_catastrophic_shapes(self):
        for pat in (self.EVIL, r"(a*)*", r"(a|a)*b", r"(a|aa)+$", r"((a)+)+", r"(\w+)\1"):
            with self.assertRaises(ValueError, msg=pat):
                secrets.compile_rules([{"name": "x", "pattern": pat}])
        secrets.compile_rules([{"name": "ok", "pattern": r"corp_[a-z0-9]{20,}"}, {"name": "ok2", "pattern": r"\bfoo(?:bar)?[0-9]{4}\b"}])

    def test_reviewer_pattern_at_length_40_plus_finishes_within_budget(self):
        d = tempfile.mkdtemp(); f = os.path.join(d, "a.log")
        open(f, "w").write("a" * 60 + "!")
        import re
        rules = secrets.compile_rules() + [("evil", re.compile(self.EVIL))]              # bypass the static check: simulate a missed shape
        with mock.patch.object(secrets, "REGEX_BUDGET_S", 1.0):
            t = time.time()
            res = secrets.scan_files([f], rules)
        self.assertLess(time.time() - t, 4.0)
        self.assertEqual(res["unscanned"][0]["reason"], "regex-budget-exceeded")
        self.assertEqual(res["skipped"], [f])

    def test_budget_exceeded_denies_under_deny_on_detect(self):
        import re
        root, p = _run_dir()
        open(os.path.join(p.dir, "stdout.1.log"), "w").write("a" * 60 + "!")
        cfg = dict(DENY, secrets={"rules": [{"name": "evil", "pattern": self.EVIL}]})
        st = {"violations": []}
        mode, n, skipped = rl.secret_scan(root, "r1", cfg, st, p)                         # static check rejects it: misconfigured => skipped
        self.assertGreaterEqual(skipped, 1)
        self.assertEqual(st["violations"][0]["code"], "secret-scan-misconfigured")
        rules = secrets.compile_rules() + [("evil", re.compile(self.EVIL))]
        st = {"violations": []}
        with mock.patch.object(secrets, "REGEX_BUDGET_S", 0.5), mock.patch.object(secrets, "compile_rules", return_value=rules):
            mode, n, skipped = rl.secret_scan(root, "r1", cfg, st, p)
        self.assertGreaterEqual(skipped, 1)
        self.assertEqual(st["violations"][0]["code"], "secret-scan-skipped")

    def test_builtin_and_custom_rules_still_redact(self):
        rules = secrets.compile_rules([{"name": "corp", "pattern": r"corp_[a-z]{8}"}])
        out, found = secrets.redact_text("x corp_abcdefgh y " + GH, rules)
        self.assertEqual(sorted(f["rule"] for f in found), ["corp", "github-token"])
        self.assertNotIn("corp_abcdefgh", out); self.assertNotIn(GH, out)


class N7RedactionWriteFailure(unittest.TestCase):
    def test_permission_error_on_rewrite_is_an_unredacted_violation(self):
        d = tempfile.mkdtemp(); f = os.path.join(d, "a.log")
        open(f, "w").write("t " + GH)
        with mock.patch.object(secrets, "_write_atomic", side_effect=PermissionError):
            res = secrets.scan_files([f])                                                  # was: PermissionError escaped
        self.assertEqual(res["unscanned"], [{"file": f, "reason": "redaction-failed"}])
        self.assertEqual(len(res["findings"]), 1)

    def test_finalization_still_reaches_a_terminal_state(self):
        root, p = _run_dir(name="rw")
        st = rl._new_state("rw", "claude-code", "sonnet", "m", "p", "/tmp", "workspace-write", 60, [], None, 0,
                           {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}, {}, p.default_logs())
        st.update(state="running", started_epoch=time.time(), started_at=run_record.rfc3339(int(time.time())))
        rl.save_state(p, st)
        open(p.out(1, "stdout"), "w").write("leak " + GH)
        with mock.patch.object(secrets, "_write_atomic", side_effect=PermissionError):
            fin = rl.finalize(root, "rw", {"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "m"}, "policy": {"secrets_policy": "deny-on-detect"}},
                              exit_code=0, stdout="")
        self.assertEqual(fin["state"], "policy_violation")
        self.assertEqual(rl.read_json(p.state)["state"], "policy_violation")
        self.assertTrue(any(v["code"] == "secret-scan-skipped" for v in fin["violations"]))


class N8Packaging(unittest.TestCase):
    def test_script_resolves_from_the_interpreter_prefix_not_the_package_dir(self):
        prefix = tempfile.mkdtemp(); site = os.path.join(prefix, "lib", "site-packages"); b = os.path.join(prefix, "bin")
        os.makedirs(site); os.makedirs(b)
        for pkg in ("core", "adapters", "providers", "schemas"):
            shutil.copytree(os.path.join(KIT, pkg), os.path.join(site, pkg), ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(os.path.join(KIT, "bin", "mock-agent"), os.path.join(b, "mock-agent"))
        os.symlink(sys.executable, os.path.join(b, "python3"))
        code = "import sys; sys.path.insert(0, %r); from core import resources; print(resources.script('mock-agent')); print(resources.generic_mapping_path())" % site
        r = subprocess.run([os.path.join(b, "python3"), "-I", "-c", code], capture_output=True, text=True, cwd=prefix)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = r.stdout.split("\n")
        self.assertEqual(os.path.realpath(got[0]), os.path.realpath(os.path.join(b, "mock-agent")))     # prefix bin, NOT site-packages/bin
        self.assertTrue(os.path.isfile(got[1]) and got[1].startswith(site))                              # packaged data, not deployments/

    def test_missing_script_is_a_clear_error(self):
        with self.assertRaises(FileNotFoundError):
            resources.script("no-such-kit-tool-xyz")

    def test_packaged_mapping_equals_the_example_and_is_declared_package_data(self):
        a = open(resources.generic_mapping_path()).read()
        self.assertEqual(a, open(os.path.join(KIT, "deployments", "example", "generic-mapping.json")).read())
        self.assertIn("generic-mapping.json", open(os.path.join(KIT, "pyproject.toml")).read())

    def test_install_check_runs_conformance_and_a_lifecycle_from_the_installed_copy(self):
        s = open(os.path.join(KIT, "scripts", "install-check.sh")).read()
        self.assertIn('"$B/kit-conformance"', s)
        self.assertIn('"$B/kit-run" --state-dir', s)
        self.assertNotIn("$K/deployments/example/run/scenarios", s)                      # scenario generated inside the clean venv dir


class DocsScope(unittest.TestCase):
    def test_guarantee_scope_is_stated(self):
        for f in ("COMPATIBILITY.md", "STABILITY.md"):
            t = open(os.path.join(KIT, "docs", f)).read()
            self.assertRegex(t, r"(?is)1\.0 (scope|guarantee).{0,400}claude-code`? adapter.{0,200}core")
            self.assertRegex(t, r"(?is)UNVERIFIED.{0,200}mock-only.{0,600}EXCLUDED|EXCLUDED.{0,300}UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
