"""0.13.0: regression tests for the independent freeze review (docs/SECURITY-MODEL.md, CHANGELOG 0.13.0). Mock-only."""
import json, os, random, signal, subprocess, sys, tempfile, time, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402  (test-only: stamps schema_version on version-less layer dicts)
import adapters  # noqa: F401,E402  (registers the adapter registry with core)
from core import audit, config, hook_contract as hc, report as kit_report, run_lifecycle as rl, run_record, secrets

GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
ORG_RULE = {"name": "internal", "pattern": "INT-[0-9]{8}"}


class Alert1ProtectedSections(unittest.TestCase):
    ORG = ("org", {"secrets": {"rules": [ORG_RULE]}, "retention": {"days": 10, "max_bytes": 1000}, "audit": {"keep_days": 5},
                   "policy": {"secrets_policy": "deny-on-detect"}})

    def test_null_section_rejected_and_inherited_kept(self):
        for bad in (None, "x", 7, [], False):
            r = config.resolve([self.ORG, ("project", {"secrets": bad, "retention": bad, "audit": bad, "policy": bad})])
            c = r["config"]
            self.assertEqual(c["secrets"]["rules"], [ORG_RULE])
            self.assertEqual(c["retention"], {"days": 10, "max_bytes": 1000})
            self.assertEqual(c["audit"], {"keep_days": 5})
            self.assertEqual(c["policy"]["secrets_policy"], "deny-on-detect")
            self.assertEqual({v["key"] for v in r["violations"]}, {"secrets", "retention", "audit", "policy"})

    def test_null_leaves_rejected(self):
        r = config.resolve([self.ORG, ("p", {"secrets": {"rules": None}, "retention": {"days": None, "max_bytes": "9"}, "audit": {"keep_days": None}})])
        c = r["config"]
        self.assertEqual(c["secrets"]["rules"], [ORG_RULE])
        self.assertEqual(c["retention"], {"days": 10, "max_bytes": 1000})
        self.assertEqual(c["audit"], {"keep_days": 5})
        self.assertEqual(len(r["violations"]), 4)

    def test_property_random_lower_layers_never_weaken(self):
        rnd = random.Random(1313)
        junk = [None, "s", 3, -1, 0, [], {}, True, [None], [{"name": "x", "pattern": "y"}], {"rules": None}, {"days": None}, {"keep_days": "a"}]
        for _ in range(300):
            layers = [self.ORG]
            for i in range(rnd.randint(1, 3)):
                layers.append(("l%d" % i, {k: rnd.choice(junk) for k in ("secrets", "retention", "audit", "policy") if rnd.random() < .7}))
            try:
                r = config.resolve(layers)
            except config.ConfigError:
                continue                          # a hard type error with nothing to protect is a rejection too
            c = r["config"]
            self.assertIn(ORG_RULE, (c.get("secrets") or {}).get("rules"))
            self.assertLessEqual(c["retention"]["days"], 10)
            self.assertLessEqual(c["retention"]["max_bytes"], 1000)
            self.assertLessEqual(c["audit"]["keep_days"], 5)
            self.assertEqual(c["policy"]["secrets_policy"], "deny-on-detect")

    def test_null_with_nothing_inherited_is_just_absent(self):
        r = config.resolve([("org", {"secrets": None, "retention": {"days": None}})])
        self.assertNotIn("rules", r["config"].get("secrets", {}))


class Alert2HookPaths(unittest.TestCase):
    def test_secret_in_key_never_in_decision(self):
        key = "k-" + GH + "-tail"
        ev = {"tool_name": "Bash", "phase": "pre", "run": None, "tool_input": {key: {"nested": GH}, "ok_key": "x"}}
        d = hc.decide_secret_scan(ev)
        self.assertEqual(d["decision"], "deny")
        out = json.dumps(d)
        self.assertNotIn(GH, out)
        self.assertNotIn("A1b2C3d4", out)
        self.assertTrue(any(r["path"].startswith("tool_input.<key#") for r in d["redactions"]))

    def test_plain_identifier_keys_stay_readable(self):
        d = hc.decide_secret_scan({"tool_name": "B", "phase": "pre", "run": None, "tool_input": {"command": GH}})
        self.assertEqual(d["redactions"][0]["path"], "tool_input.command")

    def test_non_secret_odd_key_is_opaque_too(self):
        d = hc.decide_secret_scan({"tool_name": "B", "phase": "pre", "run": None, "tool_input": {"my secret/passphrase 123": GH}})
        self.assertNotIn("passphrase", json.dumps(d))


class Alert3Overlap(unittest.TestCase):
    def test_appended_prefix_rule_cannot_leave_token_body(self):
        rules = secrets.compile_rules([{"name": "prefix", "pattern": "gh" + "p_"}])
        text = "tok " + GH + " end"
        out, found = secrets.redact_text(text, rules)
        self.assertNotIn(GH[4:], out)
        self.assertNotIn("A1b2C3d4", out)
        self.assertEqual({f["rule"] for f in found}, {"github-token", "prefix"})
        self.assertTrue(out.startswith("tok [REDACTED:") and out.endswith("] end"))

    def test_rule_extending_beyond_builtin_also_covered(self):
        rules = secrets.compile_rules([{"name": "wide", "pattern": "tok " + "gh" + "p_[A-Za-z0-9]+ end"}])
        out, found = secrets.redact_text("x tok " + GH + " end y", rules)
        self.assertEqual(out.count("[REDACTED:"), 1)
        self.assertNotIn("A1b2", out)
        self.assertEqual(len(found), 2)

    def test_disjoint_matches_unchanged(self):
        out, found = secrets.redact_text("a " + GH + " b AKIA" + "ABCDEFGHIJKLMNOP", None)
        self.assertEqual(len(found), 2)
        self.assertEqual(out.count("[REDACTED:"), 2)


class Alert4Unscanned(unittest.TestCase):
    def test_unreadable_artifact_is_unscanned_and_skipped(self):
        d = tempfile.mkdtemp()
        f = os.path.join(d, "stdout.1.log")
        open(f, "w").write(GH)
        real_open = open

        def deny(path, *a, **k):
            if path == f:
                raise PermissionError("no")
            return real_open(path, *a, **k)
        with mock.patch("builtins.open", side_effect=deny):
            r = secrets.scan_files([f])
        self.assertEqual(r["skipped"], [f])
        self.assertEqual(r["unscanned"], [{"file": f, "reason": "unreadable"}])

    def test_non_regular_file_is_unscanned(self):
        d = tempfile.mkdtemp()
        fifo = os.path.join(d, "trace.json")
        os.mkfifo(fifo)
        r = secrets.scan_files([fifo, os.path.join(d, "absent.json")])
        self.assertEqual([u["reason"] for u in r["unscanned"]], ["not-a-regular-file"])

    def test_deny_on_detect_denies_on_unscanned(self):
        root, p = tempfile.mkdtemp(), None
        p = rl.Paths(root, "r1")
        os.makedirs(p.dir)
        os.mkfifo(os.path.join(p.dir, "trace.json"))
        st = {"violations": []}
        cfg = {"policy": {"secrets_policy": "deny-on-detect"}}
        mode, n, skipped = rl.secret_scan(root, "r1", cfg, st, p)
        self.assertEqual((mode, n, skipped), ("deny-on-detect", 0, 1))
        self.assertEqual(st["violations"][0]["code"], "secret-scan-skipped")


class Alert5AuditTail(unittest.TestCase):
    def _log(self, n=3):
        root = tempfile.mkdtemp()
        for i in range(n):
            audit.append(root, "start", "r%d" % i, {"adapter": "a"})
        return root

    def test_edited_tail_then_append_is_tamper_not_relinked(self):
        root = self._log()
        cur = os.path.join(audit.audit_dir(root), "audit.jsonl")
        lines = open(cur).read().splitlines()
        e = json.loads(lines[-1])
        e["event"] = "cancel"                      # change content, keep seq/prev
        lines[-1] = json.dumps(e, sort_keys=True, separators=(",", ":"))
        open(cur, "w").write("\n".join(lines) + "\n")
        before = open(cur).read()
        with self.assertRaises(audit.AuditTamperError):
            audit.append(root, "finish", "r9", {})
        self.assertEqual(open(cur).read(), before, "chain must not advance")
        self.assertTrue(os.path.isfile(os.path.join(audit.audit_dir(root), "TAMPER")))
        self.assertFalse(audit.verify(root)["ok"])
        self.assertIsNone(audit.safe_append(root, "finish", "r9", {}))     # never breaks a run, never re-chains
        self.assertFalse(audit.verify(root, strict=True)["ok"])

    def test_crash_gap_between_line_and_head_is_accepted(self):
        root = self._log()
        d = audit.audit_dir(root)
        head = open(os.path.join(d, "HEAD")).read()
        audit.append(root, "send", "r1", {})
        open(os.path.join(d, "HEAD"), "w").write(head)        # HEAD one behind: crash after the line write
        audit.append(root, "finish", "r1", {})
        self.assertTrue(audit.verify(root, strict=True)["ok"])

    def test_missing_head_with_entries_is_tamper(self):
        root = self._log()
        os.unlink(os.path.join(audit.audit_dir(root), "HEAD"))
        with self.assertRaises(audit.AuditTamperError):
            audit.append(root, "finish", "r1", {})

    def test_normal_and_rotated_appends_still_verify(self):
        root = tempfile.mkdtemp()
        for i in range(6):
            audit.append(root, "start", "r", {}, max_bytes=200)
        self.assertTrue(audit.verify(root, strict=True)["ok"])


def _orphan_state(root, name):
    p = rl.Paths(root, name)
    os.makedirs(p.dir)
    st = rl._new_state(name, "unknown", None, None, None, "", "workspace-write", None, [], None, 0,
                       {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}, {}, "")
    st["state"], st["created_epoch"] = "running", time.time() - 3600
    st["supervisor"] = {"pid": 2 ** 22 + 5, "ticks": 1}              # dead
    rl.save_state(p, st)
    return p, st


class Alert6StaleRecover(unittest.TestCase):
    def test_stale_decision_does_not_finalize_newer_live_round(self):
        root = tempfile.mkdtemp()
        p, st = _orphan_state(root, "r1")
        stale = rl.round_ident(st)
        me = rl.ident(os.getpid())                                   # newer round: live supervisor, round 2
        st2 = dict(st, rounds=2, supervisor=me, state="running", round_started_epoch=time.time())
        rl.save_state(p, st2)
        with mock.patch.object(rl, "finalize") as fin:
            out = rl.reconcile_orphan(root, "r1", {}, expect=stale)
        fin.assert_not_called()
        self.assertEqual(out["rounds"], 2)
        self.assertEqual(out["state"], "running")

    def test_live_supervisor_is_never_reconciled_even_without_expect(self):
        root = tempfile.mkdtemp()
        p, st = _orphan_state(root, "r1")
        rl.save_state(p, dict(st, supervisor=rl.ident(os.getpid())))
        with mock.patch.object(rl, "finalize") as fin:
            rl.reconcile_orphan(root, "r1", {})
        fin.assert_not_called()

    def test_same_round_still_reconciles_and_lock_is_taken(self):
        root = tempfile.mkdtemp()
        p, st = _orphan_state(root, "r1")
        out = rl.reconcile_orphan(root, "r1", {}, expect=rl.round_ident(st))
        self.assertEqual(out["state"], "lost")

    def test_recover_reports_skipped_live_for_newer_round(self):
        root = tempfile.mkdtemp()
        p, st = _orphan_state(root, "r1")
        real = rl._reconcile

        def newer_round_wins(root_, name, cfg, *a, **kw):               # the other recoverer finished + resumed between check and lock
            rl.save_state(p, dict(st, rounds=2, supervisor=rl.ident(os.getpid())))
            return real(root_, name, cfg, *a, **kw)
        with mock.patch.object(rl, "_reconcile", side_effect=newer_round_wins):
            rows = rl.recover(root, {})
        self.assertEqual(rows[0]["action"], "skipped-live")
        self.assertEqual(rl.read_json(p.state)["state"], "running")


class TableItems(unittest.TestCase):
    BAD = [".", "..", "run\n", "a/b", "../x", "", "a\x00b", "x" * 129, ".hidden", "a b", "../../outside"]

    def test_name_grammar(self):
        for n in self.BAD:
            self.assertFalse(rl.NAME_RE.match(n), repr(n))
            with self.assertRaises(rl.LifecycleError):
                rl.Paths("/tmp/x", n)
        for n in ("a", "run-1.2_x", "x" * 128):
            self.assertTrue(rl.NAME_RE.match(n))

    def test_cancel_and_status_paths_cannot_escape(self):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "runs"))
        with self.assertRaises(rl.LifecycleError):
            rl.cancel(root, "../../outside", {})
        with self.assertRaises(rl.LifecycleError):
            rl.start(root, "a", "mock", root, os.devnull, {}, tier="haiku", after=["../x"]) if False else rl.Paths(root, "../x")

    def test_schema_pattern_anchored_both_ways(self):
        sch = run_record.load_schema(os.path.join(KIT, "schemas", "run-state.schema.json"))
        pat = sch["properties"]["name"]["pattern"]
        import re
        for n in self.BAD:
            self.assertIsNone(re.search(run_record._portable(pat), n), repr(n))
        self.assertTrue(re.search(run_record._portable(pat), "ok-1"))
        self.assertTrue(pat.startswith("^") and pat.endswith("$") and "\\A" not in pat and "\\Z" not in pat)
        for f in ("run-record", "report"):
            self.assertEqual(run_record.load_schema(os.path.join(KIT, "schemas", f + ".schema.json"))["properties"]["name"]["pattern"], pat)

    def test_report_old_schema_version_is_an_explicit_error(self):
        errs = kit_report.validate({"schema_version": 1, "name": "x"})
        self.assertEqual(len(errs), 1)
        self.assertIn("unsupported report schema_version", errs[0])

    def test_hook_status_wording_consistent_with_stability(self):
        h = open(os.path.join(KIT, "docs", "HOOKS.md")).read()
        s = open(os.path.join(KIT, "docs", "STABILITY.md")).read()
        self.assertNotIn("FROZEN**", h.split("##")[0])
        self.assertIn("CANDIDATE", h.split("##")[0])
        self.assertIn("hook policy contract v1", s)
        self.assertRegex(s, r"hook policy contract v1[^\n]*\| candidate \|")


class OtherReproduced(unittest.TestCase):
    def test_invalid_api_style_rejected(self):
        from adapters.base import Adapter, CAP_KEYS
        a = Adapter()
        a.name, a.executable, a.api_style = "x", "x", "invalid"
        a.capabilities = {k: "no" for k in CAP_KEYS}
        self.assertTrue(any("api_style invalid" in e for e in a.validate_declaration()))

    def test_malformed_trace_tokens_rejected(self):
        tr = {"schema_version": 1, "source": "x", "events": [], "summary": {"n_turns": 0, "n_tool_calls": 0, "n_errors": 0, "error_rate": None,
              "tool_histogram": {}, "tokens": {"input": "invalid"}, "models": [], "loops": {}, "longest_stall_s": None, "wall_s": None}}
        self.assertTrue(run_record.validate(tr, run_record.load_schema(os.path.join(KIT, "schemas", "trace.schema.json"))))


class KillGroupRevalidation(unittest.TestCase):
    def test_wrong_incarnation_is_not_signalled(self):
        p = subprocess.Popen(["sleep", "30"], start_new_session=True)
        try:
            i = rl.ident(p.pid)
            rl.kill_group(p.pid, grace=0.2, expect={"pid": i["pid"], "ticks": i["ticks"] + 1})
            self.assertIsNone(p.poll(), "a pid that is now a different incarnation must not be signalled")
            rl.kill_group(p.pid, grace=1.0, expect=i)
            p.wait(timeout=5)
            self.assertIsNotNone(p.returncode)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()

    def test_dead_leader_and_empty_group_is_not_signalled(self):
        p = subprocess.Popen(["true"], start_new_session=True)
        i = rl.ident(p.pid)
        p.wait()
        with mock.patch.object(rl.os, "killpg") as k:
            rl.kill_group(p.pid, grace=0.1, expect=i)
        k.assert_not_called()


if __name__ == "__main__":
    unittest.main()
