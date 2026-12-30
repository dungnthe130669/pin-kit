"""0.16.0: regression tests for independent re-review #2 (F4 enumeration, N1, N2, A1, ABI ranks 1-5). Mock-only, no network."""
import json, os, re, shutil, subprocess, sys, tempfile, time, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402
import adapters  # noqa: F401,E402
from adapters import neutral
from core import audit, config, gate, run_lifecycle as rl, run_record, secrets, upgrade

GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
DENY = {"policy": {"secrets_policy": "deny-on-detect"}}


def _run_dir(root="", name="r1"):
    root = root or tempfile.mkdtemp()
    p = rl.Paths(root, name)
    os.makedirs(p.dir)
    return root, p


class F4Enumeration(unittest.TestCase):
    def test_unreadable_log_directory_is_skipped_not_clean(self):
        root, p = _run_dir()
        ld = os.path.join(p.dir, "logs")
        os.makedirs(ld)
        st = {"violations": [], "log_dir": ld}
        with mock.patch("os.scandir", side_effect=PermissionError):
            mode, n, skipped = rl.secret_scan(root, "r1", DENY, st, p)
        self.assertEqual((mode, n), ("deny-on-detect", 0))
        self.assertGreaterEqual(skipped, 1)                                   # was 0: enumeration failed open
        self.assertEqual(st["violations"][0]["code"], "secret-scan-skipped")


class N2ArtifactNames(unittest.TestCase):
    def test_secret_shaped_file_name_never_reaches_violations(self):
        root, p = _run_dir()
        ld = os.path.join(p.dir, "logs")
        os.makedirs(ld)
        name = GH + ".log"
        open(os.path.join(ld, name), "w").write("contains " + GH)
        st = {"violations": [], "log_dir": ld}
        mode, n, skipped = rl.secret_scan(root, "r1", DENY, st, p)
        self.assertEqual(n, 1)
        blob = json.dumps(st["violations"]) + open(os.path.join(root, "violations.jsonl")).read()
        self.assertNotIn(GH, blob)
        self.assertNotIn(GH[:12], blob)
        self.assertTrue(all(v["file"].startswith("art-") and "/art-" in v["file"] for v in st["violations"]))      # 0.19.0: every non-kit component is opaque
        self.assertNotIn(GH[:12], json.dumps(audit.read(root)))

    def test_plain_names_stay_readable(self):
        root, p = _run_dir()
        open(os.path.join(p.dir, "stdout.1.log"), "w").write("x " + GH)
        st = {"violations": []}
        rl.secret_scan(root, "r1", DENY, st, p)
        self.assertEqual(st["violations"][0]["file"], "stdout.1.log")


class N1EvalGate(unittest.TestCase):
    ORG = ("org", {"policy": {"eval_gate": {"suite": "s", "min_pass_rate": 0.9, "max_age_days": 30}}})

    def test_implicit_results_dir_is_bound_by_the_outer_layer(self):
        r = config.resolve([self.ORG, ("project", {"policy": {"eval_gate": {"results_dir": "attacker-results"}}})])
        self.assertEqual(r["config"]["policy"]["eval_gate"]["results_dir"], "eval-results")
        self.assertTrue(any(v["key"] == "eval_gate.results_dir" for v in r["violations"]))
        self.assertTrue(gate.results_dir(r["config"], "/state").endswith("/state/eval-results"))

    def test_explicit_dir_still_fixed_and_unset_gate_untouched(self):
        r = config.resolve([("org", {"policy": {"eval_gate": {"suite": "s", "results_dir": "good"}}}),
                            ("p", {"policy": {"eval_gate": {"results_dir": "bad"}}})])
        self.assertEqual(r["config"]["policy"]["eval_gate"]["results_dir"], "good")
        self.assertNotIn("eval_gate", config.resolve([("org", {"policy": {}})])["config"].get("policy", {}))


class A1Compaction(unittest.TestCase):
    def test_interior_deletion_is_not_laundered_by_compact(self):
        root = tempfile.mkdtemp()
        for i in range(4):
            audit.append(root, "start", "r%d" % i, {"adapter": "a"}, now=1000 + i)
        audit.rotate(root)
        audit.append(root, "start", "tail", {"adapter": "a"}, now=1100)
        d = audit.audit_dir(root)
        seg = os.path.join(d, "audit.000001.jsonl")
        lines = open(seg).read().splitlines(True)
        self.assertEqual(len(lines), 4)
        open(seg, "w").write("".join(lines[:1] + lines[2:]))                    # drop an interior line of an old segment
        self.assertFalse(audit.verify(root)["ok"])
        head_before = open(os.path.join(d, "HEAD")).read()
        out = audit.compact(root, 1, now=time.time() + 10 * 86400)
        self.assertIn("error", out)
        self.assertEqual(out["pruned"], [])
        self.assertFalse(os.path.exists(os.path.join(d, audit.CHECKPOINT)))
        self.assertTrue(os.path.exists(seg))
        self.assertFalse(audit.verify(root)["ok"])
        self.assertEqual(open(os.path.join(d, "HEAD")).read(), head_before)

    def test_clean_chain_still_compacts(self):
        root = tempfile.mkdtemp()
        for i in range(3):
            audit.append(root, "start", "r%d" % i, {"adapter": "a"}, now=1000 + i)
            audit.rotate(root)
        audit.append(root, "start", "tail", {"adapter": "a"}, now=1100)
        out = audit.compact(root, 1, now=time.time())
        self.assertNotIn("error", out)
        self.assertTrue(out["pruned"])
        self.assertTrue(audit.verify(root, strict=True)["ok"])


class Rank1PortableSchemas(unittest.TestCase):
    SCHEMAS = ("run-record", "report", "run-state")
    GOOD, BAD = ("run-1", "a", "x.y_z-9"), ("\\Arun-1\\Z", "run\n", ".hidden", "", "a b", "run-1\n")

    def test_no_python_only_anchors(self):
        for f in self.SCHEMAS + ("trace", "config", "resolved-config", "bench-result"):
            txt = open(os.path.join(KIT, "schemas", f + ".schema.json")).read()
            self.assertNotIn("\\\\A", txt, f)
            self.assertNotIn("\\\\Z", txt, f)

    def test_python_vectors(self):
        for f in self.SCHEMAS:
            pat = json.load(open(os.path.join(KIT, "schemas", f + ".schema.json")))["properties"]["name"]["pattern"]
            for n in self.GOOD:
                self.assertTrue(re.search(run_record._portable(pat), n), (f, n))
            for n in self.BAD:
                self.assertIsNone(re.search(run_record._portable(pat), n), (f, n))

    @unittest.skipUnless(shutil.which("node"), "node not on this host: ECMA-262 check UNVERIFIED")
    def test_ecma262_vectors_with_node(self):
        script = ("const fs=require('fs');const K=process.argv[1];let bad=[];"
                  "for(const f of ['run-record','report','run-state']){"
                  "const s=JSON.parse(fs.readFileSync(K+'/schemas/'+f+'.schema.json','utf8'));const r=new RegExp(s.properties.name.pattern);"
                  "for(const n of %s) if(!r.test(n)) bad.push(f+' rejects '+n);"
                  "for(const n of %s) if(r.test(n)) bad.push(f+' accepts '+n);}"
                  "console.log(JSON.stringify(bad));" % (json.dumps(list(self.GOOD)), json.dumps(list(self.BAD))))
        r = subprocess.run(["node", "-e", script, KIT], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), [])


class Rank2ConfigVersion(unittest.TestCase):
    def _load(self, doc):
        p = os.path.join(tempfile.mkdtemp(), "c.json")
        json.dump(doc, open(p, "w"))
        return rl.load_config(p)

    def test_resolved_reader_rejects_bad_versions(self):
        base = {"tier": "t", "models": {"t": "m"}}
        for v in ("missing", 1, 3, True, "2", None, 2.0):
            d = dict(base)
            if v != "missing":
                d["schema_version"] = v
            with self.assertRaises(rl.LifecycleError, msg=repr(v)) as cm:
                self._load(d)
            self.assertIn("schema_version", str(cm.exception))
        self.assertEqual(self._load(dict(base, schema_version=2))[0]["tier"], "t")
        self.assertEqual(self._load({"schema_version": 2, "config": base})[0], base)

    def test_schemas_agree_with_runtime(self):
        layer = json.load(open(os.path.join(KIT, "schemas", "config.schema.json")))
        self.assertEqual(layer["required"], ["schema_version"])
        self.assertEqual(layer["properties"]["schema_version"]["enum"], [2])
        res = json.load(open(os.path.join(KIT, "schemas", "resolved-config.schema.json")))
        self.assertEqual((res["required"], res["properties"]["schema_version"]["enum"]), (["schema_version"], [2]))

    def test_resolve_cli_output_is_readable_by_the_reader(self):
        d = tempfile.mkdtemp()
        lay = os.path.join(d, "org.json")
        json.dump({"schema_version": 2, "tier": "t", "models": {"t": "m"}, "policy": {}}, open(lay, "w"))
        out = os.path.join(d, "res.json")
        subprocess.run([os.path.join(KIT, "bin", "kit-config"), "resolve", "--org", lay, "--out", out], check=True, capture_output=True)
        self.assertEqual(json.load(open(out))["schema_version"], 2)
        self.assertEqual(rl.load_config(out)[0]["tier"], "t")


def _trace(usages):
    return neutral.build("x", [neutral.turn(float(i), "m", u) for i, u in enumerate(usages)])


class Rank3UsageCompleteness(unittest.TestCase):
    U = {"input": 10, "cache_creation": 0, "cache_read": 0, "output": 5}

    def test_partial_vs_complete(self):
        a = adapters.get("claude-code")
        full, part, none = _trace([self.U, self.U]), _trace([self.U, None]), _trace([None])
        self.assertEqual([t["summary"]["usage_known"] for t in (full, part, none)], [True, True, False])
        self.assertEqual([t["summary"]["usage_complete"] for t in (full, part, none)], [True, False, False])
        self.assertEqual(part["summary"]["turns_with_usage"], 1)
        self.assertEqual([a.usage_complete(t) for t in (full, part, none)], [True, False, False])
        self.assertFalse(neutral.build("x", [])["summary"]["usage_complete"])

    def test_kit_cost_refuses_partial_unless_flagged(self):
        d = tempfile.mkdtemp()
        tr = os.path.join(d, "t.json")
        json.dump(_trace([self.U, None]), open(tr, "w"))
        kc = os.path.join(KIT, "bin", "kit-cost")
        args = [kc, "--trace", tr, "--model", "claude-sonnet-5-5", "--provider", "anthropic", "--json"]
        r = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        o = json.loads(r.stdout)
        self.assertEqual((o["usage_known"], o["usage_complete"], o["usd_low"]), (True, False, None))
        r = subprocess.run(args + ["--allow-partial"], capture_output=True, text=True)
        o = json.loads(r.stdout)
        self.assertTrue(o["partial"] and o["lower_bound"] and o["usage_complete"] is False)
        json.dump(_trace([self.U, self.U]), open(tr, "w"))
        self.assertEqual(subprocess.run(args, capture_output=True).returncode, 0)

    def test_record_contract_and_upgraders(self):
        rec = run_record.new_record("r", "a", "/w", "2026-01-01T00:00:00Z")
        self.assertEqual((rec["schema_version"], rec["usage_complete"]), (5, False))
        self.assertTrue(run_record.validate(dict(rec, usage_complete=True)))          # complete but usage unknown
        bad = dict(rec); del bad["usage_complete"]
        self.assertTrue(run_record.validate(bad))                                      # required
        v2 = dict(rec, schema_version=2, usage_known=True, tokens=self.U); del v2["usage_complete"]
        new, notes = upgrade.upgrade_record(v2)
        self.assertEqual((new["schema_version"], new["usage_complete"]), (5, False))
        self.assertTrue(notes)
        self.assertEqual(run_record.validate(new), [])
        t2 = _trace([self.U, None]); t2["schema_version"] = 2
        del t2["summary"]["usage_complete"], t2["summary"]["turns_with_usage"]
        n3, notes = upgrade.upgrade_trace(t2)
        self.assertEqual((n3["schema_version"], n3["summary"]["usage_complete"], n3["summary"]["turns_with_usage"]), (3, False, 1))


class Rank4Lifecycle(unittest.TestCase):
    def test_cancel_is_round_stable(self):
        old = {"state": "succeeded", "name": "r", "rounds": 1, "created_epoch": 0}
        new = {"state": "queued", "name": "r", "rounds": 2, "created_epoch": 0}
        done = {"state": "cancelled", "name": "r", "rounds": 2, "created_epoch": 0}
        seq = [old, new, new, done, done]
        with mock.patch.object(rl, "nested_guard"), mock.patch.object(rl, "read_json", side_effect=lambda *a, **k: seq.pop(0) if len(seq) > 1 else seq[0]), \
                mock.patch.object(rl, "await_settled", return_value=True), mock.patch.object(rl, "wait", return_value=(0, done)), \
                mock.patch.object(rl, "is_orphan", return_value=False), mock.patch.object(rl.kit_audit, "safe_append"), \
                mock.patch.object(rl.safety, "write_atomic"), mock.patch.object(rl, "lock_run"):
            rc, st = rl.cancel("/m", "r", {})
        self.assertEqual(st["state"], "cancelled")                                  # was: rc 0 with the queued round 2

    def test_cancel_never_reports_success_with_a_live_newer_round(self):
        queued = {"state": "queued", "name": "r", "rounds": 2, "created_epoch": 0}
        with mock.patch.object(rl, "nested_guard"), mock.patch.object(rl, "read_json", return_value=queued), \
                mock.patch.object(rl, "await_settled", return_value=True), mock.patch.object(rl, "is_orphan", return_value=False), \
                mock.patch.object(rl, "wait", return_value=(0, queued)), mock.patch.object(rl.kit_audit, "safe_append"), \
                mock.patch.object(rl.safety, "write_atomic"), mock.patch.object(rl, "lock_run"):
            with self.assertRaises(rl.LifecycleError) as cm:
                rl.cancel("/m", "r", {}, timeout=0.5)
        self.assertEqual(cm.exception.code, rl.EXIT_UNSETTLED)

    def test_recover_leaves_a_fresh_brief_alone(self):
        root, p = _run_dir(name="r")
        open(p.brief, "w").write("t")
        with mock.patch.object(rl, "finalize") as fin:
            out = rl.recover(root, {})
        self.assertFalse(fin.called)
        self.assertEqual(out[0]["action"], "skipped-live")
        self.assertFalse(os.path.exists(p.state))

    def test_recover_leaves_a_start_that_holds_the_lock_alone(self):
        import fcntl
        root, p = _run_dir(name="r")
        open(p.brief, "w").write("t")
        os.utime(p.brief, (1e9, 1e9))
        with open(p.lock, "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            with mock.patch.object(rl, "finalize") as fin:
                out = rl.recover(root, {})
        self.assertFalse(fin.called)
        self.assertEqual(out[0]["action"], "skipped-live")

    def test_recover_still_finalizes_a_truly_abandoned_brief(self):
        root, p = _run_dir(name="r")
        open(p.brief, "w").write("t")
        os.utime(p.brief, (1e9, 1e9))
        out = rl.recover(root, {})
        self.assertEqual((out[0]["action"], out[0]["state"]), ("orphan-brief", "lost"))


class Rank5SessionClaim(unittest.TestCase):
    def test_claim_is_atomic_across_runs(self):
        root = tempfile.mkdtemp()
        self.assertTrue(rl.claim_session(root, "a", "codex", "sess-1"))
        self.assertTrue(rl.claim_session(root, "a", "codex", "sess-1"))             # idempotent for the owner
        self.assertFalse(rl.claim_session(root, "b", "codex", "sess-1"))
        self.assertTrue(rl.claim_session(root, "b", "codex", "sess-2"))
        self.assertTrue(rl.claim_session(root, "b", "gemini-cli", "sess-1"))        # claims are per adapter

    def test_second_run_cannot_take_a_claimed_session_even_if_state_not_yet_written(self):
        root = tempfile.mkdtemp()
        rl.claim_session(root, "first", "codex", "sess-X")
        results = []
        import threading
        ts = [threading.Thread(target=lambda n=n: results.append(rl.claim_session(root, n, "codex", "sess-Y"))) for n in "abcdefgh"]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(results.count(True), 1)


if __name__ == "__main__":
    unittest.main()
