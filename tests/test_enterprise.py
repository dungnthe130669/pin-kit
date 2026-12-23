"""0.10.0 enterprise controls: secrets_policy, eval_gate, audit log, kit-init round trip. Mock-first: no model, no network.
Secret-shaped strings are assembled from parts at runtime so the neutrality gate never sees a literal."""
import copy, json, os, random, shutil, subprocess, sys, tempfile, time, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402  (test-only: stamps schema_version on version-less layer dicts)
import adapters  # noqa: F401,E402  (registers the adapter registry with core)
from core import audit, config, gate, scaffold, secrets
from core.config import resolve

BIN = os.path.join(KIT, "bin")
GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
AWS = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
SK = "sk" + "-" + "proj0123456789abcdefABCDEF"
PEM_HEAD, PEM_END = "-----BEGIN RSA " + "PRIVATE KEY-----", "-----END RSA " + "PRIVATE KEY-----"
PEM = PEM_HEAD + "\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nabc+/def==\n" + PEM_END


def tmp():
    d = tempfile.mkdtemp(prefix="kit-ent-")
    return d


class Secrets(unittest.TestCase):
    def test_each_builtin_rule_fires_and_value_is_gone(self):
        for rule, val in (("github-token", GH), ("aws-access-key-id", AWS), ("api-key-sk", SK), ("private-key-block", PEM),
                          ("jwt", "eyJ" + "hbGciOiJIUzI1" + ".eyJ" + "zdWIiOiIxMjM0NTY3" + ".SflKxwRJSMeKKF2QT4fw"),
                          ("bearer-token", "Authorization: Bearer " + "abcdefghijklmnopqrstuvwx0123456789"),
                          ("credential-assignment", 'api_key = "' + "A" * 20 + '"')):
            out, found = secrets.redact_text("before %s after" % val)
            self.assertIn(rule, [f["rule"] for f in found], rule)
            self.assertNotIn(val[-12:], out, rule)
            self.assertRegex(out, r"\[REDACTED:%s:[0-9a-f]{8}\]" % rule)
            self.assertTrue(out.startswith("before ") and out.endswith(" after") or rule in ("bearer-token",))

    def test_redaction_is_deterministic_and_idempotent(self):
        a, _ = secrets.redact_text("x " + GH)
        b, _ = secrets.redact_text("x " + GH)
        self.assertEqual(a, b)
        self.assertEqual(secrets.redact_text(a)[1], [])                    # a redacted artifact does not re-trigger

    def test_json_escaped_pem_keeps_json_valid(self):
        doc = json.dumps({"status": "done", "note": "key: " + PEM, "n": 1})
        out, found = secrets.redact_text(doc)
        self.assertEqual(found[0]["rule"], "private-key-block")
        self.assertEqual(json.loads(out)["n"], 1)
        self.assertNotIn("MIIEvQ", out)

    def test_unterminated_pem_does_not_eat_the_rest(self):
        doc = json.dumps({"a": PEM_HEAD + "\nMIIEvQIBADANB", "b": "keep"})
        out, found = secrets.redact_text(doc)
        self.assertTrue(found)
        self.assertEqual(json.loads(out)["b"], "keep")

    def test_adversarial_no_false_positive_on_prose_and_near_misses(self):
        for t in ("the token is rotated weekly", "sk-short", "ghp_tooShort", "AKIA1234", "password = hunter2",
                  "see -----BEGIN CERTIFICATE----- block", "Bearer short"):
            self.assertEqual(secrets.scan_text(t), [], t)

    def test_adversarial_catches_embedded_in_noise_and_unicode(self):
        t = "é" * 50 + "\n\t" + "log: " + GH + "," + AWS + ";" + "💥" + SK
        self.assertEqual(sorted(f["rule"] for f in secrets.scan_text(t)), ["api-key-sk", "aws-access-key-id", "github-token"])

    def test_documented_limits_obfuscated_secrets_are_not_found(self):
        import base64
        self.assertEqual(secrets.scan_text(base64.b64encode(GH.encode()).decode()), [])          # encoded: out of scope
        self.assertEqual(secrets.scan_text(GH[:10] + "\n" + GH[10:]), [])                         # split across lines

    def test_extra_rules_and_bad_rule(self):
        rules = secrets.compile_rules([{"name": "corp-id", "pattern": r"CORP-[0-9]{6}"}])
        self.assertEqual([f["rule"] for f in secrets.scan_text("id CORP-123456", rules)], ["corp-id"])
        with self.assertRaises(ValueError):
            secrets.compile_rules([{"name": "bad", "pattern": "("}])

    def test_scan_files_redacts_atomically_and_reports(self):
        d = tmp(); p = os.path.join(d, "o.log"); open(p, "w").write("a " + GH + " b")
        r = secrets.scan_files([p, os.path.join(d, "missing")])
        self.assertEqual(len(r["findings"]), 1)
        self.assertNotIn(GH, open(p).read())
        self.assertEqual(os.listdir(d), ["o.log"])
        self.assertEqual(secrets.scan_files([p])["findings"], [])
        p2 = os.path.join(d, "ro.log"); open(p2, "w").write(GH)
        r = secrets.scan_files([p2], redact=False)
        self.assertEqual(open(p2).read(), GH)                                                     # scan-only leaves the file

    def test_legacy_aliases_and_monotonic_modes(self):
        self.assertEqual([secrets.normalize_mode(x) for x in ("allow", "redact", "block", "off", "x")],
                         ["off", "scan-output", "deny-on-detect", "off", None][:3] + ["off", None])
        R = resolve([("org", {"policy": {"secrets_policy": "deny-on-detect"}}), ("p", {"policy": {"secrets_policy": "off"}})])
        self.assertEqual(R["config"]["policy"]["secrets_policy"], "deny-on-detect")
        self.assertEqual(R["violations"][0]["key"], "secrets_policy")
        R = resolve([("org", {"policy": {"secrets_policy": "block"}}), ("p", {"policy": {"secrets_policy": "scan-output"}})])
        self.assertEqual(R["config"]["policy"]["secrets_policy"], "deny-on-detect")
        with self.assertRaises(config.ConfigError):
            config.validate({"policy": {"secrets_policy": "maybe"}})


class EvalGateConfig(unittest.TestCase):
    G = {"suite": "smoke", "min_pass_rate": 0.9, "max_age_days": 30, "results_dir": "er"}

    def test_lower_layer_cannot_relax_any_gate_key(self):
        for k, bad in (("min_pass_rate", 0.1), ("max_age_days", 365), ("suite", "trivial"), ("results_dir", "/tmp/mine")):
            R = resolve([("org", {"policy": {"eval_gate": dict(self.G)}}), ("team", {"policy": {"eval_gate": {k: bad}}})])
            self.assertEqual(R["config"]["policy"]["eval_gate"][k], self.G[k], k)
            self.assertEqual([v["key"] for v in R["violations"]], ["eval_gate." + k])

    def test_lower_layer_can_tighten(self):
        R = resolve([("org", {"policy": {"eval_gate": dict(self.G)}}), ("team", {"policy": {"eval_gate": {"min_pass_rate": 0.95, "max_age_days": 7}}})])
        self.assertEqual(R["violations"], [])
        g = R["config"]["policy"]["eval_gate"]
        self.assertEqual((g["min_pass_rate"], g["max_age_days"]), (0.95, 7))

    def test_gate_cannot_be_dropped_by_omission(self):
        R = resolve([("org", {"policy": {"eval_gate": dict(self.G)}}), ("team", {"policy": {}}), ("p", {})])
        self.assertEqual(R["config"]["policy"]["eval_gate"], self.G)

    def test_property_random_layers_never_loosen(self):
        r = random.Random(10)
        for _ in range(300):
            org = {"suite": "s", "min_pass_rate": r.choice([0.5, 0.9, 1]), "max_age_days": r.choice([1, 7, 30]), "results_dir": "d"}
            low = {k: v for k, v in {"suite": r.choice(["s", "t"]), "min_pass_rate": r.choice([0, 0.5, 0.95]),
                                     "max_age_days": r.choice([1, 30, 90]), "results_dir": r.choice(["d", "e"])}.items() if r.random() < .6}
            g = resolve([("org", {"policy": {"eval_gate": org}}), ("low", {"policy": {"eval_gate": low}})])["config"]["policy"]["eval_gate"]
            self.assertGreaterEqual(g["min_pass_rate"], org["min_pass_rate"])
            self.assertLessEqual(g["max_age_days"], org["max_age_days"])
            self.assertEqual((g["suite"], g["results_dir"]), (org["suite"], org["results_dir"]))

    def test_validate_rejects_bad_gate_values(self):
        for bad in ({"max_age_days": 0}, {"suite": ""}, {"results_dir": 3}, {"nope": 1}, {"min_pass_rate": 2}):
            with self.assertRaises(config.ConfigError):
                config.validate({"policy": {"eval_gate": bad}})


class Gate(unittest.TestCase):
    def setUp(self):
        self.root = tmp()
        self.cfg = {"policy": {"eval_gate": {"suite": "smoke", "min_pass_rate": 0.9, "max_age_days": 10, "results_dir": "er"}}}
        self.now = 1_800_000_000.0
        self.dir = os.path.join(self.root, "er")

    def rec(self, name, passed, total, age_days=0.0, **kw):
        kw.setdefault("tier", "haiku")
        return gate.write_result(os.path.join(self.dir, name + ".json"), kw.pop("suite", "smoke"), kw.pop("tier"), kw.pop("model", None),
                                 passed, total, self.now - age_days * 86400)

    def codes(self, tier="haiku", model="m1"):
        return [c for c, _ in gate.evaluate(self.cfg, tier, model, self.root, self.now)]

    def test_no_gate_no_denial(self):
        self.assertEqual(gate.evaluate({}, "haiku", "m", self.root), [])
        self.assertEqual(gate.evaluate({"policy": {"eval_gate": {"suite": "x"}}}, "haiku", "m", self.root), [])   # inactive without a threshold

    def test_missing_dir_denies_fail_closed(self):
        self.assertEqual(self.codes(), ["eval-gate-missing"])

    def test_fresh_passing_allows(self):
        self.rec("a", 19, 20, 1)
        self.assertEqual(self.codes(), [])

    def test_low_pass_rate_denies(self):
        self.rec("a", 17, 20, 1)
        self.assertEqual(self.codes(), ["eval-gate"])

    def test_stale_denies(self):
        self.rec("a", 20, 20, 11)
        self.assertEqual(self.codes(), ["eval-gate-stale"])

    def test_stale_and_low_both_reported(self):
        self.rec("a", 1, 20, 30)
        self.assertEqual(sorted(self.codes()), ["eval-gate", "eval-gate-stale"])

    def test_newest_result_decides_a_fresh_failure_is_not_masked(self):
        self.rec("old-pass", 20, 20, 5)
        self.rec("new-fail", 2, 20, 1)
        self.assertEqual(self.codes(), ["eval-gate"])
        self.rec("newer-pass", 20, 20, 0.1)
        self.assertEqual(self.codes(), [])

    def test_other_suite_other_tier_other_model_do_not_count(self):
        self.rec("s", 20, 20, 0, suite="other")
        self.rec("t", 20, 20, 0, tier="opus")
        self.rec("m", 20, 20, 0, model="m2")
        self.assertEqual(self.codes(), ["eval-gate-missing"])
        self.rec("ok", 20, 20, 0, model="m1")
        self.assertEqual(self.codes(), [])

    def test_result_naming_neither_tier_nor_model_is_ignored(self):
        gate.write_result(os.path.join(self.dir, "x.json"), "smoke", None, None, 20, 20, self.now)
        self.assertEqual(self.codes(), ["eval-gate-missing"])

    def test_future_dated_result_is_not_evidence(self):
        self.rec("f", 20, 20, -3)
        self.assertEqual(self.codes(), ["eval-gate-missing"])

    def test_garbage_files_ignored_and_forged_pass_rate_types(self):
        os.makedirs(self.dir)
        open(os.path.join(self.dir, "junk.json"), "w").write("{nope")
        json.dump({"suite": "smoke", "tier": "haiku", "pass_rate": True, "finished_at": self.now}, open(os.path.join(self.dir, "b.json"), "w"))
        json.dump({"suite": "smoke", "tier": "haiku", "pass_rate": 1, "finished_at": "not a date"}, open(os.path.join(self.dir, "c.json"), "w"))
        self.assertEqual(self.codes(), ["eval-gate-malformed"])      # bool pass_rate / unparsable time never count as a pass: DENY (0.17.0)

    def test_missing_suite_is_misconfigured_and_denies(self):
        cfg = {"policy": {"eval_gate": {"min_pass_rate": 0.5}}}
        self.assertEqual([c for c, _ in gate.evaluate(cfg, "haiku", "m", self.root, self.now)], ["eval-gate-misconfigured"])

    def test_rfc3339_timestamps(self):
        os.makedirs(self.dir)
        iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.now - 86400))
        json.dump({"schema_version": 1, "suite": "smoke", "tier": "haiku", "passed": 10, "total": 10, "finished_at": iso}, open(os.path.join(self.dir, "i.json"), "w"))
        self.assertEqual(self.codes(), [])

    def test_cli_check_and_record(self):
        d = tmp(); cfgp = os.path.join(d, "c.json")
        json.dump({"policy": {"eval_gate": {"suite": "smoke", "min_pass_rate": 0.9, "results_dir": "er"}}}, open(cfgp, "w"))
        kg = os.path.join(BIN, "kit-gate")
        r = subprocess.run([kg, "check", "--config", cfgp, "--tier", "haiku", "--model", "m1", "--state-dir", d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn("eval-gate-missing", r.stderr)
        subprocess.run([kg, "record", "--suite", "smoke", "--tier", "haiku", "--model", "m1", "--passed", "19", "--total", "20", "--out", os.path.join(d, "er", "a.json")], check=True, capture_output=True)
        r = subprocess.run([kg, "check", "--config", cfgp, "--tier", "haiku", "--model", "m1", "--state-dir", d], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "allowed"))


class Audit(unittest.TestCase):
    def fill(self, n=6, **kw):
        d = tmp()
        for i in range(n):
            audit.append(d, "start", "run-%d" % i, {"adapter": "claude-code", "model": "m"}, **kw)
        return d

    def log(self, d):
        return os.path.join(audit.audit_dir(d), "audit.jsonl")

    def test_intact_chain_verifies(self):
        d = self.fill()
        r = audit.verify(d)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["lines"], 6)

    def test_tamper_edit_a_field(self):
        d = self.fill()
        t = open(self.log(d)).read().replace("run-2", "run-9")
        open(self.log(d), "w").write(t)
        r = audit.verify(d)
        self.assertFalse(r["ok"])
        self.assertTrue(any("hash chain broken" in e for e in r["errors"]))

    def test_tamper_edit_last_line_caught_by_head(self):
        d = self.fill()
        t = open(self.log(d)).read().replace("run-5", "run-X")
        open(self.log(d), "w").write(t)
        self.assertTrue(any("HEAD does not match" in e for e in audit.verify(d)["errors"]))

    def test_tamper_delete_middle_line(self):
        d = self.fill()
        ls = open(self.log(d)).read().splitlines(True)
        open(self.log(d), "w").write("".join(ls[:2] + ls[3:]))
        e = audit.verify(d)["errors"]
        self.assertTrue(any("removed, inserted or reordered" in x for x in e) and any("chain broken" in x for x in e), e)

    def test_tamper_reorder_lines(self):
        d = self.fill()
        ls = open(self.log(d)).read().splitlines(True)
        ls[2], ls[3] = ls[3], ls[2]
        open(self.log(d), "w").write("".join(ls))
        self.assertFalse(audit.verify(d)["ok"])

    def test_tamper_truncate_tail(self):
        d = self.fill()
        ls = open(self.log(d)).read().splitlines(True)
        open(self.log(d), "w").write("".join(ls[:-2]))
        self.assertTrue(any("HEAD does not match" in e for e in audit.verify(d)["errors"]))

    def test_tamper_partial_last_line(self):
        d = self.fill()
        t = open(self.log(d)).read()
        open(self.log(d), "w").write(t[:-10])
        self.assertFalse(audit.verify(d)["ok"])

    def test_tamper_garbage_and_insert(self):
        d = self.fill()
        ls = open(self.log(d)).read().splitlines(True)
        forged = json.loads(ls[1]); forged["data"]["model"] = "forged"
        open(self.log(d), "w").write("".join(ls[:2] + [json.dumps(forged, sort_keys=True, separators=(",", ":")) + "\n"] + ls[2:]))
        self.assertFalse(audit.verify(d)["ok"])
        d2 = self.fill()
        open(self.log(d2), "a").write("not json\n")
        self.assertFalse(audit.verify(d2)["ok"])

    def test_whole_log_and_head_rewrite_is_the_documented_limit(self):
        d = self.fill(3)
        # an attacker with write access who rebuilds the chain AND HEAD passes verify: the external head anchor is the defence
        before = open(os.path.join(audit.audit_dir(d), "HEAD")).read()
        os.unlink(self.log(d)); os.unlink(os.path.join(audit.audit_dir(d), "HEAD"))
        audit.append(d, "start", "evil", {})
        self.assertTrue(audit.verify(d)["ok"])
        self.assertNotEqual(before, open(os.path.join(audit.audit_dir(d), "HEAD")).read())    # but the published head no longer matches

    def test_rotation_chain_spans_segments(self):
        d = self.fill(12, max_bytes=600)
        segs = [f for f in os.listdir(audit.audit_dir(d)) if f.startswith("audit.")]
        self.assertGreater(len(segs), 2)
        r = audit.verify(d)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["lines"], 12)
        self.assertEqual(len(audit.read(d)), 12)

    def test_rotation_tamper_and_missing_segment(self):
        d = self.fill(12, max_bytes=600)
        rot = sorted(f for f in os.listdir(audit.audit_dir(d)) if f.startswith("audit.0"))
        os.unlink(os.path.join(audit.audit_dir(d), rot[1]))              # remove a middle segment
        self.assertFalse(audit.verify(d)["ok"])
        d2 = self.fill(12, max_bytes=600)
        p = os.path.join(audit.audit_dir(d2), sorted(f for f in os.listdir(audit.audit_dir(d2)) if f.startswith("audit.0"))[0])
        t = open(p).read()
        open(p, "w").write(t.replace("run-0", "run-7"))
        self.assertFalse(audit.verify(d2)["ok"])

    def test_pruned_oldest_segment_is_warning_unless_strict(self):
        d = self.fill(12, max_bytes=600)
        os.unlink(os.path.join(audit.audit_dir(d), sorted(f for f in os.listdir(audit.audit_dir(d)) if f.startswith("audit.0"))[0]))
        r = audit.verify(d)
        self.assertTrue(r["ok"] and r["warnings"], r)
        self.assertFalse(audit.verify(d, strict=True)["ok"])

    def test_no_secrets_or_free_text_in_log(self):
        d = tmp()
        audit.append(d, "start", "r", {"model": "ok-model", "note": "SECRET FREE TEXT", "adapter": GH, "codes": ["a", SK],
                                       "nested": {"x": 1}, "message": "hello world"})
        raw = open(self.log(d)).read()
        for bad in (GH, SK, "SECRET FREE TEXT", "hello world", "nested"):
            self.assertNotIn(bad, raw)
        self.assertIn("REDACTED", raw)
        e = audit.append(d, "start", "bad name with spaces", {"model": "x\ny"})
        self.assertEqual(e["run"], "[bad-name]")
        self.assertEqual(e["data"]["model"], "[unsafe-chars-dropped]")

    def test_concurrent_appends_keep_chain(self):
        d = tmp()
        code = "import sys; sys.path.insert(0, %r); from core import audit; [audit.append(sys.argv[1], 'start', 'r', {'round': i}) for i in range(15)]" % KIT
        ps = [subprocess.Popen([sys.executable, "-c", code, d]) for _ in range(4)]
        [p.wait() for p in ps]
        r = audit.verify(d)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["lines"], 60)

    def test_cli_verify_exit_codes_and_head(self):
        d = self.fill()
        ka = os.path.join(BIN, "kit-audit")
        r = subprocess.run([ka, "verify", "--state-dir", d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        h = subprocess.run([ka, "head", "--state-dir", d], capture_output=True, text=True).stdout.split()
        self.assertEqual(h[0], "6")
        t = open(self.log(d)).read().replace("run-1", "run-8")
        open(self.log(d), "w").write(t)
        r = subprocess.run([ka, "verify", "--state-dir", d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("TAMPER", r.stderr)


# ----------------------------------------------------------------------------------------- process-level (mock agent)
class Roundtrip(unittest.TestCase):
    """kit-init -> kit-config resolve -> kit-run start on mock-agent: controls actually bite."""
    @classmethod
    def setUpClass(cls):
        cls.d = tmp()
        for s in ("org", "team", "project"):
            subprocess.run([os.path.join(BIN, "kit-init"), s, "--dir", cls.d, "--template", "strict"], check=True, capture_output=True)
        cls.state = os.path.join(cls.d, "state")
        cls.work = os.path.join(cls.d, "work"); os.makedirs(cls.work)
        cls.task = os.path.join(cls.d, "task.txt"); open(cls.task, "w").write("do it\n")
        cls.scen = os.path.join(cls.d, "scen"); os.makedirs(cls.scen)
        cls.mk_scenario("clean", [{"print": "all good"}])
        cls.mk_scenario("leak", [{"print": "oops token " + GH}, {"print": "k: " + PEM}])
        # project layer gains the mock launcher (an agents.command template); policy untouched
        pj = json.load(open(os.path.join(cls.d, "project.json")))
        pj["agents"] = {"command": {"*": [os.path.join(BIN, "mock-agent"), "--scenario", os.path.join(cls.scen, "{scenario}.json"),
                                          "--name", "{name}", "--model", "{model}", "--session-id", "{session_id}",
                                          "--transcript-dir", "{log_dir}", "--profile", "{adapter}", "--report-path", "{report}"]},
                        "vars": {"scenario": "clean"}}
        json.dump(pj, open(os.path.join(cls.d, "project.json"), "w"))

    @classmethod
    def mk_scenario(cls, name, actions):
        json.dump({"name": name, "mode": "ok", "exit": 0, "tokens": {"input": 300, "output": 80}, "report": {"status": "done"},
                   "default": actions}, open(os.path.join(cls.scen, name + ".json"), "w"))

    def layers(self, org=None):
        return ["--org", org or os.path.join(self.d, "org.json"), "--team", os.path.join(self.d, "team.json"),
                "--project", os.path.join(self.d, "project.json")]

    def kr(self, *a, org=None):
        return subprocess.run([os.path.join(BIN, "kit-run"), "--state-dir", self.state] + self.layers(org) + list(a),
                              capture_output=True, text=True, cwd=self.work)

    def start(self, name, scenario="clean", org=None):
        return self.kr("start", name, "--adapter", "claude-code", "--cwd", self.work, "--task-file", self.task, "--var",
                       "scenario=" + scenario, "--wait", "--json", org=org)

    def result_file(self, passed=19, total=20, age=0.0, name="smoke-haiku.json"):
        gate.write_result(os.path.join(self.state, "eval-results", name), "smoke", "haiku", None, passed, total, time.time() - age * 86400)

    def test_1_resolves_clean(self):
        r = subprocess.run([os.path.join(BIN, "kit-config"), "resolve"] + self.layers(), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        p = json.loads(r.stdout)["config"]["policy"]
        self.assertEqual((p["secrets_policy"], p["eval_gate"]["min_pass_rate"], p["require_sandbox"]), ("deny-on-detect", 0.9, True))

    def test_2_gate_denies_start_without_result(self):
        r = self.start("g-missing")
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn("eval-gate-missing", open(os.path.join(self.state, "violations.jsonl")).read())
        self.assertFalse(os.path.exists(os.path.join(self.state, "runs", "g-missing", "stdout.1.log")))     # nothing was launched

    def test_3_gate_denies_stale_and_low(self):
        self.result_file(20, 20, age=45, name="stale.json")
        self.assertEqual(self.start("g-stale").returncode, 3)
        shutil.rmtree(os.path.join(self.state, "eval-results"))
        self.result_file(10, 20, name="low.json")
        r = self.start("g-low")
        self.assertEqual(r.returncode, 3)
        self.assertIn("below min_pass_rate", json.loads(r.stdout)["reason"])
        shutil.rmtree(os.path.join(self.state, "eval-results"))

    def test_4_clean_run_passes_with_fresh_result(self):
        self.result_file()
        r = self.start("clean-1")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        st = json.loads(r.stdout)
        self.assertEqual((st["state"], st["outcome"]), ("succeeded", "done"))

    def test_5_secret_leak_is_redacted_and_run_is_policy_violation(self):
        self.result_file()
        r = self.start("leak-1", "leak")
        st = json.loads(r.stdout)
        self.assertEqual((st["state"], st["outcome"]), ("policy_violation", "policy_violation"), st)
        self.assertEqual(r.returncode, 1)
        self.assertIn("secret-detected", [v["code"] for v in st["violations"]])
        blob = ""
        for dp, _, fs in os.walk(self.state):
            for f in fs:
                blob += open(os.path.join(dp, f), errors="replace").read()
        for leaked in (GH, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"):
            self.assertNotIn(leaked, blob)                                  # not in logs, state, violations log, audit log
        self.assertRegex(open(os.path.join(self.state, "runs", "leak-1", "stdout.1.log")).read(), r"\[REDACTED:github-token:[0-9a-f]{8}\]")
        rec = json.load(open(os.path.join(self.state, "records", "leak-1.json")))
        self.assertEqual(rec["outcome"], "policy_violation")
        self.assertEqual(subprocess.run([os.path.join(BIN, "kit-validate-record"), os.path.join(self.state, "records", "leak-1.json")], capture_output=True).returncode, 0)

    def test_6_lower_layer_cannot_relax_secrets_or_gate(self):
        pj = os.path.join(self.d, "project-relax.json")
        json.dump({"schema_version": 2, "policy": {"secrets_policy": "off", "eval_gate": {"min_pass_rate": 0.0, "suite": "trivial", "results_dir": "/tmp/mine"}}}, open(pj, "w"))
        r = subprocess.run([os.path.join(BIN, "kit-config"), "resolve", "--org", os.path.join(self.d, "org.json"), "--project", pj], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        p = json.loads(r.stdout)["config"]["policy"]
        self.assertEqual((p["secrets_policy"], p["eval_gate"]["min_pass_rate"], p["eval_gate"]["suite"]), ("deny-on-detect", 0.9, "smoke"))
        self.assertEqual(len(json.loads(r.stdout)["violations"]), 4)

    def test_7_scan_output_mode_redacts_but_does_not_fail_the_run(self):
        org = json.load(open(os.path.join(self.d, "org.json")))
        org["policy"]["secrets_policy"] = "scan-output"
        del org["policy"]["eval_gate"]
        op = os.path.join(self.d, "org-scan.json"); json.dump(org, open(op, "w"))
        r = self.start("leak-scan", "leak", org=op)
        st = json.loads(r.stdout)
        self.assertEqual(st["state"], "succeeded", st)
        self.assertIn("secret-detected", [v["code"] for v in st["violations"]])
        self.assertNotIn(GH, open(os.path.join(self.state, "runs", "leak-scan", "stdout.1.log")).read())

    def test_8_off_mode_leaves_logs_alone(self):
        org = json.load(open(os.path.join(self.d, "org.json")))
        org["policy"].pop("secrets_policy"); org["policy"].pop("eval_gate")
        op = os.path.join(self.d, "org-off.json"); json.dump(org, open(op, "w"))
        pj = json.load(open(os.path.join(self.d, "project.json")))
        r = self.start("leak-off", "leak", org=op)
        self.assertEqual(json.loads(r.stdout)["state"], "succeeded")
        self.assertIn(GH, open(os.path.join(self.state, "runs", "leak-off", "stdout.1.log")).read())      # documented: off = no inspection

    def test_9_audit_covers_every_event_and_verifies_then_detects_tamper(self):
        self.result_file()
        self.start("audit-1")
        self.kr("cancel", "audit-1")
        events = {e["event"] for e in audit.read(self.state)}
        self.assertTrue({"config-resolution", "start", "denial", "violation", "finish"} <= events, events)
        self.assertEqual(subprocess.run([os.path.join(BIN, "kit-audit"), "verify", "--state-dir", self.state], capture_output=True).returncode, 0)
        p = os.path.join(audit.audit_dir(self.state), "audit.jsonl")
        t = open(p).read()
        i = t.index('"event":"start"')
        open(p, "w").write(t[:i] + t[i:].replace('"event":"start"', '"event":"cancel"', 1))
        self.assertEqual(subprocess.run([os.path.join(BIN, "kit-audit"), "verify", "--state-dir", self.state], capture_output=True).returncode, 1)

    def test_scaffold_refuses_overwrite_and_templates_differ(self):
        r = subprocess.run([os.path.join(BIN, "kit-init"), "org", "--dir", self.d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("--force", r.stderr)
        mn = scaffold.org_layer("minimal")["policy"]
        st = scaffold.org_layer("strict", providers_=["p1", "p2"])["policy"]
        self.assertNotIn("eval_gate", mn)
        self.assertEqual((st["secrets_policy"], st["eval_gate"]["min_pass_rate"], st["require_sandbox"], st["require_report"]),
                         ("deny-on-detect", 0.9, True, True))
        self.assertTrue(st["allowed_providers"])
        self.assertTrue(os.access(os.path.join(self.d, "ci", "kit-ci.sh"), os.X_OK))
        self.assertEqual(subprocess.run(["bash", "-n", os.path.join(self.d, "ci", "kit-ci.sh")]).returncode, 0)
        self.assertEqual(subprocess.run([os.path.join(BIN, "kit-init"), "bogus", "--dir", self.d], capture_output=True).returncode, 2)


if __name__ == "__main__":
    unittest.main()
