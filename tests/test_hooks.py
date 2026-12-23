"""hook_contract v1: validators, exit mapping, fail modes, audit, reference hooks, kit-hook-test, --legacy-exit. No model/network."""
import json, os, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
import adapters  # noqa: F401
from core import audit, hook_contract as hc, run_lifecycle as rl

BIN, FX = os.path.join(KIT, "bin"), os.path.join(KIT, "tests", "fixtures", "hooks")
GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
EV = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "phase": "pre", "run": None}


def script(body):
    d = tempfile.mkdtemp(prefix="kit-hook-")
    p = os.path.join(d, "h.py")
    open(p, "w").write("import sys, json\n" + body)
    return [sys.executable, p]


class Frozen(unittest.TestCase):
    def test_contract_v1_is_frozen(self):
        self.assertEqual(hc.CONTRACT_VERSION, 1)
        self.assertEqual(hc.DECISIONS, ("allow", "deny", "ask"))
        self.assertEqual(hc.PHASES, ("pre", "post"))
        self.assertEqual(hc.EVENT_KEYS, ("tool_name", "tool_input", "phase", "run"))
        self.assertEqual(hc.DECISION_KEYS, ("decision", "reason", "redactions"))
        self.assertEqual(hc.EXIT_STYLES, ("neutral", "exit2-blocks"))
        self.assertEqual(hc.normalize_style("claude-code"), "exit2-blocks")      # deprecated alias, 0.15.0
        self.assertEqual(hc.FAIL_MODES, ("open", "closed"))
        self.assertEqual({d: hc.exit_code(hc.make_decision(d), "claude-code") for d in hc.DECISIONS}, {"allow": 0, "deny": 2, "ask": 2})
        self.assertEqual({d: hc.exit_code(hc.make_decision(d), "neutral") for d in hc.DECISIONS}, {"allow": 0, "deny": 0, "ask": 0})
        self.assertEqual(hc.exit_style_for("claude-code"), "exit2-blocks")   # adapter data, read via the registry port
        self.assertEqual(hc.exit_style_for("codex"), "neutral")

    def test_v1_golden_documents_stay_valid(self):
        self.assertEqual(hc.validate_event({"tool_name": "t", "tool_input": {}, "phase": "post", "run": "x", "future": 1}), [])
        self.assertEqual(hc.validate_decision({"decision": "ask", "reason": "", "redactions": [{"rule": "r", "sha8": "ab", "path": "p", "x": 1}], "future": 1}), [])

    def test_invalid_documents(self):
        for bad in (None, [], {}, {"tool_name": "", "tool_input": {}, "phase": "pre", "run": None},
                    {"tool_name": "t", "tool_input": [], "phase": "pre", "run": None},
                    {"tool_name": "t", "tool_input": {}, "phase": "mid", "run": None}, {"tool_name": "t", "tool_input": {}, "phase": "pre"}):
            self.assertTrue(hc.validate_event(bad), bad)
        for bad in (None, {}, {"decision": "maybe", "reason": "", "redactions": []}, {"decision": "allow", "reason": 1, "redactions": []},
                    {"decision": "allow", "reason": "", "redactions": [{"rule": "r"}]}):
            self.assertTrue(hc.validate_decision(bad), bad)


class RunHook(unittest.TestCase):
    def test_neutral_allow_deny_ask(self):
        for d in hc.DECISIONS:
            h = script("print(json.dumps({'decision': %r, 'reason': 'r', 'redactions': []}))" % d)
            dec, fail = hc.run_hook(h, EV)
            self.assertEqual((dec["decision"], fail), (d, None))

    def test_failures_follow_fail_mode(self):
        cases = {"timeout": script("import time; time.sleep(5)"), "exit-code": script("sys.exit(1)"),
                 "bad-json": script("print('nope')"), "bad-decision": script("print('{\"decision\":\"x\"}')")}
        for want, h in cases.items():
            for mode, exp in (("closed", "deny"), ("open", "allow")):
                dec, fail = hc.run_hook(h, EV, fail_mode=mode, timeout=1.0)
                self.assertEqual((fail, dec["decision"]), (want, exp), (want, mode))
        dec, fail = hc.run_hook(["/nonexistent/hook"], EV)
        self.assertEqual((fail, dec["decision"]), ("spawn", "deny"))
        dec, fail = hc.run_hook(["true"], {"tool_name": ""})
        self.assertEqual((fail, dec["decision"]), ("bad-event", "deny"))

    def test_claude_code_style(self):
        blk = script("sys.stderr.write('nope'); sys.exit(2)")
        dec, fail = hc.run_hook(blk, EV, style="claude-code", fail_mode="open")
        self.assertEqual((dec["decision"], dec["reason"], fail), ("deny", "nope", None))
        # exit 1 = non-blocking by convention: reported as a failure; fail mode decides (open -> proceeds)
        self.assertEqual(hc.run_hook(script("sys.exit(1)"), EV, style="claude-code", fail_mode="open")[1], "exit-code")
        self.assertEqual(hc.run_hook(script("sys.exit(1)"), EV, style="claude-code", fail_mode="open")[0]["decision"], "allow")
        # contradictions
        lie = script("print(json.dumps({'decision':'allow','reason':'','redactions':[]})); sys.exit(2)")
        self.assertEqual(hc.run_hook(lie, EV, style="claude-code")[1], "style-mismatch")
        soft = script("print(json.dumps({'decision':'deny','reason':'','redactions':[]}))")
        self.assertEqual(hc.run_hook(soft, EV, style="claude-code")[1], "style-mismatch")

    def test_audit_entry_deterministic_and_value_free(self):
        d = tempfile.mkdtemp(prefix="kit-hook-aud-")
        h = script("print(json.dumps({'decision':'deny','reason':'%s','redactions':[{'rule':'github-token','sha8':'ab12cd34','path':'p'}]}))" % GH)
        ev = dict(EV, run="r1", tool_input={"command": "echo " + GH})
        for _ in range(2):
            hc.run_hook(h, ev, state_root=d)
        rows = [e for e in audit.read(d) if e["event"] == "hook-decision"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["data"], rows[1]["data"])
        self.assertEqual(rows[0]["data"], {"hook": "h.py", "tool": "Bash", "phase": "pre", "decision": "deny", "count": 1, "rules": ["github-token"]})
        self.assertNotIn(GH[-10:], json.dumps(rows))
        self.assertTrue(audit.verify(d)["ok"])
        hc.run_hook(script("sys.exit(1)"), ev, state_root=d)
        last = audit.read(d)[-1]["data"]
        self.assertEqual((last["failure"], last["fail_mode"], last["decision"]), ("exit-code", "closed", "deny"))

    def test_resolve_fail_mode(self):
        self.assertEqual(hc.resolve_fail_mode({}), "closed")
        self.assertEqual(hc.resolve_fail_mode({"hooks": {"fail_mode": "open"}}), "open")
        self.assertEqual(hc.resolve_fail_mode({"hooks": {"fail_mode": "weird"}}), "closed")


class Reference(unittest.TestCase):
    def kht(self, hook, fx, *extra):
        r = subprocess.run([os.path.join(BIN, "kit-hook-test"), hook, os.path.join(FX, fx), *extra], capture_output=True, text=True)
        return r.returncode, r.stdout

    def test_secret_scan_all_styles(self):
        for style in hc.EXIT_STYLES:
            rc, out = self.kht("%s --exit-style %s" % (os.path.join(BIN, "kit-hook-secret-scan"), style), "secret-scan.jsonl", "--exit-style", style)
            self.assertEqual(rc, 0, out)
            self.assertNotIn(GH[-10:], out)

    def test_deny_tools_all_styles(self):
        conf = os.path.join(FX, "deny-tools.conf.json")
        for style in hc.EXIT_STYLES:
            rc, out = self.kht("%s --config %s --exit-style %s" % (os.path.join(BIN, "kit-hook-deny-tools"), conf, style), "deny-tools.jsonl", "--exit-style", style)
            self.assertEqual(rc, 0, out)      # claude-code style: `ask` is exit 2 + JSON `ask` (consistent, accepted)

    def test_deny_tools_missing_config_fails_closed(self):
        r = subprocess.run([os.path.join(BIN, "kit-hook-deny-tools"), "--config", "/nonexistent.json"], input=json.dumps(EV), capture_output=True, text=True)
        self.assertEqual(json.loads(r.stdout)["decision"], "deny")

    def test_harness_catches_a_broken_hook(self):
        bad = script("print(json.dumps({'decision':'allow','reason':'','redactions':[]}))")
        rc, out = self.kht(" ".join(bad), "secret-scan.jsonl")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL", out)
        crash = script("sys.exit(1)")
        rc, out = self.kht(" ".join(crash), "secret-scan.jsonl", "--fail-mode", "open")
        self.assertEqual(rc, 1)
        self.assertIn("contract failure: exit-code", out)

    def test_usage(self):
        self.assertEqual(subprocess.run([os.path.join(BIN, "kit-hook-test")], capture_output=True).returncode, 2)


class LegacyExit(unittest.TestCase):
    def test_mapping(self):
        m = {c: rl.legacy_exit_code(c) for c in range(8)}
        self.assertEqual(m, {0: 0, 1: 1, 2: 2, 3: 1, 4: 1, 5: 1, 6: 1, 7: 1})

    def test_cli_flag(self):
        d = tempfile.mkdtemp(prefix="kit-legacy-")
        kr = os.path.join(BIN, "kit-run")
        r = subprocess.run([kr, "--state-dir", d, "status", "nosuch"], capture_output=True, text=True)
        r2 = subprocess.run([kr, "--legacy-exit", "--state-dir", d, "status", "nosuch"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r2.returncode, r2.stderr), (6, 1, r.stderr))
        self.assertEqual(subprocess.run([kr, "--legacy-exit"], capture_output=True).returncode, 2)


if __name__ == "__main__":
    unittest.main()
