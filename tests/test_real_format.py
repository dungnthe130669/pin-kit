"""Regression tests for the real-vs-mock discrepancies found by the first live claude-code runs (docs/REAL-VALIDATION.md).
Fixtures are hand-written synthetic data in the observed real format; no real transcript text is used."""
import json, os, shutil, subprocess, sys, tempfile, unittest, uuid
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
import adapters
from adapters import claude_code, codex
from core import run_lifecycle as rl, run_record

FX = os.path.join(KIT, "tests", "fixtures")
MOCK = os.path.join(KIT, "bin", "mock-agent")


class SessionIdStyle(unittest.TestCase):
    def test_declared_styles(self):
        reg = adapters.registry()
        self.assertEqual(reg["claude-code"].session_id_style, "uuid")
        self.assertEqual(reg["codex"].session_id_style, "tool_assigned")
        for n in ("gemini-cli", "aider", "opencode"):
            self.assertEqual(reg[n].session_id_style, "free")

    def test_uuid_style_generates_valid_unique_uuid4(self):
        ad = claude_code.ADAPTER
        a, b = ad.new_session_id("My Run!"), ad.new_session_id("My Run!")
        self.assertNotEqual(a, b)
        self.assertEqual(uuid.UUID(a).version, 4)

    def test_free_keeps_readable_name_and_tool_assigned_is_none(self):
        self.assertTrue(adapters.registry()["aider"].new_session_id("nm").startswith("nm-"))
        self.assertIsNone(codex.ADAPTER.new_session_id("nm"))

    def test_invalid_style_fails_declaration(self):
        class Bad(claude_code.ClaudeCodeAdapter):
            session_id_style = "whatever"
        self.assertTrue(any("session_id_style" in e for e in Bad().validate_declaration()))

    def test_mock_claude_profile_rejects_non_uuid_like_real_cli(self):
        with tempfile.TemporaryDirectory() as d:
            sc = os.path.join(d, "s.json")
            json.dump({"name": "x", "model": "m"}, open(sc, "w"))
            r = subprocess.run([MOCK, "--scenario", sc, "--profile", "claude-code", "--session-id", "run1-abcdef12",
                                "--transcript-dir", d], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("valid UUID", r.stderr)
            self.assertEqual(os.listdir(d), ["s.json"])          # rejected before doing anything
            ok = subprocess.run([MOCK, "--scenario", sc, "--profile", "claude-code", "--session-id", str(uuid.uuid4()),
                                 "--transcript-dir", d], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0)

    def test_codex_discovers_tool_assigned_id(self):
        with tempfile.TemporaryDirectory() as d:
            sid = str(uuid.uuid4())
            p = os.path.join(d, "2026", "01", "01")
            os.makedirs(p)
            open(os.path.join(p, "rollout-2026-01-01T00-00-00-%s.jsonl" % sid), "w").write("{}\n")
            self.assertEqual(codex.ADAPTER.discover_session_id(d, 0), sid)
            self.assertIsNone(codex.ADAPTER.discover_session_id(d, 4e9))       # nothing newer than the round start

    def test_render_command_drops_flag_with_empty_placeholder(self):
        self.assertEqual(rl.render_command(["x", "--session-id", "{session_id}", "--y", "{v}"], {"session_id": "", "v": "1"}),
                         ["x", "--y", "1"])
        self.assertEqual(rl.render_command(["x", "--session-id", "{session_id}"], {"session_id": "abc"}),
                         ["x", "--session-id", "abc"])


class RealTranscriptFormat(unittest.TestCase):
    P = os.path.join(FX, "transcripts", "claude-real-format.synthetic.jsonl")

    def test_default_log_dir_encoding(self):
        with tempfile.TemporaryDirectory() as d:
            c = os.path.join(d, "a.b", "c_d")
            os.makedirs(c)
            got = claude_code.ADAPTER.default_log_dir(c)
            self.assertEqual(os.path.basename(got), "".join(ch if ch.isalnum() else "-" for ch in os.path.realpath(c)))
            self.assertEqual(os.path.basename(os.path.dirname(got)), "projects")

    def test_usage_counted_once_per_message_id_across_content_blocks(self):
        t = claude_code.ADAPTER.trace(self.P)
        s = t["summary"]
        # msg_A appears on 3 lines (thinking + 2 tool_use) with identical usage; msg_B once
        self.assertEqual(s["n_turns"], 2)
        self.assertEqual(s["tokens"], {"input": 4, "cache_creation": 1040, "cache_read": 2000, "output": 34})
        self.assertEqual(s["tool_histogram"], {"Bash": 1, "Write": 1})
        self.assertEqual(s["models"], ["model-h"])

    def test_non_message_record_types_and_text_ignored(self):
        t = claude_code.ADAPTER.trace(self.P)
        blob = json.dumps(t)
        self.assertNotIn("synthetic prompt text", blob)
        self.assertEqual([e["kind"] for e in t["events"]].count("tool_result"), 2)
        self.assertEqual(t["summary"]["n_errors"], 0)


@unittest.skipUnless(os.access(os.path.join(FX, "shim-claude"), os.X_OK), "shim not executable")
class RealLaunchPath(unittest.TestCase):
    """No command template -> kit launches the adapter's own argv (the real-tool path) and reads the tool's own log dir."""
    def test_start_and_send_with_shim(self):
        with tempfile.TemporaryDirectory() as root:
            bindir, home = os.path.join(root, "bin"), os.path.join(root, "home")
            os.makedirs(bindir)
            os.makedirs(home)
            shutil.copy(os.path.join(FX, "shim-claude"), os.path.join(bindir, "claude"))
            cwd = os.path.join(root, "w")
            os.makedirs(cwd)
            cfg = os.path.join(root, "cfg.json")
            json.dump({"schema_version": 2, "layer": "project", "tier": "haiku", "models": {"haiku": "model-h"},
                       "agents": {"allowed_adapters": ["claude-code"], "headless": {"timeout_s": 30}},
                       "policy": {"allowed_models": ["model-h"], "require_sandbox": True}},
                      open(cfg, "w"))
            task = os.path.join(root, "t.txt")
            open(task, "w").write("hi\n")
            env = dict(os.environ, PATH=bindir + os.pathsep + os.environ["PATH"], HOME=home)
            env = {k: v for k, v in env.items() if not k.startswith("KIT_RUN_")}

            def kr(*a):
                return subprocess.run([os.path.join(KIT, "bin", "kit-run"), "--state-dir", os.path.join(root, "st"), "--config", cfg] + list(a),
                                      capture_output=True, text=True, env=env, timeout=60)
            r = kr("start", "r", "--adapter", "claude-code", "--cwd", cwd, "--task-file", task, "--wait")
            st = json.load(open(os.path.join(root, "st", "runs", "r", "state.json")))
            self.assertEqual((r.returncode, st["state"]), (0, "succeeded"), r.stderr + str(st["reason"]))
            self.assertEqual(uuid.UUID(st["session_id"]).version, 4)
            self.assertEqual(st["name"], "r")                                   # readable name kept in state, not in the id
            self.assertTrue(st["log_dir"].startswith(os.path.join(home, "." + "claude", "projects")))
            self.assertEqual(st["models_seen"], ["model-h"])
            self.assertEqual(st["tokens"]["output"], 5)
            r2 = kr("send", "r", "again", "--wait")
            st2 = json.load(open(os.path.join(root, "st", "runs", "r", "state.json")))
            self.assertEqual((r2.returncode, st2["rounds"], st2["session_id"]), (0, 2, st["session_id"]), r2.stderr)
            self.assertEqual(st2["tokens"]["output"], 10)                       # transcript grew across the resumed round
            self.assertFalse(run_record.validate(json.load(open(os.path.join(root, "st", "records", "r.json")))))


if __name__ == "__main__":
    unittest.main()
