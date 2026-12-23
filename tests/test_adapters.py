"""Parser tests on the hand-written synthetic transcripts + adapter contract details."""
import json, os, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
import adapters
from adapters import neutral
from adapters.generic_jsonl import GenericJsonlAdapter, get_path

FX = os.path.join(KIT, "tests", "fixtures", "transcripts")
GEN = os.path.join(KIT, "deployments", "example", "generic-mapping.json")


def tr(name, fname, **kw):
    return adapters.get(name, **kw).trace(os.path.join(FX, fname))


class CodexParse(unittest.TestCase):
    def test_usage_dedupe_and_cache_split(self):
        s = tr("codex", "codex-rollout.synthetic.jsonl")["summary"]
        self.assertEqual(s["n_turns"], 2)                       # duplicate total + null info skipped
        self.assertEqual(s["tokens"], {"input": 500, "cache_creation": 0, "cache_read": 1900, "output": 90})
        self.assertEqual(s["models"], ["model-codex-a"])
        self.assertEqual((s["n_tool_calls"], s["n_errors"]), (2, 1))
        self.assertEqual(s["tool_histogram"], {"shell": 1, "apply_patch": 1})

    def test_no_args_or_text_leak(self):
        self.assertNotIn("Begin Patch", json.dumps(tr("codex", "codex-rollout.synthetic.jsonl")))

    def test_find_log_nested_layout(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "2026", "01", "01"); os.makedirs(p)
            f = os.path.join(p, "rollout-2026-01-01T00-00-00-abc123.jsonl"); open(f, "w").write("{}\n")
            self.assertEqual(adapters.get("codex").find_log(d, "abc123"), f)
            self.assertIsNone(adapters.get("codex").find_log(d, "zzz"))

    def test_argv_verified_flags(self):
        a = adapters.get("codex").build_argv("T", "m", "/w", "full-access")
        self.assertEqual(a[:4], ["codex", "exec", "--json", "--sandbox"])
        self.assertIn("danger-full-access", a)
        self.assertEqual(a[-1], "T")


class GeminiParse(unittest.TestCase):
    def test_replace_by_id_and_tokens(self):
        t = tr("gemini-cli", "gemini-session.synthetic.jsonl")
        s = t["summary"]
        self.assertEqual(s["n_turns"], 2)                       # m3 appears twice: later record wins
        self.assertEqual(s["tokens"], {"input": 450, "cache_creation": 0, "cache_read": 1400, "output": 72})  # thoughts -> output
        self.assertEqual((s["n_tool_calls"], s["n_errors"]), (2, 1))
        self.assertEqual(s["models"], ["model-gemini-a"])

    def test_exit_codes(self):
        a = adapters.get("gemini-cli")
        self.assertEqual([a.outcome(c) for c in (0, 1, 42, 53)], ["ok", "error", "usage-error", "turn-limit"])

    def test_prefix_collision_resolved_by_header(self):
        with tempfile.TemporaryDirectory() as d:
            for sid in ("aaaaaaaa-1", "aaaaaaaa-2"):
                n = "session-2026-x-%s.jsonl" % ("aaaaaaaa" if sid.endswith("1") else "1-aaaaaaaa")
                open(os.path.join(d, n), "w").write(json.dumps({"sessionId": sid}) + "\n")
            a = adapters.get("gemini-cli")
            self.assertTrue(a.find_log(d, "aaaaaaaa-2").endswith("1-aaaaaaaa.jsonl"))
            self.assertTrue(a.find_log(d, "aaaaaaaa-1").endswith("-aaaaaaaa.jsonl") and "-1-" not in a.find_log(d, "aaaaaaaa-1"))

    def test_argv(self):
        a = adapters.get("gemini-cli").build_argv("T", "m", None, "read-only")
        self.assertEqual(a[:2], ["gemini", "-p"]); self.assertIn("plan", a)


class AiderParse(unittest.TestCase):
    def test_message_send_only(self):
        t = tr("aider", "aider-analytics.synthetic.jsonl")
        s = t["summary"]
        self.assertEqual((s["n_turns"], s["n_tool_calls"]), (2, 0))
        self.assertEqual(s["tokens"], {"input": 2000, "cache_creation": 0, "cache_read": 0, "output": 400})

    def test_redacted_model_is_mismatch(self):
        a = adapters.get("aider"); t = tr("aider", "aider-analytics.synthetic.jsonl")
        self.assertEqual(a.model_mismatch(t, "model-aider-a"), ["somevendor/REDACTED"])

    def test_read_only_is_dry_run(self):
        a = adapters.get("aider")
        self.assertIn("--dry-run", a.build_argv("T", sandbox="read-only"))
        self.assertNotIn("--dry-run", a.build_argv("T", sandbox="workspace-write"))
        self.assertEqual(a.capabilities["mcp"], "no")


class GenericParse(unittest.TestCase):
    def test_mapping(self):
        s = tr("generic-jsonl", "generic.synthetic.jsonl", mapping=GEN)["summary"]
        self.assertEqual(s["tokens"], {"input": 100, "cache_creation": 5, "cache_read": 40, "output": 20})
        self.assertEqual((s["n_tool_calls"], s["n_errors"], s["n_retries"]), (2, 1, 1))   # identical call after a failure = retry

    def test_get_path(self):
        self.assertEqual(get_path({"a": [{"b": 3}]}, "a.0.b"), 3)
        self.assertIsNone(get_path({"a": 1}, "a.b"))
        self.assertIsNone(get_path({"a": []}, "a.2"))

    def test_argv_drops_unset(self):
        a = adapters.get("generic-jsonl", mapping=GEN)
        self.assertEqual(a.build_argv("T", None, None, "read-only"), ["mytool", "run", "T", "--mode", "ro"])
        self.assertEqual(a.build_argv("T", "m", None, "full-access")[-4:], ["--model", "m", "--mode", "all"])

    def test_mapping_from_dict_unknown_caps_unverified(self):
        a = GenericJsonlAdapter({"name": "x", "executable": "x", "argv": ["x", "{task}"], "fields": {}})
        self.assertTrue(all(v == "unverified" for v in a.capabilities.values()))


class OpenCode(unittest.TestCase):
    EXP, EV = "opencode-export.synthetic.json", "opencode-run-events.synthetic.jsonl"

    def test_export_totals_and_models(self):
        t = tr("opencode", self.EXP); s = t["summary"]
        self.assertEqual(s["n_turns"], 2)                 # compaction + token-less assistant message ignored
        self.assertEqual(s["tokens"], {"input": 150, "cache_creation": 40, "cache_read": 300, "output": 35})  # reasoning folded into output
        self.assertEqual(s["models"], ["model-oc-a", "model-oc-b"])
        self.assertEqual(s["tool_histogram"], {"bash": 1, "edit": 2, "read": 1})
        self.assertEqual((s["n_errors"], s["n_retries"]), (2, 1))   # identical failing edit retried

    def test_export_no_text_or_args(self):
        b = json.dumps(tr("opencode", self.EXP))
        for w in ("SECRET-TEXT", "SECRET-OUTPUT", "SECRET-PATCH", "boom"):
            self.assertNotIn(w, b)

    def test_export_times_in_seconds(self):
        s = tr("opencode", self.EXP)["summary"]
        self.assertAlmostEqual(s["wall_s"], 8.0, places=3)

    def test_events_stream(self):
        t = tr("opencode", self.EV); s = t["summary"]
        self.assertEqual(s["n_turns"], 2)
        self.assertEqual(s["tokens"], {"input": 15, "cache_creation": 8, "cache_read": 70, "output": 7})
        self.assertEqual(s["models"], [])                 # the event stream carries no model id
        self.assertEqual((s["n_tool_calls"], s["n_errors"]), (2, 1))
        self.assertEqual(adapters.get("opencode").model_mismatch(t, "provA/model-oc-a"), ["<none>"])

    def test_model_mismatch_provider_prefix(self):
        a, t = adapters.get("opencode"), tr("opencode", self.EXP)
        self.assertEqual(a.model_mismatch(t, "provA/model-oc-a"), ["model-oc-b"])
        self.assertEqual(a.model_mismatch(t, "model-oc-a"), ["model-oc-b"])
        self.assertEqual(a.model_mismatch({"summary": {"models": ["anthropic/claude-x"]}}, "openrouter/anthropic/claude-x"), [])

    def test_argv_and_logs(self):
        a = adapters.get("opencode")
        self.assertEqual(a.build_argv("T", "p/m", "/w", "read-only"),
                         ["opencode", "run", "--format", "json", "--model", "p/m", "--dir", "/w", "--agent", "plan", "T"])
        self.assertIn("--auto", a.build_argv("T", sandbox="full-access"))
        self.assertNotIn("--session", a.build_argv("T", session_id="abc"))
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "s1.json"); open(f, "w").write("{}")
            self.assertEqual(a.find_log(d, "s1"), f); self.assertIsNone(a.find_log(d, "zz"))

    def test_outcomes_generic(self):
        a = adapters.get("opencode")
        self.assertEqual([a.outcome(c) for c in (0, 1, 130, -9)], ["ok", "error", "crash", "crash"])


class Registry(unittest.TestCase):
    def test_names_and_unknown(self):
        self.assertEqual(sorted(adapters.registry()), ["aider", "claude-code", "codex", "gemini-cli", "opencode"])
        with self.assertRaises(KeyError):
            adapters.get("nope")

    def test_neutral_trace_identical_schema(self):
        keys = None
        for n, f in (("codex", "codex-rollout.synthetic.jsonl"), ("gemini-cli", "gemini-session.synthetic.jsonl"),
                     ("aider", "aider-analytics.synthetic.jsonl")):
            k = sorted(tr(n, f)["summary"])
            keys = keys or k
            self.assertEqual(k, keys)


if __name__ == "__main__":
    unittest.main()
