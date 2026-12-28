"""AUT-06: real PreToolUse hook stdin captured from Claude Code 2.1.358 (`claude -p`, a hook with matcher `*` logging its stdin), with
paths and ids rewritten to placeholders (`{WORKDIR}`, `{HOME}`, `{PROJECT}`, zero uuids, `toolu_placeholder_NN`). The gate's argument
rules are checked against them: every key the harness sent is a declared `arg_keys` entry of the aliased class, and the decisions on
the rebased calls are the expected ones. Gate decisions only; nothing is executed."""
import importlib.util, json, os, sys, unittest  # noqa: F401 - importlib.util is needed by test_b0b_review at import time
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import REG, Box, call  # noqa: E402

FIXTURE = os.path.join(KIT, "tests", "fixtures", "hook-stdin", "pretooluse-2.1.358.jsonl")
WRITE = {"read_workdir", "search_workdir", "write_workdir"}
PATH_KEYS = {"Read": "file_path", "Write": "file_path", "Edit": "file_path", "NotebookEdit": "notebook_path", "Grep": "path", "Glob": "path"}
TOP_KEYS = {"session_id", "transcript_path", "cwd", "permission_mode", "hook_event_name", "tool_name", "tool_input", "tool_use_id",
            "prompt_id", "model", "effort", "context_window"}
# (tool, path relative to the workdir) -> (outcome, capability that must be present or None)
EXPECTED = {
    ("Read", "a.txt"): ("allow", None),
    ("Read", "nb.ipynb"): ("deny", "credentials"),            # ipynb is not a safe type: conservative, not a skip
    ("Grep", "."): ("allow", None),
    ("Glob", "src"): ("allow", None),
    ("Edit", "a.txt"): ("allow", None),
    ("NotebookEdit", "nb.ipynb"): ("allow", None),
    ("Write", ".mcp.json"): ("deny", "permission_edit"),       # D-156 harness_extensions
    ("Write", "mymod/.claude-plugin/plugin.json"): ("deny", "permission_edit"),
    ("Write", "mymod/hooks/hooks.json"): ("deny", "permission_edit"),
    # Known limit (docs/KNOWN-LIMITATIONS.md): a plugin's code file is protected only under the named locations; a directory loaded
    # with --plugin-dir or listed by a directory marketplace must be outside the workdir (launch contract, BACKLOG AUT-82).
    ("Write", "mymod/hooks/register.js"): ("allow", None),
}


def rows():
    with open(FIXTURE) as fh:
        return [json.loads(line) for line in fh if line.strip()]


class HookStdinFixtures(unittest.TestCase):
    def test_fixture_covers_the_six_file_tools(self):
        self.assertEqual({r["tool_name"] for r in rows()}, set(PATH_KEYS))
        for r in rows():
            self.assertEqual(set(r), TOP_KEYS, r["tool_name"])
            self.assertEqual(r["hook_event_name"], "PreToolUse")

    def test_every_sent_key_is_a_declared_arg_key(self):
        for r in rows():
            cls = REG["aliases"][r["tool_name"]]
            self.assertLessEqual(set(r["tool_input"]), set(REG["tools"][cls]["arg_keys"]), r["tool_name"])

    def test_path_forms(self):
        for r in rows():
            p = r["tool_input"][PATH_KEYS[r["tool_name"]]]
            if r["tool_name"] in ("Grep", "Glob"):
                self.assertFalse(p.startswith("{WORKDIR}") or p.startswith("/"), r)    # relative, as the model wrote it
            else:
                self.assertTrue(p.startswith("{WORKDIR}/"), r)                           # absolute: the harness expands it

    def test_rebased_calls_decide_as_expected(self):
        box = Box()
        self.addCleanup(box.cleanup)
        box.put("a.txt", "alpha line\n")
        box.put("src/s.py", "x = 1\n")
        box.put("nb.ipynb", json.dumps({"cells": [], "metadata": {}, "nbformat": 4, "nbformat_minor": 5}))
        seen = set()
        for r in rows():
            ti = json.loads(json.dumps(r["tool_input"]).replace("{WORKDIR}", box.wd))
            cwd = r["cwd"].replace("{WORKDIR}", box.wd)
            raw = ti.get(PATH_KEYS[r["tool_name"]], ".")
            key = (r["tool_name"], os.path.relpath(os.path.join(cwd, raw), box.wd))
            want, cap = EXPECTED[key]
            d = box.decide(call(r["tool_name"], ti, cwd=cwd), WRITE)
            self.assertEqual(d["outcome"], want, (key, d["reason_code"], d["capabilities"]))
            if cap:
                self.assertIn(cap, d["capabilities"], key)
            seen.add(key)
        self.assertEqual(seen, set(EXPECTED))


if __name__ == "__main__":
    unittest.main()
