import json, os, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from adapters import claude_code_trace as ct
from core import run_record, trace_summary

SCHEMA = os.path.join(KIT, "schemas", "trace.schema.json")


def asst(mid, t, tools=(), model="m-one", out=10):
    c = [{"type": "tool_use", "id": i, "name": n, "input": a} for i, n, a in tools] or [{"type": "text", "text": "SECRET-TEXT"}]
    return {"type": "assistant", "timestamp": t, "message": {"id": mid, "model": model, "content": c,
            "usage": {"input_tokens": 1, "cache_creation_input_tokens": 2, "cache_read_input_tokens": 3, "output_tokens": out}}}


def res(tid, t, err=False):
    b = {"type": "tool_result", "tool_use_id": tid, "content": "result-body-xyz"}
    if err:
        b["is_error"] = True
    return {"type": "user", "timestamp": t, "message": {"content": [b]}}


def write(lines, d, name="t.jsonl"):
    p = os.path.join(d, name)
    with open(p, "w") as f:
        for l in lines:
            f.write((l if isinstance(l, str) else json.dumps(l)) + "\n")
    return p


LINES = [
    "garbage",
    asst("a", "2026-01-01T00:00:00Z", [("c1", "Bash", {"cmd": "ls"})]),
    asst("a", "2026-01-01T00:00:00Z", [("c2", "Read", {"p": "x"})]),   # same message id: usage counted once
    res("c1", "2026-01-01T00:00:02Z", err=True),
    res("c2", "2026-01-01T00:00:03Z"),
    asst("b", "2026-01-01T00:00:04Z", [("c3", "Bash", {"cmd": "ls"})]),  # identical to failed c1 -> retry
    res("c3", "2026-01-01T00:10:04Z"),                                    # 600 s stall
    asst("c", "2026-01-01T00:10:05Z", [("c4", "Edit", {"k": 1})], model="m-two"),
    asst("d", "2026-01-01T00:10:06Z", [("c5", "Edit", {"k": 1})]),
    asst("e", "2026-01-01T00:10:07Z", [("c6", "Edit", {"k": 1})]),        # 3 identical in a row = loop
    asst("f", "2026-01-01T00:10:08Z"),
]


class Trace(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.t = ct.trace(write(LINES, self.d))
        self.s = self.t["summary"]

    def test_schema_valid(self):
        self.assertEqual(run_record.validate(self.t, run_record.load_schema(SCHEMA)), [])

    def test_summary(self):
        s = self.s
        self.assertEqual(s["n_turns"], 6)
        self.assertEqual(s["n_tool_calls"], 6)
        self.assertEqual(s["tool_histogram"], {"Bash": 2, "Read": 1, "Edit": 3})
        self.assertEqual((s["n_errors"], s["n_retries"]), (1, 1))
        self.assertEqual(s["tokens"], {"input": 6, "cache_creation": 12, "cache_read": 18, "output": 60})
        self.assertEqual(s["models"], ["m-one", "m-two"])
        self.assertEqual(s["loops"], {"count": 1, "max_run": 3})
        self.assertEqual(s["longest_stall_s"], 600)
        self.assertEqual(s["wall_s"], 608)
        self.assertAlmostEqual(s["error_rate"], 1 / 3)

    def test_durations_and_flags(self):
        r = [e for e in self.t["events"] if e["kind"] == "tool_result"]
        self.assertEqual([e["ok"] for e in r], [False, True, True])
        self.assertEqual(r[0]["duration_s"], 2)

    def test_no_text_or_args_stored(self):
        blob = json.dumps(self.t)
        for needle in ("SECRET-TEXT", "result-body-xyz", '"ls"', '"cmd"'):
            self.assertNotIn(needle, blob)

    def test_empty_and_cli(self):
        p = write([], self.d, "e.jsonl")
        self.assertEqual(ct.trace(p)["summary"]["n_turns"], 0)
        out = os.path.join(self.d, "o")
        subprocess.run([os.path.join(KIT, "bin", "kit-trace"), "--dir", self.d, "--out", out], check=True, capture_output=True)
        r = subprocess.run([os.path.join(KIT, "bin", "kit-trace-summary"), out], check=True, capture_output=True, text=True)
        agg = json.loads(r.stdout)
        self.assertEqual(agg["n_traces"], 2)
        self.assertEqual(agg["tool_calls"], 6)
        self.assertEqual(agg["loop_incidence"], 0.5)
        self.assertEqual(agg["stall_incidence"], 0.5)


if __name__ == "__main__":
    unittest.main()
