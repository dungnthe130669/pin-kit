"""Aider adapter. Sources + fetch dates: docs/PROVIDERS.md. Aider has no structured session transcript with tool calls;
the machine-readable signal is the analytics log (--analytics-log FILE, JSONL, written by aider/analytics.py
Analytics.event: {"event","properties","user_id","time"}), event "message_send" carrying prompt/completion tokens."""
import glob
import json
import os
from .base import Adapter
from . import neutral
from core import safety


class AiderAdapter(Adapter):
    name = "aider"
    mock_profile = "aider"
    executable = "aider"
    api_style = "mixed"          # litellm: provider chosen by model prefix
    capabilities = {"hooks": "no", "mcp": "no", "skills": "no", "subagents": "no", "sandbox_flags": "partial",
                    "headless_json": "no", "session_log": "partial", "token_usage": "partial"}
    # No documented exit-code table. main.py returns 1 on startup errors (UNVERIFIED mapping): 1 -> error (generic)

    def build_argv(self, task, model=None, workdir=None, sandbox="workspace-write", session_id=None, extra=()):
        """Flags verified in aider/args.py: --message, --yes-always, --model, --dry-run, --analytics-log,
        --llm-history-file, --no-pretty, --no-stream. Aider has NO sandbox: 'read-only' = --dry-run (no file
        writes), the other levels are identical (edits inside the git repo cwd; shell commands are not isolated).
        session_id names the log files only. workdir = launcher cwd."""
        self.check_sandbox(sandbox)
        sid = session_id or "aider"
        a = ["aider", "--message", task, "--yes-always", "--no-pretty", "--no-stream",
             "--analytics-log", "%s.analytics.jsonl" % sid, "--llm-history-file", "%s.llm.history" % sid]
        if sandbox == "read-only":
            a.append("--dry-run")
        if model:
            a += ["--model", model]
        return a + list(extra)

    def find_log(self, log_dir, session_id):
        hits = sorted(glob.glob(os.path.join(log_dir, "%s.analytics.jsonl" % session_id)))
        return hits[-1] if hits else None

    def parse_log(self, path):
        """Events 'message_send' -> one turn each: properties.main_model (None or '<provider>/REDACTED' for models
        not in aider's known-model DB: model identity can then be unverifiable), prompt_tokens -> input (cache
        breakdown not exposed: all counted as input), completion_tokens -> output. Other events ignored."""
        raw = []
        with open(path, errors="replace") as fh:
            for line in fh:
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                if not isinstance(d, dict) or d.get("event") != "message_send":
                    continue
                p = d.get("properties") if isinstance(d.get("properties"), dict) else {}
                raw.append(neutral.turn(neutral.ts(d.get("time")), p.get("main_model"),
                                        {"input": p.get("prompt_tokens"), "output": p.get("completion_tokens")}))
        return raw, {}


ADAPTER = AiderAdapter()
