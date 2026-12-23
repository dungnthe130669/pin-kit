"""claude-code adapter: reads Claude Code session transcripts (<projects_dir>/<session_id>.jsonl).
Knows the transcript format only; paths are always passed in by the deployment."""
import json
import os


def transcript_path(projects_dir, session_id):
    return os.path.join(projects_dir, session_id + ".jsonl")


def models_in(projects_dir, session_id):
    """Return (set_of_models|None, total_input_tokens, output_tokens). None = no transcript file."""
    f = transcript_path(projects_dir, session_id)
    if not os.path.exists(f):
        return None, 0, 0
    seen, ti, to = set(), 0, 0
    with open(f) as fh:
        for line in fh:
            try:
                d = json.loads(line)
            except Exception:
                continue
            m = d.get("message")
            if isinstance(m, dict) and "model" in m:
                seen.add(m["model"])
                u = m.get("usage") or {}
                ti += u.get("input_tokens", 0) + u.get("cache_creation_input_tokens", 0) + u.get("cache_read_input_tokens", 0)
                to += u.get("output_tokens", 0)
    return seen, ti, to


def token_usage(projects_dir, session_id):
    """Per-bucket token totals from a transcript, or None if no transcript."""
    f = transcript_path(projects_dir, session_id)
    if not os.path.exists(f):
        return None
    t = {"input": 0, "cache_creation": 0, "cache_read": 0, "output": 0}
    with open(f) as fh:
        for line in fh:
            try:
                d = json.loads(line)
            except Exception:
                continue
            m = d.get("message")
            if isinstance(m, dict) and "model" in m:
                u = m.get("usage") or {}
                t["input"] += u.get("input_tokens", 0)
                t["cache_creation"] += u.get("cache_creation_input_tokens", 0)
                t["cache_read"] += u.get("cache_read_input_tokens", 0)
                t["output"] += u.get("output_tokens", 0)
    return t


# ---- Adapter-contract implementation (see docs/ADAPTERS.md) ----------------------------------------------
from .base import Adapter, trace_error  # noqa: E402
from . import claude_code_trace  # noqa: E402


class ClaudeCodeAdapter(Adapter):
    name = "claude-code"
    executable = "claude"
    api_style = "anthropic-messages"
    capabilities = {"hooks": "yes", "mcp": "yes", "skills": "yes", "subagents": "yes", "sandbox_flags": "partial",
                    "headless_json": "yes", "session_log": "yes", "token_usage": "yes"}
    # permission modes from `claude --help` (local, 2.1.x): acceptEdits|auto|bypassPermissions|manual|dontAsk|plan
    session_id_style = "uuid"      # real CLI: "Error: Invalid session ID. Must be a valid UUID." (observed live 2026-12-07)
    hook_exit_style = "exit2-blocks"   # documented convention of the tool: exit 2 = block (not re-verified live)
    mock_profile = "claude-code"
    # tier -> model ids used by kit-init (vendor data lives HERE, never in core)
    tier_models = {"haiku": "claude-haiku-5-5", "sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5"}
    PERMISSION = {"read-only": "plan", "workspace-write": "acceptEdits", "full-access": "bypassPermissions"}

    def build_argv(self, task, model=None, workdir=None, sandbox="workspace-write", session_id=None, extra=()):
        self.check_sandbox(sandbox)
        a = ["claude", "-p", task, "--output-format", "stream-json", "--verbose",
             "--permission-mode", self.PERMISSION[sandbox]]
        if model:
            a += ["--model", model]
        if session_id:
            a += ["--session-id", session_id]
        if workdir:
            a += ["--add-dir", workdir]   # cwd itself is set by the launcher (subprocess cwd=)
        return a + list(extra)

    def build_resume_argv(self, task, session_id, model=None, workdir=None, sandbox="workspace-write", extra=()):
        """`claude -p TASK --resume SESSION` (same cwd as the first round: the tool keys history by cwd)."""
        self.check_sandbox(sandbox)
        a = ["claude", "-p", task, "--resume", session_id, "--output-format", "stream-json", "--verbose",
             "--permission-mode", self.PERMISSION[sandbox]]
        if model:
            a += ["--model", model]
        if workdir:
            a += ["--add-dir", workdir]
        return a + list(extra)

    def default_log_dir(self, cwd):
        """<tool home>/projects/<cwd with every non-alphanumeric char replaced by '-'> (observed layout)."""
        import re
        return os.path.join(os.path.expanduser("~"), "." + "claude", "projects", re.sub(r"[^A-Za-z0-9]", "-", os.path.realpath(cwd)))

    def find_log(self, log_dir, session_id):
        p = transcript_path(log_dir, session_id)
        return p if os.path.isfile(p) else None

    def trace(self, path):
        if not path or not os.path.isfile(path):
            return None
        try:
            return claude_code_trace.trace(path)
        except (OSError, ValueError, UnicodeError, RecursionError):
            return trace_error("trace-unreadable")


ADAPTER = ClaudeCodeAdapter()

# pre-0.15 name of the hook exit style, kept as a deprecated alias (registered here so core carries no tool name)
from core import hook_contract as _hc  # noqa: E402
_hc.register_style_alias("claude-code", "exit2-blocks")
