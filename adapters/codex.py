"""OpenAI Codex CLI adapter. Sources + fetch dates: docs/PROVIDERS.md. Rollout format read from openai/codex source
(codex-rs/protocol/src/protocol.rs, codex-rs/rollout/src/recorder.rs); fields marked UNVERIFIED were not confirmed."""
import glob
import json
import os
from .base import Adapter
from . import neutral
from core import safety


class CodexAdapter(Adapter):
    name = "codex"
    mock_profile = "codex"
    executable = "codex"
    api_style = "openai-responses"
    capabilities = {"hooks": "yes", "mcp": "yes", "skills": "yes", "subagents": "partial", "sandbox_flags": "yes",
                    "headless_json": "yes", "session_log": "yes", "token_usage": "yes"}
    session_id_style = "tool_assigned"   # thread id is assigned by the tool (no pin flag found)
    SANDBOX = {"read-only": "read-only", "workspace-write": "workspace-write", "full-access": "danger-full-access"}

    def build_argv(self, task, model=None, workdir=None, sandbox="workspace-write", session_id=None, extra=()):
        """`codex exec` flags verified: --json, -s/--sandbox, -m/--model, -C/--cd, PROMPT positional.
        session_id cannot be pinned (thread id is assigned by the tool; no flag found) -> ignored."""
        self.check_sandbox(sandbox)
        a = ["codex", "exec", "--json", "--sandbox", self.SANDBOX[sandbox]]
        if model:
            a += ["--model", model]
        if workdir:
            a += ["--cd", workdir]
        return a + list(extra) + [task]

    def build_resume_argv(self, task, session_id, model=None, workdir=None, sandbox="workspace-write", extra=()):
        """`codex exec resume SESSION TASK` (subcommand shape UNVERIFIED against a live install; flags as build_argv)."""
        self.check_sandbox(sandbox)
        a = ["codex", "exec", "--json", "--sandbox", self.SANDBOX[sandbox]]
        if model:
            a += ["--model", model]
        if workdir:
            a += ["--cd", workdir]
        return a + list(extra) + ["resume", session_id, task]

    def discover_sessions(self, log_dir, since_epoch, until_epoch=None, exclude=()):
        """Every rollout file whose mtime is inside [since-1s, until+1s] and whose trailing UUID is not excluded, newest first.
        The thread id is the trailing UUID of the file name."""
        import re
        found = {}
        for pat in ("rollout-*.jsonl", "*/*/*/rollout-*.jsonl"):
            for f in glob.glob(os.path.join(log_dir, pat)):
                m = re.search(r"([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})(?:_[^/]*)?\.jsonl$", f)
                try:
                    mt = os.path.getmtime(f)
                except OSError:
                    continue
                if m and mt >= since_epoch - 1 and (until_epoch is None or mt <= until_epoch + 1) and m.group(1) not in exclude:
                    found[m.group(1)] = max(mt, found.get(m.group(1), 0))
        return [k for k, _ in sorted(found.items(), key=lambda kv: -kv[1])]

    def make_discovery_fixture(self, log_dir, mtime):
        import uuid
        sid = str(uuid.uuid4())
        path = os.path.join(log_dir, "rollout-2026-01-01T00-00-00-%s.jsonl" % sid)
        os.makedirs(log_dir, exist_ok=True)
        safety.write_text_atomic(path, "{}\n")
        os.utime(path, (mtime, mtime))
        return sid

    def find_log(self, log_dir, session_id):
        """<codex_home>/sessions/YYYY/MM/DD/rollout-<timestamp>-<thread_id>.jsonl (nested layout) or flat; the
        thread id is the file-name suffix (recorder.rs)."""
        for pat in ("rollout-*-%s.jsonl", "*/*/*/rollout-*-%s.jsonl", "rollout-*-%s_*.jsonl", "*/*/*/rollout-*-%s_*.jsonl"):
            hits = sorted(glob.glob(os.path.join(log_dir, pat % session_id)))
            if hits:
                return hits[-1]
        return None

    def parse_log(self, path):
        """Lines: {"timestamp", "type": session_meta|turn_context|response_item|event_msg, "payload": {...}}.
        Tool calls = response_item function_call (+ function_call_output by call_id); usage = event_msg token_count
        (info.last_token_usage per model call). Tool 'ok' from function_call_output is UNVERIFIED (assumed true
        unless output.success is false)."""
        raw, model, meta, last_total = [], None, {}, None
        with open(path, errors="replace") as fh:
            for line in fh:
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                if not isinstance(d, dict):
                    continue
                t, ty, p = neutral.ts(d.get("timestamp")), d.get("type"), d.get("payload")
                if not isinstance(p, dict):
                    continue
                if ty == "session_meta":
                    meta = {"id": p.get("id"), "provider": p.get("model_provider")}
                elif ty == "turn_context":
                    model = p.get("model") or model
                elif ty == "response_item":
                    k = p.get("type")
                    if k in ("function_call", "custom_tool_call", "local_shell_call"):
                        name = p.get("name") or k
                        raw.append(neutral.tool_call(t, name, p.get("arguments") if "arguments" in p else p.get("input") or p.get("action"),
                                                     p.get("call_id")))
                    elif k in ("function_call_output", "custom_tool_call_output"):
                        out = p.get("output")
                        ok = not (isinstance(out, dict) and out.get("success") is False)
                        raw.append(neutral.tool_result(t, ok, out, p.get("call_id")))
                elif ty == "event_msg" and p.get("type") == "token_count":
                    info = p.get("info")
                    if not isinstance(info, dict):
                        continue
                    ttu = info.get("total_token_usage")
                    tot = ttu.get("total_tokens") if isinstance(ttu, dict) else None
                    if not (tot is None or isinstance(tot, (int, str))):
                        tot = repr(tot)
                    if tot is not None and tot == last_total:
                        continue          # same cumulative total re-emitted
                    last_total = tot
                    u = info.get("last_token_usage")
                    if not u or not isinstance(u, dict):
                        continue      # no usage in this event: not a usage-bearing turn (never a zero turn)
                    nb = {k: u.get(k) for k in ("cached_input_tokens", "cache_write_input_tokens", "input_tokens", "output_tokens")}
                    vals = {k: (0 if v is None else safety.bucket(v)) for k, v in nb.items()}
                    if any(v is None for v in vals.values()):
                        continue      # a malformed bucket (string/NaN/huge/negative) is not a usage report: never coerced into a number
                    cached, cw = vals["cached_input_tokens"], vals["cache_write_input_tokens"]
                    # input_tokens INCLUDES cached (TokenUsage::non_cached_input = input - cached: verified).
                    # Whether cache_write is inside input_tokens is UNVERIFIED; assumed inside.
                    raw.append(neutral.turn(t, model, {
                        "input": max(0, vals["input_tokens"] - cached - cw), "cache_read": cached,
                        "cache_creation": cw, "output": vals["output_tokens"]}))
        return raw, meta


ADAPTER = CodexAdapter()
