"""Gemini CLI adapter. Sources + fetch dates: docs/PROVIDERS.md. Session file format read from
google-gemini/gemini-cli packages/core/src/services/chatRecordingService.ts + chatRecordingTypes.ts."""
import glob
import json
import os
from .base import Adapter
from . import neutral
from core import safety


class GeminiCliAdapter(Adapter):
    name = "gemini-cli"
    mock_profile = "gemini-cli"
    executable = "gemini"
    api_style = "gemini"
    capabilities = {"hooks": "yes", "mcp": "yes", "skills": "yes", "subagents": "yes", "sandbox_flags": "partial",
                    "headless_json": "yes", "session_log": "yes", "token_usage": "yes"}
    # documented headless exit codes (docs/cli/headless.md): 0 ok, 1 general/API error, 42 input error, 53 turn limit
    exit_codes = {42: "usage-error", 53: "turn-limit"}
    # no true read-only flag: `plan` approval mode is the closest (UNVERIFIED that it forbids all writes)
    MODES = {"read-only": ["--approval-mode", "plan"], "workspace-write": ["--approval-mode", "auto_edit", "--sandbox"],
             "full-access": ["--approval-mode", "yolo"]}

    def build_argv(self, task, model=None, workdir=None, sandbox="workspace-write", session_id=None, extra=()):
        """Flags verified in docs/cli/cli-reference.md: -p, -m, --output-format stream-json, --approval-mode,
        --sandbox, --include-directories. No flag to pin the session id or cwd found -> launcher sets cwd."""
        self.check_sandbox(sandbox)
        a = ["gemini", "-p", task, "--output-format", "stream-json"] + self.MODES[sandbox]
        if model:
            a += ["--model", model]
        if workdir:
            a += ["--include-directories", workdir]
        return a + list(extra)

    def find_log(self, log_dir, session_id):
        """~/.gemini/tmp/<project_hash>/chats/session-<timestamp>-<first 8 of sessionId>.jsonl (subagent files are
        <sessionId>.jsonl under chats/<parentId>/)."""
        sid8 = str(session_id)[:8]  # trunc-ok: file-name id prefix
        for pat in ("session-*-%s.jsonl", "*/chats/session-*-%s.jsonl", "chats/session-*-%s.jsonl"):
            fallback = None
            for h in sorted(glob.glob(os.path.join(log_dir, pat % sid8)), reverse=True):
                got = self._header_sid(h)
                if got == session_id:
                    return h
                if got is None and fallback is None:
                    fallback = h          # no readable header: accept on the 8-char prefix alone
            if fallback:
                return fallback
        return None

    @staticmethod
    def _header_sid(path):
        """sessionId of the first record that has one (the file name only carries 8 chars: prefix collisions)."""
        try:
            with open(path, errors="replace") as fh:
                for _, line in zip(range(5), fh):
                    try:
                        d = json.loads(line)
                    except Exception:
                        continue
                    if isinstance(d, dict) and "sessionId" in d:
                        return d["sessionId"]
        except OSError:
            pass
        return None

    def parse_log(self, path):
        """JSONL of records: a metadata record (sessionId/projectHash/startTime), MessageRecords
        {id,timestamp,type:user|gemini|info|error|warning, tokens{input,output,cached,thoughts,tool,total}, model,
        toolCalls[{id,name,args,result,status,timestamp}]}, plus $set/$patch/$rewindTo update records (ignored here:
        their exact replay semantics are UNVERIFIED). A repeated message id replaces the earlier record.
        Tool status vocabulary UNVERIFIED: ok = status not in {error, cancelled, failed}."""
        msgs, order, meta = {}, [], {}
        with open(path, errors="replace") as fh:
            for line in fh:
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                if not isinstance(d, dict):
                    continue
                if "id" in d and "type" in d and isinstance(d["id"], str):
                    if d["id"] not in msgs:
                        order.append(d["id"])
                    msgs[d["id"]] = d
                elif "sessionId" in d:
                    meta.update({k: d[k] for k in ("sessionId", "projectHash", "startTime", "kind") if k in d})
        raw = []
        for mid in order:
            m = msgs[mid]
            if m.get("type") != "gemini":
                continue
            t = neutral.ts(m.get("timestamp"))
            tk = m.get("tokens")
            if not isinstance(tk, dict):
                tk = None
            if tk:                                          # a malformed bucket (string/NaN/huge/negative/bool) is not a report: usage unknown for this turn
                v = {k: (0 if tk.get(k) is None else safety.bucket(tk.get(k))) for k in ("cached", "input", "output", "thoughts")}
                if any(x is None for x in v.values()):
                    tk = None
            cached = v["cached"] if tk else 0
            # input = promptTokenCount (includes cached, Gemini API semantics; UNVERIFIED in the CLI) ; thoughts are
            # billed as output ("Output price including thinking tokens")
            raw.append(neutral.turn(t, m.get("model"), {
                "input": max(0, v["input"] - cached), "cache_read": cached,
                "output": v["output"] + v["thoughts"]} if tk else None))
            tcs = m.get("toolCalls")
            for c in tcs if isinstance(tcs, list) else []:
                if not isinstance(c, dict):
                    continue
                ct = neutral.ts(c.get("timestamp")) or t
                raw.append(neutral.tool_call(ct, c.get("name"), c.get("args"), c.get("id")))
                if c.get("status") is not None or c.get("result") is not None:
                    raw.append(neutral.tool_result(ct, str(c.get("status")).lower() not in ("error", "cancelled", "failed"),
                                                   c.get("result"), c.get("id")))
        return raw, meta


ADAPTER = GeminiCliAdapter()
