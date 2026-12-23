"""OpenCode adapter (github.com/anomalyco/opencode, formerly sst/opencode; MIT). Facts + fetch date 2026-12-11 are in
docs/PROVIDERS.md and docs/REFERENCE-OSS-AGENTS.md; read from the repo's source/docs only, the tool was never run.
Two log shapes are accepted (auto-detected):
  1. `opencode export SESSION` JSON document  {info, messages:[...]}  (packages/schema/src/session-transfer.ts,
     session-message.ts). Assistant message: model{id,providerID}, tokens{input,output,reasoning,cache{read,write}},
     cost, time.created (ms), content[{type: text|reasoning|tool, ...}]; tool: id, name, state{status}, time.
  2. `opencode run --format json` stdout, JSONL events {type, timestamp(ms), sessionID, part} with type
     step_start|step_finish|tool_use|text|reasoning|error (packages/cli/src/run/noninteractive.ts). step_finish
     carries tokens+cost but NO model id; tool_use is emitted once the tool is completed or errored.
The live store is SQLite (packages/core/src/session/sql.ts), not a file this adapter reads: the launcher exports."""
import json
import os
from .base import Adapter
from . import neutral
from core import safety


class OpenCodeAdapter(Adapter):
    name = "opencode"
    mock_profile = "opencode"
    executable = "opencode"
    api_style = "mixed"          # Vercel AI SDK providers: anthropic, openai, google, bedrock, azure, openai-compatible...
    capabilities = {"hooks": "yes", "mcp": "yes", "skills": "yes", "subagents": "yes", "sandbox_flags": "partial",
                    "headless_json": "yes", "session_log": "partial", "token_usage": "yes"}
    # No documented exit-code table; the run handler sets process.exitCode = 1 on error (noninteractive.ts), the
    # interactive export sets 130 on cancel -> generic mapping (1 error, >=128 crash).

    def build_argv(self, task, model=None, workdir=None, sandbox="workspace-write", session_id=None, extra=()):
        """Flags verified in docs cli.mdx `run`: --format json, --model provider/model, --dir, --agent, --auto.
        Sandbox: OpenCode has NO OS sandbox. read-only = built-in `plan` agent (documented as "no code changes");
        workspace-write and full-access = `--auto` (approve everything not explicitly denied), identical argv.
        session_id cannot be pinned (--session CONTINUES an existing id) -> ignored; the launcher names the export file."""
        self.check_sandbox(sandbox)
        a = ["opencode", "run", "--format", "json"]
        if model:
            a += ["--model", model]
        if workdir:
            a += ["--dir", workdir]
        a += ["--agent", "plan"] if sandbox == "read-only" else ["--auto"]
        return a + list(extra) + [task]

    def find_log(self, log_dir, session_id):
        for ext in (".json", ".jsonl"):
            p = os.path.join(log_dir, session_id + ext)
            if os.path.isfile(p):
                return p
        return None

    def parse_log(self, path):
        with open(path, errors="replace") as fh:
            text = fh.read()
        try:
            doc = json.loads(text)
        except Exception:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("messages"), list):
            return self._export(doc)
        return self._events(text)

    @staticmethod
    def _ms(v):
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            try:
                return neutral.ts(v / 1000.0)
            except OverflowError:
                return None
        return neutral.ts(v)

    @staticmethod
    def _d(v):
        return v if isinstance(v, dict) else {}

    @staticmethod
    def _usage(tk):
        tk = tk if isinstance(tk, dict) else {}
        if not tk:
            return None
        c = tk.get("cache") if isinstance(tk.get("cache"), dict) else {}
        # input is already the NON-cached part (SessionUsage.tokens: nonCachedInputTokens). reasoning is billed as
        # output (calculateCost: (output + reasoning) * output price) -> folded into output.
        out, rea = (0 if tk.get(k) is None else safety.bucket(tk.get(k)) for k in ("output", "reasoning"))
        if out is None or rea is None:
            return None                                  # malformed output/reasoning bucket: not a usage report (never coerced)
        return {"input": tk.get("input"), "cache_read": c.get("read"), "cache_creation": c.get("write"), "output": out + rea}

    def _export(self, doc):
        raw, info = [], doc.get("info") if isinstance(doc.get("info"), dict) else {}
        for m in doc["messages"]:
            if not isinstance(m, dict) or m.get("type") != "assistant":
                continue
            t0 = self._ms(self._d(m.get("time")).get("created"))
            for c in m.get("content") if isinstance(m.get("content"), list) else []:
                if not isinstance(c, dict) or c.get("type") != "tool":
                    continue
                tt = self._d(c.get("time"))
                st = c.get("state") if isinstance(c.get("state"), dict) else {}
                raw.append(neutral.tool_call(self._ms(tt.get("created")) or t0, c.get("name") or "tool", st.get("input"), c.get("id")))
                if st.get("status") in ("completed", "error"):
                    raw.append(neutral.tool_result(self._ms(tt.get("completed")) or t0, st.get("status") == "completed",
                                                   st.get("content") if st.get("status") == "completed" else st.get("error"), c.get("id")))
            if isinstance(m.get("tokens"), dict):
                mod = m.get("model") if isinstance(m.get("model"), dict) else {}
                raw.append(neutral.turn(self._ms(self._d(m.get("time")).get("completed")) or t0, mod.get("id"), self._usage(m["tokens"])))
        return raw, {"id": info.get("id")}

    def _events(self, text):
        raw, sid = [], None
        for line in text.splitlines():
            try:
                d = json.loads(line)
            except Exception:
                continue
            if not isinstance(d, dict):
                continue
            sid = sid or d.get("sessionID")
            t, p, ty = self._ms(d.get("timestamp")), d.get("part") if isinstance(d.get("part"), dict) else {}, d.get("type")
            if ty == "tool_use":
                st = p.get("state") if isinstance(p.get("state"), dict) else {}
                raw.append(neutral.tool_call(t, p.get("tool") or "tool", st.get("input"), p.get("id")))
                if st.get("status") in ("completed", "error"):
                    raw.append(neutral.tool_result(t, st.get("status") == "completed",
                                                   st.get("output") if st.get("status") == "completed" else st.get("error"), p.get("id")))
            elif ty == "step_finish" and isinstance(p.get("tokens"), dict):
                raw.append(neutral.turn(t, None, self._usage(p["tokens"])))   # model id is not in the event stream
        return raw, {"id": sid}

    def model_mismatch(self, trace, expected):
        """Trace models are bare ids (providerID dropped); the CLI is given 'provider/model'. A model id may itself
        contain '/', so only the FIRST segment is the provider (Model.Ref.parse in packages/schema/src/model.ts)."""
        bare = expected.split("/", 1)[1] if "/" in expected else expected
        seen = (trace or {}).get("summary", {}).get("models") or []
        if not seen:
            return ["<none>"]
        return [m for m in seen if m not in (expected, bare)]


ADAPTER = OpenCodeAdapter()
