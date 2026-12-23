"""generic_jsonl: mapping-driven adapter for unknown / 'equivalent' agent CLIs whose session log is JSONL.
A mapping dict (JSON file) tells it where fields live. Dotted paths with integer list indexes ("a.b.0.c").
{ "name": "my-tool", "executable": "mytool", "api_style": "openai-chat",
  "argv": ["mytool", "run", "{task}", "--model", "{model}"],      # {task} {model} {workdir} {sandbox} {session_id}; unset var drops arg + its --flag
  "sandbox_map": {"read-only": "ro", "workspace-write": "rw", "full-access": "all"},
  "log_glob": "{session_id}*.jsonl",
  "turn_when": "usage",                  # event is a model turn if this path exists
  "tool_when": "tool.name",              # event is a tool call if this path exists
  "result_when": "tool_result",          # optional: event is a tool result if this path exists
  "fields": {"timestamp": "ts", "model": "model", "tool_name": "tool.name", "tool_args": "tool.args",
             "call_id": "tool.id", "result_ok": "tool_result.ok", "result_id": "tool_result.id",
             "usage": {"input": "usage.in", "cache_read": "usage.cached", "cache_creation": "usage.cw", "output": "usage.out"}},
  "exit_codes": {"2": "usage-error"}, "capabilities": {"hooks": "no", ...} }"""
import glob
import json
import os
from .base import Adapter, CAP_KEYS
from . import neutral


def get_path(obj, path):
    cur = obj
    for part in str(path).split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


class GenericJsonlAdapter(Adapter):
    def __init__(self, mapping):
        self.m = mapping
        self.name = mapping.get("name", "generic-jsonl")
        self.executable = mapping.get("executable")
        self.api_style = mapping.get("api_style", "mixed")
        self.capabilities = dict({k: "unverified" for k in CAP_KEYS}, **(mapping.get("capabilities") or {}))
        self.exit_codes = {int(k): v for k, v in (mapping.get("exit_codes") or {}).items()}

    @classmethod
    def from_file(cls, path):
        with open(path) as f:
            return cls(json.load(f))

    def build_argv(self, task, model=None, workdir=None, sandbox="workspace-write", session_id=None, extra=()):
        self.check_sandbox(sandbox)
        smap = self.m.get("sandbox_map") or {}
        vals = {"task": task, "model": model, "workdir": workdir, "sandbox": smap.get(sandbox, sandbox),
                "session_id": session_id}
        out = []
        for a in self.m["argv"]:
            keys = [k for k in vals if "{%s}" % k in a]
            if any(vals[k] is None for k in keys):
                if out and out[-1].startswith("-"):
                    out.pop()          # unset value: drop it and its preceding --flag
                continue
            out.append(a.format(**{k: v for k, v in vals.items() if v is not None}))
        return out + list(extra)

    def find_log(self, log_dir, session_id):
        pat = self.m.get("log_glob", "{session_id}*.jsonl").format(session_id=session_id)
        hits = sorted(glob.glob(os.path.join(log_dir, pat)))
        return hits[-1] if hits else None

    def parse_log(self, path):
        f = self.m["fields"]
        raw = []
        with open(path, errors="replace") as fh:
            for line in fh:
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                if not isinstance(d, dict):
                    continue
                t = neutral.ts(get_path(d, f["timestamp"])) if f.get("timestamp") else None
                if self.m.get("turn_when") and get_path(d, self.m["turn_when"]) is not None:
                    u = {k: get_path(d, p) for k, p in (f.get("usage") or {}).items()}
                    raw.append(neutral.turn(t, get_path(d, f["model"]) if f.get("model") else None, u))
                if self.m.get("tool_when") and get_path(d, self.m["tool_when"]) is not None:
                    raw.append(neutral.tool_call(t, get_path(d, f["tool_name"]),
                                                 get_path(d, f["tool_args"]) if f.get("tool_args") else None,
                                                 get_path(d, f["call_id"]) if f.get("call_id") else None))
                if self.m.get("result_when") and get_path(d, self.m["result_when"]) is not None:
                    ok = get_path(d, f["result_ok"]) if f.get("result_ok") else True
                    raw.append(neutral.tool_result(t, ok is not False, get_path(d, self.m["result_when"]),
                                                   get_path(d, f["result_id"]) if f.get("result_id") else None))
        return raw, {}
