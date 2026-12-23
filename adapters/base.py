"""Adapter contract (see docs/ADAPTERS.md). One Adapter subclass per agent CLI. Pure: no network, no real tool run;
paths are always passed in. A subclass fills class attributes and implements build_argv / find_log / parse_log.
Neutral vocabulary:
  sandbox levels : "read-only" | "workspace-write" | "full-access"
  outcomes       : "ok" | "blocked" | "crash" | "timeout" | "usage-error" | "turn-limit" | "error"
  capability val : "yes" | "partial" | "no" | "unverified"  (a claim without evidence is "unverified")"""
import os
from . import neutral
from core import safety

SANDBOX_LEVELS = ("read-only", "workspace-write", "full-access")
OUTCOMES = ("ok", "blocked", "crash", "timeout", "usage-error", "turn-limit", "error")
CAP_KEYS = ("hooks", "mcp", "skills", "subagents", "sandbox_flags", "headless_json", "session_log", "token_usage")
CAP_VALUES = ("yes", "partial", "no", "unverified")
SESSION_ID_STYLES = ("uuid", "free", "tool_assigned")
BLOCKED_MARKER = "BLOCKED:"   # kit convention: an agent that refuses/halts prints this on stdout


API_STYLES = ("anthropic-messages", "openai-chat", "openai-responses", "gemini", "mixed")


class Adapter:
    name = None            # registry key, also trace "source"
    executable = None      # binary name
    api_style = None       # anthropic-messages | openai-responses | openai-chat | gemini | mixed
    capabilities = {}      # CAP_KEYS -> CAP_VALUES
    exit_codes = {}        # exit code -> outcome, tool specific (checked before the generic rules)
    # how the tool accepts a session id: "uuid" = the kit must pass a valid UUID; "free" = any string; "tool_assigned" =
    # the tool picks the id itself (the kit passes none and calls discover_session_id after the round)
    session_id_style = "free"
    cost_semantics = "input_excludes_cache"  # how the tool's raw 'input' relates to cache; adapters normalise
    # --- adapter-owned vendor data (core never names a vendor/model; these are the ONLY place such names may live) ---
    tier_models = {}       # {tier_id: model_id} suggested tier map for kit-init (tier ids are open identifiers; {} = none)
    hook_exit_style = "neutral"   # how this tool's hooks block: "neutral" (always exit 0) | "exit2-blocks" (exit 2 = block)
    mock_profile = None    # name of this adapter's bin/mock-agent profile (None = the generic one); used by conformance

    # --- launch -----------------------------------------------------------------------------------------
    def build_argv(self, task, model=None, workdir=None, sandbox="workspace-write", session_id=None, extra=()):
        """Headless argv list (never a shell string). model=None = tool default (no pin)."""
        raise NotImplementedError

    def build_resume_argv(self, task, session_id, model=None, workdir=None, sandbox="workspace-write", extra=()):
        """Argv for a follow-up round in an existing session. Default (UNVERIFIED for tools that do not override):
        the normal argv with the session id pinned. Adapters whose tool has a real resume flag override this."""
        return self.build_argv(task, model=model, workdir=workdir, sandbox=sandbox, session_id=session_id, extra=extra)

    def new_session_id(self, name):
        """Session id the kit pins for a new run, per session_id_style (None = tool assigns it). `name` is the human-readable
        run name; it stays in run state, not in the id, unless the style is "free"."""
        import uuid
        if self.session_id_style == "uuid":
            return str(uuid.uuid4())
        if self.session_id_style == "tool_assigned":
            return None
        return "%s-%s" % (name, os.urandom(4).hex())

    def default_log_dir(self, cwd):
        """Where the real tool writes its session logs for a run launched in cwd (None = unknown; kit uses its own dir)."""
        return None

    # --- session discovery ABI (docs/ADAPTERS.md "Session discovery"; conformance check `session_discovery`) ---------
    # Who assigns: `uuid`/`free` -> the KIT (new_session_id, pinned before launch, recorded in run state before the spawn;
    # discovery is never used). `tool_assigned` -> the TOOL; the kit calls discover_sessions() ONCE per round, after the
    # agent process group has exited, with the round window [since_epoch, until_epoch] (until = round end).
    # discover_sessions returns EVERY candidate session id whose log activity falls in the window and that is not in
    # `exclude` (ids already attributed to another run of the same adapter), newest first; [] when none. It must be pure
    # (no writes) and must never guess. The kit assigns the id only when there is EXACTLY ONE candidate; zero -> the run
    # keeps session_id null (usage unknown, violation `session-not-found`); several -> session_id stays null and the run
    # records violation `session-ambiguous` (never a guess). A raised exception counts as zero candidates + a note.
    def discover_sessions(self, log_dir, since_epoch, until_epoch=None, exclude=()):
        return []

    def discover_session_id(self, log_dir, since_epoch, until_epoch=None, exclude=()):
        """Convenience: the unique candidate, else None (zero OR ambiguous; use discover_sessions to tell them apart)."""
        c = self.discover_sessions(log_dir, since_epoch, until_epoch, exclude)
        return c[0] if len(c) == 1 else None

    def make_discovery_fixture(self, log_dir, mtime):
        """Test support for the `session_discovery` conformance check (tool_assigned adapters MUST implement it): write ONE
        fake session log under log_dir whose activity time is `mtime` (epoch) and return its session id."""
        raise NotImplementedError

    def check_sandbox(self, sandbox):
        if sandbox not in SANDBOX_LEVELS:
            raise ValueError("sandbox must be one of %s" % (SANDBOX_LEVELS,))

    # --- logs -------------------------------------------------------------------------------------------
    def find_log(self, log_dir, session_id):
        """Path of the session log for session_id under log_dir, or None."""
        raise NotImplementedError

    def parse_log(self, path):
        """-> (raw_events, header) with raw events built via adapters.neutral.turn/tool_call/tool_result."""
        raise NotImplementedError

    def trace(self, path):
        """Neutral kit-trace of the log at path; None if the file is missing/unreadable."""
        if not path or not os.path.isfile(path):
            return None
        try:
            raw, _ = self.parse_log(path)
        except OSError:
            return None
        return neutral.build(self.name, raw)

    def trace_for(self, log_dir, session_id):
        """Neutral trace | None (no log found) | an ERROR RESULT (`trace["error"]` is a fixed code, `trace_error()` below) when the log
        exists but cannot be read/parsed. Never raises for an unreadable log; the error result has the normal trace shape with
        usage UNKNOWN, so consumers cannot mistake it for data and never price it."""
        try:
            return self.trace(self.find_log(log_dir, session_id))
        except Exception:  # noqa: BLE001  R14: the log is attacker-influenced; ANY parse failure is the typed unreadable result, never an escaping error
            return trace_error("trace-unreadable")

    def safe_trace(self, path):
        """trace(path) with the same typed-failure contract as trace_for (used by the type-confusion fuzz)."""
        try:
            return self.trace(path)
        except Exception:  # noqa: BLE001
            return trace_error("trace-unreadable")

    # --- usage / outcome / model ------------------------------------------------------------------------
    def usage(self, trace):
        """Token buckets {input, cache_creation, cache_read, output}; input EXCLUDES cached tokens. None = usage UNKNOWN
        (no trace, or the log carried no usage data) - never zeros."""
        if not trace or trace["summary"].get("usage_known") is False or trace["summary"].get("tokens") is None:
            return None
        return dict(trace["summary"]["tokens"])

    def usage_complete(self, trace):
        """True only if the trace carries at least one turn EVENT and EVERY turn event reported usage AND the summary agrees (usage()
        is then a full total). summary=true with zero events, an error result, or any turn without usage -> False (never "complete"
        on a summary alone). False with usage() not None = PARTIAL usage (lower bound): never price it as the session's cost."""
        if not isinstance(trace, dict) or trace.get("error") or not isinstance(trace.get("summary"), dict):
            return False
        turns = [e for e in (trace.get("events") or []) if isinstance(e, dict) and e.get("kind") == "turn"]
        return (bool(turns) and all(safety.valid_usage(e.get("usage")) for e in turns)
                and trace["summary"].get("usage_complete") is True and self.usage(trace) is not None)

    def models_in(self, log_dir, session_id):
        """(set_of_models | None if no log, total_input_tokens | None, output_tokens | None) - what tier-smoke needs.
        Unknown usage is None, never 0."""
        t = self.trace_for(log_dir, session_id)
        if t is None:
            return None, None, None
        u = self.usage(t)
        if u is None:
            return set(t["summary"]["models"]), None, None
        return set(t["summary"]["models"]), u["input"] + u["cache_creation"] + u["cache_read"], u["output"]

    def outcome(self, exit_code, stdout="", timed_out=False):
        if timed_out:
            return "timeout"
        if BLOCKED_MARKER in (stdout or ""):
            return "blocked"
        if exit_code in self.exit_codes:
            return self.exit_codes[exit_code]
        if exit_code == 0:
            return "ok"
        if exit_code is not None and (exit_code < 0 or exit_code >= 128):
            return "crash"       # killed by a signal (or shell-style 128+n)
        return "error"

    def model_mismatch(self, trace, expected):
        """Models seen in the trace that differ from the expected one ([] = fine; ['<none>'] = no model seen)."""
        seen = (trace or {}).get("summary", {}).get("models") or []
        if not seen:
            return ["<none>"]
        return [m for m in seen if m != expected]

    def describe(self):
        return {"name": self.name, "executable": self.executable, "api_style": self.api_style,
                "capabilities": dict(self.capabilities),
                "session_id_style": self.session_id_style, "hook_exit_style": self.hook_exit_style,
                "tier_models": dict(self.tier_models)}

    def validate_declaration(self):
        errs = []
        for k in CAP_KEYS:
            if self.capabilities.get(k) not in CAP_VALUES:
                errs.append("capability %s missing/invalid" % k)
        if self.session_id_style not in SESSION_ID_STYLES:
            errs.append("session_id_style invalid: %r" % (self.session_id_style,))
        for k in ("name", "executable", "api_style"):
            if not getattr(self, k):
                errs.append("%s not set" % k)
        if self.hook_exit_style not in ("neutral", "exit2-blocks"):
            errs.append("hook_exit_style invalid: %r" % (self.hook_exit_style,))
        if self.api_style and self.api_style not in API_STYLES:
            errs.append("api_style invalid: %r (one of %s)" % (self.api_style, ", ".join(API_STYLES)))
        return errs


def trace_error(code):
    """Typed error result for an unreadable log: normal trace shape, fixed `error` code (no message text: it could echo content),
    usage unknown, zero events."""
    return {"error": code, "events": [], "summary": {"models": [], "n_turns": 0, "turns_with_usage": 0, "tokens": None,
                                                     "usage_known": False, "usage_complete": False}}
