"""B9 offline shadow replay (docs/autonomy/SHADOW-MEASURE.md, SHADOW-DECISIONS.md S1-S7).

Reads agent-session transcript JSONL (read-only), re-roots every absolute path under an empty temp root (path-only rebase, S2), decides each
de-duplicated tool_use with PRODUCTION `autonomy_gate.gate()` once per grant profile against throwaway temp logs (S3, S5), and returns
AGGREGATE COUNTS over closed label sets only (S6): no message text, tool input, path, session/agent id, MCP server name or date beyond the
`corpus` header the operator asked for. No classification logic lives here. Nothing is executed and nothing but the temp root is written.
Every decision runs inside the content guard (core/shadow_fsguard.py, AUT-77): production sees only an allowlist (the temp root, the host's
system/global git config files, the exec profiles' fixed executables, the kit's schemas and data), so no file or directory a transcript
names is opened, listed or read, whatever the path form."""
import contextlib
import fnmatch
import hashlib
import math
import json
import os
import datetime
import posixpath
import re
import shutil
import signal
import sys
import tempfile
import threading
import time

from core import autonomy_gate, autonomy_policy as pol, decision_log, evidence_store, safety, shadow_fsguard

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA = "kit-shadow-replay/1"
PROFILES = ("read", "code", "po", "all")
_BASE = {"read": ("read_workdir", "search_workdir", "session_internal")}     # D-161: harness-internal session tools for every profile
_BASE["code"] = _BASE["read"] + ("write_workdir",)
_BASE["po"] = _BASE["code"] + ("network_read", "dispatch")
BUILTIN = ("Read", "Write", "Edit", "Bash", "NotebookEdit", "Agent", "Glob", "Grep", "TodoWrite", "Skill", "ToolSearch", "WebFetch", "WebSearch")
UNAVAILABLE = "UNAVAILABLE"
EXT_LABELS = ("md", "ts", "tsx", "js", "jsx", "json", "jsonl", "py", "sh", "yml", "yaml", "toml", "css", "html", "sql", "svg", "txt", "astro",
              "vue", "png", "jpg", "output", "log", "template", "none", "other")   # CLOSED list (shadow-hist increment, extended shadow-hist increment): an
# extension outside it is counted as `other`, never printed. jpeg -> jpg; `template` = final extension `template` or `tmpl` (one rule)
EXT_ALIAS = {"jpeg": "jpg", "tmpl": "template"}
# outside_grant_causes enum (shadow-hist increment): which of the two capabilities a Read/search call lacked, from decide()'s own capability set
OUTSIDE_CAUSES = ("credentials", "read_outside_roots", "credentials_and_read_outside_roots", "other")
# read_cause_by_roots_mode (shadow-roots increment): CLOSED cause enum of one Read/search call WITH a file target, under two read-roots assumptions
ROOT_MODES = ("recorded_cwd", "fixed_sample")
READ_CAUSES = ("within_policy", "read_outside_roots", "credentials", "credentials_and_read_outside_roots", "other_deny", "park")
MAX_EXTRA_ROOTS = 64


# gate_error cause enum (shadow-hist increment). CLOSED: derived from the exception class and the FIXED message prefixes the core raises; the
# exception text itself, a path or an argument is never kept. Every path to `gate_error` (autonomy_gate.decide/gate) maps to exactly one.
GATE_ERROR_CAUSES = ("bad_goal_id", "invalid_registry", "deployment_check", "malformed_call", "bad_path_argument", "bad_ctx",
                     "confine_budget", "local_policy_file", "fs_permission", "fs_os_error", "recursion", "encoding", "log_state_or_transient",
                     "unknown")
_CAUSE_PREFIX = (("tool call needs a valid goal_id", "bad_goal_id"), ("invalid capability registry", "invalid_registry"),
                 ("deployment check failed", "deployment_check"), ("tool call needs a string", "malformed_call"),
                 ("unsupported argument", "malformed_call"), ("a policy-checked argument", "malformed_call"),
                 ("a path argument", "bad_path_argument"), ("cwd must be", "bad_path_argument"), ("a glob pattern", "bad_path_argument"),
                 ("a root must be", "bad_ctx"), ("a trusted execution context", "bad_ctx"), ("ctx needs exactly", "bad_ctx"),
                 ("ctx.agent must", "bad_ctx"), ("ctx.roots needs", "bad_ctx"), ("local safe-types file", "local_policy_file"),
                 ("invalid local safe-types", "local_policy_file"))


def gate_error_cause(call, grants, reg, state, ctx, log_dir, anchor):
    """Why did autonomy_gate.gate() park `gate_error`? Re-runs ONLY the read-only classification (`autonomy_gate._decide`, which gate() itself
    calls through decide()) on the same inputs and maps the exception to GATE_ERROR_CAUSES. When the re-run succeeds the failure was in the
    log/state stage or was transient (e.g. a wall-clock budget): `log_state_or_transient`. Nothing is written, the text is dropped."""
    try:
        lctx = dict(ctx, roots=dict(ctx["roots"], log=log_dir, checkpoint=anchor.dir))
    except Exception:  # noqa: BLE001
        return "bad_ctx"
    try:
        autonomy_gate._decide(call, grants, reg, state, lctx)
    except pol.BudgetExceeded:
        return "confine_budget"
    except RecursionError:
        return "recursion"
    except UnicodeError:
        return "encoding"
    except PermissionError:
        return "fs_permission"
    except OSError:
        return "fs_os_error"
    except ValueError as e:
        m = str(e)
        return next((c for pre, c in _CAUSE_PREFIX if m.startswith(pre)), "unknown")
    except Exception:  # noqa: BLE001
        return "unknown"
    return "log_state_or_transient"


def outside_cause(call, dec, grants, reg):
    """For a Read/search call denied `outside_grant`: which stop-list capability the grant lacked, from the decision's own capability set
    (decide() exposes `capabilities`; nothing in core is touched). None when the call is not a read/search call. `other` = the missing set is
    not exactly {credentials}, {read_outside_roots} or both. Path-only replay: see SHADOW-MEASURE.md."""
    try:
        cls, _args = pol._parts(call, reg)
        cf = (reg["tools"].get(cls) or {}).get("confine")
        if not cf or cf["op"] not in ("read", "search"):
            return None
        c = reg["confinement"]
        cred, outside = c["credentials_capability"], c["outside_capability"][cf["op"]]
        missing = set(dec["capabilities"]) - set(grants)
    except Exception:  # noqa: BLE001
        return "other"
    return {frozenset([cred]): "credentials", frozenset([outside]): "read_outside_roots",
            frozenset([cred, outside]): "credentials_and_read_outside_roots"}.get(frozenset(missing), "other")


_WILD = re.compile(r"[*?\[]")


def pattern_root(pattern):
    """Directory class of an extra-root pattern: the components before the first one holding a wildcard (`/tmp/X/*` -> `/tmp/X`); a pattern
    without wildcard roots at its dirname. None when that would be `/` (refused). The root is a DIRECTORY, never the matched file, so the
    gate's path/name evidence (`.env`, `secrets/`) is still evaluated relative to it."""
    parts = [c for c in pattern.split("/") if c]
    keep = []
    for i, c in enumerate(parts):
        if _WILD.search(c):
            break
        keep.append(c)
    else:
        keep = keep[:-1]                       # no wildcard: dirname
    root = posixpath.normpath("/" + "/".join(keep))
    return None if root in ("/", "//") or ".." in keep else root


def check_extra_roots(patterns):
    """Validate --extra-read-root patterns: absolute, no NUL, bounded count, root not `/`. -> tuple. ValueError (fixed text, never the pattern)."""
    pats = tuple(patterns or ())
    if len(pats) > MAX_EXTRA_ROOTS:
        raise ValueError("too many --extra-read-root patterns")
    if not all(isinstance(x, str) and x.startswith("/") and "\0" not in x for x in pats):
        raise ValueError("--extra-read-root must be an absolute path pattern")
    if any(pattern_root(x) is None for x in pats):
        raise ValueError("--extra-read-root needs a literal directory before the first wildcard")
    return pats


def extra_roots_for(call_orig_paths, patterns, fs):
    """Re-rooted extra read roots: for each ORIGINAL absolute target path matching a pattern (fnmatch, `*` allowed; match on the normalised
    absolute path BEFORE re-rooting), the pattern's DIRECTORY root (`pattern_root`) is added, re-rooted like the call's own paths. Pattern
    text is not kept."""
    out = []
    for q in call_orig_paths:
        if isinstance(q, str) and q.startswith("/") and "\0" not in q:
            n = posixpath.normpath(q if not q.startswith("//") else "/" + q.lstrip("/"))
            for pt in patterns:
                if fnmatch.fnmatchcase(n, pt):
                    r = pattern_root(pt)
                    if r:
                        out.append(rebase(r, fs))
    return out


def read_cause(call, dec, grants, reg):
    """One decision of a Read/search call (already known to have a file target) -> READ_CAUSES."""
    if dec["outcome"] == "allow":
        return "within_policy"
    if dec["reason_code"] == "outside_grant":
        oc = outside_cause(call, dec, grants, reg)
        return oc if oc in ("credentials", "read_outside_roots", "credentials_and_read_outside_roots") else "other_deny"
    return "park" if dec["outcome"] == "park" else "other_deny"


def ext_label(path):
    """Lower-cased FINAL extension of `path` mapped into EXT_LABELS: no extension (dotfile such as `.env`, trailing dot, non-string) -> none,
    any extension not in the closed list (secret-looking, very long, unicode, multi-dot) -> other. Pure; the extension text is never kept."""
    if not isinstance(path, str):
        return "none"
    e = posixpath.splitext(posixpath.basename(path))[1][1:].lower()
    if not e:
        return "none"
    e = EXT_ALIAS.get(e, e)
    return e if e in EXT_LABELS and e not in ("none", "other") else "other"
PATH_KEYS = ("file_path", "notebook_path", "path")
AGENT = {"uid": 65534, "gids": [65534]}     # synthetic identity: classification binds it into the fingerprint, nothing here is deployed
NOW = "2026-01-01T00:00:00Z"          # fixed: the temp log's timestamps are never output, and a fixed value keeps the chain deterministic
EXE_LABELS = frozenset("""git grep rg find ls cat sed awk head tail wc sort uniq cut tr diff echo printf pwd cd mkdir rm mv cp touch chmod chown ln
python python3 pip pip3 pytest make npm npx node yarn pnpm cargo go gh curl wget docker kubectl ssh scp rsync tar unzip zip jq xargs tee
sleep kill ps tmux systemctl journalctl sudo bash sh env export test which date stat file du df tree""".split())
LIMITS = {
    "sample_size_caveat": "A replay can FALSIFY a goal-level 99% claim; it can only SUPPORT call-level claims. 0 failing goals out of n bound the "
                          "goal failure rate only to about 3/n at 95% (50 clean goals: about 6%); a goal-level 99% needs about 300 clean goals.",
    "biased_sample": "Transcripts come from a harness with no autonomy gate: the agent adapted to no gate, so these counts measure the distance "
                     "between today's habits and the gate, not the behaviour of a gated agent.",
    "path_only_classification": "Paths are re-rooted and nothing is opened: content-, hardlink-, symlink- and kit_enforcement-based hits are "
                                "not measured, so rule.* counts are lower bounds.",
    "human_turns": "Human turns are not direction requests; human_turns_per_100_calls is an upper bound of the ungated baseline.",
    "classification_only": "This is a classification measurement, not a deployment decision (the deployment check is not evaluated). On a host "
                           "where the agent and the kit share one uid the live gate parks every call as gate_error by design; this replay "
                           "skips that one check (inside this module only) so reason and capabilities can be measured.",
    "uncomputable": "KPIs that need direction records, group B/C evaluation, outcomes or a live gated run print UNAVAILABLE, never 0.",
}


def _ts(s):
    try:
        t = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if t.tzinfo is None:                 # a timestamp without an offset is read as UTC, never as the host's local time
            t = t.replace(tzinfo=datetime.timezone.utc)
        return t.timestamp()
    except Exception:  # noqa: BLE001
        return None


def _utc(ts, fmt):
    try:
        return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime(fmt)
    except Exception:  # noqa: BLE001
        return None


def parse_date(text):
    """`YYYY-MM-DD` (ASCII digits, a real calendar date, nothing else) -> the same string; anything else -> ValueError without echoing it."""
    if isinstance(text, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):
        try:
            datetime.date.fromisoformat(text)
            return text
        except ValueError:
            pass
    raise ValueError("a date must be YYYY-MM-DD")


def _name(v):
    return v if isinstance(v, str) else None


def sha(s):
    return hashlib.sha256(str(s).encode("utf-8", "replace")).hexdigest()


def tool_label(name):
    if not isinstance(name, str):
        return "other"
    if name in BUILTIN:
        return name
    m = re.match(r"^mcp__(.+?)__", name)
    if m:
        return "mcp:" + sha(m.group(1))[:6]  # trunc-ok: 6-hex class label of a hash
    return "other"


def rebase(p, fs):
    """Absolute path -> under the empty temp root; anything else unchanged (relative paths, `~`)."""
    if isinstance(p, str) and p.startswith("/") and "\0" not in p:
        return fs + posixpath.normpath(p if not p.startswith("//") else "/" + p.lstrip("/"))
    return p


def one_root(v):
    """AUT-77: a leading `//` collapsed to `/` (the same directory on Linux). normpath keeps a leading `//`, so the replay hands
    production every bounded-shell argv item and cwd in this form (production's parent walks end on `//` since AUT-78)."""
    return "/" + v.lstrip("/") if isinstance(v, str) and v.startswith("//") else v


def _home_of(cwd):
    m = re.match(r"^(/(?:home|Users)/[^/]+|/root)(/|$)", cwd or "")
    return m.group(1) if m else None


def map_call(tu, goal, cwd, fs):
    """One recorded tool_use -> the `call` handed to gate() (SHADOW-MEASURE.md 2.2). `fs` is the temp root's fs dir."""
    args = tu.get("input")
    if isinstance(args, dict):
        args = {k: (rebase(v, fs) if k in PATH_KEYS else v) for k, v in args.items()}
        if isinstance(args.get("argv"), list):
            args["argv"] = [one_root(w) for w in args["argv"]]
        if "cwd" in args:
            args["cwd"] = one_root(args["cwd"])
    else:
        args = {}
    return {"goal_id": goal, "tool": tu.get("name"), "args": args, "cwd": rebase(cwd, fs) if isinstance(cwd, str) and cwd else fs}


def _ctx(call, cwd, fs, tmp, profile, cfgdir):
    cfg = []
    h = _home_of(cwd)
    if h and cfgdir:
        cfg.append(rebase(h + "/" + cfgdir, fs))
    return {"executor": "shadow-replay", "workdir": call["cwd"],
            "agent": dict(AGENT, gids=list(AGENT["gids"])),
            "roots": {"log": os.path.join(tmp, "log-" + profile), "checkpoint": os.path.join(tmp, "ck-" + profile), "agent_config": cfg,
                      "evidence": os.path.join(tmp, "ev-" + profile)}}     # throwaway evidence store per profile (H1-DECISIONS.md D1)


def grants_of(profile, reg):
    if profile == "all":
        return frozenset(c["id"] for c in reg["capabilities"])
    return frozenset(_BASE[profile])


def first_word(cmd):
    t = cmd.split() if isinstance(cmd, str) else []
    i = 0                               # an index, not slices: linear in the command length
    while i < len(t) and t[i] == "cd":
        try:
            i = t.index("&&", i) + 1
        except ValueError:
            break
    while i < len(t) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t[i]):
        i += 1
    if i == len(t):
        return "other"
    w = posixpath.basename(t[i])
    return w if w in EXE_LABELS else "other"


def composed(cmd):
    return isinstance(cmd, str) and bool(re.search(r"[\n|><;&`]|\$\(", cmd))


def _hash_files(dirs):
    out = []
    for d in dirs:
        for dp, _dn, fns in os.walk(d):
            for f in fns:
                if f.endswith((".jsonl", ".json")):
                    out.append(os.path.join(dp, f))
    return sorted(set(out), key=lambda p: (sha(p), p))


def _pct(vals, q):
    s = sorted(vals)
    return s[min(len(s) - 1, math.floor(q * (len(s) - 1) + 0.5))] if s else UNAVAILABLE


def _is_human_turn(d):
    if d.get("type") != "user" or d.get("isSidechain"):
        return False
    m = d.get("message")
    c = m.get("content") if isinstance(m, dict) else None
    if isinstance(c, str):
        return True
    return isinstance(c, list) and any(isinstance(b, dict) and b.get("type") == "text" for b in c) and not any(
        isinstance(b, dict) and b.get("type") == "tool_result" for b in c)


class _Cnt(dict):
    def add(self, k, n=1):
        self[k] = self.get(k, 0) + n


def _stat(label):
    return {"calls": 0, "by_outcome": _Cnt(), "by_reason_code": _Cnt(), "by_capability": _Cnt(), "by_tool_reason": _Cnt(),
            "new_escalations": 0, "gate_open": 0, "gate_error": 0, "gate_error_causes": _Cnt(), "outside_causes": _Cnt(), "chains_ok": 0, "chains_failed": 0, "unlogged": 0, "_sess": {}}


@contextlib.contextmanager
def _skip_deployment_check(active):
    """The ONE place the gate's start-up deployment check is switched off, for the duration of a replay (maintainer request (shadow-rebase)):
    `autonomy_policy.deployment_check` is replaced by a stub returning [] and always restored. The autonomy core has no bypass parameter
    and gets none; other callers in this process never see the stub outside the `with` (offline CLI, single thread)."""
    if not active:
        yield
        return
    orig = pol.deployment_check
    pol.deployment_check = lambda ctx: []
    try:
        yield
    finally:
        pol.deployment_check = orig


class _NoFsyncOs:
    """Stand-in for the `os` module inside decision_log, evidence_store and safety only: every attribute is the real one except `fsync`, a no-op."""
    def __getattr__(self, name):
        return getattr(os, name)

    @staticmethod
    def fsync(fd):
        return None


@contextlib.contextmanager
def _no_durability(active):
    """Speed only, never gate semantics (SHADOW-DECISIONS.md S9). The replayed log and anchor live in a throwaway temp dir that is deleted at
    exit, so (1) the durability syscalls buy nothing: for one replay `decision_log.os`, `evidence_store.os` and `safety.os` are replaced by a
    proxy whose fsync is a no-op and `safety._fsync_dir` by a no-op; (2) every append re-verifies the whole session history (and every
    evidence-store put the whole store, H1), so four PURE validators are memoised for the replay (`decision_log.record_errors` by the
    canonical record, `decision_log._sidecar_errors` by the canonical (escalation, record, goal), `evidence_store.item_errors` by the
    canonical item, `autonomy_policy.registry_errors` by registry identity); a
    memo hit returns exactly what the function returned for the same input. All of it is restored in `finally`; the global `os.fsync` is never
    touched (the --out document stays durable) and the autonomy core is unchanged. `--fsync` runs the unmodified path."""
    if not active:
        yield
        return
    saved = (decision_log.os, safety.os, safety._fsync_dir, decision_log.record_errors, pol.registry_errors, decision_log._sidecar_errors,
             evidence_store.os, evidence_store.item_errors)
    rec_orig, reg_orig, side_orig, item_orig = saved[3], saved[4], saved[5], saved[7]
    rec_memo, reg_memo, side_memo, item_memo = {}, {}, {}, {}

    def record_errors(r):
        try:
            key = decision_log.canonical(r)
        except Exception:  # noqa: BLE001 - not canonicalisable (e.g. NaN): let the real validator judge it
            return rec_orig(r)
        if key not in rec_memo:
            rec_memo[key] = list(rec_orig(r))
        return list(rec_memo[key])

    def registry_errors(reg):
        if id(reg) not in reg_memo:
            reg_memo[id(reg)] = (reg, list(reg_orig(reg)))      # the registry object is kept alive so its id cannot be reused
        return list(reg_memo[id(reg)][1])
    def sidecar_errors(e, rec, goal_id):
        try:
            key = decision_log.canonical([e, rec, goal_id])
        except Exception:  # noqa: BLE001
            return side_orig(e, rec, goal_id)
        if key not in side_memo:
            side_memo[key] = list(side_orig(e, rec, goal_id))
        return list(side_memo[key])

    def item_errors(it):
        try:
            key = decision_log.canonical(it)
        except Exception:  # noqa: BLE001
            return item_orig(it)
        if key not in item_memo:
            item_memo[key] = list(item_orig(it))
        return list(item_memo[key])
    decision_log.os = safety.os = evidence_store.os = _NoFsyncOs()
    safety._fsync_dir = lambda d: None
    decision_log.record_errors, pol.registry_errors, decision_log._sidecar_errors = record_errors, registry_errors, sidecar_errors
    evidence_store.item_errors = item_errors
    try:
        yield
    finally:
        (decision_log.os, safety.os, safety._fsync_dir, decision_log.record_errors, pol.registry_errors, decision_log._sidecar_errors,
         evidence_store.os, evidence_store.item_errors) = saved


last_guard_stats = {}          # the last replay's content guard counts (refused / blocked / unknown): tests and diagnostics only


@contextlib.contextmanager
def _content_guard(tmp, reg, classification_only):
    """AUT-77: the content guard for one replay (core/shadow_fsguard.py), always uninstalled. With --no-classification-only the gate's own
    deployment check (host installation facts, no transcript input) runs with the guard off, as a live gate runs it."""
    from core import shadow_bash_map  # noqa: F401 - imported lazily by _bash_cov_add; loaded here so no import happens inside a phase
    g = shadow_fsguard.Guard(tmp, os.path.join(tmp, "fs"), reg)
    g.install(suspend=() if classification_only else ((pol, "deployment_check"),))
    try:
        yield g
    finally:
        g.uninstall()
        last_guard_stats.clear()
        last_guard_stats.update(g.stats())


@contextlib.contextmanager
def _sigterm_cleans_up():
    """For one replay. The SIGTERM handler records the signal and raises SystemExit only between `arm()` and `disarm()`, the replay
    body, and only once; so setup and cleanup are never interrupted. A signal recorded before `arm()` makes `arm()` raise. At the end the
    previous handler is put back and given any recorded signal: with the default one the process ends by SIGTERM. Yields (arm, disarm).
    Nothing is installed off the main thread, over an ignored signal or over a handler not set from Python. SIGKILL, an out-of-memory
    kill and other signals still leave the temp root behind."""
    got, armed = [], []

    def stop(signum, frame):
        got.append(signum)
        if armed:
            armed.clear()                   # once: a second signal must not interrupt the unwinding
            raise SystemExit(128 + signum)

    def arm():
        armed.append(True)
        if got:
            armed.clear()
            raise SystemExit(128 + signal.SIGTERM)
    prev = signal.getsignal(signal.SIGTERM)
    if threading.current_thread() is not threading.main_thread() or prev in (None, signal.SIG_IGN):
        yield arm, armed.clear
        return
    try:
        signal.signal(signal.SIGTERM, stop)
        yield arm, armed.clear
    finally:
        signal.signal(signal.SIGTERM, prev)
        if got:
            signal.raise_signal(signal.SIGTERM)


def replay(dirs, profiles=PROFILES, max_files=2000, max_calls=200000, max_seconds=600, observe=None, agent_config_dir=None,
           classification_only=True, since=None, until=None, fsync=False, progress_every=0, progress_out=None, extra_read_roots=(),
           bash_coverage=False):
    """-> the output document (dict). `since`/`until`: inclusive UTC dates `YYYY-MM-DD` of the line timestamps (ValueError if malformed or
    since > until). `fsync`: keep the durability syscalls on the throwaway log (default off). `progress_every` N > 0: a counts-only line to
    `progress_out` (default stderr) every N calls per profile. `agent_config_dir`: name of the per-user agent config dir under HOME (rebased, never opened) so writes
    to it hit the protected-resource rule; supplied by the CLI. `extra_read_roots`: patterns for the `fixed_sample` roots mode of read_cause_by_roots_mode (never printed). `bash_coverage`: add the `bash_coverage` block (the offline Bash mapper, core/shadow_bash_map.py). `observe(profile, call, ctx, decision)` is a test seam, never used by the CLI."""
    t0 = time.monotonic()
    since = parse_date(since) if since is not None else None
    until = parse_date(until) if until is not None else None
    if since and until and since > until:
        raise ValueError("--since is after --until")
    extra_read_roots = check_extra_roots(extra_read_roots)
    reg = pol.load_registry()
    ep = reg["exec_profiles"]
    with _sigterm_cleans_up() as (arm, disarm):
        tmp = tempfile.mkdtemp(prefix="kit-shadow-")
        try:
            with _skip_deployment_check(classification_only), _no_durability(not fsync), _content_guard(tmp, reg, classification_only) as guard:
                try:
                    arm()
                    doc = _replay(dirs, tuple(profiles), max_files, max_calls, max_seconds, observe, t0, reg, ep, tmp, agent_config_dir,
                                  (since, until), (progress_every or 0), progress_out, extra_read_roots, bash_coverage, guard)
                finally:
                    disarm()
            doc["classification_only"] = bool(classification_only)
            doc["fsync"] = bool(fsync)
            return doc
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


def _replay(dirs, profiles, max_files, max_calls, max_seconds, observe, t0, reg, ep, tmp, cfgdir, win=(None, None), prog=0, prog_out=None, extra=(), bash_coverage=False, guard=None):
    phase = guard.phase if guard is not None else contextlib.nullcontext
    fs = os.path.join(tmp, "fs")                # never created: every target is absent to decide()
    files = _hash_files(dirs)
    corpus = {"transcript_dirs": list(dirs), "date_min": UNAVAILABLE, "date_max": UNAVAILABLE, "files_seen": len(files), "files_read": 0,
              "files_skipped": 0, "lines": 0, "unparsable_lines": 0, "sessions": 0, "sessions_with_calls": 0, "tool_calls": 0,
              "subagent_calls": 0, "human_turns": 0}
    since, until = win
    dmin = dmax = None
    complete = True
    cov = {"files_not_read": 0, "calls_not_read": 0}
    wnd = {"requested_since": since, "requested_until": until, "calls_excluded": 0, "lines_excluded": 0, "no_timestamp_calls": 0,
           "no_timestamp_lines": 0}
    xsids, nr_sids, xseen, nrseen = set(), set(), {}, {}    # sessions with an excluded line / only seen after a budget stop; dedupe sets
    if prog:
        out = prog_out or sys.stderr

        def tick(p):
            out.write("kit-shadow: progress files=%d calls=%d elapsed=%ds profile=%s\n" % (
                corpus["files_read"], corpus["tool_calls"], time.monotonic() - t0, p))
            out.flush()
    else:
        tick = None
    tools, mapping = _Cnt(), {}
    bash = {"first_word": _Cnt(), "composed": 0, "match_profile": _Cnt(), "by_first_word_all_reason": {}}
    hours = _Cnt()
    sess_hour = {}
    prof = {p: _stat(p) for p in profiles}
    sessions = {}          # session id -> {"goal", "turns", "calls", "gstate": {profile: {}}, "seen": set()}
    anchors = {p: decision_log.FileAnchor(os.path.join(tmp, "ck-" + p)) for p in profiles}
    for p in profiles:                          # H1: gate() refuses to run without an evidence store; a throwaway one, 0700 under tmp
        os.makedirs(os.path.join(tmp, "ev-" + p), mode=0o700, exist_ok=True)
    cbt = {"numerator": 0, "denominator": 0, "not_evaluable": 0, "_num_ext": _Cnt(), "_den_ext": _Cnt()}
    rcm = {p: _new_rcm() for p in profiles}
    exec_resolved = {}
    bcov = {p: _new_bash_cov() for p in profiles if p != "all"} if bash_coverage else None
    for name, p in sorted(ep["profiles"].items()):
        try:
            exec_resolved[name] = pol._resolve_exe(name, ep, p) is not None
        except Exception:  # noqa: BLE001
            exec_resolved[name] = False
    stop = False            # a budget ended the gated pass: the rest of the input is only COUNTED (coverage), never gated

    def out_of_time():
        return time.monotonic() - t0 >= max_seconds

    def tool_uses(d):
        m = d.get("message")
        blocks = m.get("content") if isinstance(m, dict) and d.get("type") == "assistant" else None
        return [b for b in blocks if isinstance(b, dict) and b.get("type") == "tool_use"] if isinstance(blocks, list) else []

    def fresh_in(seen, sid, uid):
        """True the first time (sid, uid) is seen in `seen`; a call without an id is always new."""
        if uid is None:
            return True
        st = seen.setdefault(sid, set())
        if uid in st:
            return False
        st.add(uid)
        return True
    for path in files:
        if not stop and (corpus["files_read"] >= max_files or out_of_time()):
            complete = False
            stop = True
        try:
            fh = open(path, "rb")
        except OSError:
            if not stop:
                corpus["files_skipped"] += 1
            continue
        if stop:
            cov["files_not_read"] += 1
        else:
            corpus["files_read"] += 1
        with fh:
            for raw in fh:
                try:
                    d = json.loads(raw.decode("utf-8", "replace"))
                except Exception:  # noqa: BLE001
                    d = None
                if not stop:
                    corpus["lines"] += 1
                if not isinstance(d, dict):
                    if not stop:
                        corpus["unparsable_lines"] += 1
                    continue
                ts = _ts(d.get("timestamp") or "") if isinstance(d.get("timestamp"), str) else None
                dstr = _utc(ts, "%Y-%m-%d") if ts is not None else None
                sid = _name(d.get("sessionId")) or "anon-" + sha(path)[:8]  # trunc-ok: date prefix / hash-id prefix, not user text
                if since or until:
                    why = "no_timestamp" if dstr is None else "date" if (since and dstr < since) or (until and dstr > until) else None
                    if why:
                        xsids.add(sid)
                        wnd["lines_excluded" if why == "date" else "no_timestamp_lines"] += 1
                        for b in tool_uses(d):
                            if fresh_in(xseen, sid, _name(b.get("id"))):
                                wnd["calls_excluded" if why == "date" else "no_timestamp_calls"] += 1
                        continue
                if stop:
                    nr_sids.add(sid)
                    for b in tool_uses(d):
                        uid = _name(b.get("id"))
                        if uid is not None and sid in sessions and uid in sessions[sid]["seen"]:
                            continue
                        if fresh_in(nrseen, sid, uid):
                            cov["calls_not_read"] += 1
                    continue
                if dstr:
                    dmin = dstr if dmin is None or dstr < dmin else dmin
                    dmax = dstr if dmax is None or dstr > dmax else dmax
                s = sessions.get(sid)
                if s is None:
                    corpus["sessions"] += 1
                    s = sessions[sid] = {"goal": "g-" + sha(sid)[:16], "turns": 0, "calls": 0, "seen": set(), "gstate": {p: {} for p in profiles}}  # trunc-ok: date prefix / hash-id prefix, not user text
                if _is_human_turn(d):
                    s["turns"] += 1
                    corpus["human_turns"] += 1
                for b in tool_uses(d):
                    uid = _name(b.get("id"))
                    if uid is not None and uid in s["seen"]:
                        continue
                    if not stop and (corpus["tool_calls"] >= max_calls or out_of_time()):
                        complete = False
                        stop = True
                    if stop:
                        nr_sids.add(sid)
                        if fresh_in(nrseen, sid, uid):
                            cov["calls_not_read"] += 1
                        continue
                    if uid is not None:
                        s["seen"].add(uid)
                    with phase():                  # AUT-77: production sees only the allowlist while it decides
                        _one(b, d, s, ts, dstr, corpus, tools, mapping, bash, hours, sess_hour, prof, profiles, reg, ep, tmp, fs, anchors, observe, cfgdir, cbt, tick, prog, rcm, extra, bcov)
    for sid, s in sessions.items():
        if s["calls"]:
            corpus["sessions_with_calls"] += 1
    with phase():
        for p in profiles:
            _verify_chains(prof[p], p, sessions, tmp, anchors[p])
    if dmin:
        corpus["date_min"], corpus["date_max"] = dmin, dmax
    known = set(sessions) | nr_sids
    wnd["sessions_excluded"] = len(xsids - known)
    wnd["sessions_straddling"] = len(xsids & known)
    corpus["window"] = {k: wnd[k] for k in sorted(wnd)}
    cov["sessions_not_read"] = len(nr_sids - set(sessions))
    doc = _document(corpus, complete, tools, mapping, bash, hours, sess_hour, prof, profiles, sessions, reg, ep, exec_resolved,
                     (max_files, max_calls, max_seconds), time.monotonic() - t0, cbt, rcm, extra)
    doc["coverage"] = {k: cov[k] for k in sorted(cov)}
    doc["bash_coverage"] = _bash_cov_doc(bcov, reg) if bcov is not None else UNAVAILABLE
    return doc


def _one(b, d, s, ts, dstr, corpus, tools, mapping, bash, hours, sess_hour, prof, profiles, reg, ep, tmp, fs, anchors, observe, cfgdir, cbt, tick=None, prog=0, rcm=None, extra=(), bcov=None):
    name = _name(b.get("name"))
    label = tool_label(name)
    corpus["tool_calls"] += 1
    side = bool(d.get("isSidechain"))
    if side:
        corpus["subagent_calls"] += 1
    s["calls"] += 1
    tools.add(label)
    cwd = d.get("cwd") if isinstance(d.get("cwd"), str) else None
    step = "t%d" % s["turns"]
    if side:
        step += "-a" + sha(_name(d.get("agentId")) or "")[:8]  # trunc-ok: date prefix / hash-id prefix, not user text
    h = _utc(ts, "%H") if ts is not None else None
    if h:
        hours.add(h)
        sess_hour[(s["goal"], dstr, h)] = sess_hour.get((s["goal"], dstr, h), 0) + 1
    inp = b.get("input") if isinstance(b.get("input"), dict) else {}
    if label in BUILTIN:        # unknown-key mapping drift: counts, plus key NAMES for built-in tools only
        cls = reg["aliases"].get(label)
        ak = reg["tools"].get(cls, {}).get("arg_keys") if cls else None
        if ak is not None:
            bad = [k for k in inp if k not in ak]
            ent = mapping.setdefault(label, {"calls_with_unknown_keys": 0, "unknown_key_names": set()})
            if bad:
                ent["calls_with_unknown_keys"] += 1
                ent["unknown_key_names"].update(k for k in bad if isinstance(k, str) and re.match(r"^[a-z_]{1,32}$", k))
    first = None
    if label == "Bash":
        cmd = inp.get("command")
        first = first_word(cmd)
        bash["first_word"].add(first)
        if composed(cmd):
            bash["composed"] += 1
        try:
            mp = pol.match_profile(cmd, ep)
        except Exception:  # noqa: BLE001
            mp = None
        bash["match_profile"].add(mp["profile"] if mp else "none")
    c0 = map_call(b, s["goal"], cwd, fs)
    _by_type(c0, _ctx(c0, cwd, fs, tmp, profiles[0], cfgdir), reg, cbt)
    for p in profiles:
        call = map_call(b, s["goal"], cwd, fs)
        ctx = _ctx(call, cwd, fs, tmp, p, cfgdir)
        dec, _esc, lr = autonomy_gate.gate(call, step_id=step, grants=grants_of(p, reg), registry=reg, state=s["gstate"][p],
                                           log_dir=ctx["roots"]["log"], anchor=anchors[p], ctx=ctx, now=NOW,
                                           evidence=evidence_store.Store(ctx["roots"]["evidence"]))
        if observe:
            observe(p, call, ctx, dec)
        if rcm is not None:
            _read_modes(call, ctx, p, reg, s["gstate"][p], anchors[p], rcm[p], b, fs, extra)
        if bcov is not None and label == "Bash" and p in bcov:
            _bash_cov_add(bcov[p], dec, inp.get("command"), first, p, reg, s["goal"], cwd, fs, ctx, anchors[p])
        st = prof[p]
        st["calls"] += 1
        st["by_outcome"].add(dec["outcome"])
        st["by_reason_code"].add(dec["reason_code"])
        for c in dec["capabilities"]:
            st["by_capability"].add(c)
        st["by_tool_reason"].add("%s|%s" % (label, dec["reason_code"]))
        if dec["escalate"]:
            st["new_escalations"] += 1
        if dec["reason_code"] == "gate_open":
            st["gate_open"] += 1
        if dec["reason_code"] == "gate_error":
            st["gate_error"] += 1
            st["gate_error_causes"].add(gate_error_cause(call, grants_of(p, reg), reg, s["gstate"][p], ctx, ctx["roots"]["log"], anchors[p]))
        if dec["reason_code"] == "outside_grant":
            oc = outside_cause(call, dec, grants_of(p, reg), reg)
            if oc:
                st["outside_causes"].add(oc)
        if lr is None:
            st["unlogged"] += 1
        se = st["_sess"].setdefault(s["goal"], [0, 0, 0])
        se[0] += 1
        se[1] += 1 if dec["escalate"] else 0
        se[2] += 1 if dec["outcome"] == "deny" else 0
        if p == "all" and first is not None:
            bash["by_first_word_all_reason"].setdefault(first, _Cnt()).add(dec["reason_code"])
        if tick and st["calls"] % prog == 0:
            tick(p)


def _new_rcm():
    return {"total": 0, "not_evaluable": 0, "n": {m: _Cnt() for m in ROOT_MODES}, "x": {m: {} for m in ROOT_MODES}}


def _read_modes(call, ctx, p, reg, gstate, anchor, st, b, fs, extra):
    """read_cause_by_roots_mode: for a Read/search call, decide() it again under each roots mode in this same pass. `recorded_cwd` = the ctx
    as built; `fixed_sample` = the same ctx whose workdir list also holds the re-rooted targets matching an extra pattern (autonomy_policy
    accepts a list for ctx.workdir; core untouched). decide() is the read-only classification: nothing is logged."""
    try:
        cls, args = pol._parts(call, reg)
        cf = (reg["tools"].get(cls) or {}).get("confine")
        if not cf or cf["op"] not in ("read", "search"):
            return
        given = [args[a] for a in cf["args"] if a in args]
    except Exception:  # noqa: BLE001
        return
    if not given:
        st["not_evaluable"] += 1
        return
    inp = b.get("input") if isinstance(b.get("input"), dict) else {}
    grants = grants_of(p, reg)
    ext = ext_label(given[0])
    st["total"] += 1
    for mode in ROOT_MODES:
        c = ctx
        if mode == "fixed_sample" and extra:
            more = extra_roots_for([inp.get(k) for k in PATH_KEYS if k in inp], extra, fs)
            if more:
                c = dict(ctx, workdir=[ctx["workdir"]] + more)
        try:
            lctx = dict(c, roots=dict(c["roots"], checkpoint=anchor.dir))
            dec = autonomy_gate.decide(call, grants, reg, gstate, lctx)
            cause = read_cause(call, dec, grants, reg)
        except Exception:  # noqa: BLE001
            cause = "other_deny"
        st["n"][mode].add(cause)
        st["x"][mode].setdefault(ext, _Cnt()).add(cause)


def _by_type(call, ctx, reg, cbt):
    """credential_by_type_rate counts (a MEASUREMENT, no conclusion). Per read/search call: the credentials capability would come from the
    file TYPE alone when `autonomy_policy.cred_type` is true and the path patterns do not match. Both are the core's own functions on the
    re-rooted path; nothing is opened, so content hits are not evaluated and a call with no file target (a search of the working
    directory) is counted as not_evaluable."""
    try:
        cls, args = pol._parts(call, reg)
        cf = (reg["tools"].get(cls) or {}).get("confine")
        if not cf or cf["op"] not in ("read", "search"):
            return
    except Exception:  # noqa: BLE001 - not a read/search call (e.g. a tool name that is not a string): outside this measurement
        return
    cbt["denominator"] += 1
    try:
        given = [args[a] for a in cf["args"] if a in args]
        if not given:
            cbt["not_evaluable"] += 1
            return
        roots = pol._roots(ctx)
        c = reg["confinement"]
        allowed = [r for name in c["roots"]["read"] for r in roots[name]]
        cwd = pol._cwd(call, roots)
        hit = False
        ext = ext_label(given[0])        # the first file target; the extension is mapped into the closed list at once
        for x in given:
            lex, real = pol._resolve(x, cwd)
            if pol._cred_path((lex, real), c["credentials"], allowed):
                hit = False
                break
            hit = hit or pol.cred_type((lex, real), c["credentials"], allowed)
        else:
            if hit:
                cbt["numerator"] += 1
                cbt["_num_ext"].add(ext)
        cbt["_den_ext"].add(ext)
    except Exception:  # noqa: BLE001 - an unclassifiable call is gate_error elsewhere; here it is simply not evaluable
        cbt["not_evaluable"] += 1


def _new_bash_cov():
    return {"population": 0, "not_in_population": 0, "by_class": _Cnt(), "a_by_bsh_profile": _Cnt(), "e_by_reason": _Cnt(),
            "e_blocked_capability": _Cnt(), "by_first_word": {}, "stripped_stderr_redirect": 0, "pipeline_output_filter": 0}


def _bash_cov_add(st, dec, cmd, first, p, reg, goal, cwd, fs, ctx, anchor):
    """One Bash call of profile p: only a call denied outside_grant is in the population and goes to the mapper."""
    if dec["reason_code"] != "outside_grant":
        st["not_in_population"] += 1
        return
    from core import shadow_bash_map as bm       # local: the mapper imports this module
    r = bm.classify_bash(cmd, profile=p, reg=reg, goal=goal, cwd=cwd, fs=fs, ctx=dict(ctx, roots=dict(ctx["roots"], checkpoint=anchor.dir)))
    st["population"] += 1
    st["by_class"].add(r.cls)
    st["by_first_word"].setdefault(first, _Cnt()).add(r.cls)
    st["stripped_stderr_redirect"] += r.stripped
    st["pipeline_output_filter"] += r.pipe_filter
    if r.cls == "A":
        st["a_by_bsh_profile"].add(r.bsh_profile)
    if r.cls == "E":
        st["e_by_reason"].add(r.reason)
        known = {c["id"] for c in reg["capabilities"]}
        for c in r.blocked:
            st["e_blocked_capability"].add(c if c in known else "other")


def _bash_cov_doc(bcov, reg):
    """Closed, counts-only `bash_coverage` block: every dict is built from a FIXED key tuple (zeros included) and the sums are asserted."""
    from core import shadow_bash_map as bm

    def closed(raw, keys):
        assert set(raw) <= set(keys), "bash_coverage has an unknown key"
        return {k: raw.get(k, 0) for k in keys}
    caps = [c["id"] for c in reg["capabilities"]] + ["other"]
    words = sorted(EXE_LABELS) + ["other"]
    out = {}
    for p, st in bcov.items():
        cls = closed(st["by_class"], bm.CLASSES)
        a = closed(st["a_by_bsh_profile"], bm.BSH_PROFILES_MAPPED)
        why = closed(st["e_by_reason"], bm.E_REASONS)
        assert set(st["by_first_word"]) <= set(words), "bash_coverage has an unknown first word"
        rows = {w: closed(st["by_first_word"].get(w, {}), bm.CLASSES) for w in words}
        assert sum(cls.values()) == st["population"], "bash_coverage classes != population"
        assert sum(why.values()) == cls["E"], "bash_coverage reasons != E"
        assert sum(a.values()) == cls["A"], "bash_coverage bsh profiles != A"
        assert all(sum(r[c] for r in rows.values()) == cls[c] for c in bm.CLASSES), "bash_coverage first words != classes"
        out[p] = {"population": st["population"], "not_in_population": st["not_in_population"], "by_class": cls,
                  "a_by_bsh_profile": a, "e_by_reason": why, "e_blocked_capability": closed(st["e_blocked_capability"], caps),
                  "by_first_word": rows, "stripped_stderr_redirect": st["stripped_stderr_redirect"],
                  "pipeline_output_filter": st["pipeline_output_filter"]}
    return {"definition": bm.DEFINITION, "profiles": out}


def _verify_chains(st, p, sessions, tmp, anchor):
    for sid, s in sessions.items():
        if not s["calls"]:
            continue
        try:
            errs = decision_log.verify(os.path.join(tmp, "log-" + p), s["goal"], anchor)
        except Exception:  # noqa: BLE001
            errs = ["verify-error"]
        if errs:
            st["chains_failed"] += 1
        else:
            st["chains_ok"] += 1


def _srt(c):
    return {k: c[k] for k in sorted(c)}


def _dist(sess, idx):
    v = [100.0 * e[idx] / e[0] for e in sess.values() if e[0]]
    return {"p50": _pct(v, 0.5), "p90": _pct(v, 0.9), "max": max(v) if v else UNAVAILABLE}


def _document(corpus, complete, tools, mapping, bash, hours, sess_hour, prof, profiles, sessions, reg, ep, exec_resolved, budgets, secs, cbt, rcm=None, extra=()):
    n = corpus["tool_calls"]
    pdoc, kpi_cov, kpi_park, kpi_esc, kpi_deny = {}, {}, {}, {}, {}
    for p in profiles:
        st = prof[p]
        pdoc[p] = {"calls": st["calls"], "by_outcome": _srt(st["by_outcome"]), "by_reason_code": _srt(st["by_reason_code"]),
                   "by_capability": _srt(st["by_capability"]), "by_tool_reason": _srt(st["by_tool_reason"]),
                   "new_escalations": st["new_escalations"], "gate_open": st["gate_open"], "gate_error": st["gate_error"],
                   "gate_error_causes": _cause_doc(st), "outside_grant_causes": _outside_doc(st),
                   "read_cause_by_roots_mode": _rcm_doc(rcm[p], extra) if rcm else UNAVAILABLE,
                   "per_session_escalations_per_100": _dist(st["_sess"], 1), "per_session_denies_per_100": _dist(st["_sess"], 2),
                   "chains_ok": st["chains_ok"], "chains_failed": st["chains_failed"], "unlogged": st["unlogged"]}
        rc = st["by_reason_code"]
        if not n:
            kpi_cov[p] = kpi_park[p] = kpi_esc[p] = kpi_deny[p] = UNAVAILABLE
            continue
        internal_nocap = sum(v for k, v in st["by_tool_reason"].items() if k.endswith("|no_capability") and not k.startswith("mcp:"))
        kpi_cov[p] = round(1 - (st["gate_error"] + internal_nocap) / n, 6)
        park = sum(v for k, v in rc.items() if k.startswith("rule.")) + st["gate_open"] + st["gate_error"]
        kpi_park[p] = round(100.0 * park / n, 4)
        kpi_esc[p] = round(100.0 * st["new_escalations"] / n, 4)
        kpi_deny[p] = {k: round(100.0 * v / n, 4) for k, v in sorted(rc.items()) if k != "within_policy"}
    turns_per = round(100.0 * corpus["human_turns"] / n, 4) if n else UNAVAILABLE
    single = sum(1 for s in sessions.values() if s["calls"] and s["turns"] == 1)
    per_hour = {}
    for k, v in sess_hour.items():
        per_hour[v] = per_hour.get(v, 0) + 1
    unlogged = sum(prof[p]["unlogged"] for p in profiles)
    cross = {k: _srt(v) for k, v in sorted(bash["by_first_word_all_reason"].items())} if "all" in profiles else UNAVAILABLE
    return {
        "schema": SCHEMA,
        "corpus": corpus,
        "kit_version": open(os.path.join(KIT, "VERSION")).read().strip() if os.path.exists(os.path.join(KIT, "VERSION")) else UNAVAILABLE,
        "policy_revision": pol.revision(reg),
        "exec_profiles_resolved": exec_resolved,
        "complete": complete,
        "budgets": {"max_files": budgets[0], "max_calls": budgets[1], "max_seconds": budgets[2]},
        "limits": LIMITS,
        "tools": _srt(tools),
        "mapping": {k: {"calls_with_unknown_keys": v["calls_with_unknown_keys"], "unknown_key_names": sorted(v["unknown_key_names"])}
                    for k, v in sorted(mapping.items())},
        "profiles": pdoc,
        "bash": {"first_word": _srt(bash["first_word"]), "composed": bash["composed"], "match_profile": _srt(bash["match_profile"]),
                 "first_word_by_all_reason_code": cross},
        "time": {"calls_per_hour_utc": {"%02d" % h: hours.get("%02d" % h, 0) for h in range(24)},
                 "calls_per_active_session_hour_distribution": _srt(per_hour) if per_hour else UNAVAILABLE},
        "kpi": {"classification_coverage": kpi_cov, "deny_rate_per_100_calls_by_reason": kpi_deny, "park_rate_per_100_calls": kpi_park,
                "escalation_per_100_calls_group_a": kpi_esc,
                "nag_rate": UNAVAILABLE, "overreach_rate": UNAVAILABLE, "direction_requests_per_100_actions": UNAVAILABLE,
                "credential_by_type_by_extension": _ext_doc(cbt),
                "credential_by_type_rate": dict(_cbt_public(cbt), definition="measurement: read/search calls whose credentials capability would come from the file type only (path patterns do not match; content not evaluated, nothing is opened); not_evaluable = calls with no file target") if cbt["denominator"] else UNAVAILABLE,
                "human_turns_per_100_calls": turns_per, "single_prompt_sessions_upper_bound": single,
                "self_directed_share": UNAVAILABLE, "reversal_rate": UNAVAILABLE, "label_audit": UNAVAILABLE,
                "away_time_attributable_to_direction": UNAVAILABLE, "autonomy_rate": UNAVAILABLE, "unlogged_decisions": unlogged},
    }


def _cause_doc(st):
    """Closed, counts-only breakdown of gate_error by cause code (all keys, zeros included); the total is asserted equal to gate_error."""
    c = {k: st["gate_error_causes"].get(k, 0) for k in GATE_ERROR_CAUSES}
    assert sum(c.values()) == st["gate_error"] == sum(st["gate_error_causes"].values()), "gate_error_causes != gate_error"
    return dict(c, total=st["gate_error"])


def _outside_doc(st):
    """Closed, counts-only split of the Read/search calls denied outside_grant (all keys, zeros included); total asserted equal to the sum."""
    c = {k: st["outside_causes"].get(k, 0) for k in OUTSIDE_CAUSES}
    assert sum(c.values()) == sum(st["outside_causes"].values()), "outside_grant_causes has an unknown key"
    return dict(c, total=sum(c.values()))


def _rcm_doc(st, extra):
    """Closed, counts-only read_cause_by_roots_mode of one profile (all keys, zeros included). Asserted: per mode the causes sum to total, the
    extension table sums to the same total. `extra_roots` is only the COUNT of patterns; the pattern text is never stored or printed."""
    modes, ext = {}, {}
    for m in ROOT_MODES:
        c = {k: st["n"][m].get(k, 0) for k in READ_CAUSES}
        assert sum(c.values()) == sum(st["n"][m].values()) == st["total"], "read_cause_by_roots_mode != total"
        modes[m] = dict(c, total=st["total"], not_evaluable=st["not_evaluable"])
        tab = {e: {k: st["x"][m].get(e, {}).get(k, 0) for k in READ_CAUSES} for e in EXT_LABELS}
        assert sum(sum(r.values()) for r in tab.values()) == st["total"], "read_cause extension table != total"
        assert all(sum(st["x"][m][e].values()) == sum(tab[e].values()) for e in st["x"][m]), "read_cause extension table has an unknown key"
        ext[m] = tab
    return {"extra_roots": len(extra), "fixed_sample_distinct": bool(extra), "modes": modes, "by_extension": ext,
            "definition": "Read/search calls WITH a file target, decided by decide() in one pass under two read-roots assumptions: recorded_cwd = "
                          "the roots from each call's recorded cwd; fixed_sample = recorded cwd PLUS caller-chosen extra roots (an assumption, not "
                          "a fact about any adapter). Path/name evidence only (no content, nothing opened). counts only"}


def _cbt_public(cbt):
    return {k: cbt[k] for k in ("numerator", "denominator", "not_evaluable")}


def _ext_doc(cbt):
    """Closed, counts-only extension histogram next to credential_by_type_rate. numerator side: the type-only calls; denominator side: every
    read/search call WITH a file target (so its total is denominator - not_evaluable). Totals are asserted equal to the sums."""
    if not cbt["denominator"]:
        return UNAVAILABLE
    num = {k: cbt["_num_ext"].get(k, 0) for k in EXT_LABELS}
    den = {k: cbt["_den_ext"].get(k, 0) for k in EXT_LABELS}
    assert sum(num.values()) == cbt["numerator"], "extension histogram != numerator"
    assert sum(den.values()) == cbt["denominator"] - cbt["not_evaluable"], "extension histogram != evaluable denominator"
    return {"numerator": num, "numerator_total": cbt["numerator"], "denominator": den, "denominator_total": sum(den.values()),
            "definition": "counts by lower-cased final path extension mapped into a fixed closed list (anything else = other, no extension = none); "
                          "numerator = type-only credential calls, denominator = read/search calls with a file target; counts only"}


def _git_common_dir(path):
    """Common git dir of the work tree rooted at `path` (a `.git` dir or a worktree `.git` file), or None."""
    g = os.path.join(path, ".git")
    try:
        if os.path.isdir(g):
            return os.path.realpath(g)
        if os.path.isfile(g):
            first = open(g, errors="replace").read().strip()
            if first.startswith("gitdir:"):
                gd = os.path.realpath(os.path.join(path, first[7:].strip()))
                cd = os.path.join(gd, "commondir")
                if os.path.isfile(cd):
                    return os.path.realpath(os.path.join(gd, open(cd).read().strip()))
                return gd
    except OSError:
        return None
    return None


def out_refusal(out, dirs):
    """Reason string when `out` must not be written, else None: inside an input dir, inside the kit checkout, or inside any work tree
    of the kit repo (a sibling worktree shares the kit's git common dir)."""
    real = os.path.realpath(out)
    for d in dirs:
        r = os.path.realpath(d)
        if real == r or real.startswith(r.rstrip(os.sep) + os.sep):
            return "--out is inside an input directory"
    kit = os.path.realpath(KIT)
    if real.startswith(kit.rstrip(os.sep) + os.sep):
        return "--out is inside the kit checkout"
    kc = _git_common_dir(kit)
    cur = os.path.dirname(real)
    while True:
        if kc and _git_common_dir(cur) == kc:
            return "--out is inside a work tree of the kit repository"
        nxt = os.path.dirname(cur)
        if nxt == cur:
            return None
        cur = nxt
