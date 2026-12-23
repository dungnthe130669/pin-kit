"""Neutral, vendor-agnostic hook policy contract, version 1 (FROZEN: docs/HOOKS.md). stdlib only.

A hook is any executable. It receives ONE JSON event on stdin and answers with ONE JSON decision on stdout:
  event    {"tool_name": str, "tool_input": object, "phase": "pre"|"post", "run": str|null}
  decision {"decision": "allow"|"deny"|"ask", "reason": str, "redactions": [{"rule": str, "sha8": str, "path": str?}]}
Exit-code mapping is per adapter (EXIT_STYLES). Hook failures (crash, timeout, bad JSON, unexpected exit code) are resolved by
the policy's fail mode: `closed` (default) -> deny, `open` -> allow; either way the failure is audited.
Every decision yields exactly one deterministic audit entry (`audit_data`: same inputs -> same data; no free text, no values)."""
import fnmatch
import hashlib
import json
import os
import re
import shlex
import sys
import subprocess

from core import audit, safety, secrets

CONTRACT_VERSION = 1
DECISIONS = ("allow", "deny", "ask")
PHASES = ("pre", "post")
FAIL_MODES = ("open", "closed")
EVENT_KEYS = ("tool_name", "tool_input", "phase", "run")
DECISION_KEYS = ("decision", "reason", "redactions")
MAX_REASON = 500

# neutral: hook exits 0 whenever it produced a valid decision (the decision lives in the JSON). exit2-blocks: the convention some
# tools document (exit 2 = block, stderr is the reason; any other non-zero = non-blocking error, execution continues).
# Which adapter uses which style is ADAPTER data (Adapter.hook_exit_style), read through the registry port; everything is
# UNVERIFIED live (docs/HOOKS.md). Deprecated spellings (e.g. the pre-0.15 tool-named style) are registered by the ADAPTER that owned
# them via register_style_alias (adapters -> core), so core carries no tool name.
EXIT_STYLES = ("neutral", "exit2-blocks")
STYLE_ALIASES = {}


def register_style_alias(old, new):
    if new not in EXIT_STYLES:
        raise ValueError("alias target %r is not an exit style" % safety.redact_identifier(new))
    STYLE_ALIASES[old] = new


def normalize_style(style):
    return STYLE_ALIASES.get(style, style)


def exit_style_for(adapter):
    from core import adapter_port
    try:
        return normalize_style(adapter_port.get(adapter).hook_exit_style)
    except Exception:
        return "neutral"


# Synthetic secret-shaped values for fixtures, assembled at runtime so no fixture file (or repo scanner) ever holds a literal.
# A fixture string may contain `{{synth:NAME}}`; kit-hook-test expands it before feeding the hook.
SYNTH = {"github-token": "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "aws-access-key-id": "AK" + "IA" + "ABCDEFGHIJKLMNOP",
         "api-key-sk": "sk" + "-" + "proj0123456789abcdefABCDEF"}


def expand_synth(o):
    if isinstance(o, str):
        for k, v in SYNTH.items():
            o = o.replace("{{synth:%s}}" % k, v)
        return o
    if isinstance(o, list):
        return [expand_synth(x) for x in o]
    if isinstance(o, dict):
        return {expand_synth(k): expand_synth(v) for k, v in o.items()}
    return o


def validate_event(ev):
    """-> list of problems (empty = valid)."""
    if not isinstance(ev, dict):
        return ["event must be an object"]
    p = []
    if not isinstance(ev.get("tool_name"), str) or not ev.get("tool_name"):
        p.append("tool_name must be a non-empty string")
    if not isinstance(ev.get("tool_input"), dict):
        p.append("tool_input must be an object")
    if ev.get("phase") not in PHASES:
        p.append("phase must be one of %s" % (PHASES,))
    if "run" not in ev or not (ev["run"] is None or isinstance(ev["run"], str)):
        p.append("run must be a string or null")
    return p


def validate_decision(d):
    if not isinstance(d, dict):
        return ["decision must be an object"]
    p = []
    if d.get("decision") not in DECISIONS:
        p.append("decision must be one of %s" % (DECISIONS,))
    if not isinstance(d.get("reason"), str):
        p.append("reason must be a string")
    r = d.get("redactions")
    if not isinstance(r, list):
        p.append("redactions must be an array")
    else:
        for i, x in enumerate(r):
            if not (isinstance(x, dict) and isinstance(x.get("rule"), str) and isinstance(x.get("sha8"), str)):
                p.append("redactions[%d] needs string rule and sha8" % i)
    return p


def make_decision(decision, reason="", redactions=None):
    return {"decision": decision, "reason": (safety.safe_text(reason, MAX_REASON) or "") if isinstance(reason, str) else "", "redactions": list(redactions or [])}


def exit_code(decision, style):
    """Exit code a hook should use for a decision. neutral: always 0. exit2-blocks: deny -> 2, ask -> 2 (the exit-code protocol
    cannot express 'ask'; blocking is the safe reading), allow -> 0."""
    style = normalize_style(style)
    if style not in EXIT_STYLES:
        raise ValueError("unknown exit style %r" % safety.redact_identifier(style))
    if style == "neutral":
        return 0
    return 0 if decision["decision"] == "allow" else 2


def resolve_fail_mode(cfg):
    """`hooks.fail_mode` of a resolved config (default closed). Invalid values fall back to closed."""
    hk = cfg.get("hooks") if isinstance(cfg, dict) else None
    m = hk.get("fail_mode", "closed") if isinstance(hk, dict) else "closed"
    return m if isinstance(m, str) and m in FAIL_MODES else "closed"


def audit_data(hook, event, decision, failure=None, fail_mode=None):
    hook = hook if isinstance(hook, str) else "?"
    """Deterministic audit payload: only names/enums, never tool_input or reason text."""
    reds = decision.get("redactions") if isinstance(decision, dict) and isinstance(decision.get("redactions"), list) else []
    # the hook name is passed WHOLE: redact-then-truncate happens in audit._clean_scalar (R05), never slice-then-redact
    d = {"hook": os.path.basename(hook), "tool": event.get("tool_name") if isinstance(event, dict) else None,
         "phase": event.get("phase") if isinstance(event, dict) else None, "decision": decision.get("decision") if isinstance(decision, dict) else None,
         "count": len(reds),
         "rules": sorted({r["rule"] for r in reds if isinstance(r, dict) and isinstance(r.get("rule"), str)})}
    if failure:
        d["failure"] = failure
        d["fail_mode"] = fail_mode
    return d


def _hook_name(argv):
    """Audit name of a hook: its script, not the interpreter (`python3 my-hook.py` -> my-hook.py)."""
    if not argv:
        return "?"
    b = os.path.basename(argv[0])
    if len(argv) > 1 and (b.startswith("python") or b in ("sh", "bash", "node", "env")):
        return argv[1] if not argv[1].startswith("-") else b
    return argv[0]


def run_hook(cmd, event, fail_mode="closed", style="neutral", timeout=10.0, state_root=None):
    """Run one hook command (argv list or shell-split string) on `event`.
    -> (decision, failure|None). failure in: bad-event, spawn, timeout, exit-code, bad-json, bad-decision, style-mismatch.
    Appends one `hook-decision` audit entry when state_root is given."""
    style = normalize_style(style)
    argv = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)
    failure, dec = None, None
    probs = validate_event(event)
    if probs:
        failure = "bad-event"
    else:
        try:
            r = subprocess.run(argv, input=json.dumps(event), capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            r, failure = None, "timeout"
        except OSError:
            r, failure = None, "spawn"
        if r is not None:
            if style == "exit2-blocks" and r.returncode == 2:
                # blocking by convention; stdout JSON (if any and valid) refines the reason, otherwise stderr is the reason
                try:
                    d = json.loads(r.stdout)
                    dec = d if not validate_decision(d) else None
                except ValueError:
                    dec = None
                if dec is None:
                    dec = make_decision("deny", (r.stderr or "blocked (exit 2)").strip())
                elif dec["decision"] == "allow":
                    failure, dec = "style-mismatch", None          # exit 2 says block, JSON says allow: contradiction
            elif r.returncode != 0:
                failure = "exit-code"                              # exit2-blocks: non-blocking error; neutral: protocol violation
            else:
                try:
                    dec = json.loads(r.stdout)
                except ValueError:
                    failure = "bad-json"
                if dec is not None and validate_decision(dec):
                    dec, failure = None, "bad-decision"
                if dec is not None and style == "exit2-blocks" and dec["decision"] != "allow":
                    dec, failure = None, "style-mismatch"          # exit2-blocks style must use exit 2 to block
    if dec is None:
        dec = make_decision("deny" if fail_mode == "closed" else "allow", "hook failure (%s), fail-%s" % (failure, fail_mode))
    if state_root:
        audit.safe_append(state_root, "hook-decision", event.get("run") if isinstance(event, dict) else None,
                          audit_data(_hook_name(argv), event, dec, failure, fail_mode if failure else None))
    return dec, failure


# ------------------------------------------------------------------ bounded reference-hook runner (0.17.0)
MAX_EVENT_BYTES = 1024 * 1024
MAX_EVENT_DEPTH = 32


def _depth_ok(o, limit=MAX_EVENT_DEPTH):
    """Iterative (never recursive) nesting-depth check."""
    stack = [(o, 1)]
    while stack:
        x, d = stack.pop()
        if isinstance(x, (dict, list)):
            if d > limit:
                return False
            stack.extend((c, d + 1) for c in (x.values() if isinstance(x, dict) else x))
    return True


def parse_event_bytes(raw):
    """stdin bytes -> (event|None, problem|None). Bounded size and depth, strict UTF-8, never raises."""
    try:
        if len(raw) > MAX_EVENT_BYTES:
            return None, "event too large"
        ev = json.loads(raw.decode("utf-8"))             # strict: invalid UTF-8 is an error, not a replacement
    except RecursionError:
        return None, "event nested too deeply"
    except (ValueError, MemoryError):
        return None, "event is not valid UTF-8 JSON"
    if not _depth_ok(ev):
        return None, "event nested too deeply"
    return ev, None


def reference_hook_main(decide, stdin, stdout, stderr, style="neutral", fail_mode="closed"):
    """Shared body of the reference hooks. `decide(event) -> decision`. ANY failure (bad input, oversized/deep/invalid JSON, a
    bug in `decide`, RecursionError, MemoryError) becomes a decision per fail_mode (closed -> deny, open -> allow) with the
    exit code of `style`; the hook never exits 1 with no decision. -> exit code."""
    fail_mode = fail_mode if fail_mode in FAIL_MODES else "closed"
    try:
        raw = stdin.buffer.read(MAX_EVENT_BYTES + 1) if hasattr(stdin, "buffer") else stdin.read(MAX_EVENT_BYTES + 1)
        if isinstance(raw, str):
            raw = raw.encode("utf-8", "surrogatepass")
        ev, prob = parse_event_bytes(raw)
        if prob:
            d = make_decision("deny" if fail_mode == "closed" else "allow", "%s (fail-%s)" % (prob, fail_mode))
        elif validate_event(ev):
            d = make_decision("deny", "invalid event (contract v%d)" % CONTRACT_VERSION)
        else:
            d = decide(ev)
    except Exception:                                    # noqa: BLE001 - the hook must always answer
        d = make_decision("deny" if fail_mode == "closed" else "allow", "hook internal error (fail-%s)" % fail_mode)
    stdout.write(json.dumps(d, sort_keys=True) + "\n")
    if style == "exit2-blocks" and d["decision"] != "allow":
        stderr.write(d["reason"] + "\n")
    return exit_code(d, style)


# ------------------------------------------------------------------ reference policies (used by the kit-hook-* scripts)
def decide_secret_scan(event, rules=None, mode="deny"):
    """Scan every string in tool_input (keys included). mode deny -> deny on any hit; report -> allow + redactions."""
    found = []
    ident = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,31}\Z")

    def comp(k, i):
        """Path component for an object key: the key itself only if it is a short plain identifier with no secret-shaped
        content; otherwise an opaque `<key#index:sha8>` (never any part of the raw key)."""
        k = str(k)
        if ident.match(k) and not safety.token_shaped(k) and not secrets.scan_text(k, rules):
            return k
        return "<key#%d:%s>" % (i, hashlib.sha256(k.encode("utf-8", "replace")).hexdigest()[:8])

    def walk(o, path):
        if isinstance(o, str):
            for f in secrets.scan_text(o, rules):
                found.append({"rule": f["rule"], "sha8": f["sha8"], "path": path})
        elif isinstance(o, dict):
            for i, (k, v) in enumerate(o.items()):
                walk(str(k), path + ".<key>")
                walk(v, "%s.%s" % (path, comp(k, i)))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, "%s[%d]" % (path, i))
    walk(event.get("tool_input"), "tool_input")
    if not found:
        return make_decision("allow", "no secret-shaped strings")
    names = sorted({f["rule"] for f in found})
    return make_decision("deny" if mode == "deny" else "allow", "secret-shaped value(s): %s" % ", ".join(names), found)


DENY_CONF_KEYS = ("deny", "ask", "allow", "default")


def deny_conf_problem(conf):
    """Strict type validation of a deny-tools config (fail closed): -> problem string or None. Unknown keys, non-list/non-string
    lists (a bare string would iterate its characters) and a `default` outside allow/ask/deny are configuration errors."""
    if not isinstance(conf, dict):
        return "config must be a JSON object"
    unknown = [k for k in conf if k not in DENY_CONF_KEYS]
    if unknown:
        return "unknown config key(s)"
    for k in ("deny", "ask", "allow"):
        if k in conf and not (isinstance(conf[k], list) and all(isinstance(x, str) for x in conf[k])):
            return "%s must be a list of strings (an explicit null is a configuration error)" % k
    if "default" in conf and (not isinstance(conf["default"], str) or conf["default"] not in DECISIONS):
        return "default must be one of allow/ask/deny (an explicit null is a configuration error)"
    return None


def decide_deny_tools(event, conf):
    """conf: {"deny": [glob], "ask": [glob], "allow": [glob], "default": "allow"|"ask"|"deny"}, strictly validated (an invalid config
    denies every tool; explicit null is invalid). Precedence deny > ask > allow; an unmatched tool gets `default` (default: "deny" when
    the `allow` key is PRESENT - `{"allow": []}` allows nothing - else "allow")."""
    if deny_conf_problem(conf):
        return make_decision("deny", "hook config invalid (fail closed): %s" % deny_conf_problem(conf))
    t = event.get("tool_name", "")
    if not isinstance(t, str):
        return make_decision("deny", "tool_name is not a string")
    hit = lambda key: [g for g in conf.get(key) or [] if fnmatch.fnmatchcase(t, g)]
    if hit("deny"):
        return make_decision("deny", "tool matches deny list")
    if hit("ask"):
        return make_decision("ask", "tool matches ask list")
    if hit("allow"):
        return make_decision("allow", "tool matches allow list")
    default = conf["default"] if "default" in conf else ("deny" if "allow" in conf else "allow")   # a PRESENT allow list (even empty) is default-deny
    return make_decision(default, "no list matched; default %s" % default)


def guarded_main(main, argv, stdout=None, stderr=None):
    """Single top-level fail-closed wrapper for EVERY reference-hook entry point, including argument/config loading: any exception
    (MemoryError, RecursionError, a bug) that escapes `main(argv)` becomes a deny decision on stdout and exit 2 (never an exit 1 with
    no decision, never a traceback). SystemExit passes through (usage errors, --help)."""
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    try:
        return main(argv)
    except SystemExit:
        raise
    except BaseException:                                # noqa: BLE001 - the hook must always answer
        try:
            stdout.write(json.dumps(make_decision("deny", "hook internal error (fail-closed)"), sort_keys=True) + "\n")
            stderr.write("hook internal error (fail-closed)\n")
        except Exception:                                # noqa: BLE001
            pass
        return 2
