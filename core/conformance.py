"""Adapter conformance suite: every adapter must pass IDENTICAL checks against its mock-agent profile.
Checks: declaration, argv_shape, trace_parse, usage_totals, outcome_mapping, missing_log, model_mismatch.
Pure + subprocess(mock-agent); no network, no real tool. run(adapters) -> {adapter: {check: (ok, detail)}}."""
import json
import os
import subprocess
import sys
import tempfile

KIT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
from core import resources, safety
CHECKS = ("declaration", "argv_shape", "trace_parse", "usage_totals", "outcome_mapping", "missing_log", "model_mismatch", "session_id_style_valid",
          "session_discovery")
SID = "0f1e2d3c-4b5a-4c6d-8e7f-0a1b2c3d4e5f"
TOK = {"input": 300, "cache_creation": 10, "cache_read": 50, "output": 80}


def _scenario(d, name, mode="ok", model="model-x", tokens=TOK):
    p = os.path.join(d, name + ".json")
    safety.write_json_atomic(p, {"name": name, "model": model, "tokens": tokens, "mode": mode, "exit": 0})
    return p


def _mock(profile, scenario, tdir, sid=SID, timeout=10):
    try:
        r = subprocess.run([resources.script("mock-agent"), "--scenario", scenario, "--profile", profile, "--session-id", sid,
                            "--transcript-dir", tdir], capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, False
    except subprocess.TimeoutExpired:
        return None, "", True


def _profile_of(a):
    return getattr(a, "mock_profile", None) or "generic"      # adapter-declared (core knows no adapter names)


def check_declaration(a, d):
    errs = a.validate_declaration()
    return (not errs, "; ".join(errs) or "8 capability flags + identity declared")


def check_argv_shape(a, d):
    argv = a.build_argv("do the task", model="model-x", workdir="/w", sandbox="read-only", session_id="sid1")
    if not (isinstance(argv, list) and all(isinstance(x, str) for x in argv)):
        return False, "argv must be a list of str"
    if "do the task" not in argv:
        return False, "task missing from argv"
    if "model-x" not in argv:
        return False, "model pin missing from argv"
    if a.executable and os.path.basename(argv[0]) != a.executable:
        return False, "argv[0] != executable"
    pinned = a.build_argv("t", sandbox="workspace-write")
    if "model-x" in pinned:
        return False, "model leaked without pin"
    try:
        a.build_argv("t", sandbox="bogus")
        return False, "invalid sandbox level accepted"
    except ValueError:
        pass
    if a.build_argv("t", sandbox="read-only") == a.build_argv("t", sandbox="full-access") and a.capabilities.get("sandbox_flags") == "yes":
        return False, "sandbox levels do not change argv although sandbox_flags=yes"
    return True, "argv list, task+model present, sandbox validated"


def check_trace_parse(a, d):
    td = os.path.join(d, "tp")
    rc, _, _ = _mock(_profile_of(a), _scenario(d, "ok"), td)
    t = a.trace_for(td, SID)
    if t is None:
        return False, "no trace for mock log"
    s = t["summary"]
    if t.get("schema_version") != 3 or t.get("source") != a.name:
        return False, "schema_version/source wrong"
    if s["n_turns"] != 2:
        return False, "expected 2 turns, got %s" % s["n_turns"]
    if a.capabilities.get("session_log") == "yes" and s["n_tool_calls"] != 2:
        return False, "expected 2 tool calls, got %s" % s["n_tool_calls"]
    blob = json.dumps(t)
    if "do the task" in blob or '"ls"' in blob:
        return False, "trace leaks text/args"
    return True, "%d turns, %d tool calls, no text/args" % (s["n_turns"], s["n_tool_calls"])


def s_known(t):
    return t["summary"].get("usage_known")


def check_usage_totals(a, d):
    td = os.path.join(d, "ut")
    _mock(_profile_of(a), _scenario(d, "ok"), td)
    t = a.trace_for(td, SID)
    if t is None:
        return False, "no trace"
    u = a.usage(t)
    if u is None or s_known(t) is not True:
        return False, "mock log carries usage but the trace says usage unknown"
    tin = u["input"] + u["cache_creation"] + u["cache_read"]
    if tin != 2 * (TOK["input"] + TOK["cache_creation"] + TOK["cache_read"]) or u["output"] != 2 * TOK["output"]:
        return False, "totals wrong: %s" % u
    # cache_read must be exact; a tool without a cache-write bucket folds it into input (sum still checked)
    if a.capabilities.get("token_usage") == "yes" and u["cache_read"] != 100:
        return False, "cache_read wrong: %s" % u
    mi, ti, to = a.models_in(td, SID)
    if mi != {"model-x"} or ti != tin or to != u["output"]:
        return False, "models_in disagrees: %s %s %s" % (mi, ti, to)
    return True, "in=%d out=%d%s" % (tin, u["output"], "" if a.capabilities.get("token_usage") == "yes" else " (cache split n/a)")


def check_outcome_mapping(a, d):
    exp = {"ok": "ok", "crash": "crash", "blocked": "blocked"}
    for mode, want in exp.items():
        rc, out, to = _mock(_profile_of(a), _scenario(d, mode, mode), os.path.join(d, "om-" + mode), sid=str(__import__("uuid").uuid4()))
        got = a.outcome(rc, out, to)
        if got != want:
            return False, "%s -> %s (rc=%s)" % (mode, got, rc)
    if a.outcome(None, "", True) != "timeout":
        return False, "timeout not mapped"
    for code, want in a.exit_codes.items():
        if a.outcome(code, "") != want:
            return False, "declared exit %s not mapped to %s" % (code, want)
    return True, "ok/crash/blocked/timeout%s" % ("".join("/%d" % c for c in a.exit_codes))


def check_missing_log(a, d):
    empty = os.path.join(d, "empty")
    os.makedirs(empty, exist_ok=True)
    if a.find_log(empty, "nope") is not None or a.trace_for(empty, "nope") is not None:
        return False, "missing log not None"
    if a.models_in(empty, "nope") != (None, None, None):
        return False, "models_in(missing) != (None,None,None): unknown usage must be None, never 0"
    if a.usage(None) is not None:
        return False, "usage(no trace) must be None"
    bad = os.path.join(d, "bad.jsonl")
    safety.write_text_atomic(bad, "not json\n{\n[1]\n")
    try:
        t = a.trace(bad)
    except Exception as ex:
        return False, "garbage log raised %r" % ex
    if t is not None and t["summary"]["n_turns"] != 0:
        return False, "garbage produced turns"
    if t is not None and (a.usage(t) is not None or t["summary"].get("usage_known") is not False or t["summary"]["tokens"] is not None):
        return False, "a log without usage must give usage_known=false and tokens=null, not zeros"
    return True, "missing -> None, garbage -> empty trace, no exception"


def check_model_mismatch(a, d):
    td = os.path.join(d, "mm")
    _mock(_profile_of(a), _scenario(d, "mm", model="model-WRONG"), td)
    t = a.trace_for(td, SID)
    if a.model_mismatch(t, "model-x") != ["model-WRONG"]:
        return False, "mismatch not detected: %s" % a.model_mismatch(t, "model-x")
    if a.model_mismatch(t, "model-WRONG") != []:
        return False, "false positive"
    if a.model_mismatch(None, "model-x") != ["<none>"]:
        return False, "absent trace not flagged"
    return True, "wrong model flagged, correct accepted, absent flagged"


def check_session_id_style_valid(a, d):
    import re, uuid
    sty = a.session_id_style
    if sty not in ("uuid", "free", "tool_assigned"):
        return False, "invalid style %r" % (sty,)
    sid = a.new_session_id("My Run")
    if sty == "uuid":
        try:
            ok = str(uuid.UUID(sid)) == sid.lower()
        except (ValueError, TypeError, AttributeError):
            ok = False
        if not ok:
            return False, "uuid style produced %r" % (sid,)
        if sid == a.new_session_id("My Run"):
            return False, "uuid ids not unique"
        # the mock of this profile must reject a kit-style non-UUID id exactly like the real CLI, and accept the uuid
        if _profile_of(a) != "generic":
            sc = _scenario(d, "sid")
            r = subprocess.run([resources.script("mock-agent"), "--scenario", sc, "--profile", _profile_of(a), "--session-id", "My-Run-1a2b3c4d"],
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0 or "valid UUID" not in r.stderr:
                return False, "mock accepted a non-UUID session id (cannot catch this bug class)"
        return True, "uuid4 per run, unique"
    if sty == "tool_assigned":
        if sid is not None:
            return False, "tool_assigned must not pin an id, got %r" % (sid,)
        return True, "no pin; discovered after the round (see check session_discovery)"
    if not (isinstance(sid, str) and sid):
        return False, "free style produced %r" % (sid,)
    return True, "free-form id"


def check_session_discovery(a, d):
    """Session discovery ABI (docs/ADAPTERS.md): kit-assigned styles never use discovery; tool_assigned adapters must return EVERY
    candidate in the window (never guess), honour `exclude` and the upper bound, stay pure, and expose make_discovery_fixture."""
    import time
    if a.session_id_style != "tool_assigned":
        if a.discover_sessions(d, 0, None, ()) != []:
            return False, "%s-style adapter must not discover sessions (the kit pinned the id)" % a.session_id_style
        return True, "n/a (%s: the kit assigns the id)" % a.session_id_style
    ld = os.path.join(d, "disc-" + a.name)
    os.makedirs(ld, exist_ok=True)
    now = time.time()
    try:
        if a.discover_sessions(ld, now - 100, now, ()) != []:
            return False, "candidates reported for an empty log dir"
        s1 = a.make_discovery_fixture(ld, now - 10)
        got = a.discover_sessions(ld, now - 100, now, ())
        if got != [s1]:
            return False, "one fixture session: expected [%s], got %r" % (s1, got)
        if a.discover_session_id(ld, now - 100, now, ()) != s1:
            return False, "discover_session_id must return the unique candidate"
        s2 = a.make_discovery_fixture(ld, now - 5)
        got = a.discover_sessions(ld, now - 100, now, ())
        if set(got) != {s1, s2} or len(got) != 2 or got[0] != s2:
            return False, "two fixture sessions: expected both, newest first, got %r" % (got,)
        if a.discover_session_id(ld, now - 100, now, ()) is not None:
            return False, "ambiguous (2 candidates): discover_session_id must return None, never guess"
        if a.discover_sessions(ld, now - 100, now, (s2,)) != [s1]:
            return False, "exclude not honoured"
        if a.discover_sessions(ld, now - 100, now - 50, ()) != []:
            return False, "until_epoch (upper bound) not honoured"
        if a.discover_sessions(ld, now - 1, now, ()) != []:
            return False, "sessions older than since_epoch must not be candidates"
        if a.discover_sessions(ld, now - 100, now, ()) != got:
            return False, "discovery is not pure/repeatable"
    except NotImplementedError:
        return False, "tool_assigned adapter must implement make_discovery_fixture"
    return True, "0 / 1 / 2 candidates, exclude, window bounds, repeatable"


FUNCS = dict(zip(CHECKS, (check_declaration, check_argv_shape, check_trace_parse, check_usage_totals,
                          check_outcome_mapping, check_missing_log, check_model_mismatch, check_session_id_style_valid,
                          check_session_discovery)))


def run(adapters):
    res = {}
    for a in adapters:
        res[a.name] = {}
        with tempfile.TemporaryDirectory() as d:
            for c in CHECKS:
                try:
                    res[a.name][c] = FUNCS[c](a, d)
                except Exception as ex:
                    res[a.name][c] = (False, "exception %r" % ex)
    return res


def table(res):
    names = list(res)
    w = max(len(c) for c in CHECKS) + 2
    out = ["%-*s" % (w, "check") + "".join("%-13s" % n for n in names)]
    for c in CHECKS:
        out.append("%-*s" % (w, c) + "".join("%-13s" % ("PASS" if res[n][c][0] else "FAIL") for n in names))
    fails = ["%s/%s: %s" % (n, c, res[n][c][1]) for n in names for c in CHECKS if not res[n][c][0]]
    return "\n".join(out), fails
