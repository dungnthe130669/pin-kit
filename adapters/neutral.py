"""Shared builder: provider-specific events -> the neutral kit-trace (schema_version 3).
Adapters only translate their log format into neutral events; summary maths lives here once.
Event dicts: {"kind": "turn"|"tool_call"|"tool_result", "t": epoch|None, ...} (see the adapters).
NO message text and NO tool arguments are ever stored: only names, sizes, sha8 of canonical args, flags."""
import datetime
import hashlib
import json
import math

LOOP_MIN = 3
TRACE_VERSION = 3   # v3 (0.16.0): summary.usage_complete (+turns_with_usage); v2 added usage_known + nullable tokens; older: core.upgrade.upgrade_trace
TOKEN_KEYS = ("input", "cache_creation", "cache_read", "output")


def ts(s):
    """ISO-8601 string or epoch number -> epoch seconds, else None."""
    if isinstance(s, bool):
        return None
    if isinstance(s, (int, float)):
        try:
            f = float(s)
        except OverflowError:                            # 10**400 is not a timestamp
            return None
        return f if math.isfinite(f) else None
    try:
        return datetime.datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def sha8(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:8]


def size(v):
    return len(v) if isinstance(v, str) else len(json.dumps(v, default=str))


def _name(v):
    """A model/tool/call identifier from an UNTRUSTED log: only a str is one; anything else (number, list, dict) is None, so it can never be
    used as a dict key / `.startswith` receiver downstream (R14: typed handling of every malformed field)."""
    return v if isinstance(v, str) else None


def turn(t, model, usage):
    """usage None/empty = the log carried NO usage for this turn (stored as null, never as zeros). A dict with at least one
    bucket = reported usage; a bucket the tool does not report (e.g. no cache write) counts as 0 within a reported turn."""
    from core import safety
    return {"kind": "turn", "t": t, "model": _name(model), "usage": safety.valid_usage(usage)}


def tool_call(t, tool, args, call_id=None):
    return {"kind": "tool_call", "t": t, "tool": _name(tool), "args_sha8": sha8([tool, args]), "args_size": size(args),
            "call_id": _name(call_id)}


def tool_result(t, ok, content=None, call_id=None, tool=None):
    return {"kind": "tool_result", "t": t, "ok": bool(ok), "call_id": _name(call_id), "tool": _name(tool),
            "result_size": size(content) if content is not None else None}


def build(source, raw_events, extra_times=()):
    """raw_events in log order -> {"schema_version":1,"source",...,"events","summary"}."""
    ev, calls, failed = [], {}, set()
    run_sig, run_len, runs = None, 0, []
    times = [t for t in extra_times if t is not None]
    for r in raw_events:
        e = dict(r)
        e["i"] = len(ev)
        if e.get("t") is not None:
            times.append(e["t"])
        if e["kind"] == "tool_call":
            e["retry"] = e["args_sha8"] in failed
            if e.get("call_id") is not None:
                calls[e["call_id"]] = e
            if e["args_sha8"] == run_sig:
                run_len += 1
            else:
                if run_len >= LOOP_MIN:
                    runs.append(run_len)
                run_sig, run_len = e["args_sha8"], 1
        elif e["kind"] == "tool_result":
            c = calls.get(e.get("call_id"))
            e["tool"] = e.get("tool") or (c and c["tool"])
            e["duration_s"] = (e["t"] - c["t"]) if (c and c.get("t") is not None and e.get("t") is not None) else None
            if c:
                (failed.discard if e["ok"] else failed.add)(c["args_sha8"])
        ev.append(e)
    if run_len >= LOOP_MIN:
        runs.append(run_len)
    turns = [e for e in ev if e["kind"] == "turn"]
    cl = [e for e in ev if e["kind"] == "tool_call"]
    rs = [e for e in ev if e["kind"] == "tool_result"]
    hist = {}
    for c in cl:
        hist[c["tool"]] = hist.get(c["tool"], 0) + 1
    errs = sum(1 for r in rs if r["ok"] is False)
    tt = sorted(times)
    reported = [t for t in turns if t.get("usage")]
    usage_known = bool(reported)
    return {"schema_version": TRACE_VERSION, "source": source, "events": ev, "summary": {
        "usage_known": usage_known, "usage_complete": bool(turns) and len(reported) == len(turns), "turns_with_usage": len(reported),
        "n_turns": len(turns), "n_tool_calls": len(cl), "n_errors": errs,
        "n_retries": sum(1 for c in cl if c["retry"]),
        "error_rate": (errs / len(rs)) if rs else None, "tool_histogram": hist,
        "tokens": {k: sum(t["usage"][k] for t in reported) for k in TOKEN_KEYS} if usage_known else None,
        "models": sorted({t["model"] for t in turns if t["model"] and not str(t["model"]).startswith("<")}),
        "loops": {"count": len(runs), "max_run": max(runs, default=0)},
        "longest_stall_s": max((b - a for a, b in zip(tt, tt[1:])), default=None),
        "wall_s": (tt[-1] - tt[0]) if len(tt) > 1 else None}}
