"""Aggregate many neutral traces (schemas/trace.schema.json). stdlib only."""
import collections, glob, json, os


def load(directory):
    out, bad = [], 0
    for f in sorted(glob.glob(os.path.join(directory, "*.json"))):
        try:
            from core import upgrade
            d = upgrade.upgrade_trace(json.load(open(f)))[0]
            out.append(d["summary"])
        except Exception:
            bad += 1
    return out, bad


def quantiles(vals):
    v = sorted(x for x in vals if x is not None)
    if not v:
        return None
    q = lambda p: v[min(len(v) - 1, int(round(p * (len(v) - 1))))]
    return {"n": len(v), "p50": q(.5), "p90": q(.9), "max": v[-1]}


def aggregate(summaries, stall_threshold_s=300):
    n = len(summaries)
    hist, tok, models = collections.Counter(), collections.Counter(), collections.Counter()
    calls = errs = looped = stalled = n_known = 0
    results_total = 0
    for s in summaries:
        hist.update(s["tool_histogram"]); models.update(s["models"])
        if s.get("tokens") is not None and s.get("usage_known") is not False:
            tok.update(s["tokens"]); n_known += 1
        calls += s["n_tool_calls"]; errs += s["n_errors"]
        looped += 1 if s["loops"]["count"] else 0
        stalled += 1 if (s["longest_stall_s"] or 0) > stall_threshold_s else 0
    return {"n_traces": n, "turns": quantiles([s["n_turns"] for s in summaries]),
            "tool_calls": calls, "errors": errs, "error_rate": (errs / calls) if calls else None,
            "loop_incidence": (looped / n) if n else None, "stall_incidence": (stalled / n) if n else None,
            "stall_threshold_s": stall_threshold_s,
            "tool_mix": dict(hist.most_common()), "tokens": dict(tok) if n_known else None, "traces_usage_known": n_known, "models": dict(models.most_common()),
            "wall_s": quantiles([s["wall_s"] for s in summaries])}
