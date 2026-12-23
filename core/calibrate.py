"""Build an aggregate calibration profile from run records (+ optional neutral traces joined by session_id).
Output holds distributions only: no names, paths, ids, or text. stdlib only."""
import collections, json, math, os, re

from core import records_kpi, trace_summary

OUTCOME_KEYS = records_kpi.OUTCOMES


def norm_tool(name):
    if isinstance(name, str) and name.startswith("mcp__"):
        return "mcp"
    return name if isinstance(name, str) and re.fullmatch(r"[A-Z][A-Za-z]{0,24}", name) else "other"


def _fit(vals):
    v = [x for x in vals if x and x > 0]
    if len(v) < 2:
        return None
    logs = [math.log(x) for x in v]
    mu = sum(logs) / len(logs)
    sd = math.sqrt(sum((l - mu) ** 2 for l in logs) / (len(logs) - 1))
    q = trace_summary.quantiles(v)
    return {"n": len(v), "median": round(math.exp(mu), 3), "sigma": round(sd, 4), "p50": q["p50"], "p90": q["p90"]}


def _mix(counter):
    t = sum(counter.values())
    return {k: round(v / t, 6) for k, v in sorted(counter.items())} if t else {}


def _mismatch(r):
    tier, seen = r.get("tier"), [m for m in (r.get("models_seen") or []) if not m.startswith("<")]
    if not tier or not seen:
        return None
    return not all(tier in m for m in seen)


def cost_range(records, prices):
    """(low, high) USD using 5m vs 1h cache-write price; records whose models span != 1 family are counted, not priced."""
    lo = hi = 0.0
    priced = skipped = 0
    fam_tot = {}
    for r in records:
        t = r.get("tokens")
        if not isinstance(t, dict):
            continue
        fams = {f for m in (r.get("models_seen") or []) for f in prices["families"] if f in m}
        if len(fams) != 1:
            skipped += 1
            continue
        p = prices["families"][next(iter(fams))]
        base = (t["input"] * p["input"] + t["output"] * p["output"] + t["cache_read"] * p["cache_read"]) / 1e6
        lo += base + t["cache_creation"] * p["cache_write_5m"] / 1e6
        hi += base + t["cache_creation"] * p["cache_write_1h"] / 1e6
        priced += 1
    return {"usd_low": round(lo, 2), "usd_high": round(hi, 2), "priced": priced, "skipped": skipped,
            "source_url": prices["source_url"], "retrieved": prices["retrieved"], "price_verified": prices["price_verified"]}


def build(records, trace_dir=None, stall_threshold_s=300, top_tools=15, prices=None):
    n = len(records)
    tiers = collections.Counter(r.get("tier") or "null" for r in records)
    outc = collections.Counter(r.get("outcome") if r.get("outcome") in OUTCOME_KEYS else "unknown" for r in records)
    walls = []
    for r in records:
        s, e = records_kpi._ts(r.get("started_at") or ""), records_kpi._ts(r.get("ended_at") or "")
        if s and e and e >= s:
            walls.append((e - s).total_seconds())
    tok = {k: [r["tokens"][k] for r in records if isinstance(r.get("tokens"), dict) and isinstance(r["tokens"].get(k), int)]
           for k in ("input", "cache_creation", "cache_read", "output")}
    mm = [m for m in map(_mismatch, records) if m is not None]
    with_tr = sum(1 for r in records if isinstance(r.get("tokens"), dict))
    prof = {"schema_version": 1, "n_records": n, "transcript_coverage": (with_tr / n) if n else None,
            "tier_mix": _mix(tiers), "outcome_mix": _mix(outc), "duration": _fit(walls),
            "tokens": {k: _fit(v) for k, v in tok.items()},
            "mismatch": {"checked": len(mm), "rate": (sum(mm) / len(mm)) if mm else None}}
    prof["cost_estimate"] = cost_range(records, prices) if prices else None
    if trace_dir:
        sids = {r.get("session_id") for r in records if r.get("session_id")}
        summ = []
        for sid in sorted(sids):
            p = os.path.join(trace_dir, sid + ".json")
            if os.path.exists(p):
                try:
                    from core import upgrade
                    summ.append(upgrade.upgrade_trace(json.load(open(p)))[0]["summary"])
                except Exception:
                    pass
        agg = trace_summary.aggregate(summ, stall_threshold_s)
        mix = collections.Counter()
        for k, v in agg["tool_mix"].items():
            mix[norm_tool(k)] += v
        top = mix.most_common(top_tools)
        rest = sum(mix.values()) - sum(v for _, v in top)
        tm = {k: round(v / sum(mix.values()), 6) for k, v in top} if mix else {}
        if rest:
            tm["other"] = round(rest / sum(mix.values()), 6)
        prof["trace"] = {"n_traces": agg["n_traces"], "turns": agg["turns"], "tool_mix": tm,
                         "tool_calls_per_trace": (agg["tool_calls"] / agg["n_traces"]) if agg["n_traces"] else None,
                         "error_rate": agg["error_rate"], "loop_incidence": agg["loop_incidence"],
                         "stall_incidence": agg["stall_incidence"], "stall_threshold_s": stall_threshold_s,
                         "wall_s": agg["wall_s"]}
    return prof
