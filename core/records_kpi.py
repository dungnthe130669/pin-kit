"""KPIs computed purely from run records (schemas/run-record.schema.json). stdlib only, read-only.

Success rate is a RANGE: lower bound counts `unknown` as non-success, upper bound excludes unknown runs.
Missing data stays missing: stats over absent values print n/a, never 0."""
import collections, datetime, glob, json, os

OUTCOMES = ("done", "partial", "failed", "blocked", "aborted", "unknown", "policy_violation")
FIELDS = ("tier", "model_requested", "models_seen", "profile", "session_id", "ended_at", "exit_code",
          "tokens", "trace", "report", "parent", "cost.usd", "verified.ok")


def load_records(directory):
    """Return (records, unreadable_count). Non-dict / invalid JSON files are counted, not fatal."""
    recs, bad = [], 0
    for f in sorted(glob.glob(os.path.join(directory, "*.json"))):
        try:
            d = json.load(open(f))
        except Exception:
            bad += 1
            continue
        if isinstance(d, dict):
            try:
                from core import upgrade
                recs.append(upgrade.upgrade_record(d)[0])    # v1 records are upgraded in memory (file untouched)
            except Exception:
                bad += 1                                      # unknown/newer version or no schema_version: counted, not guessed
        else:
            bad += 1
    return recs, bad


def _ts(s):
    try:
        return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None


def _get(rec, dotted):
    cur = rec
    for p in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


def _isnull(v):
    return v is None or v == [] or v == {}


def _pct(vals, p):
    s = sorted(vals)
    return s[min(len(s) - 1, int(round(p * (len(s) - 1))))]


def _median(vals):
    s = sorted(vals)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


AVOIDABLE_KINDS = ("calendar_gate", "human_gate")      # waits a different process could remove; dependency/rate_limit are not "avoidable" by default


def _dist(vals):
    return {"n": len(vals), "p50": _median(vals) if vals else None, "p95": _pct(vals, 0.95) if vals else None}


def _time_facts(r):
    """-> (lead, wait, active) seconds for one record; each None when it is not KNOWN (queued_at absent is never replaced by started_at,
    wait_kind null is never a zero wait). active = lead - wait, only when both are known and consistent."""
    q, e = _ts(r.get("queued_at") or ""), _ts(r.get("ended_at") or "")
    lead = (e - q).total_seconds() if q and e and e >= q else None
    kind, secs = r.get("wait_kind"), r.get("wait_seconds")
    wait = None
    if kind == "none":
        wait = 0 if secs in (None, 0) else None
    elif isinstance(kind, str) and isinstance(secs, (int, float)) and not isinstance(secs, bool) and secs >= 0:
        wait = secs
    active = lead - wait if lead is not None and wait is not None and wait <= lead else None
    return lead, wait, active


def time_block(records):
    leads, waits, actives, both, kinds, unknown = [], [], [], [], collections.defaultdict(list), 0
    for r in records:
        lead, wait, active = _time_facts(r)
        if lead is not None:
            leads.append(lead)
        if wait is not None:
            waits.append(wait)
            kinds[r["wait_kind"]].append(wait)
        else:
            unknown += 1
        if active is not None:
            actives.append(active)
        if lead is not None and wait is not None and wait <= lead:
            both.append((lead, wait))
    tl = sum(a for a, _ in both)
    return {"lead_seconds": _dist(leads), "wait_seconds": _dist(waits), "active_seconds": _dist(actives),
            "idle_ratio": (sum(b for _, b in both) / tl) if both and tl > 0 else None, "idle_ratio_n": len(both),
            "by_wait_kind": {k: {"n": len(v), "total_seconds": sum(v), "p50": _median(v), "p95": _pct(v, 0.95)} for k, v in sorted(kinds.items())},
            "unknown_wait": unknown}


def wait_report(records):
    """The avoidable waits (calendar_gate, human_gate), longest first. Only KNOWN waits are listed."""
    rows = [{"name": r.get("name"), "wait_kind": r["wait_kind"], "wait_seconds": r["wait_seconds"]} for r in records
            if r.get("wait_kind") in AVOIDABLE_KINDS and isinstance(r.get("wait_seconds"), (int, float)) and not isinstance(r.get("wait_seconds"), bool)]
    rows.sort(key=lambda x: (-x["wait_seconds"], str(x["name"])))
    return rows


def render_wait_report(rows):
    L = ["# Avoidable waits (calendar_gate / human_gate), longest first"]
    L += ["%-10s %-14s %s" % (_dur(x["wait_seconds"]), x["wait_kind"], x["name"]) for x in rows] or ["(none known)"]
    L.append("total avoidable wait: %s over %d run(s)" % (_dur(sum(x["wait_seconds"] for x in rows)), len(rows)))
    return "\n".join(L) + "\n"


def _dur(x):
    return "n/a" if x is None else ("%.1fd" % (x / 86400) if x >= 86400 else "%.1fh" % (x / 3600) if x >= 3600 else "%.0fs" % x)


def compute(records, unreadable=0, include_synthetic=False):
    """Synthetic records (synthetic: true) are excluded unless include_synthetic; the exclusion count is always reported."""
    syn = sum(1 for r in records if r.get("synthetic") is True)
    if not include_synthetic:
        records = [r for r in records if r.get("synthetic") is not True]
    n = len(records)
    per_day = collections.Counter()
    outcomes = collections.Counter()
    tiers = collections.Counter()
    reasons = collections.Counter()
    walls = []
    tok = collections.Counter()
    tok_n = 0
    mismatch = checked = 0
    for r in records:
        t = _ts(r.get("started_at") or "")
        if t:
            per_day[t.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d")] += 1
        outcomes[r.get("outcome") if r.get("outcome") in OUTCOMES else "unknown"] += 1
        tiers[r.get("tier") or "null"] += 1
        if (r.get("outcome") if r.get("outcome") in OUTCOMES else "unknown") == "unknown":
            rs = r.get("outcome_reason")
            reasons[rs if isinstance(rs, str) and rs else "unspecified"] += 1
        s, e = _ts(r.get("started_at") or ""), _ts(r.get("ended_at") or "")
        if s and e and e >= s:
            walls.append((e - s).total_seconds())
        tk = r.get("tokens")
        if r.get("usage_known") is False:
            tk = None                                         # unknown usage is never summed as zeros
        if isinstance(tk, dict):
            tok_n += 1
            for k in ("input", "cache_creation", "cache_read", "output"):
                if isinstance(tk.get(k), int):
                    tok[k] += tk[k]
        req, seen = r.get("model_requested"), [m for m in (r.get("models_seen") or []) if not m.startswith("<")]
        if req and seen:
            checked += 1
            if set(seen) != {req}:
                mismatch += 1
    done = outcomes["done"]
    known = n - outcomes["unknown"]
    rate = {
        "unknown_excluded": (done / known) if known else None,
        "unknown_included": (done / n) if n else None,
        "done": done, "known": known, "total": n,
    }
    quality = {f: sum(1 for r in records if _isnull(_get(r, f))) for f in FIELDS}
    return {
        "total": n, "unreadable_files": unreadable, "synthetic_excluded": 0 if include_synthetic else syn,
        "synthetic_included": syn if include_synthetic else 0, "per_day": dict(sorted(per_day.items())),
        "outcomes": {o: outcomes[o] for o in OUTCOMES}, "success_rate": rate,
        "unknown_reasons": dict(sorted(reasons.items())),
        "tiers": dict(tiers), "model_mismatch": {"checked": checked, "mismatch": mismatch},
        "wall_seconds": {"n": len(walls), "median": _median(walls) if walls else None,
                         "p90": _pct(walls, 0.9) if walls else None},
        "tokens": {"records_with_tokens": tok_n, "records_usage_unknown": sum(1 for r in records if r.get("usage_known") is False), **{k: tok[k] for k in ("input", "cache_creation", "cache_read", "output")}},
        "null_counts": quality,
        "time": time_block(records),
    }


def _p(x):
    return "n/a" if x is None else "%.1f%%" % (100 * x)


def _s(x):
    return "n/a" if x is None else "%.1fs" % x


def render(R):
    n = R["total"]
    L = ["# Run-record KPIs", "records: %d (unreadable files: %d)" % (n, R["unreadable_files"]),
         "synthetic records excluded: %d%s" % (R["synthetic_excluded"], " (included: %d)" % R["synthetic_included"] if R["synthetic_included"] else ""), "", "## Runs per day (UTC)"]
    L += ["%s  %d" % kv for kv in R["per_day"].items()] or ["(none)"]
    L += ["", "## Outcome distribution"] + ["%-8s %d" % kv for kv in R["outcomes"].items()]
    if R["outcomes"]["unknown"]:
        L += ["", "## Unknown outcomes by reason"] + ["%-24s %d" % kv for kv in R["unknown_reasons"].items()]
    sr = R["success_rate"]
    L += ["", "## Success rate (done / ...)",
          "unknown excluded: %s (%d/%d)" % (_p(sr["unknown_excluded"]), sr["done"], sr["known"]),
          "unknown included: %s (%d/%d)" % (_p(sr["unknown_included"]), sr["done"], sr["total"]),
          "range: %s .. %s" % (_p(sr["unknown_included"]), _p(sr["unknown_excluded"])),
          "", "## Tier distribution"] + ["%-8s %d" % kv for kv in sorted(R["tiers"].items())]
    mm = R["model_mismatch"]
    L += ["", "## Requested vs seen model", "checked %d, mismatch %d%s" % (mm["checked"], mm["mismatch"],
          "" if mm["checked"] else " (no record has both fields)")]
    w = R["wall_seconds"]
    L += ["", "## Wall time", "n=%d median=%s p90=%s" % (w["n"], _s(w["median"]), _s(w["p90"]))]
    T = R["time"]
    L += ["", "## Time (lead / active / wait)"]
    for lab, k in (("lead", "lead_seconds"), ("active", "active_seconds"), ("wait", "wait_seconds")):
        L.append("%-6s n=%d p50=%s p95=%s" % (lab, T[k]["n"], _dur(T[k]["p50"]), _dur(T[k]["p95"])))
    L.append("idle ratio (wait/lead): %s (n=%d)%s" % (_p(T["idle_ratio"]), T["idle_ratio_n"], "; wait kind not known for %d run(s)" % T["unknown_wait"] if T["unknown_wait"] else ""))
    L += ["wait %-14s n=%d total=%s p50=%s p95=%s" % (k, v["n"], _dur(v["total_seconds"]), _dur(v["p50"]), _dur(v["p95"])) for k, v in T["by_wait_kind"].items()]
    t = R["tokens"]
    L += ["", "## Tokens (sum over records with known usage: %d; usage unknown, NOT counted as zero: %d)" % (t["records_with_tokens"], t["records_usage_unknown"]),
          "input=%d cache_creation=%d cache_read=%d output=%d" % (t["input"], t["cache_creation"], t["cache_read"], t["output"]),
          "", "## Data quality (records with field null/empty)", "%-16s %5s %6s" % ("field", "null", "pct")]
    for f, c in R["null_counts"].items():
        L.append("%-16s %5d %6s" % (f, c, _p(c / n if n else None)))
    return "\n".join(L) + "\n"
