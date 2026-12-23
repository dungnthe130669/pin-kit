"""Seeded generator of SYNTHETIC run records + report files. stdlib only; deterministic for a given (scenario, seed, n, days).

Every record carries synthetic=true and scenario=<name>; nothing here is real data. Randomness uses only
random.Random(seed).random(), so a seed reproduces the same output."""
import datetime, json, math, os, random

from core import report as report_mod, run_record, safety

DEFAULT = {
    "name": "default",
    "start": "2026-01-01",
    "tier_mix": {"t1-small": 0.3, "t2-large": 0.2, "t3-medium": 0.5},   # names sort in the legacy order so a seed reproduces the same draws
    "models": {"t1-small": "model-h", "t2-large": "model-o", "t3-medium": "model-s"},
    "outcome_mix": {"done": 0.70, "partial": 0.10, "failed": 0.08, "blocked": 0.05, "aborted": 0.02, "unknown": 0.05},
    "duration": {"median": 120.0, "sigma": 0.8},
    "tokens": {"input": {"median": 2000, "sigma": 0.6}, "cache_creation": {"median": 5000, "sigma": 0.7},
               "cache_read": {"median": 60000, "sigma": 0.9}, "output": {"median": 1500, "sigma": 0.7}},
    "failure_modes": {"missing_report": 0.05, "model_mismatch": 0.04, "crashed": 0.03, "truncated": 0.03},
}


def load_scenario(path=None):
    sc = json.loads(json.dumps(DEFAULT))
    if path:
        with open(path) as f:
            sc.update(json.load(f))
    check_gate(sc.get("gate"))
    return sc


def check_gate(g):
    """Validate a scenario `gate` block: {kind, wait_seconds, replay?: {records, seconds_per_record}}. Raises ValueError (exit 2 in kit-sim)."""
    if g is None:
        return None
    if not isinstance(g, dict) or set(g) - {"kind", "wait_seconds", "replay"}:
        raise ValueError("scenario gate must be an object with keys kind, wait_seconds, replay")
    if g.get("kind") not in run_record.WAIT_KINDS or g["kind"] in ("none", "unknown"):
        raise ValueError("scenario gate.kind must be one of calendar_gate, human_gate, dependency, rate_limit")
    w = g.get("wait_seconds")
    if not (safety.finite_number(w) and w >= 0):
        raise ValueError("scenario gate.wait_seconds must be a finite number >= 0")
    rp = g.get("replay")
    if rp is not None:
        if not (isinstance(rp, dict) and set(rp) == {"records", "seconds_per_record"} and isinstance(rp["records"], int) and not isinstance(rp["records"], bool)
                and rp["records"] > 0 and safety.finite_number(rp["seconds_per_record"]) and rp["seconds_per_record"] > 0):
            raise ValueError("scenario gate.replay must be {records: int > 0, seconds_per_record: number > 0}")
    return g


def apply_calibration(sc, cal):
    """Overlay an aggregate calibration profile (kit-calibrate output) onto a scenario. Failure modes that would distort the
    calibrated outcome/token mix are zeroed; model mismatch follows the profile (null rate -> 0)."""
    sc = json.loads(json.dumps(sc))
    for k in ("tier_mix", "outcome_mix"):                 # X02: an empty/invalid mix cannot be sampled
        m = cal.get(k) if isinstance(cal, dict) else None
        if not (isinstance(m, dict) and m and all(safety.finite_number(w) and w >= 0 for w in m.values()) and sum(m.values()) > 0):
            raise ValueError("calibration profile has an empty or invalid tier_mix/outcome_mix; refusing to simulate from it")
    if not isinstance(cal.get("tokens"), dict):
        raise ValueError("calibration profile has no tokens table; refusing to simulate from it")
    sc["tier_mix"] = dict(cal["tier_mix"])
    sc["outcome_mix"] = dict(cal["outcome_mix"])
    if cal.get("duration"):
        sc["duration"] = {"median": cal["duration"]["median"], "sigma": cal["duration"]["sigma"]}
    sc["tokens"] = {k: {"median": v["median"], "sigma": v["sigma"]} for k, v in cal["tokens"].items() if v}
    sc["failure_modes"] = {"missing_report": 0, "model_mismatch": (cal.get("mismatch") or {}).get("rate") or 0,
                           "crashed": 0, "truncated": 0}
    sc["tokens_coverage"] = cal.get("transcript_coverage")
    sc["models"] = dict(sc["models"])
    sc["models"].setdefault("null", None)
    sc["name"] = "calibrated"
    return sc


def _pick(rng, mix):
    items = sorted(mix.items())
    total = sum(w for _, w in items)
    x = rng.random() * total
    for k, w in items:
        x -= w
        if x < 0:
            return k
    return items[-1][0]


def _lognormal(rng, median, sigma):
    u1, u2 = rng.random() or 1e-12, rng.random()
    z = math.sqrt(-2 * math.log(u1)) * math.cos(2 * math.pi * u2)
    return median * math.exp(sigma * z)


def generate(sc, seed, n, days=7):
    """Return list of (record, report_or_None). Pure function of its arguments."""
    rng = random.Random(seed)
    start = datetime.datetime.strptime(sc["start"], "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
    out = []
    for i in range(n):
        name = "sim-%s-%04d" % (sc["name"], i)
        tier = _pick(rng, sc["tier_mix"])
        t0 = start + datetime.timedelta(seconds=int(rng.random() * days * 86400))
        dur = max(1, int(_lognormal(rng, sc["duration"]["median"], sc["duration"]["sigma"])))
        toks = {k: int(_lognormal(rng, v["median"], v["sigma"])) for k, v in sorted(sc["tokens"].items())}
        if sc.get("tokens_coverage") is not None and rng.random() >= sc["tokens_coverage"]:
            toks = None
        outcome = _pick(rng, sc["outcome_mix"])
        fm = sc["failure_modes"]
        modes = [m for m in sorted(fm) if rng.random() < fm[m]]
        want = sc["models"].get(tier, "model-x")
        seen = [want or "model-u"]
        tier_out = None if tier == "null" else tier
        exit_code, rep = 0, None
        if "model_mismatch" in modes:
            seen = ["model-unexpected"]
        if "crashed" in modes:
            outcome, exit_code, toks = "failed", 137, None
        elif "truncated" in modes:
            outcome = "partial"
            if toks is not None:
                toks["output"] = min(toks["output"], 50)
        if outcome in ("failed", "aborted") and exit_code == 0:
            exit_code = 1
        has_report = outcome in ("done", "partial", "failed", "blocked") and "missing_report" not in modes and "crashed" not in modes
        if "missing_report" in modes and outcome != "aborted":
            outcome = "unknown" if outcome == "done" else outcome
        if has_report:
            ok = outcome == "done"
            rep = {"schema_version": 2, "name": name, "status": "done" if ok else ("failed" if outcome == "failed" else "partial"),
                   "commits": ["sim%07x" % rng.getrandbits(28)] if ok else [], "pr": None,
                   "tests": {"pass": 3 if ok else 1, "fail": 0 if ok or outcome == "blocked" else 1},
                   "left": [] if ok else ["synthetic remainder"],
                   "needs_human": ["synthetic decision"] if outcome == "blocked" else []}
        gate = sc.get("gate")
        queued_at = wait_kind = wait_seconds = None
        t_start, t_end = t0.timestamp(), t0.timestamp() + dur
        if gate:
            # the run is queued at t0. Without `replay` it sits idle for the gate before it starts; with `replay` the calendar wait is
            # replaced by a backtest over N historical records: that is ACTIVE time (added to the run), and no wait is recorded.
            queued_at = run_record.rfc3339(t0.timestamp())
            rp = gate.get("replay")
            if rp:
                wait_kind, wait_seconds, t_end = "none", 0, t_end + rp["records"] * rp["seconds_per_record"]
            else:
                wait_kind, wait_seconds = gate["kind"], gate["wait_seconds"]
                t_start, t_end = t_start + gate["wait_seconds"], t_end + gate["wait_seconds"]
        rec = run_record.new_record(
            name, "mock", "/work/sim", run_record.rfc3339(t_start), tier=tier_out, queued_at=queued_at, wait_kind=wait_kind, wait_seconds=wait_seconds, model_requested=want,
            models_seen=seen, ended_at=run_record.rfc3339(t_end), exit_code=exit_code, outcome=outcome,
            outcome_source="report_json" if has_report else "none", tokens=toks, usage_known=toks is not None, usage_complete=toks is not None,
            report=("reports/%s.json" % name) if has_report else None, synthetic=True, scenario=sc["name"])
        out.append((rec, rep))
    return out


def write(items, outdir):
    runs, reps = os.path.join(outdir, "runs"), os.path.join(outdir, "reports")
    os.makedirs(reps, exist_ok=True)
    for rec, rep in items:
        run_record.write_record(runs, rec)
        if rep is not None:
            errs = report_mod.validate(rep, rec["name"])
            if errs:
                raise ValueError("sim produced invalid report: %s" % [safety.safe_text(e, 120) for e in errs])
            safety.write_json_atomic(os.path.join(reps, rec["name"] + ".json"), rep, indent=1)
    return runs
