"""Eval gate (policy.eval_gate): `kit-run start|send` for tier/model X is denied unless a FRESH eval result file for the
configured suite meets the threshold. stdlib only; the gate reads result files, it never runs an eval itself.

Result file (JSON, one per eval run; `kit-eval --out` writes it when given --suite, `kit-gate record` writes one by hand):
  {"schema_version": 1, "suite": S, "tier": T, "model": M, "passed": n, "total": n, "pass_rate": 0..1, "finished_at": epoch|RFC3339}
A result binds to a run when it names the run's model (if it names one) and the run's tier (if it names one); a result
naming neither is ignored. The NEWEST matching result decides (a fresh failure is not masked by an older pass).
Gate config (resolved, monotonic): {suite, min_pass_rate, max_age_days, results_dir}; active when min_pass_rate is set.
Honest limit: result files are plain files, not signed. Whoever can write results_dir can forge a pass (docs/SECURITY-MODEL.md)."""
import calendar
import datetime
import glob
import json
import math
import os
import re
import time
from fractions import Fraction

from core import safety

SKEW_S = 300
RESULT_VERSION = 1


_TS = re.compile(r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})?\Z")


def parse_exact(v):
    """epoch number or RFC3339 'YYYY-MM-DDTHH:MM:SS[.f{1,9}][Z|+HH:MM|-HH:MM]' -> exact comparable epoch (fractions.Fraction: fractional
    seconds and UTC offsets lose nothing), None if unparseable. No offset = UTC. Ordering uses THIS, never a float or a filename."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return Fraction(v) if safety.finite_number(v) else None
    if isinstance(v, str) and len(v) <= 40:
        m = _TS.match(v)
        if not m:
            return None                                  # strict whole-string grammar: no trailing garbage
        y, mo, d, h, mi, se = (int(m.group(i)) for i in range(1, 7))
        if se > 59:
            return None
        off = 0
        if m.group(8) and m.group(8) != "Z":
            oh, om = int(m.group(8)[1:3]), int(m.group(8)[4:6])
            if oh > 23 or om > 59:
                return None
            off = (oh * 3600 + om * 60) * (1 if m.group(8)[0] == "+" else -1)
        try:
            base = calendar.timegm((y, mo, d, h, mi, se, 0, 0, 0))
            datetime.date(y, mo, d)
            if h > 23 or mi > 59:
                return None
        except (ValueError, OverflowError):
            return None
        frac = Fraction(int(m.group(7)), 10 ** len(m.group(7))) if m.group(7) else Fraction(0)
        return Fraction(base - off) + frac
    return None


def parse_time(v):
    """float view of parse_exact (display/age only), None if unparseable."""
    x = parse_exact(v)
    return None if x is None else float(x)


def results_dir(cfg, root):
    d = (((cfg or {}).get("policy") or {}).get("eval_gate") or {}).get("results_dir") or "eval-results"
    d = os.path.expanduser(d)
    return d if os.path.isabs(d) else os.path.join(root, d)


_num = safety.finite_number
NEG = Fraction(-10 ** 18)                                       # sentinel: unparseable timestamp (sorts first, always denied)


def _count(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def pass_rate(r):
    """Finite numeric domain, fail closed: -> pass rate in [0,1], or None for ANY malformed evidence (NaN/inf, out of range,
    boolean or negative counts, passed > total, pass_rate inconsistent with passed/total)."""
    pr, p, t = r.get("pass_rate"), r.get("passed"), r.get("total")
    counts_ok = _count(p) and _count(t) and p <= t
    if pr is not None:
        if not _num(pr) or not 0.0 <= pr <= 1.0:
            return None
        if (p is not None or t is not None) and not (counts_ok and abs(pr - (p / t if t else 0.0)) < 1e-6):
            return None
        return float(pr)
    if not counts_ok:
        return None
    return (p / t) if t else 0.0


def _well_formed(r):
    """Required identity fields typed correctly: suite is a non-empty string; tier/model are absent/null or non-empty strings."""
    v = r.get("schema_version")
    if isinstance(v, bool) or not isinstance(v, int) or v != RESULT_VERSION:       # F16: only the supported evidence version authorizes anything
        return False
    if not (isinstance(r.get("suite"), str) and r["suite"]):
        return False
    return all(r.get(k) is None or (isinstance(r[k], str) and r[k]) for k in ("tier", "model"))


def load_results(directory, unreadable=None, malformed=None):
    """-> results. A *.json file that cannot be read/parsed (or is not an object) cannot be ordered against the others, so it is
    reported through `unreadable` (a list) instead of silently vanishing; evaluate() denies on it (fail closed)."""
    out = []
    for f in sorted(glob.glob(os.path.join(directory, "*.json"))):
        try:
            with open(f) as fh:
                r = json.load(fh)
        except (OSError, ValueError, RecursionError):
            r = None
            if unreadable is not None:
                unreadable.append(f)
            continue
        if not isinstance(r, dict):
            if unreadable is not None:
                unreadable.append(f)
            continue
        if _well_formed(r):
            r["_file"] = f
            out.append(r)
        elif malformed is not None:                      # B07: cannot be bound to a suite, but may be the NEWEST evidence: never dropped silently
            t = parse_exact(r.get("finished_at"))
            malformed.append(t if t is not None else NEG)
    return out


def matching(results, suite, tier, model):
    """Results bound to this run, ordered by exact time (stable; never by filename). Evidence naming a model binds ONLY to exactly that
    model; with no resolved model nothing model-specific can bind. Evidence naming a tier binds only to exactly that tier."""
    out = []
    for r in results:
        if r.get("suite") != suite or not (r.get("tier") or r.get("model")):
            continue
        if r.get("model") and r["model"] != model:
            continue
        if r.get("tier") and r["tier"] != tier:
            continue
        t = parse_exact(r.get("finished_at"))
        out.append((t if t is not None else NEG, r))     # malformed evidence is kept: evaluate() denies on it
    return sorted(out, key=lambda x: x[0])


def evaluate(cfg, tier, model, root, now=None):
    """-> [(code, reason)] denials; [] = allowed or no active gate. Fails closed on a misconfigured/absent gate input."""
    mis = lambda m: [("eval-gate-misconfigured", m)]
    if cfg is not None and not isinstance(cfg, dict):
        return mis("config must be an object")
    pol = (cfg or {}).get("policy")
    if pol is not None and not isinstance(pol, dict):
        return mis("policy must be an object")
    g = (pol or {}).get("eval_gate")
    if g is not None and not isinstance(g, dict):
        return mis("eval_gate must be an object")
    g = g or {}
    need = g.get("min_pass_rate")
    if need is None:
        return []
    if not isinstance(g.get("suite"), (str, type(None))) or not isinstance(g.get("results_dir"), (str, type(None))):
        return mis("eval_gate.suite/results_dir must be strings")
    now = Fraction(time.time() if now is None else now)
    if not _num(need) or not 0.0 <= need <= 1.0:
        return [("eval-gate-misconfigured", "eval_gate.min_pass_rate must be a finite number in [0,1]")]
    if g.get("max_age_days") is not None and not (_num(g["max_age_days"]) and g["max_age_days"] >= 0):
        return [("eval-gate-misconfigured", "eval_gate.max_age_days must be a finite number >= 0")]
    if not g.get("suite"):
        return [("eval-gate-misconfigured", "eval_gate.min_pass_rate is set but eval_gate.suite is not (cannot bind a result)")]
    if not (isinstance(model, str) and model):                       # evidence is bound to the EXACT effective model: unknown model => deny (a nulled
        return [("eval-gate-model-unresolved", "eval gate: no model is resolved for this run, so no evidence can be bound to it (pin a model)")]
    d = results_dir(cfg, root)
    unreadable = []
    malformed = []
    loaded = load_results(d, unreadable, malformed)
    if unreadable:                                                   # an unreadable result may be the newest one: it can never be skipped
        return [("eval-gate-malformed", "eval gate: %d result file(s) in the results dir are unreadable/not JSON objects (cannot order them)"
                 % len(unreadable))]
    cand = matching(loaded, g["suite"], tier, model)
    what = "suite %s for %s" % (g["suite"], model or tier)
    bad = [r for t, r in cand if t == NEG or pass_rate(r) is None]
    if any(t == NEG for t, r in cand):                    # unorderable evidence cannot be proven older than a pass
        return [("eval-gate-malformed", "eval gate: a result for %s has no valid finished_at (cannot order it)" % what)]
    cutoff = now + SKEW_S
    if any(t > cutoff and pass_rate(r) is None for t, r in cand):    # R07: malformed evidence dated in the future is a deny, never ignored
        return [("eval-gate-malformed", "eval gate: a malformed result for %s is dated in the future (cannot be ordered or ignored)" % what)]
    newest_valid = max((t for t, r in cand if pass_rate(r) is not None and t <= cutoff), default=None)   # R07: future evidence filtered BEFORE it can shadow newer malformed evidence
    if any(t == NEG or t > cutoff or newest_valid is None or t >= newest_valid for t in malformed):     # a malformed object newer than (or unorderable vs) the newest valid result
        return [("eval-gate-malformed", "eval gate: %d result object(s) in %s are malformed (missing/non-string suite, tier or model) and not provably older than the newest valid result" % (len(malformed), d))]
    cand = [(t, r) for t, r in cand if t <= cutoff]                  # a result dated in the future is not evidence
    if not cand and bad:
        return [("eval-gate-malformed", "eval gate: the only result(s) for %s are malformed (non-finite/out-of-range/boolean/negative evidence)" % what)]
    if not cand:
        return [("eval-gate-missing", "eval gate: no eval result for %s in %s" % (what, d))]
    t, r = cand[-1]
    ties = [x for tt, x in cand if tt == t]                          # same instant: order is undefined, so differing outcomes cannot be resolved
    if len({(pass_rate(x) is None, None if pass_rate(x) is None else pass_rate(x) >= need) for x in ties}) > 1:
        return [("eval-gate-ambiguous", "eval gate: results for %s share the newest timestamp with different outcomes (cannot order them)" % what)]
    if t == NEG or pass_rate(r) is None:
        return [("eval-gate-malformed", "eval gate: newest result for %s is malformed (non-finite/out-of-range/boolean/negative evidence or bad timestamp)" % what)]
    age_days = max(0.0, float(now - t) / 86400.0)
    out = []
    if g.get("max_age_days") is not None and age_days > g["max_age_days"]:
        out.append(("eval-gate-stale", "eval gate: newest result for %s is %.1f days old (max_age_days %s)" % (what, age_days, g["max_age_days"])))
    pr = pass_rate(r)
    if pr < need:
        out.append(("eval-gate", "eval gate: pass rate %.3f for %s is below min_pass_rate %s" % (pr, what, need)))
    return out


def write_result(path, suite, tier=None, model=None, passed=0, total=0, finished_at=None):
    r = {"schema_version": RESULT_VERSION, "suite": suite, "tier": tier, "model": model, "passed": int(passed),
         "total": int(total), "pass_rate": (passed / total) if total else 0.0,
         "finished_at": time.time() if finished_at is None else finished_at}
    safety.write_json_atomic(os.path.abspath(path), r, indent=1)
    return r


def from_eval_run(R, suite, model=None):
    """Envelope for a core.evalrunner.run_all result (adds the fields the gate binds on)."""
    m = model or (R["models_seen"][0] if len(R.get("models_seen") or []) == 1 else None)
    env = dict(R)
    env.update(schema_version=RESULT_VERSION, suite=suite, model=m, pass_rate=(R["passed"] / R["total"]) if R["total"] else 0.0,
               finished_at=time.time())
    return env
