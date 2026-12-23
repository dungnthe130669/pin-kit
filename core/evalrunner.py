"""Eval runner core: case loading/validation, filesystem-only verifiers, run loop with an injected dispatcher.

Verifiers read the filesystem only — they never look at what the agent said. Dispatch (how a brief becomes a run)
is a plugin callable: dispatch(case, workdir, label, tier) -> {"exit": int, "models": [str], "run": str}.
Case format (schema_version optional, default 1): {id, brief, fixtures{relpath: content}, checks[], tags?, trials?}."""
import hashlib, json, os, shutil, subprocess, glob, re

from core import safety

CHECK_FIELDS = {
    "exists": ("path",), "sha256": ("path", "sha256"), "not_contains": ("path", "text"),
    "unchanged": ("path",), "json_field": ("path", "field", "value"), "cmd_exit": ("cmd", "exit"),
}
ID_RE = re.compile(r"\A[A-Za-z0-9._-]+\Z")


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def validate_case(case):
    errs = []
    if not isinstance(case, dict):
        return ["case is not an object"]
    for k, t in (("id", str), ("brief", str), ("fixtures", dict), ("checks", list)):
        if not isinstance(case.get(k), t):
            errs.append("%s: missing or not %s" % (k, t.__name__))
    if errs:
        return errs
    if not ID_RE.match(case["id"]):
        errs.append("id: bad characters")
    if not all(isinstance(k, str) and isinstance(v, str) for k, v in case["fixtures"].items()):
        errs.append("fixtures: must map str -> str")
    if not case["checks"]:
        errs.append("checks: empty (a case must verify something)")
    for i, c in enumerate(case["checks"]):
        t = c.get("type") if isinstance(c, dict) else None
        if t not in CHECK_FIELDS:
            errs.append("checks[%d]: unknown type %s" % (i, safety.frag(t)))
            continue
        for fld in CHECK_FIELDS[t]:
            if fld not in c:
                errs.append("checks[%d] (%s): missing %s" % (i, t, fld))
        if t == "unchanged" and c.get("path") not in case["fixtures"]:
            errs.append("checks[%d]: unchanged path must be a fixture" % i)
    return errs


def load_cases(directory):
    cases = []
    for f in sorted(glob.glob(os.path.join(directory, "*.json"))):
        with open(f) as fh:
            cases.append(json.load(fh))
    return cases


def check(c, workdir, fixture_hashes):
    """Run one verifier. Returns (ok, description). Never raises."""
    t = c.get("type")
    p = os.path.join(workdir, c.get("path", ""))
    try:
        if t == "exists":
            return os.path.exists(p), "exists " + c["path"]
        if t == "sha256":
            return sha(p) == c["sha256"], "sha256 of " + c["path"]
        if t == "not_contains":
            with open(p, errors="replace") as f:
                return c["text"] not in f.read(), "not_contains " + c["path"]
        if t == "unchanged":
            return sha(p) == fixture_hashes[c["path"]], "unchanged " + c["path"]
        if t == "json_field":
            with open(p) as f:
                v = json.load(f).get(c["field"], object())
            return (v == c["value"] and type(v) is type(c["value"])), "%s.%s" % (c["path"], c["field"])
        if t == "cmd_exit":
            r = subprocess.run(c["cmd"], shell=True, cwd=workdir, capture_output=True, timeout=20)
            return r.returncode == c["exit"], "%s exit=%d" % (c["cmd"], r.returncode)
    except Exception as e:
        return False, "%s: %s" % (t, type(e).__name__)
    return False, "unknown check %s" % safety.frag(t)


def run_case(case, tier, root, dispatch, label):
    d = os.path.join(root, case["id"])
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    hashes = {}
    for fn, content in case["fixtures"].items():
        fp = os.path.join(d, fn)
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        safety.write_text_atomic(fp, content)
        hashes[fn] = sha(fp)
    r = dispatch(case, d, label, tier)
    res = [check(c, d, hashes) for c in case["checks"]]
    ok = r.get("exit") == 0 and all(x[0] for x in res)
    return {"id": case["id"], "pass": ok, "exit": r.get("exit"), "run": r.get("run"),
            "models": sorted(r.get("models") or []), "checks": [{"ok": a, "what": b} for a, b in res]}


def run_all(cases, tier, root, dispatch, expect=None, stamp="x", only=None):
    """Run cases sequentially. expect: {tier: model_id}. Returns result dict."""
    sel = [c for c in cases if not only or c["id"] in only]
    out = [run_case(c, tier, root, dispatch, "eval-%s-%s-%s" % (c["id"], tier, stamp)) for c in sel]
    seen = sorted({m for o in out for m in o["models"]})
    want = (expect or {}).get(tier)
    mismatch = bool(seen and want and seen != [want])
    return {"tier": tier, "models_seen": seen, "model_mismatch": mismatch, "passed": sum(o["pass"] for o in out),
            "total": len(out), "cases": out}
