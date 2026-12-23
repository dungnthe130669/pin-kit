"""Generic importer: a directory of per-run state files (+ optional prose/JSON reports and transcripts) -> run records.
Read-only on the source. Config-driven (kit-import --format lane-state --config CFG.json); relative paths in the config
resolve against the config file. Never copies report or transcript text: only outcome, timestamps, models, token counts.

Config keys:
  state_dir        directory of <name>.json state files (one run each)
  reports_dir      directory of <name>.json / <name>.md reports            (default: <state_dir>/reports)
  transcripts_dir  directory containing <session_id>.jsonl, searched one level deep (optional)
  fields           {session_id, tier, profile, cwd, model_requested, queued_at, started_at, ended_at, wait_reason} -> key names inside
                   the state file (defaults: same names;
                   model_requested falls back to the key `model`). A string value becomes the record's model_requested so
                   kit-kpi can check requested-vs-seen; absent/non-string stays null (never guessed)
  wait_map         {hint: wait_kind} - maps the state file's optional `wait_reason` hint to a kind in core.run_record.WAIT_KINDS
                   (`none` = known not to have waited). Data, not code; a value outside the closed set is a config error.
                   Wait rules (docs/TIME-AWARENESS.md): seconds = queued_at -> started_at, only when both parse and are in order
                   (queued_at <= started_at, queued_at <= ended_at; otherwise queued_at is dropped, never negative), clamped to
                   queued_at -> ended_at. Mapped hint -> that kind (+ seconds if measured); waited with no/unmapped hint ->
                   `unknown` + seconds; measured 0 or hint `none` with 0 -> `none`/0; a `none` hint contradicted by a measured
                   wait -> `unknown`; nothing knowable -> null. A started_at taken from the file mtime is never used for a wait.
  adapter          adapter label written to records (default "claude-code")
  tiers            allowed tier values; anything else becomes null
  report_statuses  JSON report `status` values accepted as outcomes (default: the run-record outcome enum)
  md_last_line     {outcome: regex} matched against the last non-empty line of a .md report"""
import glob, json, os, re, sys

KIT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, KIT)
from adapters import claude_code_trace
from core import records_kpi, run_record

OUTCOMES = records_kpi.OUTCOMES


def _p(base, v):
    return v if v is None or os.path.isabs(v) else os.path.join(base, v)


def _find_transcripts(root):
    idx = {}
    if root:
        for f in glob.glob(os.path.join(root, "*.jsonl")) + glob.glob(os.path.join(root, "*", "*.jsonl")):
            idx[os.path.basename(f)[:-6]] = f
    return idx


def _load(path):
    try:
        return json.load(open(path))
    except Exception:
        return None


def _ts(v):
    """Source timestamp -> epoch seconds, or None when not a parseable RFC3339 string."""
    return run_record._epoch(v)


def _wait(q, s, e, hint, wmap):
    """-> (queued_at_epoch_or_None, wait_kind, wait_seconds); q/s/e are epochs or None (s None = start not really known)."""
    if q is not None and ((s is not None and q > s) or (e is not None and q > e)):
        q = None                                      # skew / out of order: not knowable, and the validator would refuse it
    kind = wmap.get(hint.strip().lower()) if isinstance(hint, str) else None
    secs = None
    if q is not None and s is not None:
        secs = max(0, s - q)
        if e is not None:
            secs = min(secs, e - q)                   # never longer than lead time
        secs = int(round(secs))
    if kind == "none":
        return (q, "none", 0) if secs in (None, 0) else (q, "unknown", secs)
    if kind is not None:
        return q, kind, secs
    if secs is None:
        return q, None, None
    return (q, "none", 0) if secs == 0 else (q, "unknown", secs)


def _outcome(name, reports_dir, cfg):
    j = os.path.join(reports_dir, name + ".json")
    if os.path.exists(j):
        d = _load(j)
        st = str(d.get("status", "")).lower() if isinstance(d, dict) else ""
        if st in cfg.get("report_statuses", OUTCOMES):
            return st, "report_json"
    m = os.path.join(reports_dir, name + ".md")
    if os.path.exists(m):
        lines = [l for l in open(m, errors="replace").read().splitlines() if l.strip()]
        for oc, rx in sorted(cfg.get("md_last_line", {}).items()):
            if lines and re.search(rx, lines[-1]):
                return oc, "md_marker"          # the schema enum value (was "report_md": every md-marker run failed validation and was silently skipped)
    return "unknown", "none"


def run(cfg_path):
    """Return (records, skipped_count, stats)."""
    cfg = json.load(open(cfg_path))
    base = os.path.dirname(os.path.abspath(cfg_path))
    state = _p(base, cfg["state_dir"])
    reports = _p(base, cfg.get("reports_dir")) or os.path.join(state, "reports")
    tr = _find_transcripts(_p(base, cfg.get("transcripts_dir")))
    fld = {"session_id": "session_id", "tier": "tier", "profile": "profile", "cwd": "cwd", "model_requested": "model_requested",
           "queued_at": "queued_at", "started_at": "started_at", "ended_at": "ended_at", "wait_reason": "wait_reason", **cfg.get("fields", {})}
    wmap = {str(k).strip().lower(): v for k, v in cfg.get("wait_map", {}).items()}
    bad = sorted(str(v) for v in wmap.values() if v not in run_record.WAIT_KINDS)
    if bad:
        raise ValueError("wait_map: not in WAIT_KINDS %s: %s" % (list(run_record.WAIT_KINDS), bad))
    tiers = set(cfg.get("tiers", []))
    recs, skipped = [], 0
    for f in sorted(glob.glob(os.path.join(state, "*.json"))):
        name = os.path.basename(f)[:-5]
        d = _load(f)
        if not isinstance(d, dict):
            skipped += 1
            continue
        sid, tier = d.get(fld["session_id"]), d.get(fld["tier"])
        tier = tier if (not tiers or tier in tiers) else None
        started = ended = models = tokens = None
        if sid in tr:
            t = claude_code_trace.trace(tr[sid])
            s = t["summary"]
            ts = [e["t"] for e in t["events"] if e.get("t") is not None]
            if ts:
                started, ended = run_record.rfc3339(min(ts)), run_record.rfc3339(max(ts))
            models, tokens = s["models"], s["tokens"]
        req = d.get(fld["model_requested"])
        if not isinstance(req, str) or not req:
            req = d.get("model") if "model_requested" not in cfg.get("fields", {}) else None
        req = req if isinstance(req, str) and req else None
        es, ee = _ts(d.get(fld["started_at"])), _ts(d.get(fld["ended_at"]))
        if es is not None:
            started = run_record.rfc3339(es)              # an explicit source timestamp beats the transcript's
        if ee is not None:
            ended = run_record.rfc3339(ee)
        known_start = _ts(started)                        # None under the mtime fallback below: a file mtime is never a wait boundary
        if started is None:
            started = run_record.rfc3339(os.path.getmtime(f))
        q, wkind, wsecs = _wait(_ts(d.get(fld["queued_at"])), known_start, _ts(ended), d.get(fld["wait_reason"]), wmap)
        oc, src = _outcome(name, reports, cfg)
        try:
            rec = run_record.new_record(
                name, cfg.get("adapter", "claude-code"), d.get(fld["cwd"]) or "unknown", started, tier=tier,
                profile=d.get(fld["profile"]), model_requested=req, session_id=sid if isinstance(sid, str) else None, ended_at=ended,
                models_seen=models or [], tokens=tokens, usage_known=tokens is not None, usage_complete=False, outcome=oc, outcome_source=src,
                queued_at=run_record.rfc3339(q), wait_kind=wkind, wait_seconds=wsecs,
                report=("reports/%s.json" % name) if src == "report_json" else None)
            errs = run_record.validate(rec)
        except Exception:
            skipped += 1
            continue
        if errs:
            skipped += 1
            continue
        recs.append(rec)
    return recs, skipped
