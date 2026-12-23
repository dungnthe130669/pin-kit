"""Run-record schema validation + writer. stdlib only, vendor-neutral.

Validator interprets the subset of JSON Schema used by schemas/run-record.schema.json
(type incl. unions, enum, required, properties, items, pattern, minimum, maxLength) so there is one source of truth
and no third-party dependency."""
import datetime
import json
import os
import re

from core import safety

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schemas", "run-record.schema.json")
SCHEMA_VERSION = 5   # v5 (0.24.0): queued_at + wait_kind + wait_seconds (time-awareness, docs/TIME-AWARENESS.md); v4 (0.23.0): outcome_reason + unattributed_tokens; v3 (0.16.0): usage_complete; v2/v1 load via core.upgrade.upgrade_record
# REFERENCE set of outcome_reason codes (closed: the schema enum is generated from this tuple by tests). Only an `unknown` outcome may carry one.
OUTCOME_REASONS = ("record-missing", "orphan-no-state", "still-running", "killed-or-crashed", "timeout", "report-unparseable",
                   "report-schema-invalid", "report-empty", "md-marker-missing", "no-report-file")
# closed set of wait kinds. null = not known (never invented); "none" = known to have not waited; "unknown" = waited, cause not known.
WAIT_KINDS = ("none", "human_gate", "calendar_gate", "dependency", "rate_limit", "unknown")


def load_schema(path=SCHEMA_PATH):
    with open(path) as f:
        return json.load(f)


def _type_ok(v, t):
    if t == "null":
        return v is None
    if t == "boolean":
        return isinstance(v, bool)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return safety.finite_number(v)                      # the one finite-number domain: NaN/Infinity are never a number here
    if t == "string":
        return isinstance(v, str)
    if t == "array":
        return isinstance(v, list)
    if t == "object":
        return isinstance(v, dict)
    return False


def _portable(pat):
    """Schemas use ECMA-262-portable anchors (^...$). Python's `$` also matches before a trailing newline, ECMA's does not, so a
    pattern-final `$` is evaluated as `\\Z` here: the same whole-string semantics in both engines."""
    return pat[:-1] + r"\Z" if pat.endswith("$") and not pat.endswith("\\$") else pat


def _check(v, s, path, errs):
    t = s.get("type")
    if t is not None:
        ts = t if isinstance(t, list) else [t]
        if not any(_type_ok(v, x) for x in ts):
            errs.append("%s: expected %s, got %s" % (path, "|".join(ts), type(v).__name__))
            return
    if "enum" in s and v not in s["enum"]:
        errs.append("%s: value %s not in the allowed set" % (path, safety.frag(v)))
    if isinstance(v, str) and "pattern" in s and not re.search(_portable(s["pattern"]), v):
        errs.append("%s: value %s does not match the required pattern" % (path, safety.frag(v)))
    if isinstance(v, str) and "maxLength" in s and len(v) > s["maxLength"]:
        errs.append("%s: length %d > maxLength %d" % (path, len(v), s["maxLength"]))
    if isinstance(v, (int, float)) and not isinstance(v, bool) and "minimum" in s and v < s["minimum"]:
        errs.append("%s: value %s < minimum %s" % (path, safety.frag(v), s["minimum"]))
    if isinstance(v, dict):
        for k in s.get("required", []):
            if k not in v:
                errs.append("%s.%s: required field missing" % (path, k))
        for k, sub in s.get("properties", {}).items():
            if k in v:
                _check(v[k], sub, "%s.%s" % (path, k), errs)
    if isinstance(v, list) and "items" in s:
        for i, x in enumerate(v):
            _check(x, s["items"], "%s[%d]" % (path, i), errs)


def _epoch(v):
    try:
        return datetime.datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp() if isinstance(v, str) else None
    except (ValueError, OverflowError):
        return None


def _time_errors(rec):
    """Cross-field time rules (v5). Each rule only fires on values the schema pass already accepted as the right type."""
    if not isinstance(rec, dict):
        return []
    out = []
    kind, secs = rec.get("wait_kind"), rec.get("wait_seconds")
    ok_secs = safety.finite_number(secs) and secs >= 0
    if ok_secs and kind is None:
        out.append("$.wait_seconds: needs a wait_kind (a wait duration with no kind is not recorded)")
    if ok_secs and kind == "none" and secs != 0:
        out.append("$.wait_seconds: must be 0 or null when wait_kind is none")
    q, s, e = _epoch(rec.get("queued_at")), _epoch(rec.get("started_at")), _epoch(rec.get("ended_at"))
    if q is not None and s is not None and q > s:
        out.append("$.queued_at: is after started_at")
    if q is not None and e is not None and ok_secs and secs > e - q:
        out.append("$.wait_seconds: longer than queued_at -> ended_at")
    return out


def validate(record, schema=None):
    """Return list of error strings (empty = valid). Beyond the schema: unknown usage must be null + usage_known=false (never zeros)."""
    errs = []
    if not safety.all_finite(record):
        errs.append("$: contains a non-finite number (NaN/Infinity)")
    _check(record, schema or load_schema(), "$", errs)
    if isinstance(record, dict) and isinstance(record.get("usage_known"), bool):
        tk = record.get("tokens")
        if record["usage_known"] is False and tk is not None:
            errs.append("$.tokens: must be null when usage_known is false")
        if record["usage_known"] is True and not isinstance(tk, dict):
            errs.append("$.tokens: must be an object when usage_known is true")
        if record["usage_known"] is False and record.get("usage_complete") is True:
            errs.append("$.usage_complete: cannot be true when usage_known is false")
        if record["usage_known"] is True and isinstance(tk, dict) and any(safety.bucket(tk.get(k)) is None for k in safety.TOKEN_KEYS):
            errs.append("$.tokens: usage_known=true requires all four buckets present as whole numbers")
        c = record.get("cost") if isinstance(record.get("cost"), dict) else {}
        if c.get("usd") is not None and c.get("price_verified") is not True:
            errs.append("$.cost.usd: must be null when price_verified is false")
        if record.get("usage_complete") is not True and (c.get("usd") is not None or c.get("price_verified") is True):
            errs.append("$.cost: a verified/non-null total requires usage_known=true AND usage_complete=true (partial usage is a lower bound)")
    if isinstance(record, dict):
        if record.get("outcome_reason") is not None and record.get("outcome") != "unknown":
            errs.append("$.outcome_reason: only an `unknown` outcome may carry a reason")
        ua = record.get("unattributed_tokens")
        if isinstance(ua, dict) and any(ua.get(k) for k in safety.TOKEN_KEYS):
            c = record.get("cost") if isinstance(record.get("cost"), dict) else {}
            if c.get("usd") is not None or c.get("price_verified") is True:
                errs.append("$.cost: tokens from turns that name no model (unattributed_tokens) cannot be priced")
    errs += _time_errors(record)
    ubm = record.get("usage_by_model") if isinstance(record, dict) else None
    if ubm is not None:
        if not isinstance(ubm, dict) or not ubm:
            errs.append("$.usage_by_model: must be a non-empty object {model: token buckets}")
        else:
            tot = {k: 0 for k in safety.TOKEN_KEYS}
            for m, u in ubm.items():
                vu = safety.valid_usage(u) if isinstance(u, dict) else None
                if not (isinstance(m, str) and m) or vu is None or any(u.get(k) != vu[k] for k in safety.TOKEN_KEYS):
                    errs.append("$.usage_by_model: every entry needs a model name and four finite whole-number buckets")
                    break
                for k in safety.TOKEN_KEYS:
                    tot[k] += vu[k]
            else:
                tbm = record.get("turns_by_model")
                if tbm is not None:
                    ok = isinstance(tbm, dict) and set(tbm) == set(ubm) and all(
                        isinstance(v, list) and all(isinstance(t, dict) and safety.valid_usage(t) and all(t.get(k) == safety.valid_usage(t)[k] for k in safety.TOKEN_KEYS) for t in v)
                        and all(sum(t[k] for t in v) == ubm[m][k] for k in safety.TOKEN_KEYS) for m, v in tbm.items())
                    if not ok:
                        errs.append("$.turns_by_model: must list per-turn buckets for exactly the models of usage_by_model, summing to each model's total")
                tk = record.get("tokens")
                if not isinstance(tk, dict) or any(tk.get(k) != tot[k] for k in safety.TOKEN_KEYS):
                    errs.append("$.usage_by_model: must sum to $.tokens")
    return errs


def read(doc):
    """Load a record of ANY supported version: upgrade (v1..v4 -> v5) then validate. -> (record, notes). Raises ValueError listing the
    errors (an unknown/newer version is refused)."""
    from core import upgrade
    try:
        rec, notes = upgrade.upgrade_record(doc)
    except upgrade.UpgradeError as ex:
        raise ValueError(str(ex))
    errs = validate(rec)
    if errs:
        raise ValueError("invalid run record: " + "; ".join(errs))
    return rec, notes


def rfc3339(epoch):
    """epoch seconds (int/float) -> RFC3339 UTC string; None passes through."""
    if epoch is None:
        return None
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_record(name, adapter, cwd, started_at, **kw):
    """Record with every optional field defaulted to null/empty (never invented)."""
    rec = {
        "schema_version": SCHEMA_VERSION, "name": name, "adapter": adapter,
        "tier": None, "model_requested": None, "models_seen": [], "profile": None,
        "cwd": cwd, "session_id": None, "started_at": started_at, "ended_at": None,
        "exit_code": None, "outcome": "unknown", "outcome_source": "none",
        "verified": {"by": "none", "ok": None},
        "tokens": None, "usage_known": False, "usage_complete": False,
        "cost": {"usd": None, "currency": "USD", "price_table": None, "price_verified": False},
        "trace": None, "report": None, "parent": None, "generation": None,
        "outcome_reason": None, "unattributed_tokens": None,
        "queued_at": None, "wait_kind": None, "wait_seconds": None,
    }
    unknown = set(kw) - set(rec) - {"synthetic", "scenario"}
    if unknown:
        raise ValueError("unknown record fields: %s" % sorted(unknown))
    rec.update(kw)
    return rec


def write_record(runs_dir, record, custom=None):
    """Validate then atomically write <runs_dir>/<name>.json. Raises ValueError listing errors; never writes invalid data.
    Rule P5/P1 (cost.usd null unless price_verified) lives in validate()."""
    from core import secrets
    record = secrets.redact_deep(record, custom)          # R04 + F02 (built-in AND custom rules) choke point: no token-shaped string (model names, ids) reaches a record
    errs = validate(record)                               # the ONE validator (F09): reader and writer share every invariant
    if errs:
        raise ValueError("invalid run record: " + "; ".join(errs))
    final = os.path.join(runs_dir, record["name"] + ".json")
    safety.write_json_atomic(final, record)               # tempfile + fsync(file) + replace + fsync(dir); allow_nan=False
    return final
