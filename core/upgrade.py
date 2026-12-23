"""Version upgraders for persisted documents (docs/COMPATIBILITY.md "Upgrade paths"). Pure functions: each takes a document of an
OLDER schema_version and returns (new_document, notes); the input is never mutated. A document already at the current version is
returned unchanged; a newer / unknown version raises UpgradeError (refusal, never a guess).

  run record  v4 -> v5   adds `queued_at`, `wait_kind`, `wait_seconds` (all null: not known)
  run record  v3 -> v4   adds `outcome_reason` (null) and `unattributed_tokens` (null): nothing about a v3 record changes meaning
  run record  v2 -> v3   adds `usage_complete`; v2 could not tell partial from full usage, so a known-usage record becomes usage_complete=false
  trace       v2 -> v3   adds summary.usage_complete/turns_with_usage, computed from the turns
  run record  v1 -> v2   adds `usage_known`; v1 conflated "no usage" with zeros, so an all-zero or null `tokens` becomes null + usage_known=false
  trace       v1 -> v2   adds summary.usage_known; turns whose usage buckets are all zero become usage=null; summary.tokens becomes null when no
                         turn reported non-zero usage
  config      v1 -> v2   stamps schema_version=2 (v1 had it optional); notes tier ids that the file itself does not declare under `models`
Archived v1 schema files: schemas/archive/."""
import copy

from core import safety

RECORD_VERSION = 5
TRACE_VERSION = 3
CONFIG_VERSION = 2
TOKEN_KEYS = ("input", "cache_creation", "cache_read", "output")


class UpgradeError(ValueError):
    pass


def _ver(doc, kind, current):
    if not isinstance(doc, dict):
        raise UpgradeError("%s: must be a JSON object" % safety.redact_identifier(kind))
    if not safety.all_finite(doc):
        raise UpgradeError("%s: contains a non-finite number (NaN/Infinity)" % kind)
    v = doc.get("schema_version")
    if isinstance(v, bool) or not isinstance(v, int):
        raise UpgradeError("%s: schema_version missing or not an integer (%s)" % (kind, safety.frag(v)))
    if v > current or v < 1:
        raise UpgradeError("%s: unsupported schema_version %s (this kit reads up to %d); refusing to guess" % (kind, safety.frag(v), current))
    return v


def _all_zero(tok):
    return isinstance(tok, dict) and all(not (tok.get(k) or 0) for k in TOKEN_KEYS)


def _v5(out):
    """v4 -> v5: the time-awareness fields default to null (not known); nothing about an older record changes meaning."""
    for k in ("queued_at", "wait_kind", "wait_seconds"):
        out.setdefault(k, None)
    out["schema_version"] = 5
    return out


def upgrade_record(rec):
    v = _ver(rec, "run record", RECORD_VERSION)
    if v == RECORD_VERSION:
        return rec, []
    out, notes = copy.deepcopy(rec), []
    if v == 4:
        return _v5(out), notes
    if v == 3:
        out.setdefault("outcome_reason", None)
        out.setdefault("unattributed_tokens", None)
        return _v5(out), notes
    if v < 2:
        tok = out.get("tokens")
        if tok is None or _all_zero(tok):
            if tok is not None:
                notes.append("tokens were all zero (v1 cannot tell 'measured zero' from 'no usage'): now null, usage_known=false")
            out["tokens"], out["usage_known"] = None, False
        else:
            out["usage_known"] = True
    if out.get("usage_known"):
        notes.append("v%d records cannot tell partial from complete usage: usage_complete=false (tokens is a lower bound, not priced as a total)" % v)
    out["usage_complete"] = False
    if isinstance(out.get("cost"), dict) and (out["cost"].get("usd") is not None or out["cost"].get("price_verified")):
        # a v2 cost was computed from usage we now know may be partial: it is a lower bound, never a verified total
        out["cost"] = dict(out["cost"], usd=None, price_verified=False, price_table=None)
        notes.append("cost nulled (price_verified=false): v%d usage cannot be shown complete, so its cost is not a total" % v)
    out["outcome_reason"], out["unattributed_tokens"] = None, None
    return _v5(out), notes


def _trace_shape(t):
    """F08: structural refusal (UpgradeError, never TypeError/KeyError) of a trace whose containers have the wrong type, for EVERY version."""
    ev = t.get("events")
    if ev is not None and not (isinstance(ev, list) and all(isinstance(e, dict) for e in ev)):
        raise UpgradeError("trace: events must be a list of objects")
    if "summary" in t:
        s = t["summary"]
        if not isinstance(s, dict):
            raise UpgradeError("trace: summary must be an object")
        if s.get("tokens") is not None and not isinstance(s["tokens"], dict):
            raise UpgradeError("trace: summary.tokens must be an object or null")
        if "models" in s and not (isinstance(s["models"], list) and all(isinstance(m, str) for m in s["models"])):
            raise UpgradeError("trace: summary.models must be a list of strings")


def upgrade_trace(t):
    v = _ver(t, "trace", TRACE_VERSION)
    _trace_shape(t)
    if v == TRACE_VERSION:
        return t, []
    out, notes = copy.deepcopy(t), []
    nturns = nuse = 0
    sums = {k: 0 for k in TOKEN_KEYS}
    for e in out.get("events") or []:
        if isinstance(e, dict) and e.get("kind") == "turn":
            nturns += 1
            u = None if (v < 2 and _all_zero(e.get("usage"))) else safety.valid_usage(e.get("usage"))   # the ONE usage rule (M11)
            e["usage"] = u
            if u:
                nuse += 1
                for k in TOKEN_KEYS:
                    sums[k] += u[k]
    s = out.setdefault("summary", {})
    if nuse and any(isinstance(e, dict) and e.get("kind") == "turn" for e in out.get("events") or []):
        s["tokens"] = sums                              # recomputed from the VALID turns only; a legacy total is not trusted
    s["usage_known"] = nuse > 0
    s["turns_with_usage"] = nuse
    s["usage_complete"] = nturns > 0 and nuse == nturns
    if not s["usage_known"]:
        if s.get("tokens") is not None:
            notes.append("no turn reported non-zero usage: summary.tokens is now null, usage_known=false")
        s["tokens"] = None
    elif not s["usage_complete"]:
        notes.append("%d of %d turns reported usage: usage_complete=false (partial)" % (nuse, nturns))
    out["schema_version"] = 3
    return out, notes


def upgrade_config(cfg):
    if isinstance(cfg, dict) and not safety.all_finite(cfg):          # versionless documents skip _ver: the finite check is explicit here
        raise UpgradeError("config: contains a non-finite number (NaN/Infinity)")
    v = _ver(cfg, "config", CONFIG_VERSION) if "schema_version" in (cfg if isinstance(cfg, dict) else {}) else 1
    if not isinstance(cfg, dict):
        raise UpgradeError("config: must be a JSON object")
    if v == CONFIG_VERSION:
        return cfg, []
    out, notes = copy.deepcopy(cfg), []
    declared = set(out.get("models") or {}) if isinstance(out.get("models"), dict) else set()
    for m in (out.get("adapter_models") or {}).values() if isinstance(out.get("adapter_models"), dict) else ():
        if isinstance(m, dict):
            declared |= set(m)
    t = out.get("tier")
    if t is not None and not isinstance(t, str):
        raise UpgradeError("config: tier must be a string")
    if not isinstance(out.get("models"), (dict, type(None))) or not isinstance(out.get("adapter_models"), (dict, type(None))):
        raise UpgradeError("config: models/adapter_models must be objects")
    if t is not None and t not in declared:
        notes.append("tier %s is not declared under `models`/`adapter_models` in this file: from schema_version 2 a run's tier must be in the "
                     "RESOLVED config's tier map - declare it in some layer" % safety.redact_identifier(str(t)))
    out["schema_version"] = 2
    return out, notes
