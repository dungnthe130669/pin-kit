"""Layered org/team/project config with MONOTONIC policy (deny wins). See docs/CONFIG.md.
resolve(layers) -> {"config", "violations", "provenance", "warnings"}; layers = [(name, dict), ...] outermost first.
Generic keys: scalars override down, lists append (deduped, order kept), maps deep-merge.
`policy` keys can only tighten going down; a looser value from a lower layer is IGNORED and reported as a violation."""
import copy
import json

SECRETS_ORDER = ["off", "scan-output", "deny-on-detect"]   # stricter = later (enforced by core/secrets.py + kit-run)
SECRETS_ALIASES = {"allow": "off", "redact": "scan-output", "block": "deny-on-detect"}   # pre-0.10 names
RESERVED = ("schema_version", "layer", "_comment")      # informational, dropped from the resolved config
POLICY_RULES = {
    "allowed_providers": "intersect",   # allowlist: lower layers may only narrow
    "allowed_models": "intersect",
    "max_cost_per_run": "min",          # USD ceiling: lower layers may only lower it
    "require_sandbox": "or",            # true cannot be turned off
    "secrets_policy": "stricter",       # allow < redact < block
    "require_report": "or",
    "allow_nested_runs": "and",         # a run started by kit-run may start runs only if every layer allows it
    "eval_gate": "map",                 # see EVAL_GATE_RULES
}
# eval_gate keys: a gate is ACTIVE when min_pass_rate is set. Numbers only tighten; suite/results_dir are fixed once set
# (a lower layer must not point the gate at an easier suite or a different results directory).
EVAL_GATE_RULES = {"min_pass_rate": "max", "max_age_days": "min", "suite": "fixed", "results_dir": "fixed"}


# Retention keys are generic (not under `policy`) but MONOTONIC like policy: a lower layer may only shorten retention / lower the
# size budget, never extend it beyond what an outer layer set (docs/CONFIG.md "Retention"). Value = number > 0.
RETENTION_MIN = (("retention", "days"), ("retention", "max_bytes"), ("audit", "keep_days"))


# Sections a lower layer can never null out / retype once an outer layer set them (docs/CONFIG.md "Protected sections").
PROTECTED_SECTIONS = ("secrets", "retention", "audit", "policy")


class ConfigError(ValueError):
    pass


CONFIG_VERSION = 2          # current layer-file schema_version (docs/COMPATIBILITY.md). 1 = pre-0.15 (field optional, tier vocabulary fixed)
LEGACY_VERSIONS = (1,)      # readable ONLY through core.upgrade.upgrade_config / `kit-config upgrade`


def _shown(v):
    """Untrusted value rendered for an error message: never echoed raw (core.safety.redact_identifier)."""
    from core import safety
    return safety.redact_identifier(str(v))


def check_version(cfg, where="config"):
    """schema_version is MANDATORY. Missing / legacy / unknown versions are refused with a message that says what to do."""
    if not isinstance(cfg, dict):
        raise ConfigError("%s: must be a JSON object, got %s" % (where, _shown(type(cfg).__name__)))     # F07: null/1/true/list at the loading boundary
    v = cfg.get("schema_version")
    if "schema_version" not in cfg:
        raise ConfigError("%s: schema_version is required (current is %d); a pre-0.15 file is migrated with `kit-config upgrade FILE`"
                          % (where, CONFIG_VERSION))
    if isinstance(v, bool) or not isinstance(v, int):
        raise ConfigError("%s: schema_version must be an integer (current is %d), got %s" % (where, CONFIG_VERSION, _shown(v)))
    if v in LEGACY_VERSIONS:
        raise ConfigError("%s: schema_version %d is a legacy version (current is %d); run `kit-config upgrade FILE` to migrate it"
                          % (where, v, CONFIG_VERSION))
    if v != CONFIG_VERSION:
        raise ConfigError("%s: unsupported schema_version %s: this kit reads %d (and migrates %s); a newer file needs a newer kit - "
                          "refusing to guess" % (where, _shown(v), CONFIG_VERSION, ", ".join(map(str, LEGACY_VERSIONS))))


TIER_RE = r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z"


def tier_names(cfg):
    """The tier map of a RESOLVED config: keys of `models` plus keys of every `adapter_models[adapter]`. Tier ids are open
    identifiers; core assigns no meaning to them."""
    cfg = cfg or {}
    names = set((cfg.get("models") or {}) if isinstance(cfg.get("models"), dict) else ())
    for m in (cfg.get("adapter_models") or {}).values() if isinstance(cfg.get("adapter_models"), dict) else ():
        if isinstance(m, dict):
            names |= set(m)
    return names


def check_tier(cfg, tier):
    """Raise ConfigError unless `tier` is a well-formed identifier present in the resolved config's tier map."""
    import re
    from core import safety
    if not isinstance(tier, str) or not re.match(TIER_RE, tier):
        raise ConfigError("tier %s is not a valid tier identifier (letters, digits, . _ -; up to 64)" % _shown(tier))
    names = tier_names(cfg)
    if tier not in names:
        raise ConfigError("tier %s is not in the config's tier map (%s); declare it under `models` (or `adapter_models`) in a layer"
                          % (_shown(tier), ", ".join(sorted(safety.redact_identifier(n) for n in names)) or "the config defines no tiers"))


def _secrets_mode(v):
    if not isinstance(v, str):
        return None                                       # unhashable/non-string: a refusal, never a TypeError
    v = SECRETS_ALIASES.get(v, v)
    return v if v in SECRETS_ORDER else None


def _num(v):
    from core import safety
    return safety.finite_number(v)                       # the one finite-number validator


def validate(cfg, where="config"):
    """Validate ONE layer file: version, then the SAME strict validator as the resolved config (validate_resolved) - one rule set, so a
    layer can never carry a key/type the resolved validation would reject. The only layer-specific allowance is documented merge-only
    nulls: a null protected section (secrets/retention/audit) or a null leaf inside one means "nothing set here" and is dropped
    before validation (core.config._protect already reported any attempt to use them against an inherited value). Returns cfg."""
    if not isinstance(cfg, dict):
        raise ConfigError("%s: must be a JSON object" % where)
    check_version(cfg, where)
    body = dict(cfg)
    if "policy" in body and body["policy"] is None:
        body.pop("policy")                                # a null layer policy = "nothing set here" (reported by _protect when it hides an inherited one)
    for t in ("secrets", "retention", "audit"):
        if body.get(t) is None:
            body.pop(t, None)
        elif isinstance(body[t], dict):
            body[t] = {k: v for k, v in body[t].items() if v is not None}
    validate_resolved(body, where)
    return cfg


def _validate_policy(pol, where):
    """Strict policy section check (shared by layers and the resolved config)."""
    if not isinstance(pol, dict):
        raise ConfigError("%s.policy must be an object" % where)
    for k, v in pol.items():
        if k not in POLICY_RULES:
            raise ConfigError("%s.policy.%s: unknown policy key (known: %s)" % (where, _shown(k), sorted(POLICY_RULES)))
        r = POLICY_RULES[k]
        if r == "intersect" and not (isinstance(v, list) and all(isinstance(x, str) for x in v)):
            raise ConfigError("%s.policy.%s must be a list of strings" % (where, _shown(k)))
        if r == "min" and not (_num(v) and v >= 0):
            raise ConfigError("%s.policy.%s must be a number >= 0" % (where, _shown(k)))
        if r in ("or", "and") and not isinstance(v, bool):
            raise ConfigError("%s.policy.%s must be a boolean" % (where, _shown(k)))
        if r == "stricter" and _secrets_mode(v) is None:
            raise ConfigError("%s.policy.%s must be one of %s (legacy: %s)" % (where, _shown(k), SECRETS_ORDER, sorted(SECRETS_ALIASES)))
        if r == "map":
            if not isinstance(v, dict) or set(v) - set(EVAL_GATE_RULES):
                raise ConfigError("%s.policy.%s: keys must be within %s" % (where, _shown(k), sorted(EVAL_GATE_RULES)))
            mp = v.get("min_pass_rate")
            if mp is not None and not (_num(mp) and 0 <= mp <= 1):
                raise ConfigError("%s.policy.eval_gate.min_pass_rate must be in [0,1]" % where)
            ma = v.get("max_age_days")
            if ma is not None and not (_num(ma) and ma > 0):
                raise ConfigError("%s.policy.eval_gate.max_age_days must be a number > 0" % where)
            for kk in ("suite", "results_dir"):
                if kk in v and not (isinstance(v[kk], str) and v[kk]):
                    raise ConfigError("%s.policy.eval_gate.%s must be a non-empty string" % (where, _shown(kk)))


KNOWN_TOP = ("tier", "models", "adapter_models", "adapter_providers", "default_provider", "default_model", "tags", "agents", "hooks",
             "policy", "secrets", "retention", "audit")
AGENTS_KEYS = ("allowed_adapters", "headless", "estimate_tokens", "command", "vars", "log_dir", "generic_mapping", "catalog")
_TOKENS = ("input", "cache_creation", "cache_read", "output")
# key tables of the remaining nested tables: the fuzz suite (tests/test_typefuzz_cover.py) derives its surface from these, so a new key cannot escape it
HEADLESS_KEYS = ("timeout_s",)
HOOKS_KEYS = ("fail_mode",)
SECRETS_KEYS = ("rules",)
SECRET_RULE_KEYS = ("name", "pattern")
RETENTION_KEYS = ("days", "max_bytes")
AUDIT_KEYS = ("max_bytes", "keep_days")


def _str_or_none(v):
    return v is None or isinstance(v, str)


def _map_of(v, check):
    return isinstance(v, dict) and all(isinstance(k, str) and check(x) for k, x in v.items())


def _strlist(v):
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def validate_resolved(cfg, where="resolved config"):
    """STRICT validation of the ENTIRE resolved config (fail closed, no coercion): unknown keys anywhere in the known sections are
    refused, every value must have its documented type/enum/finite range, a bad `secrets_policy` spelling is an error (never
    silently `off`). Raises ConfigError; returns cfg. Called by kit-run/kit-audit/kit-config on every config they load."""
    from core import safety

    def bad(msg):
        raise ConfigError("%s: %s" % (where, safety.safe_text(msg, 300)))

    if not isinstance(cfg, dict):
        bad("must be a JSON object")
    if not safety.all_finite(cfg):
        bad("contains a non-finite number (NaN/Infinity)")
    body = {k: v for k, v in cfg.items() if k not in RESERVED}
    for k in body:
        if k not in KNOWN_TOP:
            bad("unknown top-level key (known: %s)" % ", ".join(KNOWN_TOP))
    if not _str_or_none(body.get("tier")) or not _str_or_none(body.get("default_provider")) or not _str_or_none(body.get("default_model")):
        bad("tier/default_provider/default_model must be strings")
    if "models" in body and not _map_of(body["models"], _str_or_none):
        bad("models must map tier -> model string|null")
    if "adapter_models" in body and not _map_of(body["adapter_models"], lambda m: _map_of(m, _str_or_none)):
        bad("adapter_models must map adapter -> tier -> model string|null")
    if "adapter_providers" in body and not _map_of(body["adapter_providers"], lambda x: isinstance(x, str)):
        bad("adapter_providers must map adapter -> provider string")
    if "tags" in body and not _strlist(body["tags"]):
        bad("tags must be a list of strings")
    a = body.get("agents", {})
    if "agents" in body:
        if not isinstance(a, dict) or set(a) - set(AGENTS_KEYS):
            bad("agents: must be an object with keys within %s" % list(AGENTS_KEYS))
        if "allowed_adapters" in a and not _strlist(a["allowed_adapters"]):
            bad("agents.allowed_adapters must be a list of strings")
        h = a.get("headless")
        if h is not None and (not isinstance(h, dict) or set(h) - set(HEADLESS_KEYS) or ("timeout_s" in h and not (_num(h["timeout_s"]) and h["timeout_s"] > 0))):
            bad("agents.headless must be {timeout_s: number > 0}")
        et = a.get("estimate_tokens")
        if et is not None and (not isinstance(et, dict) or set(et) - set(_TOKENS) or not all(_num(v) and v >= 0 for v in et.values())):
            bad("agents.estimate_tokens must map token buckets (%s) to numbers >= 0" % ", ".join(_TOKENS))
        if "command" in a and not _map_of(a["command"], _strlist):
            bad("agents.command must map adapter|* -> list of strings")
        if "vars" in a and not _map_of(a["vars"], lambda x: isinstance(x, (str, int, float)) and not isinstance(x, bool)):
            bad("agents.vars must map names to strings/numbers")
        for k in ("log_dir", "generic_mapping", "catalog"):
            if k in a and not (isinstance(a[k], str) and a[k]):
                bad("agents.%s must be a non-empty string" % k)
    hk = body.get("hooks", {})
    if "hooks" in body:
        if not isinstance(hk, dict) or set(hk) - set(HOOKS_KEYS) or ("fail_mode" in hk and hk["fail_mode"] not in ("open", "closed")):
            bad("hooks must be {fail_mode: open|closed}")
    sec = body.get("secrets", {})
    if "secrets" in body:
        if not isinstance(sec, dict) or set(sec) - set(SECRETS_KEYS):
            bad("secrets must be {rules: [...]}")
        if sec.get("rules") is not None and not isinstance(sec["rules"], list):     # R13: type-check BEFORE iterating
            bad("secrets.rules must be a list")
        for r in sec.get("rules") or []:
            if not (isinstance(r, dict) and set(r) == set(SECRET_RULE_KEYS) and isinstance(r["name"], str) and isinstance(r["pattern"], str)):
                bad("secrets.rules entries must be exactly {name, pattern} strings")
    for sect, keys in (("retention", RETENTION_KEYS), ("audit", AUDIT_KEYS)):
        if sect not in body:
            continue
        s = body[sect]
        if not isinstance(s, dict) or set(s) - set(keys):
            bad("%s: keys must be within %s" % (sect, list(keys)))
        for k, v in s.items():
            if not (_num(v) and v > 0):
                bad("%s.%s must be a finite number > 0" % (sect, k))
    if "policy" in body:                                  # R13: a present-but-null policy is a TYPE error in a resolved config (layers drop merge-only nulls first)
        _validate_policy(body["policy"], where)
    return cfg


def _dedupe_append(a, b):
    out = list(a)
    seen = {json.dumps(x, sort_keys=True) for x in out}
    for x in b:
        j = json.dumps(x, sort_keys=True)
        if j not in seen:
            seen.add(j)
            out.append(copy.deepcopy(x))
    return out


def _merge(base, over, path, layer, prov, warns):
    """Generic merge of over onto base (both already validated dict/value)."""
    if isinstance(base, dict) and isinstance(over, dict):
        out = dict(base)
        for k, v in over.items():
            p = path + [k]
            out[k] = _merge(base[k], v, p, layer, prov, warns) if k in base else _adopt(v, p, layer, prov)
        return out
    if isinstance(base, list) and isinstance(over, list):
        prov[".".join(path)] = prov.get(".".join(path), layer) if not over else layer
        return _dedupe_append(base, over)
    if type(base) is not type(over) and not (_num(base) and _num(over)):
        warns.append("%s: layer %s changes type %s -> %s" % (".".join(path), layer, type(base).__name__, type(over).__name__))
    return _adopt(over, path, layer, prov)


def _adopt(v, path, layer, prov):
    if isinstance(v, dict):
        return {k: _adopt(x, path + [k], layer, prov) for k, x in v.items()}
    prov[".".join(path)] = layer
    return copy.deepcopy(v)


def _policy_step(cur, new, layer, viol):
    """Apply one layer's policy onto the accumulated policy; looser values are ignored + reported."""
    out = dict(cur)
    for k, v in new.items():
        rule = POLICY_RULES[k]
        if k not in out:
            out[k] = sorted(set(v)) if rule == "intersect" else (_secrets_mode(v) if rule == "stricter" else copy.deepcopy(v))
            if rule == "map" and k == "eval_gate":       # bind the effective default so a lower layer cannot swap the results dir
                out[k].setdefault("results_dir", "eval-results")
            continue
        c = out[k]
        if rule == "intersect":
            extra = [x for x in v if x not in c]
            if extra:
                viol.append({"layer": layer, "key": k, "attempted": sorted(extra), "kept": sorted(c),
                             "rule": "allowlist can only narrow; entries outside the inherited list ignored"})
            out[k] = sorted(x for x in c if x in v)
        elif rule == "min":
            if v > c:
                viol.append({"layer": layer, "key": k, "attempted": v, "kept": c, "rule": "ceiling can only be lowered"})
            out[k] = min(c, v)
        elif rule == "or":
            if c and not v:
                viol.append({"layer": layer, "key": k, "attempted": v, "kept": c, "rule": "requirement cannot be switched off"})
            out[k] = c or v
        elif rule == "and":
            if v and not c:
                viol.append({"layer": layer, "key": k, "attempted": v, "kept": c, "rule": "permission cannot be switched on below a layer that denies it"})
            out[k] = c and v
        elif rule == "stricter":
            c, v = _secrets_mode(c), _secrets_mode(v)
            if SECRETS_ORDER.index(v) < SECRETS_ORDER.index(c):
                viol.append({"layer": layer, "key": k, "attempted": v, "kept": c, "rule": "secrets policy can only get stricter"})
            out[k] = max(c, v, key=SECRETS_ORDER.index)
        elif rule == "map":
            m = {a: b for a, b in c.items() if b is not None}     # merge semantics (B08): null = NOT SET at every layer; a numeric lower layer
            for kk, vv in v.items():                               # value tightens/sets only against a value that IS set
                if vv is None:
                    continue
                r2 = EVAL_GATE_RULES[kk]
                if kk not in m:
                    m[kk] = vv
                elif r2 == "fixed":
                    if vv != m[kk]:
                        viol.append({"layer": layer, "key": "%s.%s" % (k, kk), "attempted": vv, "kept": m[kk],
                                     "rule": "gate %s is fixed by the layer that set it" % kk})
                elif r2 == "max":
                    if vv < m[kk]:
                        viol.append({"layer": layer, "key": "%s.%s" % (k, kk), "attempted": vv, "kept": m[kk],
                                     "rule": "gate can only be raised"})
                    m[kk] = max(m[kk], vv)
                else:
                    if vv > m[kk]:
                        viol.append({"layer": layer, "key": "%s.%s" % (k, kk), "attempted": vv, "kept": m[kk],
                                     "rule": "gate max age can only be lowered"})
                    m[kk] = min(m[kk], vv)
            out[k] = m
    return out


def _retention_step(cfg, body, layer, viol):
    """Drop retention values of this layer that would extend retention beyond what is already resolved (report them)."""
    for a, b in RETENTION_MIN:
        new = (body.get(a) or {}).get(b)
        cur = (cfg.get(a) or {}).get(b)
        if new is not None and cur is not None and new > cur:
            viol.append({"layer": layer, "key": "%s.%s" % (a, b), "attempted": new, "kept": cur,
                         "rule": "retention can only be shortened / the size budget only lowered"})
            body[a] = {k: v for k, v in body[a].items() if k != b}


def _protect(cfg, pol, raw, layer, viol):
    """Return raw with every attempt to null out / retype an INHERITED protected section (or its security-relevant leaves) removed
    and reported as a violation. A null for a section nothing inherited is simply absent."""
    raw = dict(raw)

    def bad(key, att, kept, rule):
        viol.append({"layer": layer, "key": key, "attempted": att, "kept": kept, "rule": rule})

    for t in PROTECTED_SECTIONS:
        if t in raw:
            inherited = bool(pol) if t == "policy" else (t in cfg)
            if raw[t] is None and not inherited:
                del raw[t]
            elif inherited and not isinstance(raw[t], dict):
                bad(t, None if raw[t] is None else type(raw[t]).__name__, "inherited section", "protected section cannot be removed or retyped by a lower layer")
                del raw[t]
    sec, isec = raw.get("secrets"), cfg.get("secrets") or {}
    if isinstance(sec, dict) and "rules" in sec and isec.get("rules") is not None and not isinstance(sec["rules"], list):
        bad("secrets.rules", None if sec["rules"] is None else type(sec["rules"]).__name__, "inherited rules",
            "inherited secret rules cannot be removed or retyped by a lower layer")
        raw["secrets"] = {k: v for k, v in sec.items() if k != "rules"}
    for a, b in RETENTION_MIN:
        sec = raw.get(a)
        if isinstance(sec, dict) and b in sec and (cfg.get(a) or {}).get(b) is not None and not (_num(sec[b]) and sec[b] > 0):
            bad("%s.%s" % (a, b), sec[b], cfg[a][b], "inherited retention ceiling cannot be removed or retyped by a lower layer")
            raw[a] = {k: v for k, v in sec.items() if k != b}
    return raw


def resolve(layers):
    """layers: [(name, cfg_dict)] outermost (org) first. Missing layers are simply absent from the list."""
    cfg, pol, viol, prov, warns = {}, {}, [], {}, []
    for name, raw in layers:
        if isinstance(raw, dict):
            check_version(raw, name)
            raw = _protect(cfg, pol, raw, name, viol)
        validate(raw, name)
        body = {k: v for k, v in raw.items() if k not in RESERVED and k != "policy"}
        body = copy.deepcopy(body)
        for t in ("secrets", "retention", "audit"):
            if isinstance(body.get(t), dict):
                body[t] = {k: v for k, v in body[t].items() if v is not None}
        _retention_step(cfg, body, name, viol)
        cfg = _merge(cfg, body, [], name, prov, warns)
        pol = _policy_step(pol, raw.get("policy") or {}, name, viol)
    if pol:
        cfg["policy"] = {k: pol[k] for k in sorted(pol)}
    return {"config": cfg, "violations": viol, "provenance": prov, "warnings": warns}


def check_run(cfg, run):
    """Enforce a resolved config against one run's facts. run keys (all optional): provider, model, cost_usd,
    sandbox ('read-only'|'workspace-write'|'full-access'), has_report (bool), eval_pass_rate (0..1).
    Returns a list of human-readable violations (empty = compliant)."""
    p, v = (cfg or {}).get("policy", {}), []
    if "allowed_providers" in p and run.get("provider") is not None and run["provider"] not in p["allowed_providers"]:
        v.append("provider %s not in allowed_providers" % _shown(run["provider"]))
    if "allowed_models" in p and run.get("model") is not None and run["model"] not in p["allowed_models"]:
        v.append("model %s not in allowed_models" % _shown(run["model"]))
    if "max_cost_per_run" in p and run.get("cost_usd") is not None and run["cost_usd"] > p["max_cost_per_run"]:
        v.append("cost %.4f exceeds max_cost_per_run %s" % (run["cost_usd"], p["max_cost_per_run"]))
    if p.get("require_sandbox") and run.get("sandbox") == "full-access":
        v.append("require_sandbox is set but the run used full-access")
    if p.get("require_report") and run.get("has_report") is False:
        v.append("require_report is set but no report was produced")
    g = p.get("eval_gate", {}).get("min_pass_rate")
    if g is not None and run.get("eval_pass_rate") is not None and run["eval_pass_rate"] < g:
        v.append("eval pass rate %.3f below gate %s" % (run["eval_pass_rate"], g))
    return v
