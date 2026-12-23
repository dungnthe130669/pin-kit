"""Provider/model layer, separate from agent CLIs: neutral model-id catalog + price tables (providers/catalog.json,
each provider carries source_url + retrieved date) and API-style flags. cost() turns neutral token buckets into a USD
range. Missing/unverified price => None (never a guess)."""
import json
import os


def _ri(s):
    """Untrusted value -> value-free identifier for error text (core.safety.redact_identifier)."""
    from core import safety
    return safety.redact_identifier(s if isinstance(s, str) else str(s))


HERE = os.path.dirname(os.path.abspath(__file__))
API_STYLES = ("anthropic-messages", "openai-chat", "openai-responses", "gemini")


def _price(v):
    from core import safety
    return v is None or (safety.finite_number(v) and v >= 0)


def _prices_ok(d):
    return isinstance(d, dict) and all(_price(v) for k, v in d.items() if k in ("input", "output", "cache_read") or k.startswith("cache_write_"))


def validate(cat):
    """Typed structural validation of a catalog (G02): the consumers (find_model, cost, kit-cost) index it directly, so a malformed catalog
    must be refused HERE with a ValueError, never surface as TypeError/KeyError mid-pricing. Returns cat."""
    def bad(msg):
        raise ValueError("catalog: " + msg)
    if not isinstance(cat, dict) or not isinstance(cat.get("providers"), dict):
        bad("must be an object with a `providers` object")
    for pn, p in cat["providers"].items():
        if not (isinstance(p, dict) and isinstance(p.get("models"), dict)):
            bad("every provider must be an object with a `models` object")
        for k in ("api_style", "source_url", "retrieved"):
            if not isinstance(p.get(k), str):
                bad("every provider needs a string %s" % k)
        if "also" in p and not (isinstance(p["also"], list) and all(isinstance(x, str) for x in p["also"])):
            bad("provider `also` must be a list of strings")
        if "price_verified" in p and not isinstance(p["price_verified"], bool):
            bad("provider price_verified must be a boolean")
        for mn, e in p["models"].items():
            if not (isinstance(e, dict) and _prices_ok(e)):
                bad("every model entry must be an object with null/non-negative finite prices")
            if "price_verified" in e and not isinstance(e["price_verified"], bool):
                bad("model price_verified must be a boolean")
            if "notes" in e and not (e["notes"] is None or isinstance(e["notes"], str)):
                bad("model notes must be a string")
            sched = e.get("schedule")
            if sched is not None and not (isinstance(sched, list) and all(isinstance(x, dict) and isinstance(x.get("from"), str) and _prices_ok(x) for x in sched)):
                bad("model schedule must be a list of {from: string, prices...}")
            lc = e.get("long_context")
            if lc is not None and not (_prices_ok(lc) and _price(lc.get("threshold_prompt_tokens"))):
                bad("model long_context must carry prices and a numeric threshold_prompt_tokens")
    return cat


def load(path=None):
    with open(path or os.path.join(HERE, "catalog.json")) as f:
        try:
            return validate(json.load(f))
        except RecursionError:
            raise ValueError("catalog: nested too deeply")


def find_model(cat, model, provider=None):
    """-> (provider_name, provider_dict, model_entry) or raises KeyError."""
    names = [provider] if provider else list(cat["providers"])
    for pn in names:
        p = cat["providers"].get(pn)
        if p is None:
            raise KeyError("unknown provider %s (have %s)" % (_ri(pn), sorted(cat["providers"])))
        if model in p["models"]:
            return pn, p, p["models"][model]
    raise KeyError("model %s not in catalog%s" % (_ri(model), " for provider %s" % _ri(provider) if provider else ""))


def api_styles(p):
    return [p["api_style"]] + list(p.get("also", []))


def _effective(entry, on_date):
    """Entry prices after applying the latest dated schedule step with from <= on_date."""
    e = dict(entry)
    for step in sorted(entry.get("schedule") or [], key=lambda s: s["from"]):
        if on_date and on_date >= step["from"]:
            e.update({k: v for k, v in step.items() if k != "from"})
    return e


def _write_keys(e):
    ks = [k for k in e if k.startswith("cache_write_")]
    # shortest TTL first: 5m < 30m < 1h < 12h
    order = {"5m": 0, "30m": 1, "1h": 2, "12h": 3}
    return sorted(ks, key=lambda k: order.get(k[len("cache_write_"):], 9))


def _one(t, e):
    """cost for token dict t at price dict e; returns (lo, hi) or None if a needed price is null."""
    need = [("input", t["input"]), ("output", t["output"]), ("cache_read", t["cache_read"])]
    for k, n in need:
        if n and e.get(k) is None:
            return None
    wk = _write_keys(e)
    if t["cache_creation"] and not wk and e.get("input") is None:
        return None
    base = (t["input"] * e["input"] + t["output"] * e["output"] + t["cache_read"] * (e.get("cache_read") or 0)) / 1e6 if e.get("input") is not None else None
    if base is None:
        return None
    cc = t["cache_creation"]
    if wk and cc and (e[wk[0]] is None or e[wk[-1]] is None):
        return None                                      # a needed cache-write price is null: unpriced, never a TypeError
    if wk:
        lo = base + cc * (e[wk[0]] or 0) / 1e6
        hi = base + cc * (e[wk[-1]] or 0) / 1e6
    else:   # no write price (implicit caching): billed as ordinary input
        lo = hi = base + cc * e["input"] / 1e6
    return lo, hi


def cost(tokens, entry, on_date=None, turns=None):
    """tokens: {input, cache_creation, cache_read, output} (input = uncached). turns: optional list of per-turn token
    dicts - then the long-context surcharge threshold is applied per turn; without turns a model that HAS a long-context
    tier yields a range (base .. long). Returns {"usd_low","usd_high"} or None when unpriced."""
    e = _effective(entry, on_date)
    t0 = {k: int(tokens.get(k) or 0) for k in ("input", "cache_creation", "cache_read", "output")}
    lc = e.get("long_context")
    elong = dict(e, **{k: v for k, v in (lc or {}).items() if k != "threshold_prompt_tokens"}) if lc else None
    if turns and lc:
        lo = hi = 0.0
        for t in turns:
            t = {k: int(t.get(k) or 0) for k in t0}
            prompt = t["input"] + t["cache_read"] + t["cache_creation"]
            r = _one(t, elong if prompt > lc["threshold_prompt_tokens"] else e)
            if r is None:
                return None
            lo, hi = lo + r[0], hi + r[1]
    else:
        r = _one(t0, e)
        if r is None:
            return None
        lo, hi = r
        if lc:
            r2 = _one(t0, elong)
            if r2 is None:
                return None
            hi = max(hi, r2[1])
    lo *= e.get("low_multiplier", 1.0)
    return {"usd_low": round(lo, 6), "usd_high": round(hi, 6)}
