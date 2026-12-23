"""Schema subset validator for the autonomy records (stdlib only).

Extends the run-record subset of core/run_record.py (type incl. unions, enum, required, properties, items, pattern, minimum, maxLength)
with `additionalProperties: false`, `minItems`, `maxItems` and `const`, using JSON-Schema semantics: `const`/`enum` compare by JSON equality
(1 == 1.0, true != 1) and `integer` accepts an integral float (2.0). Patterns are evaluated AS WRITTEN (no local rewrite of `$`): the
autonomy schemas carry their own strictness as `...(?!\\n)$`, end-of-string in both ECMA-262 and Python regex, so a standard validator
and this one agree (tests/test_b0b_review.py, differential test). Kept in its own module while another change owns core/run_record.py."""
import json
import os
import re

from core import run_record, safety

AUTONOMY_SCHEMAS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schemas", "autonomy")


def load_autonomy(name):
    with open(os.path.join(AUTONOMY_SCHEMAS, name)) as f:
        return json.load(f)


def _json_eq(a, b):
    """JSON equality: booleans are not numbers, numbers compare by value, arrays/objects element-wise."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_eq(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(_json_eq(a[k], b[k]) for k in a)
    return type(a) is type(b) and a == b


def _type_ok(v, t):
    if t == "integer" and isinstance(v, float) and safety.finite_number(v) and v.is_integer():
        return True
    return run_record._type_ok(v, t)


def _check(v, s, path, errs):
    t = s.get("type")
    if t is not None:
        ts = t if isinstance(t, list) else [t]
        if not any(_type_ok(v, x) for x in ts):
            errs.append("%s: expected %s, got %s" % (path, "|".join(ts), type(v).__name__))
            return
    if "enum" in s and not any(_json_eq(v, e) for e in s["enum"]):
        errs.append("%s: value %s not in the allowed set" % (path, safety.frag(v)))
    if "const" in s and not _json_eq(v, s["const"]):
        errs.append("%s: value %s is not the required constant" % (path, safety.frag(v)))
    if isinstance(v, str) and "pattern" in s and not re.search(s["pattern"], v):
        errs.append("%s: value %s does not match the required pattern" % (path, safety.frag(v)))
    if isinstance(v, str) and "maxLength" in s and len(v) > s["maxLength"]:
        errs.append("%s: length %d > maxLength %d" % (path, len(v), s["maxLength"]))
    if isinstance(v, (int, float)) and not isinstance(v, bool) and "minimum" in s and v < s["minimum"]:
        errs.append("%s: value %s < minimum %s" % (path, safety.frag(v), s["minimum"]))
    if isinstance(v, dict):
        props = s.get("properties", {})
        for k in s.get("required", []):
            if k not in v:
                errs.append("%s.%s: required field missing" % (path, k))
        if s.get("additionalProperties") is False:
            for k in v:
                if k not in props:
                    errs.append("%s: unexpected field %s" % (path, safety.frag(k)))
        for k, sub in props.items():
            if k in v:
                _check(v[k], sub, "%s.%s" % (path, k), errs)
    if isinstance(v, list):
        if "minItems" in s and len(v) < s["minItems"]:
            errs.append("%s: %d item(s) < minItems %d" % (path, len(v), s["minItems"]))
        if "maxItems" in s and len(v) > s["maxItems"]:
            errs.append("%s: %d item(s) > maxItems %d" % (path, len(v), s["maxItems"]))
        if "items" in s:
            for i, x in enumerate(v):
                _check(x, s["items"], "%s[%d]" % (path, i), errs)


def validate(doc, schema):
    """Return a list of error strings (empty = valid). Non-finite numbers are always an error."""
    errs = []
    if not safety.all_finite(doc):
        errs.append("$: contains a non-finite number (NaN/Infinity)")
    _check(doc, schema, "$", errs)
    return errs
