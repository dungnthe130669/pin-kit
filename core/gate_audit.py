"""Advisory audit of wait gates (docs/TIME-AWARENESS.md). stdlib only, vendor-neutral, pure.

A gate file lists the waits a process builds in: [{name, kind, min_wait_seconds, replay_alternative}] (or {"gates": [...]}).
A `calendar_gate` (wait for wall-clock time to pass) that has a replay/backtest alternative over data that already exists is AVOIDABLE:
the same evidence can be produced in compute time instead of calendar time. Other kinds are never flagged by this audit - a human
gate or a rate limit is a wait to measure (kit-kpi --wait-report), not one this file can prove removable."""
import json

from core import safety
from core.run_record import WAIT_KINDS

KEYS = {"name", "kind", "min_wait_seconds", "replay_alternative"}
GATE_KINDS = tuple(k for k in WAIT_KINDS if k not in ("none", "unknown"))
SUGGESTION = "replace the calendar wait with a replay/backtest over the historical records that already exist (active compute time, not idle time)"
_KEYS_TXT = ", ".join(sorted(KEYS))
_KINDS_TXT = ", ".join(GATE_KINDS)
MAX_BYTES = 1 << 20


class GateFileError(ValueError):
    pass


def load(path):
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except OSError as ex:
        raise GateFileError("cannot read gates file: %s" % safety.safe_text(ex.strerror or "error", 80))
    if len(raw) > MAX_BYTES:
        raise GateFileError("gates file larger than %d bytes" % MAX_BYTES)
    try:
        doc = json.loads(raw.decode("utf-8"), parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
    except (ValueError, RecursionError):
        raise GateFileError("gates file is not valid UTF-8 JSON")
    return parse(doc)


def parse(doc):
    rows = doc.get("gates") if isinstance(doc, dict) and set(doc) == {"gates"} else doc
    if not isinstance(rows, list) or not rows:
        raise GateFileError("gates must be a non-empty list of objects (or {\"gates\": [...]})")
    out, seen = [], set()
    for i, g in enumerate(rows):
        where = "gates[%d]" % i
        if not isinstance(g, dict):
            raise GateFileError("%s: must be an object" % where)
        if set(g) != KEYS:
            raise GateFileError(where + ": keys must be exactly " + _KEYS_TXT)
        n, k, w, r = g["name"], g["kind"], g["min_wait_seconds"], g["replay_alternative"]
        if not (isinstance(n, str) and n and len(n) <= 128 and n.isprintable()):          # trunc-ok: validation bound, not output
            raise GateFileError("%s.name: must be a non-empty printable string (max 128)" % where)
        if n in seen:
            raise GateFileError("%s.name: duplicate gate name" % where)
        seen.add(n)
        if k not in GATE_KINDS:
            raise GateFileError(where + ".kind: must be one of " + _KINDS_TXT)
        if not (safety.finite_number(w) and w >= 0):
            raise GateFileError("%s.min_wait_seconds: must be a finite number >= 0" % where)
        if not isinstance(r, bool):
            raise GateFileError("%s.replay_alternative: must be true or false" % where)
        out.append({"name": n, "kind": k, "min_wait_seconds": w, "replay_alternative": r})
    return out


def audit(gates):
    rows = []
    for g in gates:
        av = g["kind"] == "calendar_gate" and g["replay_alternative"]
        rows.append(dict(g, avoidable=av, suggestion=SUGGESTION if av else None))
    av = [r for r in rows if r["avoidable"]]
    return {"gates": rows, "avoidable_count": len(av), "avoidable_seconds": sum(r["min_wait_seconds"] for r in av)}


def render(res):
    L = ["# Gate audit (advisory)"]
    for g in res["gates"]:
        L.append("%s %s (%s, min wait %ss)" % ("AVOIDABLE" if g["avoidable"] else "ok       ", g["name"], g["kind"], safety.frag(g["min_wait_seconds"])))
        if g["avoidable"]:
            L.append("    suggestion: " + g["suggestion"])
    L.append("avoidable: %d gate(s), %ss of calendar wait" % (res["avoidable_count"], safety.frag(res["avoidable_seconds"])))
    return "\n".join(L) + "\n"
