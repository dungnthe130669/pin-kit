#!/usr/bin/env python3
"""B6 (AUT-10): registered roles and per-step grants (docs/autonomy/B6-DECISIONS.md).

Roles are data (core/data/roles.json). A plan step names one role, fills its two slots (purpose, inputs) and asks for a grant no
wider than the role's tool classes. gate_step hands the grant to the gate under that step's id; anything invalid, unknown or
unreadable yields the empty grant. Nothing here runs a tool. The step is bound to the digest the caller passes, and nothing
here checks where that digest came from. autonomy_gate.gate still accepts a caller-built grant; nothing forces gate_step."""
import copy, hashlib, json, os, re

from core import autonomy_check as ac, autonomy_gate, autonomy_policy as pol

ROLES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "roles.json")
REQUIRED_ROLES = ("researcher", "writer", "verifier", "planner")
READ_ONLY_ROLES = ("verifier", "planner")
# Allowlists, not denylists: a capability added to the registry under any name is outside them until someone adds it here.
READ_ONLY_CAPS = frozenset({"read_workdir", "search_workdir", "read_outside_roots", "credentials", "session_internal"})
ROLE_CAPS = READ_ONLY_CAPS | {"write_workdir", "write_outside_workdir", "permission_edit", "network_read", "network_internal"}
ORCHESTRATOR_TOOLS = ("read", "dispatch")
MAX_TURNS = 200
SLOTS = frozenset({"purpose", "inputs_required"})
STEP_KEYS = frozenset({"step_id", "role_id", "role_digest", "grant", "slots", "budget"})
STEP_ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")                     # what the decision log accepts


def _unique_keys(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("roles: duplicate JSON key")
    return out


def load_roles(reg, path=ROLES_PATH):
    """-> {role_id: record}. All four or nothing: raises ValueError/OSError on any defect."""
    if pol.registry_errors(reg):
        raise ValueError("roles: invalid capability registry")
    with open(path, encoding="utf-8") as f:
        doc = json.load(f, object_pairs_hook=_unique_keys)
    if not (isinstance(doc, dict) and set(doc) == {"version", "roles"} and type(doc["version"]) is int and doc["version"] == 1
            and isinstance(doc["roles"], list)):
        raise ValueError("roles: unexpected file shape")
    out = {}
    for r in doc["roles"]:
        if ac.role_errors(r, reg) or r["origin"] != "registered" or r["role_id"] in out:
            raise ValueError("roles: invalid, composed or repeated role record")
        allowed = READ_ONLY_CAPS if r["role_id"] in READ_ONLY_ROLES else ROLE_CAPS
        if not pol.caps_of_tools(r["tools_allowed"], reg) <= allowed:
            raise ValueError("roles: a role reaches a capability its kind of role may not hold")
        out[r["role_id"]] = r
    if set(out) != set(REQUIRED_ROLES):
        raise ValueError("roles: the registered set must be exactly researcher, writer, verifier, planner")
    return out


def role_digest(role):
    return hashlib.sha256(pol.canonical(role).encode()).hexdigest()


def step_digest(step):
    """Taken from the step record in the approved plan; issue_grant refuses a record that no longer matches it."""
    return hashlib.sha256(pol.canonical(step).encode()).hexdigest()


def fill(template, slots, reg):
    """The template with its slots filled -> a new record, never wider than the template; ValueError otherwise. A required input
    stays required, and a freshness bound may only get tighter."""
    if not (isinstance(slots, dict) and set(slots) <= SLOTS):
        raise ValueError("slots: only purpose and inputs_required can be filled")
    out = copy.deepcopy(template)
    out.update(copy.deepcopy(slots))
    if ac.role_errors(out, reg) or not ac.role_within(out, template, reg):
        raise ValueError("slots: the filled role is invalid or wider than the registered one")
    inputs = {i["kind"]: i for i in out["inputs_required"]}
    if len(inputs) != len(out["inputs_required"]):
        raise ValueError("slots: repeated input kind")
    for t in template["inputs_required"]:
        got = inputs.get(t["kind"])
        if not t["optional"] and (got is None or got["optional"]):
            raise ValueError("slots: a required input was dropped or made optional")
        if got is not None and "max_age_days" in t and not ("max_age_days" in got and got["max_age_days"] <= t["max_age_days"]):
            raise ValueError("slots: a freshness bound was dropped or loosened")
    return out


def step_errors(step, reg, roles):
    """[] iff the step record may be issued its grant. `roles` comes from load_roles."""
    if not (isinstance(step, dict) and STEP_KEYS - {"slots"} <= set(step) <= STEP_KEYS):
        return ["step: missing or unknown keys"]
    if not (isinstance(step["step_id"], str) and STEP_ID.fullmatch(step["step_id"])):
        return ["step: bad step_id"]
    role = roles.get(step["role_id"]) if isinstance(step["role_id"], str) else None
    if role is None:
        return ["step: unknown role"]
    if step["role_digest"] != role_digest(role):
        return ["step: the role record is not the one this step was written against"]
    grant = step["grant"]
    if not (isinstance(grant, list) and all(isinstance(c, str) for c in grant) and len(set(grant)) == len(grant)):
        return ["step: grant must be a list of distinct capability ids"]
    known = {c["id"] for c in reg["capabilities"]}
    if not set(grant) <= known & pol.caps_of_tools(role["tools_allowed"], reg):
        return ["step: grant exceeds the role's tool classes"]
    budget = step["budget"]
    if not (isinstance(budget, dict) and set(budget) == {"max_turns"} and type(budget["max_turns"]) is int
            and 1 <= budget["max_turns"] <= MAX_TURNS):
        return ["step: budget must be {max_turns: 1..%d}" % MAX_TURNS]
    try:
        fill(role, step.get("slots", {}), reg)
    except ValueError as e:
        return [str(e)]
    return []


def _approved(step, reg, approved_digest, roles_path):
    """-> a private copy of the step iff it matches the digest and passes every check, else None. The step is read once: the copy
    is parsed from the very text that was hashed, so a record changed afterwards changes nothing."""
    try:
        text = pol.canonical(step)
        snap = json.loads(text)
        if hashlib.sha256(text.encode()).hexdigest() != approved_digest or step_errors(snap, reg, load_roles(reg, roles_path)):
            return None
        return snap
    except Exception:          # fail closed: whatever cannot be checked is not granted
        return None


def issue_grant(step, reg, approved_digest, roles_path=ROLES_PATH):
    """The capability set of ONE plan step. Empty on any defect."""
    snap = _approved(step, reg, approved_digest, roles_path)
    return frozenset() if snap is None else frozenset(snap["grant"])


def gate_step(call, step, approved_digest, *, registry, state, log_dir, anchor, ctx, now=None, evidence_ids=(), evidence=None,
              roles_path=ROLES_PATH):
    """autonomy_gate.gate for one approved plan step -> (decision, escalation_record, log_record). The grant and the step_id both
    come from one copy of the step; the caller passes neither. A step that is invalid or does not match the digest is denied
    `outside_grant` without reaching the gate, so nothing is logged under an id it claims."""
    snap = _approved(step, registry, approved_digest, roles_path)
    if snap is None:
        return autonomy_gate._result("outside_grant"), None, None
    return autonomy_gate.gate(call, step_id=snap["step_id"], grants=frozenset(snap["grant"]), registry=registry, state=state,
                              log_dir=log_dir, anchor=anchor, ctx=ctx, now=now, evidence_ids=evidence_ids, evidence=evidence)


def orchestrator_grant(reg):
    """What the orchestrator holds: the capabilities of `read` and `dispatch` without argument rules (so no read outside the
    work directory and no credential read). Empty if the registry makes either one reach anything more than reading."""
    try:
        if pol.registry_errors(reg) or not pol.caps_of_tools(ORCHESTRATOR_TOOLS, reg) <= READ_ONLY_CAPS | {"dispatch"}:
            return frozenset()
        return frozenset(c for n in ORCHESTRATOR_TOOLS for c in reg["tools"][reg["aliases"].get(n, n)]["capabilities"])
    except Exception:
        return frozenset()
