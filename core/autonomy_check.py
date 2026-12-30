"""Autonomy layer B0: schema + cross-field validation of escalation and role records (the rules the schema subset cannot express).

Reason codes are a function of the data: for rule_hit, reason_code must equal the matched capability's deny_class in the registry; for any
other condition it must be one of autonomy_codes.CONDITION_CODES[condition]; escalate=false carries a NON_ESCALATION code only."""
from core import autonomy_codes as codes, autonomy_policy as pol, schema_check

RANK = {t: i for i, t in enumerate(codes.TIERS)}


def escalation_errors(d, reg):
    """Schema errors + cross-field errors for one gate/escalation record (empty = valid)."""
    errs = schema_check.validate(d, schema_check.load_autonomy("escalation.schema.json"))
    if errs:
        return errs
    cond, code, rid = d["condition"], d["reason_code"], d["rule_id"]
    if (d["execution_id"] is not None) != (code == "human_approved"):
        errs.append("execution_id is set exactly for human_approved")
    if d["action"] is None and (cond == "rule_hit" or (not d["escalate"] and code != "gate_error")):
        errs.append("a gate decision on a tool call stores its action descriptor (only gate_error and Group B/C escalations have none)")
    if d["escalate"]:
        if cond is None:
            return ["escalation without condition"]
        if code not in codes.CONDITION_CODES[cond]:
            errs.append("reason_code is not one the condition may carry")
        if not (isinstance(d["question"], str) and d["question"].strip()):
            errs.append("an escalation needs a non-blank question")
        if not d["evidence_ids"]:
            errs.append("an escalation cites at least one evidence id")
        if d["item_state"] not in ("parked", "waiting_on_human"):
            errs.append("an escalated item is parked or waiting_on_human")
        if cond == "rule_hit":
            cap = pol.capability(reg, rid[len("deny."):]) if rid else None
            if cap is None or cap["deny_class"] is None:
                errs.append("rule_hit needs a rule_id naming a stop-list capability")
            elif cap["deny_class"] != code:
                errs.append("reason_code must equal the deny_class of rule_id")
        elif rid is not None:
            errs.append("rule_id only with rule_hit")
    else:
        if cond is not None or d["question"] is not None or rid is not None:
            errs.append("a non-escalation carries no condition, question or rule_id")
        if code not in codes.NON_ESCALATION_CODES:
            errs.append("a non-escalation needs a non-escalation reason_code")
        if d["status"] != "closed":
            errs.append("a non-escalation record is closed")
        # gate_open repeats an open question, so it may wait on the human (records before 0.25.34 say parked)
        held = ("parked", "waiting_on_human") if code == "gate_open" else ("parked",)
        if code in codes.OUTCOME_OF and codes.OUTCOME_OF[code] == "park" and d["item_state"] not in held:
            errs.append("a parking reason_code leaves the item parked (gate_open: or waiting_on_human)")
    return errs


def role_errors(r, reg):
    errs = schema_check.validate(r, schema_check.load_autonomy("role.schema.json"))
    if errs:
        return errs
    if RANK[r["tier_policy"]["default_tier"]] > RANK[r["tier_policy"]["max_tier"]]:
        errs.append("default_tier above max_tier")
    if (r["origin"] == "composed") != (r["composed_from"] is not None):
        errs.append("origin composed <=> composed_from present")
    ids = {c["id"] for c in reg["capabilities"]}
    if not set(r["forbidden_actions"]) <= ids:
        errs.append("forbidden_actions must be capability ids from the registry")
    held = pol.caps_of_tools(r["tools_allowed"], reg)
    if pol.NO_CAPABILITY in held:
        errs.append("tools_allowed names a tool class the registry does not know")
    if set(r["forbidden_actions"]) & held:
        errs.append("a forbidden action is reachable through tools_allowed (unenforceable: remove the tool)")
    return errs


def role_within(child, ceiling, reg):
    """Ceiling check over CAPABILITIES (not tool-name strings) and data kinds: the child is never wider than the ceiling role."""
    return (pol.caps_of_tools(child["tools_allowed"], reg) <= pol.caps_of_tools(ceiling["tools_allowed"], reg)
            and {i["kind"] for i in child["inputs_required"]} <= {i["kind"] for i in ceiling["inputs_required"]}
            and set(ceiling["forbidden_actions"]) <= set(child["forbidden_actions"])
            and RANK[child["tier_policy"]["max_tier"]] <= RANK[ceiling["tier_policy"]["max_tier"]])
