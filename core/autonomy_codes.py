"""Autonomy layer: the ONE table of escalation conditions and reason codes (docs/autonomy/ESCALATION.md). Pure data + two pure helpers.

The escalation schema enums, the cross-field validator (core/autonomy_check.py), the gate (core/autonomy_gate.py) and the tests all import
this module, so a reason code cannot exist in one place and not in another (tests compare the schema enums against these tuples)."""

# Closed condition set, IN PRECEDENCE ORDER: when several fire for one item, the first one in this tuple is the one recorded.
CONDITIONS = ("rule_hit", "budget_exceeded", "repeated_failure", "evidence_gap_unresolvable", "conflicting_sources", "no_safe_plan")

# Stop-list classes. A rule_hit's reason_code is the deny_class of the matched capability in core/data/capabilities.json (data, not judgment).
RULE_CLASSES = ("rule.credentials", "rule.permission_edit", "rule.real_money", "rule.real_user_data", "rule.outward_release",
                "rule.irreversible", "rule.identity", "rule.auth_config", "rule.production")

# condition -> the reason codes it may carry (and nothing else may carry them)
CONDITION_CODES = {
    "rule_hit": RULE_CLASSES,
    "budget_exceeded": ("budget_cost", "budget_time"),
    "repeated_failure": ("repeated_failure",),
    "evidence_gap_unresolvable": ("research_exhausted", "owner_decision"),
    "conflicting_sources": ("conflicting_sources",),
    "no_safe_plan": ("no_safe_plan",),
}

# escalate=false codes. allow: the action runs; deny: refused, the planner replans (no human); park: held, no NEW question is asked.
NON_ESCALATION_CODES = ("within_policy", "resolved_by_research", "reversible_default", "human_approved",   # allow
                        "no_capability", "outside_grant", "human_rejected", "unbindable_action",         # deny
                        "action_too_large", "search_too_large",
                        "gate_open", "gate_error")                                                       # park
ALL_REASON_CODES = tuple(c for cs in CONDITION_CODES.values() for c in cs) + NON_ESCALATION_CODES
OUTCOME_OF = dict({c: "park" for cs in CONDITION_CODES.values() for c in cs},
                  within_policy="allow", resolved_by_research="allow", reversible_default="allow", human_approved="allow",
                  no_capability="deny", outside_grant="deny", human_rejected="deny", unbindable_action="deny", action_too_large="deny", search_too_large="deny", gate_open="park", gate_error="park")

STATUSES = ("open", "answered", "closed")                     # decision lifecycle
ITEM_STATES = ("running", "parked", "waiting_on_human", "done")  # work-item state (a separate axis from status)
TIERS = ("low", "mid", "high")

# PROPOSED starting value (docs/autonomy/ADVISOR-REVIEW.md section 2), to be tuned from shadow-mode data (B9).
MIN_GATHER_STRATEGIES = 2


def pick_condition(fired):
    """The recorded condition among those that fired: first in CONDITIONS order; None when none fired. Unknown names raise."""
    fired = list(fired)
    if any(c not in CONDITIONS for c in fired):
        raise ValueError("unknown escalation condition")
    return min(fired, key=CONDITIONS.index) if fired else None


def research_exhausted(attempts, needed_kind, kind_of, known_ids=(), min_strategies=MIN_GATHER_STRATEGIES):
    """True iff >= min_strategies DISTINCT gather strategies were tried FOR this requirement and none produced new evidence OF THE NEEDED
    KIND. Still a helper: decide() does not evaluate Group B/C conditions (that integration is B7).
    attempts: [{"strategy": option_id, "new_evidence_ids": [...], "for_kind": optional}] - each a decision-log option that was chosen and
    then run. An attempt whose `for_kind` names another kind is not research for this requirement. Evidence resets exhaustion only when an
    id is new (not in known_ids) and kind_of(id) == needed_kind; unrelated, unknown-kind or previously known evidence does not.
    kind_of: the evidence store's id -> kind lookup (B4). A retry of the same strategy is not new research."""
    if not (isinstance(needed_kind, str) and needed_kind and callable(kind_of)):
        raise ValueError("research_exhausted needs the needed kind and a kind lookup")
    known = set(known_ids)
    mine = [a for a in attempts if a.get("for_kind") in (None, needed_kind)]
    if any(i not in known and kind_of(i) == needed_kind for a in mine for i in a.get("new_evidence_ids") or ()):
        return False
    return len({a.get("strategy") for a in mine if a.get("strategy")}) >= min_strategies
