# Roles

A role is data, validated by `schemas/autonomy/role.schema.json`. Fields:

| Field | Meaning |
|-------|---------|
| `role_id`, `version`, `origin` | Stable id, integer version, `registered` (curated) or `composed` (built at run time) |
| `purpose` | One sentence; the role's reason to exist (non-blank) |
| `inputs_required` | Evidence kinds the role needs (`kind`, `optional`, `max_age_days`); checked against the grounding manifest before the role runs |
| `tools_allowed` | Allow-list of tool classes from `core/data/capabilities.json`. Anything absent is denied. Privilege is compared over the capabilities those classes reach, not over names |
| `tier_policy` | `default_tier` <= `max_tier` (low/mid/high), vendor-neutral; the adapter maps tiers to models. The role cannot self-raise above `max_tier` |
| `success_evidence` | At least one: what the verifier looks for to call the run successful |
| `output_contract` | `format` + `citations_required` (const `true`): every claim cites evidence ids or is marked unverified |
| `forbidden_actions` | At least one capability id from the registry that the role's tools cannot reach (a forbidden entry its own tools could exercise is unenforceable and rejected). Redundant under default-deny; kept as belt and braces |
| `composed_from` | `null` exactly when `origin == registered`; for composed roles `{template, parent_role, evidence_ids}` |

## Starter registry (shipped in 0.25.35: `core/data/roles.json`, B6-DECISIONS.md)

`researcher` (read/search, gathers missing evidence), `writer` (drafts documents/code from evidence), `verifier` (checks output vs
success evidence, read-only), `planner` (read-only, outputs plan). Templates: the same four, with blanks for purpose/inputs.

## Composition rule (CUT from v1; B10 only if B9 shadow data shows registered roles leave gaps)

Trigger: step 4 finds no registered role whose `purpose` and `inputs_required` cover the plan step.

1. Pick the closest template; fill `purpose`, `inputs_required` from the step; record the evidence ids that justified it in `composed_from`.
2. `origin = composed`; `parent_role` = the role of the step that requested it (the orchestrating role).
3. Validate against the schema. Invalid -> not run.
4. **Ceiling check** (never wider than the parent): `tools_allowed ⊆ parent.tools_allowed`; `parent.forbidden_actions ⊆ child.forbidden_actions`;
   `child.tier_policy.max_tier <= parent.tier_policy.max_tier`; child budget <= parent's remaining budget. Any violation -> not run.
5. Run under the same policy layers as every role (deny-list gate, budgets, citation contract). Composition grants nothing the gate does not.
6. Persist the composed role as a candidate. Promotion to `registered` is a reviewed change (SELF-IMPROVE.md), never automatic.

`core/autonomy_check.py` holds `role_errors` and the ceiling check `role_within` (capabilities via the registry, input data kinds, tier,
forbidden list); `tests/test_autonomy_schemas.py` exercises them. From B6 the ceiling is the gate-approved plan step's grant, not a parent role.
Open point: a role composed by a composed role (depth) — proposed cap: depth 2. UNVERIFIED that this is enough.
