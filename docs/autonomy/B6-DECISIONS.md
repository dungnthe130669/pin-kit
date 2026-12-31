# B6 decisions: registered roles and per-step grants

Code: `core/data/roles.json`, `core/autonomy_roles.py`, `adapters/claude_code_agents.py`. Tests: `tests/test_b6_roles.py`.

## D1. Roles are data; four or none
`core/data/roles.json` holds `researcher`, `writer`, `verifier`, `planner`, each valid under `role.schema.json` and `role_errors`
with `origin: registered`. `load_roles` refuses the whole file on any defect. Composed roles are B10.

## D2. Capability allowlists
Every role must stay inside `ROLE_CAPS`; `verifier` and `planner` inside `READ_ONLY_CAPS` (I10). Both are allowlists in code, so a
capability added to the registry under a new name is outside them: no role that reaches it loads until someone adds it. Shells
(bounded shell included), `dispatch` and `http_request` are outside both. `credentials` is inside, because `read` can reach a
credential file; that capability stays on the gate's stop-list.

## D3. Slots
A plan step fills `purpose` and `inputs_required` only. It cannot add an input kind, drop or make optional a required input,
repeat a kind, or drop or loosen a freshness bound.

## D4. Step record and grant
`{step_id, role_id, role_digest, grant, budget: {max_turns: 1..200}, slots?}`. `issue_grant(step, reg, approved_digest)` returns
`grant` only when `step_digest(step)` equals `approved_digest` (taken from the step in the approved plan, so a record edited
afterwards gets nothing, even inside the role's tool classes), every field checks out, the grant is within `caps_of_tools(role.tools_allowed)` and `role_digest` equals the digest of the registered record
(a role changed since the step was written gets nothing). Every other case, including any error, gets the empty set, and the gate
answers `outside_grant` before it looks for an approval (B0B D1).

## D5. Orchestrator
`orchestrator_grant` is the capabilities of `read` and `dispatch` without their argument rules: `read_workdir` and `dispatch`. It
is empty if the registry makes either tool class reach anything beyond reading and dispatching.

## D6. Materializer
`materialize(role, max_turns=, out_dir=, registry=)` accepts a registered role with at most its slots filled. Frontmatter: `name`,
`description` (the purpose as a JSON string), `tools` (the registry's tool names for the role's classes, never `Agent`), `model`
(`low` haiku, `mid` sonnet, `high` opus, from `default_tier`), `maxTurns`. Text with control or line-separator characters is
refused. The write is exclusive, opens each directory component without following links, and refuses any path with a `.claude`
component, `~/.claude`, `CLAUDE_CONFIG_DIR` and the caller's `config_dirs`, unless `allow_config_dir=True`. Every directory on the
path must be readable by the writer; a search-only ancestor is refused.

## D7. What this does NOT enforce
- A generated definition is not a boundary by itself: provider settings, command-line agent definitions, extensions or a hand
  edit can widen it. Only the gate decides a call, and nothing runs the gate as a hook yet (B7).
- `issue_grant` does not check that the plan or the step was approved: it compares the record with the digest the caller passes.
  The caller must take that digest from an approved plan, not from the record it is about to use, and pass the grant to the gate with the same `step_id`, for that step only; nothing ties the two together here.
- The budget is validated and written as `maxTurns`; nothing counts turns.
- `roles.json` is protected like the rest of the kit installation (and by review), not signed.
- Input kinds are not checked against a grounding manifest.

## Not in scope
B7 goal loop and hook adapter, wiring into `kit-run`, composition (B10), enabling the bounded shell.
