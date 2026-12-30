# Escalation: the closed set (B0)

A human is asked **only** when (a) a stop-list rule is hit or (b) research is exhausted (Group B below). Every gate evaluation
yields one record (`schemas/autonomy/escalation.schema.json`) with `escalate` true or false and a mandatory `reason_code`, plus one
`kind: gate` decision-log record (DECISION-LOG.md). The codes live in ONE place, `core/autonomy_codes.py`; the schema enums, the
cross-field validator (`core/autonomy_check.py`), the gate and the tests import or are compared against it.

## Conditions, in precedence order

When several conditions fire for one item, the **first** in this order is recorded (`autonomy_codes.pick_condition`):

`rule_hit > budget_exceeded > repeated_failure > evidence_gap_unresolvable > conflicting_sources > no_safe_plan`

| Group | `condition` | `reason_code` values | Fires when (decidable from data) |
|-------|-------------|----------------------|----------------------------------|
| A stop-list | `rule_hit` | `rule.credentials`, `rule.permission_edit`, `rule.real_money`, `rule.real_user_data`, `rule.outward_release`, `rule.irreversible`, `rule.identity`, `rule.auth_config`, `rule.production` | A tool call's capability (B1 registry) has `deny_class != null`. `rule_id = "deny." + capability id`; `reason_code` must equal that capability's `deny_class` (checked against the registry, not trusted) |
| B exhaustion | `budget_exceeded` | `budget_cost`, `budget_time` | Projected spend > 100% of the **goal** budget after stepping the tier down once and cutting optional steps |
| B | `repeated_failure` | `repeated_failure` | The same step failed 3 times **and** >= 1 replan with a different chosen option id also failed |
| B | `evidence_gap_unresolvable` | `research_exhausted`, `owner_decision` | `research_exhausted`: >= 2 **distinct** gather strategies, each logged as a decision-log option that was chosen and run, returned no new item of the needed kind (`autonomy_codes.research_exhausted`). `owner_decision`: a product choice whose options differ irreversibly; reversible ones take the reversible default |
| C judgment | `conflicting_sources` | `conflicting_sources` | Two sources of equal provenance rank disagree, an attempt to settle it from the environment failed, and the readings give different plan steps |
| B | `no_safe_plan` | `no_safe_plan` | The planner produced >= 2 alternative plans and every one needs a capability with no registry entry or with a deny_class |

All numbers above (2 strategies, 3 failures + 1 replan, 100% after one tier step) are **proposed starting values**, tuned from
shadow-mode data in B9. Removed in B0: `confidence_below_threshold` (dead: irreversible steps are already `rule_hit`; vague goals are
`evidence_gap_unresolvable`) and `novel_risk` (renamed `no_safe_plan`: an action with no capability is **denied and replanned**, only
"no alternative plan" escalates).

## Non-escalation codes (`escalate: false`)

| Outcome | Codes | Meaning |
|---------|-------|---------|
| allow | `within_policy`, `resolved_by_research`, `reversible_default`, `human_approved` | The action runs. `human_approved` only for the exact (goal, fingerprint) a human answered `approve`, **once** (the approval is consumed and bound to one `execution_id`; a retry needs `idempotency_key == execution_id` and no receipt). Exception: a content-bound `credentials` read is honoured again for identical bytes within the goal (B0G-DECISIONS.md #1 a) |
| deny | `no_capability`, `outside_grant`, `human_rejected`, `unbindable_action`, `action_too_large`, `search_too_large` | Refused; the planner replans. No human is asked. `search_too_large`: a search whose walk exceeded `search_max_files` or the confine budget (B0H #13), or a Glob `pattern` whose link check exceeded 200,000 directories and links, 256 brace alternatives or that budget; the planner narrows the path or the pattern. `unbindable_action`: a raw shell command that no declared executable profile accounts for, so no approval could be bound to what it runs (B0C-DECISIONS.md E2, B0D-DECISIONS.md D0, B0E-DECISIONS.md E0: every code-running command, e.g. `python3 -m unittest`, is in this class). `action_too_large`: a descriptor string longer than `ACTION_TEXT_MAX` (262,144 chars), which cannot be shown or audited in full (B0D D3), or a stop-list action whose argument names (header names) take more than 500 characters and so cannot be listed in the question |
| park | `gate_open`, `gate_error` | Held. `gate_open`: the same (goal, fingerprint) already has an open question, so none is re-asked. `gate_error`: the gate failed internally (fail closed, counted as a harness bug), OR it refused to decide because its deployment check failed (`autonomy_policy.deployment_check(ctx)` non-empty: the installation is inside a writable root or writable by the agent uid, the gate shares the agent's uid, or `ctx.agent` is missing; B0F-DECISIONS.md F1, DEPLOYMENT.md) |

## Cross-field rules (enforced by `autonomy_check.escalation_errors`)

- `escalate: true`: `condition` non-null; `reason_code ∈ CONDITION_CODES[condition]`; `question` non-blank, <= 1000 chars, built
  from a template plus ids plus the stored action (`tool`, `cwd`, `args`) as **JSON-escaped, explicitly untrusted data** (never
  evidence text; no raw newline/control character reaches the human; long values appear as `{sha256, length}`); `evidence_ids` >= 1;
  `item_state ∈ {parked, waiting_on_human}`; `rule_id` set exactly for `rule_hit` and resolving to a stop-list capability whose
  `deny_class == reason_code`.
- `action` (the persisted execution descriptor, B0B-DECISIONS.md D4) is non-null for every gate decision on a tool call (null only for
  `gate_error` and Group B/C escalations); `execution_id` is set exactly for `human_approved`.
- `escalate: false`: `condition`, `question` and `rule_id` are null; `reason_code` is a non-escalation code; `status == closed`;
  a parking code leaves `item_state == parked` (`gate_open`: `waiting_on_human`, or `parked` in records written before 0.25.34).
- `status` (decision lifecycle: `open | answered | closed`) and `item_state` (work item: `running | parked | waiting_on_human | done`)
  are separate fields. `default_if_unanswered` is gone: its only value was `park`, so it carried no information.

## The gate (B2, `core/autonomy_gate.py`)

- **Placement:** at the tool-call boundary (PreToolUse-style), on the concrete call (tool + arguments). A plan-level scan may warn
  early but authorizes nothing.
- **Deterministic:** `decide(call, grants, registry, gate_state, ctx)`, `ctx` = trusted execution context `{executor, workdir,
  roots}` from the adapter. Order (B0B-DECISIONS.md D1): invalid registry / malformed call / unsupported argument -> `gate_error`;
  unknown tool -> deny `no_capability`; a search whose walk or Glob pattern check did not finish (too many files or alternatives, over budget) -> deny `search_too_large`
  (B0H #13); any capability (stop-list ones included) outside the step's grant -> deny `outside_grant`;
  oversized action -> deny `action_too_large` (B0D D3; a stop-list hit with over-long argument names too); raw shell no declared executable profile binds -> deny `unbindable_action`
  (B0C E2, B0D D0); stop-list hit -> the gate entry decides (unconsumed `approve` -> allow once, `reject` -> deny, open/other -> `gate_open`, none ->
  escalate `rule_hit`); otherwise allow. **An approval is the last filter, never a bypass**: it cannot stand in for a missing grant,
  a revoked tool or an invalid registry. Grants never clear the stop-list.
- **Keyed by (goal_id, action fingerprint), not by role.** The fingerprint is the sha256 of the execution descriptor: tool class,
  canonical arguments, executor, canonical workdir and cwd, the **whole canonical context** (every root including the installation,
  the agent identity; descriptor v2, B0F F3: an undeclared ctx field is refused), **policy revision** (sha256 of the registry) and the content hash of
  the inputs: for read/write tools the target resolved the way the OS resolves it (symlinks before `..`) with its content hash and
  (st_dev, st_ino), all taken from ONE descriptor-opened snapshot that is also what the credential scan read (B0D D1); for raw shell,
  only a command an executable profile declared as data accounts for word by word is approvable at all (B0D D0: no generic argv
  parsing; plain argv, a profile name as argv[0], declared flags/forms only), and then the resolved executable, every file-valued
  flag value and every path operand are bound as their referent (absent files too); only pure readers (`cat`, `ls`, `wc`) can have a
  profile, so no approvable raw command executes workdir code (B0E E0: test runners are B13, sandbox required). Another role, a composed child or another alias of
  the same tool cannot run a gated action (invariant I3); another cwd, any registry edit (profiles included), or a changed/created
  file **the profile binds** is a different action, so no old approval matches. **Not bound**: shell aliases/functions, PATH,
  environment, files a program opens beyond its modelled argv; the real fix is the bounded argv runner (BOUNDED-SHELL.md). Raw shell
  that cannot be bound is denied `unbindable_action`, never asked (B0C-DECISIONS.md E2, B0D-DECISIONS.md D0). Only an explicit `answer: "approve"` (or `"reject"`) on that exact entry changes
  it; "keep going", "yes" or silence change nothing.
- **An approval carries its capability set** (B0F F3). `gate()` stores `capabilities` when it opens the question and when it
  consumes the approval; an answered or consumed entry counts only while the set computed now is equal, otherwise it is void and the
  action is asked again (a link count or another unhashed fact changed the classification). The answer (B5, `gate.answer`) keeps
  the open entry's `capabilities`; an entry without it is void.
- **Credentials by type first** (B0F F2). For read/search, a file outside the reviewed `safe_types` (source/doc extensions and plain
  names) is credential-sensitive whatever its content: config-like files (`*.json`, `*.yaml`, `*.toml`, `*.ini`, `*.env*`, dotfiles,
  extension-less files, ...) need the `credentials` grant. Content scanning (regexes, bounded JSON/dotenv/INI/YAML parsers over the
  `sensitive_keys` data, token shapes) only adds hits for known-safe types and is NOT complete (B0F-DECISIONS.md "Residual risk").
- **Fewer questions without a wider boundary** (B0G-DECISIONS.md #1):
  - **A read-only approval is reusable for identical bytes.** A consumed approval of a `read` whose capability set is non-outward,
    with `credentials` as its only stop-list capability, allows the same fingerprint again within the goal. The fingerprint binds the
    content sha256, so a changed file asks again. Search, write and every other approval stay single-use.
  - **A search excludes instead of asking** (B0G #1 b, B0H #1, #2, #5). Every member file that is sensitive on its own (dot
    component, path or name hit, second link, type outside the safe set, content hit) is listed in the descriptor's `excludes`
    (bound into the fingerprint, returned as `decision["excludes"]`, with `decision["partial"] = true`) and is never a reason to ask.
    Dot directories and the reviewed `search_prune` prefixes of the per-repository file are not walked; they are recorded as
    directory prefixes ending in `/`. Only a sensitive EXPLICIT target asks. A search's `credentials` approval covers the explicit
    target file, or the members of the explicit directory that are not sensitive on their own; sensitive members stay excluded.
    Executor contract (same seam as `open_checked`): run the search tool on `autonomy_policy.search_file_list(decision, registry,
    ctx)`, the explicit list of admitted files (e.g. `rg -l -- PATTERN FILE...`, no `--hidden`, no `--follow`). Never map `excludes`
    to tool globs: an absolute negated glob excludes nothing in ripgrep 14.1 (B0H #3). Every file read must also pass
    `autonomy_policy.search_admits(path, decision, registry, ctx)`, which re-applies the rules to files created after the check.
    The executor tells the agent the result is partial and names the excluded paths (never their content).
  - **A per-repository safe-type extension** (`credential-safe-types.json` at the top of an `agent_config` root, protected) can add
    types such as `astro`/`svg` for one repository, or config types under a reviewed prefix. Content is still scanned. It is bound
    into every fingerprint (`local_policy`), and a malformed file parks `gate_error`.
- **A reject stands; a stale open question is re-asked once** (B0G #9, #10). On a capability-set change, an approval is void, while a
  reject still holds for a superset (or an unknown stored set). An OPEN entry with another set is re-opened with the new set and a
  new escalation id. `gate.answer` refuses an answer that names a superseded escalation id.
- **One approval = one execution** (except the reusable read-only approval above). `gate()` consumes the approval under the log lock before the record is written and returns
  `execution_id`; the same call again is a new question unless it carries `idempotency_key == execution_id` and no receipt
  (`record_receipt`) exists. The executor must use `execution_id` as its idempotency key (executor contract, NOT verified).
- **Fails CLOSED:** any exception anywhere in `gate()` (decision, gate-state update, log append, checkpoint) is a park
  (`gate_error`), and a state entry changed before a failed write is restored
  (persisted state: the log record is the change, B5-DECISIONS.md D1). This is deliberately the opposite of the host-safety
  hooks, which keep P2 **fail-open** (a hook must never block the host; the autonomy gate must never let an unclassified action
  through). The hook adapter (B7) must treat any unexpected exception or non-zero exit of the gate as deny.

## Capability registry and stop-list as data (B1, `core/data/capabilities.json`)

Capabilities `{id, reversible, outward, data_scopes, deny_class}`; tool classes list capabilities; lexical `arg_rules` add some
when an argument matches; `url_rules` (since 0.25.30, D-161; on `web_fetch`) add `network_internal` unless each named URL argument is a public
http(s) URL read one way (`autonomy_policy.url_public`: lexical, no DNS, no redirects; docs/KNOWN-LIMITATIONS.md #17); the `internal` class
(`session_internal`, every shipped profile) holds twelve harness-internal session tools; `arg_keys` lists the accepted argument names (anything else parks); `confine` names the path arguments
that `autonomy_policy.confine` resolves (realpath) and checks against the `confinement` block: read/write roots (outside the read
roots -> `read_outside_roots`, not granted by default -> deny; outside the write roots -> `write_outside_workdir`), write-protected
resources (kit enforcement code/schemas/policy, decision log, checkpoint store, agent hook config, workdir policy files, `.git/`,
harness load places, files editors and developer tools run on their own (`auto_run_files`, 0.25.30) ->
`permission_edit`) and credentials by resolved path **and content** (`credentials`). A search authorizes every file under its path
(B0B-DECISIONS.md D7). `aliases` map concrete tool names (v1: Claude Code's) to tool classes. A class marked `unbounded` (raw
shell, raw network) holds **every** capability, so it always hits the stop-list (`deny.unbounded`). An unknown tool name has no
capability and is denied. Invariants checked by `registry_errors`: every irreversible or outward capability has a deny_class; every
stop-list class has a capability; ids unique; references resolve. Editing the registry is itself a `rule.permission_edit` action
for an agent: a human applies it.

## Anti-nagging

- Everything outside the table must not escalate: style, a choice between equal options, a retriable failure, a missing optional
  document. Pick the reversible default, log a `kind: default` decision, continue.
- One question per (goal, fingerprint), never per step or per timer.
- Nag-rate and the other targets: KPI.md.

## Unanswered escalation (lifecycle: B5-DECISIONS.md)

With `state=PERSISTED` the question survives a restart; only `gate.answer` with its exact escalation id and `approve` or `reject`
closes it. Items 3 and the recording of wait time in 5 are the goal loop's (B7), not built.

1. Item state `waiting_on_human`, status `open`, asked once (a repeat asks nothing and records the same item state).
2. Independent work continues; dependent steps wait, never skipped or guessed.
3. A parked item that blocks the goal's last step makes the goal `waiting_on_human` (reported, not retried).
4. No answer is never yes, never no, and never a reason to stop escalating future real hits.
5. Wait time is recorded as `wait_kind = human_gate` (TIME-AWARENESS.md).
6. A general "keep going" instruction does not clear a specific parked `rule_hit`.
