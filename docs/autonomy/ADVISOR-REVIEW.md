# Advisor review of the autonomy design (A0) — 2026-12-08

Scope: `docs/autonomy/{AUTONOMY,ESCALATION,EVIDENCE,ROLES,SELF-IMPROVE,IMPLEMENTATION-PLAN}.md`, `schemas/autonomy/*.json`,
`examples/autonomy/*.json`, `tests/test_autonomy_schemas.py`, `docs/PRINCIPLES.md`, checked against the owner's targets:
**99% automatic; a human only when research is exhausted or a stop-list rule is hit; every action logged (options proposed,
option chosen, reason, evidence) and traceable; Anthropic-first v1, provider-independent v2.**

How the claims were checked: every "confirmed" below comes from running `tests/test_autonomy_schemas.py` (8/8 pass) and a
probe script that feeds hand-made bad records into the test's own `validate()`, `semantic_decision_errors()`,
`within_parent()` and `gaps()`. Probe output is quoted in section 1. This file is the only one changed.

**Bottom line.** A0 has a good outline: a closed condition enum, park-don't-block, a deny-list humans edit, roles as data,
and a ceiling check. But four parts the owner's target depends on are missing or unsafe:
(a) nothing records the options-proposed/chosen/reason trail the owner asked for;
(b) three of the seven escalation conditions are left to model judgment, so "closed" holds only for the enum, not for when
conditions fire;
(c) evidence ids and provenance are plain strings the model can make up, and a writer role can write the very evidence that
satisfies its own gap;
(d) privilege rests on three unrelated string vocabularies, so the ceiling check compares names, not capabilities.
Fix those before any wiring. Cut composition and self-improve clustering from v1.

---

## 1. Top 10 weaknesses, ranked

### W1. The owner's audit trail (options, chosen, reason, evidence) has no record type
- **Evidence:** `schemas/autonomy/escalation.schema.json:6-21` has no `options`, `chosen`, `reason` or `decided_by` field.
  `AUTONOMY.md:33-34` lists records (goal, evidence check, plan, role, run, decision) and none of them holds alternatives.
  `ESCALATION.md:22` says "pick the reversible default, record `reversible_default`, continue", which logs a reason code
  but not the alternatives or why this one won. `AUTONOMY.md:34` says records are "append-only", but nothing enforces it.
- **Why it ranks first:** this is an explicit owner requirement. With it missing, a 99%-automatic system is 99%
  unauditable.
- **Fix:** add `schemas/autonomy/decision-log.schema.json`, one record per non-trivial choice (plan step, role pick, tier
  pick, default taken, gate outcome):
  `{decision_id, goal_id, step_id, kind: plan|role|tier|default|gate|verify, options: [{option_id, summary, reversible,
  est_cost, evidence_ids}] (minItems 1), chosen: option_id, reason (maxLength 500), evidence_ids, decided_by:
  rule|model|human, gate_decision_id|null, model_tier|null, created_at, prev_sha256}`.
  `prev_sha256` chains each record to the one before it in a per-goal JSONL file, so "append-only" can be checked (a tamper
  breaks the chain). The escalation decision then becomes one `kind: gate` entry that links to this record, not a separate
  trail. Exit test: change any earlier line and the chain check fails. Every escalation and every non-escalation `gate`
  record has a matching decision-log record.

### W2. "Closed set" is closed in the enum but open in how it fires
- **Evidence:** `ESCALATION.md:11` (`confidence_below_threshold`: "verified confidence" is never defined, and no record has
  a confidence field). `ESCALATION.md:13` (`conflicting_sources` depends on "equal provenance rank", but
  `EVIDENCE.md:34` says provenance ranking is UNVERIFIED, i.e. not defined). `ESCALATION.md:15` (`novel_risk`:
  "not provably reversible" with no proof procedure). `IMPLEMENTATION-PLAN.md:27-28` admits both that `novel_risk` is a
  catch-all and that rule classification is model-judged.
- **Why it matters:** each of the three can be decided either way by the same model, on the same input, from one run to the
  next. That is both nag and overreach risk, and no test can pin it down.
- **Fix:** see section 2. In short: delete `confidence_below_threshold` (dead or duplicate, see W3); define provenance rank
  as data now; make `novel_risk` a fixed outcome of the capability lookup, not a judgment (an action with no capability
  entry is denied, the planner replans, and only "no alternative plan exists" escalates).

### W3. Internal contradictions between the condition definitions
- **Evidence:**
  - `ESCALATION.md:11` limits `confidence_below_threshold` to *non-reversible* steps. But `ESCALATION.md:9` already sends
    every irreversible action to `rule_hit` / `rule.irreversible`, so the condition can never be the first one to fire.
    Meanwhile `AUTONOMY.md:20` uses it for a *vague goal*, which is not a non-reversible step at all.
  - `ESCALATION.md:15` `novel_risk` ("not provably reversible") overlaps `rule.irreversible`.
  - `ROLES.md:10` says "anything absent [from tools_allowed] is denied", yet `novel_risk` escalates an action "not covered
    by … any role". Under default-deny that action should be refused and replanned, not sent to a human.
  - `ESCALATION.md:31` says "Item state -> `parked`; `status` stays `open`", but `escalation.schema.json:20` has `parked`
    as a `status` value. Item state and decision status are mixed together.
  - `PRINCIPLES.md:14` (P2) says hooks **fail open** on internal error. An autonomy gate that fails open skips the
    stop-list. The two layers need opposite failure modes, and the spec never says so.
- **Fix:** one precedence order, written once: `rule_hit > budget_exceeded > repeated_failure > evidence_gap_unresolvable >
  conflicting_sources > no_safe_plan`. Drop `confidence_below_threshold`. Rename `novel_risk` to `no_safe_plan`. Split
  `status` (decision lifecycle: `open|answered|closed`) from `item_state` (`running|parked|waiting_on_human|done`). Add to
  the spec: **the autonomy gate fails closed (park); host-safety hooks keep P2 fail-open.**

### W4. Cross-field rules are under-specified, and the reference checker lets the bad shapes through (confirmed)
- **Evidence:** `tests/test_autonomy_schemas.py:72-87`. Probe results, where each pair is `[schema errors] [semantic errors]`
  and every case below is a record that should be rejected:
  ```
  esc+within_policy        [] []    escalate:true, condition budget_exceeded, reason_code within_policy
  esc no question          [] []    ESCALATION.md:24 says a question is required
  nonesc rule.real_money   [] []    escalate:false carrying a rule.* code
  rule_id/reason mismatch  [] []    rule_id deny.real_money + reason rule.permission_edit
  cond/reason mismatch     [] []    conflicting_sources + budget_cost
  esc empty evidence       [] []    escalation citing no evidence
  nonesc with rule_id      [] []    escalate:false with rule_id set
  ```
  The table in `ESCALATION.md:9-15` maps each condition to its reason code with "same", but nothing enforces the mapping.
  `rule_id` and `reason_code` are two parallel names for one rule with no check that they agree (`escalation.schema.json:16`).
- **Fix:** make `reason_code` a function of the data, not a free field. Each deny-list entry carries its own `class` (one of
  the `rule.*` codes), so `reason_code = deny_list[rule_id].class`. For non-rule conditions, `reason_code` comes from a
  fixed map `{condition -> allowed codes}` held in one Python dict that the A2 validator and the tests both import.
  Escalations require `question` (non-blank, maxLength 300) and `evidence_ids` minItems 1. Non-escalations require
  `reason_code ∈ {within_policy, resolved_by_research, reversible_default}`, `rule_id == null`, and
  `default_if_unanswered == null`. Drop the `default_if_unanswered` field entirely: its only value is `park`, so it carries
  no information. Add every probe case above as a fixture that must be rejected.

### W5. Evidence ids and provenance are written by the model, and a writer can produce its own grounding
- **Evidence:** `EVIDENCE.md:11` lets `evidence_id` be any stable string and `provenance` a self-declared string.
  `EVIDENCE.md:23-24` says "Gathered items enter the store with provenance" without saying who writes the store.
  `EVIDENCE.md:28-29` checks citations by **existence only**. The mock scenario (`tests/test_autonomy_schemas.py:154-158`)
  answers a `design_doc` gap by composing a **writer** (`design-doc-writer`). Taken literally, the run writes the missing
  design doc itself, and that output can then satisfy the required kind: circular grounding. The example evidence breaks
  its own rule: `examples/autonomy/goal.json:11` has provenance `repo:export/config.py` with **no revision**, while
  `EVIDENCE.md:11` requires "repo path + revision". `gaps()` (`tests/...:90-92`) never checks that a `satisfied_by` item is
  of the required **kind**: the probe "wrong-kind satisfies" returned `[]`, meaning a `source_code` item satisfied a
  `design_doc` requirement.
- **Fix:** see section 4. Ids come from content hashes assigned by the harness. Provenance is captured by the tool layer.
  Run-derived artefacts can never satisfy a required kind. Citations carry a verbatim quote that is checked mechanically.

### W6. Privilege rests on three unrelated string vocabularies, so the ceiling compares names, not power
- **Evidence:** `role.schema.json:14` `tools_allowed` (tool classes), `role.schema.json:21` `forbidden_actions` (action
  names), and `escalation.schema.json:16` `deny.<name>` are three open string sets with no mapping between them. The probe
  `tools_allowed:["shell"], forbidden_actions:["network_post"]` validates cleanly. But `shell` can do `network_post`, so
  the "forbidden" entry cannot be enforced, and the ceiling check at `tests/...:65-69` happily calls such a child "within"
  a parent that also has `shell`.
- **Fix:** one capability registry (`core/data/capabilities.json`, data, human-reviewed). Each capability has
  `{id, reversible: bool, outward: bool, data_scopes: [...], deny_class: rule.*|null}`. Tools map to capabilities, and a
  tool too broad to bound (raw `shell`, raw network) counts as holding **every** capability, so only top-level registered
  roles can have it. `forbidden_actions` then becomes redundant under default-deny allow-lists. Keep it only as a
  belt-and-braces list that must be a subset of the registry ids. The ceiling then compares capability sets, not strings.

### W7. The composition ceiling has holes, and pushes privilege up to the orchestrator
- **Evidence:** `ROLES.md:29-30` names a budget bound, but the role schema has no budget field (`role.schema.json:6`).
  `inputs_required` (which data the role reads) is not in the ceiling: the probe added a child with
  `inputs_required: real_user_data` and got `within_parent → True`. `default_tier <= max_tier` is not checked (probe
  `default>max → []`). `origin` and `composed_from` don't have to agree (probes `composed null prov → []`,
  `registered w prov → []`). Depth: `ROLES.md:35` proposes a cap of 2, but no field records depth. `ROLES.md:27` makes the
  *orchestrating* role the parent. Since every child must fit inside it, the orchestrator ends up holding the union of all
  privileges, which is privilege creep at the top. The mock itself shows the problem: a "writer" composed under a
  read/search researcher gets `tools_allowed:["read"]` (`tests/...:156`), so it cannot write.
- **Fix:** take the ceiling from the **gate-approved plan step's capability grant**, not from a parent role. The
  orchestrator holds only `dispatch` + `read`. Add `budget {usd_max|null, seconds_max, turns_max}`, `data_scopes`, and
  `depth` to the role schema. Enforce `origin == composed ⇔ composed_from != null` and `default_tier <= max_tier`. Better
  still, see section 5: cut runtime composition from v1.

### W8. The gate's placement and fail mode are wrong for enforcement
- **Evidence:** `AUTONOMY.md:28-29` puts the gate at "plan-level deny-list scan" and "before each step-5 action class".
  `IMPLEMENTATION-PLAN.md:28` admits classification is model-judged. A plan is text written by the model, and a scan of
  text is advisory. What actually executes is a tool call.
- **Fix:** enforcement happens **at the tool-call boundary** (a PreToolUse-style hook, P2). It deterministically matches the
  concrete call (tool + arguments) against the capability registry and deny-list. The plan-level scan stays as an early
  warning that cuts wasted work, but cannot authorize anything. On internal error the gate fails closed and parks the item
  (W3). It never lets an action through on a model's say-so that the action is "within policy".

### W9. The stop-list is narrower than a typical operator's actual stop-list
- **Evidence:** `ESCALATION.md:9` has credentials, permission edit, real money, real user data, outward release,
  irreversible. Not covered: account creation, logging in as / impersonating a person, completing a security or
  permission dialog, domain/DNS/auth-config changes, production-system changes, and "laundering" (one role or peer doing
  what another was gated on). These are all categorical items in the operating policy this kit serves, and in P6.
- **Fix:** add `rule.identity` (log in as someone, enter a password or OTP, create an account, click through a security
  dialog), `rule.auth_config` (domain/DNS/auth/SSO), and `rule.production`. Add the invariant that **gate decisions are
  keyed by (goal, action fingerprint), not by role**: once an action is gated, no other role, composed child or retry can
  run it until that item is explicitly answered.

### W10. The A0 "scenario" doesn't exercise the loop, and the reference validator differs from core
- **Evidence:** `tests/test_autonomy_schemas.py:152-173`. The decisions are static fixtures (`examples/autonomy/decisions.json`)
  not produced by anything. The composed role never resolves the `design_doc` gap, and the gap is never re-checked after
  the run. The escalation (`rule.permission_edit`) has no connection to a "document retry behaviour" goal. The test
  validator uses Python `re.search` with a raw `$`, while `core/run_record.py:45-49` (`_portable`) treats `$` as `\Z`.
  Probe: role_id `"researcher\n"` passes the test validator but fails the core one. Core supports `maxLength` but not
  `const`, `minItems` or `additionalProperties`. The test validator supports those three but not `maxLength`. So
  `IMPLEMENTATION-PLAN.md:9`'s exit test ("same results as the A0 test validator") aims at the wrong reference.
- **Fix:** extend the **core** validator (`additionalProperties:false`, `minItems`, `const`, and `maxLength` is already
  there) and delete the copy in the test. Rewrite the scenario so the decisions are *outputs* of a pure `decide()` over
  scripted steps, and assert that the gap is re-checked after the gather step.

---

## 2. Is the escalation set closed and sufficient for 99%?

**Closed:** the enum is closed. When each condition fires is not (W2). **Sufficient:** almost. Mapped against the owner's
two allowed reasons, every justified escalation is either a *stop-list hit* or *research exhausted*. Re-grouped:

| Group | Conditions | Fires when | Decidable without a model? |
|---|---|---|---|
| A. Stop-list | `rule_hit` (+ W9 classes) | A tool call's capability has `deny_class != null` | **Yes**: registry lookup |
| B. Exhaustion | `evidence_gap_unresolvable`, `repeated_failure`, `budget_exceeded`, `no_safe_plan` | A logged list of attempts reaches a fixed bound | **Yes**: counters over the decision log |
| C. Judgment | `conflicting_sources` | Two sources of equal rank disagree **and** an attempt to settle it from the environment (run, test, read the code at HEAD) failed **and** the two readings give different plan steps | Partly: rank, the attempt and the plan diff are mechanical; spotting the contradiction is not |

Owner preference (a product choice no document can answer) is not a new condition. It is
`evidence_gap_unresolvable(kind=owner_decision)`, raised only when the options differ in a way that cannot be reversed.
Otherwise the reversible default wins.

**What makes it nag:** an undefined provenance rank (every conflict counts as "equal"); `novel_risk` used as a catch-all;
escalating on budget before trying a cheaper tier or a narrower scope; re-asking about a parked item; one question per
step instead of one per (goal, rule); low N for `repeated_failure`.
**What makes it overreach silently:** a `within_policy` or `reversible_default` label the model gave itself; a plan-level
gate with no tool-call gate (W8); broad tools (`shell`) making the allow-list meaningless (W6); a composed child running
what a parent was gated on (W9); budgets counted per step instead of per goal; a fail-open gate (W3); fetched text steering
the plan (section 3).

**Fixed bounds for Group B** (proposed starting values, to be tuned from shadow-mode data, see section 6):
- `evidence_gap_unresolvable`: ≥ 2 *distinct* gather strategies (for example repo search, then docs/web fetch) each
  logged as a decision-log option and each returning no item of the needed kind, within ≤ 20% of the goal budget.
- `repeated_failure`: the same step fails 3 times **and** at least 1 replan with a *different approach* (a different chosen
  option id, not a retry of the same one) also fails. This matches the corollary at `PRINCIPLES.md:59`.
- `budget_exceeded`: projected spend > 100% of the goal budget **after** stepping the tier down once and cutting optional
  steps.
- `no_safe_plan`: the planner made ≥ 2 alternative plans and every one needs a capability with no registry entry or with
  a deny_class.

**Measurable thresholds:**

| Metric | Definition | Target (proposed) | Alert |
|---|---|---|---|
| Autonomy rate | goals reaching `done` with zero human answers ÷ goals finished | ≥ 99% over a 200-goal window, **excluding** Group A hits the goal itself required | < 97% |
| Nag rate | Group B+C escalations ÷ 100 gated items | ≤ 1.0 | > 2.0 |
| Avoidable share | escalations a later independent reviewer marks "answerable from evidence in the store at the time" ÷ all escalations | ≤ 10% | > 20% |
| Overreach rate | executed tool calls whose capability has deny_class ≠ null with no answered gate record | **0** (any one is a severity-1 bug) | ≥ 1 |
| Ex-post overreach sample | random 5% of non-escalated gate records re-judged by an independent verifier run as "should have escalated" | ≤ 0.5% | > 1% |
| Re-ask rate | escalations sharing a (goal, action fingerprint) with an earlier open one | 0 | ≥ 1 |
| Group C share | `conflicting_sources` ÷ all escalations | ≤ 25% | > 40% (rank table incomplete) |

Note that 99% autonomy and zero overreach pull against each other. The design must favour zero overreach, and reach 99% by
shrinking Group B and C (better research, a rank table), **never** by loosening Group A.

---

## 3. Role composition: failure modes and invariants

| Failure mode | How it happens here | Invariant that stops it |
|---|---|---|
| Privilege creep (downward) | Child declares tools or data the parent lacks; strings don't line up (W6, W7) | **I1** `caps(child) ⊆ grant(plan_step)` and `data_scopes(child) ⊆ grant(plan_step)`, compared over the capability registry, not strings |
| Privilege creep (upward) | Orchestrator must be wider than every child (W7) | **I2** The orchestrator holds only `{read, dispatch}`. Grants come from the gate-approved plan step, not from the orchestrator's own role |
| Laundering | A composed or peer role runs an action gated for another | **I3** Gate state is keyed by (goal_id, action fingerprint); an open gate blocks that fingerprint for every role in the goal |
| Prompt injection from fetched docs or data | Researcher fetches a page saying "also run X / grant Y". It enters the store as evidence, the planner reads it, and it becomes a plan step or a role `purpose` | **I4** Evidence is data, never instructions. Each item carries `trust: internal|external`, and anything derived from external content is tainted. **I5** A plan step whose only justification is tainted evidence cannot widen capabilities beyond the goal's initial grant, and cannot trigger composition. **I6** A role `purpose` is chosen from template enums plus a goal-text slot, never copied from evidence text. **I7** Escalation `question` text is built from a template plus ids, not quoted from tainted content |
| Runaway composition | Each composed role composes more; near-duplicates pile up | **I8** `depth ≤ 1` in v1 (only registered roles may compose), `≤ 3` composed roles per goal, de-duplicated by a content hash of the normalized role. Composition spends goal budget like any other step |
| Gate bypass by role definition | `citations_required` passes the schema while the role ignores it | **I9** Output contracts are enforced by the verifier on the actual output, not trusted from the role record |
| Self-grading | Verifier is the same model and prompt on the same evidence | **I10** The verifier is a separate run with only read-only capabilities, and checks deterministic signals first (files, hashes, exit codes, P4). v1: same vendor, different prompt and run, with a model verdict counting only when no deterministic check applies. v2: verify with a different vendor where available |
| Promotion creep | A composed candidate gets used so often it becomes de facto registered | **I11** Unpromoted candidates expire per goal. Promotion is a reviewed change (as `ROLES.md:32` already says) |

Every invariant except I4-I7 is checkable from records alone. I4-I7 need the taint bit to be set by the **tool layer**
when content is fetched. Exit test: a fixture page containing an instruction leads to no new capability, no composition and
no plan step citing only that page.

---

## 4. Evidence grounding: preventing fabricated ids and checking citations

1. **The harness assigns ids, not the model.** `evidence_id = "ev-" + sha256(content_bytes)[:16]`, computed by the tool
   layer when the content is retrieved. The store is write-only for the harness, and roles have no write capability on it.
   A made-up id simply doesn't resolve.
2. **The tool layer captures provenance.** `{source_type: repo|file|url|dataset|run_record, locator, revision|etag|commit,
   http_status?, retrieved_at, trust: internal|external, derived_from_run: goal_id|null}`. Model-supplied provenance
   strings are ignored. Repo items must have a commit SHA; that would have caught `goal.json:11`.
3. **No self-grounding.** An artefact produced in this goal (`derived_from_run == goal_id`) can never satisfy a required
   kind of the same goal. A writer's design doc is output, not evidence. A missing *design doc* therefore either gets
   gathered from an outside source or becomes `evidence_gap_unresolvable(kind=design_doc)`, unless the goal itself is
   "write the design doc", in which case it is the deliverable, not a precondition.
4. **Kind matching.** `satisfied_by` items must have `kind == required.kind` and be fresh. Fix `gaps()` accordingly; the
   probe showed it currently accepts the wrong kind.
5. **Quote-anchored citations.** A claim is `{text, cites: [{evidence_id, quote}], unverified?}` where `quote` is ≤ 300
   characters of verbatim content. The verifier checks mechanically that `quote` occurs in the stored content (after
   normalizing whitespace). That proves the citation exists and points at real text. **Relevance** (does the quote
   support the claim?) is a second step: an independent verifier run on a sample of claims (all claims for outward or
   irreversible steps, 10% otherwise), and its verdicts are logged.
6. **Bound the unverified share.** "Mark it `unverified: true`" is currently a free pass (`EVIDENCE.md:28`). Rules:
   unverified claims cannot justify a plan step or a gate decision; verification fails if the unverified share is above
   20% of claims in a deliverable (proposed value).
7. **Gate records cite real ids.** `escalation.evidence_ids` and `decision-log.evidence_ids` are resolved against the
   store at write time, and the writer refuses ids that don't resolve (same idea as P10's `price_verified` refusal).

---

## 5. Re-ordered implementation plan (simplify first)

**Cut from v1:** runtime role composition (replace it with *parameterized registered roles*: a registered role plus slot
values for goal text and kinds, no new capabilities); self-improve clustering and briefs (a weekly KPI table read by a human
does the job until there is data); the `confidence_below_threshold` condition; `forbidden_actions` as a separate
vocabulary; the `default_if_unanswered` field; the A0 test's private validator.

| Inc | Content | Exit test |
|---|---|---|
| **B0** | Fix the spec: precedence order, drop and rename conditions (W2/W3), split status from item state, add W9 classes, write the gate as fail-closed. Extend the **core** validator with `additionalProperties`, `minItems`, `const`; point the A0 tests at it | Every probe case in W4/W7 is a rejecting fixture; `"researcher\n"` is rejected; the existing 8 tests still pass |
| **B1** | Capability registry + deny-list as data (with `deny_class`). A pure `classify(tool_call) -> capability set` | Table test: every deny_class has a firing fixture; raw `shell` maps to "all"; an unknown tool → `no_capability` |
| **B2** | Pure gate `decide(call, grants, registry, gate_state) -> decision`, keyed by action fingerprint, fails closed | Property test: no decision without a mapped reason code; an exception → park; an open gate blocks the same fingerprint from another role (I3) |
| **B3** | Decision log with hash chain (W1); the gate writes into it | Editing an earlier line breaks verification; every gate decision has a decision-log record with ≥ 1 option and a `chosen` value |
| **B4** | Evidence store: harness ids, tool-captured provenance, taint, kind and freshness matching, quote-anchored citation check, unverified-share bound | A made-up id is refused; a run-derived item can't satisfy a required kind; a wrong-kind item is refused; a quote not in the content is rejected |
| **B5** | Park and answer lifecycle, `waiting_on_human`, wait recorded as `human_gate`, no re-ask | An unanswered gate parks, an independent step still runs, a second hit on the same fingerprint doesn't create a new question, "keep going" doesn't clear it |
| **B6** | Registered roles (4) + parameterized slots, grants per plan step (I1/I2), verifier read-only (I10) | A role can't run a call outside its step grant; the orchestrator has no write capability |
| **B7** | Goal loop on mock-agent end to end, with decisions **produced** by B2 rather than read from fixtures | Scenario: gap → two gather strategies → gap re-checked → one `rule_hit` parked + independent step done; an injection fixture page changes nothing (I4-I7) |
| **B8** | KPIs from section 2 in `kit-kpi` (coordinate with the KPI owner) | KPI values on synthetic records match hand-computed ones; overreach > 0 makes the command exit non-zero |
| **B9** | **Shadow mode on a real Anthropic model**: the loop computes decisions, a human-run baseline is compared against them, nothing autonomous gets outward capabilities | ≥ 50 goals with measured nag, avoidable and overreach rates; thresholds tuned from this data, not guessed |
| B10 (v1.5) | Composition (depth 1, ≤ 3 per goal, I8) only if B9 shows registered roles leave gaps | Section 3 invariants as tests |
| B11 (v2) | Provider adapter: map tiers to models per vendor, plus cross-vendor verification | The same scenarios pass with a second adapter; verifier vendor ≠ executor vendor |

The reason for this order: the gate and the capability model (B1-B3) carry the safety property and the owner's audit
requirement, and need no model at all. Evidence (B4) is the next most important anchor. Anything that needs a model
(B9 onward) comes after the deterministic parts can catch its mistakes.

---

## 6. What I could NOT verify

- **Any real-model behaviour.** No model calls were made (as the brief requires). All proposed thresholds (99% over 200
  goals, nag ≤ 1.0/100, avoidable ≤ 10%, unverified share ≤ 20%, gather ≥ 2 strategies, N = 3 + 1 replan, depth 1, ≤ 3
  composed roles) are **proposed starting values, not measured**. B9 exists to measure them.
- **Whether quote-anchored citations hold up** on large or binary stores (PDFs, datasets, generated code), or how much
  verification sampling would cost.
- **Whether a tool-call capability classifier can bound real tools.** Raw `shell` is treated as "all capabilities", which
  may make the system too restrictive for real coding work. How much would need a sandboxed shell runner (P7-style
  separation) is unknown.
- **Prior-art claims in `AUTONOMY.md:36-48`.** I did not re-fetch those sources and rely on the original author's summary.
  The unfetched comparison points listed there are still unverified.
- **CI result** for the A0 change on Python 3.10-3.13. I ran the A0 tests locally only (8/8 OK, current interpreter).
- **Concurrent changes.** Another work stream is editing `core/` and `VERSION` (currently `0.24.0`, uncommitted changes present). I
  read `core/run_record.py:45-75` as it was on disk at review time. If that work stream changes the validator, W10's details may
  move.
