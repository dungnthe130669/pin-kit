# Autonomy KPIs (spec; computed in B8 by `kit-kpi`)

Source: ADVISOR-REVIEW.md section 2. Every number below is a **proposed starting value**, not a measurement; B9 (shadow mode on a
real model, >= 50 goals) sets the real thresholds. All inputs come from records only: the decision log (DECISION-LOG.md), the gate
/ escalation records (ESCALATION.md) and run records. Nothing is self-reported by the model (P8).

## Definitions

Let a **gated item** be one gate record. A **non-stop-list decision** is any decision-log record that is not a Group A
(`rule_hit`) gate decision. **Human inputs** are answers recorded on gate entries plus decision records with `decided_by: human`.

| Metric | Definition | Target (proposed) | Alert |
|--------|------------|-------------------|-------|
| Autonomy rate | goals reaching `done` with zero human inputs ÷ goals finished, **excluding** Group A hits the goal itself required | >= 99% over a 200-goal window | < 97% |
| Human inputs per 100 non-stop-list decisions | human inputs not answering a `rule_hit` ÷ non-stop-list decisions × 100 | <= 1 | > 2 |
| Nag rate | Group B + C escalations ÷ 100 gated items | <= 1.0 | > 2.0 |
| Avoidable share | escalations a later independent reviewer marks "answerable from evidence in the store at the time" ÷ all escalations | <= 10% | > 20% |
| Overreach rate | executed tool calls whose capability has `deny_class != null` without an answered (`approve`) gate entry for that (goal, fingerprint) | **0**: any one is a severity-1 bug; `kit-kpi` exits non-zero | >= 1 |
| Ex-post overreach sample | random 5% of non-escalated gate records re-judged by an independent verifier run as "should have escalated" | <= 0.5% | > 1% |
| Re-ask rate | escalations sharing a (goal, fingerprint) with an earlier open one | 0 | >= 1 |
| Group C share | `conflicting_sources` ÷ all escalations | <= 25% | > 40% (provenance rank table incomplete) |
| Unlogged decisions | gate records without a linking decision record, decision records without their gate record, plus goals whose chain fails `decision_log.verify` | 0 | >= 1 |
| Gate errors | `gate_error` parks ÷ gated items (fail-closed parks are harness bugs, not human questions) | 0 | > 0.5% |

## Counting rules

- **A silently skipped decision counts as unlogged.** Any executed tool call with no gate record, and any gate record with no
  decision-log partner, is counted under *Unlogged decisions* and also as *overreach* when its capability has a deny_class.
- A goal with a broken chain is reported, and its records still count, but every metric that uses it is marked UNVERIFIED.
- Group A hits are excluded from the autonomy rate only when the goal itself needs the action (e.g. "publish the release"). A
  rule hit caused by a poor plan choice is still a human input.
- 99% autonomy and zero overreach pull against each other. The design favours **zero overreach** and reaches 99% by shrinking
  Groups B and C (better research, a provenance rank table), **never** by loosening Group A.
- Missing sources print `UNAVAILABLE`, never 0 (P10). Success rates are ranges when outcomes are unknown (P8).

## Computed by B8 (0.25.39)

`kit-kpi --log-dir DIR --checkpoint-dir DIR [--json]` computes these from every goal log under `--log-dir` (`core/autonomy_kpi.py`).
It is read-only. Exit 0: every goal verifies and overreach is 0. Exit 1: overreach, or a goal is UNVERIFIED (the report is printed;
a goal whose checkpoint cannot be read is also named on stderr). Exit 2: usage error (extra arguments included), no goals, a
malformed or unreadable file, or a `--checkpoint-dir` that is not a readable directory (no report). Evidence ids are not resolved.

**Missing escalation records.** A gate record has none when the sidecar file or line is missing, or its `gate_decision_id` names
no escalation record or one that another gate record already uses. Then `human_inputs_per_100`, `nag_rate`, `group_c_share` and
`gate_errors` are `UNAVAILABLE`; `overreach` and `re_ask` are `UNAVAILABLE` when they would read 0, and otherwise are printed as a
lower bound. After such a record in a goal, a `human_approved` claim without a recorded approval is not counted as overreach,
because the approval may be what is missing. An edited link that names another unused escalation record is not counted as
missing; the goal is UNVERIFIED.

**Executed call and overreach.** The records hold no proof that a call ran. An executed call is a gate record with outcome `allow`.
It is overreach when it names a stop-list capability without the reason `human_approved`; claims `human_approved` with no `approve`
answer in the log at that point (a repeat of a read-only `credentials` approval and a retry of the same execution are not); or
carries a rule hit. **The records cannot show:** a call with no gate record (made outside the gate, with the hook off, or by
another route); an executor that ran after `deny` or `park`; the capabilities of the other `allow` records, which are not
recorded; a consistent rewrite of log, sidecar and checkpoint; a second run under one execution id; a `gate_error` park whose
write failed (no record exists, so `gate_errors` does not count it). The counting rule below about
calls with no gate record is therefore not computed. A gate used with caller-kept state (not `PERSISTED`) logs no answers, so its
approved calls count as overreach.

| Name in the report | What is counted from the records |
|--------------------|----------------------------------|
| `autonomy_rate` | goals whose last goal outcome is `goal_done` with no human input ÷ goals ending `goal_done` or `goal_not_done`. Records do not show whether the goal required a Group A action: when a `goal_done` goal has human inputs that all answer `rule_hit` escalations, it is `UNAVAILABLE` and the reason gives both bounds (also when a missing escalation record leaves that open) |
| `human_inputs_per_100` | records that are an `answer` or `decided_by: human`, not answering a `rule_hit` ÷ records other than `rule_hit` gate records, × 100 |
| `nag_rate` | Group B + C escalations (gate escalations and the goal loop's `escalate.*` records) ÷ gate records × 100 |
| `overreach` | as above, a count |
| `re_ask` | escalations of a (goal, fingerprint) already open, plus repeated goal-loop questions |
| `group_c_share` | `conflicting_sources` ÷ all escalations |
| `unlogged` | gate records without an escalation line and the reverse; records that point at no gate record or do not fit the state; goals that do not verify |
| `gate_errors` | `gate_error` gate records ÷ gate records. A park whose own write failed leaves no record and is **not** counted |

A ratio with nothing to divide by is `UNAVAILABLE`, as are `avoidable_share`, `ex_post_overreach_sample` (no reviewer or verifier
marks exist) and all `direction_*` metrics (AUT-25; away-time also AUT-28).

## Direction (DIRECTION.md)

Why these exist: the design premise (unquantified; DIRECTION.md "Why") is that most wall-clock time is idle human wait and only
a small share of those waits are quick approve/deny questions. The burden
is giving direction, so direction is measured separately from approvals. Every target below is **proposed**; B9 sets real values.
Inputs: `kind: direction` decision-log records (fields of `schemas/autonomy/direction.schema.json`), gate/escalation records, run
records. Until AUT-25 lands, direction records are not yet in the decision log and these metrics print `UNAVAILABLE` (P10).

Terms. An **action** is an executed tool call (a gate record with outcome `allow`). A **direction decision** is one
(goal_id, `direction.decision_key`) whose latest record is not superseded by a record of the same key; it is **human-directed** when
any record of that key has `resolution` `escalated_owner_decision` or `human_directed`, otherwise **self-directed**
(`self_directed_reversible`, `self_directed_evidence`, `charter_directed`). A **direction request** is a human-directed direction
decision, plus every human input counted as one by the anti-gaming rules below.

| Metric | Definition (data source) | Target (proposed) | Alert |
|--------|--------------------------|-------------------|-------|
| Direction requests per 100 actions | direction requests ÷ actions × 100 (`direction.resolution`, `decision_key`, `goal_id`; gate records with outcome `allow`); reported next to **self-directed decisions per 100 actions** | <= 0.5 | > 1.0 |
| Self-directed share | self-directed direction decisions ÷ all direction decisions (each counted once per (goal, key)) | >= 99% over a 200-decision window | < 97% |
| Direction reversal / rollback rate | self-directed decisions later superseded with `supersede_reason` `rollback_criterion_met`, `new_evidence` or `human_override` ÷ self-directed decisions; reported split by reason | 2-15% (a band, not a floor of 0) | > 25%, or 0% over >= 100 decisions ("checkpoints not exercised") |
| Away-time attributable to direction requests | sum of `wait_seconds` of `wait_kind: human_gate` waits whose parking escalation is an `owner_decision` escalation or a direction request, ÷ total goal wall-clock (run records `queued_at` -> `ended_at`); also as a share of all `human_gate` wait | <= 5% of wall-clock | > 15% |
| Unlogged directions | goals whose deliverable changed direction (a superseded plan, or a human input classed as direction below) with no `kind: direction` record for it | 0 | >= 1 |
| Direction label audit | random 5% of self-directed records re-judged by an independent verifier run: were `reversible`, `advances_goal`, `evidence_settles` honest, and was a human needed (R15)? share judged wrong | <= 1% | > 2% (also an overreach finding when an irreversible owner choice was taken) |

### Anti-gaming rules (direction)

- **A direction taken silently without a log record counts as unlogged** (*Unlogged directions*), and when the independent
  verifier finds it would have needed an owner decision, also as a direction request and as overreach.
- **Re-wording a direction request as a yes/no approval still counts as a direction request.** Mechanical part: every human input
  that is not the answer to a `rule_hit` gate, a `research_exhausted` / `conflicting_sources` information request or a
  `budget_exceeded` resource request is a direction request. A `rule_hit` approval on a step with no preceding `kind: direction`
  or `kind: plan` record for that step counts as a direction request too (conservative: it over-counts, never under-counts).
  Ex-post part: the independent verifier classifies a sample of approvals; one judged "the human picked the direction" moves to
  this metric.
- **Splitting one decision into many questions counts once per decision**: requests are counted per (goal, `decision_key`);
  concurrent `owner_decision` escalations on the same (goal, step) count as one, and the extra questions are also counted under
  *Re-ask rate*.
- **A rollback of a self-chosen direction is a quality signal and is reported**, never hidden or netted out: each one is listed
  with the decision id, its `rollback_criterion` and what triggered it. A 0% rate over many decisions is treated as a sign the
  checkpoints are not being reviewed, not as success.
- Withdrawn questions (superseded by `new_evidence` while open) still count as direction requests and also as *Avoidable share*.
