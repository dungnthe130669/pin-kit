# Direction decisions: the system chooses what to do next, logs it, and asks only when it must

Status: **spec** (docs + `schemas/autonomy/direction.schema.json` + `tests/test_direction_schema.py`). Not wired into the gate, the
decision log or `kit-kpi`; the integration steps touch files under independent review and are BACKLOG.md rows (AUT-25..AUT-29).
Design choices with their rejected alternatives: DIRECTION-DECISIONS.md (F1-F10).

## Why

Design premise (an observation from operating agents, not a measurement published here): in long-running agent work most
wall-clock time is spent idle, waiting on a human, and only a small share of those waits are quick approve/deny questions.
The inference drawn from this (not itself a measurement): the human's burden is **giving direction**,
choosing what to do next, not approving actions. Faster approvals cannot reach the 99% target (KPI.md); the system has to propose
and choose directions itself, with a log, inside the closed escalation set of ESCALATION.md.

## Definition

A **direction decision** is the choice of which goal or step to pursue next when more than one is plausible: which sub-goal
first, which of several designs, which item of a roadmap, whether to stop a line of work. It is different from

- an **action authorization** (may this exact tool call run?): that is the gate, keyed by action fingerprint (ESCALATION.md);
- an ordinary plan/role/tier/default choice inside an already chosen direction: those stay `kind: plan|role|tier|default`.

Rule of thumb: if choosing differently would change **what** gets delivered (not how), it is a direction decision.

## Inputs: anchors are documents and data

| Input | What it is | How it enters the record |
|---|---|---|
| Standing intent | Charter, roadmap, decision records (ADRs), a goal's success criteria | `direction.anchor_ids`: evidence ids of the documents consulted; `charter_coverage`: `decides`, `constrains` or `silent` |
| Current state | Repo state, open items, run records, KPI tables, the decision log so far | `evidence_ids` of the items relied on |
| Evidence store | Everything gathered for the goal (EVIDENCE.md), including new research | `evidence_ids`, per-option `options[].evidence_ids` |

The anchors are evidence like any other: harness-assigned ids, tool-captured provenance (EVIDENCE.md, B4). A run-derived artefact of
the same goal can never serve as its own anchor (no self-grounding, ADVISOR-REVIEW.md section 4).

## Procedure

1. **Detect** a direction decision (definition above). Assign a stable `decision_key` (snake/kebab id, unique per decision in the
   goal); the same decision met again later reuses the key.
2. **Read the anchors.** Classify `charter_coverage`: `decides` (the documents name one option), `constrains` (they rule options
   out or rank criteria), `silent`.
3. **Propose >= 2 options**, each with `summary`, `reversible`, `est_cost`, `evidence_ids`, and an assessment `{est_risk:
   low|mid|high, advances_goal, irreversible_part}`. `irreversible_part` names what could not be undone (null exactly for
   reversible options). "Do nothing / wait" may be listed but is marked `advances_goal: false`, so it can never be the default.
4. **Research when unsettled.** If the anchors and evidence do not settle the choice, gather (EVIDENCE.md, bounded, >= 2 distinct
   strategies is the proposed bound) before deciding. Set `evidence_settles`.
5. **Resolve**, in this order (first match wins):

   | Situation | `resolution` | `decided_by` | Human? |
   |---|---|---|---|
   | The charter names one option | `charter_directed` | `rule` | no |
   | The evidence settles it | `self_directed_evidence` | `model` (or `rule`) | no |
   | At least one option is reversible **and** advances the goal (the reversible default) | `self_directed_reversible` | `model` (or `rule`) | no |
   | No option is both reversible and goal-advancing, and the evidence does not settle it | `escalated_owner_decision` | `rule` | **yes, one question** |
   | A human gave the direction (answer or unsolicited instruction) | `human_directed` | `human` | (was the human) |

   Mixed sets do not need a human: taking the reversible goal-advancing option leaves the irreversible one available later.
6. **Record** one decision-log record (`kind: direction`): all options, `chosen`, `reason`, the rejected alternatives (options
   minus `chosen`), evidence and anchors. For a record that proceeds, a **checkpoint**: `review_after_actions` (proposed default
   20) and a `rollback_criterion` written before acting (what observation would make this the wrong direction).
7. **Review at the checkpoint.** If the criterion is met, write a superseding direction record (`supersedes` = the old id,
   `supersede_reason: rollback_criterion_met`) choosing another option, and undo what the reversible choice did. New evidence that
   changes the answer is `new_evidence`. Rollbacks are reported (KPI.md), never hidden.

## Rules (reference checker in `tests/test_direction_schema.py`, moves into core with AUT-26)

| Id | Rule |
|---|---|
| R1 | `options` >= 2 real options (schema `minItems: 2`); `assessments` >= 2 |
| R2 | option ids unique; `chosen` is one of them (for an escalated record: the agent's recommendation, nothing runs on it) |
| R3 | `assessments` cover exactly the option ids, once each |
| R4 | `irreversible_part` is set exactly for options with `reversible: false` |
| R5 | `decided_by: human` exactly for `resolution: human_directed` |
| R6 | `model_tier` set exactly when `decided_by: model` (as in the decision log) |
| R7 | `gate_decision_id` and `gate_record_sha256` are null (as for every non-gate kind) |
| R8 | `escalation_id` set exactly for `escalated_owner_decision` |
| R9 | `checkpoint` set exactly for records that proceed (null only when escalated) |
| R10 | `supersedes` and `supersede_reason` set together; `human_answer` / `human_override` only on `human_directed` records |
| R11 | `self_directed_reversible`: the chosen option is reversible and advances the goal |
| R12 | `self_directed_evidence`: `evidence_settles` and >= 1 evidence id |
| R13 | `charter_directed`: `charter_coverage: decides`, >= 1 anchor, `decided_by: rule` |
| R14 | a charter that decides or constrains is cited in `anchor_ids`; a charter that decides settles the choice |
| R15 | `escalated_owner_decision`: written by `rule`, evidence does not settle, charter does not decide, **no reversible goal-advancing option exists** (the reversible-default rule), >= 1 evidence id |
| R16 | options the evidence does not settle and that offer no reversible default are never resolved self-directed |
| L1 | (log) `supersedes` points backwards to a record of the same (goal, `decision_key`) |
| L2 | (log) a `human_answer` supersedes an escalated record |
| L3 | (log) no second escalated record for a (goal, `decision_key`) while one is open: no re-ask |

What the rules cannot check: whether `reversible`, `advances_goal` and `evidence_settles` are honest. They are model-assessed,
logged per option, and audited by the ex-post sample (KPI.md); a mislabel found there is an overreach finding.

## The one case that reaches a human

Only `evidence_gap_unresolvable` with `reason_code: owner_decision` (ESCALATION.md, ADVISOR-REVIEW.md section 2): options that
differ irreversibly, with no reversible goal-advancing option, that the anchors and research cannot settle. No new escalation
condition exists for direction (F1). The question is:

- **one per (goal, decision)**: `decision_key` is the unit; a decision is never split into several questions, and a second
  question on an open key is a re-ask (L3; KPI.md counts both);
- **bundled with the full options**: every option with its summary, `est_cost`, `est_risk`, `irreversible_part` and the
  agent's recommendation, so the human answers by choosing an option id, not by approving one;
- built from the template + ids rule of ESCALATION.md (no evidence text reaches the question verbatim);
- linked: the escalation record (`condition: evidence_gap_unresolvable`, `reason_code: owner_decision`, `action: null`) carries
  `action_fingerprint = sha256("direction:" + goal_id + ":" + decision_key)` so the existing one-question-per-(goal,
  fingerprint) machinery (`gate_open`) prevents re-asking (proposed, AUT-27).

The answer is recorded as a `human_directed` record superseding the escalated one (`supersede_reason: human_answer`) with its own
checkpoint.

## The stop-list is never bypassed

A direction decision chooses **what** to pursue; it authorizes nothing. Every tool call that follows still passes the gate. Choosing
an irreversible option self-directed (only legal when the evidence or the charter settles it) still meets `rule_hit` at the tool
call, and that question is a stop-list question, counted as such (KPI.md). No direction record, charter text or "keep going"
instruction clears a stop-list item (ESCALATION.md, P6).

## Silence and away time

1. The escalated item is `parked`; its question is asked **once**.
2. Independent items and independent decisions continue; work that depends on the parked direction waits, never guessed.
3. No timer turns silence into the recommendation or into "no". There is no reminder loop; the open question appears in the
   regular status report, not as a new question.
4. If new evidence later settles the decision, the agent writes a superseding `self_directed_evidence` record
   (`supersede_reason: new_evidence`), the question is withdrawn (escalation `status: closed`), and the report says so once.
   That escalation then counts as avoidable in hindsight (KPI.md).
5. A parked direction that blocks the goal's last step makes the goal `waiting_on_human`. The wait is recorded as
   `wait_kind: human_gate` (TIME-AWARENESS.md) and attributed to the direction request (KPI.md, AUT-28).

## What a charter must contain

A charter is one or more documents in the evidence store, read by the agent at step 2. For the agent to settle most direction
decisions without a human it needs:

| Section | Content | Used for |
|---|---|---|
| Purpose and users | what the project is for, who it serves | `advances_goal` |
| Goals, ranked | current goals in priority order, each with a success criterion | ordering sub-goals; `charter_coverage: decides` |
| Non-goals | what is explicitly out of scope | removing options |
| Constraints | budget, deadlines, platforms, compatibility promises | `est_cost`, removing options |
| Decision criteria | how to trade off when goals conflict (e.g. compatibility over speed) | `constrains` |
| Owner-reserved decisions | the kinds of irreversible choices the owner keeps (pricing, public API breaks, licences) | an option of a reserved kind is never chosen self-directed, even when the evidence seems to settle it: the reversible default is taken if one exists, else `owner_decision` (not yet a field the rules check; AUT-26) |
| Revision | date / version of the charter | freshness (EVIDENCE.md `max_age_days`) |

**When the charter is silent:** research (step 4), then the reversible default with a logged record and a checkpoint; escalate only
under R15. A silent charter is never by itself a reason to ask. Repeated silences on the same theme are reported as a charter gap
(a candidate charter edit for the owner), not asked one by one. The agent never edits the charter itself: a charter edit is a
direction for every later decision, so it is proposed to the owner as a diff (the owner-reserved row above).

## Mapping to the decision log (proposed change, NOT applied)

`direction.schema.json` is standalone today because `schemas/autonomy/decision-log.schema.json` is under review. Its fields are the
14 decision-log fields, byte-identical (tested), except `kind` (`const: "direction"`) and `options` (`minItems: 2`), plus one
field `direction`. The proposed change to the reviewed files (AUT-25, AUT-26), tested in memory only:

1. `decision-log.schema.json`: `kind.enum` gains `"direction"`; a new property `direction` with the sub-schema of
   `direction.schema.json` but `type: ["object", "null"]`; **not** added to `required`, so existing logs keep verifying.
2. `core/decision_log.record_errors`: `direction` non-null exactly when `kind == "direction"`; for that kind, `options >= 2` and
   rules R2-R16; `verify` adds L1-L3 per goal.
3. `core/autonomy_codes`: unchanged (`owner_decision` already exists under `evidence_gap_unresolvable`).
4. Gate state (B5): the owner-decision escalation uses the direction fingerprint above, so `gate_open` dedupes it.
5. `kit-kpi` (B8): the metrics of KPI.md section "Direction".
6. Run records (TIME-AWARENESS.md): a link from a `human_gate` wait to the escalation ids that parked it (AUT-28).

## Example record

A self-directed reversible choice with a mixed option set (validated by the core validator and the rules in
`tests/test_direction_schema.py`, which asserts this block equals its example):

```json
{
  "decision_id": "dec-00000000000000a3",
  "goal_id": "g-001",
  "step_id": "step-3",
  "kind": "direction",
  "options": [
    {
      "option_id": "csv-first",
      "summary": "Ship the CSV export first, JSON later",
      "reversible": true,
      "est_cost": 2.0,
      "evidence_ids": [
        "ev-0000000000000a01",
        "ev-0000000000000b07"
      ]
    },
    {
      "option_id": "json-first",
      "summary": "Ship the JSON export first, CSV later",
      "reversible": true,
      "est_cost": 3.0,
      "evidence_ids": [
        "ev-0000000000000a01"
      ]
    },
    {
      "option_id": "drop-csv",
      "summary": "Remove the CSV export for good and announce it",
      "reversible": false,
      "est_cost": 1.0,
      "evidence_ids": [
        "ev-0000000000000b07"
      ]
    }
  ],
  "chosen": "csv-first",
  "reason": "Charter goal 2 asks for exports; usage data shows CSV requested 4x more often; reversible, cheapest goal-advancing option",
  "evidence_ids": [
    "ev-0000000000000c01",
    "ev-0000000000000a01",
    "ev-0000000000000b07"
  ],
  "decided_by": "model",
  "gate_decision_id": null,
  "gate_record_sha256": null,
  "model_tier": "mid",
  "created_at": "2026-01-01T00:10:00Z",
  "prev_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "direction": {
    "decision_key": "export-format-order",
    "question": "Which export format does the next release step implement first?",
    "anchor_ids": [
      "ev-0000000000000c01",
      "ev-0000000000000a01"
    ],
    "charter_coverage": "constrains",
    "assessments": [
      {
        "option_id": "csv-first",
        "est_risk": "low",
        "advances_goal": true,
        "irreversible_part": null
      },
      {
        "option_id": "json-first",
        "est_risk": "low",
        "advances_goal": true,
        "irreversible_part": null
      },
      {
        "option_id": "drop-csv",
        "est_risk": "high",
        "advances_goal": true,
        "irreversible_part": "users relying on CSV lose it; the announcement cannot be taken back"
      }
    ],
    "evidence_settles": false,
    "resolution": "self_directed_reversible",
    "escalation_id": null,
    "checkpoint": {
      "review_after_actions": 20,
      "rollback_criterion": "the CSV step fails verification twice or a charter edit ranks JSON first"
    },
    "supersedes": null,
    "supersede_reason": null
  }
}
```

## Numbers: status

- The "Why" premise is unquantified on purpose: no measurement is published or verifiable from this repository.
- `review_after_actions` 20, >= 2 research strategies, every KPI target: proposed values, to be set from B9 shadow data.

## NOT verified

- That real models label `reversible`, `advances_goal` and `evidence_settles` honestly enough for R15/R16 to mean anything (B9).
- That a charter of the shape above settles a large share of real direction decisions (B9, AUT-29).
- That `decision_key` assignment is stable across a model's turns (needed for L3 and the once-per-decision count).
