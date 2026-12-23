# Direction decisions: options, choice and reason for the design of DIRECTION.md

Status: written before DIRECTION.md, `schemas/autonomy/direction.schema.json` and the KPI.md additions, as the record of why
they look the way they do. Nothing here is implemented in the gate, the decision log or `kit-kpi`; the reviewed files are not
edited (they are under an independent review pass). Integration steps are BACKLOG.md rows.

## Why this exists (design premise, unquantified)

The premise (an observation from operating agents, not a measurement published or verifiable here): most wall-clock time of
long-running agent work is idle time waiting on a human; waiting on executor compute and the coordinating agent itself are small
in comparison; and only a small share of the human waits are quick approve/deny questions.

Reading (an inference, not a measurement): the human's burden is **giving direction** (choosing what to do next), not clicking
approvals. A 99% autonomy target is therefore not reachable by making approvals faster; the system has to propose and choose
directions itself, log each choice, and ask only in the cases ESCALATION.md already allows.

## F1. Is direction a new escalation condition?

Options: (a) a new condition `direction_needed`; (b) no new condition: a direction that cannot be settled and differs irreversibly
is `evidence_gap_unresolvable` with `owner_decision` (ADVISOR-REVIEW.md section 2, ESCALATION.md); everything else is a logged
self-directed choice.

**Chosen: (b).** The closed set stays closed and the precedence order is untouched. A new condition would invite exactly the
"judgment" escalations W2 removed. Rejected (a): it would turn "I am not sure what to do next" into a legal reason to ask.

## F2. When may the agent choose by itself?

Options: (a) only when every option is reversible; (b) whenever at least one option is reversible **and** advances the goal (the
reversible default), or the evidence settles the choice; escalate only when no option is both reversible and goal-advancing and
the evidence does not settle it; (c) always choose, never ask.

**Chosen: (b).** (a) asks too often: a mixed set (one reversible, one irreversible option) does not need a human, because taking
the reversible option keeps the irreversible one available later. (c) breaks the owner rule that an irreversible product choice
nobody documented belongs to the owner. The "advances the goal" flag exists so that "do nothing" or "wait" can never be the
reversible default that hides every real decision (it would make escalation impossible and stall the goal silently).
Limit, stated: `reversible` and `advances_goal` are assessed by the model; they are logged per option and audited by the ex-post
sample in KPI.md, not trusted.

## F3. Where does the record live?

Options: (a) a separate direction log next to the decision log; (b) a decision-log record with a new `kind: direction` and one
extra nullable field `direction` that carries the direction-only data; (c) reuse `kind: plan` and encode the extras in `reason`.

**Chosen: (b).** One hash chain per goal, one trace walk (`kit-trace decision`), one unlogged-decision count. (a) would need a
second chain, a second checkpoint and cross-log linking. (c) puts structured data in free text. Because the reviewed schema must not
be edited now, `direction.schema.json` is a **standalone** schema whose 14 decision-log fields are byte-identical copies of the
reviewed ones except `kind` (`const: "direction"`) and `options` (`minItems: 2`), plus `direction`. The proposed change to the
reviewed schema is written in DIRECTION.md section "Mapping to the decision log" and tested in memory only.

## F4. Per-option risk: in the option object or beside it?

Options: (a) add `est_risk` / `advances_goal` to each option object; (b) keep option objects identical to the decision log and put
per-option extras in `direction.assessments`, one entry per option id.

**Chosen: (b).** Option objects in the decision log are `additionalProperties: false`; (a) would change the reviewed schema for
every kind. (b) costs one cross-field rule (assessments cover exactly the option ids).

## F5. Where do the cross-field rules live until integration?

Options: (a) a new `core/direction_check.py`; (b) a reference checker inside `tests/test_direction_schema.py`, moved into core by a
later brief together with the decision-log integration.

**Chosen: (b), deliberately interim.** The brief allows one new schema file plus tests, and the natural home of the rules is
`core/decision_log.record_errors` (under review now). A test-private rule checker is what W10 warned about, so a BACKLOG row tracks
moving it; the JSON-Schema part is validated by the core validator (`core/schema_check.py`, read-only), not by a private copy.

## F6. What does an escalated direction record hold as `chosen`?

Options: (a) a synthetic `park` option; (b) the agent's recommended option, with `resolution: escalated_owner_decision` meaning
nothing runs on it; the human's answer is a second record (`decided_by: human`) that supersedes it.

**Chosen: (b).** A synthetic option would pollute the options the human must see and break "options >= 2 real options". The
recommendation is useful to the human and the log stays append-only.

## F7. How is "one question per decision" made checkable?

Options: (a) per (goal, step); (b) per (goal_id, `decision_key`), a stable key the agent assigns to the decision, checked at log
level: at most one open escalated record per key; (c) per escalation fingerprint only.

**Chosen: (b).** One step can hold two independent decisions, and one decision can span steps. The action fingerprint used by the
gate (ESCALATION.md) identifies an action, not a choice between goals. Splitting one decision under several keys is not mechanically
detectable; the KPI counts concurrent owner-decision escalations on the same (goal, step) as one and the ex-post sample catches the
rest.

## F8. Silence

Options: (a) a timeout that turns silence into the recommended option; (b) park the item, continue independent items, never re-ask,
record the wait as `human_gate`; withdraw the question only if new evidence later settles it (a superseding self-directed record).

**Chosen: (b).** ESCALATION.md already says no answer is never yes. (a) would make every irreversible owner choice a timer.

## F9. Charter silent

Options: (a) escalate whenever the charter does not cover a choice; (b) research first (bounded, as EVIDENCE.md), then the
reversible default with a log record; escalate only under F2's rule.

**Chosen: (b).** A charter can never list every choice; asking whenever it is silent recreates the measured burden.

## F10. KPI denominators

Options: (a) per 100 direction decisions only; (b) per 100 executed actions (the brief's unit) **and** self-directed share per
direction decision.

**Chosen: (b).** Per-action rates are comparable across goals of different size; the share answers the 99% question directly.
All targets are proposed values until B9 measures them.
