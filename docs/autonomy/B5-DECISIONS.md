# B5 decisions: park and answer lifecycle (persisted gate state)

Delivers IMPLEMENTATION-PLAN.md row B5 (BACKLOG AUT-09) and the cross-process single use of an approval (AUT-03; the one exception, a reusable read, is in D3). Code:
`core/autonomy_gate.py`, `core/decision_log.py`. Tests: `tests/test_b5_park_answer.py`, `tests/test_decision_log.py`.

## D1. The state is the decision log, not a second store

`gate(..., state=gate.PERSISTED)` replays the goal's verified decision log into the mapping `decide()` already reads, inside the
per-goal lock that every append takes. The record the gate appends IS the state change, so there is no second file to keep in step, and
the hash chain, escalation sidecar and external checkpoint (B0B-DECISIONS.md D5, D6) cover the state without new code.

| Log record | State of (goal, fingerprint) |
|---|---|
| `gate` record that escalates | `open` under its escalation id (a re-asked question supersedes the older id) |
| `answer` record | `answered`, `approve` or `reject` |
| `gate` record with `human_approved` and `execution_id == escalation_id` | `consumed` |
| `receipt` record | the consumed execution is closed |

The escalation record now carries `capabilities` when it opens a question or consumes an approval (B0F F3). A record written before
B5 has none: an open question of that kind stays open, and an approval given to it is void and asked again.

A caller that passes its own mapping as `state` behaves as before. One goal log should not be used both ways: a mapping is not rebuilt
from the log.

## D2. Parking

A call that needs a human returns `outcome: park` or `deny` as before, plus `wait_kind: "human_gate"`, and its escalation record has
`item_state: "waiting_on_human"`. A repeat of the same fingerprint returns `gate_open`, asks nothing, and is recorded with the same
`wait_kind` and `item_state` (`gate_open` records written before 0.25.34 say `parked`, and still verify). Other fingerprints are decided independently: nothing is blocked at goal level.

`open_questions(goal_id, log_dir=, anchor=, evidence=)` lists the unanswered escalation records.

## D3. Answering

`answer(goal_id, escalation_id, "approve" | "reject", log_dir=, anchor=, evidence=, agent=)` appends one `kind: answer`,
`decided_by: human` record. It is refused (ValueError, nothing written) unless the id is the question currently open for its
fingerprint and the answer is exactly one of the two strings. No free text is interpreted: "keep going", "yes", "Approve" or silence
answer nothing. There is no bulk or wildcard answer.

An `approve` allows one execution, with one exception (B0G-DECISIONS.md #1 a): for a `read` whose only stop-list capability is
`credentials` and whose inputs are all content-hashed, it also covers every later call with the same fingerprint in the goal, in
any process, each `human_approved` under a new execution id. The person answering such a read approves re-reads of identical
bytes within the goal; the question and the answer record say so. Changed bytes are a new question.

`record_receipt_persisted(goal_id, execution_id, receipt, ...)` closes a consumed approval (1 to 400 characters).

## D4. What protects the answer path, and what does not

Protects:
- `answer()` is a Python function. No tool class or alias calls it.
- The gate itself adds the log and checkpoint directories to the protected resources: a `Write`/`Edit` there needs `permission_edit`
  (asked, not run), and a raw shell command is `unbindable_action` (denied, never asked).
- `state_errors()` refuses persisted state (`gate_error`, or ValueError from `answer()`) when a state directory or file is replaceable
  by the agent identity in `ctx.agent`, or is reached through a symlink.

Does not protect:
- `answer()` does not authenticate its caller. Any process running as the gate's uid, or as root, can call it or write the files.
- An agent that can run code as the gate's uid (an executor that runs repository code, a shell outside the gate) can do the same.
- Nothing wires the gate into an agent runtime yet (B7), so there is no CLI or hook that a human uses to answer.

## D5. Fail closed, and what tampering is not detected

Detected, and never yields an approval (`gate_error` from `gate()`, ValueError or OSError from the other functions): an unreadable or
unwritable log or checkpoint; a line that is not valid JSON or fails its schema; a broken chain; an edited, forged or missing
escalation line; a non-empty log or escalations file that does not end with a newline; a count or head that differs from the checkpoint (truncation, rollback of the log alone, a line appended without the
anchor); an answer or receipt that does not fit the state at its position; state files the agent could replace.

An append cut off by a crash is finished or dropped by the next reader or writer (B0B-DECISIONS.md D6) when each of its lines is
complete or absent. Since 0.25.40 a torn (half-written) last line of the pending append is recovered too; other torn states, and any recovery that
would leave a history that does not verify, stay `gate_error` with nothing changed (DECISION-LOG.md, Storage).
A recovered record counts, so an approval consumed by a call that only got `gate_error` is spent: it is asked again only as a new
question (a reusable read, D3, is honoured again).

**NOT detected:**
- a writer with the gate's uid who rewrites log, escalation sidecar, checkpoint (and evidence) consistently, a forged answer included;
- rollback of log and checkpoint together to an older consistent pair, which can bring back an approval that was already consumed;
- removal of log and checkpoint together: the goal looks new. Questions are asked again; no approval results.

Only an anchor owned by a separate identity closes the first two (DECISION-LOG.md, "Limits").

`load_state()` and `open_questions()` take no agent identity and do not run `state_errors()`: they return information, never an
approval.

## D6. Cost

Every persisted call verifies and replays the whole goal log under the lock, so the cost per call grows with the log. The append
already verified the whole history; the replay reads it once more.

## Not in scope

Goal-level `waiting_on_human` when the last step is blocked, recording wait seconds (both B7), B6 roles, hook adapter, `kit-run`
wiring, the bounded shell.
