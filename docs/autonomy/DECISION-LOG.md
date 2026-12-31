# Decision log (B3)

Owner requirement: every decision is logged with the options proposed, the option chosen, the reason, the evidence ids, the
rejected alternatives and the outcome, and every outcome can be traced back to the decisions behind it.

## Record (`schemas/autonomy/decision-log.schema.json`, checked by `core/decision_log.record_errors`)

| Field | Rule |
|-------|------|
| `decision_id` | `dec-<16 hex>`, derived by the writer from the chain position (never model-supplied) |
| `goal_id`, `step_id` | the goal (also the file name, `^[a-z0-9][a-z0-9-]{0,63}$`) and the plan step |
| `kind` | `plan | role | tier | default | gate | verify | answer | receipt` |
| `options` | >= 1 `{option_id, summary, reversible, est_cost (number|null), evidence_ids}`; option ids unique |
| `chosen` | one of the option ids. **Rejected alternatives** = `options` minus `chosen` |
| `reason` | non-blank, <= 500 chars |
| `evidence_ids` | ids the decision relies on (resolved against the evidence store from B4 on) |
| `decided_by` | `rule | model | human`; `model_tier` is set exactly when `decided_by == model`; `answer` is always `human`, `receipt` always `rule` |
| `gate_decision_id` | set exactly for `kind: gate`, `answer`, `receipt`: the `escalation_id` of the gate record it is about |
| `gate_record_sha256` | set exactly for `kind: gate`: sha256 of the escalation line, so the sidecar is authenticated by the chain |
| `created_at` | UTC `YYYY-MM-DDTHH:MM:SSZ` |
| `prev_sha256` | sha256 of the previous line's exact bytes; null on the first line |

**Outcome** is not a mutable field (the log is append-only): the outcome of a step is the `kind: verify` record of that step
(`chosen: pass|fail`). Trace = walk back from that record through earlier records of the same `step_id`.

## Storage

`<dir>/<goal_id>.jsonl`, one canonical JSON object per line (sorted keys, no spaces, ASCII), appended under an exclusive lock with
fsync. Gate records are appended together with their escalation record in `<dir>/<goal_id>.escalations.jsonl` under the same lock.
`core/decision_log.append(dir, goal_id, build, anchor)` derives ids inside the lock, first verifies the **whole** existing history
(chain, sidecars, checkpoint; any error -> refuse, the gate returns `gate_error`) and refuses (writes nothing) an invalid record.

**External checkpoint** (B0B-DECISIONS.md D6): `anchor` stores `{goal_id, sequence_count, head_hash, pending}` outside the log
directory (`FileAnchor(dir)`: `<dir>/<goal_id>.checkpoint.json`, atomic writes; `append` refuses an anchor in the log directory).
Interval: every append. Write-ahead: `prepare` stores the pending decision + escalation lines, then the log lines are written, then
`commit`. Recovery on the next append: nothing written -> roll back; decision line written -> write a missing escalation line and
commit (the recovered decision was never returned to its caller, which got `gate_error`; the log records decisions, not executions).
Since 0.25.40 recovery checks everything it relies on before it changes a file or the checkpoint, with or without a torn line. The
pending entry has exactly `sequence_count` (the checkpoint's plus one), `head_hash` (of its decision line), `decision_line` and
`escalation_line`, each of its type (a missing key is not an explicit null), with an escalation line exactly when the decision record
names one by digest. The complete lines of the log are the committed ones (roll back) or those plus the pending decision line (roll
forward), and the committed head matches the checkpoint's. The history recovery would leave passes `verify`'s line checks, evidence
ids and bindings included (`recover` takes the evidence store).

A torn (half-written) last line is removed only when also: exactly one of the two files ends without a newline; the bytes after its
last newline are a prefix of the pending line of that file (the decision line in the log, or the escalation line in the escalations
file once the decision line is complete); and, for a torn log line, the history as the finished append would leave it passes the same
checks. The removed bytes are first kept in `<file>.torn-<sha256 of those bytes>` in the log directory; then the append is rolled back
(torn log line) or rolled forward (torn escalation line).

Otherwise recovery raises and leaves the files and the checkpoint unchanged (no pending append with a torn line, bytes that are not a
prefix of the pending line, a complete line that differs from the pending one or an extra one, a damaged or missing checkpoint, a
broken chain, missing evidence, both files torn): `verify` errors, the gate returns `gate_error`, and it needs manual repair. `verify`,
`kit-kpi` and `kit-trace` never repair. A crash during the recovery leaves a state that the next run recovers.
Monotonic: `prepare` refuses unless the stored (count, head) is the expected one, `commit` moves by exactly one record.

## Verification (`core/decision_log.verify`)

Parse + schema + cross-field per line; goal id matches the file; `prev_sha256` chain intact (an edit, deletion or reordering of any
line but the last breaks it); unique decision ids; every escalation record has a gate decision linking to it and vice versa, so a
silently skipped gate decision is detected (it counts as **unlogged** in KPI.md); each escalation line hashes to its decision's
`gate_record_sha256`, passes the escalation schema, has the log's goal, a unique id, the decision's `created_at`, and an outcome equal
to the decision's `chosen`; the log's record count and head hash equal the checkpoint's. So a forged sidecar, a truncated tail, a
joint deletion of a decision and its escalation, a deleted history, a rollback to an older copy and a rewritten re-chained history
are all detected **given the checkpoint**. `verify` without an anchor always returns an `UNANCHORED` error.

Limits: the checkpoint is only as trustworthy as its store. On one uid (the gate runs in the agent's hook process) the store is
protected by the gate (a protected resource: writes are `permission_edit`, raw shell is `unbounded`), not by the OS; a separate-owner
helper behind the same `read/prepare/commit` interface is the stronger option (designed, UNVERIFIED, not built).

## The gate writes it

Since B5 the log also holds the persisted gate state: `answer` records (options exactly `approve`, `reject`) and `receipt` records
(option `done`), written by `gate.answer` and `gate.record_receipt_persisted`; neither has an escalation line (B5-DECISIONS.md).

`core/autonomy_gate.gate()` writes one escalation record (with the persisted action descriptor `action`) and one `kind: gate,
decided_by: rule` decision record per call, with options
`allow | deny | park` and `chosen` = the outcome. If the write fails the call is parked (`gate_error`): an unlogged decision never lets
an action run.

## `kit-trace decision <id>` (wired in 0.25.39)

Backend: `core/decision_log.query(dir, decision_id)`; the CLI only formats it and writes nothing.

```
kit-trace decision <decision_id> --dir DIR [--checkpoint-dir DIR] [--json]
```

- This form is meant when the first argument is `decision`, `--dir` is given and `--out` is not. Otherwise the older forms apply:
  to trace a log file named `decision`, give it as `./decision` or leave out `--dir`.
- `--checkpoint-dir` is where the external checkpoints are. Without it no chain can be verified, so the result is UNVERIFIED
  (exit 1). One that is given but is not a readable directory is bad input (exit 2). Evidence ids are printed, not resolved.
- Exit 0: found and the goal's chain verifies. Exit 1: found but `chain_errors` is non-empty (output still printed, marked
  UNVERIFIED). Exit 2: usage error (extra arguments included), id not found, a malformed or unreadable log, or an unreadable
  checkpoint directory.
- Output (JSON with `--json`):
  `{goal_id, decision, chain_errors: [...], step_trail: [records of the same step_id up to and including this one, log order],
  escalations: [escalation records the trail's gate decisions link to]}`
- Text form, one line per trail record: `created_at kind decided_by chosen <- [rejected option ids] reason (evidence ids)`;
  then the linked escalations as `escalation_id condition reason_code status item_state`.
- No free text beyond what the records hold; ids and codes only in error messages (P5).

Later queries (same backend, not built): `--goal G` (whole goal), `--outcome` (start from the goal's last `verify` record),
`--evidence ev-...` (every decision citing an id).
