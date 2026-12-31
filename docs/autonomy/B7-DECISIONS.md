# B7 decisions: the goal loop (part 1) and the gate hook (part 2)

Delivers the loop part of IMPLEMENTATION-PLAN.md row B7 (BACKLOG AUT-11). The PreToolUse hook adapter of that row is part 2 below.
Code: `core/goal_loop.py`. Tests: `tests/test_b7_goal_loop.py` (scripted mock agent; no model, network or subprocess).

## D1. Inputs and outcome
`run_goal(plan, approved, agent, registry=, store=, log_dir=, anchor=, ctx=, now=)`. `plan` holds `goal_id`, `goal_text`, the
grounding `manifest`, one `research` step record (or none) used only for gathering, and the `steps`. `approved` maps `step_id` to
the `step_digest` taken from the approved plan; the loop never computes a digest from the record it is about to use. The agent has
`propose(request)` -> calls `{goal_id, tool, args}` and `perform(call)` -> nothing, `{kind}` (Read) or `{kind, status, headers,
body}` (WebFetch). Every field is type-checked before capture (`headers` maps strings to strings). A search (Grep) goes to
`search(call, files, partial)` instead (D5).

The result is `done`, `waiting_on_human` or `not_done`, per step and for the goal, plus the first condition by precedence. `done`
needs every step done, no required kind missing and no open question. A failure wins over waiting.

## D2. No state of its own
A restart is a new `run_goal`. Done steps, gather strategies already run, failed tries and whether the research question was
recorded are all read from the verified decision log; gathered evidence is what the loop's own verify records cite. A requirement's
`satisfied_by` is an explicit id list, so the loop adds those gathered ids to it when it checks for gaps.

A plan step is looked at only if its record matches its digest in `approved`; otherwise it is `refused`, whatever the log says about
that `step_id`. `done`, failed tries and per-call progress count only for that digest. Each call of a plan step whose result was
accepted is logged (`performed`, with the digest, the call's position and a hash of the call) and is skipped when a later run
proposes the same call at the same position. A crash between performing a call and logging it may repeat the call, and so may a
`perform` that acted and then raised or returned a wrong result. Gather calls are not tracked per call.

## D3. Recorded decisions
Each choice (which strategy, what a strategy or a step came to, escalating, the goal outcome) is a `plan` or `verify` record with
options, the chosen one, a reason and evidence ids, `decided_by: rule`. Every record cites the goal text's evidence item. An id that
does not resolve is refused by the log append. Parking and answering are the gate's own records (B5-DECISIONS.md).

## D4. Research
Per missing kind, in a fixed order: `search_workdir` (Read, Grep, Glob), then `fetch_url` (WebFetch); the gap is checked after
each. Exhaustion is `autonomy_codes.research_exhausted` over the attempts in the log and `store.kind_of`; a strategy that was
refused, parked or faulted did not run and does not count toward exhaustion. A refusal or a fault is a failed try
(`not_run.<kind>`); a park is not (`parked.<kind>`): the strategy is proposed again in each later run, so an approved call is
performed by a run after the answer, however many runs came before it. The question text is `escalation_question` in the record's `reason`
(it is longer than an option summary may be). In option ids, a kind too long for an id is written as `h-` and a hash of it.
The reported condition of a waiting goal includes that of every open question, also when a later strategy closed the gap.

## D5. Gate and capture
Every call goes through `autonomy_roles.gate_step` with `state=PERSISTED` and is performed only on `allow`. What is captured comes
from the gated call: the file a `Read` named (inside the workdir) or the URL a `WebFetch` named. An approved call gets its receipt.

For an allowed search the executor is handed `search_file_list(decision)` (B0G #1 b, B0H) and the decision's partial flag. The search
is not performed if the list cannot be built or the agent has no `search`; with an empty list there is nothing to search and the
agent is not called. The executor must search only the listed files: in-process code cannot be forced to obey that.

## D6. Bounds and fail closed
- MAX_STEPS = 16 plan steps and MAX_KINDS = 8 required kinds; a larger plan runs nothing.
- A proposal longer than the step's `budget.max_turns` (at most 200) is refused whole.
- One try per step, and per gather strategy, per run; MAX_ATTEMPTS_PER_STEP = 2 failed tries over all runs, counted from the log,
  then it is not tried again (`repeated_failure`). There is no unbounded loop.
- The store and the log are checked before each step and research kind. If either does not verify, or the state files could be
  replaced by the agent, nothing further runs or is written.
- A wrong-shaped or raising agent ends the step `not_done`. Any other error ends the goal `not_done`.

## D7. What this does NOT enforce
- The loop gates the calls it is given and performs them through `agent.perform`; an agent that acts by any other route is not
  seen. The hook of part 2 is a separate entry that the loop does not use.
- The mock agent is trusted in-process code. A real agent must not share the process, the log or the store.
- `gate()` still accepts a caller-built grant from in-process code.
- The evidence kind of a gathered item is the agent's claim; only freshness, kind match and self-grounding are checked, not
  relevance. Steps do not wait for a missing kind: independent work goes on and the goal does not end `done`.
- "Proceed without it" has no answer path. The gap closes when a caller lists a suitable evidence id in `satisfied_by`.
- Gathered evidence that has since gone stale is not gathered again: the goal stays `not_done` until a source is listed.
- A step that parks on a later call has already performed the earlier ones. They are skipped on resume only if proposed again
  unchanged at the same position (D2); a different proposal is performed.
- Nothing checks that `search` reads only the files it was handed.
- An approval consumed by a call whose `perform` then fails is spent; it has no receipt, and the call is asked again.
- Turns, tokens, cost and wait time are not counted. No `kit-run` wiring and no command line.

## Part 2: the PreToolUse gate hook (0.25.38)
Code: `adapters/claude_code_gate_hook.py`. Tests: `tests/test_b7_gate_hook.py` (the hook run as a subprocess under
`hook_failclosed.py` with synthetic events; no model, network or client session).

**Read this first.** The gate needs a uid other than the agent's (DEPLOYMENT.md D2). A hook started by the client runs under the
client's uid, and `kit-gated-run` starts the client under the operator's own. With a true `--agent-uid` the gate blocks every call
(`gate_error`; one test runs the real file this way). The adapter is usable only if something runs it under another uid than the
client. The kit provides no such switch and has tested none. A false `--agent-uid` gives no protection: the agent can then rewrite
the log, the approvals and the kit (BACKLOG AUT-44, AUT-01).

## D8. One hook for one approved step
The operator names on the command line `--goal-id`, `--step` (the step record), `--digest` (its approved `step_digest`),
`--log-dir`, `--checkpoint-dir`, `--evidence`, `--workdir`, `--agent-uid`, `--agent-gids` and any `--agent-config`. Nothing of
this comes from the hook input. `--step`, `--log-dir`, `--checkpoint-dir`, `--evidence` and `--agent-config` are refused when they
are the work directory or lie in it (symlinks resolved). The event's `cwd` must lie in the work directory. Each call goes through
`autonomy_roles.gate_step` with `PERSISTED` state; the tool name is passed unchanged.

Before the gate, under the lock of D11, the whole evidence store must verify (`Store.verify()`), else the call is blocked and no
approval is consumed: the gate itself checks the items its records cite, so a damaged item nothing cites would pass it. The gate
checks who may write the store (`autonomy_gate.store_errors`) before it allows anything. This is a full read of the store on every
call. An event that holds `NaN`, `Infinity` or `-Infinity` anywhere is refused as `bad_input`; they are not JSON. Other users of
`core/hook_contract.py` are unchanged.

## D9. Answers
Exit 0 with no output only for `allow` of the whole call. The hook never emits a permission decision, so the client's permission
rules still apply. Everything else is exit 2 with one line of codes: `blocked <outcome> <reason_code> [partial] [question <id>]`,
or `blocked refused <code>` before the gate (`bad_args`, `bad_input`, `path_in_workdir`, `cwd_outside_workdir`,
`step_unreadable`, `store_unverified`, `error`). A search the gate admits only partially is blocked, because a hook cannot narrow what the tool reads.

## D10. Parked calls
The first such call records one question; the same call again reports the same id. A human answers with `autonomy_gate.answer`
(AUT-85: there is no CLI). The same call is then allowed once, in this run or a later one, and the hook writes a receipt that says
the call was allowed, not that it ran. If the receipt cannot be written the call is blocked; the approval is then spent and the
call is asked again (the same if the hook is killed between the two). One exception to "once", which is the gate's rule (B0G #1 a):
for a read-only call whose only stop-list capability is `credentials` and whose inputs are all bound by content hash, the approval
is used again while the bytes are identical, and the hook allows each repeat and writes a new receipt. This includes two hook
processes started at the same moment: after the one answer both exit 0.

## D11. Hooks take turns
Each hook holds an exclusive `flock` on the evidence directory around the gate call and the receipt. Without it a second identical
call could arrive between the two, open a new question, and make the receipt fail: both blocked and the approval lost. The lock
serializes hook processes only, not other callers of the gate. A hook that waits too long is blocked by the wrapper's timeout.

## D12. What part 2 does NOT enforce
- A same-uid agent can rewrite the step file, the log with its checkpoint, the evidence store or the kit (D2 is a precondition the
  hook cannot create).
- Hooks can be switched off by settings, flags or mods, and a client not started through the launcher need not run this one.
- Not verified with a live client.
- A client that fails to execute an allowed call has still used up the approval.
- A crash of the interpreter or a hang becomes a block only under `hook_failclosed.py`; the hook has no timer of its own.
- `kit-gated-run` accepts the hook's command line: the value right after `--workdir` is exempt from its in-workdir check when it
  resolves to the launch workdir itself. It does not give the hook another uid, so with a true `--agent-uid` every call of such a
  run is still blocked.
- No `kit-run` wiring, no bounded shell, no composition (B10), no change to what the gate decides.
