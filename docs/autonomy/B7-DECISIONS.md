# B7 decisions, part 1: the goal loop on a mock agent

Delivers the loop part of IMPLEMENTATION-PLAN.md row B7 (BACKLOG AUT-11). The PreToolUse hook adapter of that row is not built.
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
- Nothing runs the gate as a hook. The loop gates the calls it is given and performs them through `agent.perform`; an agent that
  acts by any other route is not seen.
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
