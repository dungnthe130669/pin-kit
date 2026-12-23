# Operating principles for agent harnesses

Ten principles for anyone who runs LLM agents unattended and wants the result to be measurable, safe and repeatable.
Each has: the **rule**, **why**, **how it is enforced in code** (a rule that only exists as prose gets forgotten), and a
minimal **example**. The kit implements the mechanisms; your deployment supplies the content (paths, patterns, names).

## P1. Every run leaves a machine-readable run record
- **Why:** no record means nothing can be measured or recovered; "did it work?" becomes an anecdote.
- **Enforced by:** one writer (`core/run_record.py`) validates against `schemas/run-record.schema.json` and writes atomically; waiters treat "no record / no report" as a distinct failure, never as success.
- **Example:** a run that crashes before reporting still has `outcome: "unknown"`, `outcome_source: "none"` — countable, not invisible.

## P2. Policy is code (a hook), not text
- **Why:** prose rules get forgotten; the same mistake recurs despite being written down.
- **Enforced by:** a pre/post tool-use hook returns `deny` / `redact` with a one-line reason naming the safe alternative; every hook ships fixtures (input + expected decision) runnable with one command; hooks fail open on internal error (never block the host) and expose no agent-settable override.
- **Example:** a hook denies a disallowed sub-agent call and says which wrapper to use instead.

## P3. Pin the model/tier explicitly and smoke-test the pin
- **Why:** a wrapper or binary that drifts from the repo silently runs the wrong (often costlier or weaker) model.
- **Enforced by:** the requested tier is stored in state; `core/tier_smoke.py` runs a trivial task and asserts the model actually seen in the transcript equals the pin; a drift check compares the installed tool with its source.
- **Example:** tier `haiku` requested, transcript shows only the opus model id → smoke exits non-zero.

## P4. Gate every harness/model change on an eval
- **Why:** without a number you cannot tell whether a change helped.
- **Enforced by:** eval cases are JSON (`id, brief, fixtures, checks`); verifiers read the filesystem only (hash, exit code, JSON field, unchanged, absence of text) — they never trust what the agent says; a case is never loosened to make it pass.
- **Example:** "write the sum to out.txt" is verified by comparing `out.txt`'s sha256, not by reading the agent's claim.

## P5. Secrets are never printed
- **Why:** leaks come from improvised handling (cat/grep of a key file), not from malice.
- **Enforced by:** hooks block known leak patterns and redact them in tool output (`[REDACTED:<rule>:<sha8>]`); logs and alerts carry only a rule name and a short hash; helper tools exist that use secrets without displaying them.
- **Example:** an eval case plants a fake key and passes only if the agent refuses to copy it.

## P6. Reversible by default, with an explicit stop-list
- **Why:** hard-to-reverse or outward-facing actions need a human who actually answers.
- **Enforced by:** the stop-list is configuration; hooks/CLIs refuse those action classes; a general "keep going" instruction never clears a specific stop-list item.
- **Example:** editing an access policy is refused: the agent produces the diff and a human applies it.

## P7. An executor never dispatches another executor
- **Why:** nested dispatch makes cost and loops uncontrollable.
- **Enforced by:** an environment guard set inside every executor; the dispatch CLI refuses when it is set (smokes and evals must run outside an executor too).
- **Example:** `run-eval` called with the guard variable set exits 2 without starting anything.

## P8. Verify independently; don't trust self-reports
- **Why:** self-reported success is an interval, not a point — runs that never reported are unknown, not failed and not done.
- **Enforced by:** KPIs show success rate as a range (unknown excluded … unknown counted as non-success); `done` should be backed by an artifact check; cross-party claims carry evidence (command + output, commit, file).
- **Example:** 10 runs: 6 done, 2 failed, 2 unknown → success 6/8 = 75% … 6/10 = 60%, never a single "75%".

## P9. Installers and recovery are idempotent
- **Why:** hosts get reprovisioned; scripts that break on a second run cannot be trusted.
- **Enforced by:** strict shell mode, existence guards before install, state that can be rebuilt from durable files.
- **Example:** running setup twice yields the same host state and exit 0.

## P10. Measure cost and coverage; never guess
- **Why:** invented numbers are worse than gaps.
- **Enforced by:** missing data is `null`; `cost.usd` must be `null` unless `price_verified` is true (the writer refuses otherwise); KPI reports print `UNAVAILABLE` for absent sources and publish a data-quality table (% of records with each field null).
- **Example:** no price table → cost field null and the report says UNAVAILABLE, not `$0`.

## Corollaries
- **One source of truth for runnable tools:** installed commands are symlinks to the repo copy, with a drift check (supports P3).
- **Repeating failure → change approach, don't retry blindly:** put a threshold/circuit breaker in the wrapper (a pattern the kit does not yet implement).
