# Self-improvement (clustering + briefs CUT from v1: a weekly KPI table (KPI.md) read by a human replaces it until B9 data exists)

Loop: **signals -> clusters -> proposals (briefs) -> human review -> applied change**. The harness proposes; it does not
rewrite its own rules.

## Signals (all already or soon in run records)

Run failures and `outcome_reason`, escalations (condition + reason code + whether avoidable), wasted waits (`wait_kind`,
`wait_seconds`), evidence gaps that required research, composed roles that were run, verifier rejections (unverified claims).

## Clustering

Group by (role, failure reason / escalation condition / gap kind) over a window; a cluster needs >= K occurrences (default 3)
across >= 2 distinct goals before it produces a proposal. Singletons are logged, not proposed.

## Proposals

Each proposal is a brief file: observed cluster (counts + record ids as evidence), proposed change, expected effect on a named
metric, rollback. Classes:

| Class | Example | Application |
|-------|---------|-------------|
| role | promote a frequently composed role to registered; tighten `tools_allowed` | Reviewed change to the registry |
| template | add missing `inputs_required` that caused repeated gaps | Reviewed change |
| manifest | add a required kind that was always gathered | Reviewed change |
| threshold | confidence/budget tuning | Reviewed change, loosening needs explicit approval |
| **policy / deny-list** | any addition, removal, or loosening | **Never auto-applied.** Proposal only; a human edits the file |

A proposal that would reduce nags (e.g. remove an avoidable escalation) still goes through review when it touches policy.

## Guards

- The improver has read-only access to records and write access only to a proposals directory.
- Proposals cannot reference themselves as evidence (no feedback loop on its own output).
- Applied changes are versioned; the metric named in the proposal is checked after N runs and the change reverted if it worsened.
- Related prior art (fetched): Reflexion stores verbal reflections between trials; here reflections feed human-reviewed briefs instead.
