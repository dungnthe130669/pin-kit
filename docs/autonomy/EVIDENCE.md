# Evidence: documents and data are the anchor

## Grounding manifest

Per goal (and per role via `inputs_required`) the manifest lists required evidence **kinds** (e.g. `source_code`, `design_doc`,
`dataset`, `policy`, `prior_run_record`). Each required kind has `satisfied_by`: evidence ids that cover it. See
`examples/autonomy/goal.json`. Kinds are open strings in snake_case; the list of kinds known to a deployment lives in its config.

## Evidence item

`evidence_id` (stable), `kind`, `provenance` (where it came from, e.g. repo path + revision, dataset name + snapshot),
`retrieved_at` (UTC timestamp), optional `max_age_days` from the manifest. Content is referenced, not inlined.

## Checks (step 2, repeated after step 5)

1. **Presence**: each required kind has >= 1 item that is still in the store.
2. **Freshness**: `retrieved_at` within the kind's `max_age_days` (if set). Stale = gap, same handling as missing.
3. **Provenance**: item has a provenance; items without one count as `unverified` and cannot satisfy a required kind.
4. **Agreement**: items of equal provenance rank that contradict each other -> `conflicting_sources` (only if it changes the plan).

## On a gap

Missing or stale -> **gather**: compose/run a research role (bounded by budget and attempts). Gathered items enter the store with
provenance (B4: harness-assigned ids, tool-captured provenance; ADVISOR-REVIEW.md section 4). Still unsatisfied after **>= 2 distinct gather strategies** (each a
decision-log option that was chosen and run, none returning a new item of the kind) -> `evidence_gap_unresolvable` with
`research_exhausted` (`core/autonomy_codes.research_exhausted`; 2 is a proposed starting value). A retry of the same strategy is not
new research. A gap in an *optional* kind never escalates.

## Output claims

Each claim in an output is `{text, evidence_ids[], unverified?}`. Rule: a claim cites at least one id present in the evidence store,
or carries `unverified: true`. The verifier rejects anything else and reports the unverified fraction as a metric. The mock scenario
asserts this rule (`tests/test_autonomy_schemas.py`).

B4 (`core/evidence_store.py`, B4-DECISIONS.md) replaces `evidence_ids[]` with quote-anchored cites: `{text, cites: [{evidence_id, quote}],
unverified?}` (`schemas/autonomy/citation.schema.json`). Each quote (12-300 characters) must occur in the stored content after NFC +
whitespace normalization; unverified claims never justify a plan step or gate decision; a deliverable fails above 20% unverified
(proposed). Ids are `ev-` + the content sha256 prefix computed by the store; provenance is captured by `capture_*`, never written by a
model; external content taints everything derived from it. Wiring into the gate and decision log: B4-INTEGRATION.md (not applied yet).

## UNVERIFIED

Retrieval quality for large stores, ranking of provenance (which source outranks which), and how citations are checked for
*relevance* (not only existence) — existence is checkable now; relevance needs an independent verifier run.
