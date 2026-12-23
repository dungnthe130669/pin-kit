# Outcome reasons (`outcome_reason`, run record schema v4)

A run whose outcome cannot be determined is `unknown`; since 0.23.0 the record may say **why**. `outcome_reason` is optional (`null` = not
stated), only valid when `outcome` is `unknown`, and its values are a **closed set** (the schema enum is generated from
`core.run_record.OUTCOME_REASONS`; adding a code is a schema bump). The kit is vendor-neutral: the codes describe generic situations of any
run-tracking setup. They are a **reference set** (the table below is how one deployment classifies runs that have no machine-readable
outcome); a deployment that needs other codes keeps its own sidecar map and records only the closest generic code.

`kit-import --reasons FILE` takes a sidecar JSON `{run name: code}` and sets the reason on imported records whose outcome is `unknown`
(codes outside the set are refused with exit 2 and nothing is written; a reason for a non-`unknown` record is ignored and counted).
`kit-kpi --records` prints the unknown outcomes grouped by reason (`unspecified` = no reason stated); JSON key `unknown_reasons`.

Rule order = table order (first match wins). A run with a machine-readable outcome (a valid report whose status is a final outcome, or a
final marker line in a prose report) has an outcome and no reason.

| code | meaning | detected by (reference) | likely cause | check first |
|---|---|---|---|---|
| `record-missing` | a report exists but no run record does | report present, record absent | the record writer was skipped, or the run predates records | the writer/end-hook log |
| `orphan-no-state` | there is no state for the run at all | state file absent | the run was started by hand, outside the tracker | how the run was started |
| `still-running` | the run has not ended | `ended_at` null and the recorded pid is alive | expected: in flight | re-run the report later; not a defect |
| `killed-or-crashed` | the run did not end normally | `ended_at` null and the pid is dead | a crash, or a snapshot race (the state ended after the record was read) | compare the live state's `ended_at` before blaming the run |
| `timeout` | the run was cut off | exit code 124/137/143 | killed by a watchdog or time limit | the run's log tail, the watchdog |
| `report-unparseable` | the JSON report is not a JSON object | report file present, not an object | the task asked for a format the agent did not produce | the brief's report instruction |
| `report-schema-invalid` | the JSON report's status is not a final outcome | `status` outside done/partial/failed/blocked | the brief's allowed status values | the brief |
| `report-empty` | the prose report has no content | report file with no non-blank line | the agent died before writing | exit code, trace size |
| `md-marker-missing` | the prose report ends without a final marker | last non-blank line has no DONE/BLOCKED/FAILED | the agent ignored the marker rule | last line shape, the brief's marker rule |
| `no-report-file` | the run ended and wrote no report | no report file of either kind | usually the brief never asked for one; else the agent ignored it | the brief for "report" |
