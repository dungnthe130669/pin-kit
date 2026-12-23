# Time awareness (wasted-wait detection)

Idle phases - a calendar gate ("wait 14 days"), a human approval, a dependency, a rate limit - used to be invisible: a run
looked as long as it looked and nobody saw how much of it was waiting. Since 0.24.0 the record carries the facts and the
tools turn them into numbers. Status: beta, like everything else here (docs/STABILITY.md).

## Record fields (schema v5, all optional, null = not known)

| field | meaning |
|---|---|
| `queued_at` | RFC 3339 time the run was requested. `kit-run` fills it from the run state's creation time. Never derived from `started_at`. |
| `started_at`, `ended_at` | unchanged |
| `wait_kind` | closed set `none`, `human_gate`, `calendar_gate`, `dependency`, `rate_limit`, `unknown` (`core.run_record.WAIT_KINDS`). `none` = known not to have waited, `unknown` = waited for a reason nobody recorded, `null` = not known at all. |
| `wait_seconds` | idle seconds inside `queued_at` -> `ended_at`. Needs a `wait_kind`; `0`/null when the kind is `none`; never longer than the lead time. |

`kit-run` does not measure waits itself: it writes `queued_at` and leaves `wait_kind`/`wait_seconds` null. Whoever knows a wait
(an importer, an orchestrator that held a gate) sets them; the validator refuses a contradictory combination. A v4 record
upgrades to v5 with three nulls (`core.upgrade`, `kit-validate-record --upgrade`).

The example importer (`deployments/example/importers/lane_state.py`, config key `wait_map`) does this from source records
carrying `queued_at` / `started_at` / `ended_at` and an optional neutral `wait_reason` hint:
seconds = `queued_at` -> `started_at` (clamped to lead time); a hint mapped (in the config, not in code) to a `WAIT_KINDS` value
gives that kind; a measured wait with no/unmapped hint is `unknown` + the seconds; `none` + 0 only when the measured idle is 0 or
a `none` hint is not contradicted; out-of-order or unparseable timestamps drop `queued_at` and the seconds (null, never negative);
a file-mtime start is never a wait boundary. A deployment-side adapter needs the same change: `docs/IMPORTER-WAIT-NOTES.md`.

## Metrics (`kit-kpi --records DIR`, `time` block + "Time" section)

- lead time = `ended_at - queued_at`; wait time = `wait_seconds`; active time = lead - wait.
- p50 / p95 of each, with `n` (records where the value is known). A record without `queued_at` is not in the lead stats;
  a record without `wait_kind` is not in the wait stats and is counted in `unknown_wait` - never as a zero wait.
- `by_wait_kind`: n, total, p50, p95 per kind.
- idle ratio = sum(wait) / sum(lead) over the records where both are known (`idle_ratio_n`); n/a when there are none.

`kit-kpi --records DIR --wait-report [--json]` lists the avoidable waits - `calendar_gate` and `human_gate` - longest first,
with the run name, kind and seconds, and their total. `dependency` and `rate_limit` are measured but not listed as avoidable.

## kit-gate-audit

`kit-gate-audit GATES.json [--json] [--strict]`. Input: a list (or `{"gates": [...]}`) of
`{"name", "kind", "min_wait_seconds", "replay_alternative": true|false}`; `kind` is one of the four gate kinds, keys are exact,
names are unique. A `calendar_gate` with `replay_alternative: true` is flagged **AVOIDABLE** with the suggestion to replace the
wait with a replay/backtest over historical records. Nothing else is flagged: a human gate or a rate limit has no provable
replacement in this file. Exit 0 always (advisory); `--strict` exits 1 when anything is avoidable; a malformed file or command
line exits 2. The audit says a wait *can* be replaced, not that the replay is as good evidence - that judgement stays with you.

## Simulation: calendar gate vs backtest

`kit-sim --scenario S.json` accepts a `gate` block: `{"kind", "wait_seconds", "replay"?: {"records", "seconds_per_record"}}`.
Without `replay` every run is queued, idles for `wait_seconds`, then runs (`wait_kind` = the kind). With `replay` the same gate is
replaced by a backtest over `records` historical records: the backtest time is active time added to the run and the wait is `none`.
Templates: `docs/templates/scenarios/calendar-gate-14d.json` and `backtest-replaces-14d-gate.json`
(500 records x 2 s). `tests/test_kitp24.py::SimCalendarGateVsBacktest` shows the lead-time delta: median lead > 14 days vs
about 17 minutes, idle ratio > 0.99 vs < 0.01. These are synthetic numbers that demonstrate the arithmetic, not a measurement
of any real process.
