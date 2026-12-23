# Importer wait derivation - notes for a deployment-side adapter

The kit's example importer now fills `wait_kind` / `wait_seconds` (see `docs/TIME-AWARENESS.md`). A deployment-side importer
that has its own source format needs the same small change; this is the generic diff, not applied by the kit.

1. Read three source timestamps per run if the source has them: queued, started, ended (RFC3339). Do not use a file mtime as a
   wait boundary.
2. Keep `queued_at` only when it parses and `queued_at <= started_at` and `queued_at <= ended_at`; otherwise leave it null.
3. `wait_seconds = started_at - queued_at`, clamped to `ended_at - queued_at`, integer seconds.
4. Kind: look the source's gate hint (if any) up in a mapping kept in the adapter's config (hint -> one of
   `none|human_gate|calendar_gate|dependency|rate_limit|unknown`). Mapped -> that kind. Measured wait with no/unmapped hint ->
   `unknown`. Measured 0 -> `none` + 0. A `none` hint contradicted by a measured wait -> `unknown`. Nothing measurable and no
   hint -> both null.
5. Reference implementation: `_wait()` in `deployments/example/importers/lane_state.py`; cases in `tests/test_import_wait.py`.
   Until a deployment adapter does this, its records keep `wait_kind` null and count as `unknown_wait` in `kit-kpi`.
