# Architecture

## Layers
```
core/          vendor-neutral logic + schemas. stdlib only. No host names, paths, vendor/model names, secrets.
adapters/      glue to one concrete harness (e.g. transcript readers). Depends on core only.
deployments/   one directory per operator: config, data-source plugins, case fixtures, backfills. Depends on core + adapters.
bin/           thin CLIs over core (config/paths come in via flags or env).
schemas/       JSON Schemas — the public data contract.
```
**Dependency rule:** `deployments → adapters → core`, never the reverse. Core receives everything environment-specific
as arguments, a config file, or a plugin object; the adapter registry is injected through `core/adapter_port.py` (adapters register themselves on import; core has no `import adapters`, enforced by `tests/test_abi15.py`), and vendor/model names (tier maps, hook exit style, mock profile) are adapter data (`Adapter.tier_models` ...), never core. `make hygiene` greps `core/ adapters/ bin/ schemas/ docs/` for
deployment names, absolute home/ops paths and secret-like strings and fails the build on a hit.

## Plugins
External data (usage stores, call logs) enters core only through a plugin object (see `core/kpi.py`); a missing
capability raises and is rendered `UNAVAILABLE`.

## Schema versioning policy
- Every persisted document carries `schema_version` (integer).
- **Additive changes** (new optional field) keep the version; readers must ignore unknown fields.
- **Breaking changes** (rename/remove/retype, new required field) bump the version; a migration note goes in `CHANGELOG.md` and an **upgrader** to the new version ships in `core/upgrade.py` (pure `old doc -> (new doc, notes)`), reachable from a CLI (`kit-config upgrade`, `kit-validate-record --upgrade`), with a test on an OLD fixture (`tests/fixtures/legacy/`, `tests/fixtures/records/`). Old schema files are archived under `schemas/archive/`. **Honest status (0.15.0):** upgraders exist for run record v1->v2, trace v1->v2 and config v1->v2 (`core/upgrade.py`); readers of records (`kpi`, `calibrate`, `trace_summary`, `kit-cost`) upgrade in memory and refuse newer/unknown versions. The report validator still accepts only v2 (explicit "unsupported report schema_version" error) and run-state v1 / bench-result v1 have never changed, so they have no upgrader yet. Widening changes (e.g. enum -> open pattern for `tier`, new optional field) do not bump. The full list of public documents with versions and status: `docs/COMPATIBILITY.md`.
- Missing information is always `null` — never a guessed default.

## Compatibility promise (0.x)
- Within a minor version (0.2.x) CLI flags, exit codes and schema fields do not change incompatibly.
- Minor bumps (0.x → 0.y) may change CLIs but must say so in `CHANGELOG.md`; schemas follow the policy above regardless of the package version.
- Exit codes: `0` ok, `1` check failed / invalid input data, `2` usage error or refused (e.g. executor guard). `kit-run` adds `3`-`7` (policy denied, nested refused, dependency unmet, conflict/wrong state, wait timeout): `docs/LIFECYCLE.md`.
- 1.0 requires an explicit owner decision; what it would freeze is in `docs/STABILITY.md`.
