# Compatibility: the freeze list (what 1.0 would promise) — as of 0.18.0

This is the **complete list of public interfaces** the 1.0 decision would freeze, each with its current version and honest status.
Anything not listed here (and anything marked EXPERIMENTAL / UNVERIFIED) is not promised. Rules of the promise are in
`docs/STABILITY.md` ("The 1.0 promise"); the schema-version policy is in `docs/ARCHITECTURE.md`. **Nothing here is frozen yet**: 1.0 is an
owner decision and `S-abi-review` (an independent re-review of the ABI) is still NOT MET (`make rc-report`).

Status legend: **READY** would freeze as is · **CANDIDATE** shape settled, needs mileage · **EXPERIMENTAL** expect change ·
**UNVERIFIED** part of it has never run against a real tool (stated per row).

## 0. 1.0 scope guarantees (what the promise covers, and what it does NOT)
**1.0 scope: the guarantees apply ONLY to the `claude-code` adapter and the neutral core** (run lifecycle, layered config/policy, run record / trace /
state schemas, audit chain, secret scan, eval gate, reference hooks, CLI contracts) as exercised against that adapter. Everything marked
**UNVERIFIED**, **mock-only** or **EXPERIMENTAL** anywhere in this document or in `docs/STABILITY.md` (the `codex`, `gemini-cli`, `aider`, `opencode` and
`generic-jsonl` adapters, `tool_assigned` session discovery, resume shapes of non-claude adapters, native hook integration of any host, provider
prices, `deployments/example/`) is **EXCLUDED from the 1.0 guarantees**: it stays in the ABI as a CANDIDATE/EXPERIMENTAL contract and may change in a
minor release. A passing conformance run against a mock profile is evidence of contract shape only, never of real-tool behaviour.

## 1. Persisted documents (JSON; readers ignore unknown fields; missing = null)
| document | file | version | status | older versions |
|---|---|---|---|---|
| run record | `schemas/run-record.schema.json` | **5** | CANDIDATE (0.24.0 added optional `queued_at`, `wait_kind`, `wait_seconds` - version 4 -> 5 with a null-default upgrader, docs/TIME-AWARENESS.md; 0.23.0 added optional `outcome_reason` + `unattributed_tokens`, version 3 -> 4 with a null-default upgrader; needs re-review) | v1-v4 -> v5 via `core.upgrade.upgrade_record` / `kit-validate-record --upgrade`; v1 schema in `schemas/archive/`. v2 added `usage_known`; v3 adds required `usage_complete` (`usage_known` = SOME usage seen, `usage_complete` = every turn reported usage; a v2 record upgrades to `usage_complete:false` because v2 could not tell partial from full). The ordinary validator accepts v5 only (v5, 0.24.0: the three time fields, all null for an upgraded record; v4, 0.23.0: optional `outcome_reason` from a closed code set, see docs/OUTCOME-REASONS.md, only valid when `outcome` is `unknown`; optional `unattributed_tokens`; a v3 record upgrades to both null): older records go through the upgrader (readers `kpi`, `kit-cost`, `calibrate`, `trace_summary` upgrade in memory) |
| neutral trace | `schemas/trace.schema.json` | **3** | CANDIDATE | v1/v2 -> v3 via `core.upgrade.upgrade_trace` (`kit-cost`, `trace_summary`, `calibrate` upgrade in memory); archived `schemas/archive/trace.v1.schema.json`. v2: `summary.usage_known`, nullable `summary.tokens` / turn `usage`. v3: `summary.usage_complete` (>=1 turn and every turn has usage) + `summary.turns_with_usage` |
| run state | `schemas/run-state.schema.json` | **1** | CANDIDATE (claude-code values seen live) | never changed incompatibly; 0.17.0 added optional `generation` (run incarnation id; absent = legacy, additive so no version bump; the run record carries the same optional field); 0.15.0 widened `tier` and added optional `usage_known`; 0.16.0 added optional `usage_complete` and replaced the Python-only `\A..\Z` anchors with portable `^..$` (same accepted language) |
| report | `schemas/report.schema.json` | **2** | READY | only v2 is readable (explicit refusal otherwise); no upgrader. Name pattern is ECMA-262 portable since 0.16.0 |
| layered config (one layer file) | `schemas/config.schema.json` | **2** | CANDIDATE | `schema_version` is REQUIRED and `enum [2]` in the schema (0.16.0; `{}` no longer validates). v1 (pre-0.15) -> v2 via `kit-config upgrade`; missing/legacy/unknown/bool versions are refused by the runtime. The JSON Schema is documentation of the shape: the authoritative checks (tier map, policy types, merge rules) are `core.config.validate/resolve`, which are stricter |
| resolved config (what `kit-config resolve` writes; read by `kit-run --config`/`KIT_CONFIG`, `kit-audit compact --config`, `kit-config check --config`) | `schemas/resolved-config.schema.json` | **2** | CANDIDATE | a separate contract from a layer (0.16.0): top-level `schema_version` (integer, = 2) is mandatory in both the `resolve` document (`{schema_version, config, violations, warnings}`) and a bare resolved config; missing/legacy/future/bool/non-integer are refused with `schema_version ...` naming the fix. `kit-eval`, `kit-gate` and `kit-hook-deny-tools` read their own config shapes and do NOT enforce this (not part of the freeze) |
| bench result | `schemas/bench-result.schema.json` | 1 | EXPERIMENTAL | none |
| eval gate result file | `core/gate.py` (`RESULT_VERSION`) | 1 | CANDIDATE (unsigned) | none |
| audit log lines + HEAD + checkpoint | `core/audit.py` | chain v1 | CANDIDATE | none. `compact` verifies the WHOLE chain under its lock and refuses (no checkpoint, no deletion) if it does not verify (0.16.0). Unchanged limit: whoever can write the audit directory can rebuild a consistent chain and HEAD |
| hook event / decision | `core/hook_contract.py` | contract **1** | CANDIDATE, **UNVERIFIED live** | none; 0.17.0: the reference hooks bound event size (1 MiB) and nesting depth (32), reject invalid UTF-8, and turn ANY internal error into a decision per `--fail-mode`/`KIT_HOOK_FAIL_MODE` (default `closed` = deny, exit 2 under `exit2-blocks`); never exit 1; exit style `claude-code` renamed `exit2-blocks` in 0.15.0, old spelling kept as a deprecated alias |
| `kit-run` state-dir layout | `docs/LIFECYCLE.md` "Files layout" | n/a | CANDIDATE | n/a |
| provider catalog (shape) | `providers/catalog.json` | n/a | CANDIDATE (shape) / EXPERIMENTAL (prices) | n/a |

## 2. Neutral vocabularies
| vocabulary | values | status |
|---|---|---|
| sandbox levels | `read-only`, `workspace-write`, `full-access` | READY |
| adapter outcomes | `ok blocked crash timeout usage-error turn-limit error` | READY |
| run-record outcomes | `done partial failed blocked aborted unknown policy_violation` | READY |
| lifecycle states | `queued running succeeded partial failed blocked timeout crashed cancelled denied skipped lost policy_violation` | CANDIDATE |
| capability keys / values | 8 keys x `yes partial no unverified` | READY |
| session id styles | `uuid free tool_assigned` | CANDIDATE |
| API styles | `anthropic-messages openai-chat openai-responses gemini mixed` | CANDIDATE |
| hook exit styles | `neutral`, `exit2-blocks` | CANDIDATE |
| tier ids | **open identifiers** `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, validated against the resolved config's tier map (keys of `models` / `adapter_models`); no built-in names | READY (0.15.0) |
| policy keys + merge rule | `allowed_providers allowed_models max_cost_per_run require_sandbox secrets_policy require_report allow_nested_runs eval_gate` + protected sections `secrets retention audit policy`; monotonic, deny wins | READY |
| violation codes added to state | `session-not-found`, `session-ambiguous`, `session-claimed`, `usage-unknown`, `usage-partial` (non-terminal, recorded only) | CANDIDATE |

## 3. CLI contracts (flags + exit codes; 0 ok, 1 check failed / invalid data, 2 usage or refused)
| tool | notes | status |
|---|---|---|
| `kit-run` | `start send status list wait cancel recover gc`; exit 3 denied, 4 nested refused, 5 dependency unmet, 6 conflict/wrong state, 7 wait timeout, 8 unsettled (docs/LIFECYCLE.md). `cancel` is round-stable (0.16.0): it returns only with a terminal run; a concurrently queued newer round is cancelled too, else exit 8. `recover` leaves a state-less run directory alone while its brief is younger than the start grace (15 s) or `start` still holds the run lock | CANDIDATE; **only the claude-code path is validated live**, every other adapter is mock-only |
| `kit-config` | `resolve check validate upgrade` | READY |
| `kit-validate-record` | validate; `--upgrade FILE [--out F]` | READY |
| `kit-validate-report` | validate | READY |
| `kit-trace` | `--adapter`, `--mapping`, `--summary-only`; `decision ID --dir` (read-only; exit 1 = chain not verified) | CANDIDATE |
| `kit-cost` | exit 3 = unpriced, **usage unknown, or usage partial** (`usage_complete:false`: refused unless `--allow-partial`, which prints a lower bound flagged `partial`/`lower_bound`) | CANDIDATE (shape) |
| `kit-audit`, `kit-gate`, `kit-init`, `kit-conformance` | audit verify/tail/head/rotate/compact; gate check/record/show; init scaffolds version-2 layers from an adapter's tier map | CANDIDATE |
| `kit-hook-test`, `kit-hook-secret-scan`, `kit-hook-deny-tools` | hook contract v1 | CANDIDATE, UNVERIFIED live |
| `kit-eval`, `kit-kpi`, `kit-calibrate`, `kit-sim`, `kit-import`, `kit-bench`, `kit-tier-smoke`, `kit-trace-summary`, `mock-agent` | output shapes and flags may change in a minor release | EXPERIMENTAL |

## 4. Python ABI
| interface | status |
|---|---|
| `adapters.base.Adapter` members (docs/ADAPTERS.md): identity, `capabilities`, `build_argv`, `build_resume_argv`, session ABI (`session_id_style`, `new_session_id`, `default_log_dir`, `discover_sessions`, `discover_session_id`, `make_discovery_fixture`), `find_log`, `parse_log`, `trace`, `usage` (None = unknown), `outcome`, `model_mismatch`, `models_in`, vendor data (`tier_models`, `hook_exit_style`, `mock_profile`) | CANDIDATE. Independent re-review NOT done. tool_assigned discovery and resume shapes of non-claude adapters UNVERIFIED |
| adapter registry port `core.adapter_port` (`install`, `get`) | CANDIDATE |
| `Adapter.usage_complete(trace)` (0.16.0): True only if every turn reported usage | CANDIDATE |
| session ownership (0.16.0): `core.run_lifecycle.claim_session` takes an atomic O_EXCL claim `<state>/claims/<adapter>/<sha256(session id)>` owned by the first run GENERATION (`name@generation`, 0.17.0: a reused run name never inherits a claim); a second run that discovers the same id gets violation `session-claimed` and no session. Claims are never released | CANDIDATE (mock-only) |
| `kpi` source-plugin object (`session_models`, `tokens_by_lane`, `cost_rows`, optional `tier_of_model`) | EXPERIMENTAL |
| upgraders `core.upgrade.upgrade_record|trace|config` -> `(doc, notes)` | CANDIDATE |

## 4b. What is validated live and what is not (the only support a freeze would cover)
| adapter | live evidence | freeze scope |
|---|---|---|
| `claude-code` | real runs with a live CLI (docs/REAL-VALIDATION.md): start/send/resume, orphan recover, usage/trace parsing | the ONLY adapter whose argv, resume, `uuid` session pinning, log parsing and usage totals are validated live |
| `codex`, `gemini-cli`, `aider`, `opencode`, `generic-jsonl` | none (mock-agent profiles + conformance only) | **not frozen**: argv/resume shape, `tool_assigned` discovery and ownership, log parsing are UNVERIFIED live. They stay in the ABI as EXPERIMENTAL implementations of a CANDIDATE contract |
| native hook integration (exit styles) | none | contract v1 and mock decisions only; UNVERIFIED live |

## 5. Not promised
`providers/catalog.json` prices, per-adapter log parsing details, `deployments/example/`, internal functions not named above, anything UNVERIFIED.

## 6. Upgrade checklist from 0.14.x (to 0.15.0)
1. `kit-config upgrade FILE --in-place` for every org/team/project layer; declare each tier you use under `models` in some layer.
2. Records on disk: the ORDINARY validator (`kit-validate-record FILE`) accepts v3 only and rejects v1/v2. Readers (`kpi`, `kit-cost`, `calibrate`,
   `trace_summary`) upgrade older records in memory; `kit-validate-record --upgrade FILE` rewrites one. All-zero v1 token blocks become
   `tokens: null, usage_known: false`; every v1/v2 record with known tokens becomes `usage_complete: false` (it could not tell partial from full).
   Resolved configs written by an older `kit-config resolve` have no `schema_version`: re-run `kit-config resolve` (0.16.0) or add `"schema_version": 2`.
3. Hooks started with `--exit-style claude-code` keep working (alias); prefer `exit2-blocks`.
4. Custom adapters: replace `discover_session_id(log_dir, since)` with `discover_sessions(log_dir, since, until, exclude)` and add
   `make_discovery_fixture`; return `None` (not zeros) from `usage()` when the log has no usage; entry points must `import adapters`.

## 7. Upgrade checklist from 0.15.x
1. Re-run `kit-config resolve ... --out` for every resolved config you pass as `--config`/`KIT_CONFIG` (it now carries `schema_version: 2`, mandatory).
2. Records: v2 -> v3 as in section 6 item 2; traces v2 -> v3 are upgraded in memory.
3. Anything that priced `summary.tokens` itself must check `summary.usage_complete`; `kit-cost` now refuses partial usage (exit 3) unless `--allow-partial`.
4. Schema consumers using a non-Python JSON Schema engine: name patterns are now `^..$` (ECMA-262), the old `\A..\Z` anchors are gone.
