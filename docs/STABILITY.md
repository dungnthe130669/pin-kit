# Stability: what "stable 1.0" means, and where each component actually stands (0.25.0)

**Status of 0.23.x: beta: suitable for internal adoption behind the documented limits; 1.0 freeze pending an independent review that returns no HIGH and no unfixed-by-design MEDIUM in the guaranteed scope.** Eight independent reviews so far (counts: docs/REVIEW-HISTORY.md); review #8 (against 0.21.0) returned DO-NOT-FREEZE. 0.22.0 fixed its two HIGH findings and the severe MEDIUM subset; 0.23.0 fixes every remaining finding of that review (docs/OPEN-FINDINGS.md has the closed table) but NO independent re-review of 0.23.0 has been run, so closure is evidenced by this repo's own regression tests only. By-design limits are in docs/KNOWN-LIMITATIONS.md. `S-abi-review` stays NOT MET.

1.0 is an **explicit owner decision** (docs/ARCHITECTURE.md), not a date. This document defines what the decision would
freeze and states, per component, how ready it is **today**. "Verified" below means exercised by the test-suite in this
repo; **exactly one component pair has been exercised against a live agent CLI: the `claude-code` adapter driven through
`kit-run`** (0.8.0-0.11.0, docs/REAL-VALIDATION.md, `make real-smoke` cases a-h on haiku; a,b,e on sonnet; a,e on opus; live orphan recover and send-after-failure). Every other adapter is still
mock/synthetic only, so their real-tool behaviour remains the largest open item.

## 1.0 scope guarantees (read this first)
**The 1.0 guarantees apply to the `claude-code` adapter and the neutral core only.** Everything marked **UNVERIFIED**, **mock-only** or
**EXPERIMENTAL** (other adapters, `tool_assigned` session discovery, non-claude resume shapes, native hook integration, provider prices,
`deployments/example/`) is **EXCLUDED from the guarantees**; see docs/COMPATIBILITY.md section 0 for the list. Mock conformance proves contract shape, not real-tool behaviour.

## The 1.0 promise (proposed)
1. **Frozen at 1.0 (breaking change = 2.0):**
   - JSON schemas: `run-record` (v2), `report` (v2), `trace` (v2), `run-state` (v1), `config` layer (v2); the complete list with versions and status is docs/COMPATIBILITY.md; plus the
     rule that readers ignore unknown fields, missing data is `null`, and additive fields never bump `schema_version`.
   - Neutral vocabularies: sandbox levels, adapter outcomes, capability keys/values, lifecycle states and their mapping to
     record outcomes, policy keys and their merge rule (monotonic: deny wins).
   - CLI contracts of `kit-run`, `kit-config`, `kit-validate-record`, `kit-validate-report`, `kit-trace`, `kit-cost`:
     flags and exit codes (0 ok, 1 check failed, 2 usage; `kit-run` 3-8 per docs/LIFECYCLE.md).
   - The adapter ABI (`adapters.base.Adapter` members in docs/ADAPTERS.md) and the plugin contract of `core/kpi.py`.
   - On-disk layout of a `kit-run` state dir (docs/LIFECYCLE.md "Files layout").
2. **Not frozen (may change in a minor release, noted in CHANGELOG):** `providers/catalog.json` *contents* (prices change; the
   file's shape is frozen), per-adapter log parsing details (tools change their formats), `kit-sim`/`kit-calibrate`/
   `kit-import`/`kit-eval`/`kit-kpi` output shapes, `deployments/example/`, `mock-agent` flags, internal Python functions not
   named above, anything marked UNVERIFIED.
3. **Compatibility:** within `1.x` a valid input for a frozen interface stays valid and keeps its meaning; a new
   *required* field, a removed/renamed/retyped field, a changed exit code or a new policy rule that rejects previously
   accepted config is breaking. Old records stay checkable (old schema files are kept).
4. **Deprecation policy:** a frozen item is deprecated in a minor release (CHANGELOG + a warning on stderr where there is a
   runtime path), kept working for at least **two further minor releases**, removed only in the next major. Security fixes
   may break compatibility immediately and say so.
5. **Support matrix:** Python >= 3.10, stdlib only, Linux for `kit-run` (it relies on `/proc`); the rest is OS-neutral in
   principle but only tested on Linux.

## Readiness table (honest)
Legend: **ready** = would freeze as is · **candidate** = shape is settled, needs real-world mileage · **experimental** = expect change · **blocked** = cannot be called stable until the named evidence exists.

| component | status | evidence today | what is missing |
|---|---|---|---|
| run-record schema v5 + writer | candidate (0.16.0 changed the shape: `usage_complete`; 0.24.0: v5 adds optional `queued_at`, `wait_kind`, `wait_seconds`; 0.23.0: v4 adds optional `outcome_reason`, `unattributed_tokens`) | schema + validator + writer tests, used by sim/import/run; 0.15.0: v1 -> v2 upgrader (`core/upgrade.py`, `kit-validate-record --upgrade`) proven on the old fixtures, unknown usage = null + `usage_known:false` | none known |
| report schema v2 + validator | ready | validator tests, enforced by `kit-run` under `require_report` | none known |
| trace schema v3 | candidate | built by every adapter; conformance + parser tests; 0.15.0: v1 -> v2 upgrader proven on old traces | more real-world log shapes |
| config layering + policy (`core/config.py`) | ready (0.15.0: layer files are schema_version 2, mandatory; `kit-config upgrade` migrates v1; tier ids are open identifiers checked against the resolved tier map) | seeded property tests (idempotence, never-looser, order independence), schema/enum parity test; 0.10.0: `eval_gate` extended (`suite`, `max_age_days`, `results_dir`, monotonic) and `secrets_policy` modes renamed (`off < scan-output < deny-on-detect`, legacy names aliased), property + adversarial tests | real multi-team usage |
| `secrets_policy` enforcement (`core/secrets.py`, in `kit-run` finalize) | candidate | 8 rule shapes, redaction format/idempotence, JSON stays valid, adversarial near-misses + noise/unicode, process-level mock runs in 3 modes (`tests/test_enterprise.py`); `make demo-controls` | pattern-based only (documented blind spots are asserted by tests); tool transcripts outside the run dir are not redacted; no real-agent run |
| `eval_gate` enforcement (`core/gate.py`, `kit-gate`) | candidate | 15 gate cases (missing/stale/low/future/garbage/newest-wins/other suite/tier/model), CLI, denial before launch with no spawn | 0.19.0 (re-review #5): evidence binds to the exact model (unresolved model = deny), exact-timestamp ordering with tie denial; fixes await re-review #6. Result files are unsigned; only exercised with hand-recorded and mock results, not a scheduled real `kit-eval` |
| audit log (`core/audit.py`, `kit-audit`) | candidate | chain verify, 9 tamper cases (edit, delete, insert, reorder, tail truncate, partial line, middle segment, garbage), rotation across segments, 4-process concurrent append, no text/secrets in log | whole-dir rewrite by the same user is undetectable without an external head; no remote sink; not exercised at volume |
| `kit-init` scaffolder (`core/scaffold.py`) | candidate | round trip kit-init -> resolve -> `kit-run` on mock: gate denies, leak caught, relaxation ignored | templates are opinionated examples; never used by a real team |
| run-state schema v1 | candidate | validated on every write, including real claude-code runs (0.8.0) | only the claude-code field values have been seen live |
| `kit-run` lifecycle (`core/run_lifecycle.py`) | candidate (claude-code path: validated live) | 6 adapters x 12 scenarios on mocks; real `claude-code`: start --wait, resume, timeout kill (3 s, process group gone), cancel of a running agent, invalid-model failure, `--after` ordering, policy deny with no spawn, all passing in `make real-smoke` (0.9.0) | real orphan-recover and send-after-failed-round verified live in 0.11.0 (haiku; cancel, bad-model failure and `--after` in 0.9.0); crash of the agent mid-run not forced live; no other adapter run live; `tool_assigned` discovery (codex) is mock-only; Linux-only; retention: `kit-run gc` + `kit-audit compact` + `recover --loop` (0.12.0, mock-tested; never run against a real long-lived state dir); nested guard is cooperative |
| adapter ABI | candidate | 9-check conformance for every adapter (incl. `session_id_style_valid` and, 0.15.0, `session_discovery`); ABI gained `session_id_style`, `new_session_id`, `default_log_dir` in 0.8.0 because of a live finding; 0.15.0 specified session discovery exactly (`discover_sessions` window/exclude/ambiguity), moved vendor data (`tier_models`, `hook_exit_style`, `mock_profile`) into adapters and inverted the core->adapter import (`core/adapter_port.py`) | `build_resume_argv` verified live for claude-code only; the 0.8.0 additions and the 0.15.0 cleanup have NOT had an independent re-review (S-abi-review stays NOT MET); tool_assigned discovery is mock-only |
| adapter: claude-code | **ready for headless use under `kit-run`** (haiku full matrix, sonnet a/b/e, opus a/e) | live: UUID session id, `--resume` round 2 in the same session, transcript located via `default_log_dir`, trace tokens equal the tool's own `result.usage`, pinned model == `models_seen` in the real transcript on haiku, sonnet and opus; `permission-mode` flags accepted | `read-only`/`full-access` modes, sonnet/opus cases c/d/f/g/h and opus resume, `--fork-session`, long sessions (compaction), non-Linux path encoding |
| adapters: codex, gemini-cli, aider, opencode | experimental | synthetic fixtures + docs-derived argv; many facts marked UNVERIFIED in docs/PROVIDERS.md | live logs, resume semantics, exit-code tables |
| adapter: generic-jsonl | candidate | mapping-driven, conformance + example mapping | more mappings in the wild |
| providers catalog + `kit-cost` | candidate (shape) / experimental (data) | prices carry source URL + date; unverified prices are `null` and refused | prices go stale; Bedrock/Azure unverified; regional/long-context effects partly unmodelled |
| `kit-eval`, `kit-kpi`, `kit-calibrate`, `kit-sim`, `kit-import`, `kit-tier-smoke` | experimental | unit + e2e on mocks/synthetic data | real eval suites, real record volumes |
| hook policy contract v1 (0.11.0) (`core/hook_contract.py`, `kit-hook-*`) | candidate | version frozen by test; validators, exit mapping per style, fail-open/closed, deterministic value-free audit entry, 2 reference hooks, `kit-hook-test` harness incl. broken-hook detection (`tests/test_hooks.py`); docs/HOOKS.md | never run inside a real agent session: Claude Code's exit-2 convention is documented by the tool, not re-verified live; other adapters UNVERIFIED |
| neutrality gate (`hygiene`) | ready | 0 hits, runs in `make test` | tracked deny-list is generic; deployment-specific names live in a private extra list outside the repo (`PINKIT_HYGIENE_DENY`) |
| packaging (`pyproject.toml`, console scripts) | candidate | `make install-check`: fresh venv, `pip install -e .`, all `--help`, selftests, lifecycle smoke; plain `pip install .` spot-checked | 0.12.0: `make dist` builds sdist + wheel, verifies metadata/contents, installs the wheel in a second clean venv and runs the install-check against it; `scripts/ci.sh` + `.github/workflows/ci.yml` (green on 3.10-3.13 in the project's private history, not reproducible here); no published artifact (owner decision); `script-files` rather than `console_scripts` entry points |
| docs | candidate | LIFECYCLE, ADAPTERS, CONFIG, PROVIDERS, ARCHITECTURE kept in step with code; 0.10.0 adds ADOPTION (day 0/1/7/30, governance, strangler migration) and SECURITY-MODEL | the adoption guide has not been followed by a real team yet |

## Open items before 1.0 (ordered by risk)
1. Done for claude-code (0.8.0; tiers/orphan/send-after-failure 0.11.0). Repeat `make real-smoke ADAPTER=<name>` for every other adapter you intend to support (template: docs/REAL-VALIDATION.md); replace UNVERIFIED facts with
   evidence (resume flags, session-id discovery, exit codes, log locations). Until then the adapters' *real-tool* behaviour is a claim, not a result.
2. Done in 0.10.0: `secrets_policy` and `eval_gate` are enforced (and `audit` added). Remaining: run them against a real agent and a real scheduled eval; consider signing eval results and a remote audit sink.
3. Done in 0.12.0 (mock-tested): `kit-run gc` (age / keep-last / size, monotonic `retention.*` config, never a running run), `kit-audit compact` with chain checkpoint (`audit.keep_days`), `kit-run recover --loop` + systemd/cron templates in `docs/templates/` (decision: scheduled by the operator or `--loop`, no timer installed by the kit). Remaining: observe it on a real, long-lived state dir.
4. Non-Linux support for process identity (or document it as permanently Linux-only).
5. Done in 0.12.0 for the repo side: `scripts/ci.sh`, `.github/workflows/ci.yml` (matrix 3.10-3.13; CI has since run green on all four, see the packaging row), `make dist`, `scripts/release.sh --dry-run`. Not done by design: tagging, publishing (owner); Actions is now enabled and observed (see the packaging row). Convert tools to `console_scripts` entry points if consumers need Windows-style shims.
6. Freeze review: one pass over every item in "Frozen at 1.0" by someone other than the author, then the owner decision.


`make rc-report` (docs/RELEASE-CHECKLIST.md) computes the met / not met / UNVERIFIED state of every item above and exits non-zero while blockers remain.
