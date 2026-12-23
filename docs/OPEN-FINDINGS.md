# Open findings (fixable defects)

Source: independent review #8 against 0.21.0 (docs/REVIEW-HISTORY.md) plus a maintainer shadow run (S0/S1; its results are in the maintainers' private notes, not in this repo). These are **defects to fix**, unlike docs/KNOWN-LIMITATIONS.md (by design, not to be fixed). **Everything still outstanding lives in one table: docs/BACKLOG.md.** This file keeps the review history and the closed table only; do not add open items here.

**Count: 0 open.** 0.22.0 fixed F01 F02 F05 F06 F07 F08 F10 F12 F15 F16 D01 (CHANGELOG 0.22.0); 0.23.0 closed everything that was left, below. "Closed" means a regression test in this repo that fails on the previous version and passes now. **No independent re-review of 0.23.0 has been run**, so nothing here is an independent confirmation, and new defects of the same classes may still exist: the freeze condition (an independent review with no HIGH / unfixed MEDIUM in the guaranteed scope) is not met and `S-abi-review` stays NOT MET.

## Closed in 0.23.0
| id | what changed | regression test | commit |
|---|---|---|---|
| F03 | `kit-cost --record` refuses a record with `unattributed_tokens` (new optional field written by the lifecycle); validator refuses a priced record that has some | tests/test_kitp23.py::F03F04Unattributed | <private-sha> |
| F04 | a usage-bearing assistant message without a `model` key is kept as a `model:null` turn; its tokens are unattributed, pricing refuses them | tests/test_kitp23.py::F03F04Unattributed | <private-sha> |
| F09 | one `run_record.validate` for reader and writer, with the two missing invariants | tests/test_kitp23.py::F09OneValidator | <private-sha> |
| F11 | `check_run` messages redacted; `kit-trace` output through `redact_deep`; bad-path errors in `kit-run`/`kit-audit`/`kit-validate-record` redacted | tests/test_kitp23.py::F11NoTokenEcho | <private-sha> |
| F13 | audit HEAD/checkpoint/entries parsed by type-total `read_head`/`read_checkpoint`/`_parse_entry`; malformed shapes = verify error / `AuditTamperError` | tests/test_kitp23.py::F13AuditTypeTotal, AuditFuzz | <private-sha> |
| F14 | `append`/`rotate` on a segment without its final newline raise `AuditTamperError` + `audit/TAMPER` (no concatenation) | tests/test_kitp23.py::F14UnterminatedTail | <private-sha> |
| F17 | `safety.makedirs_durable` fsyncs created directories + first existing ancestor (used by `write_atomic` and the audit writer) | tests/test_kitp23.py::F17DirectoryFsync | <private-sha> |
| G01 | AST lints in `tests/guardlib.py`: all evasions listed in the finding, recursive + `bin/` + `(file, function)` allowlist, stale-entry check, self-tests | tests/test_kitp23.py::test_guards | <private-sha> |
| G02 | every nested config table from `core/config.py` key tables, consumers, dynamic map keys, catalog (`providers.validate`) | tests/test_kitp23.py::test_typefuzz_cover.ConfigSurface | <private-sha> |
| G03 | every schema property of record/state/report must be in the fuzzed document; audit/claim/legacy-upgrade generators | tests/test_kitp23.py::test_typefuzz_cover.SchemaCompleteness, UpgradeBodies, AuditFuzz | <private-sha> |
| G04 | cells generated from `core/argv.SPECS`, completeness assertion, valid-argv control, exit 2 asserted, est-tokens/timeout/envs/hostile values | tests/test_kitp23.py::test_typefuzz_cover.CliCompleteness, CliNumericCells | <private-sha> |
| X01 | `kit-conformance --adapter generic-jsonl --generic-mapping F` builds from the mapping; unknown adapter exit 2 | tests/test_kitp23.py::X01X02Excluded | <private-sha> |
| X02 | `kit-calibrate` refuses an empty input; `kit-sim` refuses an empty/invalid mix (exit 2) | tests/test_kitp23.py::X01X02Excluded | <private-sha> |
| K1 | `kit-run <cmd> --help` and `start`/`send` usage errors create no state dir and no audit entry | tests/test_kitp23.py::K1HelpCreatesNothing | <private-sha> |
| K2 | the `lane-state` importer fills `model_requested` (and no longer drops md-marker runs) | tests/test_kitp23.py::K2ImportModelRequested | <private-sha> |
| K6 | record schema v4 `outcome_reason`, upgrader, validator, `kit-kpi` grouping, `kit-import --reasons`, docs/OUTCOME-REASONS.md | tests/test_kitp23.py::K6OutcomeReason | <private-sha> |

## Still open
See docs/BACKLOG.md (the single outstanding-items table). Nothing from review #8 or the shadow findings K1 K2 K6 is open. Not defects, still true: shadow findings K3 (mock-agent always emits two equal turns) and K4/K5 (wording / by-design report rule) were never in this file; real power loss, exhaustive flag cross-products and fresh live-agent behaviour stay UNVERIFIED (review item U01, tracked as BACKLOG rows); by-design limits live in docs/KNOWN-LIMITATIONS.md.
