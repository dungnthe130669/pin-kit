# Engineering guards (0.21.0): bug classes closed by construction

Independent reviews #2-#7 kept finding the same five CLASSES of defect in new places: **type confusion**, **non-finite / overflowing
numbers**, **truncate-before-redact**, **non-atomic writers**, **lock / identity races**. 0.21.0 stops fixing instances one at a time:
each class that can be checked statically or generatively now has a guard that fails `make test` when a new instance appears.
(The race class is covered by the real-process tests in `tests/test_kitp21.py`, `make stress` and `make physical`.)

| Guard | Where | What fails the build |
|---|---|---|
| (a) schema-driven type-confusion fuzz | `tests/typefuzz.py` (engine), `tests/test_typefuzz.py` | any value of any field of: config layers + resolved config (+ every consumer of a validated config), run records, reports, run state, upgraders, gate results + gate config, hook events/decisions/configs, every adapter's trace parser, every numeric CLI flag, that raises anything but the surface's typed error |
| (b) atomic writers | `tests/test_guards.py::WriteGuard` (lints in `tests/guardlib.py`, 0.23.0) | `open`/`io.open`/`codecs.open`/`Path.open`/`tarfile.open`/`os.fdopen` with a `w`/`x`/`+` or non-literal mode, `os.open` with `O_TRUNC` or writable flags without `O_APPEND`/`O_EXCL`, `Path.write_text/write_bytes`, in `core/`, `adapters/`, `bin/` (extension-less scripts included), `providers/`, recursively (use `safety.write_atomic / write_json_atomic / write_text_atomic`). Allowlist: `(file, function) -> reason` entries (never whole files; a stale entry fails) and lines marked `# stream-ok: <reason>` (child-process output sinks) |
| (c) one numeric parser | `tests/test_guards.py::ParseGuard` | `float()` / `int()` of a non-constant in `core/`, `adapters/`, `bin/` outside an explicit `(file, function)` allowlist whose entries each carry a reason. CLI/env numbers go through `safety.parse_number` / `parse_int`: plain decimal digits only, so `nan`, `inf`, `-1`, `1e999`, `0x10`, `1_0`, ` 5`, `+5` are refused (exit 2, value never echoed) |
| (d) redact then truncate | `tests/test_guards.py::SliceGuard` | a `[:N]` or `[0:N]` slice anywhere in that scope (`bin/` included) that is not (i) a hash prefix, (ii) a `[:-k]` suffix strip, or (iii) marked `# trunc-ok: <why>` (list caps, already-redacted text). Persisted text goes through `safety.safe_text` (redact the whole string, then truncate) |

Single choke points (so a new writer cannot forget): `safety.redact_deep` is applied by `save_state`, `run_record.write_record`, `violation()` and
the trace writer; `audit.clean_data` redacts every scalar before truncating; validators interpolate rejected values only as `safety.frag(v)`
(`v-<sha8>`), never verbatim.

## Adding a key / surface
* New config key: extend `FULL_CONFIG` in `tests/test_typefuzz.py`; `Completeness` fails until you do, and the fuzz then covers it.
* New adapter: add its fixture to `TraceFuzz.CASES`.
* New numeric flag: add it to `CliNumericFuzz.FLAGS` and parse it with `safety.parse_number`.
* New destructive command: default to dry-run, require `--yes` (`kit-run gc`, `kit-audit compact`).

Each guard has a self-test proving it fires (`test_lint_fires`).
