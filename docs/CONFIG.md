# Layered configuration (org -> team -> project)

> **Null merge semantics (0.20.0):** in `policy.eval_gate`, a `null` value means *not set* at any layer. A null outer value never blocks a lower layer from
> setting it; a numeric lower value only tightens (higher `min_pass_rate`, lower `max_age_days`) against a value that is actually set. Null never relaxes a set value.

`kit-config resolve --org org.json --team team.json --project project.json [--explain] [--out resolved.json]`
Layers are given outermost first; any subset works. Exit 0 = clean, 1 = at least one policy violation, 2 = bad input.
Example: `deployments/example/layers/` (3 layers + one that deliberately tries to relax policy). Schema:
`schemas/config.schema.json`. Code: `core/config.py`.

## Merge semantics (generic keys)
| value type | rule |
|---|---|
| scalar | a lower layer overrides (project > team > org) |
| list | append, de-duplicated, order kept (org items first) |
| map | deep merge, rules applied per key |
| type change (e.g. map -> scalar) | lower wins, a `warnings` entry is reported |
| `layer` | informational, dropped from the resolved config |
| `schema_version` | **mandatory** in every layer file (0.15.0), dropped from the resolved config. Current = **2**. Missing, non-integer, legacy (`1`) or unknown values are REFUSED (exit 2) with a message; see "Versions and upgrade" |
`--explain` adds `provenance` (which layer set each key).

## Policy keys are monotonic: deny wins
Under `policy`, a lower layer may only **tighten**. A looser value is ignored (the stricter one is kept) and reported
as a violation `{layer, key, attempted, kept, rule}`; `resolve` then exits 1. Tightening is silent.
| key | type | resolved value | looser = violation when ... |
|---|---|---|---|
| `allowed_providers` | list of provider names | intersection of layers | the layer lists a provider outside the inherited list |
| `allowed_models` | list of model ids | intersection | same, for models |
| `max_cost_per_run` | USD number >= 0 | minimum | the layer raises it |
| `require_sandbox` | bool | OR (true forbids `full-access`) | org true, lower false |
| `secrets_policy` | `off` < `scan-output` < `deny-on-detect` (legacy `allow`/`redact`/`block` accepted, normalised) | strictest | lower layer is less strict; **enforced by `kit-run`** (0.10.0) |
| `require_report` | bool | OR | org true, lower false |
| `allow_nested_runs` | bool | AND (unset = adopt; false anywhere = false) | a layer sets true under a layer that set false (0.7.0; see `docs/LIFECYCLE.md`) |
| `eval_gate.min_pass_rate` | 0..1 | maximum; **activates the gate** | the layer lowers it |
| `eval_gate.max_age_days` | number > 0 | minimum | the layer raises it |
| `eval_gate.suite`, `eval_gate.results_dir` | string | fixed by the first layer that sets it | a later layer sets a different value (could point the gate at an easier suite / a directory it controls) |
A key unset in the inherited policy is simply adopted. An empty intersection means nothing is allowed (valid, intentionally strict).
Unknown policy keys / wrong types are rejected (exit 2).

## Enforced controls (0.10.0)
- **`secrets_policy`** (`core/secrets.py`): after every run `kit-run` scans the kit-owned artifacts (`stdout.N.log`, `stderr.N.log`, `trace.json`, `report*.json`, and a kit-owned `log_dir`) with built-in generic rules (private-key block, cloud/VCS/API token shapes, JWT, bearer, quoted credential assignment) plus `secrets.rules: [{name, pattern}]` (lists append across layers, so lower layers can add rules, never remove; a lower layer that sets `secrets`/`secrets.rules`/`retention`/`audit` (or their ceilings) to `null` or a wrong type once an outer layer set it is IGNORED and reported as a violation: "Protected sections", 0.13.0). Overlapping matches are unioned (the whole union span is redacted, every match is still a finding), so an appended rule cannot shrink what a built-in covers. An artifact that cannot be read/inspected (permission error, non-regular file, over the size limit) is recorded as `secret-scan-skipped` (`unscanned`) and denies under `deny-on-detect`. `scan-output`: hits are rewritten in place as `[REDACTED:<rule>:<sha8>]` (sha8 = first 8 hex of sha256 of the matched text), a `secret-detected` violation (rule + file + count, never the value) is recorded. `deny-on-detect`: additionally the run ends in state `policy_violation` (record outcome `policy_violation`). A file over 128 MiB or an invalid extra rule = `secret-scan-skipped` / `secret-scan-misconfigured`, fail closed under deny-on-detect.
- **`eval_gate`** (`core/gate.py`, `kit-gate`): see the table above; `kit-run start|send` is denied (exit 3) with `eval-gate-missing | eval-gate-stale | eval-gate | eval-gate-misconfigured` unless the newest result file of `suite` in `results_dir` (relative = under the state dir; default `eval-results`) for the run's tier/model is fresh and >= `min_pass_rate`. `kit-eval --suite NAME --out F` writes such a file; `kit-gate record` writes one by hand; `kit-gate check` evaluates without starting a run.
  **Binding and ordering (0.19.0).** Evidence binds to the EXACT effective model: a result naming a model applies only to that model, and when the run's model is unresolved (a tier mapped to `null`, nothing pinned) the gate DENIES with `eval-gate-model-unresolved` (pin a model; `kit-gate check` resolves it from `--model`, else the config tier map exactly like `kit-run start`). A result naming a tier applies only to that exact tier. The newest result decides, ordered by an EXACT timestamp (epoch number or RFC3339 `YYYY-MM-DDTHH:MM:SS[.f(1-9 digits)][Z|+HH:MM|-HH:MM]`, no offset = UTC, compared with `fractions.Fraction`: fractional seconds and offsets lose nothing); file names never order anything. Two newest results with the SAME instant and different outcomes deny (`eval-gate-ambiguous`).
- **Audit log** (`core/audit.py`, `kit-audit`): generic key `audit.max_bytes` (rotation threshold, default 5 MiB) and `audit.keep_days` (compaction, below). Cannot be switched off.
- `_comment` (top level) is a reserved informational key, dropped by the resolver like `layer`.

## Retention (0.12.0, monotonic)
Generic keys (not under `policy`) with the same deny-wins rule: `retention.days` (finished runs older than this are removable by
`kit-run gc`), `retention.max_bytes` (size budget of `<state>/runs`), `audit.keep_days` (`kit-audit compact` prunes rotated segments
older than this). Numbers > 0; resolved = **minimum** across layers. A lower layer asking for *longer* retention / a bigger budget is
ignored and reported as a violation (`key: retention.days` ...), exactly like a policy relaxation; shortening is silent. CLI flags
(`--older-than`, `--max-bytes`, `--keep-days`) can only tighten the resolved value too. Unset = no automatic retention (gc then needs a flag).

## Strict resolved config (0.18.0)
`kit-run`, `kit-audit` and `kit-config resolve|check` validate the ENTIRE resolved config (`core.config.validate_resolved`): top-level keys must be within `tier, models, adapter_models, adapter_providers, default_provider, default_model, tags, agents, hooks, policy, secrets, retention, audit`; `agents`/`hooks`/`secrets`/`retention`/`audit`/`policy` accept only their documented keys with their documented types and finite ranges; `policy.secrets_policy` must be one of the documented spellings (an unknown spelling is an error, never silently `off`). The library `config.resolve()` stays a generic merge and accepts arbitrary generic keys.

## Keys read by `kit-run` (generic, not policy)
`tier` (default tier), `models` (`tier -> model`; **the keys of `models` and of every `adapter_models[adapter]` are the tier map**: tier ids are open identifiers `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` with no built-in meaning, and `kit-run start` refuses a tier that is not in the resolved config's map, before creating any run; a tier may map to `null` = no model pin), `adapter_models` (`adapter -> tier -> model`), `adapter_providers`, `default_provider`, `agents.allowed_adapters`, `agents.headless.timeout_s`, `agents.estimate_tokens`, `agents.command`, `agents.vars`, `agents.log_dir`, `agents.generic_mapping`, `agents.catalog`. Example: `deployments/example/run/layers/`. Semantics in `docs/LIFECYCLE.md`.

## How this compares
OpenCode, Claude Code and Crush layering (precedence order, managed tier, who may loosen) is compared with this scheme in
`docs/IDEAS.md`, with the gaps listed there.

## Enforcement helper
`kit-config check --config resolved.json --provider P --model M --cost USD --sandbox LEVEL --report yes|no --pass-rate X`
returns exit 1 and prints `DENY: ...` per breached rule. `core.config.check_run(cfg, run)` is the library form. Combine with
`kit-cost` (cost estimate, use `usd_high`) and `kit-eval` (pass rate).

## Properties (tests/test_config.py, seeded, 300 cases each)
resolve is idempotent (re-resolving the resolved config changes nothing; repeating a layer changes nothing); the order of
non-conflicting layers is irrelevant; the resolved policy is never looser than any layer; a relaxing attempt is detected
exactly when the oracle says it is looser; a purely tightened layer never produces a violation.

## Versions and upgrade (0.15.0)
`schema_version` is required in every layer file. History: **1** = 0.14.0 and earlier (field optional, tier vocabulary fixed to three
Claude-family names in the schemas); **2** = 0.15.0 (field mandatory, tier ids open + validated against the resolved tier map).
- A file without the field, or with `1`, is refused by `kit-config validate|resolve` and `kit-run` with
  `... run kit-config upgrade FILE`. Migrate with `kit-config upgrade FILE --in-place` (or `--out F`, or stdout): it stamps
  `schema_version: 2` and prints a note for every `tier` the file itself does not declare under `models`/`adapter_models` (declare it in some
  layer: the check is on the RESOLVED config, so a project layer may use a tier the org layer declares). Nothing else is rewritten.
- A version newer than the kit knows (`3`, ...) is refused with `unsupported schema_version ... refusing to guess`; `kit-config upgrade`
  refuses it too. A resolved-config file passed to `kit-run --config` is not a layer and carries no version.
- `kit-init` writes version 2 and takes the tier map from the chosen adapter (`--adapter`, default claude-code; an adapter without one gets a
  single neutral unpinned tier `default`). `deployments/example/` ships version 2 layers with a three-tier example map.
