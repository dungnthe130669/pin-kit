# pin-kit

Vendor-neutral, provider-neutral operating kit for agent harnesses (adapters for Claude Code, Codex, Gemini CLI, Aider, OpenCode and any JSONL-logging tool; layered org/team/project policy): run-record schema, report contract, tier smoke, eval runner and KPIs.
Stdlib only (python3). Layering: `core/` ← `adapters/` ← `deployments/<name>/` (never the reverse). `make hygiene`
fails if ANY tracked file looks like a secret or matches a rule in `hygiene-deny.txt` (generic rules only, e.g. home-directory
paths) or in an optional private extra list kept outside the repo (`$PINKIT_HYGIENE_DENY`, else
`~/.config/pin-kit/hygiene-deny.local.txt`; same format) where a deployment lists its own names (people, hosts, projects).

## Quickstart (no real agent needed)
```
make test                                   # hygiene + lint + unit tests + CLI selftests + e2e + kit-run matrix on mocks
make bench-mock                              # kit-bench self-test: 12 synthetic cases x oracle/noop/wrong mock solvers
make e2e-run                                # kit-run lifecycle matrix: every adapter x 12 scenarios (mock-agent)
make lint                                   # stdlib lint: py_compile + style rules
make dist                                   # sdist + wheel in /tmp venvs, metadata checked, wheel installed + install-check against it
make ci                                     # exactly what .github/workflows/ci.yml runs (scripts/ci.sh)
bin/kit-run --state-dir D gc --older-than 30 --dry-run   # retention (docs/LIFECYCLE.md); kit-audit compact; recover --loop; templates in docs/templates/
make install-check                          # fresh /tmp venv, pip install -e ., every console script --help, selftests, a lifecycle smoke
make demo                                   # KPI table from 200 synthetic records (<1 s)
bin/kit-sim --out /tmp/sim --seed 1 --n 500 # synthetic records + reports
bin/kit-kpi --records /tmp/sim/runs --include-synthetic
bin/kit-sim --out /tmp/cal --seed 1 --n 1000 --calibration deployments/example/calibration.json  # profile-shaped synthetic data
bin/kit-trace TRANSCRIPT.jsonl --summary-only      # neutral trace (no text/args); --dir D --out O for many
bin/kit-trace-summary O                            # aggregate traces
bin/kit-import --format lane-state --config deployments/example/import-lane-state.json --out /tmp/imp  # state files -> records
bin/kit-calibrate --records /tmp/imp/runs [--traces O] [--prices deployments/example/price-table.json] --out profile.json
bin/kit-validate-record schemas/run-record.example.json
bin/kit-run --state-dir /tmp/runs --org deployments/example/run/layers/org.json --project deployments/example/run/layers/project.json \
  start demo --adapter claude-code --cwd . --task-file README.md --wait      # full lifecycle on mock-agent; see docs/LIFECYCLE.md
bin/kit-run --state-dir /tmp/runs list     # also: send (resume), wait, cancel, status, recover
make conformance                                     # every adapter x 9 checks, on mock-agent profiles
bin/kit-trace LOG --adapter codex|gemini-cli|aider|opencode|claude-code   # neutral trace of any supported tool's log
bin/kit-trace LOG --adapter generic-jsonl --mapping deployments/example/generic-mapping.json
KIT_ADAPTER=codex bin/kit-eval --config deployments/example/eval/eval.json --tier sonnet   # eval through another tool's mock
bin/kit-cost --provider openai --model gpt-6.2-sol --tokens '{"input":1000,"cache_creation":0,"cache_read":0,"output":200}'   # USD range
bin/kit-cost --list                                  # catalog: models, api styles, price sources
cd deployments/example/layers && ../../../bin/kit-config resolve --org org.json --team team.json --project project.json --explain
../../../bin/kit-config resolve --org org.json --project project-relaxing.json   # exit 1: relaxing attempts reported
bin/kit-validate-report [--name N] reports/N.json
bin/kit-eval --config deployments/example/eval/eval.json --tier sonnet   # 7 cases through mock-agent
bin/kit-tier-smoke --config deployments/example/tier-smoke.json          # tiers -> models, mock-agent
KIT_MOCK_SCENARIO=one-wrong bin/kit-eval --config deployments/example/eval/eval.json --tier sonnet  # see a failure detected
```
Synthetic records carry `synthetic: true` + `scenario`; `kit-kpi` excludes them unless `--include-synthetic` and always
prints how many it excluded. Writer: `run_record.write_record(runs_dir, run_record.new_record(...))` validates, writes
atomically, refuses `cost.usd` without `price_verified`.

## Layout
| path | role |
|---|---|
| `schemas/` | run record (`schema_version` 5) and report (`schema_version` 2) schemas; missing data = null |
| `core/` | run lifecycle (`run_lifecycle.py`), validators/writer, tier smoke, KPIs, eval runner, report validator, `sim.py` generator |
| `adapters/` | `base.py` contract + `neutral.py`; `claude_code`, `codex`, `gemini_cli`, `aider`, `opencode`, `generic_jsonl` (see `docs/ADAPTERS.md`) |
| `providers/` | `catalog.json` model ids + price tables (source url/date), API styles; `kit-cost` |
| `bin/` | `kit-run`, `kit-validate-record`, `kit-validate-report`, `kit-tier-smoke`, `kit-kpi`, `kit-eval`, `kit-shadow`, `kit-sim`, `kit-trace`, `kit-trace-summary`, `kit-calibrate`, `kit-import`, `kit-conformance`, `kit-cost`, `kit-config`, `kit-bench`, `kit-gate`, `kit-gate-audit`, `kit-gated-run`, `kit-audit`, `kit-hook-test`, `kit-hook-secret-scan`, `kit-hook-deny-tools`, `kit-init`, `mock-agent` |
| `deployments/example/` | reference deployment: eval cases + dispatcher, tier-smoke config, mock scenarios, `importers/`, `calibration.json` (synthetic example profile, invented numbers), `price-table.json`, `make demo` / `calibrated-demo` / `import-demo` |
| `hygiene-deny.txt`, `scripts/hygiene.py` | the hygiene gate: generic tracked deny-list + secret shapes; a deployment's private names go in the optional extra list outside the repo |
| `tests/` | unit tests, `test_e2e.py`, `e2e_run_matrix.py` (kit-run x every adapter), fixtures |
| `pyproject.toml`, `scripts/` | packaging (stdlib-only, 0 dependencies), `lint.py`, `install-check.sh`, `hygiene.py` |

## Real vs mocked
Real: validators, schemas, KPI math, eval verifiers, tier-smoke logic, hygiene gate. Mocked: the agent itself
(`mock-agent`) and all data from `kit-sim`. To use the kit for real, write a deployment with its own dispatcher
(`dispatch(case, workdir, label, tier) -> {exit, models, run}`) and point `kit-eval` at it.
## Provenance of historical evidence
The project was developed in a private repository before this one. Docs and comments that cite that history use the markers
`<private-sha>` (a commit) and `<private-ci-run>` (a CI run): that evidence comes from the project's private history and is
**not reproducible here**. Numbers quoted from earlier runs are illustrative; only what `make test` / `make ci` show on this
tree is verifiable.
## Install
```
python3 -m venv /tmp/v && /tmp/v/bin/pip install -e .      # or: pip install .   (no runtime dependencies)
/tmp/v/bin/kit-run --help                                  # every kit-* tool is a console script on PATH; so is mock-agent
```
Packages installed: `core`, `adapters`, `providers` (+ `catalog.json`), `schemas` (JSON files). Not on PyPI. Linux only for `kit-run` (uses `/proc`).

Enterprise: `kit-init org|team|project --dir D --template minimal|strict` scaffolds layered config + policy pack + CI script; `secrets_policy`, `eval_gate` and the hash-chained audit log (`kit-audit verify`) are enforced by `kit-run`. Docs: `docs/ADOPTION.md` (day 0/1/7/30 rollout, governance), `docs/SECURITY-MODEL.md` (threat model, what is enforced vs documented), `docs/LIFECYCLE.md` (kit-run state machine, exit codes, files), `docs/BENCH.md` (kit-bench: build/run SWE-bench-style cases from your own issues), `docs/STABILITY.md` (what 1.0 means + honest readiness table), `docs/PRINCIPLES.md`, `docs/ARCHITECTURE.md`, `docs/ADAPTERS.md`, `docs/PROVIDERS.md` (evidence), `docs/CONFIG.md`, `docs/REFERENCE-OSS-AGENTS.md` (OpenCode, Cline, Continue, OpenHands, Goose, Crush, Kilo, Roo, Zed: design study), `docs/IDEAS.md` (gaps + config-layering comparison). Version: `VERSION` / `CHANGELOG.md`.
