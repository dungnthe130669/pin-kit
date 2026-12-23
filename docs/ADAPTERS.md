# Adapter contract (ABI)

> **Trace return contract (0.20.0):** `trace_for()` returns a neutral trace, `None` (no log), or a typed error result `{"error": "trace-unreadable", ...}` with usage unknown
> (never raises for an unreadable log). `usage_complete(trace)` is true only with >=1 turn *event*, every turn event carrying usage and the summary agreeing; a summary alone (zero events) or an error result is false.

An adapter teaches the kit about ONE agent CLI. It is pure: no network, never launches the tool, never reads
paths on its own (log directories are arguments). The kit's neutral vocabulary lives in `adapters/base.py`.

## Interface (`adapters.base.Adapter`)
| member | contract |
|---|---|
| `name`, `executable`, `api_style` | registry key / binary / one of `anthropic-messages`, `openai-chat`, `openai-responses`, `gemini`, `mixed` |
| `capabilities` | all 8 keys `hooks, mcp, skills, subagents, sandbox_flags, headless_json, session_log, token_usage` with `yes\|partial\|no\|unverified`. A claim without evidence is `unverified` (see `docs/PROVIDERS.md`) |
| `build_argv(task, model=None, workdir=None, sandbox="workspace-write", session_id=None, extra=())` | headless argv **list**, never a shell string. `model=None` = no pin. Sandbox levels `read-only\|workspace-write\|full-access` map to the tool's own flags; unsupported levels degrade documented-ly (e.g. aider read-only = `--dry-run`). Invalid level -> `ValueError`. If the tool cannot pin the session id / cwd the arg is ignored and the launcher uses subprocess `cwd=` |
| `session_id_style`, `new_session_id(name)`, `default_log_dir(cwd)` | how the tool takes a session id: `uuid` = the KIT passes a UUID4 (claude-code: the real CLI rejects anything else); `free` = the KIT passes any string; `tool_assigned` = the TOOL picks it and the kit discovers it (below). `default_log_dir` = where the real tool writes logs for a cwd (used when no command template is configured); `None` = kit's own dir. Conformance checks `session_id_style_valid`, `session_discovery` |
| `discover_sessions(log_dir, since_epoch, until_epoch=None, exclude=())`, `discover_session_id(...)`, `make_discovery_fixture(log_dir, mtime)` | **session discovery ABI (0.15.0, replaces the 0.8.0 `discover_session_id(log_dir, since_epoch)`)**, see "Session discovery" |
| `tier_models`, `hook_exit_style`, `mock_profile` | **adapter-owned vendor data (0.15.0)**: `tier_models` = suggested `{tier_id: model_id}` for `kit-init` (`{}` = none); `hook_exit_style` = `neutral` \| `exit2-blocks` (docs/HOOKS.md); `mock_profile` = its `bin/mock-agent` profile (None = generic). Core names no vendor/model: these are the only place such names may live |
| `build_resume_argv(task, session_id, model=None, workdir=None, sandbox=..., extra=())` | follow-up round in an existing session (used by `kit-run send`). Default = `build_argv` with the session id pinned; `claude-code` (`--resume`) and `codex` (`exec resume`) override. **UNVERIFIED** against live installs for every adapter (added 0.7.0, additive) |
| `find_log(log_dir, session_id)` | path of that session's log or `None` |
| `parse_log(path)` | `(raw_events, header)`; raw events built with `adapters.neutral.turn / tool_call / tool_result` |
| `trace(path)` / `trace_for(dir, sid)` | neutral kit-trace (`schema_version` 2, `source` = adapter name) or `None` for a missing/unreadable file. Never raises on garbage lines. Stores NO text and NO tool arguments |
| `usage_complete(trace)` | **0.16.0**: True only if the trace has >=1 turn and EVERY turn reported usage; `usage()` not None with this False = PARTIAL (lower bound, never priced as a total) |
| `usage(trace)` | `{input, cache_creation, cache_read, output}`; **input excludes cached tokens** (adapters subtract the cached part when the tool reports it inside input). A tool with no cache-write bucket folds it into `input` **`None` = usage UNKNOWN** (no trace, or the log carried no usage): never zeros (0.15.0). A reported zero stays 0; `adapters.neutral.turn(usage=None)` stores `null` for the turn, and the trace gets `summary.usage_known=false`, `summary.tokens=null` when no turn reported usage |
| `outcome(exit_code, stdout, timed_out)` | `ok\|blocked\|crash\|timeout\|usage-error\|turn-limit\|error`. Order: timeout flag, the `BLOCKED:` stdout marker (kit convention), the adapter's `exit_codes` table, then generic (0 ok, negative/>=128 crash, else error) |
| `model_mismatch(trace, expected)` | models seen != expected; `["<none>"]` when no model was seen |
| `models_in(dir, sid)` | `(set\|None, input_total\|None, output\|None)` - what tier-smoke consumes; unknown usage is `None`, never 0 |

`GenericJsonlAdapter(mapping)` (`adapters/generic_jsonl.py`) is the same contract driven by a JSON mapping (field paths for
tool name, timestamp, usage buckets, model, call/result ids, argv template, log glob, exit-code table); see
`deployments/example/generic-mapping.json`. Use it for any "or equivalent" tool whose log is JSONL.

## Conformance (`make conformance`, `bin/kit-conformance [--verbose]`)
Every adapter (5 built-ins incl. `opencode` + the example generic mapping) runs the same 9 checks against `bin/mock-agent --profile <tool>`,
which emulates that tool's log shape and exit behaviour offline:
`declaration` (identity + 8 capability flags), `argv_shape`, `trace_parse` (2 turns/2 calls, no text leak), `usage_totals`
(buckets and `models_in` agree), `outcome_mapping` (ok/crash/blocked/timeout + the adapter's own exit table),
`missing_log` (None, garbage tolerated, no usage -> `usage_known:false`), `model_mismatch`, `session_id_style_valid`, `session_discovery`. A new adapter is done when its column is all PASS and
`tests/fixtures/transcripts/` has a synthetic log (marked UNVERIFIED where the format is not confirmed) with a parser test.

## Session discovery (0.15.0 ABI)
Who assigns the id decides everything:
| style | who assigns | when the kit learns it | discovery |
|---|---|---|---|
| `uuid`, `free` | the KIT (`new_session_id`), pinned before launch and written to run state BEFORE the spawn | before launch | never used; `discover_sessions` must return `[]` |
| `tool_assigned` | the TOOL | once per round, in `finalize`, AFTER the agent process group has exited | `discover_sessions(log_dir, since_epoch, until_epoch, exclude)` |
`discover_sessions` returns **every** candidate session id whose log activity lies in the round window `[since_epoch, until_epoch]` (since = round
start; until = round end; adapters may allow 1 s clock skew) and that is not in `exclude` (session ids already attributed to another run of the same
adapter in the same state dir), newest first, `[]` if none. It is pure (no writes), repeatable, and never guesses.
The kit then decides, in `core/run_lifecycle.finalize`:
- **exactly one candidate** -> assigned (`state.session_id`, record `session_id`);
- **zero** -> `session_id` stays `null`, violation `session-not-found`, `usage_known=false`, tokens/cost `null`;
- **several** -> `session_id` stays `null`, violation `session-ambiguous` (count only), `usage_known=false`; never a guess;
- **exactly one but already claimed** by another run (atomic `claim_session`, 0.16.0) -> `session_id` stays `null`, violation `session-claimed`; the claim is taken at assignment time so two concurrent runs cannot both own it. Validated live for claude-code only (which pins ids, so never discovers); `tool_assigned` discovery of the other adapters is mock-only;
- an exception inside the adapter counts as zero candidates and adds a note to the state `reason`.
Violations here are recorded in `state.violations` / `violations.jsonl` / the audit log and do not change the run's terminal state.
`discover_session_id(...)` is a convenience: the unique candidate, else `None` (zero and ambiguous are indistinguishable there).
Concurrent `tool_assigned` runs of one adapter in one log dir whose windows overlap are inherently ambiguous: the kit flags them instead of
mis-attributing usage; the `exclude` set removes ids already owned by another run, so sequential/overlap-free runs stay unambiguous.
Conformance (`session_discovery`, every adapter): kit-assigned styles return `[]`; a `tool_assigned` adapter must implement
`make_discovery_fixture(log_dir, mtime)` and pass 0 / 1 / 2 candidates, `exclude`, both window bounds, repeatability, and `discover_session_id` -> `None` when ambiguous.

## Dependency direction (0.15.0)
Core never imports `adapters`. `core/adapter_port.py` holds an injected resolver; `adapters/__init__.py` registers `adapters.get` there when it is
imported, so an entry point (`bin/*`, a deployment, a test) only has to `import adapters`. Without it core refuses with "no adapter registry installed".

## Adding an adapter
1. Read the tool's public source/docs; list every format fact with URL + date in `docs/PROVIDERS.md`; everything not
   confirmed is `UNVERIFIED`.
2. Subclass `Adapter`, register in `adapters/__init__.py`, add a `mock-agent` profile (`emit()` in `bin/mock-agent`).
3. Add a synthetic fixture + tests; `make test` must stay green (hygiene included).
