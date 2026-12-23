# Real-agent validation (0.8.0; breadth across tiers added in 0.11.0)

> Provenance: these runs were made by the maintainers before this repository existed (project's private history, not
> reproducible here). Run ids, session ids, token counts, costs and timings from those runs are NOT published; where a number appears it is labelled
> invented and only shows the shape of the evidence.

Until 0.8.0 every run in this repo was a `mock-agent`. This document records the first runs against a live agent CLI, what
they found, and how to repeat or extend them. Evidence = a real CLI driven by `kit-run` itself, cheapest tier, trivial tasks,
8 real runs in total. Provider access came from the operator's environment; nothing about it is stored here.

## What ran (adapter `claude-code`, model tier haiku, `make real-smoke`)
| case | what it proves | result |
|---|---|---|
| a. `start --wait` | shell `echo` + file write; state `succeeded`, schema-valid record, trace parsed from the **real** transcript, pinned haiku in `models_seen`, tokens > 0, trace token totals **equal** the tool's own stdout `result.usage` (exact match on all 4 buckets) | PASS |
| b. `send` (resume) | same session id, `rounds == 2`, follow-up read the earlier file and wrote its content, trace grew across rounds | PASS |
| c. `--timeout 20` | task `sleep 2xx`; state `timeout`, process group gone, no process left carrying the task's sleep marker (/proc scan) | PASS |
| d. policy deny | disallowed model -> exit 3, state `denied`, no agent/supervisor, no stdout log, the tool's per-cwd session dir never created | PASS |
| e. tier-smoke core | `core/tier_smoke` driving the real CLI with a `{uuid}` session id; expected model == model in the real transcript | PASS |
Note: the brief's name `timed_out` is `timeout` in the kit's lifecycle vocabulary (`docs/LIFECYCLE.md`).
Runs were: 1 exploratory (`kit-run start`), 4 for the first full `make real-smoke`, 1 re-run of case c after fixing the
assertion's state name, 2 for a re-run of a+b after adding the stdout cross-check = **8**. Final run evidence is printed by
the script (session ids, tokens, tool histogram); state dirs are under `/tmp/kitreal2/run-*` and are disposable.

## What failed and was fixed (real-vs-mock discrepancies)
1. **Session id format** (found by the first real `kit-run start`: stderr "Invalid session ID. Must be a valid UUID."). The
   lifecycle built `<name>-<hex>`; the mock accepted anything. Fix: adapter capability `session_id_style`
   (`uuid|free|tool_assigned`), lifecycle generates per style, readable name stays in state only. The claude mock profile now
   rejects non-UUIDs like the real CLI, so this bug class cannot hide again (conformance check `session_id_style_valid`).
2. **Transcript location**: the real tool writes `<tool home>/projects/<cwd with non-alphanumerics -> '-'>/<id>.jsonl`;
   the kit looked in its own `<run>/logs`. Fix: `Adapter.default_log_dir(cwd)`, used when no command template is set (real
   launch). Templates (mocks) keep the kit-owned dir.
3. **`tool_assigned` ids** (codex: no pin flag): mock-only support, `discover_session_id` newest-rollout heuristic; also
   `render_command` now drops `--flag` + empty placeholder together.
4. `tier_smoke` could not drive a UUID-only tool nor run in the target cwd: added `{uuid}` and `dispatch_in_cwd`.

Checked against the real format and found **already correct**: usage counted once per message id (the same id repeats on
every content-block line), non-message record types ignored, tool_use/tool_result pairing, stream-json stdout (not parsed by
the kit; only exit code and the BLOCKED marker are used), `--permission-mode acceptEdits` allowed the shell and write tools.
Regression tests: `tests/test_real_format.py` (hand-written synthetic fixture in the observed shape, plus a `claude` shim
that validates the id, writes to the per-cwd dir and requires `--resume`). No real transcript text is stored.

## Still UNVERIFIED (claude-code) — as of 0.8.0 (historical)
Superseded: cancel, bad-model failure, `--after` (0.9.0) and sonnet/opus, `recover`, send-after-failure (0.11.0, below) are now verified; the current list is "Still UNVERIFIED after 0.11.0" at the end of this file.

## Other adapters (all UNVERIFIED live)
| adapter | session id | known gap before a first live run |
|---|---|---|
| codex | `tool_assigned` | `exec resume` shape, rollout location (`CODEX_HOME`), discovery heuristic, exit codes |
| gemini-cli | `free` (assumed) | whether a session id can be pinned at all; log location; the 8-char filename id |
| aider | `free` | log file naming flag; resume (aider has none: default `build_resume_argv` is a guess) |
| opencode | `free` (assumed) | export vs event stream; session id flag; resume |

## Running it
```
KIT_REAL=1 make real-smoke                  # claude-code (default); without KIT_REAL=1 it prints SKIP and exits 0
KIT_REAL=1 python3 scripts/real_smoke.py --only cd     # rerun chosen cases (a-h); b needs a
```
Costs real tokens (about 7 trivial haiku runs, a few cents). Exit 0 = all PASS, 1 = a FAIL, 2 = BLOCKED (CLI missing or
unknown adapter). Work dir: `$KIT_REAL_BASE` (default `/tmp/kitreal2`, else a temp dir). Authentication is whatever the CLI
already has in the caller's environment; the script never reads, prints or sets it.

### Template for another adapter (codex, gemini-cli, aider, opencode)
1. Install and authenticate the CLI as the operator. Pick its cheapest model; check the catalog price first (`kit-cost`).
2. Add an entry to `PROFILES` in `scripts/real_smoke.py`: `cheap_tier`, `cheap_model`, a `denied_model` that is a different
   model from the policy's allow-list, `provider`, and the tool names the adapter reports for shell/write.
3. `case_e` currently hard-codes the claude argv; give the new adapter's argv (from `adapter.build_argv`) there, keeping
   `{uuid}` only if its `session_id_style` is `uuid`.
4. Run `KIT_REAL=1 make real-smoke ADAPTER=<name>`. For every FAIL: capture the tool's stderr from
   `<state>/runs/<name>/stderr.N.log`, write a **synthetic** fixture in the observed shape (never paste real transcript
   text), fix the adapter, and make the mock reject what the real tool rejected.
5. Update the "Still UNVERIFIED" list and `docs/STABILITY.md` from evidence only.

## 0.9.0 additions
Case (c) is now timeout 3 s with a precheck (SKIP unless the measured minimum real round >= 2x the timeout). Cases (f) cancel a running agent, (g) invalid model id (observed: CLI exits 1 -> kit state `failed`, exit 1, record outcome `failed`; the provider must be passed explicitly), (h) `--after` ordering. Work dir default is now `/tmp/kitreal3`.

## 0.11.0 breadth: tiers, orphan recover, send after a failed round
Driven by `scripts/real_smoke.py --tier haiku|sonnet|opus [--only cases]` (`make real-smoke TIER=sonnet ONLY=abe`) and the new
`scripts/real_live2.py`. Evidence for each case was the run dir and the agent session id (not published; see the provenance note).
Pinned model (`models.<tier>`) vs `models_seen` from the **real transcript**: identical in every run below (`model_mismatch` false);
trace token totals equal the tool's own stdout `result.usage` on all four buckets in every case (a).

| tier | case | result | observation |
|---|---|---|---|
| haiku | a start --wait | PASS x3 | state `succeeded`, record valid, cost estimate recorded |
| haiku | b send/resume | PASS x2 | same sessions, rounds=2, turn count grew across rounds |
| haiku | c --timeout 3 | PASS x1 | precheck passed (min real round >= 2x timeout); pgid gone, no leftover marker |
| haiku | d policy deny | PASS x1 | exit 3, no spawn, no session dir |
| haiku | e tier-smoke core | PASS x2 | expected model == transcript model, token totals > 0 |
| haiku | f cancel running | PASS x1 | record outcome aborted |
| haiku | g bad model id | PASS x1 | kit exit 1, state failed, tool exit 1, record outcome failed |
| haiku | h --after | PASS x1 | the dependent run started only after the first ended |
| haiku | orphan recover (live) | PASS | see below |
| haiku | send after failed round (live) | PASS | see below |
| sonnet | a start --wait | PASS x2 | state `succeeded`, record valid, cost estimate recorded |
| sonnet | b send/resume | PASS x2 | rounds=2, turn count grew across rounds |
| sonnet | e tier-smoke core | PASS x2 | claude-sonnet-5-5 == transcript model |
| opus | a start --wait | PASS x1 | state `succeeded`, record valid, cost estimate recorded |
| opus | e tier-smoke core | PASS x1 | claude-opus-5-5 == transcript model |
Not run on sonnet/opus by design (budget, same code path as haiku): c, d, f, g, h; opus b. The brief's "haiku twice in full" and
"sonnet core cases 3 times" did not fit its own real-run budget (<=14 haiku, <=6 sonnet, <=2 opus) once the live checks were
added: haiku = 1 full pass (8 runs) + a,b,e again (3) + live checks (3) = 14; sonnet = a,b,e twice = 6; opus = a,e = 2.

**Orphan recover (live, haiku):** a real run executing a unique `sleep` was started; only the kit supervisor was killed with
SIGKILL, by the pid in `state.json` (never by name). Observed: state stayed `running` and the agent process group stayed alive
(orphan); `kit-run recover` settled it as `lost` (outcome `unknown`), the agent group was stopped, no process carried the
marker afterwards, `kit-run wait` returned exit 1 for the lost run, the run record validated (outcome `unknown`).
**Send after a failed first round (live, haiku):** round 1 killed by `--timeout 3` (state `timeout`); `kit-run send` resumed the
**same** real session id, round 2 `succeeded`, `rounds == 2`, the follow-up's file was written, record valid.

**Real-vs-mock discrepancies found in 0.11.0: none.** Every case passed on first execution against the real tool; the only code
change was tooling (`--tier`, `real_live2.py`). Therefore no new regression test was needed beyond `tests/test_real_format.py`.
This is a statement about the cases listed, not about the tool in general.

## Still UNVERIFIED after 0.11.0 (claude-code)
`read-only` (plan) and `full-access` modes; `--fork-session`; compaction in long sessions; cases c/d/f/g/h on sonnet and opus;
opus resume (b); provider-reported cost vs `kit-cost` estimate; non-Linux; hooks inside a real agent session (docs/HOOKS.md:
the exit-2 convention is documented by the tool, not re-verified here); every other adapter.

## 0.19.0 physical validation (local processes, mock-agent only, no network, no real agent)
Run on a Linux development machine (Python 3.12). Commands are in the repo so a reviewer can re-run them: `make dist` (builds the wheel and runs
`scripts/installed_validation.sh` against it), `make physical` (`scripts/physical.py audit|races|pidforge`).

**1. Installed wheel, clean venv, neutral cwd, PATH = venv/bin + system only** (`scripts/installed_validation.sh dist/pin_kit-0.19.0-py3-none-any.whl`):
```
installed-validation: 27 checks PASS
```
The 27 checks (each printed `PASS n <description> [command]`): core imported from the venv's site-packages; `resources.script('mock-agent'|'kit-run')`
resolves under the venv prefix and `generic_mapping_path()` under site-packages (relocated resource lookup); `kit-conformance` from the installed copy
(`CONFORMANCE OK`); `kit-run start --wait` (ok scenario), `kit-validate-record`, `send --wait` (rounds=2, succeeded), `start` + `cancel` of a hanging run
(state `cancelled`), `start --timeout 2 --wait` (exit 1, state `timeout`), supervisor SIGKILLed by its recorded pid then `kit-run recover` (state `lost`);
`kit-config validate|resolve`, `kit-init`, `kit-gate` (deny: no result; deny: unresolved model; record; allow with a fresh pass), `kit-audit verify --strict`,
`kit-hook-deny-tools` (`{"allow":[]}` -> exit 2; `{"allow":["Bash"]}` -> exit 0), `kit-hook-secret-scan` (synthetic secret shape -> exit 2), `kit-cost --list`.

**2. Audit contention** (`python3 scripts/physical.py audit`): 8 writer processes x 200 appends + 2 rotator processes, rotation size 4096 B:
```
audit-contention: writers=8 x 200 appends, rotators=2, segments=401, lines=1600 (want 1600), seq 1..1600 contiguous=True, strict verify ok=True, nonzero exits=[], 68.6s -> PASS
```
Zero lost events, zero duplicate/missing seq, strict chain verification OK across 401 segments.

**3. Concurrent lifecycle races** (`python3 scripts/physical.py races --n 200 --workers 12`): per iteration a real hanging mock run, then 8 REAL
`kit-run` processes at once (cancel x2, send, recover, recover --restart, gc, gc --dry-run, status), under CPU-burning processes (one per core):
```
races: iterations=200 workers=12 cpu_burners=<one per core> concurrent-commands/iter=8 (cancel x2, send, recover, recover --restart, gc, gc --dry-run, status) failures=0 27s -> PASS
```
Invariants checked after each iteration (after a converging `cancel`): every exit code in {0,1,3,5,6,7,8} (no traceback/usage error), state file schema-valid,
terminal state => supervisor dead and agent process group gone, `audit verify --strict` OK, no command hung. No stray `mock-agent` left afterwards. This is
200 iterations of one interleaving family, not exhaustive; it found no violation.

**4. PID-identity re-check with a forged start-time** (`python3 scripts/physical.py pidforge`, real /proc):
```
pidforge: real={'pid': 41000, 'ticks': 5000000} forged={'pid': 41000, 'ticks': 5000007} -> kill_group(expect=forged) left the process ALIVE (correct)
pidforge: _still_ours(forged)=False _still_ours(real)=True
pidforge: kill_group(expect=real) -> process terminated (correct)
pidforge -> PASS
```
(pid and tick values above are invented; the real run printed the live process's values.)
A recorded identity whose start-time does not match the live pid is never signalled. **Residual, still UNVERIFIED:** the identity check and `killpg()` are two
syscalls; a process group that dies AND whose pgid is reused inside that window cannot be excluded (no pidfd on the supported baseline), and a real pid wrap
was not produced. **Also UNVERIFIED:** real power loss (fsync/rename ordering is mock-tested only), non-Linux hosts, Python 3.9.
