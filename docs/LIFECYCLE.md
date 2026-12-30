# Run lifecycle (`kit-run`)

`kit-run` launches one headless agent run per **name**, tracks it to a terminal state, and writes a state file, a
schema-valid run record, a neutral trace and a validated report for every run. It is adapter-neutral (any adapter in
`adapters/`, incl. the JSON-mapped generic one) and policy-aware (the layered config of `docs/CONFIG.md`).
Code: `core/run_lifecycle.py` (stdlib only), CLI `bin/kit-run`. Verified offline on mocks only: `make e2e-run`.

```
kit-run [--state-dir D] [--config RESOLVED.json | --org F --team F --project F] <command>
  start <name> --adapter A --cwd D --task-file F [--tier TIER] [--model M] [--provider P]
        [--sandbox read-only|workspace-write|full-access] [--timeout S] [--after NAME]... [--est-tokens JSON]
        [--var K=V]... [--log-dir D] [--wait] [--json]
  send <name> <followup> [--timeout S] [--wait]      follow-up round in the SAME session (adapter resume, same cwd)
  status <name> | list | wait <name> [--timeout S] | cancel <name> [--settle-timeout S]
  recover [--restart]                                settle runs with no terminal state + orphan briefs
```
State dir: `--state-dir`, else `$KIT_RUN_STATE`, else `~/.pin-kit/run`. Config: flags above or `$KIT_CONFIG`.

## Locking protocol (0.20.0)
- **Per-run lock** (`runs/<name>/lock`, flock). Every acquirer (`send`, orphan reconcile, GC) uses `lock_run()`: after `flock` succeeds it
  compares `fstat(fd)` with `stat(path)` (device+inode); a mismatch means GC/name reuse replaced the file between open and lock, so it closes and
  retries on the new file (bounded, never proceeds on a stale inode). A vanished directory is `RunGone`.
- **GC lock** (`<state>/gc.lock`, flock). `start --after X` holds it from the dependency check until the new run's state is written; GC removal
  holds it across its dependency re-check and the rename. So a child can neither register against a target mid-removal nor be missed by GC.
  Order is always gc.lock -> run lock; GC never blocks on a run lock.
- **Cancel lock** (`runs/<name>/cancel.lock`, flock), taken after the run lock and never before it. `cancel` holds only this one while
  it writes its marker; `send` holds it while it checks or removes the marker and commits `queued`; GC holds it while removing the run.
- Run records carry `usage_by_model` ({model: buckets}); the record's cost is the per-model sum. `kit-cost --record` prices from it and **refuses**
  (exit 3) a multi-model record that lacks it. `--settle-timeout S` (cancel) is accepted by the CLI; every flag in the usage block above is parsed (test generated from this block).

## State machine
```mermaid
stateDiagram-v2
    [*] --> denied: pre-launch policy refuses
    [*] --> queued: start (policy ok)
    queued --> skipped: --after dependency not succeeded
    queued --> cancelled: cancel while queued
    queued --> running: dependencies done, agent launched
    running --> succeeded: exit ok (+ report ok / not required)
    running --> partial: report status partial, or adapter turn-limit
    running --> failed: error exit, report missing/invalid under require_report, post-run policy violation
    running --> blocked: agent printed the BLOCKED marker
    running --> crashed: killed by signal / exit >= 128
    running --> timeout: wall clock > timeout (process group killed)
    running --> cancelled: cancel (process group killed)
    queued --> lost: recover (supervisor gone)
    running --> lost: recover (supervisor gone)
    succeeded --> queued: send (round n+1, same session)
    partial --> queued: send
    failed --> queued: send
    blocked --> queued: send
    crashed --> queued: send
    timeout --> queued: send
    cancelled --> queued: send
    lost --> queued: send / recover --restart
    denied --> [*]
    skipped --> [*]
```
Terminal states: `succeeded partial failed blocked timeout crashed cancelled denied skipped lost`. `send` is refused (exit 6)
unless the run is terminal and actually started (`denied`/`skipped` runs have nothing to resume).

| lifecycle state | run-record `outcome` | meaning |
|---|---|---|
| succeeded | done | finished, report accepted (or none required) |
| partial | partial | report says partial / turn limit |
| failed, crashed | failed | error exit, crash, or a post-run policy/report violation |
| blocked | blocked | agent halted with the `BLOCKED:` marker |
| timeout, cancelled, denied, skipped | aborted | stopped or never launched |
| lost | unknown | supervisor vanished; outcome genuinely unknown (never guessed) |

## Process model (no name-based killing, ever)
`start` creates the run directory (atomic `mkdir`: first creator of a name wins), copies the brief, writes `state.json`
(`queued`), and spawns a detached **supervisor** (own session). The supervisor is the only writer of `state.json` while the run
is live: it waits for `--after` dependencies, launches the agent in **its own process group**, enforces the timeout and
cancel requests, then `finalize()`s (trace -> record -> state last; the terminal `state` write is the commit point).
Every process is identified by `pid` **+ start time from `/proc`**, so a reused pid is never mistaken for the original (identity is re-checked from `/proc` immediately before each signal; the check and `killpg` are two syscalls, so a microsecond window remains, see SECURITY-MODEL known gaps);
signals go only to a verified agent's process group (`SIGTERM`, 2 s grace, `SIGKILL`). `wait`, `cancel` and `send` share ONE settled decision (0.18.0, `settled_current`): the CURRENT state is terminal, the recorded supervisor is gone and the agent process group has no live member, re-checked after every wait; `send` refuses (exit 8) a terminal round that is not settled. `cancel` is round-stable (0.16.0): if a concurrent `send` queued a newer round while the cancelled one settled, cancel repeats against that round (bounded by the settle timeout) and otherwise exits 8, never 0 with a live round. `start` holds the per-run lock until its first state is written and `recover` ignores a state-less run dir whose brief is younger than the 15 s grace or whose lock is held. `cancel` writes a flag file (under the cancel lock, also on a finished run) that the
supervisor polls; if the supervisor is already dead, `cancel` settles the run itself. Linux-only (`/proc`); see STABILITY.

`recover` finds (a) non-terminal runs whose supervisor is dead (or never registered within 15 s), stops a verified leftover
agent group, and finalizes them `lost` (`cancelled` when a cancel is pending); (b) **orphan briefs**: a run directory with `brief.txt` but no `state.json` (crash
between the two writes) becomes a `lost` run with adapter `unknown`. `--restart` additionally resumes each reconciled run
as a new round. `wait` auto-reconciles an orphan it is waiting on. `recover` is global to a state dir; running it never
touches a run whose supervisor is alive: reconciliation (recover, wait, cancel) takes the per-run lock that `send` holds, re-reads the state under it and re-validates orphan status and round identity (rounds, supervisor, agent, round start); a stale decision against a newer round is a no-op (`recover` reports it as `skipped-live`). Run names: 1-128 chars of `A-Za-z0-9._-`, not starting with `.`, no trailing newline (`\Z` semantics); every command validates the name before building any path.

### Scheduled recover (0.12.0)
`kit-run recover --loop [--interval S] [--max-iterations N]` (`--interval` alone implies `--loop`; default 60 s, minimum 1 s) repeats
`recover` in one long-lived process until SIGTERM/SIGINT (exit 0), printing only when something was settled. Each iteration takes a
non-blocking flock on `<state>/.recover.lock` and **skips** while another recover holds it, so the loop, a cron/systemd-timer
one-shot and a manual `recover` take turns instead of racing. Operators who prefer a scheduler use the one-shot with the templates in
`docs/templates/` (systemd service/timer and crontab text; placeholders only, nothing installs them). Decision for O3: recover is
scheduled by the operator or by `--loop`; the kit installs no timer by itself.

## Retention / GC (0.12.0)
`kit-run gc [--older-than DAYS] [--keep-last N] [--max-bytes B] [--dry-run] [--prune-records] [--json]` removes **finished** run
directories (state, brief, round logs, trace, report, resolved config, a log dir inside the run dir). Limits default to the resolved
config (`retention.days`, `retention.max_bytes`), see docs/CONFIG.md "Retention". With nothing configured and no flag it refuses (exit 2)
instead of deleting everything. Selection: oldest first; `--keep-last N` keeps the newest N finished runs from *flag-driven* removal only
(a config ceiling still removes them, otherwise a flag could extend retention); `--max-bytes` is a budget on `<state>/runs` and reports
`over budget` when running/protected runs alone exceed it. Never removed: queued/running runs, a run whose supervisor/agent process is
alive, a run whose lock is held (a `send` in progress), a finished run that a queued/running run still names in `--after`/parent, a run
dir without a state file (that is `recover`'s), `violations.jsonl`, the audit log, `records/<name>.json` (unless `--prune-records`), a log
dir outside the run dir. Race protection: per run, non-blocking `flock` on the run's `lock`, state re-read under the lock, directory
renamed into `<state>/.gc-trash/` then deleted; a concurrent `send` then reports "no such run" (exit 6). One `gc` audit event (count only).
`kit-audit compact [--keep-days N] [--config F] [--dry-run]` prunes rotated audit segments older than `audit.keep_days` and writes
`audit/audit.checkpoint.json` (the chain head at the cut) so `kit-audit verify --strict` stays green; see docs/SECURITY-MODEL.md.

## Policy gate (before any launch)
Resolution: `--tier` (else `config.tier`; must be in the resolved config's tier map, docs/CONFIG.md) -> model via `adapter_models[adapter][tier]`, then `models[tier]`, or `--model`.
Provider = `--provider`, else the catalog entry of the model. Cost = `providers.cost()` on the assumed tokens
(`--est-tokens`, else `agents.estimate_tokens`, else a documented default of 20k in / 4k out); `usd_high` is checked.
Refused with **exit 3** and a violation entry per reason (`state: denied`, record outcome `aborted`, no agent started):
`adapter-not-allowed` (`agents.allowed_adapters`), `model-not-allowed`, `model-unresolved`, `provider-not-allowed`,
`provider-unresolved`, `sandbox-required` (`require_sandbox` + `full-access`), `cost-exceeds-ceiling`, and
`cost-unpriced` (`max_cost_per_run` set but the model has no verified price: **fail closed**). `send` re-checks policy.
After the run (stage `post`): `report-missing`/`report-invalid` (`require_report`), models actually seen vs `allowed_models`,
actual cost vs ceiling; any of these turn an otherwise ok run into `failed`. `model-mismatch` (requested != seen) is logged
as a violation entry; it fails the run only if the model seen is also disallowed. `secrets_policy` and `eval_gate` are enforced since 0.10.0 (docs/CONFIG.md "Enforced controls"): the gate adds the pre-launch denial codes
`eval-gate-missing`, `eval-gate-stale`, `eval-gate`, `eval-gate-misconfigured`; the scan adds post-run violations `secret-detected`,
`secret-scan-skipped`, `secret-scan-misconfigured` and, under `deny-on-detect`, the terminal state `policy_violation` (record outcome
`policy_violation`, exit 1 from `wait`). Every start/send/cancel/denial/violation/finish and each config resolution is appended to the
hash-chained audit log in `<state dir>/audit/` (`kit-audit verify`, docs/SECURITY-MODEL.md).

**Nested-dispatch guard.** The agent process gets `KIT_RUN_PARENT=<its run name>` (+ `KIT_RUN_DEPTH`, `KIT_RUN_NAME`,
`KIT_REPORT_PATH`). Any mutating `kit-run` command (`start`, `send`, `cancel`) that sees `KIT_RUN_PARENT` is refused with
**exit 4** unless the resolved config has `policy.allow_nested_runs: true` (monotonic AND: a layer cannot grant what an outer
layer denies). Read-only commands (`status`, `list`, `wait`) stay available. An allowed nested run records `parent`.
The guard is cooperative: it stops an honest agent from fanning out; it is not a sandbox against a malicious one.

## Launching
Default argv comes from the adapter (`build_argv`, or `build_resume_argv` for `send`). `agents.command` (a map
`adapter|"*" -> argv template`) overrides it: placeholders `{task} {task_file} {model} {tier} {workdir} {cwd} {session_id}
{sandbox} {name} {adapter} {log_dir} {report} {state_file} {resume} {kit_root}` plus `--var K=V` / `agents.vars`. A bare
placeholder that renders empty (`{resume}` on round 1) is dropped. The example layers use it to drive `bin/mock-agent`.
`agents.log_dir` / `--log-dir` is where the tool writes its session log (default: the adapter's `default_log_dir(cwd)` when no command template is configured, i.e. a real launch; otherwise `<run>/logs`). Session ids follow the adapter's `session_id_style` (uuid / free / tool_assigned, discovered after the round); `agents.generic_mapping`
configures the `generic-jsonl` adapter. The agent is told where to write its report via `{report}` / `$KIT_REPORT_PATH`.

## Exit codes
| code | meaning |
|---|---|
| 0 | ok / run `succeeded` |
| 1 | run ended unsuccessfully (`partial failed blocked timeout crashed cancelled lost`) — from `wait`, `start --wait`, `send --wait` |
| 2 | usage error / bad config / unknown adapter / bad tier |
| 3 | refused by policy (`denied`) |
| 4 | refused by the nested-dispatch guard |
| 5 | dependency unmet (`skipped`) |
| 6 | unknown run, name already exists, or wrong state for the operation (e.g. `send` on a live run) |
| 7 | `wait --timeout` elapsed, run still going |
| 8 | **unsettled** (0.14.0): the state is terminal (or a cancel was requested) but the supervisor has not exited / the agent group is not gone within the settle timeout; never a silent success |

### Settled-world invariant (0.14.0)
The terminal `state` write is the commit point, but the supervisor process still has to exit after it, so a command that returned on
the state alone could observe a live supervisor (found by stress: ~1-3% of cancel/timeout/resume cells under CPU load; the CI
failure of 0.13.0 on 3.10/3.12 was this, a product race, not only a test race). Contract now: **when `cancel`, `wait`,
`start --wait` or `send --wait` returns, the world matches the state file**: state terminal AND recorded supervisor incarnation
exited AND the agent's process group gone. `cancel` additionally: a non-terminal run gets the cancel flag, then it returns only
after `cancelled` is committed and settled (a run that finished by itself first returns its own state's exit code; cancelling an
already-terminal run stays idempotent exit 0, but still waits for settle). The wait is bounded by `--settle-timeout S` (cancel) /
`$KIT_RUN_SETTLE_TIMEOUT` (default 10 s); if it cannot be confirmed the command prints `kit-run: run N ... (unsettled; not
reporting success)` and exits 8. PID-reuse revalidation is unchanged (liveness = pid + /proc start time; signals only to verified groups).
`recover` already finalizes only after stopping the verified agent group. `make stress` (scripts/stress.py) runs cancel, timeout,
orphan-recover and resume cells x100 each in parallel under one busy loop per core and must report 0 failures.

### Legacy exit mapping (optional)
`kit-run --legacy-exit <command> ...` (flag anywhere) collapses the exit code for wrappers that only understand 0/1/2:
`0 -> 0`, `2 -> 2`, every other code (1, 3-8) `-> 1`. Stdout/stderr are unchanged, so the real reason is still visible; the
distinction between "denied" (3) and "still running" (7) is lost by design: use the full table above where it matters. Frozen
at 1.0 as an additive flag (`core/run_lifecycle.py:legacy_exit_code`).

## Files layout (`<state-dir>/`)
```
violations.jsonl             append-only: {ts, run, stage pre|post|guard, code, reason}
records/<name>.json          run record (schemas/run-record.schema.json); feed to kit-kpi --records
runs/<name>/state.json       lifecycle state (schemas/run-state.schema.json)
runs/<name>/brief.txt        the task as given at start (written FIRST)
runs/<name>/task.json        latest follow-up text (send)
runs/<name>/config.resolved.json   the resolved config this round ran under
runs/<name>/stdout.<round>.log, stderr.<round>.log
runs/<name>/trace.json       neutral trace via the adapter (no text, no tool args), whole session
runs/<name>/report.json      the agent's machine-readable report (schemas/report.schema.json); older rounds: report.roundN.json
runs/<name>/agent-state.json (mock only) what the agent saw
runs/<name>/cancel           cancel request flag
runs/<name>/cancel.lock      orders cancel against send and `recover --restart`
runs/<name>/logs/            default session-log dir
audit/                       hash-chained audit log (+ audit.checkpoint.json after `kit-audit compact`)
.recover.lock, .gc-trash/    scheduled-recover mutex; transient dir during `gc`
```
All JSON writes are tempfile + fsync + `os.replace`. `state.json` is validated against its schema on every write.
`cost.usd` in the record is set only when the price range collapses to one verified number, else `null` (the range is in
`state.json: cost`). Tokens/cost for lost/cancelled/timeout runs come from the partial log and are evidence, not a total.

## Known limits (honest)
Linux `/proc` only. Session ids are pinned by the kit and passed to tools that accept one; for `tool_assigned` tools (e.g. codex) the id is discovered once per round after the
agent group is gone (docs/ADAPTERS.md "Session discovery"): exactly one candidate in the round window is assigned; zero -> violation `session-not-found`,
several -> violation `session-ambiguous` and no id is guessed; either way `usage_known` is `false`, tokens/cost stay `null` and the run still completes.
When `max_cost_per_run` is set and usage is unknown the run records violation `usage-unknown` (the ceiling could not be checked; the state is unchanged). claude-code's `--resume` argv has been run live (0.8.0+, incl. after a timed-out round in 0.11.0); every other adapter's resume shape is UNVERIFIED (docs/ADAPTERS.md). A supervisor killed together with the host leaves the agent running until `recover`.

## Launch handshake, recover lock, destructive defaults (0.21.0)
* **Launch token (R01).** Before the supervisor spawns the agent it writes `state.launch = {token, epoch}` (128 random bits) durably, then passes the token to the agent in `KIT_LAUNCH_TOKEN`. If the supervisor dies after the spawn but before `state.agent` is persisted, `recover` finds the agent ONLY by that recorded token (`/proc/<pid>/environ`, exact match, never by name or command line) and kills it before committing `lost`; `settled()` is false while a token-bearing process of a run with no recorded agent identity still exists, and a process once proven to be the agent keeps the run unfinalized until it exits (`state.launch.proven`). **Indeterminate (since the R01 hardening, docs/R01-INDETERMINATE.md):** a live own-uid process started after the launch whose environ is empty (an `execve` in flight) or unreadable is neither found nor absent; `settled()` stays false, `recover` reports `skipped-indeterminate` and retries on its next tick, `cancel` exits unsettled, and `kill_token` signals such a process only if it matches a recorded pid+start-ticks identity. The hold ends at `launch.epoch + timeout_s + settle timeout`; then the run is finalized and the remaining pids are named in its reason, unsignalled. `wait --timeout` and `cancel` return at about their own timeout and never finalize a run whose wait they cut short. Limit: a descendant that scrubs its environment escapes the token (documented in KNOWN-LIMITATIONS style: cooperative, same user).
* **`recover` is serialized (R15)** on `<state>/.recover.lock`: the one-shot CLI WAITS for another recover to finish (then finds the runs already reconciled); `--loop` iterations skip while it is held. `--restart` resumes a run only when THIS call performed the reconciliation, never because it observed a terminal state another caller produced, and never a run with a pending cancel (the cancel marker makes reconcile finalize `cancelled`, and the restart checks it again under the cancel lock).
* **GC (R03):** each planned removal carries the run's `generation`, `rounds` and `ended_epoch`; under the run lock, immediately before the rename, a run that was resumed/re-completed since the plan (round or end time changed) is skipped.
* **Destructive commands default to a dry run (R02):** `kit-run gc` and `kit-audit compact` only delete with `--yes`. Every numeric flag of every `bin/` tool is parsed by `safety.parse_number` / `parse_int` (docs/ENGINEERING-GUARDS.md): NaN, inf, negative, hex, `1e999`, whitespace/sign prefixes, and empty values are usage errors (exit 2).

## Supervisor launch fence, operational values, strict argv (0.22.0)
* **Launch fence (F01).** Every queued round gets a fresh `state.round_token`, handed to the supervisor on its command line. `supervise()` registers itself UNDER the per-run lock and only if the state is still `queued`, has no `supervisor`, and carries the same `round_token`; otherwise it exits 0 without touching state, spawning an agent or finalizing. So a supervisor that was delayed past `recover` committing `lost` (or past a newer round) can never resurrect the run. `send` releases the run lock before waiting for registration.
* **Operational vs display values (F12).** `runs/<name>/operational.json` (0600) holds the REAL `cwd`, `log_dir` and `vars`; `state.json`, records and violations hold redacted display labels (identical when nothing is secret-shaped). Launch, send and recover read the operational copy; runs written before 0.22.0 fall back to the state fields.
* **Strict argv (F15).** Every `bin/` tool validates its command line before acting (`core/argv.py`): a valued flag without operand, an unknown `--flag` or a repeated valued flag exits 2. `kit-run` additionally checks the flag against the command (`gc --json` ok, `gc --timeout` refused). `--` ends option parsing.
* **Terminal-state guarantee (F05):** `finalize` always commits a terminal state; a record that fails validation is skipped and recorded as `state.record_error` + violation `record-invalid`.
