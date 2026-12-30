# R01: an empty environ of a live process is INDETERMINATE, never "gone"

Status: decided and implemented on branch `r01-indeterminate` (base <private-sha>). Scope: `core/run_lifecycle.py` launch-token scan and its
callers (`settled`, `_reconcile`/`recover`, `cancel`, `kill_token`, GC via `retention._blocked`).

## Defect

R01 identifies a spawned-but-never-registered agent ONLY by its launch token (`KIT_LAUNCH_TOKEN`, 128 random bits written to
state.json before the spawn). CI run <private-ci-run> (job ci (3.12), `test_kitp21.R01LaunchHandshake.test_crash_between_spawn_and_identity_persistence`)
failed: `settled()` returned True while the agent was running. Cause: during an `execve` the kernel shows an EMPTY
`/proc/<pid>/environ` (the new mm exists, its env range is not set up yet). `bin/mock-agent` has a `#!/usr/bin/env python3` shebang, so
every launch execs twice (env, then python3) and passes through that window. <private-sha> re-reads an empty environ up to 6 x 5 ms and
then rules the process out. 30 ms is a guess: a process whose exec takes longer under real load is still declared gone, and then
`settled()` says settled, `recover()` finalizes `lost` without killing it, and `kill_token()` skips it.

Observed on one Linux kernel only (illustrative; `scripts/r01_exec_window_probe.py --focus`, 300 real spawns of `bin/mock-agent` per run):
on <private-sha> 295-300 of 300 spawns had at least one empty read of the live agent (the cheaper raw read samples more often); with this
change 123-124 of 300 (the per-pid classifier runs inside the sampling loop, so fewer samples land in the window). The window stayed well under the 30 ms
re-read bound, with or without busy-loop processes. The tri-state classifier ruled the live agent "absent" in 0 samples; the probe of
that time could miss such a verdict (it counted one only when its own raw read lacked the token), so the count was repeated with the
corrected probe (0.25.32, 300 spawns: 532364 samples, 126 empty reads across 109 spawns, 0 "absent"). On a slow or oversubscribed CI runner it is longer, how much longer is not measured. A
time-based bound is therefore always a guess about the slowest machine.

## Options

1. **Longer or adaptive re-read (time heuristic).** Keep "empty = absent after N ms", raise N or scale it with load. Rejected: no
   value is correct on every machine, and every caller (also the common case where nothing is mid-exec) pays the wait.
2. **Close the window at the source.** Make the identity durable before the agent can run: spawn through a shim that records its own
   pid+ticks (fsync) and then execs the agent, or keep a pidfd. Removes the R01 window for the agent itself, but not for its descendants
   (they exec too) and changes the launch path of every adapter. Not chosen for this change; it is complementary, not a replacement.
3. **Track by session/cgroup.** The agent runs with `start_new_session=True`, so its session id equals its pid; a cgroup would be
   exact. A cgroup needs host configuration (out of scope, no root). Session ids need the agent's pid, which is exactly what is unknown
   in the R01 window. Kept as a possible refinement for `kill_token` (an indeterminate pid in the session of a found pid is provably ours).
4. **Tri-state scan + semantic rule + a bound taken from the run itself (chosen).**

## Chosen rule

The kit ALWAYS spawns the agent with the launch token in its environment, and every descendant inherits it unless it rewrites its
environment. So for a live process an empty or unreadable environ means "exec in flight, exiting, or the environment was replaced",
not "this is not the agent". The scan therefore returns three classes: `found` (proof: the exact token), `absent` (proof the process
cannot be this run's agent), `indeterminate` (neither). Nobody may treat `indeterminate` as `absent`; it may stop blocking only at a
bound derived from the run's own timeout.

Per-pid classification (`_classify`), first matching row wins (the environ is read first so the common case costs one read). Once any
read of this classification contained the token, the rows that rule a process out by a non-token fact about launch or session time no
longer apply to it.

| observation | class | why |
|---|---|---|
| `/proc/<pid>` gone (ENOENT/ESRCH) at any read | absent | the process no longer exists |
| zombie (`Z`) | absent | cannot run any more; its parent or init reaps it |
| kernel thread (PF_KTHREAD) | absent | never has a user environment, cannot be a spawned agent |
| PermissionError, real uid != ours (checked first: one read of `/proc/<pid>/status`) | absent | a process of another real uid: not spawned by this kit, `kill(2)` would fail with EPERM anyway |
| environ readable, non-empty, without the token | absent | readable proof of a different environment (the common case: one read) |
| a read contains `\0KIT_LAUNCH_TOKEN=<token>\0` between two `stat` reads with the same start ticks, not a zombie (the first read, or one of up to `ENV_CONFIRM_READS` = 2 bracketed re-reads) | found | proof; no clock-based rule below can overrule it |
| the token was seen, but no bracketed re-read contained it: only empty or failing reads, same start ticks | indeterminate (`empty`, `unreadable` or `error`) | the process was this run's a moment ago; one empty read is not proof that it is not |
| started more than `START_SLACK_S` (2 s) before `launch.epoch` (start ticks + boot time, the latter computed at each call as wall clock - `CLOCK_BOOTTIME`) | absent | the agent is forked after the token is recorded and descendants after the agent, so an older process cannot be either; the slack covers clock slew and tick rounding |
| its session leader exists and started more than `START_SLACK_S` before `launch.epoch` | absent | the agent is spawned with `start_new_session=True`, so the agent tree lives in a session created after the launch (or in a newer session a descendant created with `setsid`); a session id cannot be reallocated while a member uses it, so an older leader really is older. Found during implementation: without this rule an `ssh` the same user starts in a terminal after the launch (OpenSSH makes itself non-dumpable, so its environ is unreadable) would hold the run |
| environ EMPTY, real uid != ours | absent | the kit spawns under its own uid (and could not signal another uid anyway) |
| environ EMPTY, real uid == ours | indeterminate (`empty`) | mid-exec, exiting, or an environment that was cleared |
| PermissionError, real uid == ours | indeterminate (`unreadable`) | e.g. an agent descendant that exec'd a setuid/setgid or non-dumpable binary; it still carries the token and stays signalable by us |
| any other OSError on environ | indeterminate (`error`) | unknown is not absent |

Permission errors are never conflated with an empty environ: they are classified by the real uid from `/proc/<pid>/status`, and the
two cases carry different `why` labels.

Cost: a whole-/proc scan costs roughly twice the <private-sha> scan on a development machine (absolute timings not published), mostly one
`/proc/<pid>/status` read per process of another uid. Only the R01 path pays it (a run with a launch token and no recorded agent
identity); with a recorded agent the token scan is not used by `settled()`.

The bounded re-read of <private-sha> stays as a fast path (most windows close within microseconds, so the common case still returns a
definite answer), but correctness no longer depends on it.

## What each caller does with `indeterminate`

- **`settled(st)`** (R01 branch: launch token recorded, no agent identity): not settled while anything is `found`; not settled while
  anything is `indeterminate` and `now() <= indeterminate_bound(st)`. It is also not settled while a recorded proven process
  (`state.launch.proven`) runs. Every user of `settled()` (wait, cancel, send, GC through `settled_current`/`retention._blocked`)
  inherits this: the run stays unsettled, the next poll or supervision tick retries.
- **`_reconcile` (recover, wait, cancel, dependency watch):** kills the recorded group, then `kill_token`. A process proven to be the
  agent that is still running keeps the run unfinalized with no bound: its pid and start ticks are recorded in `state.launch.proven`,
  so a later call that reads it as empty or unrelated still holds the run until it exits. If only indeterminate processes remain and
  the bound has not passed, the run is not finalized either. In both cases the state stays non-terminal and `recover` reports
  `skipped-indeterminate`; the next `recover` tick (or `wait` loop iteration) retries. After the bound, with nothing proven left, it
  finalizes `lost` (or `cancelled`) and names the remaining pids in the reason, without signalling them. A pending cancel (the cancel
  marker, read after the kills) always makes it `cancelled`, never `lost`.
- **Cancel and automatic restart** are ordered by one per-run lock, `runs/<name>/cancel.lock`. `cancel` writes its marker while
  holding it (on a finished run too: `recover` may be about to restart it). `send` holds it while it checks the marker and commits
  `queued`: an explicit `send` removes the marker, `recover --restart` is refused (`restart_refused: cancel pending`). A cancel
  published first is therefore never restarted over; one published after the restart sees the new round and cancels it.
  Lock order: gc.lock -> run lock -> cancel lock; `cancel` takes only the cancel lock, so it does not wait behind a kill in progress.
- **Caller timeouts:** `wait --timeout` and `cancel` pass their deadline down. Once it has passed, reconcile stops waiting on
  indeterminate processes and does NOT finalize, bound passed or not (the wait that would justify `lost` was cut short); `wait`
  returns 7 and `cancel` 8 at about the caller's timeout. A later `recover`, or a wait with a long enough timeout, finalizes.
- **`cancel`** on an orphan whose reconcile was held back: `EXIT_UNSETTLED` with an explicit "indeterminate" message (not the
  misleading "a newer round started").
- **`kill_token(token, grace, since, expect, deadline)`:** signals every `found` pid (token re-verified per pid right before each signal;
  one whose re-verification does not confirm it is not signalled), then
  waits up to the grace period while anything is `found` OR `indeterminate` (wait-and-recheck); a pid that resolves to `found` during the
  wait is signalled in that phase. An `indeterminate` pid is signalled ONLY if it matches a recorded identity in `expect`
  (`{"pid","ticks"}`, i.e. pid AND start ticks, so a reused pid never matches). Without such a match it is not signalled: killing a
  process we cannot prove is ours is worse than leaving the run unsettled. A pid already signalled as `found` counts as such an identity
  from then on. `deadline` ends the waiting only when no identity it may signal is still running; it never shortens the kill of a proven
  one. Returns the final scan, with every still-running process that any scan of this call reported `found` kept in `found`, so the
  caller can decide.

## The bound

`indeterminate_bound(st) = launch.epoch + (timeout_s or DEFAULT_TIMEOUT_S) + settle_timeout_default()` (fallbacks for `launch.epoch`:
`round_started_epoch`, then `created_epoch`).

Why this value: the supervisor would itself kill the agent at `launch.epoch + timeout_s`; the settle grace is what the kit already
allows for a killed group to disappear. A process still indeterminate after that is far outside any exec window (sub-millisecond
measured) and no longer something the run is entitled to wait for. A forever-indeterminate process therefore holds a run unsettled for
at most `timeout_s + settle` after its launch, never forever. A `found` process still blocks without a bound (that is proof, unchanged).

## Pid reuse, zombies, races

- Indeterminate entries carry the start ticks; `expect` matches pid AND ticks; `found` pids are re-verified (token re-read) right
  before each signal. Residual: the check and `kill(2)` are two syscalls (same residual as `kill_group`, documented there).
- The `since` filter (`launch.epoch`) excludes every incarnation that existed before the launch, including a pid reused from before.
- Zombies and kernel threads are absent. A process in `do_exit` after `exit_mm` but not yet a zombie reads empty: indeterminate, and it
  resolves to absent within the same retry or the next tick.

## Limits (NOT verified / accepted)

- The exec-window length on the CI runners is not measured; the design does not depend on it.
- An own-uid process started after the launch that clears its environment (`env -i ...`) and lives long, or an own-uid setuid process
  started after the launch (e.g. a `sudo` waiting for a password in another terminal), keeps a run in the R01 window unsettled up to
  the bound. Accepted: conservative, bounded.
- At the bound, remaining indeterminate processes are not killed (not provably ours); a real agent that is still unreadable at that
  point survives. Backlog KIT-14.
- A BACKWARD wall-clock step larger than `START_SLACK_S` after the launch makes a later process of the agent tree date before
  `launch.epoch`; if it also reads empty or unreadable it is ruled "absent" (a process whose token was read in the same
  classification is not affected). Backlog KIT-15.
- `/proc` mounted with `hidepid` hides other uids completely; they are then not listed at all (consistent with the "absent" rule).
