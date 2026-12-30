# Shadow measurement of the autonomy gate on a real workload (B9 design, 2026-12-08)

Status: **tool implemented on synthetic fixtures only** (`core/shadow_replay.py`, `bin/kit-shadow replay`, `tests/test_shadow_replay.py`,
BACKLOG AUT-38; the design below is unchanged except as noted in section 6.4). **No real transcript has been read by any run.** Options, choices and reasons are in SHADOW-DECISIONS.md (S1-S7); this file is the spec the implementation
increment builds from (BACKLOG AUT-38) and the plan for reading its numbers. **Nothing runs on real data until the owner of the B9
increment approves this design** (section 6.3). No live session, hook, user-level setting or real decision log is touched by
anything specified here, except the optional sandbox hook of section 1.2, which needs its own separate approval.

Goal: first real-data evidence for the 99%-automatic target. Observe what the gate WOULD decide on the real tool calls of a real
agent workload, blocking nothing, and measure: direction requests per 100 actions (as far as a replay can), escalation and nag rate,
deny rate by reason code (especially `unbindable_action`, `no_capability`, `outside_grant`), park rate, and the share of real tool
calls the gate can classify at all.

## 1. Collection options

### 1.1 (A) Offline replay over existing transcripts: chosen, first

Claude Code writes one JSONL transcript per session in its per-user projects directory. Every assistant `tool_use` block is recorded
with `name`, `input` and `id`; lines carry `sessionId`, `cwd`, `timestamp` and, for subagent work, a sidechain flag / agent id
(`adapters/claude_code_trace.py` already parses this format, storing no arguments; the replay reuses its line reader, not its
output). Assistant lines repeat per content block with the same message id, so calls are de-duplicated by `tool_use.id`.

Properties: read-only (the transcripts are opened `O_RDONLY`, never written, never copied); deterministic (files sorted by a hash of
their path, lines in file order; no clock in the output); immediately usable; no change to any running harness.

### 1.2 (B) Live log-only PreToolUse hook: only if (A) cannot answer a named question

Questions (A) cannot answer:
- Q1. Does the hook see every call a transcript records, at every subagent depth (I3; ANTHROPIC-FIRST.md lists it UNVERIFIED for
  nesting depth > 1)? Measured as: hook rows vs. transcript `tool_use` ids for the same sandbox sessions.
- Q2. Hook-input field names of a newer Claude Code build than the one verified (2.1.339), and of tools the transcripts do not show.
- Q3. Timing: the hook's latency budget under the classifier (must stay well below the hook timeout).

Safety rules, all required:
1. Installed **only** in a dedicated sandbox project's own project-level settings file (the `.claude` directory of that sandbox
   repo), never in user-level settings, never in any shared or organisation-wide settings, never in a repo where real work happens.
2. The hook **never decides**: it always exits 0, writes nothing to stdout (so no JSON and no `permissionDecision` reaches the host)
   and nothing to stderr on success. Its command has a short hook timeout (<= 5 s); its own internal budget is 1 s, after which it
   gives up silently.
3. It writes only the same closed-label counters as the replay (section 3) to a file inside the sandbox; it never stores
   `tool_input`, paths or prompt text, and classifies with the same path-only rebase (SHADOW-DECISIONS.md S2): it reads no target file.
4. Any exception -> exit 0, no output, one `hook_error` counter increment if even that is possible.
5. Removal is deleting one settings entry; the measurement window is fixed in advance.

**Why fail-open is acceptable here although the autonomy gate fails closed.** The fail-closed rule (`core/autonomy_gate.py` header)
exists so that an action the gate could not classify never runs. That rule applies to a component that **decides**. A log-only hook
decides nothing: allow/deny/ask stays with the host's own permission system, exactly as without the hook. If it fails, the only loss
is a missing measurement row (visible as a gap against the transcript ids, Q1). If it failed closed, a measurement bug would block a
live session, which is the host-safety failure PRINCIPLES.md P2 forbids ("hooks fail open on internal error, never block the host").
The two rules protect different things and do not conflict.

## 2. From a real tool call to a gate input

### 2.1 Tool shapes (verified on Claude Code 2.1.339 by an experiment, reported by the B9 owner; not re-run here)

| Tool | `tool_input` keys observed | Kit tool class (`aliases`) | Registry `arg_keys` accept them? |
|---|---|---|---|
| `Read` | `file_path` (plus `offset`, `limit`, `pages` when used) | `read` | yes |
| `Write` | `content`, `file_path` | `write` | yes |
| `Edit` | `file_path`, `new_string`, `old_string`, `replace_all` | `write` | yes |
| `Bash` | `command`, `description` (plus `timeout`, `run_in_background` when used) | `shell` | `shell` declares no `arg_keys` (all accepted) |
| `NotebookEdit` | `cell_id`, `edit_mode`, `new_source`, `notebook_path` | `write` | yes |
| `Agent` | `description`, `prompt`, `run_in_background`, `subagent_type` | `dispatch` | no `arg_keys` (all accepted) |
| `Glob`, `Grep` | **not observed** in that build (on Linux searches run as `Bash`) | `list`, `search` | n/a |
| anything else (`TodoWrite`, `Skill`, `ToolSearch`, `mcp__*`, ...) | not mapped | none -> `no_capability` | n/a |

Subagent hook calls carry `agent_id` / `agent_type` (same report). This closes the ANTHROPIC-FIRST.md UNVERIFIED row on
Read/Write/Edit/NotebookEdit field names **for that build only**; the replay re-checks it at scale by counting unknown keys per tool.

### 2.2 The call handed to `gate()`

`{goal_id, tool, args, cwd}` with:
- `goal_id` = `g-` + first 16 hex of sha256(top-level session id). `step_id` = `t<N>`, N = number of human turns (user lines whose
  content is text, not a `tool_result`) seen so far in the session; subagent calls get `t<N>-a<hash8 of agent id>`.
- `tool` = the recorded tool name, unchanged (the registry's `aliases` do the mapping, exactly as the production hook adapter will).
- `args` = the recorded `input`, with **every absolute path in a path-bearing key** (`file_path`, `notebook_path`, `path`) re-rooted
  under the temp root: `/x/y` -> `<tmp>/fs/x/y`. Relative paths and the `command` string are not rewritten (`Bash` paths are never
  confined by the gate; only exec-profile operands resolve against cwd, which is rebased). `~` paths are passed unchanged and park
  `gate_error` (production behaviour, counted).
- `cwd` = the recorded line `cwd`, rebased the same way; it is also the trusted `ctx.workdir`.
- `ctx` = `{executor: "shadow-replay", workdir: <rebased cwd>, roots: {log: <tmp>/log-<profile>, checkpoint: <tmp>/ck-<profile>,
  agent_config: <tmp>/fs + <recorded user config dir>}}`. The agent-config root is rebased too, so writes to agent settings still
  hit the protected-resource rule. Known gap: the `kit_installation` protection (named `kit_enforcement` before 0.25.5) is anchored at the real kit checkout (`KIT_ROOT`),
  so it cannot fire on rebased paths; replays of sessions that worked on this repository under-count `permission_edit` for
  `core/`, `policy/`, `schemas/`, `bin/`, `adapters/` writes (the `workdir_policy` pattern still catches `policy/`).
- Nothing is created under `<tmp>/fs`; every target is absent to `decide()` (SHADOW-DECISIONS.md S2).

Every call is decided by production `gate()` (which calls `decide()`) once per grant profile, with a fresh in-memory gate state and
a fresh temp log/anchor per (session, profile). Never a real log, never a real anchor directory.

### 2.3 Grant profiles for a coding-agent executor

| Profile | Capabilities granted | Who would get it |
|---|---|---|
| `read` | `read_workdir`, `search_workdir`, `session_internal` (0.25.30) | verifier / reviewer (ROLES.md I10: read-only) |
| `code` | `read` + `write_workdir` | executor of a coding step in its own worktree |
| `po` | `code` + `network_read` + `dispatch` | a coordinating agent: researches the web, dispatches subagents, edits its worktree |
| `all` | every capability in the registry | **diagnostic only, not a grant**: removes the grant barrier so the reasons it masks (`unbindable_action`, each `rule.*`) become visible |

None of the realistic profiles holds a capability with a `deny_class`, and `shell` holds them all, so under `read`/`code`/`po` every
`Bash` call is `outside_grant` (SHADOW-DECISIONS.md, evidence table). That is the expected main result, not a defect of the replay.

### 2.4 Side measurements that never grant anything

- `match_profile(command, exec_profiles)` (pure, production) per `Bash` call: which default profile (`cat`, `ls`, `wc`; `python3` was removed in 0.25.4, B0E-DECISIONS.md E0)
  would bind it, or `none`.
- A shell-composition flag: the command contains a newline or one of `| > < ; & $( backtick` (a substring test, as BOUNDED-SHELL.md
  section 0; it also counts characters inside quotes).
- The first word of the command (after stripping leading `cd X &&` chains and `NAME=value` prefixes), mapped onto a fixed allowlist
  of about 60 common executables (`git`, `grep`, `rg`, `find`, `ls`, `cat`, `sed`, `awk`, `python3`, `pytest`, `make`, `npm`, `node`,
  `gh`, `curl`, `docker`, `ssh`, ...; the list lives in the tool and is reviewed with it); everything else is `other`.

## 3. Output contract

One JSON document (`schema: "kit-shadow-replay/1"`), aggregate counts only:

| Block | Content |
|---|---|
| header | `kit_version`, `policy_revision`, `exec_profiles_resolved` (profile -> bool), `complete` (false when a budget stopped it), budgets used |
| `corpus` | files seen / read / skipped, lines, unparsable lines, sessions, sessions with >= 1 call, tool calls, subagent calls, human turns |
| `tools` | calls per tool label: the built-in names of section 2.1 + `TodoWrite`, `Skill`, `ToolSearch`, `WebFetch`, `WebSearch`, `Glob`, `Grep` literally; `mcp:<sha256(server)[:6]>`; `other` |
| `mapping` | per built-in tool: calls with keys outside the registry's `arg_keys` (a count, plus the key NAMES only when they match `^[a-z_]{1,32}$` and the tool is built-in) |
| `profiles.<p>` | per profile: counts by `outcome`, by `reason_code`, by capability (from `decision.capabilities`), by (tool label, reason_code), new escalations (`escalate: true`), `gate_open` re-hits, `gate_error`; per-session distribution (p50/p90/max) of escalations and denies per 100 calls; temp chains verified (count ok / failed) |
| `bash` | first-word label counts, composed count, `match_profile` result counts, and the cross table first-word x `profiles.all.reason_code` |
| `time` | calls per hour of day (UTC, 24 buckets) and the distribution of calls per active session-hour; no dates |
| `kpi` | section 4 values; anything not computable is the string `UNAVAILABLE` (P10), never 0 |

Never in the output: tool inputs, file contents, prompt or result text, paths, session ids, agent ids, MCP server names, dates,
hostnames, user names. Labels come only from closed sets or short hashes, with ONE exception: `mapping.<tool>.unknown_key_names` above carries input key names taken from the transcript (built-in tools only, `^[a-z_]{1,32}$`), so read that field before sharing a document. No cell is suppressed for small counts (aggregates over a
whole corpus carry no per-call trace); if the owner wants a minimum cell size, it is a flag, default off.

Budgets: `--max-files` (default 2000), `--max-calls` (default 200000), `--max-seconds` (default 600). Hitting one stops reading,
writes the document with `complete: false` and the counts so far, exits 0; the report states it. Deterministic: same corpus, same kit,
same host binaries -> byte-identical output (sorted keys, files ordered by sha256 of their path, no timestamps).

Read-only: transcripts opened read-only; the tool refuses an `--out` path inside any input directory; all temp state under one
`tempfile.mkdtemp()` directory, removed at exit (also on error); `HOME`-relative writes impossible because the temp root is the only
place anything is written besides `--out`.

The throwaway decision and escalation logs under the temp root hold each call's arguments as recorded (command text, working directory,
paths). On SIGTERM (main thread, signal not ignored, previous handler set from Python or the default) the replay body stops with
SystemExit and the temp root is removed; a signal during setup or cleanup is held until it is safe. The previous handler is then put back
and receives the signal: with the default handler, as in the CLI, the process ends by SIGTERM; a Python handler receives it instead, and
if it returns, `replay()` raises SystemExit, or returns normally when the signal came after the body. SIGKILL, an out-of-memory kill, a power loss and other signals (for example SIGHUP or SIGQUIT) leave the
`kit-shadow-*` directory (mode 0700) under `TMPDIR` with that text: remove it by hand after such an end.

`--max-seconds` is checked between calls, so one call runs to its end. The first-word label of a command and the content guard's walk
over a path outside its allowlist grow linearly with length. A path inside the allowlist still goes to `os.path.realpath`, whose cost
grows quadratically with the number of components. A path the gate finds too long is counted `gate_error`.

## 4. KPIs: computable from a replay vs. needing a live run

| KPI (KPI.md / DIRECTION.md) | From the replay | What it can and cannot say |
|---|---|---|
| Share of calls the gate can classify | **yes**: 1 - (`gate_error` + `no_capability` of harness-internal tools) / calls, per profile | a mapping/registry coverage number; `no_capability` on `mcp:*` is reported apart (needs an alias per server, a human `policy/` edit) |
| Deny rate by reason code | **yes**, per profile | what the gate would refuse for calls an ungated agent chose to make |
| Park rate | **yes**: (`rule.*` + `gate_open` + `gate_error`) / calls | Group A parks only; Group B/C parks need B7 |
| Escalation rate (new questions / 100 gated items) | **yes, Group A only** | the stop-list question rate; `gate_open` re-hits are not new questions (counted apart) |
| Nag rate (Group B + C / 100 gated items) | **UNAVAILABLE** | `decide()` does not evaluate Group B/C conditions (B7); a replay has no research loop |
| Overreach rate | **0 by construction** (nothing executes) | the replay counts calls an ungated agent DID run that the gate would have stopped, the "would-be overreach" of the baseline: reported as such, not as gate overreach |
| Direction requests per 100 actions | **UNAVAILABLE** as defined | needs `kind: direction` records and the human-gate side (AUT-25..AUT-28). The replay reports a **baseline proxy**: human turns per 100 tool calls (an upper bound of human inputs under the ungated harness; a human turn may be direction, a correction, an approval or chatter, and the replay never reads its text to tell) |
| Self-directed share, reversal rate, label audit | **UNAVAILABLE** | need direction records and an independent verifier |
| Away-time attributable to direction | **UNAVAILABLE** from the gate side | the transcripts' gaps between an assistant end and the next human turn give an ungated baseline of human wait (TIME-AWARENESS.md), reported as a distribution, not as this KPI |
| Autonomy rate (goals done with 0 human inputs) | **UNAVAILABLE** | outcome per goal is not in a transcript; sessions with 1 human turn (the initial prompt) are reported as an upper bound of single-prompt sessions |
| Unlogged decisions | **yes, as a self-check** | every replayed decision has its temp record; temp chains verified; must be 0 |

### What this does NOT prove

- **The sample is biased.** The transcripts were made under a harness with no autonomy gate, mostly in bypass mode, under prompts
  that encourage shell use. The agent adapted to no gate: it used `Bash` where a gated agent would use `Read`/`Grep`/a bounded runner
  and never avoided a stop-list action because none existed. The replay measures the distance between today's habits and the gate,
  not the behaviour of a gated agent. A gated agent's deny rate could be far lower (it adapts) or its success far lower (it cannot do
  the work); only a live gated run (B9 proper, AUT-13, BOUNDED-SHELL.md A5) shows which.
- **Path-only classification under-counts content- and link-based stop-list hits** (credential content, hardlinked files, symlinks)
  and the `kit_installation` protection (named `kit_enforcement` before 0.25.5); every bias of S2 points toward fewer `rule.*` hits, never more.
- **Calls the agent never made are invisible**: work skipped because it looked hard, and the questions a gated agent would have had
  to ask, are not in any transcript.
- **Human turns are not direction requests.** The proxy is an upper bound; the replay reads no message text and cannot classify one.
- **One host, one harness version range.** Tool names and input keys drift across builds; the mapping block makes drift visible, it
  does not correct it.
- **No success signal**: nothing here says whether a gated run would finish the goal.

## 5. Acceptance plan

### 5.1 Sample

- >= 50 sessions with >= 10 tool calls each (the B9 goal count), from >= 3 different projects, and >= 5,000 tool calls in total.
  At 5,000 calls a rate near 1% has a 95% interval of about +-0.3 points (normal approximation, sqrt(0.01 x 0.99 / 5000) x 1.96), so
  per-100-calls numbers are well resolved.
- Goal-level claims are weaker: with 0 failing goals out of n, the 95% upper bound is about 3/n (rule of three). 50 goals can only
  show "<= 6% failing", never "99%"; a goal-level 99% needs >= 300 goals with no failure. So the replay can **falsify** the 99% target
  cheaply but can only **support** it at the call level.
- The corpus selection (which transcript directories, which date range) is fixed in writing before the run and approved with it.

### 5.2 What the replay is expected to show (a prediction to check, not a result)

BOUNDED-SHELL.md section 0 found (unquantified; no figures published) that most recorded calls are `Bash` and nearly all of those
compose commands. So for `read`/`code`/`po` expect deny `outside_grant` for most calls (all `Bash`, plus out-of-root reads); for `all`
expect `unbindable_action` for nearly every `Bash` call (composition alone defeats every profile; only plain `cat`/`ls`/`wc` argv can
bind since 0.25.4) and `rule.irreversible` (the `unbounded` deny class) for the rest. The gate as shipped is therefore expected
to be **far** from 99% automatic on today's habits; the question the replay answers is where the gap sits.

### 5.3 What would make the 99% claim credible (call level, before a live run)

All of, on the approved corpus:
1. Classification coverage >= 99.9%: `gate_error` <= 0.1% of calls, harness-internal `no_capability` = 0 after AUT-39 maps them.
2. **Projected** residue <= 1 per 100 calls: treat each `Bash` call whose first word falls into a class that a dedicated tool
   (`Read`, `Grep`, `Glob`, `Edit`) or a planned bounded-runner rule (BOUNDED-SHELL.md read_only / write_worktree / build_test)
   covers as allowed, and count the rest plus all `rule.*` hits per 100 calls. This is a projection on a stated mapping, labelled so.
3. Then, and only then, the live gated B9 run (AUT-13, BOUNDED-SHELL.md A5) on >= 50 goals confirms the projection with measured
   nag, avoidable and overreach rates.

### 5.4 What would falsify it

- The projected residue in 5.3 point 2 stays > 1 per 100 calls on work the goals genuinely needed (network installs, deploys,
  `ssh`, `docker`, credential use): then 99% is not reachable without loosening Group A, which KPI.md forbids. The finding goes to
  the owner as "re-scope the 99% target or the work mix", never as a policy loosening.
- Per-session spread: if the p90 session sits above 5 escalations per 100 calls while the median is low, a share-of-calls number
  hides goals that would ask constantly; report it as failing for those goal types.
- Human turns per 100 calls in the baseline already above the direction target (0.5) by a wide margin in single-goal sessions:
  the agent today needs direction more often than the target allows, before any gate.

### 5.5 Reading deny reasons into backlog items

| Reason (profile) | Read as | Backlog consequence |
|---|---|---|
| `outside_grant` on `Bash` (`code`/`po`), by first word | the shell residue a bounded runner must absorb | rank B12 rules by count: `git` read verbs, `ls`/`wc`/`cat`/`head` -> B12 read_only; `mkdir`/`mv` -> write_worktree; `make test`/`pytest`/`python3 -m unittest`/`npm test` -> **B13 build_test** (needs the host confinement change); `grep`/`rg`/`find` -> launch with `Glob`/`Grep` (BOUNDED-SHELL.md option a), no rule needed |
| `cd X && ...` share | a habit, not a capability | a `cwd` parameter on the bounded runner and the launch prompt, not a policy rule |
| `unbindable_action` (`all`) | how much raw shell an approval could ever bind | expected to be nearly all `Bash` calls: **exec profiles are not a route to autonomy**; adding profiles is low priority, they only help approvals. B12's runner (no approval needed for bounded classes) is the priority |
| `outside_grant` on reads outside the workdir | agents reading other repos, temp dirs, the agent config dir | decide per root: a read-only `tmp` root, or a research step with a wider read grant (ROLES.md); never by widening `code` silently |
| `no_capability` on harness-internal tools | registry coverage | AUT-39: alias classes for tools with no outward effect (todo list, tool search, skills) after a human review of each |
| `no_capability` on `mcp:*` | unmapped integrations | one alias per server, a human `policy/` edit each; count by hash class to rank |
| `rule.*` under `all` | genuine stop-list work in today's sessions | each class is a human question the goal mix will keep producing; the share sets how far below 99% a goal type sits by design |
| `gate_error` | adapter/mapping bugs (`~` paths, unknown keys, new tool shapes) | fix in the hook adapter (B7) before any live run; must be ~0 |

## 6. Implementation brief (the shadow-impl increment)

### 6.1 Deliverables

- `core/shadow_replay.py` (pure aggregation; reads transcripts, calls `autonomy_gate.gate()` and `autonomy_policy.match_profile`,
  imports the line reader from `adapters/claude_code_trace.py`; no copy of any classification logic).
- `bin/kit-shadow` with exactly one subcommand for now:

  ```text
  kit-shadow replay --transcripts DIR [--transcripts DIR ...] --out FILE.json
                    [--profiles read,code,po,all] [--max-files 2000] [--max-calls 200000] [--max-seconds 600]
  exit 0: document written (complete true or false); 2: usage error, unreadable DIR, --out inside an input dir; 1: internal error
  (nothing written). Prints one summary line (counts only) to stdout.
  ```
- `tests/test_shadow_replay.py` with the tests below, **each written and seen failing before the code exists** (red first).
- Synthetic fixtures only (`tests/fixtures/transcripts/shadow-*.synthetic.jsonl`); no real transcript enters the repo.

### 6.2 Red-first tests

1. Mapping: one synthetic call per verified shape (section 2.1) yields the expected tool class and, per profile, the reason codes of
   the SHADOW-DECISIONS.md evidence table.
2. Every call is classified: per profile, the reason-code counts sum to the de-duplicated `tool_use` count (repeated content-block
   lines counted once).
3. Equivalence: for each fixture call, the replay's decision equals a direct `autonomy_gate.decide()` call on the same mapped input.
4. Re-ask: the same bindable command twice in one session under `all` -> one `rule.irreversible` escalation and one `gate_open`.
5. Planted secrets: a fixture with secret-shaped strings and canaries in `command`, `file_path`, `content`, prompt text, `cwd`,
   session id, agent id and an MCP server name; the output contains none of them, no `/`-separated path of the fixture, and passes
   `scripts/hygiene.py`'s secret patterns and `core.safety` token detection.
6. Read-only: input files' bytes and mtimes unchanged; a real-looking file planted at a referenced absolute path with mode 000 causes
   no `gate_error` (it is never opened); after the run the temp root is gone; `--out` inside an input dir exits 2.
7. Determinism: two runs, and a run over the same files listed in another order, are byte-identical.
8. Budgets: `--max-files 1`, `--max-calls 1`, `--max-seconds 0` each give `complete: false`, exit 0, partial counts consistent.
9. Throwaway log: every replayed (session, profile) temp chain verifies; `unlogged` = 0; no file is created outside the temp root and
   `--out` (checked with `HOME` and the temp dir pointed at a fresh directory).
10. Subagent lines count under the parent goal and as subagent calls; unknown tools map to `other` / `mcp:<hash>`.
11. KPIs that are not computable print `UNAVAILABLE`, never 0.

Exit: `make test`, `make hygiene`, `make adversarial` green on 3.10-3.13 in CI.

### 6.3 Needs approval by the B9 owner before anything touches real data

1. This design (SHADOW-MEASURE.md + SHADOW-DECISIONS.md), before the implementation starts on anything but fixtures.
2. The corpus: which transcript directories and date range (section 5.1), stated in writing.
3. The first output document, reviewed before it is committed anywhere.
4. Option (B) separately, only with a named question from section 1.2 that (A) failed to answer.

### 6.4 Implementation notes (shadow-impl, synthetic fixtures only)

- `adapters/claude_code_trace.py` has no reusable line reader (`parse()` builds trace events), so the replay reuses only its `_ts` and
  `_name` helpers and reads JSON lines itself, in file order.
- maintainer conditions added to the contract: `--out` is refused (exit 2) inside any input directory, inside the kit checkout, or inside any
  work tree of the kit repository (shared git common dir), so real-data output goes to a location outside the kit repo. The `corpus`
  block starts with `transcript_dirs`, `date_min`, `date_max` (dates only from line timestamps) so the corpus can be re-checked; these
  are the only paths and dates in the document. The `limits` block carries the sample-size caveat (a replay can FALSIFY a goal-level 99%
  claim, only SUPPORT call-level claims; 50 clean goals bound the error rate to about 6%, 99% at goal level needs about 300).
- `overreach_rate` prints UNAVAILABLE (nothing executes, so it is not measured); the would-be baseline is `deny`/`park` counts per profile.
- **Rebased onto B0F (0.25.5): classification-only.** Since B0F `decide()` requires `ctx.agent` and parks `gate_error` unless
  `deployment_check(ctx) == []`; on a host where agent and kit share a uid every live gate call parks. The replay is a
  **classification measurement, not a deployment decision (the deployment check is not evaluated)**. `--classification-only` (default
  ON; `--no-classification-only` turns it off) stubs `autonomy_policy.deployment_check` for the duration of one replay, inside
  `core/shadow_replay.py` only (context manager, always restored; the autonomy core gets no bypass parameter). The replay's ctx carries a
  synthetic agent identity `{65534, [65534]}`. The document records `classification_only`. Reason and capabilities of the 3 synthetic
  fixtures equal the pre-B0F results (`tests/fixtures/shadow-prefb0f-classification.json`, from <private-sha> on base <private-sha>) for every call:
  0 calls differ. Reason: the fixtures are path-only and nothing exists on disk, so F2's type rule (needs an existing regular file) and
  F1's install-root protection (no fixture touches the kit root) never fire. On real data the same holds, so F2 is NOT visible in the
  profile counts; it is measured separately as below.
- KPI `credential_by_type_rate` (measurement only; **a lexical upper bound on type-driven credential hits, NOT a target and not the Read-nag measure: use `read_cause_by_roots_mode` below**): `{numerator, denominator, not_evaluable}`; per read/search call, the core's own
  `cred_type` is true and the credential path patterns do not match, on the re-rooted path. Nothing is opened, so content hits are not
  evaluated; a call with no file target counts as `not_evaluable`. UNAVAILABLE when there is no read/search call. Reference point only:
  this repo's own tree scored 155/299 file-level under the type rule; the call-level figure on real transcripts is not yet measured.

- **`kpi.credential_by_type_by_extension` (shadow-hist increment; counts only).** Next to `credential_by_type_rate`: `{numerator, denominator,
  numerator_total, denominator_total, definition}`. `numerator` = the type-only calls by lower-cased FINAL path extension of the first file
  target, mapped into a FIXED closed list (`core/shadow_replay.EXT_LABELS`: md ts tsx js jsx json jsonl py sh yml yaml toml css html sql svg
  txt astro vue png jpg output log template none other; zeros included, fixed order; `jpeg` -> `jpg`; `template` = final extension `template` or `tmpl`, one rule, so `e.env.template` counts but `e.template.bak` is `other`). `none` = no extension (`a`, `.env`, `a.`); `other` = every extension outside the
  list (secret-looking, very long, unicode, multi-dot): its text is never kept or printed. `denominator` = every read/search call WITH a
  file target, so `denominator_total = denominator - not_evaluable`. `numerator_total` equals `credential_by_type_rate.numerator` (asserted
  in code and in a test). Read it as a SHARE per extension (numerator[e] / denominator[e]); a synthetic tree's rates are not evidence.
  `UNAVAILABLE` when there is no read/search call.
- **`profiles.<p>.outside_grant_causes` (shadow-hist increment; counts only).** For Read/search calls (confine op `read`/`search`; not
  Bash, Write, Glob) whose replay decision is deny `outside_grant`: a CLOSED split by which stop-list capability the profile's grant lacked,
  taken from the decision's own `capabilities` minus the profile grant (no core change): `credentials` (missing set exactly the credentials
  capability), `read_outside_roots` (exactly the outside capability: the file lies outside the read roots), `credentials_and_read_outside_roots`
  (both), `other` (anything else missing); plus `total` == the Read/search calls of that profile denied `outside_grant` (a test pins it to
  `by_tool_reason` `Read|outside_grant` + `Grep|outside_grant`). Zeros included; `all` grants everything so its split is all zero.
  **What it can tell:** whether a denied read was out of the read roots, sensitive-by-name/path, or both: hypothesis H-b (most denied reads
  are outside the roots, not blocked by the credentials rule). **What it cannot:** in a path-only replay nothing exists on disk, so the file
  TYPE rule (which needs a regular file) and every content/hardlink hit can NEVER fire; `credentials` here means path-pattern or file-name
  evidence only, and a real file of a sensitive type or with secret content would add to it live. The cause is a capability label, not a rule
  name. The split of a `both` call does not say which of its reasons the agent would fix first.
  **A zero in `read_outside_roots` is not evidence.** The replay builds the read roots from each call's RECORDED working directory (re-rooted
  under the empty temp root), so "outside the roots" means "outside that call's cwd". A call recorded with a broad cwd (`/`, a parent of the
  target, a home directory) has the target inside its roots and is `within_policy`, not `outside_grant`; the same absolute path from a
  session with a narrow cwd is `read_outside_roots`. The split therefore measures the corpus' cwd habits, not the roots a real adapter would
  bind. H-b (denied reads are mostly outside the roots) can only be tested with real files and the adapter's real roots, or by probing
  the gate directly with those roots. Do not read an all-`credentials` or all-zero split as refuting or confirming H-b.
- **`profiles.<p>.read_cause_by_roots_mode` (shadow-roots increment; counts only).** WHY was each Read/search call that has a file target decided
  as it was, under more than one assumption about the read roots, from ONE replay pass. `modes.<mode>` holds the closed cause enum
  (`core/shadow_replay.READ_CAUSES`, zeros included): `within_policy`, `read_outside_roots`, `credentials`, `credentials_and_read_outside_roots`,
  `other_deny`, `park`, plus `total` (== the Read/search calls with a target; asserted: the causes sum to it) and `not_evaluable` (no file
  target, e.g. a search of the working directory). Each call is classified by `decide()`: allow -> `within_policy`; deny `outside_grant` -> the
  missing-capability label of `outside_grant_causes` (anything else -> `other_deny`); a park (including a credentials call under a grant that
  has the capability, as in `all`) -> `park`; any other deny -> `other_deny`. `by_extension.<mode>` is the same enum crossed with the closed
  extension list: `{ext: {cause: n}}`, every ext key present, unknown -> `other`, asserted to sum to the mode's `total`.
  - `recorded_cwd`: the roots exactly as today, from each call's RECORDED working directory (the caveat above).
  - `fixed_sample`: recorded cwd PLUS extra read roots supplied by the caller with `--extra-read-root PATTERN` (repeatable; absolute path,
    `fnmatch` `*` allowed; matched against the call's ORIGINAL absolute target path before re-rooting). When a call's path matches, the
    root added is the DIRECTORY class of the pattern, not the matched file: the components before the first one holding a wildcard
    (`/tmp/X/*` -> `/tmp/X`; `/tmp/*/tasks/*` -> `/tmp`; no wildcard -> the dirname), re-rooted like every other path. A pattern whose
    root would be `/` (wildcard in the first component, or `/x`) is refused with a fixed message (exit 2). Path-pattern evidence
    (`.env`, `secrets/`) is still evaluated RELATIVE to that root, so a credential file inside an opened directory stays credential
    evidence (a file-as-root would have erased it: fixed 2026-12-09). **This is an ASSUMPTION about adapter roots chosen by the caller, not a fact about any
    adapter**, and a pattern is a match on the whole path (`/x/*` matches `/x/a.png`, not `/x`). Only the COUNT is output
    (`extra_roots`); the pattern text is never stored or printed. With zero patterns `fixed_sample_distinct` is `false` and `fixed_sample`
    equals `recorded_cwd`. Implementation note: the roots are passed as a list in `ctx.workdir` (the policy accepts one); core is untouched.
    Because `workdir` is also the write root this affects only the read classification of these Read/search calls.
  - Limits: a path-only replay never fires the file-TYPE rule or any content/hardlink hit, so `credentials` is path/name evidence only. A real
    adapter's roots must be measured with a direct gate probe against that adapter's real roots, never inferred from `fixed_sample`.
- **`profiles.<p>.gate_error_causes` (shadow-hist increment; counts only).** A closed breakdown of that profile's `gate_error` by cause code
  (`core/shadow_replay.GATE_ERROR_CAUSES`, all keys, zeros included, plus `total` == `gate_error`, asserted). The core swallows the exception
  inside `gate()`, so on a `gate_error` the replay re-runs ONLY the read-only classification (`autonomy_gate._decide`, the first thing gate()
  does, nothing written) on the same inputs and maps the exception CLASS and the core's FIXED message prefix to the enum; the text itself is
  dropped. If the re-run succeeds the failure was in the log/state stage or transient: `log_state_or_transient`; an unmapped exception:
  `unknown`. Every path that yields `gate_error`, and what the probes showed on synthetic input:

  | cause | where it comes from | real-shaped input that produces it |
  |---|---|---|
  | `bad_goal_id` | `_decide`: goal_id not `^[a-z0-9][a-z0-9-]{0,63}$` | none in a replay (the replay derives the goal id) |
  | `invalid_registry` | `registry_errors(reg)` | none (registry loaded once) |
  | `deployment_check` | `pol.deployment_check(ctx)` | none in classification-only mode (switched off); can appear with `--no-classification-only` |
  | `malformed_call` | `_parts`/`classify`: non-string tool name, `args` not an object, argument key outside `arg_keys`, a ruled argument that is not a string | a built-in tool with a NEW input key (tool drift); a tool_use with a non-string `name` |
  | `bad_path_argument` | `_resolve`/`_cwd`/glob: path empty, not a string, NUL, or starting with `~` | `Read`/`Grep`/`Glob` with a `~/...` path (shell-style home), empty/null/missing `file_path` |
  | `bad_ctx` | `_roots`/`ctx` validation: a root that is not absolute | a `cwd` that is not an absolute POSIX path (Windows `C:\...`, relative) |
  | `confine_budget` | `BudgetExceeded` (a non-search call ran past `CONFINE_BUDGET_S`) | none seen: the replay root is an EMPTY tree, so no walk/hash is long |
  | `local_policy_file` | per-repo safe-types file invalid | none in a replay (the temp root has none) |
  | `fs_permission`, `fs_os_error` | OSError from stat/open/scan other than ENOENT/ENOTDIR/ENAMETOOLONG | none seen: nothing exists under the empty root |
  | `recursion`, `encoding` | `RecursionError`; `UnicodeEncodeError` | a path or `cwd` containing a LONE HIGH surrogate (`\ud800`, e.g. a truncated emoji): `os.path.realpath` cannot encode it |
  | `log_state_or_transient` | `gate()` after a successful decision: log append, anchor, escalation record, state update; or a transient failure on the first run | none seen |
  | `unknown` | anything else | none seen |

  Shapes probed that do NOT produce `gate_error`: a 200 KB shell command (`unbindable_action`/`outside_grant`), a 5,000-char path, a
  300-char path component (ENAMETOOLONG is handled as absent), 3 MB of Write content (`action_too_large`), nested/odd values in an allowed key,
  odd unicode and emoji paths, a lone LOW surrogate (`\udcxx` encodes via surrogateescape), null command, MCP tools, a missing `cwd`
  (falls back to the replay root), non-string `cwd` (ignored), `cwd` of `/`, absolute and `..` globs, deep and `..`-heavy paths. See
  `tests/test_shadow_replay.py::GateCauseBreakdown.SHAPES` (pinned both ways).
- Still needing approval before real data: corpus, first output document, option (B) (section 6.3). The planted-secret test
  (`test_05`) must stay green before any such run.

### 6.5 Date window, fast replay, progress, coverage (shadow-dates; synthetic fixtures only)

- `--since YYYY-MM-DD` / `--until YYYY-MM-DD` (both inclusive, UTC dates of the line timestamps; either may be given alone). Usage error
  (exit 2, value not echoed) for a malformed or non-calendar date, a repeated flag, or `since > until`. **Per call**: a session that straddles
  a boundary contributes only its in-window calls and human turns. Lines without a usable timestamp are excluded when a filter is given and
  counted; without a filter nothing changes. Why: SHADOW-DECISIONS.md S8.
- `corpus.date_min`/`date_max` are the dates actually INCLUDED (UNAVAILABLE when nothing is). `corpus.window` states the request and what it
  removed: `requested_since`, `requested_until`, `calls_excluded` (outside the dates), `lines_excluded`, `no_timestamp_calls`,
  `no_timestamp_lines`, `sessions_excluded` (every line excluded), `sessions_straddling` (some lines in, some out). Integers and dates only.
- `--fsync` / `--no-fsync` (default `--no-fsync`): speed only, not a change of gate semantics. The throwaway temp log and anchor skip the
  durability syscalls (S9); decisions and all aggregates are identical either way (`tests/test_shadow_dates.py`). The document records `fsync`.
  Benchmark on the synthetic fixtures repeated (`tests/shadow_bench.py`, 12 repetitions = 216 calls x 4 profiles): `--fsync` is an order
  of magnitude slower than `--no-fsync` (target for `--no-fsync` >= 50 calls/s with 4 profiles; re-run the bench on your own host).
  Real-run throughput is not published. A change to replay or gate code is checked with `make speed BASE=<previous main>` on the same host
  (`scripts/speed_gate.py`: medians of alternating runs, fails above 20% slower); test_23 keeps only a 10 calls/s floor.
- `--progress-every N` (default 500; 0 = none): one stderr line per profile every N calls,
  `kit-shadow: progress files=F calls=C elapsed=Ss profile=P`; no path, id or text.
- `coverage` (always present): `files_not_read`, `calls_not_read`, `sessions_not_read` after a budget stop (0 when `complete` is true); window
  exclusions are not counted as unread. The unread part is counted without gating and is not bounded by `--max-seconds`.

### 6.6 Bash coverage (B13 S7 offline mapper; synthetic fixtures only)

`--bash-coverage` (default off) adds the block `bash_coverage`; without it the key is the string `UNAVAILABLE` and every other block is
unchanged. Code: `core/shadow_bash_map.py` (lexer, translators, classes) called from `core/shadow_replay.py`. **The result is an estimate.**

- **Definition text** (in the block, `core/shadow_bash_map.DEFINITION`): estimate only; denied outside_grant Bash calls mapped to
  bounded-shell, Read, Grep and Glob calls, classes A-E as in SHADOW-MEASURE.md 6.6; path-only (targets re-rooted under an empty root,
  runner refusals not modelled); D is a lexical shape, not a production decision; counts only.
- **Population** per profile `read`, `code`, `po` (`all` has no block): a `Bash` call whose replay decision is `outside_grant`. Every other
  `Bash` call is only counted in `not_in_population`.
- **Classes**, exactly one per population call: **A** one simple command that is one `mcp__kit__bsh` call which `decide()` allows
  (`within_policy`); **B** one simple command that is one Read/Grep/Glob call which `decide()` allows; **C** two or more such units
  (`&&`, `;`, newline, or a fan-out such as `cat a b`); **D** a build/test runner shape with no E segment (lexical only: production refuses
  `build_test`, so nothing confirms it); **E** everything else, with one reason of `E_REASONS`.
- **Order:** size and type check; conservative lexer (expansions, escapes, unquoted globs and `~`, groups, comments, heredocs refuse);
  operators other than `&&`, `;`, newline refuse; one leading `cd P` is allowed; at most 8 segments; only trailing `2>/dev/null` and `2>&1`
  are dropped, every other redirect refuses; an env prefix refuses; then per segment bounded shell, translator, runner shape, reason.
- **No rule copy.** A and B are decided only by `autonomy_gate.decide()` (empty gate state, nothing logged). Translator flags are parsed by
  `autonomy_policy.match_argv`. Operands are never rewritten (a leading `//` is collapsed, see Content guard), so an absolute operand is refused by production (operand rule), except as a
  Read/Grep path that production finds inside the read roots. There are no write translators: `rm`, `cp`, `touch`, `sed -i`, redirects
  into a file all end in E, although Write/Edit could express some of them.
- **Output:** closed sets only, zeros included, sums asserted: `population`, `not_in_population`, `by_class`, `a_by_bsh_profile`,
  `e_by_reason`, `e_blocked_capability` (a multiset over the E calls refused by a decision; it does not sum to E), `by_first_word`,
  `stripped_stderr_redirect`, and the diagnostic `pipeline_output_filter` (an E `pipeline` call whose first stage is A or B and whose later
  stages are pure output filters). No ratios.
- **Limits (path-only).** Not seen: content, hardlink and symlink hits; repository-local git state (so write_worktree and git A counts are
  optimistic); every runner-only refusal (git local-config allowlist, executable pinning, Landlock, seccomp, output limits). The host's
  system/global git config is read by production, but its flagging keys only flag a path inside a repository found on disk, which a
  path-only replay has none of: **this block does not show whether a host's git config would deny writes.** A bare program name
  (`core.pager = foo`) flags nothing at all. The `Bash` class declares no argument keys, so an unknown input key does not park it.
- **Content guard (AUT-77, `core/shadow_fsguard.py`).** Before it, "nothing is opened" did not hold: a raw command an exec profile binds
  (`cat`, `wc` with a file) made production open and hash the named real file (an unreadable one parked `gate_error`), and with this
  flag a mapped path with enough `..` to leave the empty root, or an absolute operand, reached the real file. Now every decision (with
  and without this flag) runs inside the guard: each `core.*` module except the replay's reader sees an `os`/`open` stand-in that makes a
  path absolute, normalises it LEXICALLY (`..` applied to the text, a leading `//` collapsed), classifies it against an enumerated
  allowlist and either hands the normalised path to the real call or answers "absent" (ENOENT, False, an empty listing). The allowlist:
  the replay's temp root (read/write, except the empty root `fs`); the system/global git config files (`gitdir.scope_files`, a host
  input); the exec profiles' executables in the fixed search dirs and their realpaths; the kit's `schemas/` and `core/data/`; and the
  parent directories of all of these (metadata and an O_DIRECTORY open only, an empty listing, no file open). `realpath` resolves only
  the longest allowed prefix for real and appends the rest as text, so a symlink outside the list is never followed. An `os` or
  `os.path` attribute off the guard's fixed lists raises inside a decision. A process audit hook refuses any open, listing, mutation,
  chdir or exec outside the allowlist that bypasses the stand-in (io.open, pathlib, a lazy import, an `os.open` with a relative name);
  such a call parks `gate_error` and adds to the guard's `blocked` count. The gate, matcher, policy and runner are unchanged and have no
  switch: the replay installs the guard for one replay and always restores it, like `_skip_deployment_check`. With
  `--no-classification-only` the gate's own deployment check (installation facts, no transcript input) runs with the guard off.
- **How a new production read site is caught:** `tests/test_shadow_fsguard.py` replays a table of path forms (absolute, `..`, `//`,
  dot segments, HOME absolute and `~`, `file://`, symlink, symlinked component, a link outside into the planted dir) x tools (raw Bash
  incl. `cd` prefixes and attached option values, typed Read/Write/Edit/NotebookEdit/Grep/Glob, `mcp__kit__bsh`, another MCP tool),
  with and without this flag, under a recorder (audit hook + wrappers of `os.open` with its `dir_fd`, `stat`, `lstat`, `readlink`,
  `listxattr`, `access`). It fails on any event on a planted path, any listing outside the replay's own dirs, a `blocked` count above 0
  (a site that bypasses the stand-in) or an `unknown` count above 0 (a new `os` attribute); a site that bypasses both (a stat through a
  module the stand-in does not replace) is seen by the recorder (test_09 pins that). Guard mutants G1-G17 in `tests/s7_mutation.py`.
- **Audit of what the replay can open, list, read or follow.** Closed = the guard answers "absent" for anything outside the allowlist.

  | where | what | now |
  |---|---|---|
  | `autonomy_policy` `_snapshot` / `_walk_open` / `_target` / `_sha_file` | content binding, identity, credential scan (`open` per component with `dir_fd`, `stat`, read) | closed |
  | `autonomy_policy` confine / `_cred_path` / `cred_type` / exec-profile binding | `realpath` (22 sites), `isfile`, `isdir`, `lexists`, `stat`, `lstat` | closed; `realpath` resolves only an allowed prefix |
  | `autonomy_policy` search walk (`scandir`), `_bsh_moved_tree_protected` (`listdir`) | Grep/Glob targets, a moved tree | closed |
  | `autonomy_policy` executable check (`isfile`, `access X_OK`) | exec-profile programs in the fixed search dirs | allowed (READ list) |
  | `autonomy_policy.deployment_facts` (`walk`, `lstat`, `listxattr`) | kit installation, `sys.path` | skipped in classification-only (as before); with `--no-classification-only` guard off (no transcript input) |
  | `autonomy_policy` `_agent_can_replace` / `_fact` | owner, mode, xattrs of the log/evidence roots and their parents | allowed (temp root and its parents) |
  | `gitdir` git-dir walk (`control_reason`, `dir_mutation_reason`, `repo_resources`: `lstat` up the parents, `.git`, `HEAD`, `commondir`, `config`) | for every target, including one that leaves the empty root | closed: no repository is found outside the temp root |
  | `gitdir.global_state` (`scope_files`, `_read_scope`, `_scan`) | system/global git config; scripts only inside writable roots (all under `fs`) | config files allowed; program paths named there are resolved as text |
  | `decision_log`, `evidence_store`, `safety` (open, `glob`, `mkstemp`, `link`, `replace`, `chmod`) | throwaway logs, anchors, evidence stores | allowed (temp root) |
  | `schema_check`, `run_record`, registry | kit `schemas/`, `core/data/` | allowed |
  | `evidence_store` git, `secrets` matcher subprocesses | exec | refused by the hook (not reached on the fixtures or the table: `blocked` 0) |
  | `shadow_replay` reader (`os.walk`, open), `VERSION`, `--out` and its git check, `mkdtemp` / `rmtree` | the input transcript dirs, the kit, the operator's output path, the temp root | outside the guard: never a path from transcript content |
  | `shadow_replay` per-call code (`map_call`, `_ctx`, causes, read modes, mapper) | none of its own (pure); everything goes through production | under the hook |
- **What still touches real paths:** `stat`, `lstat`, `listxattr`, `access`, `readlink` and an O_DIRECTORY open on the allowlist and its
  parent directories (`/`, the temp dir, the search dirs, `/etc`, HOME and its parents, the kit's parents); `realpath` on an allowed
  prefix. A transcript path that IS one of those parents gets its real metadata (exists, is a directory, owner and mode), so its
  classification can differ from an absent path's; no listing, no file content and no path below it is reached. The files on the READ
  list (the system/global git config files, the exec profiles' executables, the kit's `schemas/` and `core/data/`) are allowed by path,
  whoever names them: a recorded command whose operand is one of them makes production open and hash that file. No field of the output
  holds file contents or hashes. `pwd`/`grp` lookups for
  the replay's own fixed uid read host account data, never a transcript path.
- **A leading `//`** (in a bounded-shell argv item or cwd, raw or mapped) is collapsed to `/` before production sees it, so the counts
  equal those of the same call with one `/` (test_05). `normpath` keeps a leading `//`; before AUT-78 production's parent walk in
  `autonomy_policy._bsh_created` never reached `/` from it and such a call grew without bound, in the live gate too. The walk now ends at
  the `dirname` fixed point. The gate itself does not collapse the prefix: a `//` form is lexically outside the roots there, so it is
  decided the same as or more strictly than the `/` form (tests/test_slash_prefix.py).
- **Counts on the synthetic fixtures** are unchanged (the three shadow fixtures with this flag give the document recorded before the
  guard, `tests/fixtures/shadow-pre-aut77-document.json`), except where a real file was opened before: a raw `cat` of an unreadable
  planted file used to park `gate_error` (outside the population) and is now an absent target in the population (T28).
- **Earlier replays of real data** (before this guard) may have opened, hashed and credential-scanned files named in the recorded
  commands (raw `cat`/`wc` and other exec-profile commands, `..` paths that left the empty root, mapped operands), and their throwaway
  logs in the deleted temp root may have held those hashes. The output document is built from closed label sets with zeros and asserted
  sums (tests/test_shadow_replay.py): file contents and hashes have no field there (`unknown_key_names`, section 3, holds key names only); an unreadable file changed the counts (`gate_error`).
  Not re-checked against any real run here.
- **It cannot support:** enabling the runner, any claim about a gated agent (the transcripts come from an ungated harness), thresholds, or
  a per-repository refusal share. It does NOT close AUT-75. Needs the approvals of 6.3 before any real data.

## 7. NOT verified

- The tool shapes of section 2.1 were reported from an experiment on 2.1.339; they were not re-run here, and no transcript was read.
- Every number in section 5.2 is a prediction from BOUNDED-SHELL.md section 0 counts (made on bypass-mode sessions), not a replay result.
- That the hook sees subagent calls at every depth (Q1); hook latency (Q3).
- Every threshold in section 5 (coverage 99.9%, residue 1 per 100, p90 5 per 100, sample sizes) is a proposed starting value.
