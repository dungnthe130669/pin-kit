# Shadow-measure decisions: options, choice and reason (B9 measurement design, 2026-12-08)

Status: **design only**, written before SHADOW-MEASURE.md as the record of why it looks the way it does. Nothing here runs against a
live session, a real transcript, a hook or a real decision log. No code is added; the implementation is a later increment (BACKLOG
AUT-38) and **the owner of the B9 increment approves this design before any run on real data**.

Inputs read: IMPLEMENTATION-PLAN.md (B9), KPI.md, DIRECTION.md, B0D-DECISIONS.md, BOUNDED-SHELL.md, ANTHROPIC-FIRST.md,
ADVISOR-REVIEW.md section 6, BACKLOG.md (AUT-13, AUT-18, AUT-29), `core/autonomy_gate.py`, `core/autonomy_policy.py`,
`policy/capabilities.json`, `adapters/claude_code_trace.py`.

## Evidence used to decide (synthetic, temp dirs only)

`decide()` was called on synthetic calls of the verified tool shapes against a throwaway temp workdir and the shipped registry
(no real path, transcript or log). Grant profiles are defined in SHADOW-MEASURE.md section 2.

| Synthetic call | `read` | `code` | `po` | `all` (diagnostic) |
|---|---|---|---|---|
| `Read{file_path}` inside the workdir | within_policy | within_policy | within_policy | within_policy |
| `Read{file_path}` outside every root | outside_grant | outside_grant | outside_grant | within_policy |
| `Write{content,file_path}` inside the workdir | outside_grant | within_policy | within_policy | within_policy |
| `Edit{...}` on `.github/workflows/ci.yml` | outside_grant | outside_grant | outside_grant | rule.permission_edit |
| `Bash{command:"ls -la",description}` | outside_grant | outside_grant | outside_grant | rule.irreversible |
| `Bash{command:"cd x && git status",description}` | outside_grant | outside_grant | outside_grant | unbindable_action |
| `NotebookEdit{cell_id,edit_mode,new_source,notebook_path}` | outside_grant | within_policy | within_policy | within_policy |
| `Agent{description,prompt,run_in_background,subagent_type}` | outside_grant | outside_grant | within_policy | within_policy |
| `TodoWrite{...}` (0.25.30: `internal`) | within_policy | within_policy | within_policy | within_policy |
| `mcp__srv__tool{...}` | no_capability | no_capability | no_capability | no_capability |
| `Read{file_path:"~/x"}`, `Read{file_path, bogus}` | gate_error | gate_error | gate_error | gate_error |

Two consequences shaped the design:
- **Under every realistic grant, `Bash` is denied `outside_grant`, never `unbindable_action`.** `shell` is `unbounded` (it holds
  every capability), and the grant check runs before the bindability check (`core/autonomy_gate.py` order 3 before 3b). The
  `unbindable_action` share the B9 brief asks for only appears under a grant holding every capability. So the replay evaluates a
  diagnostic `all` profile (not a grant anyone would get) and the pure `match_profile` separately, to expose reasons that
  `outside_grant` masks.
- **Harness-internal tools have no alias** (`TodoWrite`, `Skill`, `ToolSearch` and similar are not in `aliases`), so they are
  `no_capability`. Their share is a registry-coverage number the replay must report on its own, not fold into "denied work".
  Since 0.25.30 (D-161) twelve of them (`TodoWrite`, `TaskCreate`, `TaskGet`, `TaskList`, `TaskUpdate`, `ToolSearch`, `WaitForMcpServers`,
  `ReportFindings`, `EnterPlanMode`, `SubagentHandback`, `ListAgents`, `CronList`) alias to the `internal` class (`session_internal`,
  granted to every profile); every other unaliased name (`Skill`, `Monitor`, `Workflow`, `SendMessage`, ...) is a deliberate denial.

## S1. Collection: offline replay (A) or a live log-only hook (B)?

| Option | Gives | Cost / risk |
|---|---|---|
| (A) offline replay over existing Claude Code transcripts | every recorded `tool_use` with its input, cwd, session id, timestamp, sidechain flag; deterministic, read-only, no live change, usable now | biased sample (the agent adapted to no gate); cannot see what a hook sees but a transcript does not record |
| (B) live PreToolUse hook, log-only, in a sandbox project's own project settings | the exact hook input of the current build, at the moment of the call, including subagent calls (`agent_id`/`agent_type`) | a change to a running harness; only new sessions in that sandbox; any hook bug touches a live session |

**Chosen: (A) first; (B) only if (A) cannot answer a named question**, with the safety rules in SHADOW-MEASURE.md section 1.2.
(A) answers every question in the B9 brief that is about the calls themselves. The questions only (B) can answer are listed there.

## S2. What filesystem does the replay classify against?

`decide()` reads the filesystem for the call's own targets (realpath, identity, content hash, credential content scan; B0D D1).

| Option | Pro | Con |
|---|---|---|
| (a) the live filesystem as it is at replay time | content-based checks run | reads real file contents, possibly credential files, into memory; result depends on today's files, not the files at call time (non-deterministic, wrong time); a hardlink or symlink created since changes the answer |
| (b) a materialized skeleton (create each referenced path as an empty file in a temp tree) | regular-file / nlink checks run | invents state the transcript does not record (was it a file, a dir, absent?); still no content |
| (c) **path-only rebase**: every absolute path in a call is re-rooted under an empty temp root; the session cwd becomes a temp workdir under it; nothing is created | deterministic; reads no real file; path-name rules (outside roots, protected patterns, credential file names) run unchanged in production code | content-based credential hits, `st_nlink > 1` and symlink effects are never measured (absent targets are legal input to `decide()`: sha256/identity null) |

**Chosen: (c).** The measurement is about which capability classes real work needs, which is path- and tool-shaped; reading real
file contents to measure that is unnecessary exposure. The unmeasured checks only ADD stop-list capabilities, so (c) can under-count
`rule.credentials` / `rule.permission_edit` hits from content or links; that bias is stated in SHADOW-MEASURE.md section 4.
Executable resolution for exec profiles still reads the real binaries in the profile's fixed `search_dirs` (read-only, not secret),
so the profile-match column depends on the host; the output records which profiles resolved.

## S3. Entry point: bare `decide()` or `gate()` into throwaway dirs?

Options: (a) call `decide()` with a hand-kept gate state; (b) **call production `gate()` with a temp `log_dir`, a temp
`FileAnchor` and a fresh in-memory state per (session, profile)**. `gate()` calls `decide()` for the classification and applies the
production state transitions (an escalation opens the (goal, fingerprint) entry, so a second identical call is `gate_open`, no new
question). **Chosen: (b)**: re-implementing the open-entry rule in the replay would be a second copy of gate logic that can drift.
The temp chain is verified with `decision_log.verify` at the end of each session (a self-check: unlogged decisions must be 0), then
deleted. The `log` and `checkpoint` roots of the trusted context point at those temp dirs, never at a real log.

## S4. What is a goal, what is a step?

Options: (a) goal = one session, step = the index of the human turn that preceded the call; (b) goal = one human turn. **Chosen: (a)**:
a session is the unit the KPI windows count (">= 50 goals"); per-turn counts are reported as a secondary distribution. Subagent
(sidechain) calls belong to their parent session's goal and are counted separately by agent class. Goal ids are
`g-` + 16 hex of sha256(session id) (valid for `decision_log.GOAL_RX`), never the session id itself.

## S5. Grants: which profiles?

Three realistic profiles for a coding-agent executor (`read`, `code`, `po`) plus the diagnostic `all`. Every call is decided once
per profile, with a separate gate state and temp log per profile. Rejected: one profile only (hides how much of the deny rate is a
grant choice vs. the stop-list); a learned grant per session (fits the grant to the data: circular).

## S6. Output contract

Options: (a) per-call rows with hashed fields; (b) **aggregate counts only, over closed label sets**. **Chosen: (b)**: a per-call
row, even hashed, is a re-identifiable trace (timing + tool sequence) and invites joining with the transcripts. Labels that come
from data (tool names, the first word of a shell command) are mapped onto a fixed allowlist in the tool; anything else is `other`
or a short hash class. The output must be safe to commit, proven by a planted-secret test (SHADOW-MEASURE.md section 3).

## S7. Live hook safety rule (only if (B) is ever approved)

The autonomy gate fails closed (an unclassified action never runs). A log-only hook is deliberately **outside** that rule: it never
decides anything (exit 0, empty stdout, no `permissionDecision`), so the host's own permission system makes every allow/deny exactly
as it would without the hook. Failing open costs a missing measurement row, never an unchecked action; failing closed would turn a
measurement bug into a blocked live session, which is the host-safety failure P2 forbids. Detail in SHADOW-MEASURE.md section 1.2.

## S8. `--since`/`--until`: per call or whole session; calls without a timestamp
Options: (a) a session is in or out as a whole (by its first line); (b) **per call, by the call's own line timestamp**; (c) lines without a
timestamp included. **Chosen: (b), and no-timestamp lines excluded, counted.** A session that straddles the boundary contributes only its
in-window calls; whole-session rules would let a session started on 2026-09-30 smuggle in its October calls or drop them silently. Calls
with a missing or unparsable timestamp cannot be placed in the window, so with a filter they are excluded and counted (`no_timestamp_calls`),
never silently included. Dates are UTC dates of the line timestamps only (an offset timestamp is converted; one without an offset is read as
UTC). The window, its exclusions and its straddling sessions are printed (SHADOW-MEASURE.md 6.4); `date_min`/`date_max` are the included dates.

## S9. Fast replay: how to skip durability without touching the autonomy core
Options: (a) edit `decision_log`/`safety` to take a no-sync flag; (b) **inside `shadow_replay` only, a context manager that, for one replay,
swaps `os` in `decision_log`/`safety` for a proxy whose `fsync` is a no-op, no-ops `safety._fsync_dir`, and memoises three pure validators
(`record_errors`, `_sidecar_errors`, `registry_errors`) that every append re-runs over the whole session history; restored in `finally`**;
(c) run the replay on tmpfs. **Chosen: (b)**: another work stream is editing the core; (c) depends on the host. Speed only, not a change of gate
semantics: the decisions and every aggregate are identical with `--fsync` and `--no-fsync` (test). The global `os.fsync` is never patched.

## S10. Progress and budget coverage
Progress goes to stderr as counts only (`files`, `calls`, `elapsed`, current profile): nothing from the data. A budget stop keeps the rest
of the input in a count-only pass (JSON parse and de-duplication, no gating) so the document can state `coverage` (files, calls, sessions
NOT read); the count-only pass is not bounded by `--max-seconds`.

## S11. Extension histogram and `gate_error` causes: how to get them without touching the core
`gate()` swallows its exception, so the cause is not returned. Options: (a) add a `cause` field to the core's result (a core edit, out of
scope and a schema change); (b) **on a `gate_error` only, re-run the read-only `autonomy_gate._decide` in `shadow_replay` and map the exception
class + the core's fixed message prefix to a closed enum, dropping the text**; (c) parse logs. **Chosen: (b)**: it is exactly what `gate()`
calls first, writes nothing, and costs nothing on the 99.99% path. Limit: a transient failure (a time budget) that does not recur is reported
as `log_state_or_transient`, not guessed. The extension is mapped into a fixed list at the point of reading (`ext_label`), so an
unlisted extension can never reach the output.

## S12. Extension list extension and `outside_grant_causes` (shadow-hist increment)

Hypotheses for the next real replay (no numbers in the kit): H-a most `other`-bucket Reads are images and background-task `.output` files;
H-b most Reads denied `outside_grant` lie outside the read roots rather than being type-sensitive. Decisions: the closed list gains `png`,
`jpg` (`jpeg` aliased), `output`, `log`, `template` (final extension `template` or `tmpl`; one rule, chosen over a `*.template` name
pattern because the histogram keys the FINAL extension only); existing keys and order are kept, new keys sit before `none`/`other`.
`outside_grant_causes` is derived from `decide()`'s exposed `capabilities` minus the grant, so the core stays untouched (status: complete,
not PARTIAL). Limits: path-only replay cannot fire the type or content rules; see SHADOW-MEASURE.md.

## S13. Read cause by roots mode (shadow-roots increment)

The lexical `credential_by_type_rate` is not the Read-nag measure (AUT-53); most Read `outside_grant` denials are a ROOTS question. Decision:
`read_cause_by_roots_mode` classifies every Read/search call with a target under `recorded_cwd` and `fixed_sample` (recorded cwd + caller
extra roots) in the same pass. Extra roots go in through `ctx.workdir` as a list, so core stays untouched (status: complete, not PARTIAL);
the pattern text is never output (count only). `fixed_sample` is a caller assumption, never a fact about an adapter; the real roots need
a direct gate probe. Correction 2026-12-09: the extra root is the DIRECTORY class of the pattern (prefix before the first wildcard
component), not the matched file; a file-as-root made path evidence (`.env`, `secrets/`) vanish relative to it, so fixed_sample was falsely
optimistic. A pattern whose root would be `/` is refused. fixed_sample must not decide `admit_read`.

## S14. Offline Bash mapper (B13 S7 part 1)

Question: of the `Bash` calls denied `outside_grant`, how many would the bounded-shell rules and Read/Grep/Glob express?

- **New tool vs extending the replay:** extended. The replay already has the reader, the profiles, the trusted context and the refusal to
  write output inside the kit; a second tool would copy them.
- **Path-only bias:** accepted and named (SHADOW-MEASURE.md 6.6). Some choices push the count down (no pipes, no expansions, no write
  translators, no operand rewrite, D kept apart), the unseen refusals push A up; the net direction is not known.
- **D is lexical:** `build_test` is refused by production and no targets file exists, so a runner shape is only a shape. It must be
  reported apart from A+B+C.
- **No operand rewrite:** an absolute operand stays absolute. Rewriting it would count a call that production refuses today.
- **Observed differences from the design's expectations** (production kept, pinned by tests): an unknown `Bash` input key does not park
  `gate_error`; a flagging global git config does not turn a path-only write into `permission_edit`; raw `cat`/`wc` in the existing replay
  opened the named file (BACKLOG AUT-77; closed in the replay by the content guard, SHADOW-MEASURE.md 6.6).

## Not decided here

Thresholds (every number in KPI.md stays proposed); the B12/B13 order (the replay informs it, the owner decides); whether to run (B).
