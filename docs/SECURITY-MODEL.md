# Security model (0.10.0)

Scope: running coding agents headlessly through `kit-run` on a host you control. The kit is a **policy and evidence layer around
an agent process, not a sandbox**. This document separates what the code enforces (with the test that proves it) from what it
only documents or merely makes visible. Read the limits section before relying on any control.

## Trust boundary and assumptions
- Trusted: the host OS, the account that owns the state dir and config files, the kit code, the org layer's authors.
- Untrusted: the agent's output and tool calls (it may be steered by hostile text in files/issues/web pages), any lower config layer.
- **The run user and the state dir owner are the same trust domain.** Anything that can write the state dir can also forge results, rebuild the audit chain or edit records. The kit does not defend against its own operator; it defends against the agent and against honest mistakes, and makes operator tampering *detectable* when heads are published elsewhere.

## Threats
| # | threat | what the kit enforces (test) | what it only documents or makes visible |
|---|---|---|---|
| 1 | **Prompt injection** makes the agent act against policy | pre-launch gate fixes model/provider/adapter/cost/sandbox *before* launch regardless of prompt (`tests/test_run_lifecycle.py`, e2e `policy-deny`); post-run checks of models seen/cost/report; nested dispatch refused (`nested-guard`) | what the agent does inside its sandbox level; there is no content filter on prompts. Mitigation is least privilege: `require_sandbox` + read-only/workspace-write |
| 2 | **Secret exfiltration** via agent output | `secrets_policy`: kit-owned artifacts (stdout/stderr logs, trace, report) scanned, hits redacted in place `[REDACTED:<rule>:<sha8>]`, violation recorded without the value, `deny-on-detect` ends the run `policy_violation` (`tests/test_enterprise.py::Roundtrip`, `::Secrets`). The audit log redacts and allowlists its own fields | **pattern-based: known token shapes only.** Not found: encoded/obfuscated/split secrets (tests assert this limit), secrets in prose ("the password is hunter2"), secrets written to files in the workdir, secrets sent over the network during the run, the agent tool's own transcript outside the run dir. A leaked-and-redacted secret was still *seen by the model provider*: rotate it |
| 3 | **Sandbox escape** | the kit passes the adapter's sandbox flag and refuses `full-access` under `require_sandbox`; process control is by pid + start time + process group (no name matching) | real isolation is the agent tool's / OS's job. `kit-run` provides none: a `workspace-write` agent that can run shell can do what its OS user can do. Use containers/VMs/separate accounts for untrusted work |
| 4 | **Policy relaxation by a lower layer** | monotonic merge: allowlists intersect, ceilings min, booleans OR/AND, `secrets_policy` strictest, `eval_gate` threshold max / age min / `suite`+`results_dir` fixed; looser values are ignored *and* reported (`tests/test_config.py` properties, `tests/test_enterprise.py::EvalGateConfig`, adversarial `Roundtrip.test_6`). `config-resolution` audit events count relaxation attempts | a lower layer *file* can still be edited on disk by someone with write access: protect the org layer by repo review, not by the kit. Only keys documented as policy are monotonic; generic keys (e.g. `agents.command`) are free to override |
| 5 | **Log tampering** | hash-chained JSONL: edit/delete/insert/reorder/truncate-tail/partial-line/missing-middle-segment are all detected by `kit-audit verify` (`tests/test_enterprise.py::Audit`, proof in the 0.10.0 report); no message text or secrets are written | `append()` first checks the current tail against HEAD under the append lock; a mismatch (other than the benign crash gap: tail = HEAD+1 chained to HEAD) raises `AuditTamperError`, writes `audit/TAMPER` and refuses to advance the chain, so a later legitimate append can no longer launder an edited tail (`verify` reports the TAMPER file as an error; operator must investigate, there is no auto-clear). **an attacker who can rewrite the whole audit dir (log + HEAD) produces a self-consistent chain** (test `test_whole_log_and_head_rewrite_is_the_documented_limit`). Defence: publish `kit-audit head` to storage the run user cannot write and compare at review. Deleting the *oldest* segments without a checkpoint is a warning (retention), an error with `--strict`; `kit-audit compact` (0.12.0) prunes them legitimately and writes `audit.checkpoint.json` (seq + hash of the last pruned line, cumulative counts, hash of the previous checkpoint) which `verify --strict` requires the first surviving line to continue from; the tail anchor HEAD is unchanged. A forged checkpoint by whoever can write the dir is the same documented limit as a whole-dir rewrite: publish `kit-audit head` |
| 6 | **Eval-gate forgery** | gate binds on suite + tier/model, newest result decides, stale/future/garbage/bool-typed results do not count, missing = deny (fail closed) | result files are not signed: whoever can write `results_dir` can forge a pass. Keep `results_dir` writable only by the eval job; fixed at org layer |
| 7 | **Runaway cost** | `max_cost_per_run` from the price catalog (unpriced model = deny), actual cost re-checked after the run | no mid-run kill on spend; timeouts are the only live bound |

## What is enforced vs only documented (summary)
Enforced by code and tests: allowed adapters/providers/models, cost ceiling (pre and post), sandbox level refusal,
report contract, nested-dispatch guard, `secrets_policy` (scan/redact/deny), `eval_gate`, monotonic layering, audit chain
verification. Documented only or cooperative: nested guard is **cooperative** (an env var; a malicious agent can unset it), the
sandbox itself, secret detection beyond patterns, integrity against a same-trust-domain operator, price data being current,
anything about adapters other than `claude-code` against real tools (mock-validated only, docs/STABILITY.md).

## Durability and power loss (0.18.0)
Every persisted JSON the kit owns (run state, run record, resolved config copy, gate result, audit HEAD, audit checkpoint, redaction
rewrites) goes through ONE writer, `core.safety.write_atomic`: temp file in the same directory, write + flush + `fsync(file)`,
`os.replace`, then `fsync(directory)`. `violations.jsonl` and `audit.jsonl` appends are `fsync`ed per line. Guarantee: after a crash or
power loss a reader sees the OLD or the NEW complete file, never a torn or empty one, and a record/state that was reported written
survives. Limits (honest): (1) it relies on the filesystem honouring `fsync` (a lying disk/VM cache defeats it); (2) a filesystem that
refuses directory `fsync` is tolerated silently, so the rename itself may be lost on power loss there (the previous file then stays);
(3) the multi-file commit order of a run (trace -> record -> audit `finish` -> state last) is crash-ordered, not transactional: after a
crash between steps `kit-run recover` finalizes the run and the record is rewritten, it is never rolled back; (4) the audit
append -> HEAD update gap is the documented "crash gap" (see "Audit anchoring vs checkpoint authentication" below for exactly what verify does with it). Power-loss behaviour was reasoned from the syscall order and
exercised only with `fsync` spies (the tests assert file-then-directory fsync order); no real power cut was performed (UNVERIFIED).

## Audit anchoring vs checkpoint authentication (0.20.0)
Two different things, do not conflate them:
- **HEAD anchoring** pins the TAIL: `kit-audit head` prints `{seq, hash}` of the newest entry; publish it off-box and later compare. It detects
  tail truncation/rewrite *after* the published point. It says nothing about entries before the anchor being absent from a compacted log.
- **Checkpoint authentication** would prove that the pruned PREFIX (`audit.checkpoint.json`) is genuine. The kit does **not** authenticate
  checkpoints: the file is plain JSON in the state dir. Whoever can write the directory can forge a checkpoint that covers a deleted prefix and
  `verify --strict` still passes, with a published HEAD unchanged (test `test_forged_checkpoint_prefix_deletion_is_the_documented_limit`).
  Mitigation: at compaction time, copy `audit.checkpoint.json`'s `seq`/`hash` off-box by hand (no CLI prints them; `kit-audit head` is tail-only)
  and compare later; or do not compact. See docs/KNOWN-LIMITATIONS.md.
**Crash gap (verify behaviour, tested).** If a process dies after the audit line is appended but before HEAD is updated, the tail is exactly
HEAD.seq+1 and chains from HEAD.hash. `kit-audit verify` (non-strict) reports a WARNING (`crash gap ...`), exit 0; `verify --strict` reports an
ERROR for the same state (it cannot tell a crash from a deliberately stale HEAD); the next `append` heals it (it accepts exactly this gap and
advances HEAD). Any other tail/HEAD mismatch is an error in both modes, and `append` refuses it (`TAMPER`).

## Operational guidance
1. Run agents as a dedicated OS user with no access to credentials it does not need; the state dir owned by a *different* user than the agent process if you can (the supervisor and agent currently share the invoking user, so treat the agent as able to read the state dir).
2. Publish audit heads off-box on a schedule; verify with `--strict` monthly.
3. Treat `secret-detected` as an incident: rotate first, investigate second.
4. Keep org-layer changes under two-person review; keep `results_dir` single-writer.
5. Extend `secrets.rules` with your internal token formats; never weaken built-ins (lists only append).

## Known gaps (not planned to be hidden)
- Process-group signalling revalidates the recorded pid+start-time immediately before each signal, but check and `killpg` are separate syscalls: a pid/pgid reused inside that window is theoretically signalled (no atomic check-and-signal on the supported baseline).
- The 0.13.0 fixes answer one independent review (by another vendor's model); they have NOT themselves been independently re-reviewed (`S-abi-review` stays NOT MET).
- No signing of eval results or run records; no remote audit sink built in (`kit-audit head` is the hook).
- Redaction rewrites only kit-owned files; a tool's own session transcript (e.g. under the tool's home) is not touched.
- Linux-only process identity (`/proc`).
- **The autonomy gate can be overridden by the agent harness (D-156).** The gate enforces through one PreToolUse hook. In Claude Code a mod can approve a call that hook blocked when no built-in guard loads (an API-key or `CLAUDE_CODE_OAUTH_TOKEN` session on a machine without managed settings or `managed-mcp.json`); reproduced with 2.1.358. `--bare` and `--safe-mode` do not run the hook at all. The guard-loaded setup is **untested here**, and even there a mod's own `$.fs`/`$.process`/`$.tool.call` calls skip hooks (vendor docs). What the kit enforces: since 0.25.28 the gate refuses, as `permission_edit`, writes to the named workdir files a session loads mods, plugins, project skills/commands or `.mcp.json` from, and to the targets of symlinks at those places under the workdir root or a cwd ancestor (also every member of a directory a bounded-shell `mv` moves, at its source and landing place). Not covered: a plugin's code under other names, config directories nested elsewhere, anything the operator's settings or flags load; that an agent cannot plant an override some other way is not shown. Since 0.25.29 the launch contract exists: `kit-gated-run` (docs/autonomy/LAUNCHER.md) refuses to start, before any prompt is sent, when hooks would be off, a non-built-in plugin is not on the reviewed allowlist, a plugin or marketplace lies inside the workdir, any settings source but its own loads, or the CLI version was not probed; the operator's hook is wrapped so its failures block. It does not make the gate's decisions and does not protect a run from a same-uid agent; a mod that loads still runs its start-up code before the refusal (docs/BACKLOG.md AUT-83). Runs started without it need the same checks by hand. docs/KNOWN-LIMITATIONS.md #16.
- **The gate's URL check is lexical (D-161, 0.25.30, beta).** A WebFetch to a non-http(s) scheme, a non-global IP literal, an internal name or a URL the gate cannot read one way is refused; a public name that resolves to an internal address, a redirect, and data sent in a public URL are not caught (docs/KNOWN-LIMITATIONS.md #17). Files that editors and developer tools run on their own (`.envrc`, `.vscode/tasks.json`, `.devcontainer`, `.pre-commit-config.yaml`) need `permission_edit` to write, like `.mcp.json`; files with that effect under other names (e.g. `.vscode/launch.json`, a `Makefile`, `package.json` scripts) are not protected.
- The scanner reads files whole (128 MiB cap, larger = `secret-scan-skipped`, fail closed under `deny-on-detect`).

## Audit crash/rotation recovery (0.21.0)
* **Rotation (R08/R09):** `rotate` (and the automatic size rotation) first validates the current tail against HEAD and heals an ordinary append-to-HEAD crash gap; a real mismatch REFUSES the rotation (`AuditTamperError`, `kit-audit rotate` exit 1) instead of continuing from a stale HEAD. Rotation still uses link-then-unlink (no-clobber); if it is interrupted, `audit.jsonl` and the rotated segment are the same inode: `verify` reports it, and the next append or rotate repairs it deterministically by removing the stale current name (the rotated name is canonical). `compact` does NOT repair it: it strictly verifies first and refuses while the alias exists (run `kit-audit rotate` or let an append run, then compact). `verify` takes the audit lock shared so it never reports the microsecond link/unlink window.
* **Unterminated tail (F14, 0.23.0):** one append is one write of `line + "\n"`, so a current segment whose last byte is not a newline is never a crash gap. `append`/`rotate` refuse it with `AuditTamperError` + `audit/TAMPER` (no concatenation onto the partial line); `verify` already reported it. Audit metadata (HEAD, checkpoint, entries) is type-total: any other shape is a structured verify error or the same tamper path.
* **Genesis (R10):** a crash between the FIRST entry and the first HEAD is a recoverable crash gap (log == exactly one genesis entry, no checkpoint): `verify` warns (`--strict` errors), the next append writes HEAD. A missing HEAD with any other log shape is still tampering (`audit/TAMPER`).
* **Persisted text (R04-R06):** state, records, violations and the kit-written trace pass `safety.redact_deep`; hook names are redacted before truncation; validators never echo a rejected value (`v-<sha8>` fragments only); a token-shaped `--model` is refused at `start`.
