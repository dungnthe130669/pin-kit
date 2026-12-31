# B0B: design decisions behind the fixes to B0-B3 (after the independent review of 0.25.0)

Status: decisions written before the code that implements them. The independent review listed 12 findings (table rows 1-12) plus
two alerts that are not separate table rows (alert 8: a gate-state write escapes the fail-closed handler; alert 9: an already
corrupt history does not block new allows). Each one is closed **only** by a regression test in `tests/test_b0b_review.py` (and
the strengthened tests named under finding 12). Every one of those tests reproduced the review's input and FAILED on the reviewed
code before the fix (34 of 35 failed; the one that passed is a control case: "evidence of the needed kind stops exhaustion").
Nothing here claims more than those tests show. A separate independent re-review follows.

Ground rules kept: the gate stays fail-closed; the stop-list is never loosened (no deny_class removed, no capability made
reversible, grants still never clear a stop-list hit); no model judges anything on the enforcement path.

## D1. Precedence: current authorization before any approval (finding 3)

Options: (a) keep "existing gate entry first", and re-check grants inside the approval branch; (b) move the gate-entry lookup after
every authorization check, consult it only for stop-list hits.

**Chosen: (b).** New order inside `decide` (ESCALATION.md updated):
1. registry invalid (`registry_errors` != []) -> `gate_error`; malformed call / unknown argument key / unresolvable path -> `gate_error`
2. unknown tool -> deny `no_capability`
3. any capability outside the step's grant -> deny `outside_grant` (now covers stop-list capabilities too: a step must be granted
   `real_money` before a human is ever asked about a charge; an approval can never stand in for a missing grant)
4. stop-list hit -> look up the gate entry for (goal, fingerprint): unconsumed `approve` -> allow `human_approved` (consumed, D2);
   `reject` -> deny `human_rejected`; open or anything else -> park `gate_open`; no entry -> escalate `rule_hit`
5. otherwise allow `within_policy` (a gate entry never matters for an action that needs no approval)

Why: the review's input (approval, then the tool is removed from the registry or the grant is emptied) must not allow, and the
simplest way to guarantee that is that approval is the *last* filter, never a bypass. Grant-before-stop-list also removes questions
about actions the plan never granted (fewer nags, not more).

**Approval is bound to a policy revision.** `policy_revision = sha256(canonical registry JSON)`. It is part of the execution
descriptor (D4), so it is part of the fingerprint: any registry edit gives every action a new fingerprint and no old approval matches.
Option rejected: a hand-bumped revision counter (a human can forget to bump it; a content hash cannot be forgotten).

## D2. Approval = one execution, consumed atomically; retries only through the execution id (finding 4)

Options: (a) count-limited approvals; (b) approval bound to one execution id, consumed on use, retry by idempotency key until an
execution receipt exists; (c) time-limited approvals.

**Chosen: (b).** When `decide` returns `human_approved` from an `answered/approve` entry, `gate()` replaces the entry, **inside the
per-goal log lock and before the decision record is written**, with `{status: consumed, answer: approve, execution_id, receipt: null}`.
`execution_id` = the escalation id of the allowing gate record (unique, in the chain), returned in the decision. Then:
- the same call again, without `idempotency_key == execution_id` -> treated as a NEW action: a new question (`rule_hit`), the entry
  becomes `open` again. One human answer never authorizes two side effects.
- the same call with `idempotency_key == execution_id` and no receipt -> `human_approved` again with the SAME `execution_id`: a retry
  of one execution. The executor must use `execution_id` as its idempotency key (an executor contract, not enforceable by the gate:
  NOT verified until a real executor exists).
- `autonomy_gate.record_receipt(state, goal, fingerprint, execution_id, receipt)` marks the execution done; afterwards even the
  idempotency key no longer allows (a new question).
- If the state store cannot be written, nothing is logged and the result is `gate_error` (fail closed: the approval may be lost,
  never reused). Atomic across processes only once B5 persists gate state under the same lock (NOT verified now: `state` is an
  in-process mapping). Since 0.25.34: B5-DECISIONS.md D1.

`idempotency_key` is a top-level call field, not an argument, and is not part of the fingerprint.

## D3. Whole `gate()` inside fail-closed handling (alert 8)

`decide`, the state update (open entry or consumption) and the log append all run inside one `try`; any exception -> `gate_error`,
and a state entry changed before a failed write is restored. The state update happens inside the append's build step, before the
record is written: a read-only mapping (the review's `MappingProxyType`) therefore writes **no** record and returns `gate_error`.
Adapter rule (documented for B7): the hook adapter must treat any unexpected exception or non-zero exit of the gate as deny.

## D4. Fingerprint = trusted execution descriptor; the record stores it; the question shows it (findings 7, 8)

Options: (a) add `cwd` to the hashed (tool, args); (b) a full descriptor from a trusted execution context supplied by the adapter;
(c) execute a frozen snapshot.

**Chosen: (b), with input identity by content hash** ((c) is the bounded-shell runner's job, BOUNDED-SHELL.md).
Trusted context `ctx` = `{executor, workdir, roots}` comes from the adapter (never from tool arguments). Descriptor:

```json
{"v": 1, "tool": "<tool class>", "args": {...canonical...}, "executor": "<adapter id>", "workdir": "<realpath>",
 "cwd": "<realpath of call.cwd, else workdir>", "policy_revision": "<sha256>",
 "inputs": [{"path": "<resolved>", "sha256": "<content hash or null if absent>"}]}
```

`inputs`: for read/write tools the resolved target; for the raw shell every argv token (shlex) that resolves to an existing regular
file under `cwd` (so `./release.sh` binds the script's content). Indirect inputs (files a script opens) are NOT bound: raw shell
stays `unbounded` and every shell call still needs its own approval. fingerprint = sha256(canonical descriptor).

**Superseded in part by B0C-DECISIONS.md**: E2 (raw shell inputs: only a plain argv is approvable) and E4 (the record keeps every
string in full, redacted; no 256-character hashing). Original text, for history:
The escalation record gets a field `action` = the descriptor with every string longer than 256 characters replaced by
`{"sha256", "length"}` and secret-shaped substrings redacted (the kit's P5 redactor), so a large Write body or a token is not copied
into the audit trail while the fingerprint still binds it. The question shows `tool`, `cwd` and `args` of that stored action as
JSON-escaped data (no raw newline or control character can reach the human), framed `Action (untrusted data, JSON-escaped): ...`,
truncated with an explicit marker and the record pointer when longer. Question maxLength 300 -> 1000. This replaces the old
invariant "never copy argument text into the question": a hash cannot show a human what they approve; escaping does the safety job.

## D5. Sidecar authenticated by the chain (finding 6)

Options: (a) chain the sidecar as its own hash chain; (b) put the sidecar's digest in the chained decision record; (c) inline the
whole escalation body in the decision record.

**Chosen: (b).** New decision-record field `gate_record_sha256` = sha256 of the canonical escalation line, set exactly for
`kind: gate`. `verify` checks for every sidecar line: JSON object, escalation schema, `goal_id` equals the log's goal, unique
`escalation_id`, digest equals its decision's `gate_record_sha256`, `created_at` equal, and the decision's `chosen` equals the outcome
of the escalation's `reason_code`. (c) was rejected because it doubles every gate record in the main log for no extra guarantee.

## D6. External trusted checkpoint (finding 5, alert 9)

Shape: `{goal_id, sequence_count, head_hash, pending}` in a store the log writer is not supposed to be able to rewrite.

- **What "cannot update" means when the gate shares the agent's user:** the gate runs inside the agent's hook process, under the
  same uid as the agent's tools, and on a host where that user can escalate (e.g. via sudo) nothing is out of reach anyway. So no
  file the gate can write is out of reach for a raw shell of the same uid. What the kit can enforce: (1) the checkpoint directory is a **protected resource** (D7): Write/Edit/NotebookEdit to
  it is `permission_edit` (stop-list), raw shell is `unbounded` (stop-list) - so under the gate an agent reaches it only through a
  human-approved action; (2) the checkpoint directory must neither be, contain, nor sit inside the log directory (`append` refuses otherwise).
  Real separation needs a different owner: a helper running as a separate user (e.g. a root-owned launcher with a one-binary
  sudoers rule, as in BOUNDED-SHELL.md) that alone may write the checkpoint, while the agent's uid has no sudo. **UNVERIFIED**: no
  separate user was created for this design (an infra change outside this change); the anchor interface (`read/prepare/commit`) is the
  seam such a helper plugs into.
- **Monotonic:** `prepare` refuses unless the stored (count, head) equals the writer's expectation; `commit` refuses a count that is
  not exactly stored + 1. A rollback of the log (older copy), a joint deletion of the last decision + escalation, deleting the whole
  history, or a rewritten re-chained history all disagree with (count, head) -> `verify` errors, and `append` refuses (-> `gate_error`).
- **Interval:** every append (interval = 1 record), inside the per-goal lock.
- **Crash recovery (write-ahead in the anchor):** `prepare` stores `pending = {sequence_count, head_hash, decision_line,
  escalation_line}` before any log byte is written; then the decision line, then the escalation line are written (fsync each), then
  `commit`. On the next append (under the lock): pending + decision line absent -> roll back (clear pending); pending + decision line
  present (hash = pending head) -> roll forward (write the escalation line if it is missing, commit). `verify` (read-only) reports a
  pending checkpoint as an error until that recovery has run. A forged extra line cannot be adopted: it would have to hash to the
  pending head.
  This covers lines that are complete or absent: a torn (half-written) line, or a log or escalations file without a final newline,
  fails closed and needs manual repair. (Since 0.25.40 a torn last line of the pending append is recovered: DECISION-LOG.md.)
- `append` verifies the **whole** existing history (chain, partners, sidecar digests, checkpoint) under the lock before writing; any
  error -> `ValueError` -> the gate returns `gate_error`. Cost O(n) per append, accepted for v1 (goals have tens to hundreds of records).
- Smallest version shipped: `decision_log.FileAnchor(dir)` (atomic JSON file per goal). Not shipped: the separate-user helper.

## D7. Protected resources and confinement as registry data, checked on resolved targets (findings 1, 2)

`docs/autonomy/BOUNDED-SHELL.md` (on main since <private-sha>) keeps `classify` pure and lexical and puts filesystem checks in the runner.
Aligned: `classify` stays lexical; a separate `autonomy_policy.confine(call, reg, ctx)` does the filesystem part (realpath, symlinks,
content scan) and returns extra capabilities + the descriptor inputs. The gate calls both; the future bounded-shell runner can import
the same `confine` for its `paths` operands, so gate and runner cannot disagree.

Registry block `confinement` (validated by `registry_errors`):
- `roots`: `read: ["workdir"]`, `write: ["workdir"]` (root names; paths come from the trusted `ctx`; `kit` is the kit's own install
  directory; `log` and `checkpoint` are filled in by `gate()` from its arguments). Every root a rule names must be present in `ctx`
  or the call is `gate_error`.
- `protected` (write-protected; a resolved write target inside one -> `permission_edit`): the kit's `core/` (which holds the registry, `core/data/capabilities.json`), `schemas/`,
  `bin/`, `adapters/`, the log root, the checkpoint root, every `agent_config` root the adapter names, and inside the workdir:
  `policy/`, CODEOWNERS, CI workflows, ACL files, `.git/` (BOUNDED-SHELL.md row 9), and any hidden directory's `settings*.json`,
  `hooks/`, `agents/` (agent hook/permission config, vendor-neutral spelling).
- `credentials.path_patterns` on the **resolved** path, relative to the allowed root that contains it (so a workdir named
  `secret-app` does not taint every file; found and fixed during b0b, test `test_f2_credential_paths_are_judged_inside_the_root_not_on_its_name`),
  absolute when outside every root (adds `.npmrc`, `.netrc`, `.pypirc`, `.git-credentials`, `.pgpass`,
  `.ssh/`, `.aws/`, `.gnupg/`, `.kube/`, `.docker/config.json`, `/etc/shadow|gshadow|sudoers`, `/proc/`), plus a **content scan**
  of every existing regular file read or searched (the kit's built-in secret rules + `credentials.content_patterns`), up to
  `content_scan_max_bytes`; a larger file counts as credentials (cannot prove it clean). Unreadable -> `gate_error`.
- Read or search target outside every read root -> new capability `read_outside_roots` (reversible, inward, `deny_class: null`,
  so the registry invariants hold) that no default grant contains -> deny `outside_grant`, the planner replans. Write outside the
  write roots -> `write_outside_workdir` (stop-list, unchanged). Resolution uses `realpath`, so `link/out.txt` with `link -> /tmp`
  is outside.
- Search (`Grep`): walks every file under the resolved `path` (over-approximation: `glob`/`type` filters and ignore files are NOT
  applied, so the checked set is a superset of what the search reads) and applies the read checks to each; more than
  `search_max_files` files -> `gate_error` (rejected, narrow the path). `Glob` (names only, reads no content) becomes its own class
  `list`: confinement only.
- `arg_keys` per tool class: an argument key outside the list -> `gate_error` (an unsupported shape parks instead of skipping checks).

**Corrected in B0C-DECISIONS.md E1/E3**: resolution was `realpath(normpath(...))`, which inverts `link/..`; now realpath of the
original joined path, hardlinked write targets and case/Unicode aliases are protected, and `open_checked` binds the open to the
checked identity (executor contract, not verified).
TOCTOU: the gate checks before the tool runs; a file swapped or re-linked in between is not caught by the gate. Closing that needs
enforcement during access (the bounded runner's confinement, BOUNDED-SHELL.md). NOT verified here.

## D8. Research exhaustion per needed kind (finding 10)

`research_exhausted(attempts, needed_kind, kind_of, known_ids=())`: an attempt counts for the requirement unless it carries a
`for_kind` naming another kind; its evidence resets exhaustion only if some id is new (not in `known_ids`) and `kind_of(id) ==
needed_kind`. Unknown kind (`kind_of` returns None) does not count as the needed kind. `kind_of` is the evidence store's lookup
(B4). Still a helper: `decide()` does not evaluate Group B/C conditions; that integration is B7 (labelled so in the tests).

## D9. Schema semantics (finding 11)

`const` and `enum` use JSON equality (1 == 1.0, true != 1), `integer` accepts 2.0. The local `$` rewrite is removed; instead every
`$`-anchored pattern in `schemas/autonomy/` is written `...(?!\n)$`, which is end-of-string in both ECMA-262 and Python regex, so
the published schema itself carries the strictness. A differential test compares the local checker with `jsonschema`
(Draft 2020-12) when that package is installed (skipped otherwise; CI installs nothing, so in CI it is skipped).

## Open after b0b

- Finding 9 (Linux search needs a bounded runner): the contract is BOUNDED-SHELL.md (B12/B13, another work stream). Nothing in b0b
  changes `Bash` (still `unbounded`, still a stop-list hit). **Open.**
- Separate-uid checkpoint helper (D6): designed, not built, UNVERIFIED.
- TOCTOU between gate and tool (D7): not closed by the gate.
