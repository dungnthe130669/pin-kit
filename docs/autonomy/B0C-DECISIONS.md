# B0C decisions: second independent review of the autonomy gate (target 0.25.1)

Four findings, two HIGH. Each one is closed by a test in `tests/test_b0c_review.py` that reproduces the review's exact input and
FAILED on 0.25.1 (recorded below), then passes. "Closed" means closed for the gate/helper contract; there is still no production
executor, and every executor-side duty is listed under "Deployment assumptions" at the end.

## E1. Resolve paths the way the OS does; bind the checked target to the opened object (finding 1, HIGH)

**Defect.** `_resolve()` ran `normpath()` before `realpath()`. `normpath` removes `link/..` lexically, but the kernel resolves `link`
first and then takes `..` of the link's TARGET. With `link -> agent_config/sub`, `link/../settings.json` was checked as
`workdir/settings.json` and opened as `agent_config/settings.json` (protected, outside, credential-bearing).

**Canonicalization fix.** `realpath()` of the ORIGINAL joined path (cwd + argument). Python's `realpath` walks components left to right
and resolves each symlink before applying the next `..`, as the kernel does; a lexical `normpath` form is still computed but used
only as an ADDITIONAL candidate for the protection/credential checks (it can only add capabilities), never as the checked target.
The test oracle is `os.stat()` on the joined path (the kernel), not the policy's own resolver: every R1 test asserts that the
`(st_dev, st_ino)` the kernel opens is among the recorded inputs.

**Binding: why canonicalization is not enough.** Between the gate's check and the executor's open, any component can be swapped
(file replaced by rename, a parent directory replaced by a symlink, a hardlink added). Options considered:

| Option | What it closes | Cost / limit |
|---|---|---|
| (a) executor opens by descriptor: `openat(O_NOFOLLOW)` per component from a root fd | symlink swaps of any component at open time | does not by itself detect a *different regular file* put at the same name (rename-replace) |
| (b) re-resolve at use time and compare `(st_dev, st_ino)` with the checked identity | rename-replace, recreated files | path-based re-resolution is itself racy unless done by descriptor |
| (c) both: walk by descriptor with `O_NOFOLLOW`, then `fstat` the opened fd and compare identity (+ content hash when readable) | symlink swap, rename-replace, planted file where "absent" was checked, hardlink added after the check | what happens AFTER open (another writer holding its own fd) is outside the gate |

**Chosen: (c), as the smallest in-process testable helper.** Every read/write target in the descriptor's `inputs` now carries
`{path, sha256, dev, ino}` (identity is part of the fingerprint, so a recreated file never matches an old approval), and `decide()`
returns the raw `inputs` (the record keeps the display copy). `autonomy_policy.open_checked(target, flags, mode)`:

1. walks `target.path` (a realpath: no symlink component existed at check time) from an fd on `/`, one component at a time, with
   `O_DIRECTORY | O_NOFOLLOW`: a component that is now a symlink fails (`ELOOP`/`ENOTDIR`);
2. opens the last component with `O_NOFOLLOW`; `O_TRUNC` is stripped and applied with `ftruncate` only after verification (so a
   truncation never reaches a wrong inode); if the target was ABSENT at check time it is created with `O_CREAT | O_EXCL` (a file or
   symlink planted in between makes the open fail);
3. `fstat`s the fd: not a regular file, a different `(st_dev, st_ino)`, or `st_nlink > 1` for a write -> close and raise
   `TargetChanged`; when the fd is readable and the target existed, the content sha256 is recomputed from the fd and must match.

**Executor contract (NOT verified: there is no production executor yet).** An executor that runs an allowed read/write must open
each target with `open_checked(decision["inputs"][i], ...)` (or an equivalent descriptor-based open with the same identity check)
and must refuse on any exception. Since 0.25.33 the open does not block, and a target that is not a regular file or a
directory is refused. Searches (`Grep`/`Glob`) are not bound this way: the gate's check is an over-approximating walk at
decision time; a search executor still has to confine itself (BOUNDED-SHELL.md, runner confinement).

**Limits.** The check binds the object at open time only; a writer that already holds its own fd, or a second process that edits
the file after our open, is not prevented. Same-uid attackers can always race the filesystem; the real boundary is the executor
running with fewer rights than the files it protects (separate uid / mount namespace), which is a deployment property.

## E2. Raw shell: only a simple argv is approvable; everything else is denied `unbindable_action` (finding 2, HIGH)

**Superseded in 0.25.3 by B0D-DECISIONS.md D0:** "plain argv" is now only a precondition; a command is bindable only when a declared
executable profile accounts for every word. The text below records the 0.25.1 design.

**Defect.** `shlex.split("./release.sh; true")` yields `./release.sh;`, which is not a file, so `inputs` was empty and the fingerprint
did not bind the script; tokens past 64 were silently not bound either. After approval an ordinary Write could change the script and
the old approval still matched.

**Options.** (a) split shell punctuation better: rejected by the review and by us, general shell semantics (substitution, eval,
`sh -c '...'`, globs, aliases, here-docs, PATH lookup) cannot be bound by a tokenizer; (b) still ask, but require "fresh approval each
time": does not help, the attack uses the FIRST use of an approval given before the change; (c) fail closed: a raw-shell command is
approvable only when its whole argv can be bound, otherwise it is refused before any question is asked.

**Chosen: (c).** A shell command is *bindable* iff it matches `^[A-Za-z0-9_./:+=\- ]+$` (no quotes, no `; | & $ \` ( ) < > * ? [ ] {
} ~ # ! , @ % \` and no newline/tab/control character, so a POSIX shell, PowerShell and cmd all split it on spaces alone) and has at
most 64 words. For a bindable command EVERY word that is not an option (`-x`, `--x`) is bound as `{path, sha256, dev, ino}` resolved
against cwd, absent files included (`sha256: null`), so a script created after the approval also changes the fingerprint. For any
other command `decide()` returns **deny `unbindable_action`** (escalate false, no question): grants still come first (D1, a call
outside the grant stays `outside_grant`); the planner replans with a simple argv, `cwd`, or a bounded tool. New reason code in
`core/autonomy_codes.py` and the escalation schema enum (deny family).

**What is honestly bound now.** The argv words and the content/identity of every file an argv word names. NOT bound: files a program
or script opens itself (a Makefile, a sourced file, a config), programs found through `PATH`, environment. Raw shell stays `unbounded`
(every call is a stop-list hit, every approval single-use). The real fix is the bounded argv runner with immutable approved inputs
(BOUNDED-SHELL.md, B12/B13); until then the claim "a changed script never matches an old approval" holds only for scripts named in
the argv of a bindable command.

## E3. Hardlinks and case/Unicode aliases of protected resources (finding 3, MED)

**Hardlinks.** `realpath()` cannot see that `workdir/ordinary.json` is another name of a protected inode. Options: compare against the
inode set of every protected file (needs a full walk of every protected root per call, and misses links created later) or refuse
multiply-linked write targets. **Chosen: a write target that is a regular file with `st_nlink > 1` gets `permission_edit`** (stop-list:
outside the default grant -> deny, inside -> one approval). Reads are unaffected (write protection only; content is scanned anyway).
`open_checked` re-checks `st_nlink` at open time, so a link added after the check is refused too.

**Case and Unicode.** Linux filesystems here are case-sensitive and do not normalize; whether a deployment's filesystem folds case or
normalizes Unicode (macOS, Windows, some mounts) is UNVERIFIED. Conservative rule: the *protection* checks (protected resources) also
run on a folded view of both path and root, `unicodedata.normalize("NFKC", s).casefold()`, so `CORE/autonomy_gate.py`,
`ｃｏｒｅ/...` (fullwidth) or an upper-cased agent-config root count as protected even where they are distinct files.
Folding is never used for the *confinement* test (within a root): there it would widen access, so it stays exact. Credential path
patterns are already case-insensitive. NFKC+casefold is a superset of macOS NFD and Windows case-insensitivity for these ASCII
patterns; other alias forms (8.3 short names, trailing dots/spaces on Windows) are NOT covered.

**Glob pattern traversal (review: unverified).** `Glob` checked only `path`. Now the `pattern` is checked as well: a `..` component, a
leading `~` or a NUL is `read_outside_roots` (deny, replan); an absolute pattern's literal prefix (components before the first
glob metacharacter) is resolved and must lie inside a read root. Patterns without `..` are relative to the checked `path`.

**Glob wildcard over a link (0.25.33).** Options: (a) refuse every wildcard directory component (refuses `src/*/*.py`); (b) rely on the
observed no-follow of the real tool; (c) list the directories the components can match and refuse a link that resolves outside the read
roots. Chosen: (c), with `**` on real directories only. Components may match more names than the tool would (extglob, `{}` left after
expansion and a class that is not modelled exactly, such as `[^..]` or `[[:alpha:]]`, match every entry; case is ignored, so `[!l]`
also matches `l`; dot names are matched by `*`; `?` or a class matches any non-ASCII name, since an engine may match bytes). A
backslash is read both as a name character and as an escape, never as a separator for the walk. Limits: `**` rests on one CLI version's behaviour; matches of the last
component are not resolved (names only); the tree can change between check and use, and Glob has no executor file list. Only
directory and link entries count against the bound; files are iterated under the budget alone. A directory the gate (another uid)
cannot read is skipped only when the mode bits below the read roots deny the agent too; any group or other bit counts as access
(it may be an ACL mask, and group membership is not trusted to deny), so such a directory parks even if the agent is not in its
group. ACLs that grant access are only seen through that mask; a literal pattern prefix the gate cannot resolve still parks.

**Non-regular targets (0.25.33).** Options: non-blocking open only; refuse at decision time only. Chosen: both, so a FIFO is refused at
the check and a swapped-in one cannot block `open_checked`. Limit: a device node swapped in after the check is refused, but the open
itself may already have had driver side effects. An explicit search target of such a type is refused at the check; a search has no
`open_checked`, so one swapped in afterwards is not covered. Members of a searched directory are not refused by the gate
(`search_admits` admits regular files only).

**Long dict keys (0.25.33).** Options: show the full redacted key; deny actions with long keys. Chosen: both, by length. The record
always has the whole key. The approval question is still cut at 1000 characters with a marker, so a cut question first lists the
argument names (every key of a nested object, and a top-level key over 64 characters) whole; names over `QUESTION_NAMES_MAX` (500,
JSON-escaped) deny `action_too_large`, before any approval lookup. Limit: VALUES are still cut; the approver reads them in `action`.

## E4. The approver and the audit see the whole (redacted) action (finding 4, MED)

**Defect.** `display()` replaced every string longer than 256 characters by `{sha256, length}` in the record and the question: the
human approved a hash.

**Chosen.** The record's `action` keeps every string IN FULL, passed through the kit's redactor (secret-shaped spans become
`[REDACTED:rule:sha8]`). The record is authenticated by the decision chain (D5/D6), so the full action is in the anchored audit trail.
The fingerprint (sha256 of the raw descriptor) stays the identity: redaction does not weaken binding, two commands differing only in
a secret have different fingerprints. The question shows the JSON-escaped action, framed as untrusted data, bounded at `QUESTION_MAX`
(1000) with an explicit truncation marker pointing at the record field `action`, which now really holds the whole text.

**Bound.** A single string longer than the redactor's ceiling (`4 * MAX_REDACT_INPUT * 16` = 262144 characters) cannot be redacted
safely and is stored as `{sha256, length, omitted}`; this is the only case where the record carries a digest instead of the text
(typically a very large Write body; the path and every other argument are still in full). A separate protected action artifact was
considered and not built: the record already is the authenticated store.

## Failing-before evidence (0.25.1 code on <private-sha>, `python3 -m unittest tests.test_b0c_review`)

`Ran 26 tests ... FAILED (failures=24, errors=6)` (subtests counted). Exact review reproductions:
- `test_r1_review_repro_write_link_dotdot_settings`: `'allow' == 'allow'`, inputs `[wd/settings.json]` (the wrong target).
- `test_r2_review_repro_semicolon`: `'human_approved' == 'human_approved'`, `inputs: []`.
- `test_r3_review_repro_hardlink`: `'allow' == 'allow'`, capabilities `['write_workdir']`.
- `test_r4_review_repro_274_chars_record_keeps_command`: `{'sha256': ..., 'length': 274} != 'echo aaaa...'`.
- `R1OpenChecked.*`: `KeyError: 'inputs'` (no binding API existed).
Passing already on 0.25.1 (guards, not reproductions): `test_r1_dotdot_without_symlink_still_lexical`,
`test_r2_script_created_after_approval_is_bound`, `test_r2_simple_argv_still_approvable_once`, `test_r3_folding_never_widens_confinement`.

## Deployment assumptions (NOT verified by any test here)

- Executor binding: an executor uses `open_checked` (or equivalent) for every allowed read/write and refuses on error. None exists yet.
- TOCTOU after open, and search executors' own confinement.
- Cross-process approval state and executor idempotency (execution_id), from B0B D2.
- Checkpoint isolation (separate owner) from B0B D6.
- Case/Unicode alias behaviour of non-Linux filesystems (only the conservative folding rule above is tested).
- PATH contents and files opened indirectly by approved shell commands.
