# B0G decisions: sixth review pass of the autonomy gate (target 0.25.6)

Source: review pass 6 of 0.25.5 (`<private-sha>`), twelve findings. This pass was done by a model from the same family as the code
author, because the independent other-vendor pass could not be obtained. It is therefore weaker evidence than an independent
review, and this document claims no vendor independence. No finding is a policy bypass. One HIGH is about availability: the
nag rate makes the stop-list unusable in practice.

Scope of this change:
- **Fixed with a red-first test:** #2, #3, #4, #5, #6, #8, #9, #10 and #12.
- **Designed and implemented:** #1 a), b) and c). #1 d) is evaluated below and not built.
- **Routed to BACKLOG with an owner and a condition:** #7 and #11. The cheap parts of #7 are discussed in "#7" below.

Each fix has a test in `tests/test_b0g_review.py` that was first seen failing on `<private-sha>` on its own assertion. The
evidence is in "Failing-before evidence" at the end.

## #1 (HIGH, availability): the type rule plus single-use approvals asks too often

**Finding.** Since B0F, a file outside `safe_types` needs `credentials` for `Read`. That covers 53.2% of pin-kit's tracked files
at `<private-sha>` (167 of 314). The reviewer measured up to 84% on real web/CMS repositories, where `.astro`, `.svg` and `.sql` are not
safe types. An approval is single-use, so re-reading the identical bytes of an approved `package.json` asks again. A search
escalates as soon as ANY file under its path is sensitive by type, so nearly every repo-wide `Grep` needs a human. At that rate,
approvers rubber-stamp, and the stop-list stops protecting anything.

**Constraint.** The type rule stays the boundary (B0F F2). Every narrowing below keeps a file that is sensitive by type, by path or
by content from being disclosed without an approval. Each narrowing has a REFUSAL test showing the class is still closed.

### a) Read-only approvals are reusable for identical bytes (implemented)

| Option | Effect | Limit |
|---|---|---|
| keep single-use for everything | no change | every re-read asks again: the multiplier the review measured |
| **reusable when the approved action can only disclose, and the descriptor binds what it discloses** | a re-read of identical bytes within the goal is allowed | must not extend to anything whose effect differs per execution |
| reusable for every approval | removes the multiplier entirely | a write or an outward action would be repeatable: rejected |

**Chosen.** A CONSUMED entry is honoured again (`human_approved`, consumed again under a new execution id) when ALL of these hold:
- the tool class's confine op is `read`;
- the stored capability set equals the set computed now (B0F F3);
- every capability in the set has `outward: false`, and the only capability with a deny_class is the registry's
  `credentials_capability`. So no `permission_edit`, nothing irreversible, nothing outward and no `unbounded`;
- every bound input has a content hash, i.e. it existed and was a regular file at check time.

The fingerprint already binds the content sha256, (st_dev, st_ino), the whole context and the policy revision. A changed file is
therefore a different fingerprint, and it asks again. Reading identical bytes a second time discloses nothing the human has not
already released.

**Not reusable: search.** A search descriptor binds the arguments, not the content of every file under the path, because the search
runs later on whatever is there. A reused search approval could cover a file created after the approval, so a search stays
single-use. With b) below, most searches no longer need `credentials` at all.

**Limit.** The reuse is scoped to the goal. That holds because the gate state is keyed by (goal_id, fingerprint), and B5 must keep
that key.

### b) A search excludes type-sensitive files instead of asking (implemented)

| Option | Effect | Limit |
|---|---|---|
| keep: any type-sensitive file under the path means `credentials` | safe | nearly every repo-wide search asks (the review's `glob: "*.py"` example) |
| honour the call's `glob`/`type` arguments | narrower | each tool's filter syntax would have to be modelled exactly, and a mismatch is a silent disclosure |
| **bind the set of type-sensitive files into the descriptor and make the executor exclude them** | the search runs on files that are safe by type and pass the content scan; only `search_workdir` is needed | a new executor contract (same seam as `open_checked`); no executor exists yet (AUT-11) |

**Chosen.** For a search, `confine()` sorts every file under the path into three groups:
- **Escalates (`credentials`), unchanged:** a path-pattern hit, a basename-token hit (#5), a multiply-linked file, or a content hit
  in a safe type. The search escalates when the agent EXPLICITLY targets a file that is sensitive by type (the path argument itself
  is such a file), or targets a directory with a dot component, because then the whole search is about sensitive files.
- **Excluded (new):** a file that is sensitive by TYPE only (no path, name or content evidence). Its lexical path and its resolved
  path go into the descriptor's `excludes` list (sorted, absolute, deduplicated). That list is bound into the fingerprint, stored in
  the record's `action.excludes`, and returned in the decision as `excludes`. (Correction, B0H #10: the question text showed only
  tool, cwd and args; since B0H it also states the number of excluded paths.) The excluded files are not content-scanned, because
  they will not be read. (Superseded by B0H #1: every sensitive member is now excluded, evidence included.)
- **Searchable:** every other file.

**Executor contract** (ESCALATION.md, DEPLOYMENT.md D6): the search executor must not read any path in `decision["excludes"]`, and it
must not read any file that `autonomy_policy.search_admits(path, decision, registry, ctx)` refuses. `search_admits` re-applies the
type, path and name rules at search time, so a type-sensitive file CREATED after the check is also refused. It also refuses a path
that is excluded, outside the read roots, or reached through a dot component. (Correction, B0H #3: the ripgrep glob mapping this
section gave did not exclude anything, because `excludes` holds absolute paths; it is withdrawn. The executor runs the search tool on
the explicit admitted list `autonomy_policy.search_file_list`.) The executor must refuse to run a search whose excludes it cannot
apply.

**Limit (stated).** This is a contract. Until an executor honours it (AUT-11), the classification is correct but nothing enforces
the exclusion. A content-bearing secret in a SAFE type that is created after the check is not seen. That is the same time-of-check
window every search already had (B0B D7: "the search itself runs later on whatever is there").

### c) A per-repository extension of the safe set, human-written in a protected location (implemented)

| Option | Effect | Limit |
|---|---|---|
| add `astro`, `svg`, `sql` globally | the web numbers drop | rejected (review): `sql` seeds and `svg` metadata can carry secrets, and one edit would widen every repository |
| **a per-repository file in the `agent_config` root (already `permission_edit` for the agent), bound into every fingerprint** | one review per repository instead of one per action | a human must write and review it per repository |
| per-repository file inside the repository | convenient | the agent could write it: rejected |

**Chosen.** The file is `credential-safe-types.json` at the top of any `ctx.roots.agent_config` root. Every write under that root is
already `permission_edit`, so the agent cannot write it without an approval. It has this shape (validated, fail closed: a malformed
file parks `gate_error`):

```json
{"version": 1,
 "repos": {
   "/abs/realpath/of/the/workdir": {
     "reason": "who reviewed this and why",
     "rules": [
       {"prefix": "", "safe_extensions": ["astro", "svg"], "safe_names": [], "no_extension": false},
       {"prefix": "migrations/", "safe_extensions": ["sql"], "safe_names": [], "no_extension": false}]}}}
```

How it applies:
- A rule only covers paths under its repository (the key must equal `ctx.workdir`'s realpath) and under its `prefix`, which is
  relative, normalised, has no `..` and ends in `/` (or is `""` for the whole repository).
- A path covered by a rule is treated exactly like a built-in safe type. Its CONTENT is still scanned: regexes, bounded structured
  parsers and token shapes. The extension changes which layer decides; it does not turn checks off.
- A dot component (dotfile or dot-directory) is never made safe.
- A path-pattern or basename-token hit is never made safe either.
- The file is read without following symlinks (`O_NOFOLLOW` walk) and must be a regular file with one link.
- `{file, reason, rules}` of THIS repository's entry (plus `search_prune` since B0H) go into the descriptor as `local_policy`
  (correction, B0H #10: not the whole file and not its sha256; another repository's entry cannot change this repository's
  classification). Changing this repository's entry changes every fingerprint for that repository, so every earlier approval is void.
  That is the same effect as a policy-revision change.

**What a rule may not name** (policy DATA, `confinement.credentials.local_safe_types`):
- Anywhere: an extension or name that matches a `path_patterns` entry (for example `pem`, `key`, `env`, `kdbx`), or one in
  `forbidden_extensions` (`env`, `pem`, `key`, `p12`, `pfx`, `jks`, `keystore`, `kdbx`, `ovpn`, `netrc`, `npmrc`, `pgpass`,
  `htpasswd`). A rule that does is refused, and the gate parks.
- Repository-wide (`prefix: ""`): the config family in `forbidden_repo_wide` (`json`, `jsonc`, `json5`, `jsonl`, `yaml`, `yml`,
  `toml`, `ini`, `cfg`, `conf`, `properties`, `xml`, `lock`). Making these safe needs a reviewed PREFIX (for example `schemas/`), so a
  repository's real config files stay sensitive.

### d) A goal-level grant for type-only hits over a reviewed path prefix (evaluated, not built)

This would be a decision at goal start: "type-only hits under `src/` are released for this goal", logged once. It is not built:
- c) already gives the same per-repository effect, with a review that persists, sits in a protected location and is bound into
  every fingerprint.
- d) needs a new answer format in B5 (a grant, not an approval of one fingerprint). It also invites approving broad prefixes at the
  moment of least information (the goal start), which is the rubber-stamping the finding is about.
- Revisit it if the B9 shadow data (AUT-46) shows that type-only hits after a)-c) still dominate the questions.

### Nag numbers

See "Nag measurement" below: before and after, for pin-kit and three synthetic trees.

## #2 (MED, DoS): the content scan's key/value regex is quadratic

**Finding.** `_KV` captured the rest of the line in a lookahead at every match. `" a=1" * 80000` on one line took 8.8 s, and the time
was spent inside the per-goal log lock.

**Chosen.**
- **Bounded value capture.** The value is a lookahead of at most 512 characters (`(?=([^\n]{0,512}))`). It stays a lookahead so a
  key later on the same line is still visited, which the `code_dict` fixture needs. Each match is now O(512) instead of O(line).
- **Match caps.** At most 256 key/value matches per line and 20,000 per file. Past either cap the file counts as a credential hit
  (fail closed): a file with that many assignments per line is minified or adversarial, and an approval is the right answer.
- **Search stops scanning content once `credentials` is already in the set.** It keeps walking only to count files against
  `search_max_files`.
- **Wall-clock budget.** `confine()` gets `CONFINE_BUDGET_S` (20 s). The budget is checked per file and per 1,000 content matches;
  when it is exceeded `confine()` raises, and the gate parks `gate_error`.
- **Test.** Uses operation counts plus a generous bound, so slow CI cannot flake it: on a 320 KB line the number of `sensitive_key`
  calls must stay at or under the cap, and no captured value may exceed 512 characters.

## #3 (MED): a search through a symlinked directory skipped the credential checks

**Options.** Walk the symlink's target, or fail closed (`credentials`) at every symlinked directory.

**Chosen: walk the target.** A symlinked directory inside the search path is followed. The walk uses cycle detection on
(st_dev, st_ino) of every directory, shares the `search_max_files` budget, and applies the normal outside-roots check to the
resolved paths, so a link out of the workdir still adds `read_outside_roots`. Failing closed would make every repository with
symlinked directories (pnpm's `node_modules` layout, for example) ask on every search. Walking gives the same answer the `Read` of
each file gives, which is what the finding asks for: one file, one classification. Excludes (#1 b) list both the lexical path
through the link and the resolved path.

## #4 (MED): camelCase spellings of single-word terms were missed

**Chosen.** `sensitive_key` also compares every concatenation of ADJACENT name tokens (bounded by the longest term) against each term
with its underscores removed. So `passWord` (`pass`+`word`), `userPassWord`, `PassPhrase` and `APIkey` (`AP`+`Ikey` gives `apikey`)
match. `author` is one token and never equals `auth`. `tokens` is one token and never equals `token`.

## #5 (MED, part of AUT-45): bare-value secrets in safe types

**Chosen** (policy data plus one rule):
- **Basename tokens.** For the prose/plain-text types listed in `credentials.name_rule_extensions` (`txt`, `md`, `markdown`, `rst`,
  `adoc`, `tex`), the basename's stem is run through `sensitive_key`. `token.txt`, `api_key.md` and `client_secret.txt` need
  `credentials` for read and search. Source code is excluded on purpose: `auth.ts` or `token.py` is usually code about auth, and
  its content is still scanned. Measured with the nag script below.
- **URL userinfo.** A new content pattern, `[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`, catches `postgres://app:pw@db/app`. That moves
  the B0F residual fixture `innocent_key` (a URL with userinfo) to "detected". The residual list keeps a true innocent-key case
  without a URL.
- **`-u user:pass` / `--user user:pass`.** A new content pattern, whose password part must contain a non-digit so that
  `docker -u 1000:1000` does not match.
- **Not covered:** `db_pass.md` containing only `Tr0ub4dor&3`. `pass` alone is not a term; adding it would match `passenger` and
  `bypass`. This stays residual (AUT-45).

## #6 (LOW-MED): the deployment check trusted `ctx.agent.gids` blindly

**Chosen.** `deployment_check` derives the agent's groups from the host: `pwd.getpwuid(uid)` and `os.getgrouplist(name, pw_gid)`.
The pure function `deployment_errors(..., os_gids=...)` refuses when:
- the uid has no passwd entry (`os_gids=None`);
- `ctx.agent.gids` does not include every derived gid. A missing gid would hide group-writable entries.

A ctx that lists MORE gids than the host derives is accepted. That is conservative: more groups means more paths count as writable.

**Limit.** This is the host's view of the uid. Supplementary groups granted at process start (`newgrp`, `setgroups` by a launcher,
container user namespaces) are invisible to it. The adapter still supplies the uid itself (AUT-44 stays open for the uid).

## #8 (LOW): six tests the mutation run showed missing

Added: M3, M7, M10, M11, M12 and M21, in `tests/test_b0g_review.py::MutationGaps`. Each mutant was applied to a scratch export, and
the results are in the report.

**M7 is an equivalent mutant.** Removing the NFKC-fold check from `cred_type` cannot change any result:
- the check only adds sensitivity when the `str.lower()` form is already safe;
- a safe extension or name is ASCII, so every character after the last dot (or the whole name) must lower to ASCII;
- an exhaustive scan of every Unicode code point shows that whenever `c.lower()` is ASCII, `NFKC(c).casefold() == c.lower()`. The
  only non-ASCII case is the Kelvin sign, which folds to `k` both ways.

The test asserts that property exhaustively, so the fold check becomes meaningful again (and the test fails) if the lowering or the
safe-set alphabet ever changes. The check stays as defence in depth.

## #9 (LOW): a capability change voided a rejection

**Chosen.** On a capability mismatch, only an APPROVAL is voided. A REJECT stands when the new set is a superset of the stored one, or
when the stored set is missing or malformed: a deny is the safe direction. A reject is voided only when the new set is a strict
non-superset, i.e. a different action in effect.

## #10 (LOW): an open entry with a stale capability set ping-ponged

**Chosen.** On a capability mismatch of an OPEN entry, the gate asks again (`rule_hit`), and `gate()` re-opens the entry with the new
capability set and a new escalation id. The next identical call sees matching sets and returns `gate_open`, so it asks once.
Contract for B5: an answer must name the escalation id of the CURRENT open entry. An answer to a superseded escalation id is refused.

## #12 (LOW): the registry schema was weaker than the validator

**Chosen.** `schemas/autonomy/capabilities.schema.json` now models `confinement` (exact keys) and `confinement.credentials`:
- the required keys;
- the types and `minItems`;
- `safe_types` with `safe_extensions` and `safe_names`, using the same patterns as `registry_errors`;
- `sensitive_keys`;
- `local_safe_types`, `name_rule_extensions`.

`tools`, `aliases` and `exec_profiles` stay `object` with a title note ("envelope; `registry_errors` is authoritative"). A test asserts
that a registry without `confinement.credentials.safe_types` is refused by BOTH the schema and `registry_errors`.

## #7 and #11: BACKLOG

- **#7 (interpreter state: `PYTHONPYCACHEPREFIX`, `sys.flags.isolated`, `*.pth`/`sitecustomize` files in root-owned site-packages):**
  BACKLOG AUT-47. Owner: kit team for the check and host owner for the process. Condition: B7 wires the gate into a process that
  starts with `-I`, and a start-up test asserts `sys.flags.isolated`, `sys.pycache_prefix` inside the protected installation, and no
  agent-writable `*.pth`/`*customize.py` in any site directory.
  The cheap part, refusing `sys.flags.isolated == 0` in `deployment_check`, is NOT done here: every test process and every current
  entry point run without `-I`. The tests could only stay green by neutralising the new fact in `tests/_deploy.py`, which would test
  nothing. It belongs to the same change that starts the enforcement process with `-I` (AUT-43).
- **#11 (O(n²) log verification on append):** BACKLOG AUT-48, owner kit team, condition: incremental verification from the anchored
  head, with a full verify at start-up and in `kit-trace`, plus a measured benchmark.

## Nag measurement (results)

**Method.** `scripts/credential_nag.py` runs the production `confine()` on a `Read` of every tracked regular file. "Before" means the
kit at `<private-sha>`, run as an export. "After" means this change; with a per-repository file, it is passed via
`--agent-config DIR`. The three synthetic trees were built in a temp directory for this measurement only, using synthetic content
modelled on the reviewer's by-kind counts. No other repository on the host was read. They are:
- **web**: an Astro app, 65 files (34 `.astro`, 9 `.svg`, 4 dotfiles, `package.json`, `tsconfig.json`, `wrangler.jsonc`, `.ts`,
  `.css`, `.md`);
- **cms**: 97 files (36 `.astro`, 27 migrations plus 1 seed `.sql`, 4 `.svg`, 3 dotfiles, ...);
- **worker**: 8 files.

| Tree | Before (0.25.5 rule) | After, no per-repo file | After, with the per-repo file | Left after the per-repo file |
|---|---|---|---|---|
| pin-kit (314 tracked) | 167 (53.2%) | 167 (53.2%) | **53 (16.9%)** | 34 content hits in `.py`/`.md` (synthetic token fixtures, `token`-named keys), 12 `.json` + 2 `.jsonl` content hits (`token_usage`, `secret-refusal`), `core/data/capabilities.json`, `pyproject.toml`, 2 dotfiles, 2 extension-less scripts with token keys |
| web (65) | 50 (76.9%) | 50 (76.9%) | **5 (7.7%)** | 4 dotfiles, `wrangler.jsonc` |
| cms (97) | 74 (76.3%) | 74 (76.3%) | **5 (5.2%)** | 3 dotfiles, `wrangler.jsonc`, the seed `seed/dev-seed.sql` (not under the reviewed `migrations/` prefix) |
| worker (8) | 4 (50.0%) | 4 (50.0%) | **2 (25.0%)** | `.gitignore`, `wrangler.jsonc` |

The camelCase rule (#4), the basename rule (#5) and the two new content patterns added no hit in any of the four trees. Only c) moves
the per-file numbers. a) removes the re-read multiplier, and b) removes the repo-wide search question. Neither shows in a per-file
count.

**Target (<= ~15%).** Met for web and cms. **Not met for pin-kit (16.9%).** Every remaining file there has content or name
EVIDENCE (token-shaped fixtures, keys named `token`/`secret`), not a type-only hit, and lowering that would mean ignoring
credential-named keys: the hole F2 closed. **Not met for the worker (25%)**, because 2 of 8 files is a small denominator.
`wrangler.jsonc` was deliberately left sensitive in every tree. It names bindings and account ids, and making it safe is a human's
per-repository call, not this measurement's.

The per-repository files used (each in a temp `agent_config` root):

```json
{"version": 1, "repos": {"/tmp/b0g-trees/web": {"reason": "synthetic: Astro pages/components and icons are markup; package/tsconfig are build metadata",
  "rules": [{"prefix": "", "safe_extensions": ["astro", "svg"], "safe_names": ["package.json", "tsconfig.json"], "no_extension": false}]}}}
```

- **cms:** the same plus `{"prefix": "migrations/", "safe_extensions": ["sql"], ...}`. Seeds stay sensitive.
- **worker:** `safe_names: ["package.json", "tsconfig.json"]` only.
- **pin-kit:** prefix rules:
  - `json` under `schemas/`, `examples/`, `adapters/` and `providers/`;
  - `json`/`jsonl` under `deployments/`;
  - `json`/`jsonl`/extension-less under `tests/fixtures/`;
  - `json`/`service`/`timer` under `docs/`;
  - extension-less under `bin/`.
  `policy/`, `pyproject.toml` and the dotfiles stay sensitive.

## Follow-ups routed to BACKLOG

- AUT-47: #7, interpreter state.
- AUT-48: #11, O(n²) log verification.
- AUT-49: from the maintainer: if time allows, replace the classification-only stub in core/shadow_replay.py by a classification-only parameter
  in the core after an independent review. Not done here, because another work stream owns `core/shadow_replay.py`.
- AUT-50: the search executor contract (`excludes`, `search_admits`). Nothing enforces it until an executor exists (AUT-11).
- AUT-51: whether Claude Code's Grep follows symlinks (the review's "could not verify"). With #3 the classification no longer depends
  on it, but the executor contract does.

## Review-readiness table (passes 1-6)

Every test id below was run together in one command (the report shows `OK`).

| Pass / class | Protecting test id(s) | Status | Outstanding assumption / owner / condition |
|---|---|---|---|
| 1 D1 precedence: grant before approval | `test_b0b_review.F3ApprovalVsAuthorization` | closed | none |
| 1 D2 single-use approval, retry by execution id | `test_b0b_review.F4SingleUseApproval`; `test_b0g_review.R1aReusableReadApproval` (read-only reuse, refusals) | closed; narrowed by B0G #1 a) for read-only, content-bound reads | executor uses `execution_id` as idempotency key (AUT-03/04, kit team, B7) |
| 1 D3 fail-closed gate | `test_b0b_review.A8StateFailure`; `test_b0f_review.F1DeploymentCheck.test_f1_decide_fails_closed_on_any_deployment_error` | closed | none |
| 1 D4 descriptor shown to approver | `test_b0b_review.F7Descriptor`, `test_b0b_review.F8ActionShown` | closed | none |
| 1 D5/D6 sidecar + external anchor | `test_b0b_review.F5Anchor`, `test_b0b_review.F6Sidecar` | closed for the gate contract | OS ownership of log/checkpoint (AUT-01/02, host owner, separate uid) |
| 1 D7 protected resources on resolved targets | `test_b0b_review.F1ProtectedResources`, `test_b0b_review.F2Confinement`; `test_b0g_review.R3SymlinkedDirectory` | closed (B0G #3 closes the search-through-symlinked-dir part) | Grep executor symlink behaviour (AUT-51) |
| 1 D9 schema semantics | `test_b0b_review.F11Schema`, `test_b0b_review.F11Differential`; `test_b0g_review.R12SchemaModelsCredentials` | closed (registry schema now models `confinement.credentials`) | `tools`/`aliases`/`exec_profiles` stay envelope-only (documented) |
| 2 E1 OS-like resolution, checked open | `test_b0c_review.R1SymlinkDotDot`, `test_b0c_review.R1OpenChecked`; `test_b0g_review.R1bSearchExcludes.test_1b_search_admits_is_the_executor_seam` | closed for the contract | no executor yet (AUT-11, AUT-50) |
| 2 E2 raw shell only as simple argv | `test_b0c_review.R2ShellBinding` | closed | aliases/PATH/env unbound (AUT-36) |
| 2 E3 hardlinks / case-Unicode aliases | `test_b0c_review.R3Aliases`; `test_b0g_review.MutationGaps.test_m7_fold_check_in_cred_type_is_equivalent_today` | closed; M7 proven equivalent | none |
| 2 E4 approver sees the whole redacted action | `test_b0c_review.R4LongAction` | closed | none |
| 3 D0 profile binding | `test_b0d_review.F1ExecProfiles`, `test_b0d_review.F1ProfileData` | closed | none |
| 3 D1 classify and fingerprint the same object | `test_b0d_review.F2SnapshotRace` | closed | none |
| 3 D2 multiply-linked read = credentials | `test_b0d_review.F3HardlinkRead`; `test_b0g_review.R1bSearchExcludes.test_1b_refusal_path_name_content_and_link_evidence_still_asks` | closed (also for search after B0G #1 b) | none |
| 3 D3 oversized actions refused | `test_b0d_review.F4Oversized` | closed | none |
| 3 D4 ASCII digit classes | `test_b0d_review.F5SchemaDigits` | closed | none |
| 4 E0 no approvable code execution from the workdir | `test_b0e_review.E0SymlinkReferentRepro`, `test_b0e_review.E0NoCodeRunningProfiles` | closed | B13 sandbox for test runs |
| 4 E1 cat/ls/wc bind the symlink referent | `test_b0e_review.E1ReaderSymlinks` | closed | none |
| 5 F1 installation writable by the agent | `test_b0f_review.F1ReviewRepro`, `test_b0f_review.F1DeploymentCheck`; `test_b0g_review.MutationGaps`, `test_b0g_review.R6HostGids` | closed for observable facts; gids now derived from the host | interpreter state (AUT-47, B7); uid truthfulness (AUT-44, adapter) |
| 5 F2 credential content detection | `test_b0f_review.F2ReviewRepro`, `test_b0f_review.F2StructuredSecondLayer`, `test_b0f_review.F2ResidualRisk`; `test_b0g_review.R4CamelCaseKeys`, `test_b0g_review.R5BareValues`, `test_b0g_review.R2BoundedScan` | closed for the type rule; content layer best-effort | AUT-45 (product owner) |
| 5 F3 context and capability set bound | `test_b0f_review.F3ReviewRepro`, `test_b0f_review.F3ContextFields`, `test_b0f_review.F3CapabilitySetInApproval`; `test_b0g_review.R9RejectStands`, `test_b0g_review.R10OpenEntryReopened` | closed | B5 keeps `capabilities` and refuses answers to superseded escalation ids |
| 6 #1 nag / availability | `test_b0g_review.R1aReusableReadApproval`, `test_b0g_review.R1bSearchExcludes`, `test_b0g_review.R1cLocalSafeTypes` | designed + implemented (a, b, c); target met for 2 of 4 trees | AUT-46 (product owner, B9 data); AUT-50 executor |
| 6 #2 quadratic scan | `test_b0g_review.R2BoundedScan` | closed | none |
| 6 #3 symlinked directory in search | `test_b0g_review.R3SymlinkedDirectory` | closed | AUT-51 |
| 6 #4 camelCase keys | `test_b0g_review.R4CamelCaseKeys` | closed | none |
| 6 #5 bare values | `test_b0g_review.R5BareValues` | partly closed | `db_pass.md` with a bare value stays residual (AUT-45) |
| 6 #6 gids | `test_b0g_review.R6HostGids` | closed for gids | AUT-44 for the uid |
| 6 #7 interpreter state | none (BACKLOG) | open | AUT-47 (kit team + host owner, B7 process with `-I`) |
| 6 #8 test gaps | `test_b0g_review.MutationGaps` | closed (M7 equivalent) | none |
| 6 #9 reject laundering | `test_b0g_review.R9RejectStands` | closed | none |
| 6 #10 open-entry ping-pong | `test_b0g_review.R10OpenEntryReopened` | closed | B5 contract (superseded escalation ids) |
| 6 #11 O(n²) log verify | none (BACKLOG) | open | AUT-48 (kit team) |
| 6 #12 schema weaker than validator | `test_b0g_review.R12SchemaModelsCredentials` | closed | none |

## Policy changes to existing tests (stated reasons)

- `test_b0f_review.F2ReviewRepro.test_f2_review_repro_search_over_json_password_needs_credentials` and
  `F2SensitiveByType.test_f2_type_rule_applies_to_search_and_resolved_targets`: a search over a file that is sensitive by type only
  now EXCLUDES it rather than asking (#1 b). The tests assert that the file is either escalated or in `excludes`, that
  `search_admits` refuses it, and that an explicit search of the file still needs `credentials`. The class (the file reaching a search
  without `credentials`) stays closed.
- `test_b0f_review.F2ResidualRisk`: the URL-userinfo fixture is detected now (#5), so it moved to `F2StructuredSecondLayer`. The
  residual list keeps an innocent-key case without a URL.
- `test_autonomy_gate`: the independent oracle encodes #1 a) (a consumed read-only approval is reusable when the file exists) and
  #1 b) (type-only search members are excluded).

## Failing-before evidence (recorded)

The FINAL `tests/test_b0g_review.py` was run against an export of `<private-sha>` (0.25.5 plus kit-shadow):
`Ran 42 tests, FAILED (failures=45, errors=3)`, with subtests counted. 27 of the 42 tests fail. Each review repro fails on its own
assertion:
- #1 a) `test_1a_review_repro_reread_of_identical_bytes_is_allowed`: `('park', 'rule.credentials') != ('allow', 'human_approved')`.
- #1 b) `test_1b_review_repro_grep_beside_package_json_needs_only_search`: `('deny', 'outside_grant') != ('allow', 'within_policy')`.
- #1 c) the five `R1cLocalSafeTypes` tests: the file is ignored, so the reads stay `credentials` and the forbidden rules do not park.
- #2 `test_2_review_repro_long_kv_line_is_bounded`: `80000 not less than or equal to 20000 : sensitive_key calls`. Also
  `test_2_captured_value_is_bounded` (5,000-char value), plus the per-line cap, search-stop and budget tests.
- #3 `test_3_review_repro_search_through_symlinked_dir_sees_the_target`: `within_policy`, with no `excludes` and no `credentials`.
- #4 `test_4_review_repro_camel_case_terms_are_detected`: `cfg = {"passWord": "abc12"}`, `userPassWord`, `PassPhrase` and `APIkey`
  are all not detected.
- #5 `test_5_review_repro_bare_values_are_detected`: `'credentials' not found in ['read_workdir'] : token.txt`. The same holds for
  `api_key.md`, `deploy.sh`, `conn.py` and `c2.sh`.
- #6 `test_6_review_repro_empty_gids_for_a_real_user_are_refused`: `[]`, i.e. no error for empty gids. The pure-function test errors
  with `unexpected keyword argument 'os_gids'`.
- #9 `test_9_review_repro_hardlink_does_not_launder_a_reject`: `'rule.credentials' != 'human_rejected'`.
- #10 `test_10_review_repro_stale_open_entry_asks_once_with_the_new_set`: `escalate` is False (`gate_open`, no new question).
- #12 `test_12_registry_without_safe_types_is_refused_by_schema_and_validator`: the schema accepts a registry without `safe_types`.

Passing on `<private-sha>` (guards and refusals, not fixes):
- the five `R1aReusableReadApproval` refusal tests;
- `test_1b_refusal_explicit_sensitive_target_still_asks`;
- `test_3_symlink_cycle_terminates_and_outside_link_is_outside`;
- `test_5_negatives_do_not_nag`;
- the six `MutationGaps` tests.

For #8 the red evidence is the mutant. On a scratch copy of the final tree, each mutant was applied and the 8 modules were run
(`test_b0b/c/d/e/f/g_review`, `test_autonomy_gate`, `test_autonomy_schemas`):
- M3, M10, M11, M12 and M21 are KILLED, each by its new `test_m*` test;
- M7 SURVIVES. It is an equivalent mutant (see #8), and its test proves the equivalence exhaustively.
