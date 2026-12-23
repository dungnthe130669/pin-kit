# B0H decisions: seventh review pass of the autonomy gate (target 0.25.8)

Source: review pass 7 of 0.25.6 (`<private-sha>`), thirteen findings. The pass was done by a model from the SAME family as the code author,
because the provider refused an independent other-vendor pass. It is therefore weaker evidence than an independent review, and this
document claims no vendor independence. The review found no gate bypass. Two findings are HIGH for availability, both in search.

Scope of this change:
- **Fixed, each with a test first seen failing on `<private-sha>` on its own assertion:** #1-#11 and #13.
- **Routed to BACKLOG:** #12 (a key longer than 128 characters, UTF-7 text). It is added to the AUT-45 residual list, owner product
  owner.

This document was written before the code. The "Results" sections at the end were filled in after the implementation.

## #1 (HIGH, availability): one evidence-bearing file escalated the whole search

**Finding.** `_search_caps` added `credentials` to the WHOLE search as soon as one member file had a path-pattern hit, a name hit, a
second link or a content hit. On this repository, 40 of 420 files carry such evidence, spread over `core/`, `tests/`, `adapters/`
and `docs/`. A grep over the root or over any of these directories therefore asked a human every time, and a search approval is
single-use.

| Option | Effect | Limit |
|---|---|---|
| keep escalating on member evidence | the human sees every search that touches a sensitive file | nearly every repo-wide grep asks: the nag the finding is about |
| make search approvals reusable | fewer repeated questions | a search descriptor does not bind the content of later files (B0G #1 a); rejected again |
| **exclude every sensitive member; escalate only when the EXPLICIT target is sensitive** | a repo-wide grep needs only `search_workdir`; the agent is told the result is partial | an excluded file's matches are invisible to the agent; it must `Read` it (asks, reusable per content) |

**Chosen.** For a search, a member file reached by the walk (not the explicit target) is classified as before. Instead of adding
`credentials`, every sensitive member goes into `excludes`, with its lexical path and its resolved path. Sensitive means any of:
- a dot component;
- a path-pattern hit or a basename-token hit;
- a second link;
- a type outside the (local) safe set;
- a content hit in a safe type.

The search escalates (`credentials`) only when the explicit target, i.e. the `path` argument itself, is sensitive: a sensitive file,
or a directory with a dot component, a path-pattern hit or a name hit.

**Why this opens no hole.** `search_admits` (the executor contract) already refuses every one of these classes when the decision does
not hold `credentials`: an excluded path, a dot component, a path or name hit, a second link, a type outside the safe set, a content
hit. A sensitive file therefore still cannot reach a search without an approval. The only new disclosure is the PATH of an excluded
file, and paths are already visible to the agent via `Glob`, which needs only `search_workdir`.

**Partial result.** The decision carries `partial: true` whenever `excludes` is non-empty. The executor must tell the agent that the
result is partial and name the excluded paths (paths only, never content).

**Refusal tests.** An explicit sensitive target still asks. Members with path, name, link or content evidence appear in `excludes`
and are not read. `search_admits` refuses each of them.

## #2 (HIGH, availability): `.git/` and `node_modules/` counted against `search_max_files`

**Finding.** The walk counted every entry, `.git/objects` and `node_modules/` included, so a repository with more than 20,000 such
entries parked `gate_error` on every repo-wide search, and nobody was asked.

| Option | Effect | Limit |
|---|---|---|
| raise `search_max_files` | fewer parks | a bigger tree still parks, and the walk gets slower under the goal lock |
| honour `.gitignore` | matches what rg does by default | the agent can write `.gitignore`: it would choose what the gate classifies; rejected |
| **prune dot directories; let the per-repo file carry reviewed `search_prune` prefixes** | `.git/`, `.venv/` and `node_modules/` (when listed) are neither walked nor counted | `node_modules/` needs one human-reviewed line per repository |

**Chosen.**
- A directory whose name starts with `.` (relative to the read root, or to the explicit target) is not entered. Its lexical and
  resolved paths are recorded in `excludes` as directory prefixes ending in `/`. `search_admits` refuses any path under a recorded
  prefix, and already refused any dot component.
- The per-repository `credential-safe-types.json` (B0G #1 c) may carry `search_prune`: a list of relative directory prefixes
  (`node_modules/`, `dist/`) for that repository. They are pure exclusions: pruned from the walk, recorded in `excludes`, refused by
  `search_admits`. The file lives in the protected `agent_config` root, so the agent cannot add a prefix without `permission_edit`.
- `.gitignore` is not read.

**Limit.** A JS repository without a reviewed `search_prune` still exceeds the cap with a large `node_modules/`. Since #13 that is a
`search_too_large` deny, which tells the planner to narrow the path, not a silent park.

## #3 (MEDIUM, executor contract): the documented ripgrep mapping excluded nothing

**Finding.** B0G-DECISIONS said `--glob '!<path>'` for each entry. `excludes` holds absolute paths. Measured on ripgrep 14.1.0, an
absolute negated glob does not match, so the "excluded" file is still searched while the descriptor says it is excluded.

| Option | Effect | Limit |
|---|---|---|
| root-relative glob, metacharacters escaped | one rg call | escaping rules differ between tools and versions; a mistake is a silent disclosure |
| **explicit file list: walk the target, keep only files `search_admits` admits, pass them to the search tool as operands** | what is searched is exactly what was admitted | the executor walks the tree a second time |

**Chosen.** The rg mapping is removed from the documentation. `autonomy_policy.search_file_list(top, decision, registry, ctx)` returns
the admitted files: the same walk (dot directories and `search_prune` prefixes pruned), filtered through `search_admits`. The executor
runs the search tool on that list, for example `rg -l -- PATTERN FILE...`, without `--hidden` and without `--follow`, because the
symlinked-directory members are already in the list by their own paths. A test runs the real `rg` on the list (skipped when `rg` is
absent) and proves that the excluded file is not listed. A second test records that the old absolute-glob mapping DOES list it.

## #4 (MEDIUM, security): a repo-supplied safe-types file was honoured

**Finding.** `_local_rules` read `credential-safe-types.json` from every `agent_config` root without checking where the root is. With
`<wd>/.claude` as a root (Claude Code's project config lives there), a committed file could make `config/prod.json` a safe type.

| Option | Effect | Limit |
|---|---|---|
| park whenever such a file exists inside the workdir | loud | any repository that ships the file parks every action: a denial of service an upstream commit can cause |
| **ignore a root that lies inside a read/write root or the workdir; park when the file or its root is writable by the agent uid** | repository content never widens the safe set; a deployment fault is visible | a human who put the file under the workdir on purpose sees no effect (documented in DEPLOYMENT.md) |

**Chosen.**
- A root that lies inside any read or write root, or inside the workdir, is not a policy source. Its file is ignored: the strict
  built-in classification stays. The file's content can come from git, a pull request or a pull, so no review is implied.
- The file, its root directory, and every ancestor are checked with the deployment check's writability rule (owner, group in the
  agent's gids including `host_gids`, other-writable, ACL; an ancestor in a sticky directory counts only when the agent owns it or
  the child). If the agent uid can write any of them, the gate parks `gate_error`. Silently ignoring would hide the deployment fault
  that DEPLOYMENT.md says must not exist.

**Refusal test.** A safe-types file in `<workdir>/.claude` that makes `config/` JSON safe: `Read config/prod.json` still needs
`credentials`. An agent-owned file in a root outside the workdir parks.

## #5 (MEDIUM): excludes depended on walk order once `credentials` was hit

**Finding.** After the first evidence hit, `one()` returned early, so files walked later were neither classified nor excluded, and a
credentials-approved search admitted everything not excluded.

**Chosen.**
- Every member is classified, whatever was found before. Only content scanning is skipped, and only for a member that is already
  sensitive by path, name, link or type (it is excluded either way).
- **A search's `credentials` approval does NOT cover sensitive members.** `excludes` always apply. With #1, `credentials` is held only
  when the explicit target is sensitive. The approval then covers the explicit target file, or the members of the explicit directory
  that are not sensitive on their own. For that judgement, a member is classified RELATIVE to the explicit target, so the target's own
  dot component does not count against it. A type-only member of an approved `.github/` search (a `.yml`) is excluded. To read it the
  agent uses `Read`, whose approval is reusable per content.
- `search_admits` applies the same rule at search time, so a file created after the check is judged the same way. The explicit
  targets are bound in the descriptor and returned in the decision as `search_targets`.

## #6 (LOW-MEDIUM): the per-repo rule's forbidden list was a denylist with gaps

**Finding.** `ppk`, `tfstate`, `tfvars`, `asc`, `crt`, `der`, `age`, `gpg`, `sops`, `kubeconfig`, `sqlite`, `db`, `dump` and `bak`
passed repo-wide. A repo-wide `safe_names` entry such as `settings.json` matched at every depth, so config files could be made safe
by name although `json` is forbidden repo-wide.

**Chosen (policy data, `local_safe_types`).**
- `allowed_extensions`: an ALLOWLIST of extensions a per-repository rule may name. It covers markup, source, templates and assets that
  are text (`astro`, `svg`, `sql`, `mdx`, `graphql`, ...), plus the config family, which stays allowed only under a prefix
  (`forbidden_repo_wide`). Anything else is refused and the gate parks.
- `allowed_bare_names`: the extension-less names a rule may list (`dockerfile`, `procfile`, ...). An extension-less name outside the
  list (`kubeconfig`) is refused.
- A `safe_names` entry with an extension needs that extension in `allowed_extensions` or in the global `safe_extensions`.
- A repo-wide `safe_names` entry (`prefix: ""`) matches only the top-level path (`package.json` at the root, not
  `config/package.json`). Under a prefix it matches at any depth below the prefix.
- `registry_errors` refuses an allowlist that intersects `forbidden_extensions` or that a credential path pattern matches. The per-rule
  forbidden check stays as a second layer, but it can no longer fire on its own (see the mutation results for `q`).

**Limit.** The allowlist is policy data: widening it is a reviewed registry change (`permission_edit`, new policy revision).

## #7 (LOW-MEDIUM, availability): the key/value rule fired on code identifiers

**Finding.** `_SAFE_TOKEN = re.compile(...)`, `"kit-hook-secret-scan": _spec(...)`, `SECRET_RULE_KEYS = ("name", "pattern")`: in source
code the key/value rule counts any value, so most of this repository's content hits were code, not secrets.

| Option | Effect | Limit |
|---|---|---|
| drop the key/value rule for code | no false positives | `API_KEY = "sk-live-..."` without a token shape would be missed: rejected |
| **for CODE extensions only, count a value that starts with a quoted literal of >= 6 characters or is a bare token-shaped word** | calls, identifiers, attribute access, tuples and short literals no longer count | a secret passed through a call (`decrypt("...")`) or split over lines is missed by this rule |

**Chosen.**
- New policy data `credentials.kv_code_extensions`: source-code extensions (`py`, `js`, `ts`, `go`, `rs`, `java`, ...). Not prose, not
  markup (`html`, `vue`, `svelte`) and not shell (`sh`, `bash`, `zsh`, `fish`, `ps1`), where `TOKEN=abcdef1234` is a config-style
  assignment. Both the lexical and the resolved basename must have a code extension; anything else keeps the old rule.
- In those files a key/value match counts only when its value, after an optional type annotation (`password: str = ...`) and the `=`
  of Go's `:=`, either starts with a quoted literal (optional string prefix such as `r`, `b`, `f`, `@`) whose content is at least 6
  characters, or is a bare word of at least 6 characters that is not an identifier, a dotted name, a number or a call.
- Unchanged everywhere: the content patterns (`password = <6+ chars>`, URL userinfo, `-u user:pass`, `aws_secret_access_key`, ...),
  the token shapes, the JSON pair parser, and the old rule for config, prose and shell types.

**Measurement.** `scripts/credential_nag.py` on this repository and the three synthetic b0g trees, before and after (see "Nag
measurement (results)"). Every b0b-b0g refusal test stays green. Each loosening has a refusal test showing a literal secret in code is
still detected.

## #8 (LOW, DoS): the content hash was not bounded by the budget

**Options.** Treat `size > content_scan_max_bytes` as a hit before hashing and bind a capped hash plus identity, or check the budget
inside the hash loop.

**Chosen: check the budget per 1 MiB chunk** in `_snapshot` and `_sha_file`. The descriptor keeps the full sha256, which `read_checked`
needs to deliver exactly the checked bytes. A capped hash would let an executor deliver bytes nobody hashed. Over budget the gate parks
`gate_error`, as for any other confine overrun. A huge file is still readable when it hashes within `CONFINE_BUDGET_S`.

## #9 (LOW): surviving mutants

Tests added for `n` (repo-wide `no_extension` refused), `q` (`safe_names: ["prod.env"]` refused), `d` (a hard-linked local file parks)
and `c` (a `search_prune` prefix is refused by `search_admits`; with the new member rule, only an exclude prefix makes the excludes
check observable). For `b`/`r`, two tests with a modified registry. `r`: `read` carries an arg_rule adding a non-outward stop-list
capability (`irreversible`), so reuse must be refused. `b`: `credentials` itself is marked outward, so reuse must be refused. The
mutation run on a scratch export is in "Mutation results".

## #10 (LOW): documentation drift on what is bound and what is shown

**Chosen.**
- Bound: B0G-DECISIONS said the per-repository file's canonical content and sha256 are bound. The code binds `{file, reason, rules}`
  (and now `search_prune`) of THIS repository's entry. That is functionally sufficient: another repository's entry cannot change this
  repository's classification. The DOCUMENT is changed to say what is bound.
- Shown: B0G-DECISIONS said `excludes` are shown to any approver. The question showed only tool, cwd and args. The CODE is changed:
  the question now also states the number of excluded paths and that they are listed in the record field `action.excludes`. The
  list itself is not inlined, because a question is capped at `QUESTION_MAX` characters.

## #11 (LOW): blocking opens between admit and read

**Chosen.** `_content_hit` and `_sha_file` open through `_walk_open` with `O_NONBLOCK` (no symlink is followed) and `fstat` the descriptor.
A non-regular object counts as a content hit in `_content_hit` and as "no hash" in `_sha_file`, so a FIFO swapped in after the
`isfile` check no longer blocks the gate. Test: a FIFO, with the `isfile` check forced true.

**Limit.** `search_admits` returns a bool and the executor opens later by path. `search_file_list` narrows the window, and the
executor should open each file with `O_NOFOLLOW`. Closing it fully needs fd passing in the executor (AUT-50).

## #12 (LOW): residual content misses: BACKLOG

A key longer than 128 characters and UTF-7 text are added to the AUT-45 residual list (owner: product owner). The type rule is the
boundary, and both are content-layer misses in safe types.

## #13 (LOW): an oversize or slow search ended as a silent park

**Chosen.** New deny reason `search_too_large` (outcome `deny`, escalate false) in the closed reason-code set, the escalation schema
enum, ESCALATION.md and the tests that enforce the set. It is returned when a search walk exceeds `search_max_files` or the confine
budget. It is checked right after `no_capability` and before `outside_grant`, because the capability set of an unfinished walk is
incomplete. A deny is the safe direction, and it tells the planner to narrow the path. A `Read` over budget still parks `gate_error`.

## A defect found while fixing #1: a whole-root search always looked like a dot directory

`_dot_component` computed the path of each explicit target relative to the read root that contains it. For the root itself,
`relpath(root, root)` is `.`, and `.` starts with a dot. So `Grep {"pattern": "x"}` and `Grep {"path": "."}` escalated whatever the
tree held, independent of member evidence. A root now has no components. The repro is `test_1_review_repro_...`: it searches the root
and stays `within_policy` only with both fixes. Mutant `h1c` (below) confirms that a test kills the old behaviour.

## Policy changes to existing tests (stated reasons)

Each change keeps the class "a sensitive file reaches a search without `credentials`" closed. The tests now assert the stronger
B0H form through a shared helper, `test_b0b_review.withheld(box, decision, rel)`. A file is withheld when the decision holds
`credentials`, or when the file's resolved path is in `excludes`, `search_admits` refuses it, AND `search_file_list` does not
contain it. Where the old test used a member to make the search ask, the new test also checks that the same file as the EXPLICIT
target still asks.
- `test_b0b_review.F2Confinement.test_f2_grep_authorizes_each_accessed_file`: `.env` beside `src/` is withheld; `Grep path=.env` asks.
- `test_b0d_review.F3HardlinkRead.test_f3_review_repro_grep_hardlink`: the explicit hard-linked `report.txt` still asks. As a member
  of a root search, `report.txt` and `.netrc` are withheld.
- `test_b0f_review.F2StructuredSecondLayer.test_f2_structured_layer_also_feeds_search`: the content-hit member is withheld; as the
  explicit target it asks.
- `test_b0g_review.R1aReusableReadApproval.test_1a_refusal_search_approval_stays_single_use`: the escalating search now targets
  `d/.env` explicitly, because a member no longer escalates. Single-use is still asserted.
- `test_b0g_review.R1bSearchExcludes.test_1b_refusal_path_name_content_and_link_evidence_still_asks`: each evidence kind as a member
  is withheld, and as the explicit target it asks.
- `test_b0g_review.R2BoundedScan.test_2_search_stops_content_work_once_credentials_is_found` became
  `test_2_search_scans_content_only_of_members_not_already_sensitive`. The B0G rule "stop scanning after the first hit" is the cause
  of #5 (excludes depended on walk order), so it is replaced: every member is classified, and content is scanned only for members no
  other rule already made sensitive. The test asserts exactly 40 content scans for 40 safe `.py` files beside 40 `.json` files and a
  `.env`. The work stays bounded by `search_max_files` and the confine budget.
- `test_b0g_review.R3SymlinkedDirectory.test_3_review_repro_search_through_symlinked_dir_sees_the_target`: the content-hit file
  reached through the symlinked directory is withheld under both its lexical and its resolved path.
- `test_b0g_review.R5BareValues.test_5_name_rule_also_feeds_search`: `api_key.md` as a member is withheld; as the target it asks.
- `test_autonomy_gate` oracle: a directory search adds `credentials` only for an explicit target with a dot component or a
  path-pattern hit (the workdir itself has none). The member-evidence helper `_oracle_evidence` is removed.

## Failing-before evidence (recorded)

The FINAL `tests/test_b0h_review.py` was run against an export of `<private-sha>`, with this document copied in so the doc test
can read it. Result: `Ran 46 tests, FAILED (failures=75)`, with subtests counted: 31 of the 46 tests fail. Every failure is an
assertion failure; there are no errors. Each repro fails on its own assertion:
- #1 `test_1_review_repro_repo_wide_grep_beside_evidence_files_needs_only_search`: `('deny', 'outside_grant') != ('allow', 'within_policy')`.
  `test_1_clean_tree_is_not_partial`: `('within_policy', [], None) != ('within_policy', [], False)` (no `partial` field).
  `test_1_refusal_excluded_members_are_not_in_the_executor_file_list`: `executor helper search_file_list exists`.
- #2 `test_2_review_repro_git_and_node_modules_do_not_park`: `('park', 'gate_error') != ('allow', 'within_policy')`.
  `test_2_refusal_gitignore_is_not_honoured`: `('park', 'gate_error') != ('deny', 'search_too_large')`.
- #3 `test_3_real_rg_on_the_admitted_list_does_not_list_the_excluded_file`: `executor helper search_file_list exists`.
  `test_3_documented_glob_mapping_is_gone`: the B0G glob mapping text is still present.
- #4 `test_4_review_repro_claude_dir_inside_workdir_is_ignored`: `'within_policy' != 'outside_grant'`. The two writable tests:
  `('allow', 'within_policy') != ('park', 'gate_error')`.
- #5 `test_5_review_repro_excludes_do_not_depend_on_walk_order`: `'credentials' unexpectedly found`, with excludes
  `['.../a/aa.json']` only. `test_5_credentials_approval_...`: `.cfg/aa.json not found in []`.
- #6 `test_6_review_repro_gap_extensions_are_refused`: `[] is not true : ppk`, for all 34 subtests (17 extensions, repo-wide and
  prefixed). `test_6_review_repro_repo_wide_safe_name_matches_only_at_the_top`: `'credentials' not found in ['read_workdir']` for
  `config/settings.json`. `test_6_names_...`: `prod.tfstate` and `kubeconfig` accepted.
- #7 `test_7_review_repro_code_identifiers_do_not_count`: `True is not false : _SAFE_TOKEN = re.compile(...)`, for 11 of 12 lines.
  `password = None` already passed.
- #8 `test_8_review_repro_big_file_hash_stops_at_the_budget`: `('park', 'rule.credentials') != ('park', 'gate_error')`. All 64 MiB
  were hashed and the budget was never consulted.
- #10 `test_10_question_states_the_excluded_paths`: `'1 path(s) excluded' not found`. `test_10_docs_...`: the B0G sentence is
  still present.
- #11 `test_11_review_repro_content_hit_on_a_fifo_does_not_block`: `{'blocked': True, 'v': False}`. The reader blocked until the
  test opened the FIFO's other end. `test_11_sha_file_...`: blocked, then returned the empty-content hash.
- #5 (added after the mutation run) `test_5_files_outside_the_search_target_are_refused`: `None != ['.../wd/src']` (no
  `search_targets`).
- #13 `test_13_review_repro_oversize_search_is_a_dedicated_deny`: `('park', 'gate_error', False) != ('deny', 'search_too_large',
  False)`. Also the slow-search, closed-set and gate-record tests.

Passing on `<private-sha>` (guards and refusals that hold before and after, not fixes):
- `test_1_refusal_explicit_sensitive_target_still_asks`;
- `test_3_old_absolute_glob_mapping_really_did_not_exclude` (records the reviewed rg fact);
- `test_4_the_same_file_in_a_root_outside_the_workdir_is_honoured`;
- `test_5_approved_explicit_file_target_is_admitted`;
- `test_6_markup_and_prefixed_config_stay_allowed`;
- `test_7_refusal_*` and `test_7_code_rule_needs_both_names_to_be_code`;
- `R9MutationGaps` (#9). Its red evidence is the mutation run below.

## Nag measurement (results)

**Method.** `scripts/credential_nag.py` runs the production `confine()` of the kit given by `--kit`. It counts the tracked files a
`Read` would need `credentials` for. With `--search` (new), it also runs a `Grep` of the tree root and of every top-level tracked
directory, and reports which searches need `credentials` (would ask a human), which raise (park), and how many paths each
excludes.
- Before = an export of `<private-sha>`. After = this change.
- The SAME trees were used on both sides:
  - pin-kit at `<private-sha>`, as a git-initialised copy, so the tree does not change with this branch's new test fixtures;
  - the three synthetic trees of B0G (web 65 files, cms 97, worker 8), still present in the temp directory B0G built them in;
  - the per-repository files of B0G. The pin-kit file was re-keyed to the copy's path, with the same rules.
- These are measurements on fixed trees, not on the real workload. Only kit-shadow's `credential_by_type_rate` on real traffic counts
  for the nag target (AUT-46), so no target is claimed here.

**Reads** (files needing `credentials` for `Read`):

| Tree | Before, no per-repo file | Before, per-repo file | After, no per-repo file | After, per-repo file |
|---|---|---|---|---|
| pin-kit @<private-sha> (318) | 169 (53.1%) | 55 (17.3%) | 145 (45.6%) | **31 (9.7%)** |
| web (65) | 50 (76.9%) | 5 (7.7%) | 50 (76.9%) | 5 (7.7%) |
| cms (97) | 74 (76.3%) | 5 (5.2%) | 74 (76.3%) | 5 (5.2%) |
| worker (8) | 4 (50.0%) | 2 (25.0%) | 4 (50.0%) | 2 (25.0%) |

Only #7 moves the read numbers, and only for code files: pin-kit's `.py` hits go from 32 to 8. The 8 left are real literals or
fixtures:
- 5 test modules with synthetic passwords or URL userinfo;
- `core/secrets.py` and `scripts/credential_nag.py` (path pattern);
- `adapters/aider.py`: `"token_usage": "partial"`, a 7-character quoted literal. That is above the 6-character threshold, so it
  still counts. The reviewer's estimate assumed this line would stop counting; it does not.

The synthetic trees hold no code key/value false positives, so they do not move.

**Searches** (root + top-level directories; count that ASK, i.e. need `credentials`):

| Tree | Before, no per-repo | Before, per-repo | After, no per-repo | After, per-repo |
|---|---|---|---|---|
| pin-kit (13 searches) | 9 ask | 10 ask | 1 ask | 1 ask |
| web (5) | 2 ask (root, `.vscode`) | 2 ask | 1 ask (`.vscode`) | 1 ask (`.vscode`) |
| cms (6) | 1 ask (root) | 1 ask | 0 | 0 |
| worker (3) | 1 ask (root) | 1 ask | 0 | 0 |

- The one search left asking in pin-kit is `.github` and in web it is `.vscode`: an explicit dot-directory target, by design.
- Before, every root search asked on all four trees. That answers the reviewer's open question: the web tree has `.env.example`
  (a path hit), and the root search also hit the root-as-dot-directory defect.
- After, pin-kit's root search excludes 32 paths with the per-repository file (146 without it) and needs only `search_workdir`.
- No search raised in either run. These trees hold no `node_modules/`. #2 is covered by `R2Pruning` with a lowered
  `search_max_files`, not by this measurement.

## Mutation results

**Method.** A scratch export of the final tree. Each mutant is one textual change, applied alone. The 9 modules
`test_b0b..b0h_review`, `test_autonomy_gate` and `test_autonomy_schemas` are run on it, and a mutant counts as KILLED only when a
non-documentation test fails. Result: 28 mutants, 27 KILLED, 1 equivalent.
- **The review's survivors, re-targeted at the new code:**
  - `n` (repo-wide `no_extension` check dropped): KILLED by `R9MutationGaps.test_9n_*`.
  - `d` (`st_nlink != 1` dropped): KILLED by `test_9d_*`.
  - `c` (the excludes check in `search_admits` dropped): KILLED by `R2Pruning.test_2_pruned_prefix_is_refused_by_search_admits`.
  - `b` (the outward check in `_reusable_read` dropped): KILLED by `test_9b_*`.
  - `r` (the "only `credentials`" check dropped): KILLED by `test_9r_*`.
  - `q2` (the allowlist dropped from the `safe_names` check): KILLED by `R6LocalAllowlist`.
  - `q` (the `forbidden_extensions` part of the `safe_names` check dropped): **SURVIVES. It is an equivalent mutant.** With #6 a
    name's extension must be in `allowed_extensions` or the built-in `safe_extensions`, and `registry_errors` now refuses either
    list if it intersects `forbidden_extensions` (asserted in `test_6_registry_refuses_an_allowlist_with_a_forbidden_extension`).
    `prod.env` is still refused (`test_9q_*`), now by the allowlist. The forbidden check stays as defence in depth.
- **One mutant per B0H fix, all KILLED:**
  - #1: `h1` (a member escalates instead of being excluded), `h1b` (an explicit sensitive directory does not ask), `h1c` (the
    root-as-dot-directory fix reverted).
  - #2: `h2` (dot directories not pruned), `h2b` (`search_prune` ignored).
  - #3: `h3` (`search_file_list` not filtered through `search_admits`).
  - #4: `h4` (a root inside the workdir honoured), `h4b` (an agent-writable file accepted).
  - #5: `h5` (members not judged relative to the approved target), `h5b` (a credentials-held search admits every member), `h5c`
    (the outside-the-target check in `search_admits` dropped). `h5c` SURVIVED the first run, because the test probed a file that did
    not exist. `test_5_files_outside_the_search_target_are_refused` was added, and the re-run KILLS it.
  - #6: `h6` (repo-wide names at any depth), `h6b` (extension allowlist off), `h6c` (bare-name allowlist off).
  - #7: `h7` (code rule off), `h7b` (code rule applied to every type), `h7c` (`CODE_LITERAL_MIN = 1`).
  - #8: `h8` (no budget check in the hash loop).
  - #10: `h10` (no excluded count in the question).
  - #11: `h11` (a non-regular object is not treated as a hit).
  - #13: `h13` (no `search_too_large` deny).

## Review-readiness table (passes 1-7)

Every test id below was run together in one command; the report shows `OK`.

| Pass / class | Protecting test id(s) | Status | Outstanding assumption / owner / condition |
|---|---|---|---|
| 1 D1 precedence: grant before approval | `test_b0b_review.F3ApprovalVsAuthorization` | closed | none |
| 1 D2 single-use approval, retry by execution id | `test_b0b_review.F4SingleUseApproval`; `test_b0g_review.R1aReusableReadApproval`; `test_b0h_review.R9MutationGaps` (b, r) | closed; narrowed for read-only content-bound reads | executor uses `execution_id` as idempotency key (AUT-03/04, kit team, B7) |
| 1 D3 fail-closed gate | `test_b0b_review.A8StateFailure`; `test_b0f_review.F1DeploymentCheck.test_f1_decide_fails_closed_on_any_deployment_error` | closed | none |
| 1 D4 descriptor shown to approver | `test_b0b_review.F7Descriptor`, `test_b0b_review.F8ActionShown`; `test_b0h_review.R10ShownAndBound` | closed for args; the excluded-path COUNT is now in the question | `inputs`/`local_policy` stay in the record's `action` only (QUESTION_MAX); B5 UI shows the record |
| 1 D5/D6 sidecar + external anchor | `test_b0b_review.F5Anchor`, `test_b0b_review.F6Sidecar` | closed for the gate contract | OS ownership of log/checkpoint (AUT-01/02, host owner) |
| 1 D7 protected resources on resolved targets | `test_b0b_review.F1ProtectedResources`, `test_b0b_review.F2Confinement`; `test_b0g_review.R3SymlinkedDirectory` | closed | Grep executor symlink behaviour (AUT-51) |
| 1 D9 schema semantics | `test_b0b_review.F11Schema`, `test_b0b_review.F11Differential`; `test_b0g_review.R12SchemaModelsCredentials` | closed (schema models the new keys) | `tools`/`aliases`/`exec_profiles` envelope-only (documented) |
| 2 E1 OS-like resolution, checked open | `test_b0c_review.R1SymlinkDotDot`, `test_b0c_review.R1OpenChecked`; `test_b0h_review.R3ExecutorFileList` | closed for the contract | no executor yet (AUT-11, AUT-50) |
| 2 E2 raw shell only as simple argv | `test_b0c_review.R2ShellBinding` | closed | aliases/PATH/env unbound (AUT-36) |
| 2 E3 hardlinks / case-Unicode aliases | `test_b0c_review.R3Aliases`; `test_b0g_review.MutationGaps.test_m7_fold_check_in_cred_type_is_equivalent_today` | closed | none |
| 2 E4 approver sees the whole redacted action | `test_b0c_review.R4LongAction` | closed | none |
| 3 D0 profile binding | `test_b0d_review.F1ExecProfiles`, `test_b0d_review.F1ProfileData` | closed | none |
| 3 D1 classify and fingerprint the same object | `test_b0d_review.F2SnapshotRace` | closed | none |
| 3 D2 multiply-linked read = credentials | `test_b0d_review.F3HardlinkRead`; `test_b0h_review.R1SearchExcludesEvidence` | closed (read asks; a search member is withheld) | none |
| 3 D3 oversized actions refused | `test_b0d_review.F4Oversized` | closed | none |
| 3 D4 ASCII digit classes | `test_b0d_review.F5SchemaDigits` | closed | none |
| 4 E0 no approvable code execution from the workdir | `test_b0e_review.E0SymlinkReferentRepro`, `test_b0e_review.E0NoCodeRunningProfiles` | closed | B13 sandbox for test runs |
| 4 E1 cat/ls/wc bind the symlink referent | `test_b0e_review.E1ReaderSymlinks` | closed | none |
| 5 F1 installation writable by the agent | `test_b0f_review.F1ReviewRepro`, `test_b0f_review.F1DeploymentCheck`; `test_b0g_review.MutationGaps`, `test_b0g_review.R6HostGids` | closed for observable facts | interpreter state (AUT-47, B7); uid truthfulness (AUT-44) |
| 5 F2 credential content detection | `test_b0f_review.F2ReviewRepro`, `test_b0f_review.F2StructuredSecondLayer`, `test_b0f_review.F2ResidualRisk`; `test_b0g_review.R4CamelCaseKeys`, `test_b0g_review.R5BareValues`, `test_b0g_review.R2BoundedScan`; `test_b0h_review.R7CodeKeyValue` | closed for the type rule; content layer best-effort, code KV rule narrowed with refusal tests | AUT-45 (product owner): long keys, UTF-7, values through calls or split over lines |
| 5 F3 context and capability set bound | `test_b0f_review.F3ReviewRepro`, `test_b0f_review.F3ContextFields`, `test_b0f_review.F3CapabilitySetInApproval`; `test_b0g_review.R9RejectStands`, `test_b0g_review.R10OpenEntryReopened` | closed | B5 keeps `capabilities`, refuses superseded escalation ids |
| 6 #1 nag / availability | `test_b0g_review.R1aReusableReadApproval`, `test_b0g_review.R1bSearchExcludes`, `test_b0g_review.R1cLocalSafeTypes`; `test_b0h_review.R1SearchExcludesEvidence`, `test_b0h_review.R2Pruning`, `test_b0h_review.R7CodeKeyValue` | reads and searches narrowed; measured on fixed trees only | AUT-46 (product owner): kit-shadow `credential_by_type_rate` on the real workload |
| 6 #2 quadratic scan | `test_b0g_review.R2BoundedScan`; `test_b0h_review.R8HashBudget` | closed (the hash loop is bounded too) | none |
| 6 #3 symlinked directory in search | `test_b0g_review.R3SymlinkedDirectory`; `test_b0h_review.R3ExecutorFileList` | closed for classification and executor guidance | AUT-51 |
| 6 #4 camelCase keys | `test_b0g_review.R4CamelCaseKeys` | closed | none |
| 6 #5 bare values | `test_b0g_review.R5BareValues` | partly closed | AUT-45 |
| 6 #6 gids | `test_b0g_review.R6HostGids` | closed for gids | AUT-44 for the uid |
| 6 #7 interpreter state | none (BACKLOG) | open | AUT-47 (kit team + host owner) |
| 6 #8 test gaps | `test_b0g_review.MutationGaps`; `test_b0h_review.R9MutationGaps` | closed (see Mutation results) | none |
| 6 #9 reject laundering | `test_b0g_review.R9RejectStands` | closed | none |
| 6 #10 open-entry ping-pong | `test_b0g_review.R10OpenEntryReopened` | closed | B5 contract |
| 6 #11 O(n²) log verify | none (BACKLOG) | open | AUT-48 (kit team) |
| 6 #12 schema weaker than validator | `test_b0g_review.R12SchemaModelsCredentials` | closed | none |
| 7 #1 search escalated on member evidence | `test_b0h_review.R1SearchExcludesEvidence` | closed | executor honours `search_file_list`/`search_admits` (AUT-50) |
| 7 #2 `.git`/`node_modules` counted | `test_b0h_review.R2Pruning` | closed (dot dirs pruned; `search_prune` reviewed per repository) | `search_prune` is a root-anchored prefix: nested `node_modules/` needs its own line (AUT-52) |
| 7 #3 rg glob mapping excluded nothing | `test_b0h_review.R3ExecutorFileList` | closed (mapping withdrawn, explicit list, real-rg test) | rg absent -> those two tests skip; executor (AUT-50) |
| 7 #4 repo-supplied safe-types file | `test_b0h_review.R4RepoSuppliedSafeTypes` | closed | host_gids sees no runtime supplementary groups (as B0G #6) |
| 7 #5 walk-order excludes | `test_b0h_review.R5OrderIndependent` | closed | none |
| 7 #6 denylist gaps, repo-wide safe_names | `test_b0h_review.R6LocalAllowlist`, `test_b0h_review.R9MutationGaps` (n, q) | closed (allowlist as policy data) | widening the allowlist is a reviewed registry change |
| 7 #7 code identifiers counted as secrets | `test_b0h_review.R7CodeKeyValue` | closed for the narrowed rule; refusal tests for literals | AUT-45 residual: a secret through a call/split line in code |
| 7 #8 unbounded hash | `test_b0h_review.R8HashBudget` | closed | none |
| 7 #9 surviving mutants | `test_b0h_review.R9MutationGaps`, `test_b0h_review.R2Pruning.test_2_pruned_prefix_is_refused_by_search_admits` | closed (see Mutation results) | none |
| 7 #10 doc drift bound/shown | `test_b0h_review.R10ShownAndBound` | closed | none |
| 7 #11 blocking open on a FIFO | `test_b0h_review.R11NoBlockingOpen` | closed in the gate | executor still opens by path after `search_admits` (AUT-50: fd passing) |
| 7 #12 long keys, UTF-7 | none (BACKLOG) | open | AUT-45 (product owner) |
| 7 #13 silent park on oversize search | `test_b0h_review.R13SearchTooLarge` | closed | none |

## Follow-ups routed to BACKLOG

- AUT-45 (updated): #12, i.e. a key longer than 128 characters and UTF-7 text. Also the #7 residual in code: a secret passed through a
  call, built by concatenation, or split over lines.
- AUT-46 (updated): the new numbers. Nothing is claimed for the real workload.
- AUT-50 (updated): the executor runs on `search_file_list` and opens each file with `O_NOFOLLOW`; fd passing closes the window
  between `search_admits` and the read (#11).
- AUT-52 (new): `search_prune` prefixes are anchored at the repository root, so nested `node_modules/` directories in a monorepo
  each need a reviewed line. Owner kit team. Condition: a reviewed glob form (for example `**/node_modules/`), with a refusal test
  that it can only prune, never widen.
