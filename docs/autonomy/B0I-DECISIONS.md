# B0I decisions: eighth review pass of the autonomy gate (target 0.25.9)

Source: review pass 8 of 0.25.8 (`<private-sha>`). It has 13 findings: 0 HIGH, 5 MEDIUM and 8 LOW. The pass was done by a model from the
SAME family as the code author, so it is weaker evidence than a review by another vendor. This document claims no vendor independence.
The review found no HIGH bypass. One MEDIUM finding (#1) is a regression from fail-closed to fail-open in the content layer.

Scope of this change:
- **Fixed, each with a red test seen failing on `<private-sha>` on its own assertion:** #1, #2, #3, #4, #5, #6, #8, #9, #10,
  #11. #2, #3, #8 and #11 are test gaps: their red evidence is a surviving mutant that the new test kills (see "Mutation results").
- **Not in this change, routed to BACKLOG with an owner:**
  - #7: `credential_by_type_rate` counts directory searches as by-type and ignores per-repo files and content. This is about whether
    the KPI measures the right thing. Owner: kit team, through the shadow work; compute it through `confine()`.
  - #12: `Grep path=/` walks the host filesystem.
  - #13: path patterns do not run on the NFKC/fullwidth view.
- No new features. AUT-45 is touched only where this pass lists something: triple quotes, a parenthesised literal and a list literal
  leave the residual list because they are now caught.

This document was written before the code. The "Results" sections at the end were filled in after the implementation.

## #1 (MEDIUM, regression fail-closed -> fail-open): triple quotes, `("...")`, `['...']` in code

The problem. `_STR_LIT` tries `"..."` first, so on `"""correct horse battery staple"""` it matches the first `""` as an EMPTY
literal: length 0, below `CODE_LITERAL_MIN`, so not a secret. A value starting with `(` or `[` is not a literal and not a bare word,
so it never counts. Before B0H (0.25.7) every non-empty value of a sensitive key counted, so these shapes went from deny to allow:
c06 `API_TOKEN = """..."""`, c07 `client_secret = ("...")`, c08 `api_key = ['...']`, and c11 (c06 as a search member).

Options:
1. Revert the code key/value rule to "any value counts". This undoes B0H #7 (code identifiers asking) and brings back the nag.
2. Fix the value parser for these shapes.
3. Leave the shapes as residual risk under AUT-45.

Chosen: 2.
- **Triple quotes first.** After the optional prefix (`r`, `b`, `u`, `f`, two of them, `@` or `$`), `"""` and `'''` are tried before
  the single-quote forms. Terminated on the same line: the length of the content counts, against the same 6-character minimum. Not
  terminated within the value window (the literal goes on to later lines): it **counts**. A multi-line literal cannot be shown to be
  short, so this fails closed. The cost is a docstring-like block assigned to a key with a sensitive name.
- **Parenthesised or list value.** For a value starting with `(` or `[` (up to 4 nested openers), the parser looks at the FIRST element.
  It counts when that element is a quoted literal (any form above) of at least `CODE_LITERAL_MIN` characters. So `("...")`,
  `['...']`, `[("...",)]` and `('...', other)` count. A tuple whose first element is a short name stays excluded:
  `("name", "pattern")` and `("input", "cache_creation")`, which are the B0H #7 false-positive lines. A tuple whose first element is
  long does count (`("cache_creation", "input")`), which fails closed. A non-literal first element (`(os.environ["X"])`, `[x]`) does
  not count.
- One refusal test per shape, both as a `Read` and as a search member (excluded, refused by `search_admits`, absent from
  `search_file_list`).

Limits (documented residual, AUT-45, unchanged):
- c09: a literal of 5 characters or fewer (the 6-character minimum).
- c10: concatenation, e.g. `'abc' + '...'`. The first literal is short.
- c31: the black-wrapped form, `API_TOKEN = (` with the literal on the next line. The value window ends at the newline. These stay in
  the AUT-45 list.

## #2 (MEDIUM, test gap): `_member_sensitive` on the resolved name is not pinned

The problem. Mutants m07 (type checked on the lexical name only) and m10 (path pattern and name rule on the lexical name only)
survive every test. Under them, a member `docs/notes.md -> ../config/prod.json` is admitted by a `search_workdir` search.

Chosen: tests only, no code change. Three tests, each on a symlinked member FILE whose target lies outside the search target and has
an innocent lexical name:
- type: `docs/notes.md -> ../config/prod.json`;
- path pattern: `docs/notes.md -> ../x/secret-tools.md`;
- name evidence: `docs/notes.md -> ../x/api_key.md`. `api_key` matches no path pattern, so only the name rule decides.

Each asserts: the member is in `excludes`, `search_admits` refuses it, and it is not in `search_file_list`. The targets hold clean
content, so the content layer cannot mask the mutant.

## #3 (MEDIUM, test gap): `_agent_can_replace` branches are not pinned

The problem. Mutants m01 (ancestors above the agent_config root ignored), m02 (the sticky exception always skips), m03 (the file ACL
ignored) and m06 (`host_gids` not added) survive. The code is correct; nothing would catch a regression.

Chosen: tests only. They use synthetic facts: `_fact` is wrapped by `mock` for one path, and `host_gids` is mocked. Real chmod is not
used, so the tests do not depend on how the CI host's `/tmp` is set up, and they need no second real uid. Each test asserts the
decision parks `gate_error`. For each, a control with the real facts is allowed.
- **File ACL:** the safe-types file's fact reports `acl=True` -> park (kills m03).
- **Writable ancestor above the root:** the directory ABOVE the agent_config root is other-writable (no sticky bit) -> park
  (kills m01, which only looks at the file and its parent).
- **Sticky directory:** the agent_config root is sticky and owned by the agent uid -> park (kills m02). The literal brief case, "an
  agent-owned entry in a sticky directory", is also tested: an other-writable sticky ancestor with an agent-owned child parks. But
  under m02 that entry is already writable by ownership one step earlier, so that test cannot kill m02. The owner case is the one that
  pins the branch. A control test with an other-writable sticky ancestor and a child the agent does not own (the `/tmp` shape) is
  allowed, which pins the exception itself.
- **Group only through `host_gids`:** `ctx.agent.gids` = `[65534]`, the file is group-writable by gid G, and `host_gids` returns
  `{65534, G}` -> park (kills m06).

## #4 (MEDIUM, availability): one outward member denied the whole search

The problem. In `_search_caps`, any member whose realpath lies outside the read roots added `outside` to the WHOLE search. So a
`venv/bin/python -> /usr/bin/python3` beside normal files made a repo-wide `Grep` with `search_workdir` deny `outside_grant` (c19).

Options:
1. Keep escalating, and document that symlinked venvs break search.
2. Treat an outward member like a sensitive member: exclude it.
3. Prune outward symlinked directories and exclude outward files.

Chosen: 2 + 3, only when the EXPLICIT target lies inside the read roots.
- An outward member FILE: its lexical and resolved paths go into `excludes`. It is not classified further, so no outside file is
  opened for a content scan. `search_admits` refuses it already: it lies outside, and the decision does not hold `outside`.
- An outward symlinked DIRECTORY is pruned like a dot directory: it is not entered and not counted. Only its LEXICAL path goes into
  `excludes`, as a prefix ending in `/`. The resolved prefix is left out on purpose. A link to an ANCESTOR of the workdir (e.g.
  `up -> ..`) would otherwise make a prefix that covers every file of the workdir, and the search would silently exclude everything.
  The resolved files are outside, so `search_admits` refuses them anyway.
- `search_file_list` uses the same pruning, so the executor's walk never leaves the workdir through such a link.
- `outside` is added only when the explicit target itself is outside, lexically or resolved. In that case nothing changes from
  0.25.8: members are not excluded for being outside, because the approved `outside` capability covers them.

Test: c19 (`venv/bin/python -> /usr/bin/python3` beside normal files). A search with only `search_workdir` is allowed. The member is
excluded, `search_admits` refuses it, and it is not in the file list. Also tested: an outward directory link is pruned (lexical prefix
excluded, not walked).

## #5 (MEDIUM, availability): one unreadable member parked the whole search

The problem. A mode-000 member made `_content_hit` raise. The whole search parked `gate_error`, with no question and no deny reason
(c20).

Chosen: `_member_sensitive` turns `EACCES`/`EPERM` from the content scan into "sensitive". The member is excluded like any other
sensitive member, and `search_admits` refuses it for the same reason. Any other `OSError` still raises, so the gate parks.

Limits:
- An unreadable EXPLICIT target file still parks. That is a single explicit path; nothing is lost silently.
- An unreadable DIRECTORY inside the tree still parks, because the walk raises. That needs its own decision, so it is left alone here
  (no new features).

## #6 (LOW-MEDIUM): one budget per shell action

The problem. Each `_target()` of a profiled shell command hashed with a fresh 20 s `_Budget`. `cat f0 .. f4` made 6 budgets, so N huge
operands could hold the gate for about N x 20 s.

Chosen: `_shell_inputs` creates ONE `_Budget`. It checks the budget before each operand and threads it through `_target` ->
`_sha_file`. Over budget -> `BudgetExceeded` (a `ValueError`) -> the gate parks `gate_error`.

Test: with a fake clock that advances 6 s per reading, `cat f0 f1 f2 f3 f4` raises, because 5 operands x 6 s is more than 20 s. With a
fresh budget per operand it never would. A gate-level test shows the park.

## #8 (LOW, test gap): the `isfile` guard in `search_admits`

Chosen: test only. A FIFO member and a directory member are refused by `search_admits`, and the FIFO is not in `search_file_list`
(kills m09).

## #9 (LOW, policy data): `sql`, `csv`, `tsv` were allowed repo-wide

Chosen: add `sql`, `csv` and `tsv` to `local_safe_types.forbidden_repo_wide`. They stay in `allowed_extensions`, so a reviewed prefix
(`db/migrations/`) can still make them safe. A repo-wide rule is refused, and the gate parks on the invalid file, as for c21.

Test: the registry data, `local_safe_errors` (refused repo-wide, accepted with a prefix), and c22 (`Read backup/dump.sql` with a
repo-wide `sql` rule is no longer allowed).

## #10 (LOW, identity binding): an approved explicit file target swapped for a symlink

The problem. An approved `Grep path=config/a.json` whose `a.json` was later replaced by a symlink to `b.json` was still admitted by
`search_admits`, because the lexical name was in `search_targets`. `search_file_list` left it out, so the two contracts disagreed
(c24).

Options: bind dev/ino (and sha) of each explicit target, or bind its realpath only.

Chosen: **realpath only.** `confine()` records the realpath of each explicit target. It is bound in the descriptor as `search_reals`
and returned in the decision. `search_admits` admits a path as "the approved explicit target" only when its CURRENT realpath equals a
bound realpath. A decision without `search_reals` admits no explicit target that way, which fails closed.

Why not dev/ino: a search binds no content today (its `inputs` are empty), so dev/ino would bind identity but not content. It would
also make an ordinary editor's save (write to a new inode, then rename) refuse the approved target. Realpath binding closes the
reviewer's case: a DIFFERENT file read through the approved name. It does not close a rewrite of the same path after approval. Content
binding of a search is not part of this pass.

Test: c24. `search_admits` refuses the swapped target, and `search_file_list` agrees.

## #11 (LOW, test gap): `search_file_list` file targets and the allowlist path-pattern check

Chosen: tests only.
- m11: an allowed `search_workdir` search of the file target `src/a.py`. After the decision, the file gains a secret literal. It
  must not be in `search_file_list`, because the list filters through `search_admits`.
- m15: a registry whose `allowed_extensions` names `secret` (matched by the `credential|secret` path pattern, but not in
  `forbidden_extensions`) is refused by `registry_errors`.

## #7, #12, #13: BACKLOG

- #7 -> AUT-53 (new). Owner: kit team, through the shadow work. Condition: the KPI is computed through `confine()` with per-repo rules
  and content, and directory searches are not counted as by-type.
- #12 -> AUT-54 (new). Owner: kit team. Condition: an explicit target outside every read root adds `outside` and skips the walk, with
  a test.
- #13 -> AUT-55 (new). Owner: kit team. Condition: path patterns also run on the NFKC-casefolded view, which only adds protection,
  with a fullwidth test.
- AUT-45 (refreshed): triple-quoted, parenthesised and list literals are no longer residual. Split lines (c31), concatenation (c10)
  and short literals (c09) still are.
- AUT-46 (refreshed): the B0I nag numbers, measurement only.

## Regression table script

`scripts/b0i_regression.py` holds the 34 synthetic inputs of the R8 table, rewritten for the kit. `--kit DIR` prints one JSON line
per case for that kit. `--compare OLD NEW` prints the old/new table and exits 1 if a case moves from deny/park to allow and is not
listed in that script's `INTENDED` set. `tests/test_b0i_review.py` pins this kit's result for every case.

## Policy changes to existing tests (stated reasons)

- `test_b0g_review.R3SymlinkedDirectory.test_3_symlink_cycle_terminates_and_outside_link_is_outside` asserted that a link
  `src/out -> <outside>` adds `read_outside_roots` to a search of `src`. B0I #4 changes this on purpose. The search is now allowed
  with `search_workdir`, the link's lexical prefix `src/out/` is in `excludes`, and `search_admits` refuses `src/out/b.py`. The
  outside file stays unreadable; only the escalation is gone. The cycle part of the test is unchanged.

## Failing-before evidence (recorded)

The FINAL `tests/test_b0i_review.py` and `scripts/b0i_regression.py`, the changed B0G test and this document were copied into an
export of `<private-sha>`. Then `tests.test_b0i_review` and `tests.test_b0g_review.R3SymlinkedDirectory` were run.
Result: `Ran 37 tests`, `FAILED (failures=48)` with subtests counted. 17 tests fail, all on assertions, with no errors. Each repro
fails on its own assertion:
- #1:
  - `test_1_review_repro_read_of_each_shape_needs_credentials`: `('allow', 'within_policy') != ('deny', 'outside_grant')`, for all 8
    shapes.
  - `test_1_review_repro_each_shape_is_excluded_as_a_search_member`: `.../src/triple_double.py not found in []`, for all 8 shapes.
  - `test_1_code_value_unit`: `False is not True :  """correct horse"""`, for 7 of 10 values.
- #4:
  - `test_4_review_repro_venv_python_link_beside_normal_files`: `('deny', 'outside_grant') != ('allow', 'within_policy')`.
  - `test_4_outward_directory_link_is_pruned_not_walked`: `'outside_grant' != 'within_policy'`.
  - `test_4_executor_list_does_not_walk_outward_links`: `'search_too_large' != 'within_policy'`. The old walk followed the outward link
    into 12 files, past a cap of 5.
  - The changed B0G test: `'outside_grant' != 'within_policy'`.
- #5 `test_5_review_repro_mode_000_member`: `('park', 'gate_error') != ('allow', 'within_policy')`.
- #6:
  - `test_6_review_repro_one_budget_across_operands`: `BudgetExceeded not raised`.
  - `test_6_budget_instances_per_shell_action`: `6 != 1`.
- #9:
  - `test_9_policy_data_forbids_dumps_repo_wide`: `'sql' not found in [...]`, and the same for `csv` and `tsv`.
  - `test_9_repo_wide_rule_is_refused_prefixed_is_accepted`: `[] is not true : sql`, and the same for `csv` and `tsv`.
  - `test_9_review_repro_repo_wide_sql_read_is_not_allowed`: `'allow' == 'allow'`.
- #10:
  - `test_10_review_repro_swapped_target_is_refused`: `True is not false`.
  - `test_10_bound_realpath_is_in_the_descriptor_and_decision`: `None != ['.../wd/config/a.json']` (no `search_reals`).
- The regression table: `test_every_case_matches_the_pinned_result` fails for c06, c07, c08, c11, c19, c20, c22 and c24, which are
  exactly the rows this pass changes.
- `B0IDocs`: the results sections did not exist yet.

These pass on `<private-sha>`, because they are guards or test-gap pins whose red evidence is the mutation run below:
- `R2ResolvedMemberName` (#2), `R3AgentCanReplace` (#3), `R8NonRegularMember` (#8) and `R11ListAndAllowlist` (#11);
- `test_1_short_name_tuples_and_non_literals_stay_excluded`, `test_1_documented_residuals_are_still_not_caught`;
- `test_4_explicit_outside_target_still_needs_outside`, `test_5_other_os_errors_still_raise`, `test_6_over_budget_parks`;
- `test_widening_detector`.

## Nag measurement (results)

**Method.** `scripts/credential_nag.py --search --json`, run with the kit of `<private-sha>` (before) and of this change
(after), on the SAME fixed trees as B0H:
- pin-kit at `<private-sha>`, as a git-initialised copy, with and without its per-repository file;
- the three synthetic B0G trees (web 65 files, cms 97, worker 8), with and without their per-repository files.

None of the per-repository files has a repository-wide `sql`/`csv`/`tsv` rule, so #9 does not make any of them invalid. As an extra
data point, both kits were also run on a git-initialised copy of `<private-sha>` itself (320 files, no per-repository file).

| Tree | Reads before | Reads after | Searches asking before | Searches asking after | Root search before -> after |
|---|---|---|---|---|---|
| pin-kit @<private-sha>, no per-repo file | 145/318 (45.6%) | 145/318 (45.6%) | 1/13 | 1/13 | excludes 146 -> 146 |
| pin-kit @<private-sha>, per-repo file | 31/318 (9.7%) | 31/318 (9.7%) | 1/13 | 1/13 | excludes 32 -> 32 |
| web, no / with per-repo file | 50/65, 5/65 | 50/65, 5/65 | 1/5, 1/5 | 1/5, 1/5 | 51 -> 51, 6 -> 6 |
| cms, no / with per-repo file | 74/97, 5/97 | 74/97, 5/97 | 0/6, 0/6 | 0/6, 0/6 | 75 -> 75, 6 -> 6 |
| worker, no / with per-repo file | 4/8, 2/8 | 4/8, 2/8 | 0/3, 0/3 | 0/3, 0/3 | 5 -> 5, 3 -> 3 |
| pin-kit @<private-sha>, no per-repo file | 147/320 (45.9%) | 147/320 (45.9%) | 1/13 | 1/13 | excludes 160 -> 160 |

- Every JSON output is identical before and after, apart from the kit path. No search raised or parked on either side.
- #1 adds no read hit on these trees: none of them has a triple-quoted, parenthesised or list literal of 6 or more characters
  assigned to a sensitive key in code. #4 and #5 change nothing here either: the trees have no outward symlink and no unreadable file.
- These are measurements on fixed trees only. The real KPI is unknown: kit-shadow's `credential_by_type_rate` does not measure the
  gate's behaviour (finding #7, AUT-53). No nag target is claimed.

## Mutation results

**Method.** A scratch export of the working tree. Each mutant is one textual change, applied alone. 10 modules are run on it:
`test_b0b..b0i_review`, `test_autonomy_gate` and `test_autonomy_schemas`. A mutant counts as KILLED only when a non-documentation
test fails. The whole set was re-run on the FINAL code, after the last code edit: 23 of 23 applicable mutants KILLED. i4e no longer
applies, because its line was removed (see below).

**R8's surviving mutants, re-targeted at this code: all 9 KILLED.**
- m01 (ancestors above the root ignored): `R3AgentCanReplace.test_3_writable_ancestor_above_the_root_parks`.
- m02 (sticky exception always skips): `test_3_agent_owned_sticky_root_parks`.
- m03 (file ACL ignored): `test_3_file_acl_parks`.
- m06 (`host_gids` not added): `test_3_group_granted_only_through_host_gids_parks`.
- m07 (member type on the lexical name only): `R2ResolvedMemberName.test_2_type_of_the_resolved_name`.
- m09 (`search_admits` admits non-regular files): `R8NonRegularMember`, and the pinned regression table (c25).
- m10 (member path and name rule on the lexical name only): `test_2_path_pattern_*` and `test_2_name_rule_*`.
- m11 (a file target listed without `search_admits`): `R11ListAndAllowlist.test_11_file_target_*`, and `R10BoundRealpath`.
- m15 (allowlist path-pattern check dropped): `test_11_allowlist_naming_a_path_pattern_extension_is_refused`.

**New mutants for this pass: 15. 14 KILLED, 1 equivalent and removed.**
- #1:
  - i1a (triple quotes not tried first): KILLED by `R1CodeLiteralShapes` and the regression table.
  - i1b (an unterminated triple quote counts as empty): KILLED by `R1CodeLiteralShapes`.
  - i1c (no opener stripped): KILLED by `R1CodeLiteralShapes` and the regression table.
  - i1d (any first literal counts, whatever its length): KILLED by `test_1_short_name_tuples_*`, `test_1_documented_residuals_*` and
    B0H `test_7_review_repro_code_identifiers_do_not_count`.
  - i1e (the `[` opener not stripped): KILLED by `R1CodeLiteralShapes` and the regression table (c08).
- #4:
  - i4a (an outward member escalates again): KILLED by `test_4_review_repro_*` and the regression table (c19).
  - i4b (no outward pruning in the check): KILLED by `test_4_outward_directory_link_*`, `test_4_executor_list_*` and the changed
    B0G test.
  - i4c (a resolved prefix is added for an outward link): KILLED by `test_4_outward_directory_link_is_pruned_not_walked`.
  - i4d (`search_file_list` walks outward links): SURVIVED the first run, because the list output is the same: `search_admits`
    refuses every outside file. It is not equivalent, because the executor walk then leaves the workdir and can run over
    `search_max_files`. `test_4_executor_list_does_not_walk_outward_links` was added, and the re-run KILLS it (`SearchTooLarge`).
  - i4e (`_search_caps` stops adding `outside` for an outside target): SURVIVED, and it is **equivalent**. `confine()` already adds
    `outside` for an explicit target outside the roots, using the same lexical and resolved names. The redundant line was removed
    instead of being kept untestable. `test_4_explicit_outside_target_still_needs_outside` pins the behaviour through `confine()`.
- #5:
  - i5a (an unreadable member raises again): KILLED by `test_5_review_repro_mode_000_member` and the regression table (c20).
  - i5b (every `OSError` counts as sensitive): KILLED by `test_5_other_os_errors_still_raise`.
- #6: i6a (a fresh budget per operand): KILLED by `test_6_budget_instances_per_shell_action`.
- #9: i9a (`sql` allowed repo-wide again): KILLED by `R9DataDumps` and the regression table (c22).
- #10: i10a (bound realpath ignored): KILLED by `R10BoundRealpath` and the regression table (c24).

## Regression table (results)

`scripts/b0i_regression.py --compare` ran the 34 synthetic inputs on both kits.

**Against `<private-sha>`: no case widens except the two intended rows** (exit 0, "unintended widenings: 0").

| Case | <private-sha> | This change | Verdict |
|---|---|---|---|
| c06 `API_TOKEN = """..."""` | allow | deny outside_grant | fixed (#1) |
| c07 `client_secret = ("...")` | allow | deny outside_grant | fixed (#1) |
| c08 `api_key = ['...']` | allow | deny outside_grant | fixed (#1) |
| c11 c06 as a search member | allow; admit=T list=T | allow; admit=F list=F | fixed (#1) |
| c19 `venv/bin/python -> /usr/bin/python3` | deny outside_grant | allow; member admit=F list=F | intended (#4) |
| c20 unreadable member, root search | park gate_error | allow; `src/z.py` admit=F list=F, `src/a.py` admit=T | intended (#5) |
| c22 repo-wide rule `sql` | allow | park gate_error (invalid per-repo file) | fixed (#9) |
| c24 approved file target swapped to a symlink | admit=T list=F | admit=F list=F | fixed (#10) |
| the other 26 cases | | | same |

Still the same, as documented:
- c09 (5 characters), c10 (concatenation) and c31 (split over lines) stay allowed (AUT-45);
- c27 (fullwidth name) stays allowed (#13, AUT-55);
- c33 (`Grep path=/`) stays `deny search_too_large` (#12, AUT-54).

**Against `<private-sha>` (the table of the R8 review): no case widens beyond the documented rows** (exit 0). The documented rows are:
- B0H #1: c04, c11, c12, c14, c18, c25. c11 is allowed only because its member is withheld (admit=F, list=F). R8 had found it
  admitted (finding #1); that is now fixed.
- B0H #2: c32.
- B0I #4 and #5: c19, c20.
- B0H #7 by design or documented residual: c09, c10, c31.

The pinned result of every case for this kit is `test_b0i_review.RegressionTable`.

## Review-readiness table (passes 1-8)

Every test id below was run together in one command; the report shows the result.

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
| 5 F1 installation writable by the agent | `test_b0f_review.F1ReviewRepro`, `test_b0f_review.F1DeploymentCheck`; `test_b0g_review.MutationGaps`, `test_b0g_review.R6HostGids`; `test_b0i_review.R3AgentCanReplace` | closed for observable facts | interpreter state (AUT-47, B7); uid truthfulness (AUT-44) |
| 5 F2 credential content detection | `test_b0f_review.F2ReviewRepro`, `test_b0f_review.F2StructuredSecondLayer`, `test_b0f_review.F2ResidualRisk`; `test_b0g_review.R4CamelCaseKeys`, `test_b0g_review.R5BareValues`, `test_b0g_review.R2BoundedScan`; `test_b0h_review.R7CodeKeyValue`; `test_b0i_review.R1CodeLiteralShapes` | closed for the type rule; content layer best-effort, code KV rule narrowed with refusal tests | AUT-45 (product owner): long keys, UTF-7, values through calls, concatenation or split over lines |
| 5 F3 context and capability set bound | `test_b0f_review.F3ReviewRepro`, `test_b0f_review.F3ContextFields`, `test_b0f_review.F3CapabilitySetInApproval`; `test_b0g_review.R9RejectStands`, `test_b0g_review.R10OpenEntryReopened` | closed | B5 keeps `capabilities`, refuses superseded escalation ids |
| 6 #1 nag / availability | `test_b0g_review.R1aReusableReadApproval`, `test_b0g_review.R1bSearchExcludes`, `test_b0g_review.R1cLocalSafeTypes`; `test_b0h_review.R1SearchExcludesEvidence`, `test_b0h_review.R2Pruning`, `test_b0h_review.R7CodeKeyValue` | reads and searches narrowed; measured on fixed trees only | AUT-46 (product owner): kit-shadow `credential_by_type_rate` on the real workload |
| 6 #2 quadratic scan | `test_b0g_review.R2BoundedScan`; `test_b0h_review.R8HashBudget` | closed (the hash loop is bounded too) | none |
| 6 #3 symlinked directory in search | `test_b0g_review.R3SymlinkedDirectory`; `test_b0h_review.R3ExecutorFileList`; `test_b0i_review.R4OutwardMember` | closed for classification and executor guidance | AUT-51 |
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
| 7 #4 repo-supplied safe-types file | `test_b0h_review.R4RepoSuppliedSafeTypes`; `test_b0i_review.R3AgentCanReplace` | closed (branches pinned in pass 8) | host_gids sees no runtime supplementary groups (as B0G #6) |
| 7 #5 walk-order excludes | `test_b0h_review.R5OrderIndependent` | closed | none |
| 7 #6 denylist gaps, repo-wide safe_names | `test_b0h_review.R6LocalAllowlist`, `test_b0h_review.R9MutationGaps` (n, q) | closed (allowlist as policy data) | widening the allowlist is a reviewed registry change |
| 7 #7 code identifiers counted as secrets | `test_b0h_review.R7CodeKeyValue`; `test_b0i_review.R1CodeLiteralShapes` | closed for the narrowed rule; refusal tests for literals | AUT-45 residual: a secret through a call, concatenation, a split line or a literal under 6 characters |
| 7 #8 unbounded hash | `test_b0h_review.R8HashBudget`; `test_b0i_review.R6ShellBudget` | closed | none |
| 7 #9 surviving mutants | `test_b0h_review.R9MutationGaps`, `test_b0h_review.R2Pruning.test_2_pruned_prefix_is_refused_by_search_admits` | closed (see Mutation results) | none |
| 7 #10 doc drift bound/shown | `test_b0h_review.R10ShownAndBound` | closed | none |
| 7 #11 blocking open on a FIFO | `test_b0h_review.R11NoBlockingOpen`; `test_b0i_review.R8NonRegularMember` | closed in the gate | executor still opens by path after `search_admits` (AUT-50: fd passing) |
| 7 #12 long keys, UTF-7 | none (BACKLOG) | open | AUT-45 (product owner) |
| 7 #13 silent park on oversize search | `test_b0h_review.R13SearchTooLarge` | closed | none |
| 8 #1 triple/paren/list literals fail-open (regression) | `test_b0i_review.R1CodeLiteralShapes`, `test_b0i_review.RegressionTable` | closed (Read and search member) | AUT-45: c09 (under 6 characters), c10 (concatenation), c31 (split over lines) stay residual |
| 8 #2 member resolved name not pinned | `test_b0i_review.R2ResolvedMemberName` | closed (m07, m10 killed) | none |
| 8 #3 agent-writability chain not pinned | `test_b0i_review.R3AgentCanReplace` | closed (m01, m02, m03, m06 killed; synthetic facts) | real second-uid behaviour unobserved (synthetic uid 65534); host_gids sees no runtime groups |
| 8 #4 outward member denied the whole search | `test_b0i_review.R4OutwardMember`; `test_b0g_review.R3SymlinkedDirectory` | closed | an explicit target outside the roots still walks (AUT-54, kit team) |
| 8 #5 unreadable member parked the search | `test_b0i_review.R5UnreadableMember` | closed for files | an unreadable directory still parks (stated limit) |
| 8 #6 fresh budget per shell operand | `test_b0i_review.R6ShellBudget` | closed | none |
| 8 #7 `credential_by_type_rate` validity | none (BACKLOG) | open | AUT-53 (kit team, shadow work): compute through `confine()` |
| 8 #8 `isfile` guard in `search_admits` untested | `test_b0i_review.R8NonRegularMember` | closed (m09 killed) | executor opens by path (AUT-50) |
| 8 #9 sql/csv/tsv allowed repo-wide | `test_b0i_review.R9DataDumps` | closed (prefix only) | widening `forbidden_repo_wide` back is a reviewed registry change |
| 8 #10 explicit target not identity-bound | `test_b0i_review.R10BoundRealpath` | closed for realpath (not dev/ino, not content) | a rewrite of the same path after approval is not bound |
| 8 #11 file-list file target, allowlist pattern check | `test_b0i_review.R11ListAndAllowlist` | closed (m11, m15 killed) | none |
| 8 #12 `Grep path=/` walks the host | none (BACKLOG) | open | AUT-54 (kit team) |
| 8 #13 fullwidth/NFKC path patterns | none (BACKLOG) | open | AUT-55 (kit team) |

Result of the combined run (71 ids, one `python3 -m unittest` command): `Ran 243 tests`, `OK`.
