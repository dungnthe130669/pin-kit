# B0K decisions: ninth review pass of the autonomy gate (target 0.25.10)

Source: review pass 9 of 0.25.9 (`<private-sha>`). It has 9 findings: 0 HIGH, 2 MEDIUM and 7 LOW. The pass was done by a model from the
SAME family as the code author, so it is weaker evidence than a review by another vendor. This document claims no vendor independence,
and this change is not reviewed again by another pass before it lands; the diff, the mutation run and the regression table are made
reproducible instead (`scripts/b0k_mutation.py`, `scripts/b0i_regression.py`).

Scope of this change:
- **Fixed, each with a red test seen failing on `<private-sha>` on its own assertion:** #1, #2, #6 (tampered field, contract),
  #7. #4, #5 and #8 are test gaps: their red evidence is a surviving mutant (M17, M16, M11) or a missing pin that the new test adds
  (see "Mutation results").
- **Accepted, no code change:** #3 (key-name lists such as `("Authorization", "X-Api-Key")` now ask). See "#3" below.
- **BACKLOG, no code:** #9 (an unreadable directory inside a search tree still parks): AUT-56, kit team.
- No new features. AUT-45 is touched only where this pass lists something (finding #2 forms).

This document was written before the code. The "Results" sections at the end were filled in after the implementation.

## #1 (MEDIUM, bypass): an approved explicit target replaced by a hardlink, or an approved directory replaced by a file

**Problem.** `search_admits` has a short-circuit for the approved explicit target: when the decision holds `credentials`, the path is
a search target and its realpath is in `search_reals`, it returns True without `_member_sensitive`. A hardlink keeps the realpath, so
`rm notes/token.md; ln other/api_key.md notes/token.md` after the decision still admits (s1). `search_reals` also holds the realpath of
an explicit DIRECTORY target, so `rm -r secrets; ln cfg/prod.json secrets` makes the bound realpath vouch for a `.json` file (s2).

Options:
1. Require `not _multiply_linked(real)` in the short-circuit, and record in `search_reals` only the realpath of explicit FILE targets.
2. Record `(realpath, kind)` pairs.
3. Bind `(st_dev, st_ino)` of each explicit file target as well.

**Chosen: 1.** It is the fix the review measured (M18): s1 and s2 both flip to refused. A directory target never needs the
short-circuit (`search_admits` admits regular files only; members of a directory go through `_member_sensitive`), so recording it only
gave the field a meaning it should not have. Option 2 changes the field's shape (descriptor, decision, consumers) for no extra cover.
Option 3 is identity binding, a new feature that belongs with fd passing (AUT-05, AUT-50); out of scope.

**Limits (stated).** A different single-link regular file RENAMED over the approved path (`mv other.md notes/token.md`) keeps the
realpath and has one link: it is still admitted. This is the existing limit "a rewrite of the same path after approval is not bound"
(B0I #10): the target's content and inode are not bound. A hardlink created AFTER `search_admits` and before the open is the AUT-50
window (fd passing).

## #2 (MEDIUM, false-allow): unterminated openers fail open; other fail-open shapes of the R8 #1 parser fix

**Problem.** `_code_value` strips up to `_OPENERS_MAX` openers `(`/`[` and then judges the first element. An opener whose element is on
the NEXT line (`API_KEYS = [` + newline, the black/prettier layout) returns False (fail open), while an unterminated `"""` returns
True (fail closed). Same situation, opposite answers.

**Chosen (every form below is treated as long, i.e. fail closed):**
- after at least one opener, the remainder is empty, or starts with a comment (`#`, `//`, `/*`): True (p02, p11, p16, p17);
- more openers than `_OPENERS_MAX`: True (p01) instead of judging the rest;
- `{` is an opener, and a `{` opener counts as long unless it is closed at once (`{}`): a dict/set/object literal assigned to a
  sensitive key in code asks (p03, p10). A key/value dict is not judged by its first literal (that is a key name, `"v"`);
- a Go-style slice/array composite literal `[]T{` / `[N]T{` (also `[]*T{`) is a `{` opener (p13 `[]string{"..."}`);
- implicit concatenation: a literal followed (after blanks) by another literal counts as long whatever its own length (p04
  `("ab" "...")`, p06 `'''ab''' '''...'''`);
- a closing triple quote preceded by a backslash (`\"""`) is not a close: the literal counts as long (p05). `"""ab\\"""` (an escaped
  backslash, then a real close) is also counted long: fail closed, accepted.

Options considered and rejected: a real tokenizer per language (a new feature, not bounded); judging every element of a tuple/list (it
would deny far more key-name lists, see #3); leaving the forms as residual (the brief requires them closed).

**Interpretation of the brief on p13.** The brief lists both "`[]string{`-style must be treated as long" and "p13-p15 (typed
constructors) stay documented AUT-45 residual". R9's p13 is exactly `token := []string{"..."}`. This change does the first: the Go
`[]T{` composite literal is caught, so p13 moves out of the residual list. Typed constructors in general stay AUT-45 residual and are
pinned as NOT caught: p14 `let token = vec!["..."];` (a macro call), p15 `val token = listOf("...")` (a call), and other generic
forms such as `map[string]string{...}` and `[]byte("...")`.

**Still residual (AUT-45, pinned as NOT caught):** p07 `('ab', '...')` (a tuple whose first element is short: judging later elements
would deny key-name lists), p08 `"x" if DEBUG else "..."` (a conditional), p14, p15, and the existing c09 (under 6 characters) and
c10 (`+` concatenation). c31 (`API_TOKEN = (` alone on the first line) is now CAUGHT (see "Changes to existing tests").

**p02 as R9 wrote it.** R9's p02 is `API_KEYS = [` + newline + literal. `API_KEYS` (plural) is not a sensitive key at all
(`sensitive_key("API_KEYS")` is False; `API_KEY` is True), so that row is allowed for a reason that is not the parser: key matching.
It is pinned as a residual row (`p02_as_written_plural_key_RESIDUAL`) and added to AUT-45 ("plural key names"); the opener shape
itself is tested with `API_KEY = [` + newline and is caught. Changing key matching is not in this brief.

The R9 report gives the text of p01-p10, p12-p15, p17 and p18; it gives none for p11 and p16. The table in
`tests/test_b0k_review.py` names those two rows as reconstructions: p11 is `token = [  // comment` (a JS line comment after an
opener), p16 is `secret = (` + newline (a paren with the element on the next line).

**Cost (stated).** Any sensitive key in code whose value opens a non-empty `{`, or a multi-line `(`/`[` literal, now asks for a Read
and is withheld from a search (for example `const token = {` + newline in JS). Measured: see "Nag measurement (results)".

## #3 (LOW, availability): key-name lists now ask (accepted, no code change)

`auth_headers = ("Authorization", "X-Api-Key")`, `PASSWORD_FIELDS = ["password", "passwd"]` and similar ask since B0I #1 (the first
element is a literal of 6 or more characters). R9 measured the effect on this repository's own code files: the same 8 files hit
before and after B0I. **Accepted**: the cost is a question, not a bypass, and the fix the review offers (skip identifier-shaped first
elements that name a sensitive key) would re-open a fail-open shape. No code change. B0I-DECISIONS.md is not edited (BACKLOG cites its
line numbers); this section records the acceptance.

## #4 (LOW, test gap): an approved outside search could silently come back empty (M17), list pruning (M16)

Tests, no code change: an explicit target `wd/ext -> <outside dir>` with `{search_workdir, read_outside_roots}`: allowed, nothing
excluded, its members (including one in a subdirectory of the outside tree) admitted and listed. This kills M17 (`inside` from the
lexical name only) and M16 (the list always prunes outward subdirectories).

## #5 (LOW, test gap): EPERM

Test: `_content_hit` mocked to raise `OSError(EPERM)`; the member is sensitive (class `unreadable`), no exception. Kills M11.

## #6 (LOW, contract): a forged `search_reals` is accepted

Options:
1. Re-derive `search_reals` in `search_admits` from the fingerprinted descriptor.
2. State the contract and pin what a tampered decision does.

**Chosen: 2.** Option 1 is not cheap: `search_admits` receives the decision, not the call, and `decision["action"]` is the REDACTED
display copy of the descriptor, so it cannot reproduce the fingerprint. The trust level is the same as `excludes` and
`search_targets` (pre-existing). The AUT-50 contract text now says the executor must pass the gate's own decision dict unmodified to
`search_admits`/`search_file_list`. Tests: a decision whose `search_reals` is absent, empty, not a list, or holds another path admits
nothing for the explicit credentials target, and `search_file_list` returns `[]`.

**Limit (stated).** A forged entry that equals the new realpath (s4) is still accepted: nothing integrity-binds the decision at the
executor seam (AUT-50).

## #7 (LOW, transparency): exclusions by class

**Chosen.** `confine()` classifies each excluded path and the descriptor gets `exclude_counts`: the number of entries of `excludes` per
class. Classes:
- `secret`: sensitive on its own (dot component, path/name hit, second link, type, content) and dot directories not entered;
- `outside`: realpath outside the read roots (an outward member, an outward linked directory);
- `unreadable`: the gate could not read it (EACCES/EPERM);
- `pruned`: a reviewed `search_prune` prefix not entered (not withheld for sensitivity; a fourth class so it is not counted as secret).

The question to the approver states the counts per class and still no excluded path. The decision dict carries `exclude_counts` next
to `partial`, so the executor can tell the agent why the result is partial. The counts are part of the descriptor (fingerprint), like
`excludes`.

## #8 (LOW, test quality): absent `search_reals` key

Test with the key popped (`{k: v ... if k != "search_reals"}`), part of the #6 table.

## #9 (LOW, info): an unreadable directory in a search tree still parks

BACKLOG AUT-56 (kit team): the stated limit of B0I #5. Closing evidence: a test where a mode-000 directory inside a search tree is
excluded (class `unreadable`) and its siblings are admitted.

## Changes to existing tests (stated reasons)

- `test_b0i_review.R1CodeLiteralShapes.test_1_documented_residuals_are_still_not_caught`: c31 (`API_TOKEN = (` + newline +
  literal) is now CAUGHT by #2 (empty remainder after an opener). The c31 row moves from the residual assertion to a caught assertion;
  c09 and c10 stay residual. The regression table row c31 changes from allow to deny accordingly.
- `test_b0i_review.RegressionTable` / `EXPECTED`: c31 pinned as `deny outside_grant`.
- `test_b0i_review.B0IDocs` is unchanged.

## Failing-before evidence (recorded)

The FINAL `tests/test_b0k_review.py`, `tests/test_b0i_review.py`, `scripts/b0i_regression.py`, `docs/BACKLOG.md` and this document were
copied into an export of `<private-sha>`. Then `python3 -m unittest -v tests.test_b0k_review tests.test_b0i_review` was run.
Result: `Ran 50 tests`, `FAILED (failures=50)` with subtests counted; 12 tests fail, all on assertions, with no errors. Each repro fails
on its own assertion:
- #1:
  - `test_1_review_repro_s1_target_replaced_by_a_hardlink_is_refused`: `True is not false` (s1 admitted).
  - `test_1_review_repro_s2_directory_replaced_by_a_hardlinked_file_is_refused`: `True is not false` (s2 admitted).
  - `test_1_search_reals_holds_explicit_file_targets_only`: `Lists differ: ['.../wd/secrets'] != []`.
- #2:
  - `test_2_review_repro_each_probe_form`: `('allow', 'within_policy') != ('deny', 'outside_grant')` for the 11 rows p01, p02, p03,
    p04, p05, p06, p10, p11, p13, p16, p17. The rows p09, p12, p18 (already caught) and the residual rows pass.
  - `test_2_probe_forms_are_withheld_as_search_members`: `True is not False : <probe>` for the same 11 rows.
  - `test_2_unit_opener_count_and_closed_shapes`: `False is not True` for 10 values (`((((("ab")))))`, `(`, `[  # c`, `( // c`,
    `[ /* c */`, `{"v": 1}`, `[]string{"ab"}`, `[4]int{1}`, `"ab" "cd"`, `"""ab\"""`).
  - `test_b0i_review.R1CodeLiteralShapes.test_1_documented_residuals_are_still_not_caught`: `'within_policy' != 'outside_grant'`
    (c31 now asserted caught).
- #7: `test_7_review_repro_question_states_counts_per_class_and_no_path`, `test_7_pruned_prefix_has_its_own_class` and
  `test_7_counts_are_in_the_record_action`: `'exclude_counts' not found in {...}`.
- The regression table: `test_every_case_matches_the_pinned_result` fails for c31 and c35-c43, exactly the rows this pass changes
  (c35/c36: `admit=True,list=True` != `admit=False,list=False`; the others `['allow', 'within_policy'] != ['deny', 'outside_grant']`).
- `B0KDocs`: the results sections did not exist yet.

These pass on `<private-sha>`, because they are test-gap pins whose red evidence is the mutation run below: `K4OutsideTarget` (#4: M16,
M17), `K5Eperm` (#5: M11), `K6TamperedReals.test_6_tampered_or_absent_search_reals_admit_nothing` (#6/#8: the behaviour was already
fail-closed for these variants; the test pins it). `K6TamperedReals.test_6_contract_is_stated_in_aut50` checks the BACKLOG text and
passes because the updated BACKLOG was copied in.

## Nag measurement (results)

**Method.** `scripts/credential_nag.py --search --json`, run with the kit of `<private-sha>` (before, an export) and of this
change (after), on the SAME fixed trees as B0I: pin-kit at `<private-sha>` (git-initialised copy) with and without its per-repository
file; the three synthetic B0G trees (web 65 files, cms 97, worker 8) with and without their per-repository files; git-initialised
copies of `<private-sha>` and of `<private-sha>` itself (no per-repository file). Measurement only.

| Tree | Reads before | Reads after | Searches asking before -> after | Root search excludes before -> after |
|---|---|---|---|---|
| pin-kit @<private-sha>, no per-repo file | 145/318 | 146/318 | 1/13 -> 1/13 | 146 -> 147 |
| pin-kit @<private-sha>, per-repo file | 31/318 | 32/318 | 1/13 -> 1/13 | 32 -> 33 |
| web, no / with per-repo file | 50/65, 5/65 | 50/65, 5/65 | 1/5, 1/5 -> same | 51, 6 -> same |
| cms, no / with per-repo file | 74/97, 5/97 | 74/97, 5/97 | 0/6, 0/6 -> same | 75, 6 -> same |
| worker, no / with per-repo file | 4/8, 2/8 | 4/8, 2/8 | 0/3, 0/3 -> same | 5, 3 -> same |
| pin-kit @<private-sha>, no per-repo file | 147/320 | 148/320 | 1/13 -> 1/13 | 160 -> 161 |
| pin-kit @<private-sha>, no per-repo file | 148/323 | 149/323 | 1/13 -> 1/13 | 149 -> 150 |

- The synthetic trees are identical before and after (whole JSON output, apart from the kit path). No search raised or parked.
- On every pin-kit copy the after side adds exactly one file: `tests/test_autonomy_gate.py`, through
  `"rule.credentials": {"tool": "Read", ...}` (a dict literal under a key containing `credentials`). This is the stated cost of
  the `{` rule (#2), measured, not removed.
- #3 (accepted): the key-name list cost of B0I is unchanged by this pass; R9 measured 8 of this repository's code files hit before and
  after B0I.
- These are measurements on fixed trees only; the real-workload KPI is unknown (AUT-53). No nag target is claimed.

## Mutation results

**Method.** `scripts/b0k_mutation.py` (in this change): each mutant is one textual change applied alone to a fresh copy of the
working tree under a temp dir; 11 modules run on it (`test_b0b..b0i_review`, `test_b0k_review`, `test_autonomy_gate`,
`test_autonomy_schemas`). KILLED means a non-documentation test fails. Reproduce with `python3 scripts/b0k_mutation.py`. The run on
the FINAL code (after the last code edit) is the one recorded in the change's run report; the table names the killing tests.

| Mutant | Result | Killed by |
|---|---|---|
| M11 `errno.EPERM` dropped (R9 survivor) | KILLED | `K5Eperm` (both tests) |
| M16 list always prunes outward subdirectories (R9 survivor) | KILLED | `K4OutsideTarget` |
| M17 `inside` from the lexical target only (R9 survivor) | KILLED | `K4OutsideTarget` |
| M18 the #1 nlink check removed again (R9's fix, reverted) | KILLED | `K1HardlinkedTarget` s1, `RegressionTable` (c35) |
| k1b `search_reals` records directory targets again | KILLED | `test_1_search_reals_holds_explicit_file_targets_only` |
| k2a empty remainder after an opener not closed | KILLED | `K2ParserProbes` (3 tests), `R1CodeLiteralShapes` (c31), `RegressionTable` |
| k2b comment after an opener not closed | KILLED | `K2ParserProbes` (3 tests), `RegressionTable` |
| k2c more than `_OPENERS_MAX` openers -> False | KILLED | `K2ParserProbes` (3 tests), `RegressionTable` (c37) |
| k2d `{` not an opener | KILLED | `K2ParserProbes` (3 tests), `RegressionTable` (c39) |
| k2e Go `[]T{` not an opener | KILLED | `K2ParserProbes` (3 tests), `RegressionTable` (c42) |
| k2f implicit concatenation ignored | KILLED | `K2ParserProbes` (3 tests), `RegressionTable` (c40) |
| k2g escaped triple-quote close accepted | KILLED | `K2ParserProbes` (3 tests), `RegressionTable` (c41) |
| k2h `{}` counted long | KILLED | `test_2_unit_opener_count_and_closed_shapes` |
| k7a unreadable counted as secret | KILLED | `test_7_review_repro_question_states_counts_per_class_and_no_path` |
| k7b outside counted as secret | KILLED | `test_7_review_repro_question_states_counts_per_class_and_no_path` |
| k7c question without the class counts | KILLED | `test_7_review_repro_question_states_counts_per_class_and_no_path` |

| M13 `_OPENERS_MAX` 4 -> 1 (R9: killed; re-checked because #2 makes extra openers fail closed) | KILLED | `test_2_unit_opener_count_and_closed_shapes` |

**17 of 17 KILLED**: the 4 required R9 mutants (M11, M16, M17, M18), M13 re-checked, and 12 new ones (2 for #1, 7 for #2, 3 for
#7). The k7a test needs a non-root runner (mode-000 file).

## Regression table (results)

`scripts/b0i_regression.py --compare <export of <private-sha>> <export of the final tree> --baseline b0i` ran the 44 synthetic inputs (34
from B0I plus c35-c44 for this pass). `INTENDED["b0i"]` is empty: this pass intends no widening.

**Result: "unintended widenings: 0", exit 0.** No row moves towards allow. The rows that change, all narrower:

| Case | <private-sha> | This change |
|---|---|---|
| c31 `API_TOKEN = (` + newline + literal | allow within_policy | deny outside_grant (#2) |
| c35 approved file target replaced by a hardlink (s1) | park; admit=True list=True | park; admit=False list=False (#1) |
| c36 approved directory replaced by a hardlinked `.json` (s2) | park; admit=True list=True | park; admit=False list=False (#1) |
| c37 five openers | allow | deny outside_grant (#2) |
| c38 `API_KEY = [` + newline + literal | allow | deny outside_grant (#2) |
| c39 dict literal | allow | deny outside_grant (#2) |
| c40 `("ab" "...")` | allow | deny outside_grant (#2) |
| c41 `"""ab\"""..."""` | allow | deny outside_grant (#2) |
| c42 Go `[]string{"..."}` | allow | deny outside_grant (#2) |
| c43 `(  # comment` + newline + literal | allow | deny outside_grant (#2) |
| the other 34 cases (incl. c44, p07 residual: allow on both) | | same |

The pinned result of every case for this kit is `test_b0i_review.RegressionTable` (EXPECTED extended with c35-c44, c31 re-pinned).

## Review-readiness table (passes 1-9)

Every test id below was run together in one command; the change's run report shows the result. Rows of passes 1-8 are carried over from
B0I-DECISIONS.md with the pass-9 ids added where a pass-9 test now also protects them.

| Pass / class | Protecting test id(s) | Status | Outstanding assumption / owner / condition |
|---|---|---|---|
| 1 D1 precedence: grant before approval | `test_b0b_review.F3ApprovalVsAuthorization` | closed | none |
| 1 D2 single-use approval, retry by execution id | `test_b0b_review.F4SingleUseApproval`; `test_b0g_review.R1aReusableReadApproval`; `test_b0h_review.R9MutationGaps` (b, r) | closed; narrowed for read-only content-bound reads | executor uses `execution_id` as idempotency key (AUT-03/04, kit team, B7) |
| 1 D3 fail-closed gate | `test_b0b_review.A8StateFailure`; `test_b0f_review.F1DeploymentCheck.test_f1_decide_fails_closed_on_any_deployment_error` | closed | none |
| 1 D4 descriptor shown to approver | `test_b0b_review.F7Descriptor`, `test_b0b_review.F8ActionShown`; `test_b0h_review.R10ShownAndBound`; `test_b0k_review.K7ExcludeClasses` | closed for args; the excluded-path count per class is in the question (pass 9 #7) | `inputs`/`local_policy` stay in the record's `action` only (QUESTION_MAX); B5 UI shows the record |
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
| 5 F2 credential content detection | `test_b0f_review.F2ReviewRepro`, `test_b0f_review.F2StructuredSecondLayer`, `test_b0f_review.F2ResidualRisk`; `test_b0g_review.R4CamelCaseKeys`, `test_b0g_review.R5BareValues`, `test_b0g_review.R2BoundedScan`; `test_b0h_review.R7CodeKeyValue`; `test_b0i_review.R1CodeLiteralShapes`; `test_b0k_review.K2ParserProbes` | closed for the type rule; content layer best-effort, code KV rule narrowed with refusal tests | AUT-45 (product owner): long keys, UTF-7, values through calls, `+` concatenation, a short first tuple element, a conditional, typed constructors, plural key names |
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
| 7 #7 code identifiers counted as secrets | `test_b0h_review.R7CodeKeyValue`; `test_b0i_review.R1CodeLiteralShapes`; `test_b0k_review.K2ParserProbes` | closed for the narrowed rule; refusal tests for literals | AUT-45 residual: a secret through a call, `+` concatenation or a literal under 6 characters |
| 7 #8 unbounded hash | `test_b0h_review.R8HashBudget`; `test_b0i_review.R6ShellBudget` | closed | none |
| 7 #9 surviving mutants | `test_b0h_review.R9MutationGaps`, `test_b0h_review.R2Pruning.test_2_pruned_prefix_is_refused_by_search_admits` | closed (see Mutation results) | none |
| 7 #10 doc drift bound/shown | `test_b0h_review.R10ShownAndBound` | closed | none |
| 7 #11 blocking open on a FIFO | `test_b0h_review.R11NoBlockingOpen`; `test_b0i_review.R8NonRegularMember` | closed in the gate | executor still opens by path after `search_admits` (AUT-50: fd passing) |
| 7 #12 long keys, UTF-7 | none (BACKLOG) | open | AUT-45 (product owner) |
| 7 #13 silent park on oversize search | `test_b0h_review.R13SearchTooLarge` | closed | none |
| 8 #1 triple/paren/list literals fail-open (regression) | `test_b0i_review.R1CodeLiteralShapes`, `test_b0i_review.RegressionTable`; `test_b0k_review.K2ParserProbes` | closed (Read and search member) | AUT-45: c09 (under 6 characters), c10 (`+` concatenation) stay residual; c31 caught since pass 9 #2 |
| 8 #2 member resolved name not pinned | `test_b0i_review.R2ResolvedMemberName` | closed (m07, m10 killed) | none |
| 8 #3 agent-writability chain not pinned | `test_b0i_review.R3AgentCanReplace` | closed (m01, m02, m03, m06 killed; synthetic facts) | real second-uid behaviour unobserved (synthetic uid 65534); host_gids sees no runtime groups |
| 8 #4 outward member denied the whole search | `test_b0i_review.R4OutwardMember`; `test_b0g_review.R3SymlinkedDirectory`; `test_b0k_review.K4OutsideTarget` | closed | an explicit target outside the roots still walks (AUT-54, kit team) |
| 8 #5 unreadable member parked the search | `test_b0i_review.R5UnreadableMember`; `test_b0k_review.K5Eperm` | closed for files | an unreadable directory still parks (AUT-56, kit team) |
| 8 #6 fresh budget per shell operand | `test_b0i_review.R6ShellBudget` | closed | none |
| 8 #7 `credential_by_type_rate` validity | none (BACKLOG) | open | AUT-53 (kit team, shadow work): compute through `confine()` |
| 8 #8 `isfile` guard in `search_admits` untested | `test_b0i_review.R8NonRegularMember` | closed (m09 killed) | executor opens by path (AUT-50) |
| 8 #9 sql/csv/tsv allowed repo-wide | `test_b0i_review.R9DataDumps` | closed (prefix only) | widening `forbidden_repo_wide` back is a reviewed registry change |
| 8 #10 explicit target not identity-bound | `test_b0i_review.R10BoundRealpath`; `test_b0k_review.K1HardlinkedTarget`, `test_b0k_review.K6TamperedReals` | closed for realpath + single link, file targets only (pass 9 #1; not dev/ino, not content) | a rewrite of the same path after approval is not bound |
| 8 #11 file-list file target, allowlist pattern check | `test_b0i_review.R11ListAndAllowlist` | closed (m11, m15 killed) | none |
| 8 #12 `Grep path=/` walks the host | none (BACKLOG) | open | AUT-54 (kit team) |
| 8 #13 fullwidth/NFKC path patterns | none (BACKLOG) | open | AUT-55 (kit team) |
| 9 #1 hardlink replaces an approved target; directory replaced by a hardlinked file | `test_b0k_review.K1HardlinkedTarget`; `test_b0i_review.RegressionTable` (c35, c36) | closed (M18 reverted and k1b killed) | a single-link file renamed over the approved path is admitted (content/inode not bound); the AUT-50 window |
| 9 #2 unterminated openers fail open; other parser forms | `test_b0k_review.K2ParserProbes`; `test_b0i_review.RegressionTable` (c31, c37-c44); `test_b0i_review.R1CodeLiteralShapes` | closed for the listed forms (k2a-k2h killed) | AUT-45 (product owner): p07 short first tuple element, p08 conditional, p14/p15 typed constructors, plural key names (`API_KEYS`) |
| 9 #3 key-name lists ask | none (accepted cost) | accepted, no code change | measured: the same 8 code files of this repository before and after B0I (R9); see B0K-DECISIONS.md "#3" |
| 9 #4 approved outside search silently empty (M17), list pruning (M16) | `test_b0k_review.K4OutsideTarget` | closed (M16, M17 killed) | none |
| 9 #5 EPERM untested (M11) | `test_b0k_review.K5Eperm` | closed (M11 killed) | none |
| 9 #6 forged `search_reals` trusted | `test_b0k_review.K6TamperedReals` | contract stated (AUT-50); tampered/absent field admits nothing | a forged entry equal to the new realpath is trusted: the decision is not integrity-bound at the executor seam (AUT-50, kit team) |
| 9 #7 exclusions merged with sensitive | `test_b0k_review.K7ExcludeClasses` | closed (counts per class in the question and decision; k7a-k7c killed) | the executor must relay `exclude_counts` to the agent (AUT-50) |
| 9 #8 absent-field test used an empty list | `test_b0k_review.K6TamperedReals` | closed (key popped, empty, None, string, other path, non-strings) | none |
| 9 #9 unreadable directory parks | none (BACKLOG) | open | AUT-56 (kit team) |

Result of the combined run (77 ids, one `python3 -m unittest` command): `Ran 257 tests`, `OK`.
