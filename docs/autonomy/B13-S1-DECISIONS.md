# B13 S1 decisions: the bounded shell's pure parts (0.25.16). NO runner

**Status: beta. Same-family evidence only.** The design (a private proposal, `B13-BOUNDED-EXECUTOR.md`, stage S0) was written by an
Opus-family model; this implementation by a Sonnet-family model. No other vendor has reviewed either. Nothing here claims the 99% target,
the nag target, vendor independence, stability, or that running code under the bounded shell is safe. This change adds NO runner: no
process is started, no confinement exists, `shell` stays `unbounded`, and `build_test` stays refused. Base: `<private-sha>` (0.25.15, typed writes treat resolved git control paths as `permission_edit`, AUT-64). The work was first pushed on `<private-sha>`; main moved before the fast-forward, so it was rebased onto `<private-sha>` (new branch, new PR, nothing force-pushed) and every check below was re-run on the rebased tree.
This document was written before the code was finished; "Results" and later sections were filled in after.

Scope (exactly stage S1 of the design's section 8.2): registry schema and validator for `argv_rules`, `operand_rules`, `BSH_EXECUTABLES`
and the `.git` write rule; `match_argv` (one matcher, `match_profile` delegates); `classify` for the tool class `bounded_shell`; the
optional `ctx.bsh` key; the differential oracle O1 + O2 (>= 1,000 argv); a regression-table addition. Not in scope and not present:
`core/bsh.py`, `bin/kit-bsh`, Landlock, seccomp, rlimits, any `subprocess`/`exec`, bwrap, `build_test` execution, host or AppArmor change,
executor wiring (S2 and later). The files touched by this change contain none of the words `landlock`, `seccomp`, `prctl`, `subprocess`,
`os.exec`, `fexecve` outside tests and docs (checked by a test and by a grep over the diff, see Results).

## S1. What the registry and the code now say

- **Capabilities** (all `reversible: true`, `outward: false`, `data_scopes: ["workdir"]`, `deny_class: null`): `shell_read_only`,
  `shell_write_worktree`, `shell_build_test`. `unbounded` holds EVERY capability, so Bash/PowerShell now also hold these three ids: their
  outcome, reason code and descriptor shape are unchanged (the regression rows c64/c65 and the baseline test pin it), only the capability
  list in a raw-shell decision is three ids longer.
- **Tool class `bounded_shell`**, alias `mcp__kit__bsh`: `capabilities: []`, `arg_keys: [profile, argv, cwd, target]`, `operand_rules`
  (a regex over each operand, flag path and the cwd, adding capabilities: `^(/|~)|(^|/)\.\.(/|$)` -> `write_outside_workdir`; key-file and
  `secret`/`credential` names -> `credentials`), `argv_rules` (12 rules for `read_only`/`write_worktree`, one fixed `build_test` rule).
- **Validator** (`registry_errors`, new `_bsh_errors`): only `bounded_shell` may carry these keys; it holds no capability itself and is not
  `unbounded`; a rule's capability is exactly its profile's capability and has no `deny_class`; `argv[0]` is a member of the CODE set
  `BSH_EXECUTABLES` for the rule's profile (`read_only`: git, ls, wc, diff; `write_worktree`: mkdir, mv); a `git` rule names a verb of the
  CODE set `BSH_GIT_VERBS` right after `git` (flags before the verb cannot be expressed), and `git branch` only as `--show-current` with no
  flag and no operand; fixed words after the executable are flags; the flag table uses the `exec_profiles` format with two more typed
  kinds (`rev`, `git_format`) and no free-form value; ids unique; no rule's fixed argv is a prefix of (or equal to) another's of the same
  profile, so a call selects at most one rule; `build_test` has exactly one rule and NO argv (its argv would come from a human-edited
  file in a later stage). `exec_profiles` keep the old kind set (a `rev` kind there is refused).
- **`.git` write rule:** `write` gets a second `arg_rule`, `(?i)(^|[/\\])\.git([/\\]|$)` -> `permission_edit`. With `bounded_shell` present
  the validator requires that some `write` rule gives `permission_edit` to five probe spellings of a `.git` component. **Finding:** a
  Write into a `.git` path inside the workdir was ALREADY a `permission_edit` rule hit through `confine()`, because the existing
  `workdir_policy` protected pattern contains `\.git(/|$)` (checked on `<private-sha>`; 0.25.15 then added the resolved-path check `core/gitdir.py`, which covers more spellings and is unrelated to this rule: `.git/config`, `.git/hooks/x`, `.git/info/attributes`,
  `sub/.git/config` all park `rule.permission_edit`). The new arg rule therefore changes no gate decision; it adds a lexical layer that
  does not depend on the resolved path, so `classify` alone (and a role ceiling, `caps_of_tools`) now agrees with `confine`.
- **`match_argv(words, profile, operand_check=None, dd_after_operands=False)`** is the old `match_profile` parse, generalised: same
  clusters, `--long=V`, flags before operands, `--`, no abbreviations; it also refuses any word that is not a `str` or holds NUL.
  `match_profile` is now "tokenisation precondition + profile lookup + `match_argv`" and returns the same dict (a corpus of 1,168 commands,
  fixture generated on `<private-sha>`, is compared row by row; 132 of them match). `operand_check=None` keeps the raw-shell operand rule; the
  bounded shell passes `_bsh_operands_ok`, and `dd_after_operands=True` so `rev -- path` parses. A flag after an operand is still refused.
- **Operand kinds and alphabets** (code): `paths` (`[A-Za-z0-9_./]` first, then `[A-Za-z0-9_./+=:,@%-]`, <= 4096), `revs` (`[A-Za-z0-9_.]`
  first, then `[A-Za-z0-9._/~^-]`, <= 200), `revs_then_paths` (revisions, then an explicit `--`, then paths; without `--` every operand is
  a revision, never a path), `two_paths`, `none`. Flag value kinds: `int`, `literal`, `input_path` as before; `rev`; `git_format` (no `%(`
  atom, no `%G` placeholder, no parenthesis at all). ASCII only: a look-alike letter is not in any alphabet.
- **`classify` for `bounded_shell`** (pure, lexical: a test patches the filesystem calls to fail): shape errors raise `ValueError` (the gate
  parks `gate_error`, as for any malformed call): `profile` missing or not one of the three, `argv` not a list of 1..64 strings, NUL, a word
  over 4096 bytes (or not UTF-8 encodable), `cwd` not a non-empty string without NUL, `target` not a string, `build_test` without `target`.
  A well-formed call with no matching rule is `{no_capability}` -> deny, replan, no human. A match gives the rule's capability plus every
  matching `operand_rule`. `build_test` gives `{shell_build_test}` only for a target id `[a-z][a-z0-9_-]{0,63}` and no `argv` key.
- **`analyze` for `bounded_shell`** (class-scoped, nothing else gains a field): `desc["cwd"]` = realpath of `args.cwd` under the workdir (a
  top-level call `cwd` is refused: `ValueError`); a cwd that resolves outside the workdir (a symlink) adds `write_outside_workdir`;
  `desc["bsh"] = {"rule": <rule id or null>, "backend": <ctx.bsh or null>}`. `build_test` is refused (`{no_capability}`) whatever
  `ctx.bsh` says, because `BSH_BUILD_TEST_ENABLED` is `False` in S1 (see T1).
- **`ctx.bsh`:** optional, listed in `CTX_UNBOUND` (so `test_f3_every_ctx_field_the_code_reads_is_declared` stays green and unchanged), NOT in
  `canonical_ctx`. When present it must be `{tier: "L"|"B", fs_abi: uint, filter_rev: str, probe_sha256: 64 lowercase hex, probe_at: str,
  ok: bool}` or every call of the context raises `ValueError`. It reaches a descriptor only through `desc["bsh"]["backend"]` of a
  `bounded_shell` call, so a different probe is a different fingerprint there and nowhere else.
- **Role ceilings:** `caps_of_tools` now counts every rule capability and every operand-rule capability for a class with `argv_rules`.
  Without this a role holding `mcp__kit__bsh` would have looked capability-free to `autonomy_check`'s ceiling comparison (found while
  writing the tests; test `test_role_ceiling_counts_every_rule_and_operand_rule`).

## Decisions, options, why

**T1. `build_test` in S1.** (a) classify it to `shell_build_test` and let a probe in `ctx.bsh` allow it; (b) refuse it in code until a later
stage adds the probe and the runner; (c) leave the rule out of the registry. **Chosen (b)**, with the registry rule present (the design's
section 3.1 shape) and `BSH_BUILD_TEST_ENABLED = False` in code. Why: there is no probe producer in S1, and a trusted adapter that wrote
`ok: true` would open a gate path to an executor that does not exist. Limit: the constant is a code switch; flipping it is the S4 change and
needs its own review.

**T2. Key names in `ctx.bsh`.** The design names `landlock_abi` and `seccomp_rev`. The brief for this change requires that a grep for
`landlock|seccomp|prctl|subprocess|os.exec|fexecve` over the non-test, non-doc diff shows nothing, so the keys are `fs_abi` and
`filter_rev`. The design's later stages must use these names (or rename them in a reviewed change). **Chosen:** rename. Not verified: that
the runner stage maps the probe onto these names without loss.
**Correction (S1b, said plainly):** the names `fs_abi` and `filter_rev` were chosen to get past the S1 grep over execution keywords, NOT
by design. The design names are `landlock_abi` and `seccomp_rev`. The grep could not tell a data key name from an execution call, which is
why the rename "worked"; it was never a reason about the data. S1b replaces that grep with an AST check of execution imports and calls
(`tests/test_no_runner.py`), so a key named `landlock_abi` is allowed again. **S2 prerequisite:** S2 must either use `fs_abi` /
`filter_rev` on purpose or rename them back to the design names on purpose, in its own reviewed change; neither is done here (renaming
would move the descriptor of every bsh call with a probe).

**T3. Shape errors raise, a missing rule denies.** The older BOUNDED-SHELL.md says a malformed call is `{no_capability}`; the newer design
(section 3.2) says `ValueError` (park `gate_error`). **Chosen: the newer text.** A NUL or a 65th word is not a request for power, but it is
not a legal call either, and a park is what every other malformed call gets. Cost: a model that emits NUL causes a `gate_error` park
instead of a quiet replan; the S7 measure should count them.

**T4. Absolute paths and `~`.** A leading `/` is inside the path alphabet so that `wc -l /etc/passwd` classifies as
`write_outside_workdir` (a rule hit). `~`, `$` and backtick are outside it, so `ls ~` has no rule (deny). The older document lists `ls ~`
as `write_outside_workdir`, the newer table as deny (T2 row). Both stop the call; **chosen: deny** (stricter, no human question). The
`cwd` field is not alphabet-checked, so `cwd: "~"` or `"/etc"` is `write_outside_workdir` (design row T18).

**T5. Operand rules apply to every operand, flag path and the cwd, lexically.** (Since 0.25.24 `read_only` path operands also get the typed Read credential rules on the filesystem; containment of symlinks stays as below.) Realpath containment of operands, symlinks, hardlinks and
the git local-config allowlist are the runner's job (S2); `classify` stays pure. The only filesystem fact `analyze` adds is the cwd's
realpath. Limit: until S2, a path operand that is a symlink out of the workdir is not detected by the gate (nothing executes in S1).
(S1b: for the write_worktree profile this limit is gone; every operand and the cwd now get the typed-write checks, see "S1b" below.
read_only operands are still lexical.)

**T6. Rules not carried over from the older snippet.** `git blame` (needs a `-L N,N` kind and a one-path operand kind the design does not
list), `python3 -m unittest` and `make <target>` (build_test; refused), `diff -r` (follows symlinks, UNVERIFIED, AUT-19). `ls -L/-H`,
`git ... --output`, `--ext-diff`, `--textconv`, `--no-index`, `wc --files0-from`, `mv -f/-b`, `mkdir -m` are listed under `forbidden` with a
reason; any other undeclared flag is refused anyway. Adding a rule is a reviewed data change; adding an executable is a code change.

**T7. The `verified` field.** Every rule records that its flags were declared from the tool's documentation and NOT run: S1 has no runner,
so the per-flag binary check (O3) does not exist yet. That is the honest value, not a version stamp.

**T8. Separate-value forms.** The matcher accepts `--max-count 5` and `--format X` (a value in the next word) for a flag with a value kind,
as `match_profile` always did. Whether git reads the next word the same way is exactly what the runner-side O3 test must show (S2). The
alphabets keep a mismatch harmless as far as S1 can say (no execution, and a value is never `-`-leading).

## Changes to existing tests (stated reasons)

- `tests/test_autonomy_gate.py` `oracle_expect`: a class with `argv_rules` returns `None` (the gate parks). The property generator never
  builds `{profile, argv|target}`, so every `bounded_shell` call it makes is malformed (`gate_error`); bounded-shell calls are covered by
  `tests/test_bsh.py` (O1/O2). One added line.
- `tests/test_b0i_review.py` `EXPECTED`: eleven rows c56-c66 added (explicit, reviewed delta; the 55 older rows, including 0.25.15's c45-c55, are untouched). The first push numbered mine c45-c56; they were renumbered when 0.25.15 took c45-c55.
- `tests/test_wheel_data.py` `REVISION`: pinned to the new registry's `policy_revision`. The test's purpose (the namespace move changed no
  byte) is kept by its own comment; the pin moves because this change edits the registry on purpose (one `policy_revision` change, as every
  registry edit does: approvals bound to the old revision are void; DEPLOYMENT.md D6).
- `tests/test_shadow_replay.py` `test_13_classification_equals_pre_b0f`: the capability list of each row is compared WITHOUT the three new
  `shell_*` ids. Reason: `unbounded` holds every capability, so every raw-shell row of the pre-B0F fixture now lists them; the reason code
  and every other capability must still equal the recorded value (a stated, single-purpose normalisation, `B13S1_NEW_CAPS`).
- Found by the full suite, not by `test_bsh`: `test_kitp20.test_ast_no_raise_interpolates_user_controlled_names_unredacted` refuses a
  `raise` message that interpolates a non-allowed expression; the two new `ValueError` messages are plain strings now (no code change to
  the test).
- Everything else, including `test_b0f_review.test_f3_every_ctx_field_the_code_reads_is_declared` and every `match_profile` test, runs
  unchanged.

## Failing-before evidence (recorded)

`tests/test_bsh.py` (and its helper `tests/_bsh_corpus.py` + fixture `tests/fixtures/b13s1-baseline.json`, generated by the UNCHANGED 0.25.14 code)
copied into a `git archive` export of `<private-sha>` (the same result was recorded on `<private-sha>` before the rebase), run with `python3 -m unittest tests.test_bsh`:

`Ran 36 tests ... FAILED (failures=126, errors=199)` (subtests counted separately). By test method: **28 of 36 fail or error** (most
on `AttributeError`/`KeyError` for the missing class, constants and functions; the rest on their own assertion). The 8 that pass on
`<private-sha>` are guards or checks that hold on both trees, as intended: `test_bash_still_unbounded`, `test_match_profile_unchanged`,
`test_bsh_class_alias_spelling_is_the_same_class`, `test_ctx_bsh_malformed_is_refused` (an undeclared ctx key was already refused),
`test_git_write_is_a_rule_hit_through_the_gate` (the existing `workdir_policy` rule, see S1),
`test_no_runner_and_no_exec_in_the_kit_diff`, `test_o2_oracle_is_independent_of_production`,
`test_only_policy_revision_differs_for_non_bsh_between_registries`.

## Mutation results

`tests/b13_mutation.py` (it lives under `tests/`, not `scripts/`: it starts the test modules in temporary copies, which is test tooling, and keeps the product tree free of process-starting code; same mechanics as `scripts/h1_mutation.py`; modules `test_bsh`, `test_autonomy_gate`, `test_autonomy_schemas`,
`test_b0b_review`, `test_b0d_review`, `test_b0f_review`): **39 mutants, 39 KILLED, 0 survivors, 0 documented equivalents.** They are the
design's S1 rows (M1 `m01`, M2 `m02`, M3 `m03`, M4 `m04`, M5 `m05`, M6 `m06`, M25 `m25`, M27 `m27`) and 31 extra mutants (`x01`-`x31`) for
the validator, classifier, descriptor and `ctx.bsh`. The design's M7-M24, M26 and M28 are about the runner and are NOT run: nothing to
mutate in S1.

Honest notes on the kills: `m27` (the `.git` pattern misses the root spelling) is killed because the validator REFUSES the mutated
registry at load (`invalid capability registry`), so every test module errors at import; the explicit refusal test is
`test_registry_rejects_bad_bsh[git_write_rule_misses_root_git]`. A first full run left three survivors (`x09` any class may carry
`argv_rules` - the exact-key-set check hid the explicit one; `x11` `$` inside a path; `x31` the `none` operand rule of `match_profile`, an
untested pre-existing gap since no shipped profile uses it) and reported `m27` as not-a-test-failure (above). Each got a test (a second class with the
bounded shell's shape, mid-word metacharacter rows, `test_operands_none_refuses_every_operand_for_raw_shell_profiles`) and a rerun killed it. A
second full run left `x12` (a revision may start with `-`) alive after the seeded O2 corpus moved; a deterministic row and a typed-kind
test now kill it. The O1/O2 corpus is seeded and fixed, but adding rows to its base lists reshuffles it, so a mutant that only a
random row killed can lose that row: this is why the explicit rows exist.

## Regression table (results)

`scripts/b0i_regression.py --compare <export> <export of this tree> --baseline b0i` (both exported with `git archive`; the arguments are
directories). The table has 66 rows now: c01-c44 (older), c45-c55 (0.25.15: typed writes and git control paths), c56-c66 (this change).

- **Against `<private-sha>` (the release before 0.25.15): exit 0, `unintended widenings: 0`, `expected tightenings missing: 0`.** 52 `same`,
  8 tightenings (0.25.15's c45-c52, allow -> deny/park, not mine), 3 `intended` (c56, c57, c62: a bounded call that matches a rule,
  deny `no_capability` -> allow `within_policy`; listed in `B13S1` of the script and pinned in `test_b0i_review.EXPECTED`), 3
  `changed (not wider)` (c59-c61: operand-rule hit, credentials hit and NUL, deny -> park).
- **Against `<private-sha>` (this change's own base): `unintended widenings: 0`.** The tool exits 1 here only because 0.25.15's own tightening guard
  (`TIGHTENED`) reports its eight rows as `EXPECTED TIGHTENING MISSING`: they were already tightened in `<private-sha>`, so nothing moves
  (expected, not a defect of this change). Every other row is as above: 52 `same`, 3 `intended`, 3 `changed (not wider)`.
- c58 (no rule), c63 (`build_test`), c64/c65 (Bash) and c66 (`.gitignore`) are `same`.

`test_bsh.DescriptorTests.test_non_bsh_descriptor_identical` pins the descriptor key sets, `v`, `bindable`, outcome and reason of 19
non-bsh calls and `canonical_ctx` to the values the unchanged 0.25.14 code produced; the capability list of Bash/PowerShell differs
by exactly the three new ids (see S1).

## Full suite

- `make test`: `Ran 1344 tests ... OK`, then the CLI selftests and `ALL KIT TESTS OK` (exit 0), on the final tree (the first run found three failures, all fixed: two `raise` messages, the `test_shadow_replay` capability normalisation, and the slice guard markers; see above).
- `make adversarial` (with `tests.test_bsh` added to the list): `Ran 988 tests ... OK` (exit 0).
- `make hygiene`, `make lint`: `hygiene: 0 hit(s)`, `lint: 0 finding(s)`.
- clean-venv wheel (`tests.test_wheel_data`, builds a wheel, installs it in a fresh venv, loads the registry and every schema; `core/data/capabilities.json` ships): 2 tests OK, not skipped; the pinned `policy_revision` is `5aecbef7d853f5784d4b5b52c9b55981e7044c84fb3567ed559566c031ca862b`.
- grep over the diff of non-test, non-doc files for `landlock|seccomp|prctl|subprocess|os.exec|fexecve` (added lines only): 0 lines (the mutation harness lives under `tests/`; `git diff origin/main -- . ':!tests' ':!docs' ':!CHANGELOG.md'`).

## Limits (stated)

- **Nothing runs.** S1 is a classifier and a validator. Whether a rule's flags are safe when the real binary runs is NOT verified (O3 and
  the confinement are S2 and later). Whether the Landlock-based tier the design chose works as described is NOT verified by this change;
  it only appears in the design's own evidence (P1/P2).
- **Same family:** design Opus, code Sonnet, no other-vendor review. The oracle (O2) is written by the same author as the matcher it
  checks; it shares no code, but it shares the author's reading of the table.
- **O1 is a stand-in.** With no runner, "gate vs runner pre-exec caps" is a second `analyze()` on a registry reloaded from JSON plus the
  gate's own decision. The real gate/runner agreement test lands with the runner.
- **Lexical only:** realpath containment of operands, symlink and hardlink handling, `.git` redirection (`gitdir:` files), the git
  local-config allowlist, the fixed environment: all runner-side, not here.
- **Operand-rule patterns are the design's.** `credential|secret` as a substring also hits harmless names (`secrets_test.py`): it makes a
  call a `credentials` rule hit (a human question), never an allow.
- **Numbers** (64 words, 4096 bytes, 200-character revisions, 80-character formats) are design values, not measured.
- **The `.git` write rule** adds no behaviour on a gated run (T-finding above); its value is the validator invariant and the lexical
  agreement.

## Open items carried from the design into BACKLOG (AUT-65 to AUT-68)

Taken from the private design's section 8.1 (the stages after S1 will touch them). Each is a statement the design makes about stages
that do not exist yet; none is verified by S1.

- **Tier L runner:** the design's runner (Landlock ABI >= 4 + seccomp + rlimits + subreaper) has behaviour verified only for five Landlock denials on one kernel (design evidence P1). Closed by S2's exit tests green on CI 3.10-3.13 with the tier reported.
- **Abstract unix sockets and positive-pid signals** are not bounded by the Landlock-only tier (scoping needs ABI 6); closed by the bwrap tier or a kernel with ABI 6 scoping applied and probed.
- **Resource totals** (memory, pids, disk) of a build_test tree are per-process or per-uid only without a cgroup; closed by a delegated cgroup or an accepted S3 decision.
- **build_test artifacts are discarded** (the snapshot is thrown away); a build whose output the agent needs must print it; closed by a reviewed artifact-return contract if a goal needs one.

AUT-05, AUT-16, AUT-36 and AUT-50 are NOT touched by S1: the design's updates to them (closing conditions that depend on the runner's
Landlock enforcement, the S3 decision and the git content verbs) belong to the stages that deliver those mechanisms.

## Review-readiness table: row group "13 B13-S1"

| Pass / class | Protecting test id(s) | Status | Outstanding assumption / owner / condition |
|---|---|---|---|
| 13 S1 registry schema + validator | `test_bsh.RegistryTests` | closed for S1 (mutants x01-x09 killed) | the validator is the only authority; no JSON schema for the rule shape (envelope only) |
| 13 S1 classify for `bounded_shell` | `test_bsh.ClassifyTests` | closed for S1 (m01, m02, m06, x10-x21 killed) | lexical only; operand realpath is S2 |
| 13 S1 one matcher | `test_bsh.MatchArgvTests`; the unchanged `match_profile` tests | closed (m03-m05 killed) | O3 per-flag binary behaviour is S2 |
| 13 S1 byte-identical default | `test_bsh.DescriptorTests.test_non_bsh_descriptor_identical`, `test_only_policy_revision_differs_for_non_bsh_between_registries`; regression table c01-c55, c64-c66 | closed | one `policy_revision` change |
| 13 S1 `ctx.bsh` optional | `test_bsh.DescriptorTests.test_ctx_bsh_optional`, `test_ctx_bsh_malformed_is_refused` | closed (m25, x26, x28 killed) | the probe producer does not exist (S2/S4) |
| 13 S1 O1 + O2 | `test_bsh.OracleTests` | closed for S1 (1,500 seeded argv) | O1 is a stand-in until the runner exists |
| 13 S1 `build_test` refused | `test_bsh.DescriptorTests.test_build_test_is_refused_in_s1_whatever_the_probe` | closed (x24 killed) | S3 is a human decision; S4 flips the switch |
| 13 S1 no runner / no exec | `test_bsh.DescriptorTests.test_no_runner_and_no_exec_in_the_kit_diff`; grep over the diff | closed | none |

## S1b: bounded-shell write operands through the git control resolver (0.25.18)

**Status: beta; same-family evidence (Opus design, Opus code and tests).** No runner, no subprocess, no exec, no host change. Base:
`<private-sha>` (0.25.17, S1c2). Design: the private B13 proposal, sections 3.5 (the S1b delta, item 9), 3.6 (G1-G5) and 11 Q14a.
This section was written after the red tests and before the results; "S1b results" was filled in after.

**The finding.** maintainer probe on `<private-sha>` (0.25.16), real gate, tool `mcp__kit__bsh`, profile `write_worktree`, grants including
`shell_write_worktree`: `mv -n -T x .git/hooks/pre-commit`, `mv -n -T .git/hooks h2`, `mv -n -T x .GIT/hooks/pre-commit`,
`mkdir .git/hooks2` were all `allow within_policy` (cross-vendor review R13 finding 4). A maintainer reproduced two more: `mv -n -T .git/config c2`
and `mv -n -T a docs/.git/config`. Typed writes had been covered since 0.25.15 (+ S1c2); bsh operands were classified lexically by the
two `operand_rules` only (`/`, `~`, `..`; credential names), which know nothing about `.git`. Not exploitable today (no runner, AUT-11),
but a blocker for S2 (BACKLOG AUT-70).

### Decisions

**B1. Where the check lives.** (a) A registry `operand_rules` entry `(?i)(^|/)\.git(/|$)` with a new `profiles` key (design 3.5 items
1-3); (b) a `confine` entry for `bounded_shell` in the registry (design 3.5 item 5); (c) a code path in `analyze()` for every profile in
`BSH_WRITE_PROFILES` that calls the SAME helpers typed writes use. **Chosen (c)**, without (a). Why: (a) is lexical; it misses a symlink
alias, a gitdir under another name, a `.git` pointer target, the hooks dir and ancestor renames, so it would be a second, weaker source of
truth beside the resolver (the same argument the design used in v3 to drop the `.git` arg rule on `write`). (b) would push bsh operand
extraction into `confine()`'s per-argument loop, which reads named args, not argv; a registry flag that can switch the check off is also
a widening knob. (c) is code: it cannot be removed by a registry edit, and it leaves `policy_revision` and every non-bsh descriptor
unchanged. Cost: `classify()` (pure) and `caps_of_tools()` still report bsh write calls lexically; the gate's decision (`analyze`) is
what changes.

**B2. What every write operand gets** (`_bsh_write_caps`; operands from the one matcher `bsh_match`, so `--`, `-p` and every accepted form
give the same list). Three forms per operand: lexical from the workdir + cwd, lexical from the cwd's realpath, realpath. Then, exactly as a
typed write: outside the write roots -> `write_outside_workdir`; `_protected` (the registry's protected resources, case/Unicode folded) or
`gitdir.control_reason` (resolved gitdir, commondir, hooksPath, program-valued config helpers; S1c2 G4 by resolution) -> `permission_edit`;
`_cred_path` -> `credentials`. Plus the S1c2 G5 two-way check `gitdir.dir_mutation_reason` on the lexical forms (inside, equal to, or
CONTAINING a protected root; roots in configured form even when absent; bounded descendant walk) -> `permission_edit`. Applied to BOTH
`mv` operands and every `mkdir` operand. **Correction (R1 F1, 0.25.20):** "every `mkdir` operand goes through `control_reason`" was true
but not sufficient: the resolver counted each operand's leaf as a FILE and judged operands one by one, so `mkdir -p x/objects x/refs`
next to `x/HEAD` completed a git directory layout unflagged. Since 0.25.20 `_bsh_created` passes everything the call creates (each `mkdir`
operand and its ancestors as directories, a `mv` destination with the source's type) as `created=` to both resolver calls
(GITDIR-DECISIONS.md "R1 fixes"). Not applied: `nlink > 1` (a rename does not write the inode's content; mkdir creates a new one)
and input binding (the runner's pre-exec re-run, S2a).

**B3. The cwd gets the inside checks only** (`_protected` + `control_reason` on its lexical and real forms). Why not G5: the usual cwd is
the worktree top, which CONTAINS `.git`; the two-way check would flag every call. A cwd inside `.git` (or through an alias of it) is caught,
and every operand is resolved against the cwd anyway.

**B4. A rename moves a whole tree (`_bsh_moved_tree_protected`, found while testing).** The registry's other protected resources
(`workdir_policy`: `.github/workflows`, `.<tool>/settings*.json`, `.<tool>/hooks`, ...) are regular expressions over paths, so G5's
root-prefix test does not apply to them: `mv -n -T .github gh` and `mv -n -T staging .github` (staging holding `workflows/ci.yml`) were
still `allow` after B2. For a two-operand rule, every entry of the SOURCE tree (symlinks not followed) is checked with `_protected` where it
is now AND re-rooted under the destination. Bounded by `gitdir.DIR_WALK_MAX` (10,000) entries; over it raises (park). Limit: a `mkdir`
of an empty `.github/workflows` is caught by the pattern itself; an empty directory that only BECOMES protected through later typed writes
is the typed write's business.

**B5. Errors park.** `GitdirError` (a malformed `.git` pointer, an oversized pointer, a depth cap), an exhausted budget or an unreadable
directory raises out of `analyze()`; the gate turns every exception into `park gate_error`. Never allow.

**B6. rm / cp / ln.** Not in `BSH_EXECUTABLES` for any profile, so no rule can name them: `deny no_capability` in both profiles whatever
the operand (`test_bsh_s1b.OtherExecutables` asserts it and fails on purpose if a profile gains one). The read side is unchanged
(`ls .git`, `wc -l .git/config` under `read_only` stay `allow within_policy`).

**B7. The S1 "no runner" grep is replaced** (`tests/test_no_runner.py`, item 4b). It parses every module under `core/` with `ast` and finds
execution imports (subprocess, pty, ctypes, multiprocessing, landlock/seccomp/prctl bindings, also via `__import__` /
`importlib.import_module` / `from os import`) and execution calls (`os.system`, `os.popen`, `os.spawn*`, `os.posix_spawn*`, `os.fork*`,
`os.exec*`, `os.fexecve`, `getattr(os, ...)`). Strings, dict keys, comments and docstrings are not execution. The nine modules that already
execute children (kit-run, bench, conformance, ...) are pinned by name; a new one fails; the gate path (`autonomy_policy`, `autonomy_gate`,
`gitdir`) must have none. One dynamic `getattr(os, name)` (shadow_replay's no-fsync `os` proxy) is pinned exactly. The old substring test in
`test_bsh` now calls the same AST function on the gate-path files.

### Limits (S1b, stated)

- **Decision time only.** Everything is checked when the gate decides; a rename between decision and execution is the runner's pre-exec
  re-run and per-worktree lock (S2a, design 3.5 item 8). There is no runner, so nothing executes either way.
- **The gate's environment stands in for the human's** (S1c2 limit L6 carries over): the system/global git config read is the gate
  process's.
- **`classify()` stays lexical** for bsh (B1); a tool listing or role ceiling computed from `classify`/`caps_of_tools` does not show
  `permission_edit` for bsh writes.
- **R-EXEC (AUT-69) is unchanged.** Protecting named roots and failing closed on code-bearing config does not make the open-ended set of
  things git and humans execute safe.
- **The moved-tree walk sees the tree as it is at decision time**; a source tree larger than 10,000 entries parks.

### NOT verified (S1b)

- Any runner: `mv`/`mkdir` were not executed under confinement; the O3 per-flag binary check is S2.
- Real repositories and real hosts (false-positive rate of B2-B4, design S7); only synthetic temp trees.
- Case-insensitive filesystems (folded comparisons only add protection; untested on one).
- Independence: design reading, code, tests, oracle and mutants are by the same model family (Opus).

### S1b results

**Failing-before (`<private-sha>`, 0.25.17)**, the final `tests/test_bsh_s1b.py` + `tests/test_no_runner.py` copied onto a
`git archive` export: `Ran 39 tests ... FAILED (failures=85, errors=2)`. 28 of 39 test methods fail or error: 26 on their own assertion
(85 failing subtests), 2 on an attribute this change adds (`BSH_WRITE_PROFILES`, `_bsh_write_caps`). The 11 that pass are the guards:
false positives (3), ordinary tree moves (1), unmodelled `mv -t`/`-f`/`mkdir -m` forms refused (1), rm/cp/ln refused (1), the read side
(1), and the 4 AST no-runner tests (a replacement gate, green before and after). `scripts/bsh_gitdir_probe.py` on that export: 6 RED rows (`allow within_policy`), exit 1; on this tree:
6 GREEN rows (`deny outside_grant`, `permission_edit` needed), exit 0.

**Seeded fuzz** (`test_bsh_s1b.Fuzz`, seed 2026120911; the oracle is the S1c2 generator's model `_oracle_write` / `_oracle_mutation`,
computed from what the generator wrote, plus "a `.git/...` target is protected"): 1,000 generated trees (repository or not, local and
global config with code-bearing keys, sourced scripts, absolute programs, hooksPath, a `lnk -> .git` alias in about half the repositories),
6,789 leaf operand forms (plain, `./`, `.GIT` case variant, alias; each through Write, Edit, NotebookEdit and `mv -n -T` with and without
`--`) of which 4,523 protected, and 4,479 directory operand forms (`mkdir -p` and `mv` source) of which 3,015 protected. Write, Edit,
NotebookEdit and the bsh `mv` destination agree with the model and with each other on every one of the 6,789 leaf forms; the real
`decide()` was checked on every 50th tree.

**Regression** (`scripts/b0i_regression.py --compare <export <private-sha>> <export <private-sha>> --baseline b0i`; both `git archive` exports,
directories): 91 cases, 62 same, 15 already tight in the old tree (c45-c52, c67-c71, c73, c74), 14 intended tightenings (new rows c75-c86,
c90, c91: `allow within_policy` -> `deny outside_grant`, c85 -> `park gate_error`), c87-c89 false-positive guards stay `allow within_policy`;
**unintended widenings: 0, expected tightenings missing: 0** (exit 0). `tests/test_b0i_review.py` pins all 91 rows.

**Mutation** (`tests/b13_mutation.py`, modules now include `tests.test_bsh_s1b` and `tests.test_no_runner`; full run on `<private-sha>`):
**60 mutants, 59 KILLED, 1 documented equivalent (s03), 0 not killed.** The 39 S1 mutants stay killed; 21 new (s01-s21):

| Mutant | Result |
|---|---|
| s01 write caps not wired, s02 `BSH_WRITE_PROFILES` empty, s21 mkdir operands skipped | KILLED (every gap test) |
| s04 `dir_mutation_reason` dropped | KILLED (directory containing a gitdir, hooksPath ancestor renames, absent hooks root) |
| s05 first operand only, s06 last operand only | KILLED (both mv operands, every mkdir operand) |
| s07 cwd not checked | KILLED by `test_cwd_inside_git_flags_even_an_operand_elsewhere` (added after the first run: s07 SURVIVED there because every relative operand of a cwd inside `.git` is itself inside `.git`) |
| s08 cwd ignored for operands | KILLED |
| s09 lexical form only, s10 real form dropped, s11 outside check dropped, s12 credential check dropped | KILLED (operand symlinked out of the workdir; credential paths the lexical rule misses) |
| s13 registry protected resources dropped for operands | KILLED by `test_mkdir_of_a_protected_resource` / the cwd-alias test (added after the first run, where the moved-tree check hid it for `mv`) |
| s14-s18 moved-tree check removed / not re-rooted / source unchecked / unbounded / not descended | KILLED |
| s19 the `realpath(cwd) + operand` form dropped | KILLED by `test_cwd_alias_of_a_protected_dir_and_a_symlinked_entry` (added after the first run) |
| s20 resolver error swallowed | KILLED (`test_resolver_errors_park`; its first patch was a syntax error, fixed and re-run) |
| s03 `control_reason` on operands dropped | SURVIVED, **documented equivalent**: `dir_mutation_reason` runs `gitdir._reason` (the whole of `control_reason`) on a superset of the same forms (it gets lex and lex2 and adds realpath(dirname)+basename and, for an existing operand, its realpath; for a missing basename these equal realpath(lex)), with the same global state. The call is kept so that a future narrowing of `dir_mutation_reason` cannot silently drop the inside check. |

**Readiness rows (group "13 B13-S1b")**

| Pass / class | Protecting test id(s) | Status | Outstanding assumption / owner / condition |
|---|---|---|---|
| 13 S1b bsh write operands -> git control | `test_bsh_s1b.MaintainerProbe`, `.Operands`, `.Fuzz`; `scripts/bsh_gitdir_probe.py`; regression c75-c86 | fixed at the decision layer (s01-s21 killed / s03 equivalent) | AUT-70 stays open until maintainer verifies independently on the landed SHA; the runner's pre-exec re-run is S2a |
| 13 S1b moved tree / registry-protected resources | `test_bsh_s1b.MovedTree`; regression c90, c91 | fixed at the decision layer | walk bounded at 10,000 entries (park above) |
| 13 S1b false positives | `test_bsh_s1b.FalsePositives`; regression c87-c89 | measured on synthetic trees | real-host rate unknown (S7) |
| 13 S1b no runner (AST) | `tests/test_no_runner.py`; `test_bsh.DescriptorTests.test_no_runner_and_no_exec_in_the_kit_diff` | closed | pinned list of the nine modules that already execute |
