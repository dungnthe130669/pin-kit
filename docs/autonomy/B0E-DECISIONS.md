# B0E decisions: fourth independent review of the autonomy gate (target 0.25.4)

> **Followed by B0F-DECISIONS.md (0.25.5)**: fifth review, new surfaces. The gate refuses to decide unless the installation is outside
> every writable root and not writable by the agent uid (F1, DEPLOYMENT.md); credentials are sensitive by file type first (F2); the
> whole context and the capability set are bound into an approval (F3).

One finding, HIGH. It is closed by `tests/test_b0e_review.py`, whose exact reproduction FAILED on `<private-sha>` (0.25.3 autonomy
code; recorded below under "Failing-before evidence"), then passes. "Closed" means closed for the gate/helper contract: there is still
no production executor and no bounded runner.

## E0. Stop binding approvals to code a shell command executes from the workdir (finding 1, HIGH)

**Finding.** `bind: workdir_tree` (B0D R2) recorded a symlink's TEXT, not its referent. `python3 -m unittest test_alias` (module operand)
skipped the realpath containment that `test_alias.py` (file operand) got. With `test_alias.py -> ../shared/test_impl.py`, changing only
the referent left the fingerprint unchanged: the old approval still yielded `human_approved` and Python would import the changed code.

**Why a design decision and not a fix.** This is the fourth consecutive round on ONE class, "bind an approval to the code a shell
command will execute from the workdir": a script operand (pass 2), an attached option value (pass 3), a symlink referent (pass 4). For
a test runner the class is open-ended. What `python3 -m unittest` executes depends on: every module the tests import (relative,
absolute, namespace packages without `__init__.py`), `sys.path` (cwd first, then `PYTHONPATH`, user site, `.pth` files that may run
code, `sitecustomize`/`usercustomize`), `__pycache__` lookups, symlinks anywhere on that path (to files or directories, inside or
outside the workdir), dotted names resolved by import rather than by path, `discover` patterns and `load_tests` hooks, and anything
those modules read or `exec` at import time. pytest adds `conftest.py`, plugins via entry points and `PYTEST_ADDOPTS`. A fingerprint
over files can only bind what it enumerates, and the import system decides what runs AFTER the fingerprint is taken.

**Options.**

| Option | What it closes | Cost / limit |
|---|---|---|
| (a) patch `_tree`: follow symlinks and hash referents; containment-check module operands too | the exact repro | next round: a directory symlink on `sys.path`, a `.pth` file in user site, `PYTHONPATH`, a namespace package outside the workdir, `sitecustomize`. Each is one more patch: the per-form design the brief rejects |
| (b) bind "everything Python could import": workdir tree with referents + every `sys.path` entry + site dirs + env | more forms | unbounded input set (the stdlib and all site-packages on every approval), still blind to env/state outside the descriptor and to what imported code itself opens or `exec`s; no principled "done" |
| (c) execute an approved SNAPSHOT (copy the bound tree, run with `-I -S`, empty env) | the class, for the runner | that is a runner/sandbox (B12/B13), not a gate profile: the gate has no executor. Out of scope for a gate fix and cannot be proven here |
| (d) **remove `python3 -m unittest` from the default profiles and forbid code-running executables in any profile** | the class, at the gate: no approvable raw command executes workdir code | approved test runs disappear until B13 (`shell_build_test`) ships with a real sandbox; raw-shell approvals shrink to pure readers |

**Chosen: (d).** The maintainer's recommendation, kept. **The whole class cannot be closed by a fingerprint without a sandbox**:
running tests executes arbitrary workdir code by definition, and the gate cannot bind what the import system will choose later. That
work belongs to B13 (`shell_build_test`, BOUNDED-SHELL.md), which needs isolation (snapshot, no network, cleared environment,
`-I`-style interpreter flags) and a runner that executes exactly what was bound.

**Rule (replaces B0D D0's R2).**
1. The default `exec_profiles` set is `cat`, `ls`, `wc`: pure readers, no code execution. `python3 -m unittest` in every operand form
   (none, module, dotted, `file.py`, `pkg/file.py`, `discover`, with flags) is denied `unbindable_action`.
2. **Invariant, enforced by `registry_errors` (the gate refuses a registry that fails it):** a profile name must be in
   `autonomy_policy.PURE_READERS` (code, not data: adding a member is a reviewed code change, and the set is `{cat, ls, wc}`), and
   `_resolve_exe` requires the executable's realpath basename to BE the profile name (B0D's `real` pattern, which let `python3` resolve
   to `python3.12`, is gone; a `cat -> python3` symlink or a multi-call binary is refused). So an interpreter, shell, build/test driver or program-text tool (`python3`, `sh`, `awk`, `sed`, `make`, `git`, `env`,
   `xargs`, `find`, ...) cannot become approvable by editing policy data, under its own name or behind a reader's name.
   An allowlist, not a denylist: a new code runner needs no new rule to stay out.
3. Dead code removed: `bind` (`inputs`/`workdir_tree`), `prefix`, `real`, operand kind `test_ids`, `_tree`, `_TEST_ID`, `_TEST_PATH`.
   A profile with any of those keys or kinds is a validator error. Profile keys: `real`, `flags`, `forbidden`, `operands` (`paths`|`none`),
   `verified`.
4. Matching still never lowers capabilities: `shell` stays `unbounded`.

**Why `PURE_READERS` holds for cat/ls/wc.** GNU coreutils 9.4 `cat`, `ls`, `wc` with the declared flags read files and directory
entries and write to stdout; none loads, interprets or executes a file named by or found next to its arguments. `wc --files0-from`
(reads file names from a file) stays forbidden. What they load themselves (libc, locale data) is environment (limits below).

## E1. cat/ls/wc on symlinks bind the referent (brief item 2)

Already true on 0.25.3 (the E1 tests passed on `<private-sha>`), now pinned by tests: every `paths` operand is bound as
`_target(realpath(cwd/operand))`, so the descriptor records the REFERENT's resolved path, content hash and (dev, ino), never the link
text. Consequences, each tested for inside->inside, inside->outside, a directory-symlink component (`out_dir/o.txt`) and a dangling
link: a referent content change, a retarget (even to equal content: the resolved path differs), and a dangling link that later resolves
all change the fingerprint. Outside or credential-shaped referents: raw shell is `unbounded`, so it needs every grant (`read_outside_roots`,
`credentials`, ...) before any approval matters; with only workdir read grants it is denied. Module-style/dotted operands no longer exist.

**Limit.** `ls DIR` binds the directory's identity (dev, ino), not its listing; `ls -R` output is not bound. That is a read of names
and metadata (no code runs), the same status as search results (B0D Part A item 2, PARTIAL).

## Limits (stated, not closed)

- Shell state stays unbound: an alias/function named `cat` in the shell snapshot, `PATH`, `LD_PRELOAD`/`LD_LIBRARY_PATH`, `LOCPATH`
  are the executor's environment, not part of the descriptor. A hostile environment can make any binary run code; the executor must
  run raw shell with a cleared environment (B12 hardening).
- `_target` hashes by path (stat + open), not through the one-fd snapshot used for Read/Write; the executor's `open_checked` contract
  still applies to inputs. No production executor exists to verify it.
- Running tests under the gate is unavailable until B13; agents use the dedicated tools or a human runs tests.

## Failing-before evidence (`<private-sha>`, `python3 -m unittest tests.test_b0e_review`)

`Ran 15 tests, FAILED (failures=40)` (subtests counted). The exact repro: `test_e0_review_repro_symlink_referent_change` ->
`'human_approved' == 'human_approved'` (the tree input's sha256 identical before and after the referent change, `entries: 1`);
`test_e0_review_repro_through_gate_is_not_consumed_as_an_approval` -> `'human_approved' != 'unbindable_action'`. Also failing:
8 of 11 unittest operand forms were `rule.irreversible` (approvable) instead of `unbindable_action` (`test_alias.py`, `pkg/test_alias.py`
and `discover` were already unbindable), all 23 code-runner profile probes were accepted by `registry_errors`, a `cat` profile whose
`real` admits `python3` was accepted, `bind`/`prefix`/`test_ids` were accepted, and `_tree`/`BIND_KINDS`/`_TEST_ID`/`_TEST_PATH`
existed. Passing already (guards, not fixes): all six E1 tests and `test_e0_resolved_executable_must_be_a_pure_reader`.
