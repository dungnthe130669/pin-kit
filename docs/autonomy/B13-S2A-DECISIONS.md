# B13 S2a decisions: the tier-L runner `core/bsh.py` + `bin/kit-bsh` (0.25.21). NOT enabled for agents

**Status: beta. Same-family evidence only.** The design (a private proposal, `B13-BOUNDED-EXECUTOR.md` v4, stage S2a of its section 8.2)
and this implementation are both by an Opus-family model; no other vendor has reviewed either. Nothing here claims the 99% target, the
nag target, vendor independence, stability, a "sandbox", or that running code under the runner is safe. **The runner exists but is
disabled for agents**: `bsh.run()` refuses every call (`reason: disabled`, `enabled: false`) until stage S2b installs the seccomp
filter; no MCP tool, loop or executor imports it (S6); `build_test` is always refused (`confinement_insufficient`); `shell` stays
`unbounded`; no gate decision changes (regression compare below). Supported/tested platform: x86_64 Linux with Landlock ABI >= 4 (tier L refuses
otherwise), the package's minimum Python, a recent git 2.x; behaviour is verified only on one such development machine and on whatever the CI runners
report (`kit-bsh --tier` line in the CI log, see Results).

This document was written alongside the code; "Results" was filled in after the runs.

Scope (exactly S2a): `core/bsh.py` (tier L, profiles `read_only` and `write_worktree`), `bin/kit-bsh` (request file in, JSON out),
`tests/test_bsh_runner.py`, the deliberate update of `tests/test_no_runner.py`, the S2a mutants in `tests/b13_mutation.py`, the CI tier
line. Not in scope and not present: a seccomp filter (S2b), `build_test` execution, snapshots, target files (S3/S4), bwrap (S5), any
wiring (S6), any change to `capabilities.json`, descriptor v2, `classify`, `confine` or the gate.

## D1. One matcher, the same gate, re-run by the runner (design 3.2, 3.5 item 8, 3.6)

- **Options:** (a) the runner re-implements matching and the confinement checks; (b) the runner calls `autonomy_policy.analyze()` and
  compares capabilities itself; (c) the runner calls the gate itself, `autonomy_gate.decide(call, grants, registry, {}, ctx)`, with an
  EMPTY gate state, and requires its own result to be `allow within_policy` with the same fingerprint as the caller's decision.
- **Chosen: (c).** `decide` runs `analyze`, i.e. the one matcher (`bsh_match` -> `match_argv`), `confine`, and the S1b write-operand
  checks (`_bsh_write_caps`: `gitdir.control_reason` and `gitdir.dir_mutation_reason`, the G5 two-way check, the moved-tree check). No
  second matcher or resolver exists. It runs under the per-worktree lock for `write_worktree` (D6), immediately before the exec.
- **Typed refusals:** `gate_not_allow` (the caller's decision is not `allow within_policy` or has no fingerprint), `fingerprint_mismatch`
  (the runner's fingerprint differs: another argv, cwd, ctx, registry revision), `permission_edit` (the runner's own decision now carries
  the protected capability: a `.git` operand, a symlinked parent into a gitdir, a git-dir layout or a `core.hooksPath` root that appeared
  after the gate decided), `precheck:<reason_code>` (any other non-`within_policy` result of the re-run, e.g. `outside_grant` when an
  operand now resolves outside the workdir, `gate_error` when the resolver cannot decide).
- **Why an empty gate state:** the runner never consumes or reuses an approval. Consequence (stated): a bounded-shell call that needs a
  human (`human_approved`) cannot run in S2a, even after approval; only `within_policy` calls run. The descriptor's fingerprint does not
  include the git layout (it is not in `canonical_ctx`), so a layout change keeps the fingerprint and is caught by the capability check,
  not by the fingerprint check; both are needed (M7, M41).

## D2. The executable (design 3.3 `exe`, T5, T6, AUT-36)

`resolve_exe(name)`: the name must be a member of `BSH_EXECUTABLES` (code set of the gate); looked up in `SEARCH_DIRS = ("/usr/bin",
"/bin")`, never `PATH`; the first existing entry's realpath basename must equal the name (a symlink `ls -> wc` is refused); the file and
its directory must be owned by `TRUSTED_EXE_OWNERS = {0}` and not group/other-writable; pinned as `{path, sha256, dev, ino}`.
`open_exe` = `autonomy_policy.open_checked` (component-wise `O_NOFOLLOW` walk, dev/ino and sha256 re-check). The child runs that fd with
`os.execve(fd, argv, env)` (fexecve); a path swapped after the open does not change what runs (test 5). No shell is involved anywhere.

**Multi-call binaries (found by CI, changed from the brief's "fexecve" for this one case).** The first CI run (kernel 7.0.0-azure,
Landlock ABI 8) failed: that runner image's coreutils is ONE hard-linked multi-call binary (`/usr/bin/ls` -> `/usr/lib/cargo/bin/
coreutils/ls`, same inode as `mkdir`, `wc`, `mv`) that takes the utility from the exec path (`AT_EXECFN`) and refuses a mismatch with
its own name; under fexecve that path is `/dev/fd/3` ("Requested utility `3` does not match executable name"). Options: (a) refuse
multi-call binaries (the runner would be unusable on such hosts); (b) exec by full path (re-opens the path-walk TOCTOU of T6);
(c) **chosen:** when the pinned, checked inode has `st_nlink > 1`, the runner opens the binary's DIRECTORY with the same checked
`O_NOFOLLOW` walk, and the child, immediately before exec, re-checks that the name in that dir fd is still a regular file with the
pinned (dev, ino) (`exe_changed` otherwise) and runs it with `execveat(dirfd, name, AT_SYMLINK_NOFOLLOW)`; the binary then sees
`/dev/fd/N/<name>`. Single-link binaries keep fexecve. `backend.exec_mode` records `fexecve` or `execveat_name`. Residual (stated): for
the multi-call case only, a process that can write the binary's directory (root-owned and not group/other-writable by the D2 check, so
only root) could swap the entry between the child's re-check and the exec; T5 already puts root out of scope. Reproduced locally with a
throwaway C program that checks `AT_EXECFN` like that binary (fexecve: refused with that message; execveat by name: ran).

## D3. Fixed environment and git hardening (design 3.3 `env`, T7, T9-T11, T13)

- **Environment (complete; nothing inherited):** `PATH=/usr/bin:/bin`, `HOME=<scratch>/home`, `TMPDIR=<scratch>/tmp`, `LANG=C.UTF-8`,
  `LC_ALL=C.UTF-8`, `TERM=dumb`; for git additionally `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`,
  `GIT_OPTIONAL_LOCKS=0`, `GIT_NO_LAZY_FETCH=1`, `GIT_ATTR_NOSYSTEM=1`, `GIT_PAGER=cat`, `PAGER=cat`, `GIT_EDITOR=:`,
  `GIT_SEQUENCE_EDITOR=:`, `GIT_PROTOCOL_FROM_USER=0`. No name contains a credential term (test).
- **git argv (deterministic insertions, part of the result):** `git --no-pager -c core.hooksPath=/dev/null -c core.fsmonitor=false
  -c core.pager=cat -c core.editor=: -c sequence.editor=: -c core.excludesFile=/dev/null -c core.attributesFile=/dev/null
  -c protocol.allow=never -c color.ui=false -c core.untrackedCache=false -c gc.auto=0 -c maintenance.auto=false
  -c submodule.recurse=false --git-dir=<gitdir> --work-tree=<top> <verb> ...`. Explicit `--git-dir`/`--work-tree` (no discovery);
  `safe.directory` is never set or widened.
- **Local config, closed world (`GIT_LOCAL_KEYS`):** `core.{repositoryformatversion, filemode, bare, logallrefupdates, ignorecase,
  precomposeunicode, symlinks, autocrlf, safecrlf, eol, checkstat, trustctime, quotepath}`, `remote.<any>.{url, fetch, pushurl, tagopt,
  prune}`, `branch.<any>.{remote, merge, rebase, pushremote}`, `user.{name, email}`, `init.defaultbranch`, `extensions.objectformat`,
  `pull.{rebase, ff}`, `fetch.prune`, `gc.auto`. Any other key -> `git_config_key:<section>.<key>`; `include`/`includeIf` ->
  `git_config_include`; a `config.worktree` file -> `git_config_worktree`; an unparseable config -> `git_config_unreadable`. Parsed with
  the resolver's own `gitdir.parse_config` (no git process). This is deliberately stricter than the gate's G4 allowlist (the runner's
  git needs no program key at all); availability cost unmeasured (AUT-75).
- **Repository (T13):** `repo_for(cwd, workdir)` walks up from the cwd to the first `.git`; its top must be inside the workdir
  (`repo_outside_workdir`); a `.git` directory must be inside the workdir; a `.git` FILE must point either inside the workdir or to a
  linked-worktree dir whose `gitdir` back-pointer equals this `.git` by REALPATH (lexical compare would refuse a legitimate alias, M13)
  and whose `commondir` is then read (`repo_mismatch` otherwise). gitdir and commondir are the only extra Landlock read grants.

## D4. Landlock grant sets (design 5.4a), always all rights handled

- Ruleset: every FS right of the running ABI is HANDLED (15 at ABI 4, 16 from ABI 5 with `IOCTL_DEV`) plus `BIND_TCP|CONNECT_TCP`; a
  grant is masked to the handled set and, on a non-directory, to the file rights. ABI < 4 -> every profile refused
  (`confinement_unavailable`); not x86_64 Linux -> `arch_unsupported`.
- `read_only`: worktree (and resolved gitdir/commondir) READ_FILE|READ_DIR; toolchain `/usr`, `/lib`, `/lib64`, `/bin` EXECUTE|READ,
  `/etc/ld.so.cache` READ_FILE; `/dev/null` READ|WRITE|TRUNCATE. Nothing else (no `$HOME`, `/proc`, `/tmp`, `/etc`, `/run`).
- `write_worktree`: worktree READ + MAKE_DIR + MAKE_REG + REMOVE_DIR + REMOVE_FILE + REFER (for `mv`); NO `WRITE_FILE`, `TRUNCATE` or
  `MAKE_SYM` (file contents cannot be written and no symlink can be created or moved by the child); toolchain and `/dev/null` as above.
  No git grants (the write profile runs no git). Landlock cannot carve `.git` out of the worktree grant (rules only add): the `.git` /
  git-control protection for writes is the gate + the runner's pre-exec re-run (D1) + the lock (D6), not the kernel (T47/T48).
- The runner refuses a worktree/gitdir grant that equals or contains the scratch root, the runner state dir, `$HOME` of the runner uid
  or the kit install (`grant_contains_protected_root`); a grant inside the scratch/state dir is refused too.
- Order in the child: `setsid`, `fchdir`, fds (D5), Landlock ruleset + rules, `PR_SET_NO_NEW_PRIVS`, `landlock_restrict_self`, capability
  drop (ambient clear + capset to zero), rlimits, **[S2b hook]**, fexecve. Any failure writes `<stage>:<errno>` to a close-on-exec error
  pipe and exits 127 BEFORE exec; the result is `refused` with `confinement_failed` (Landlock/no_new_privs/caps/rlimit/seccomp stages),
  `exec_failed` or `spawn_failed`. Never a fallback to an unconfined run (test: restrict_self failing with E2BIG under 16 stacked layers).

## D5. Process control (T22, T24, T25, T27, T29, T60, T62)

- A **supervisor** process is forked per call; it sets `PR_SET_CHILD_SUBREAPER` (on itself, never on the caller), forks the child, and
  reports a JSON result over a pipe. The caller only ever signals its own supervisor (outer deadline wall + grace + 20 s, SIGKILL).
- **Child:** new session (`setsid`: no controlling tty, own process group), stdin `/dev/null`, stdout/stderr pipes, the exe fd at 3 and
  the error pipe at 4 (both close-on-exec), `close_range(5, ~0)`: after exec only fds 0/1/2 exist (test with inheritable fds in the
  caller). SIGPIPE/SIGXFSZ/SIGXCPU reset to default.
- **rlimits, hard = soft:** `RLIMIT_CPU` 20 s, `RLIMIT_AS` 2 GiB, `RLIMIT_FSIZE` 64 MiB, `RLIMIT_NOFILE` 64, `RLIMIT_CORE` 0,
  `RLIMIT_NPROC` = this uid's current task count + 64 (the limit is per uid; counted from `/proc` directory metadata only). A value above
  the caller's hard limit is lowered to it.
- **Wall clock** 30 s: SIGTERM to the child's process group, 2 s grace, SIGKILL to the group. **Always**, after the child exits, the
  supervisor SIGKILLs the group (pinned: the child is not reaped yet, so its group id cannot be reused) and then every remaining child of
  the supervisor (orphans reparented to it, listed in `/proc/self/task/*/children`; each is unreaped, so its pid cannot have been
  reused) until none is left, and reaps them. `orphans_killed` counts them.
- **Output:** raw capture up to 192 KiB per stream (the byte total is counted beyond), decoded, **redacted with `safety.redact_text`,
  then capped** at 64 Ki characters (`truncated`); when the raw capture was itself cut, the last 8 KiB of the redacted text are dropped so
  a secret split by the cut cannot surface as a prefix.

## D6. Per-worktree lock and private scratch (design 3.6 G5, T48, T70, test 31)

- `write_worktree` calls take an exclusive `flock` on `<tmp>/kit-bsh-<uid>/locks/<sha256(worktree)>.lock` (outside the worktree;
  default wait 30 s, then `lock_timeout`) around the re-run AND the exec, so another bsh write cannot rename directories in between.
  Typed writes and human actions are not serialised by it (T72, stated).
- The runner state dir `<tmp>/kit-bsh-<uid>` must be a real directory owned by the uid with mode 0700 (`state_dir_unsafe`). Each call
  gets a `mkdtemp` scratch root inside it (0700, checked before exec: `scratch_not_private`), with `home/` and `tmp/` for `HOME`/`TMPDIR`.
  The scratch root is NOT granted (the child gets EACCES there; for read_only/write_worktree nothing in it is granted at all); its mode
  and owner are re-read after the run (`scratch.mode_after`, `scratch.owned`) and it is removed.

## D7. Not enabled; where S2b plugs in

- `ENABLED = False`, `SECCOMP_INSTALL = None`. `run()` refuses unless BOTH `ENABLED is True` and `SECCOMP_INSTALL is not None` (flipping
  the flag alone keeps it refused; test). The S2b hook point is in `_child`, after Landlock, the capability drop and the rlimits,
  immediately before `os.execve(3, ...)`: `if SECCOMP_INSTALL is not None: SECCOMP_INSTALL()`. A failure there is a `confinement_failed`
  refusal like any other setup stage.
- `bin/kit-bsh --request FILE` reads one JSON object `{call, grants, ctx, decision}` (at most 1 MiB; the registry and limits are never
  taken from the file), calls `bsh.run()` and prints the JSON result (exit 0 ran, 3 refused, 2 usage). It never reads stdin.
  `kit-bsh --tier` prints `bsh.tier()`; CI runs it as the step `bsh-tier`, so every CI log names the tier its tests ran on.

## test_no_runner (changed deliberately)

`tests/test_no_runner.py` pinned "no runner yet" (core/bsh.py, core/bsh_runner.py, bin/kit-bsh absent). It now pins what still matters
while the runner is disabled: `bsh` is the only new executing core module and the gate path stays clean; only `core/bsh.py` imports
ctypes or names the confinement machinery in code; `bin/kit-bsh` executes nothing itself; no module in core/, adapters/, providers/,
scripts/ or bin/ except `bin/kit-bsh` imports `core.bsh` (any form, AST); `ENABLED` False, `SECCOMP_INSTALL` None, `run()` refuses;
no second runner module. The docstring says what changed and why.

## Limits (stated; the named ones are BACKLOG rows)

- **L1 Disabled until S2b; Landlock ABI 4 alone does not bound** unix sockets (pathname and abstract), metadata writes by path
  (`chmod`/`chown`/xattr/`utimensat`), SysV IPC, UDP, `listen()` autobind, io_uring, compat ABIs, `prlimit64`/`setpriority` on other
  pids (design P3/P4). That is why S2a is not enabled (AUT-73).
- **L2 Same-uid and metadata residuals** (tier L, also after S2b): positive-pid signals and `sched_*` to other processes of the uid,
  `stat`/`readlink` of outside paths (e.g. `ls -la` lists the worktree's parent entry), timestamps. `RLIMIT_NPROC` is per uid and coarse
  (the uid's task count at spawn + 64; a busy uid can make a child's fork fail, a fork bomb can still add 64 tasks); `RLIMIT_AS` is per
  process; no cgroup totals. Orphan cleanup relies on `/proc/self/task/*/children` (kernel `CONFIG_PROC_CHILDREN`); if the supervisor
  itself hangs, the caller kills only the supervisor and its descendants are reparented away (AUT-74).
- **L3 Race between the pre-exec re-run and the exec:** the lock serialises bsh writers only; a typed write or a human can still rename a
  directory in the gap; Landlock bounds the child to the worktree but cannot protect `.git` inside it (T48/T72). Read-only operands are
  not re-resolved by the runner (Landlock decides at open, test 10) (AUT-74).
- **L4 Availability, unmeasured:** the git local-config allowlist refuses every repository with any other key (submodules, `core.pager`,
  `credential.helper`, `lfs`, `alias`, ...); `ls -l` shows numeric owners (no `/etc/passwd` grant); a call that needed approval cannot run
  (D1); write_worktree cannot move a symlink (no `MAKE_SYM`) (AUT-75).
- **L5 Architecture/kernel:** x86_64 Linux only; syscall numbers are hard-coded; verified on one kernel (6.8.0-155) plus the CI runners'.
- **L6 The ownership check of the executable** trusts root-owned `/usr/bin`/`/bin`; a root-owned but replaced binary is out of scope.
  For a hard-linked multi-call binary the exec is by name from a checked dir fd (D2), so root could swap it in a sub-millisecond gap.
- **L7 Landlock rights newer than this code:** the ruleset handles the 16 FS rights known here (through ABI 5) and TCP bind/connect. On a
  kernel with a higher ABI (CI reported ABI 8) any FS or scope right added after ABI 5 is NOT handled, so not restricted, and ABI 6
  scoping (abstract unix sockets, signals) is not requested; which rights ABI 6-8 add was not checked here (no headers for them).
- **L8 A host whose allowed program is a symlink to a differently named program is refused (`exe_untrusted`), fail-closed:** the
  CI image links `/usr/bin/mv` to `/usr/bin/gnumv` (the `bsh-tier` step lists it), so `mv` cannot run there, while the multi-call
  `ls`/`mkdir`/`wc` (basename equal to the rule name) do. No alias table was added (it would widen what argv[0] may resolve to);
  the write_worktree test asserts the typed refusal on such a host and nothing moved. Availability is AUT-75.

## NOT verified

- Anything about S2b (no seccomp filter exists); the design's P3/P4 gaps are open on this runner, which is why it is disabled.
- Landlock behaviour on other kernels/architectures, except what the CI log's `BSH-TIER`/`bsh-tier` line reports for the CI runners.
- That the git allowlist and hardening flags cover every way git 2.43 (or another version) can run a program from a read verb; only the
  listed flags and the closed-world key list were checked, by tests on git 2.43.0.
- Behaviour with real models or a real executor (nothing is wired, S6).
- The rlimit values, the 30 s / 2 s / 64 KiB / 192 KiB numbers are design defaults, not measured needs.
- That `RLIMIT_NPROC` headroom 64 is enough for every allowed binary on every host.
- An independent (other-vendor) review: none was requested in this stage.

## Results

Base: `<private-sha>` (0.25.20). Host: an x86_64 Linux development machine with Landlock ABI 4 (the supported minimum).

- **Failing-before:** `tests/test_bsh_runner.py` as first written (60 methods) on an `<private-sha>` tree: `Ran 60 tests ... FAILED
  (failures=60)`, every one `core/bsh.py does not exist (S2a not implemented)` (no skip). The 6 methods added while killing mutants
  (symlink-to-other-program, exe rule names, stdin pipe, repo top above the workdir, park at pre-exec, bad limits) and the CLI/real-repo
  tests fail the same way on `<private-sha>` (the module is absent).
- **CI tier (first PR run <private-ci-run> on <private-sha>, all four Pythons):** `{"arch": "x86_64", "enabled": false, "kernel":
  "7.0.0-1020-azure" (3.13: "7.0.0-1024-azure"), "landlock_abi": 8, "reason": null, "seccomp": "absent (S2b)", "tier": "L"}`; that
  run FAILED on the multi-call coreutils (D2), fixed in the next commit (<private-sha>); run <private-ci-run> on <private-sha> FAILED one test
  (`mv` refused `exe_untrusted` on the CI image); run <private-ci-run> on <private-sha> printed the per-executable map
  (`"mv": {"nlink": 1, "real": "/usr/bin/gnumv", "refused": "exe_untrusted"}`, `ls`/`mkdir`/`wc` ->
  `/usr/lib/cargo/bin/coreutils/<name>` nlink 116, `git`/`diff` nlink 1, none refused) and failed the same test; L8. Run
  <private-ci-run> on <private-sha>: success on 3.10-3.13 (tier L, Landlock ABI 8, kernel 7.0.0-azure).
- **Tier that ran here:** `BSH-TIER {"arch": "x86_64", "enabled": false, "kernel": "<host kernel>", "landlock_abi": 4, "reason":
  null, "seccomp": "absent (S2b)", "tier": "L"}`; no Landlock test skipped. The CI tier per Python version is in the PR/CHANGELOG
  report of this change (the `bsh-tier` step of each CI job).
- **Symlink-swap race (test 10, AUT-05 runner exec path):** N=2,000 full runner executions of `wc -c lnk` while another process swaps
  `lnk` between an inside file and the outside canary: `{"denied": 978, "inside": 1022, "leak": 0}`.
- **Suites (local):** `make test` `Ran 1569 tests ... OK` + CLI selftests, `ALL KIT TESTS OK`; `make adversarial` `Ran 1213 tests ...
  OK`; `make lint` 0 findings; `make hygiene` 0 hits; `make dist` OK (sdist + wheel 0.25.21, wheel installed in a clean venv,
  install-check incl. `kit-bsh --help`, 27 installed checks PASS).
- **Regression (default gate behaviour unchanged):** `scripts/b0i_regression.py --compare <<private-sha> export> <<private-sha> export>` with
  the OLD script and with the NEW script (identical file): 111 cases, `unintended widenings: 0`, `expected tightenings missing: 0`,
  `RELAXED (reviewed delta) moved: 0`; and `--kit` on both exports gives byte-identical JSON lines (sha256 `65950816d6518fe7...` both).
- **Mutation (`tests/b13_mutation.py`, all 112, on <private-sha>, 48 min):** `112 mutant(s), 110 KILLED, documented equivalent:
  s03_control_reason_dropped r12_cwd_containment_off, not killed: none`. S2a: m07-m21, m41, m44, m60a, m60b (19 design rows) and
  r01-r33 (33 own; r32/r33 cover the multi-call exec path of D2) = 52; 51 killed,
  `r12` equivalent (the re-run gate already adds `write_outside_workdir` for a cwd whose realpath leaves the workdir, never
  `within_policy`). The first run had `r17_precheck_accepts_park` SURVIVED (the fixtures were denied `outside_grant` before any park);
  `test_park_at_pre_exec_refused_even_when_the_capability_is_granted` was added and kills it. M1-M6 = m01-m06 KILLED (unchanged S1).
  Runner mutants run against `tests.test_bsh_runner` + `tests.test_no_runner` with the race at N=200.
- **Grep of the non-test diff** for `landlock|seccomp|prctl|subprocess|os.exec|fexecve`: `core/bsh.py` (the runner itself: the
  Landlock ctypes syscalls and constants, `prctl` for NO_NEW_PRIVS / CHILD_SUBREAPER / CAP_AMBIENT, `os.execve(3, ...)` = fexecve, the
  `SECCOMP_INSTALL` hook and guard, docstrings; no `subprocess`); `bin/kit-bsh` (2 docstring lines: "Landlock ABI", "seccomp filter");
  `CHANGELOG.md`, `docs/BACKLOG.md`, this document (prose). No other non-test file.
