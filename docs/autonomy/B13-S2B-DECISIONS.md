# B13 S2b decisions: the seccomp filter of the tier-L runner (0.25.22). The runner STAYS DISABLED

**Status: beta.** The design (a private proposal, `B13-BOUNDED-EXECUTOR.md` v4, section 5.5 and stage S2b of its section 8.2) and this
implementation are both by an Opus-family model. **One code review by another vendor's model (GPT family) covered the S2b diff up to
7a1e184 only** (no HIGH, no MEDIUM, three LOW findings); the fixes for those findings (E9) are NOT covered by that review, and S2a has
had no cross-vendor review. Nothing here claims a "sandbox", that anything is "secure", "stable" or "converged", or that running
code under the runner is safe. **The runner is still disabled for agents**: `bsh.ENABLED` stays `False`, `bsh.run()` refuses every call
(`reason: disabled`) even though the filter is now wired at `SECCOMP_INSTALL`; no MCP tool, loop or executor imports the runner;
`build_test` is always refused. Filter behaviour is verified only on the reference host's kernel (the 6.8 series named in the S2a
decisions, x86_64); the CI runners' kernels report only what the CI log prints.

This note was written BEFORE the code; "Results" is filled in after the runs.

Scope (exactly S2b): `core/data/seccomp_x86_64.json` (the pinned syscall table), `scripts/gen_seccomp_table.py` (its generator),
`core/bsh_seccomp.py` (classification + BPF builder, pure Python, no execution), the install in `core/bsh.py` (`install_seccomp`, wired
as `SECCOMP_INSTALL`), `tests/test_bsh_seccomp.py` (design 6.1 tests 18, 21-25, 28, the probe items, builder tests), the S2b mutants
in `tests/b13_mutation.py`, deliberate updates of `tests/test_bsh_runner.py` and `tests/test_no_runner.py`. Not in scope and not
present: enabling the runner, any wiring (S6), `build_test` (S3/S4), bwrap (S5), the start-up probe as a runner feature (5.3 is run by the
tests and a probe command here, not by the runner at start).

## E1. The pinned table and `seccomp_rev`

- `scripts/gen_seccomp_table.py HEADER [--out FILE | --check FILE]` reads the `#define __NR_<name> <number>` lines of an x86_64
  `asm/unistd_64.h` and writes `core/data/seccomp_x86_64.json`: `{"arch": "x86_64", "source": ..., "max": N, "syscalls": [[nr, name],
  ...]}`, one entry per line, sorted by number, byte-deterministic. It refuses a header with a duplicate name or number, a negative
  number, or anything but plain decimal values. The checked-in file was generated from the Linux UAPI headers of the 6.8 series (max 461)
  and is reviewed as code: a change to it is a policy change.
- `seccomp_rev` = sha256 of the table file's bytes (design 5.5). The compiled program has its own `program_sha256`; both are in
  `bsh.tier()` and in each result's `backend` (`filter_rev`, `filter_program`). A class-table change changes `program_sha256` but not
  `seccomp_rev`; the design names only the table hash, the second hash makes a policy change visible too.

## E2. Classification: every number exactly once (design 5.5 table)

- `core/bsh_seccomp.py` holds `CLASSES`: one row per design class id (A1, A2 are not table rows; N1 ... K4, X1) with its action and the
  syscall NAMES it covers, plus the argument rules of N2, F2, P1, S1, S2, S4, S5. `X1` is an explicit list of names too (design: "each
  listed by name in the generated table, reviewed"); there is no implicit allow.
- `classify(table)` -> `{nr: class}` for 0..max: an assigned number gets the one class naming it; an unassigned number in the range is
  `X2`. A name in two classes, a table name in no class, or a class name absent from the table raises (fail closed at import and at
  install, and a unit test enumerates every number: test 24 `test_seccomp_table_complete`).
- Name expansion of the design's shorthands (x86_64 names): `read*` = read, readv, pread64, preadv, preadv2; `write*` likewise; `stat`
  family = stat, fstat, lstat, newfstatat, statfs, fstatfs, ustat; `mkdir*`, `rename*`, `link*`, `unlink*`, `symlink*`, `mknod*`,
  `dup*`, `pipe*` = every x86_64 variant; `fsync` family = fsync, fdatasync, sync, syncfs, sync_file_range; `getxattr`/`listxattr`
  families = the `l`/`f` variants. Allow rows hold a few names the design did not name explicitly but that are of the same kind
  (`getdents`, `readahead`, `fadvise64`, `vmsplice`, `close_range` in F1; `rmdir` in F1 with `unlink*`); everything else assigned and
  not named by a deny/arg row is X1, listed by name. `tkill` is S3 (allow), as the design's S3 row says. One row id can hold two
  entries when its members have different actions: P1 = `clone` (argument rule) + `fork`, `vfork` (allow).
- Count on the pinned table (0..461): 373 assigned + 89 unassigned (X2); X1 155 names, F1 56, K2 25, M4 21, K3 13, I1 12, N3b 11,
  M1 10, the rest smaller; 11 syscalls have an argument rule (`fcntl` added by the review fix, E9).

## E3. BPF layout (one filter, one code path)

Classic BPF over `struct seccomp_data` (nr at offset 0, arch at 4, args[i] at 16 + 8 i; little-endian, so the LOW 32-bit word of
args[i] is at 16 + 8 i):

```
0  ld  [4]                         arch
1  jeq AUDIT_ARCH_X86_64, +1, +0
2  ret KILL_PROCESS                A1 (i386 via int 0x80/sysenter, anything else)
3  ld  [0]                         nr
4  jset 0x40000000, +0, +1
5  ret KILL_PROCESS                A2 (x32 bit)
6  ...  ranges in ascending order: for each run [lo, hi] of numbers with the same simple action
        jgt hi, +len(block), +0 ; block      (block = one `ret`, or an argument block that ends in `ret` on every path)
N  ret ERRNO(ENOSYS)               X2: every number above the table max
```

- Runs: consecutive numbers with the same SIMPLE action (allow, EPERM, ENOSYS; X2 gaps are ENOSYS runs) are merged; a syscall with an
  argument rule is a run of one with its own block. Because the comparisons go up in order, reaching a run's test implies nr >= lo; a
  `jgt hi` that fails means lo <= nr <= hi. Every jump is forward over one block only, so every offset is small (< 256; asserted by the
  builder and a test), no `ja` is needed, and there is no shared return table to get wrong.
- Argument blocks load ONLY the low word (`ld [16 + 8 i]`), never the high word (design "Argument normalisation"); signed tests are
  `jge 0x80000000` on the low word; flag masks use `and` before the equality (N2). The A register then holds the argument, so every
  argument block ends in a `ret` on every path (asserted by the builder: a block may not fall through).
  - N2 `socketpair`: `ld arg0; jeq AF_UNIX else EPERM; ld arg1; and ~(SOCK_NONBLOCK|SOCK_CLOEXEC); jeq SOCK_STREAM -> ALLOW; jeq
    SOCK_SEQPACKET -> ALLOW; ret EPERM`.
  - F2 `ioctl`: `ld arg1; jeq TIOCSTI / TIOCLINUX / FIOSETOWN / SIOCSPGRP -> EPERM; ret ALLOW` (the last two: review fix, E9).
  - F1 `fcntl` (review fix, E9): `ld arg1; jeq F_SETOWN_EX -> EPERM; jeq F_SETOWN else ALLOW; ld arg2; jge 0x80000000 -> EPERM; ret
    ALLOW`.
  - P1 `clone`: `ld arg0; jset NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET -> EPERM; ret ALLOW`.
  - S1 `kill`, `rt_sigqueueinfo`: `ld arg0; jge 0x80000000 -> EPERM; ret ALLOW`.
  - S2 `tgkill`, `rt_tgsigqueueinfo`: `ld arg0; jeq 0 -> EPERM; jge 0x80000000 -> EPERM; ret ALLOW`.
  - S4 `prlimit64`: `ld arg0; jeq 0 -> ALLOW; ret EPERM`.
  - S5 `setpriority` (which == PRIO_PROCESS = 0), `ioprio_set` (which == IOPRIO_WHO_PROCESS = 1): `ld arg0; jeq W else EPERM; ld arg1;
    jeq 0 -> ALLOW; ret EPERM`.
- Actions: `SECCOMP_RET_ALLOW`, `SECCOMP_RET_ERRNO | EPERM`, `SECCOMP_RET_ERRNO | ENOSYS` (clone3 and X2), `SECCOMP_RET_KILL_PROCESS`
  (A1, A2 only). No TRACE, USER_NOTIF or LOG.
- Size: 272 instructions on the pinned table (limit 4096); the worst path is linear in the number of runs (the highest numbers pass
  about 90 range compares). The kernel's constant-action cache (5.11+) evaluates the filter per number once for syscalls whose result does not depend on
  arguments, so the linear chain costs nothing for them after the first call.

## E4. Install order and failure handling

- Child order (unchanged from S2a, design 5.5 differs, see E6): `setsid`; signal dispositions; `fchdir`; fds (0 = /dev/null, 1/2 the
  pipes, 3 the exe fd, 4 the error pipe, everything >= 5 closed); Landlock ruleset + `PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self`;
  capabilities dropped; rlimits hard = soft; **seccomp** (`SECCOMP_INSTALL()` = `bsh.install_seccomp`); then fexecve / execveat.
- `install_seccomp()`: refuses (raises, so `confinement_failed`) when not x86_64 Linux; requires `no_new_privs` to be set already
  (`prctl(PR_GET_NO_NEW_PRIVS)` == 1, else raises: the S2a order sets it in the Landlock step; without it an unprivileged
  `seccomp()` fails anyway); calls `seccomp(SECCOMP_SET_MODE_FILTER, 0, &prog)` through `syscall(317, ...)` and raises on any
  non-zero return; no flags (no TSYNC: the child is single-threaded after fork; no SPEC_ALLOW). The program bytes are compiled once in
  the parent at import (`bsh_seccomp.program()`), so the child only packs a pointer.
- Any failure -> the `_Stage("seccomp", errno)` path of S2a: `seccomp:<errno>` on the error pipe, `_exit(127)` BEFORE exec, result
  `refused` / `confinement_failed` / stage `seccomp`; never retried unconfined. What runs after the install (`newfstatat` for the
  multi-call re-check, `execveat`/`execve`, `write` to the error pipe, `exit_group`) is allowed by the filter.
- A child killed by A1/A2 shows up as `status: ran`, `signal: 31` (SIGSYS); the result gets `killed_by_policy: true` (design 5.5
  "Actions"; a new result key, default `false`).

## E5. `SECCOMP_INSTALL` wiring and the guard

- `SECCOMP_INSTALL = install_seccomp` at module level, so every `execute()` child is filtered (the S2a tests now run under the filter).
- `ENABLED` stays `False`; `run()` is unchanged (`ENABLED is True and SECCOMP_INSTALL is not None`) and so still refuses every call.
  Tests: the public entry is refused WITH the real filter wired (`test_public_entry_refused_with_filter_installed`); flipping only
  `ENABLED` with `SECCOMP_INSTALL = None` is still refused (S2a test kept, now resets the hook explicitly).
- The S2a Landlock tests that the filter now pre-empts (TCP connect: `socket()` is EPERM before Landlock sees `connect`) run with the
  hook set to `None` for that test only, so M15 (net not handled) stays killed by Landlock evidence; a second assertion shows the same
  call is EPERM with the filter.

## E6. Deviations from design 5.5 (and why)

1. **Child order:** 5.5 says setsid, rlimits, close fds, nnp, Landlock, seccomp, exec. The S2a order (fds, Landlock+nnp, caps, rlimits,
   seccomp, exec) is kept as the brief says ("as S2a, then Landlock, then seccomp"): rlimits after Landlock changes nothing the child
   can observe before exec; seccomp is still last before exec.
2. **Exit code:** 5.5 says `_exit(126)`; S2a uses `_exit(127)` plus the typed `<stage>:<errno>` error pipe, which is what the runner
   reports. Kept (one failure path).
3. **Two hashes:** `seccomp_rev` (table, as specified) and `program_sha256` (E1).
4. **`killed_by_policy`** added to the result (5.5 names the report, S2a had no key for it).
5. **Name expansion** of the design's shorthands and the placement of unnamed allow syscalls (E2) is a reading, not text from 5.5.
6. **Test 22 (io_uring):** the filter decides `io_uring_*` on the number alone, so the tests check `io_uring_setup` -> EPERM with a
   localhost UDP listener that receives nothing, and `io_uring_enter`/`io_uring_register` -> EPERM on an fd the child holds (fd 0)
   instead of a ring handed in by a test hook: the runner closes every inherited fd >= 3, so passing a real ring would need a
   test-only hole in the fd hygiene. The ctypes `IORING_OP_SOCKET`/`SENDMSG` path of P4 is NOT re-run (setup is denied first). Stated.
7. **Probe 13 v3 parts** (deps-root ownership invariant) belong to S4 and are not run; the `fchmod` of a root-owned toolchain file is
   run and is EPERM by DAC, not by the filter (M2 allows `fchmod`).
8. **Probe 6** uses self-targeted or non-mutating forms (`ptrace(PTRACE_PEEKDATA, <supervisor pid>)` on an untraced process,
   `process_vm_readv`/`pidfd_getfd`/`kcmp` on the child itself), never `PTRACE_ATTACH` to the runner: a mutant that allowed `ptrace`
   would otherwise stop the test's own supervisor. Each form returns a different errno without the filter (control run, E7).
9. **Probe 17 / M48:** on this kernel a number above the table max is also ENOSYS WITHOUT the filter, so the live check cannot
   distinguish M48; it is killed by the offline interpreter test (E7). Same for X2 gaps.
10. **Test 18 F2 (`TIOCSTI`)** is issued on fd 0 (`/dev/null`) instead of a pty pair: Landlock grants no `/dev/ptmx`, and the filter
    decides on the command number alone (without the filter the same call is `ENOTTY`, so the control run still tells them apart).
11. **AF_PACKET** `socket()` is EPERM without the filter too (no `CAP_NET_RAW`); it is listed as kernel-equal, the other families are
    not.

## E7. How the tests tell the filter from the kernel

- **Offline interpreter (no kernel):** a small independent cBPF interpreter in the test executes the compiled program for every number
  0..max (+ above max, + the x32 bit, + other arches) and for argument vectors around every argument rule (low/high words, boundaries,
  masks), against an oracle written out separately in the test from the 5.5 table (not derived from `CLASSES`).
- **Live, in children:** each probe case runs once WITH the filter and once with `SECCOMP_INSTALL = None` (control). A case counts only
  if the control result differs from the filtered expectation (or is marked as a kernel-equal case with the reason, e.g. probe 17); so
  an EPERM that the kernel would return anyway (unprivileged `mount`, Yama) is never taken as evidence of the filter.
- Children only; the filter is never installed in the test process. Scratch under the temp dir, removed; the only sockets are the
  test's own 127.0.0.1 / pathname / abstract sockets; signals use signal 0 or target the test's own sentinel; non-creating forms for
  SysV IPC / mqueue / keyrings so a mutant cannot leave a segment behind.

## E9. Review fixes (after the cross-vendor review of 7a1e184; these fixes are NOT reviewed by it)

1. **Group-directed signals through async I/O ownership (deliberate TIGHTENING of the design's F1 and F2 rows).** 5.5 allows `fcntl`
   (F1) and every `ioctl` except `TIOCSTI`/`TIOCLINUX` (F2). An owner set with `fcntl(fd, F_SETOWN, -pgid)` makes SIGIO/SIGURG go to a
   whole process group, which S1 forbids for `kill`. Now, consistent with S1:
   - `fcntl` `F_SETOWN` with a negative owner (signed low word of arg2; the kernel uses `(int)arg`) -> EPERM;
   - `fcntl` `F_SETOWN_EX` -> EPERM whatever it points to (a pointer argument is decided whole);
   - `ioctl` `FIOSETOWN` and `SIOCSPGRP` -> EPERM (both take a pointer to the owner and work on the allowed AF_UNIX pair fds);
   - every other `fcntl`/`ioctl` command behaves as before (`F_GETOWN`, `F_SETFL` incl. `O_ASYNC`, `FIOGETOWN`, `FIOASYNC`, ...).
   Checked and NOT changed: `F_SETOWN` with a positive pid (the positive-pid residual, S3/AUT-74, unchanged: such an owner can still
   receive SIGIO); `F_SETSIG` (chooses the signal, not the target); `O_ASYNC`/`FIOASYNC` (deliver to the owner already set; without an
   owner nothing is sent); `F_NOTIFY` and `F_SETLEASE` (the kernel sets the owner to the calling process itself); `TIOCSPGRP` (needs a
   controlling terminal; the child has none after `setsid` and no tty is granted); `timer_create` with `SIGEV_THREAD_ID` (the kernel
   accepts only threads of the caller's own process); `kill(0, sig)` (allowed by S1: the child's own new process group);
   `mq_notify`/io_uring (already denied); there is no `fcntl64` on x86_64. Tests: offline interpreter grid (commands x owners incl.
   high-word garbage), and live cases with the no-filter control: `F_SETOWN -pgrp` (and with high-word garbage), `F_SETOWN_EX`,
   `FIOSETOWN`, `SIOCSPGRP` EPERM vs ok; `sigio_to_group` EPERM vs `sigio:1` (SIGIO delivered to the probe sub-fork's own one-member
   group); allowed forms unchanged. Mutants o01-o06.
2. **`scripts/gen_seccomp_table.py`** refused unusual values but skipped a `#define __NR_...` line that did not match the strict form
   (`#define __NR_write (1 + 0)`, `#  define __NR_x 1`, no value): such a line now fails the generation (exit 2). The checked-in table
   regenerates byte-identical (`--check`: matches). Mutant g01.
3. **The install test** required exactly one filter in the exec'd program; it now requires the test process's own `Seccomp_filters`
   count + 1, so a test run under an inherited filter still passes when the runner adds exactly one.

## E8. The simpler alternatives rejected

- **libseccomp / python-seccomp:** not stdlib, not installed, and would hide the program the review must read. Rejected (stdlib only).
- **A binary decision tree** over the runs (log depth): shorter worst path, but needs long jumps (`ja`) and offset bookkeeping across
  subtrees, which is where a builder bug hides; the kernel's action cache makes the linear chain cheap for constant actions. Rejected.
- **A denylist** (allow by default, deny the listed classes): smaller, but lets every syscall added after the pinned table through and
  contradicts 5.5 ("no implicit allow"). Rejected.
- **A per-profile filter** (stricter for read_only/write_worktree): 5.5 asks for one filter and one `seccomp_rev`. Later tightening.

## Limits (stated; the named ones are BACKLOG rows)

- **S1 Verified on one kernel only** (the reference host's, x86_64); the table is pinned to the 6.8 UAPI headers, so a syscall added in
  a newer kernel is ENOSYS under the filter (deny-by-default; may cost availability) (AUT-76).
- **S2 X1 is reviewed, not proven:** a misclassified allow row is a gap; the residuals of 5.5 (positive-pid signals, `sched_*` of other
  pids, timestamps, metadata reads, fd metadata writes on owned inodes, side channels, kernel bugs in allowed syscalls) stay (AUT-74,
  AUT-76).
- **S3 Availability cost unmeasured:** sockets, `chmod` by path, inotify, SysV IPC, mqueue, keyrings, io_uring and `clone3` (ENOSYS,
  glibc falls back) are denied for every allowed program (AUT-76).
- **S4 Test 22, probe 6 and the F2 case run reduced forms** (E6 items 6, 8, 10) (AUT-76).
- **S6 Positive-pid async I/O owners** (`F_SETOWN` with a pid > 0) stay allowed, like positive-pid `kill` (E9; AUT-74).
- **S5 The runner does not run the 5.3 start-up probe itself;** the probe items run as tests and as `tests/test_bsh_seccomp.py --probe`
  (AUT-76). The runner stays disabled until an independent review (AUT-73).

## NOT verified

- Filter behaviour on any kernel other than the reference host's (CI kernels: only the tier line the CI log prints).
- That X1 contains nothing that reaches outside the child in a way 5.5 meant to deny; the table was reviewed by the same model family.
- The full io_uring SQE path of P4 under the filter; a real inherited ring fd.
- Behaviour with real models or a real executor (nothing is wired; the runner stays disabled).
- An independent (other-vendor) review of S2a: none. Of S2b: one GPT-family code review of the diff up to 7a1e184 only; the E9 fixes
  are NOT covered by it.

## Results

Base: the S2a tree (0.25.21). Host: the x86_64 Linux development machine of S2a (Landlock ABI 4); no CI run (GitHub Actions is off for
this change; the CI tier line is not available).

- **Failing-before:** `tests/test_bsh_seccomp.py` copied onto an export of the base tree: `Ran 44 tests ... FAILED (failures=44)`, every
  one `core/bsh_seccomp.py does not exist (S2b not implemented)`, none skipped. The deliberately changed S2a tests on the same base:
  `test_disabled_constant_and_seccomp_hook_wired`, `test_runner_not_enabled` (ERROR: no `install_seccomp`), `test_landlock_denies_tcp_connect`
  (the filtered half: `EACCES`, not `EPERM`) and `test_tier_record` FAIL.
- **Probe (`tests/test_bsh_seccomp.py --probe`, filtered + control run):** items 3 (29 cases), 6 (5), 11 (4), 12 (2), 13 (12), 14 (12),
  15 (18), 16 (5), 17 (2), 19 (runner path: `ls`, `wc -c`, `git status --short`) all PASS. Kernel-equal cases (same result without the
  filter, named in the test): AF_PACKET `socket`, `fchmod` of a root-owned file (DAC), the three P5 address cases (EISCONN / delivered to
  the peer), the allow cases, the X2 numbers. Every other case's control result differs (e.g. `socket` ok, `chmod` ok and the canary's
  mode changed, the sentinel reniced to 19, `clone3` EINVAL, x32 ENOSYS, the canaries received data on the control run).
- **Live filter facts:** the exec'd program reads `Seccomp: 2`, `Seccomp_filters: 1`, `NoNewPrivs: 1`; a grandchild inherits the filter;
  an x32 call ends the child with SIGSYS and `killed_by_policy: true`; three kernel-rejected programs and an empty one give `refused` /
  `confinement_failed` / stage `seccomp` with nothing executed.
- **Flake found and fixed while testing:** with several suites in parallel the probe child's `fork()` hit `EAGAIN` from the S2a per-uid
  `RLIMIT_NPROC` headroom (64 over the uid's task count at spawn; AUT-74). The probe tests now pass `nproc_headroom` 4096 and retry `fork`
  on `EAGAIN`; 6 parallel runs of `test_bsh_runner` + `test_no_runner` + `test_bsh_seccomp` then passed.
- **Cross-test interference found and fixed:** in the mutation run (8 mutants at once, one process group), the S2a mutant
  `r06_no_new_session` removes the child's `setsid()`, so its control run's `setpriority(PRIO_PGRP, 0, 19)` reniced the harness's whole
  process group; sentinels spawned afterwards by other workers started at nice 19 and their "control reniced the sentinel" check failed
  (an extra failure listed for unrelated mutants, each of which also had its designed killing test). Each probe sub-fork now calls
  `setpgid(0, 0)` first (group-directed cases reach only itself, whatever the runner does), and the control renice check runs only when
  the sentinel starts below 19. Re-running `r06` together with the 7 affected mutants: each killed only by its designed test. The
  numbers below are from the full rerun after both fixes.
- **Regression (default gate behaviour unchanged):** `scripts/b0i_regression.py --compare <base export> <tip export>` with the OLD script
  and with the NEW script (identical file): 111 cases, `unintended widenings: 0`, `expected tightenings missing: 0`, `RELAXED (reviewed
  delta) moved: 0`, `expected relaxations missing: 0`; `--kit` on both exports gives byte-identical JSON lines (sha256 `65950816d6518fe7...`
  both, the same value S2a recorded).
- **Mutation (`tests/b13_mutation.py`, all 147 on the final tree, 8 jobs, about 27 min):** `147 mutant(s), 145 KILLED, documented
  equivalent: s03_control_reason_dropped r12_cwd_containment_off, not killed: none` (the two equivalents are the S1b/S2a ones, unchanged).
  S2b design rows (16): m29 (socket AF_UNIX allowed; killed by the N1 live test: `socket_unix`/`unix_connect` EPERM expected), m30/m31
  (io_uring setup/enter allowed; test 22), m32 (arch check missing; test 21 + the interpreter), m33 (x32 check missing; test 21,
  `killed_by_policy`), m34 (`chmod`/`fchmodat` allowed; test 23), m35 (`fchownat` allowed; test 23), m42a (prlimit64 loads the high word;
  S4 live incl. the high-word pid, the interpreter, the low-word load check), m42b (prlimit64 unfiltered; S4), m43 (kill pid unsigned;
  S1 live `kill(-1, 0)`), m45 (load failure ignored; test 25), m46 (SysV IPC allowed; I1), m48 (numbers above max allowed; test 24
  offline part), m49 (clone3 EPERM; P2, the threads case), m50 (socketpair domain only; test 28 + N2), m51 (type not masked; N2 with
  `SOCK_CLOEXEC`/`SOCK_NONBLOCK`): 16 KILLED. Own builder/install mutants (19): b01 jump offset -1, b02 `jge` for `jgt`, b03 runs merged
  across actions, b04 high word loaded, b05 gaps allowed, b06 `TIOCLINUX` unchecked, b07 mask without `CLONE_NEWUSER`, b08 tgid 0
  allowed, b09 `which` unchecked, b10 unclassified name allowed, b11 duplicate name accepted, b12 fall-through not detected, b13 kill
  denies only -1, b14 seqpacket refused, b15 install without arch check, b16 install without the no_new_privs check, b17
  `killed_by_policy` not reported, b18 hook not wired, b19 filter installed before Landlock: 19 KILLED. Every S2a runner mutant is now
  run against `tests.test_bsh_seccomp` too and stays killed (m15 by the Landlock TCP test with the hook off).
- **Suites (local, on the final tree):** `make test` `Ran 1624 tests ... OK` + CLI selftests, `ALL KIT TESTS OK`; `make adversarial`
  `Ran 1263 tests ... OK` (incl. the S2a symlink-swap race at N=2,000 under the filter: `{"denied": 989, "inside": 1011, "leak": 0}`);
  `make lint` 0 findings; `make hygiene` 0 hits; `make dist` OK (sdist + wheel 0.25.22, wheel installed in a clean venv, install-check,
  27 installed checks PASS); the built wheel contains `core/data/seccomp_x86_64.json` and `tests/test_wheel_data.py` loads it (and the
  same `seccomp_rev` / program sha256) from an installed wheel. The last edit after these runs is this Results text (hygiene, lint and the
  BACKLOG anchor test re-run after it).
- **Grep of the non-test diff** for `landlock|seccomp|prctl|subprocess|os.exec|fexecve`: `core/bsh.py` (the install: `prctl(PR_GET_NO_NEW_PRIVS)`,
  the `seccomp` syscall number, `install_seccomp`, `SECCOMP_INSTALL = install_seccomp`, `FILTER_REV`, docstrings/comments naming
  fexecve and the filter; no `subprocess`, no new exec call); `core/bsh_seccomp.py` (the syscall NAMES `prctl`, `arch_prctl`, `seccomp`,
  `landlock_*` as data in the class rows, `seccomp_rev()`, `TABLE_PATH`, docstrings; no execution import or call, enforced by
  `tests/test_no_runner.py`); `core/data/seccomp_x86_64.json` (the same names as table data); `scripts/gen_seccomp_table.py` (docstring
  and help text); `Makefile` (the module name `tests.test_bsh_seccomp`); `CHANGELOG.md`, `docs/BACKLOG.md`, this document (prose).
- **Review fixes (E9), local, after the runs above:** failing-before = the new/changed tests on the pre-fix tree: 10 failures
  (`test_async_owner_rules`, `test_argument_rules_low_word_only`, `test_classes_agree_with_the_oracle`, the generator test with
  `#define __NR_write (1 + 0)` exiting 0, and 6 live cases of `test_async_owner_group_signals`); item 3 cannot be made red on this host
  (no inherited filter), it is a robustness change. After the fixes: `tests/b13_mutation.py` `154 mutant(s), 152 KILLED, documented
  equivalent: s03_control_reason_dropped r12_cwd_containment_off, not killed: none` (o01-o06, g01 KILLED); probe items all PASS
  (item 15 now 28 cases); `make test` `Ran 1626 tests ... OK`, `ALL KIT TESTS OK`; `make adversarial` `Ran 1265 tests ... OK`; lint 0;
  hygiene 0; `make dist` OK; regression compare (old and new script) unintended widenings 0, `--kit` output byte-identical (sha256
  `65950816d6518fe7...`). The program is now 272 instructions; `seccomp_rev` (table) unchanged.
