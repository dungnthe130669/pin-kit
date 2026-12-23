"""B13 S2b: the seccomp filter of the tier-L runner (docs/autonomy/B13-S2B-DECISIONS.md; the maintainers' private B13 design note v4,
section 5.5, tests 6.1 18, 21-25, 28, probe items 5.3 3 (v3 form), 6, 11-17, 19).

Written before the code: on the S2a tree (0.25.21) every test here fails (core/bsh_seccomp.py, the table and `bsh.install_seccomp` do not
exist; no test is skipped for that). Three layers:
  * offline: the pinned table, its generator, the class table, and the compiled program run by an INDEPENDENT small cBPF interpreter
    against an oracle written out here from the 5.5 table (not derived from core/bsh_seccomp.CLASSES);
  * live, in children only: every probe case runs once WITH the filter and once with `SECCOMP_INSTALL = None` (control); a case is
    evidence of the filter only if the control result differs, else it is marked as kernel-equal with the reason (E7);
  * the guard: with the filter wired, the public entry `bsh.run()` is still refused (`ENABLED` stays False).

Safety on a shared host: the filter is NEVER installed in the test process (only in `bsh.execute` children or a forked child); fixtures
live in fresh temp dirs and are removed; the only sockets are the test's own (127.0.0.1 TCP/UDP, a pathname listener, pathname and
abstract datagram sockets); signals are signal 0 or aimed at the test's own sentinel process (which it kills itself); SysV IPC, mqueue
and keyring cases use non-creating forms; every child has the runner's wall clock. Landlock/seccomp tests SKIP (with the reason) only
when the kernel lacks Landlock ABI >= 4 on x86_64. Same model family (Opus) as the code: weaker evidence than a cross-vendor review.

`python3 tests/test_bsh_seccomp.py --probe` prints the probe table (item, PASS/FAIL, cases) for this host."""
import ctypes, errno, hashlib, json, os, platform, signal, socket, struct, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))

try:
    from core import bsh, bsh_seccomp as sc  # noqa: E402
except ImportError:          # red-first: absent before S2b; every test below then fails, none is skipped
    bsh = sc = None

PY = "/usr/bin/python3"
TABLE = os.path.join(KIT, "core", "data", "seccomp_x86_64.json")
GEN = os.path.join(KIT, "scripts", "gen_seccomp_table.py")
HEADER = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
ABI = bsh.landlock_abi() if bsh is not None else -1
TIER_OK = bsh is not None and bsh.arch_ok() and ABI >= 4
SKIP_REASON = "kernel lacks Landlock ABI >= 4 on x86_64 Linux (reported ABI %s, machine %s)" % (ABI, platform.machine())


def needs_tier(f):
    if bsh is not None and not TIER_OK:
        return unittest.skip(SKIP_REASON)(f)
    return f


def _need(self):
    self.assertIsNotNone(sc, "core/bsh_seccomp.py does not exist (S2b not implemented)")
    self.assertTrue(hasattr(bsh, "install_seccomp"), "bsh.install_seccomp does not exist (S2b not implemented)")


# ================================================================ the oracle: design 5.5 written out again, independently of CLASSES
ALLOW, EPERM, ENOSYS, KILL = "allow", "eperm", "enosys", "kill"
ORACLE_DENY = set("""
socket connect bind listen accept accept4
io_uring_setup io_uring_enter io_uring_register
chmod fchmodat fchmodat2 chown lchown fchownat setxattr lsetxattr removexattr lremovexattr
inotify_init inotify_init1 inotify_add_watch inotify_rm_watch fanotify_init fanotify_mark
unshare setns
ptrace process_vm_readv process_vm_writev pidfd_getfd kcmp
migrate_pages move_pages process_madvise process_mrelease
shmget shmat shmdt shmctl msgget msgsnd msgrcv msgctl semget semop semtimedop semctl
mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify mq_getsetattr
keyctl add_key request_key
bpf perf_event_open userfaultfd kexec_load kexec_file_load init_module finit_module delete_module reboot syslog iopl ioperm uselib
vhangup acct swapon swapoff quotactl quotactl_fd settimeofday clock_settime clock_adjtime adjtimex sethostname setdomainname
mount umount2 pivot_root chroot fsopen fsconfig fsmount fspick move_mount open_tree mount_setattr name_to_handle_at open_by_handle_at
""".split())
ORACLE_NOSYS = {"clone3"}
ORACLE_ARG = {"socketpair", "ioctl", "fcntl", "clone", "kill", "rt_sigqueueinfo", "tgkill", "rt_tgsigqueueinfo", "prlimit64", "setpriority",
              "ioprio_set"}
CLONE_NEW = {"NEWNS": 0x00020000, "NEWCGROUP": 0x02000000, "NEWUTS": 0x04000000, "NEWIPC": 0x08000000, "NEWUSER": 0x10000000,
             "NEWPID": 0x20000000, "NEWNET": 0x40000000}
M32 = 0xFFFFFFFF


def oracle(name, args):
    """Expected action for syscall `name` (None: an unassigned number) with 64-bit args, from the 5.5 table text."""
    if name is None:
        return ENOSYS
    lo = [a & M32 for a in args]
    s32 = [x - (1 << 32) if x & 0x80000000 else x for x in lo]
    if name == "socketpair":
        return ALLOW if lo[0] == 1 and (lo[1] & ~(0o4000 | 0o2000000) & M32) in (1, 5) else EPERM
    if name == "ioctl":             # F2 + review fix: TIOCSTI, TIOCLINUX; FIOSETOWN, SIOCSPGRP (pointer: decided whole)
        return EPERM if lo[1] in (0x5412, 0x541C, 0x8901, 0x8902) else ALLOW
    if name == "fcntl":             # review fix (consistent with S1): F_SETOWN to a negative pid (a group); F_SETOWN_EX whole
        return EPERM if lo[1] == 15 or (lo[1] == 8 and s32[2] < 0) else ALLOW
    if name == "clone":
        return EPERM if lo[0] & sum(CLONE_NEW.values()) else ALLOW
    if name in ("kill", "rt_sigqueueinfo"):
        return EPERM if s32[0] < 0 else ALLOW
    if name in ("tgkill", "rt_tgsigqueueinfo"):
        return EPERM if s32[0] <= 0 else ALLOW
    if name == "prlimit64":
        return ALLOW if lo[0] == 0 else EPERM
    if name == "setpriority":
        return ALLOW if lo[0] == 0 and lo[1] == 0 else EPERM
    if name == "ioprio_set":
        return ALLOW if lo[0] == 1 and lo[1] == 0 else EPERM
    if name in ORACLE_DENY:
        return EPERM
    if name in ORACLE_NOSYS:
        return ENOSYS
    return ALLOW


# ================================================================ an independent classic-BPF interpreter (the subset seccomp allows here)
RET_NAME = {0x7FFF0000: ALLOW, 0x00050001: EPERM, 0x00050026: ENOSYS, 0x80000000: KILL}
AUDIT_X86_64, AUDIT_I386, AUDIT_AARCH64 = 0xC000003E, 0x40000003, 0xC00000B7


def interp(prog, nr, args=(0,) * 6, arch=AUDIT_X86_64):
    """Run the program on one seccomp_data -> action name. Raises on an out-of-range jump, an unknown opcode or a fall-through."""
    data = struct.pack("<IIQ6Q", nr & M32, arch, 0, *[a & ((1 << 64) - 1) for a in (list(args) + [0] * 6)[:6]])
    a, pc, steps = 0, 0, 0
    while True:
        if not 0 <= pc < len(prog):
            raise AssertionError("pc %d out of range" % pc)
        steps += 1
        code, jt, jf, k = prog[pc]
        if code == 0x20:                                   # ld w abs
            if k % 4 or k + 4 > len(data):
                raise AssertionError("bad load offset %d" % k)
            a = struct.unpack_from("<I", data, k)[0]
            pc += 1
        elif code == 0x54:                                 # alu and k
            a &= k
            pc += 1
        elif code in (0x15, 0x25, 0x35, 0x45):             # jeq jgt jge jset (k)
            ok = {0x15: a == k, 0x25: a > k, 0x35: a >= k, 0x45: bool(a & k)}[code]
            pc += 1 + (jt if ok else jf)
        elif code == 0x06:                                 # ret k
            return RET_NAME.get(k, "ret:%#x" % k)
        else:
            raise AssertionError("unexpected opcode %#x at %d" % (code, pc))


# ================================================================ offline: the pinned table and its generator
class Table(unittest.TestCase):
    def setUp(self):
        _need(self)

    def test_seccomp_rev_is_the_table_sha256(self):
        with open(TABLE, "rb") as f:
            want = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(sc.seccomp_rev(), want)
        self.assertEqual(bsh.FILTER_REV, want)
        self.assertEqual(bsh.tier()["seccomp_rev"], want)

    def test_table_shape(self):
        t = sc.table()
        self.assertEqual(t["max"], 461)                      # Linux UAPI 6.8 series
        self.assertEqual(len(t["by_nr"]), 373)
        for nr, name in ((0, "read"), (41, "socket"), (53, "socketpair"), (317, "seccomp"), (425, "io_uring_setup"), (435, "clone3"),
                         (452, "fchmodat2"), (461, "lsm_list_modules")):
            self.assertEqual(t["by_nr"][nr], name)
        self.assertEqual(sorted(t["by_nr"]), sorted(set(t["by_nr"])))
        self.assertNotIn(335, t["by_nr"])                    # 335-423 is the unassigned gap

    def test_seccomp_table_complete(self):
        """Test 24: every number 0..max classified exactly once; every assigned name in exactly one row; every gap X2 (ENOSYS)."""
        t, cls = sc.table(), sc.classify()
        self.assertEqual(sorted(cls), list(range(t["max"] + 1)))
        seen = {}
        for cid, _action, names in sc.CLASSES:
            for n in names:
                self.assertNotIn(n, seen, "%s in %s and %s" % (n, seen.get(n), cid))
                seen[n] = cid
        self.assertEqual(set(seen), set(t["by_name"]))
        for nr in range(t["max"] + 1):
            if nr in t["by_nr"]:
                self.assertEqual(cls[nr][0], seen[t["by_nr"][nr]], nr)
            else:
                self.assertEqual(cls[nr][:2], ("X2", sc.NOSYS), nr)

    def test_classes_agree_with_the_oracle(self):
        """The class table restates 5.5: every deny/nosys/arg name of the oracle is in the matching kind of row, and nothing else is."""
        kind = {}
        for _cid, action, names in sc.CLASSES:
            for n in names:
                kind[n] = action
        self.assertEqual({n for n, a in kind.items() if a == sc.DENY}, ORACLE_DENY)
        self.assertEqual({n for n, a in kind.items() if a == sc.NOSYS}, ORACLE_NOSYS)
        self.assertEqual({n for n, a in kind.items() if a.startswith("arg:")}, ORACLE_ARG)

    def test_unclassified_or_duplicate_or_unknown_name_refused(self):
        t = sc.table()
        extra = {"max": t["max"] + 1, "by_nr": {**t["by_nr"], t["max"] + 1: "new_syscall"},
                 "by_name": dict(t["by_name"], new_syscall=t["max"] + 1)}
        with self.assertRaisesRegex(sc.PolicyError, "unclassified"):
            sc.classify(extra)
        with self.assertRaisesRegex(sc.PolicyError, "two class rows"):
            sc.classify(t, sc.CLASSES + (("Z", sc.ALLOW, ("read",)),))
        with self.assertRaisesRegex(sc.PolicyError, "not in the pinned table"):
            sc.classify(t, sc.CLASSES + (("Z", sc.ALLOW, ("no_such_call",)),))
        with self.assertRaises(sc.PolicyError):
            sc.classify(t, sc.CLASSES + (("Z", "maybe", ("read",)),))

    def test_malformed_table_refused(self):
        d = tempfile.mkdtemp(prefix="s2b-table-")
        self.addCleanup(lambda: [os.remove(os.path.join(d, x)) for x in os.listdir(d)] and os.rmdir(d) or os.path.isdir(d) and os.rmdir(d))
        for body in ('{"arch": "i386", "max": 1, "syscalls": [[0, "a"], [1, "b"]]}', '{"arch": "x86_64", "max": 1, "syscalls": [[0, "a"], [0, "b"]]}',
                     '{"arch": "x86_64", "max": 5, "syscalls": [[0, "a"]]}', '{"arch": "x86_64", "max": 1, "syscalls": [[0, "a"], [1, "a"]]}',
                     '{"arch": "x86_64", "max": 1, "syscalls": [[0, "a"], [2, "b"]]}'):
            p = os.path.join(d, "t.json")
            with open(p, "w") as f:
                f.write(body)
            with self.subTest(body=body), self.assertRaises(sc.PolicyError):
                sc.table(p)

    def test_generator_deterministic_on_a_fixture_header(self):
        d = tempfile.mkdtemp(prefix="s2b-gen-")
        try:
            h = os.path.join(d, "unistd_64.h")
            with open(h, "w") as f:
                f.write("#ifndef X\n#define __NR_read 0\n#define __NR_write 1\n/* c */\n#define __NR_late 5\n#define __X32_SYSCALL_BIT 0x40000000\n#endif\n")
            out = os.path.join(d, "t.json")
            r = subprocess.run([sys.executable, GEN, h, "--source", "fixture", "--out", out], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out) as f:
                text = f.read()
            self.assertEqual(text, '{"arch": "x86_64", "source": "fixture", "max": 5, "syscalls": [\n  [0, "read"],\n  [1, "write"],\n  [5, "late"]\n]}\n')
            t = sc.table(out)
            self.assertEqual((t["max"], t["by_nr"]), (5, {0: "read", 1: "write", 5: "late"}))
            r = subprocess.run([sys.executable, GEN, h, "--source", "fixture", "--check", out], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            for bad in ("#define __NR_a 0\n#define __NR_a 1\n", "#define __NR_a 0\n#define __NR_b 0\n", "#define __NR_a (1+2)\n", "nothing\n",
                        "#define __NR_read 0\n#define __NR_write (1 + 0)\n", "#define __NR_read 0\n#  define __NR_write 1\n",
                        "#define __NR_read 0\n#define __NR_write\n", "#define __NR_read 0\n#define __NR_Write 1\n"):
                with open(h, "w") as f:
                    f.write(bad)
                r = subprocess.run([sys.executable, GEN, h, "--out", out], capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 2, bad)
        finally:
            for x in os.listdir(d):
                os.remove(os.path.join(d, x))
            os.rmdir(d)

    @unittest.skipUnless(os.path.isfile(HEADER), "no x86_64 UAPI header on this host")
    def test_pinned_table_matches_the_local_header_when_same_series(self):
        """When the local UAPI header has the same max as the pinned table it must generate the same file (a newer header is reported,
        not failed: the table is pinned on purpose)."""
        with open(HEADER) as f:
            nums = [int(line.split()[2]) for line in f if line.startswith("#define __NR_")]
        if max(nums) != sc.table()["max"]:
            self.skipTest("local header max %d != pinned %d (another kernel series)" % (max(nums), sc.table()["max"]))
        r = subprocess.run([sys.executable, GEN, HEADER, "--check", TABLE], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


# ================================================================ offline: the compiled program (builder tests)
def _arg_values(extra=()):
    base = [0, 1, 2, 5, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE, 0x5412, 0x541C, 0x800, 0x80000, 1 | 0x800, 1 | 0x80000,
            5 | 0x800 | 0x80000, 2 | 0x80000, 1 | 0x100, 3, 8, 9, 15, 16, 0x8901, 0x8902, 0x8903, 0x8904] + list(CLONE_NEW.values()) + list(extra)
    out = []
    for v in base:
        out += [v, v | (1 << 32), v | 0xFFFFFFFF00000000]
    return out


class Builder(unittest.TestCase):
    def setUp(self):
        _need(self)
        self.prog = sc.build()
        self.t = sc.table()

    def test_prologue_arch_then_x32(self):
        p = self.prog
        self.assertEqual(p[0], (0x20, 0, 0, 4))
        self.assertEqual(p[1], (0x15, 1, 0, AUDIT_X86_64))
        self.assertEqual(p[2], (0x06, 0, 0, 0x80000000))
        self.assertEqual(p[3], (0x20, 0, 0, 0))
        self.assertEqual(p[4], (0x45, 0, 1, 0x40000000))
        self.assertEqual(p[5], (0x06, 0, 0, 0x80000000))

    def test_default_action_is_enosys_not_allow(self):
        self.assertEqual(self.prog[-1], (0x06, 0, 0, 0x00050026))
        for nr in (self.t["max"] + 1, self.t["max"] + 2, 1000, 0x3FFFFFFF):
            self.assertEqual(interp(self.prog, nr), ENOSYS, nr)

    def test_every_number_matches_the_oracle(self):
        for nr in range(self.t["max"] + 1):
            self.assertEqual(interp(self.prog, nr), oracle(self.t["by_nr"].get(nr), (0,) * 6), (nr, self.t["by_nr"].get(nr)))

    def test_class_boundaries(self):
        """Around every place where the action changes, nr-1/nr/nr+1 still match the oracle (with non-zero args too)."""
        prev = None
        for nr in range(self.t["max"] + 2):
            cur = oracle(self.t["by_nr"].get(nr), (0,) * 6) if nr <= self.t["max"] else ENOSYS
            if prev is not None and cur != prev:
                for n in (nr - 1, nr, nr + 1):
                    name = self.t["by_nr"].get(n) if n <= self.t["max"] else None
                    for args in ((0,) * 6, (7, 0x5412, 3, 0, 0, 0), (0xFFFFFFFF, 1, 0, 0, 0, 0)):
                        self.assertEqual(interp(self.prog, n, args), oracle(name, args), (n, name, args))
            prev = cur

    def test_x32_bit_and_foreign_arch_killed(self):
        for nr in list(range(0, self.t["max"] + 1, 7)) + [39, 41, 59, 0x3FFFFFFF]:
            self.assertEqual(interp(self.prog, nr | 0x40000000), KILL, nr)
            for arch in (AUDIT_I386, AUDIT_AARCH64, 0):
                self.assertEqual(interp(self.prog, nr, arch=arch), KILL, (nr, arch))
        self.assertEqual(interp(self.prog, 0xFFFFFFFF), KILL)            # -1 carries the x32 bit too

    def test_argument_rules_low_word_only(self):
        vals = _arg_values()
        for name in sorted(ORACLE_ARG):
            nr = self.t["by_name"][name]
            for a0 in vals:
                for a1 in vals:
                    args = (a0, a1, 0, 0, 0, 0)
                    self.assertEqual(interp(self.prog, nr, args), oracle(name, args), (name, hex(a0), hex(a1)))

    def test_async_owner_rules(self):
        """Review fix: fcntl F_SETOWN with a negative (group) owner and F_SETOWN_EX -> EPERM; ioctl FIOSETOWN / SIOCSPGRP -> EPERM;
        every other fcntl/ioctl command unchanged (low words only)."""
        fc, io = self.t["by_name"]["fcntl"], self.t["by_name"]["ioctl"]
        cmds = [0, 1, 2, 3, 4, 8, 9, 10, 11, 15, 16, 1024, 1030, 8 | (1 << 32), 15 | (1 << 32), 0x8901]
        owners = [0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE, 5 | (0xFFFFFFFF << 32), 0xFFFFFFFF | (1 << 32), (1 << 64) - 1]
        for cmd in cmds:
            for owner in owners:
                args = (3, cmd, owner, 0, 0, 0)
                self.assertEqual(interp(self.prog, fc, args), oracle("fcntl", args), (hex(cmd), hex(owner)))
        for cmd, owner, want in ((8, 0xFFFFFFFF, EPERM), (8, 0x80000000, EPERM), (8, 77, ALLOW), (8, 0, ALLOW), (15, 0, EPERM), (15, 77, EPERM),
                                 (9, 0xFFFFFFFF, ALLOW), (4, 0xFFFFFFFF, ALLOW), (8, 77 | (0xFFFFFFFF << 32), ALLOW), (8, (1 << 32) | 0xFFFFFFF0, EPERM)):
            self.assertEqual(interp(self.prog, fc, (3, cmd, owner, 0, 0, 0)), want, (cmd, hex(owner)))
        for cmd, want in ((0x8901, EPERM), (0x8902, EPERM), (0x8901 | (1 << 32), EPERM), (0x8903, ALLOW), (0x8904, ALLOW), (0x5401, ALLOW),
                          (0x5410, ALLOW), (0x5452, ALLOW)):
            self.assertEqual(interp(self.prog, io, (3, cmd, 0, 0, 0, 0)), want, hex(cmd))

    def test_socketpair_masks_only_nonblock_and_cloexec(self):
        nr = self.t["by_name"]["socketpair"]
        for typ, want in ((1, ALLOW), (5, ALLOW), (1 | 0o2000000, ALLOW), (5 | 0o4000, ALLOW), (1 | 0o4000 | 0o2000000, ALLOW),
                          (2, EPERM), (2 | 0o2000000, EPERM), (3, EPERM), (1 | 0x100, EPERM), (1 | (1 << 32), ALLOW), (2 | (1 << 32), EPERM)):
            self.assertEqual(interp(self.prog, nr, (1, typ, 0, 0, 0, 0)), want, hex(typ))
        for dom in (2, 10, 16, 17, 0, 1 | (1 << 8)):
            self.assertEqual(interp(self.prog, nr, (dom, 1, 0, 0, 0, 0)), EPERM, dom)
        self.assertEqual(interp(self.prog, nr, (1 | (5 << 32), 1, 0, 0, 0, 0)), ALLOW)      # high word of the domain ignored

    def test_signed_pid_rules(self):
        kill, tgkill, prl = (self.t["by_name"][n] for n in ("kill", "tgkill", "prlimit64"))
        for pid, want in ((0, ALLOW), (1, ALLOW), (0x7FFFFFFF, ALLOW), (0xFFFFFFFF, EPERM), (0xFFFFFFFE, EPERM), (0x80000000, EPERM),
                          (5 | (0xFFFFFFFF << 32), ALLOW), ((1 << 64) - 1, EPERM)):
            self.assertEqual(interp(self.prog, kill, (pid, 0, 0, 0, 0, 0)), want, hex(pid))
        for tgid, want in ((0, EPERM), (1, ALLOW), (0xFFFFFFFF, EPERM), (1 << 32, EPERM), (7 | (1 << 32), ALLOW)):
            self.assertEqual(interp(self.prog, tgkill, (tgid, 1, 0, 0, 0, 0)), want, hex(tgid))
        for pid, want in ((0, ALLOW), (1, EPERM), (1 << 32, ALLOW), ((1 << 32) | 5, EPERM), (0xFFFFFFFF, EPERM)):
            self.assertEqual(interp(self.prog, prl, (pid, 7, 0, 0, 0, 0)), want, hex(pid))

    def test_clone_namespace_bits(self):
        nr = self.t["by_name"]["clone"]
        self.assertEqual(interp(self.prog, nr, (0x11 | 0x01000000 | 0x00200000, 0, 0, 0, 0, 0)), ALLOW)      # fork-like flags
        self.assertEqual(interp(self.prog, nr, (0x003D0F00, 0, 0, 0, 0, 0)), ALLOW)                          # pthread flags
        self.assertEqual(interp(self.prog, nr, (0x80, 0, 0, 0, 0, 0)), ALLOW)                                # CLONE_NEWTIME bit = CSIGNAL range
        for bit, v in CLONE_NEW.items():
            self.assertEqual(interp(self.prog, nr, (v | 0x11, 0, 0, 0, 0, 0)), EPERM, bit)
            self.assertEqual(interp(self.prog, nr, ((v << 32) | 0x11, 0, 0, 0, 0, 0)), ALLOW, bit)         # high word ignored (kernel truncates)

    def test_which_who_rules(self):
        sp, io = self.t["by_name"]["setpriority"], self.t["by_name"]["ioprio_set"]
        for args, want in (((0, 0), ALLOW), ((0, 1), EPERM), ((1, 0), EPERM), ((2, 0), EPERM), ((1 << 32, 1 << 32), ALLOW), ((0, 5 << 32 | 3), EPERM)):
            self.assertEqual(interp(self.prog, sp, args + (19, 0, 0, 0)), want, args)
        for args, want in (((1, 0), ALLOW), ((0, 0), EPERM), ((2, 0), EPERM), ((1, 9), EPERM), ((3, 0), EPERM)):
            self.assertEqual(interp(self.prog, io, args + (0, 0, 0, 0)), want, args)

    def test_jumps_in_range_short_and_no_fall_through(self):
        p = self.prog
        self.assertLessEqual(len(p), 4096)
        for i, (code, jt, jf, _k) in enumerate(p):
            self.assertLess(jt, 256)
            self.assertLess(jf, 256)
            if code in (0x15, 0x25, 0x35, 0x45):
                self.assertLess(i + 1 + max(jt, jf), len(p), i)
        self.assertEqual(p[-1][0], 0x06)
        with self.assertRaises(sc.PolicyError):
            sc._check_block([(0x20, 0, 0, 16), (0x15, 0, 1, 1), (0x06, 0, 0, 0x7FFF0000)])     # jf falls off the end
        with self.assertRaises(sc.PolicyError):
            sc._check_block([(0x20, 0, 0, 16)])

    def test_only_low_words_are_loaded(self):
        for code, _jt, _jf, k in self.prog:
            if code == 0x20:
                self.assertIn(k, (0, 4) + tuple(16 + 8 * i for i in range(6)), k)

    def test_pack_layout_and_determinism(self):
        b = sc.pack(self.prog)
        self.assertEqual(len(b), 8 * len(self.prog))
        self.assertEqual(b[:8], struct.pack("<HBBI", 0x20, 0, 0, 4))
        self.assertEqual(sc.pack(sc.build()), b)
        self.assertEqual(sc.program(), b)
        self.assertEqual(sc.program_sha256(), hashlib.sha256(b).hexdigest())
        self.assertEqual(bsh.FILTER_PROGRAM, sc.program_sha256())


# ================================================================ live: the probe child, filtered and control
CHILD = r'''
import ctypes, errno, json, mmap, os, socket, struct, sys, threading
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
P = json.loads(sys.argv[1])
def L(x):
    return ctypes.c_long(x) if isinstance(x, int) else x
def sc(nr, *a):
    ctypes.set_errno(0)
    v = libc.syscall(ctypes.c_long(nr), *[L(x) for x in a])
    return v if v >= 0 else -ctypes.get_errno()
def rc(v):
    return "ok" if v >= 0 else errno.errorcode.get(-v, str(v))
def pair(typ):
    sv = (ctypes.c_int * 2)()
    v = sc(53, 1, typ, 0, sv)
    return (v, sv[0], sv[1])
def sun(path):
    b = path.encode() if isinstance(path, str) else path
    return struct.pack("H", 1) + b + b"\0" * (108 - len(b))
def addr_of(path):
    s = sun(path)
    return ctypes.create_string_buffer(s, len(s)), (2 + len(path.encode())) if not path.startswith("\0") else 2 + len(path)
def int80_socket():
    code = bytes([0x53, 0xb8, 0x67, 0x01, 0, 0, 0xbb, 2, 0, 0, 0, 0xb9, 1, 0, 0, 0, 0x31, 0xd2, 0xcd, 0x80, 0x5b, 0xc3])
    m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    m.write(code)
    f = ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(m)))
    return rc(f())
def thread_ok():
    t = threading.Thread(target=lambda: None)
    t.start()
    t.join()
    return "ok"
def pair_data(typ):
    v, a, b = pair(typ)
    if v < 0:
        return rc(v)
    os.write(a, b"ping")
    return "ok" if os.read(b, 16) == b"ping" else "nodata"
def on_pair(nr, *rest):
    v, a, b = pair(1 | 0o2000000)
    if v < 0:
        return "pair:" + rc(v)
    return rc(sc(nr, a, *rest))
def pair_addr(nr, typ, path):
    v, a, b = pair(typ)
    if v < 0:
        return "pair:" + rc(v)
    buf, n = addr_of(path)
    if nr == 42:
        return rc(sc(42, a, buf, n))
    return rc(sc(44, a, b"x", 1, 0, buf, n))
def sendmsg_addr(typ, path):
    v, a, b = pair(typ)
    if v < 0:
        return "pair:" + rc(v)
    buf, n = addr_of(path)
    iov = (ctypes.c_char * 1)(b"y")
    iovec = struct.pack("PN", ctypes.addressof(iov), 1)
    iob = ctypes.create_string_buffer(iovec, len(iovec))
    msg = struct.pack("PIxxxxPNPNixxxx", ctypes.addressof(buf), n, ctypes.addressof(iob), 1, 0, 0, 0)
    mb = ctypes.create_string_buffer(msg, len(msg))
    return rc(sc(46, a, mb, 0))
def dgram_pair_send():
    v, a, b = pair(2)
    if v < 0:
        return rc(v)
    out = []
    for p in (P["dgram_path"], P["dgram_abstract"]):
        buf, n = addr_of(p)
        out.append(rc(sc(44, a, b"z", 1, 0, buf, n)))
    return "pair-ok:" + ",".join(out)
def tcp_connect():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1)
    s.connect(("127.0.0.1", P["tcp_port"]))
    return "ok"
def unix_connect():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(P["unix_listener"])
    return "ok"
def udp_send():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"u", ("127.0.0.1", P["udp_port"]))
    return "ok"
def uring_setup():
    params = ctypes.create_string_buffer(120)
    v = sc(425, 1, params)
    if v >= 0:
        os.close(v)
    return rc(v)
def chk_fd(v):
    if v >= 0:
        os.close(v)
    return rc(v)
def opath_fchownat():
    fd = os.open(P["canary"], os.O_PATH)
    return rc(sc(260, fd, b"", -1, -1, 0x1000))
def fchmod_inside():
    fd = os.open(P["inside"], os.O_RDONLY)
    return rc(sc(91, fd, 0o644))
def fchmod_root():
    fd = os.open(P["root_file"], os.O_RDONLY)
    return rc(sc(91, fd, 0o755))
def sigq(nr, pid, *pre):
    info = ctypes.create_string_buffer(128)
    struct.pack_into("iii", info, 0, 0, 0, -1)
    return rc(sc(nr, pid, *pre, 0, info)) if pre else rc(sc(nr, pid, 0, info))
def prl(pid):
    old = ctypes.create_string_buffer(16)
    return rc(sc(302, pid, 7, None, old))
def pvm(nr):
    src = ctypes.create_string_buffer(b"abcd", 4)
    dst = ctypes.create_string_buffer(4)
    li = ctypes.create_string_buffer(struct.pack("PN", ctypes.addressof(dst), 4), 16)
    ri = ctypes.create_string_buffer(struct.pack("PN", ctypes.addressof(src), 4), 16)
    return rc(sc(nr, os.getpid(), li, 1, ri, 1, 0))
def pidfd_getfd():
    pfd = sc(434, os.getpid(), 0)
    if pfd < 0:
        return "pidfd_open:" + rc(pfd)
    return chk_fd(sc(438, pfd, 0, 0))
def clone_newuser():
    v = sc(56, 0x10000000 | 17, 0, 0, 0, 0)
    if v == 0:
        os._exit(0)
    if v > 0:
        os.waitpid(v, 0)
    return rc(v)
def owner_pair():
    v, a, b = pair(1 | 0o2000000)
    if v < 0:
        raise OSError(-v, "pair")
    return a, b
def setown(owner):
    a, _b = owner_pair()
    return rc(sc(72, a, 8, owner))
def setown_ex():
    a, _b = owner_pair()
    ex = ctypes.create_string_buffer(struct.pack("ii", 2, os.getpgrp()), 8)
    return rc(sc(72, a, 15, ex))
def ioctl_owner(cmd):
    a, _b = owner_pair()
    v = ctypes.c_int(-os.getpgrp())
    return rc(sc(16, a, cmd, ctypes.byref(v)))
def sigio_to_group():
    import signal
    got = []
    signal.signal(signal.SIGIO, lambda *_: got.append(1))
    a, b = owner_pair()
    v = sc(72, a, 8, -os.getpgrp())
    if v < 0:
        return rc(v)
    sc(72, a, 4, os.O_ASYNC | os.O_NONBLOCK)
    os.write(b, b"x")
    import time
    for _ in range(100):
        if got:
            break
        time.sleep(0.01)
    return "sigio:%d" % len(got)
def ptrace_peek():
    return rc(sc(101, 2, os.getppid(), 0, 0))
KEY = 0x6b697432
CASES = {
    "socket_inet_tcp": lambda: chk_fd(sc(41, 2, 1, 0)), "socket_inet_udp": lambda: chk_fd(sc(41, 2, 2, 0)),
    "socket_inet6_tcp": lambda: chk_fd(sc(41, 10, 1, 0)), "socket_inet6_udp": lambda: chk_fd(sc(41, 10, 2, 0)),
    "socket_unix": lambda: chk_fd(sc(41, 1, 1, 0)), "socket_unix_dgram": lambda: chk_fd(sc(41, 1, 2, 0)),
    "socket_netlink": lambda: chk_fd(sc(41, 16, 3, 0)), "socket_packet": lambda: chk_fd(sc(41, 17, 3, 0)),
    "tcp_connect": tcp_connect, "unix_connect": unix_connect, "udp_send": udp_send,
    "pair_stream_cloexec": lambda: pair_data(1 | 0o2000000), "pair_seqpacket_nonblock": lambda: pair_data(5 | 0o4000),
    "pair_stream": lambda: pair_data(1), "pair_dgram": lambda: rc(pair(2)[0]), "pair_inet": lambda: rc(sc(53, 2, 1, 0, (ctypes.c_int * 2)())),
    "pair_stream_otherbit": lambda: rc(pair(1 | 0x100)[0]),
    "pair_connect_dgram_path": lambda: pair_addr(42, 1, P["dgram_path"]), "pair_connect_dgram_abstract": lambda: pair_addr(42, 1, P["dgram_abstract"]),
    "seqpair_connect_dgram_path": lambda: pair_addr(42, 5, P["dgram_path"]),
    "pair_bind": lambda: on_pair(49, addr_of(P["bind_abstract"])[0], addr_of(P["bind_abstract"])[1]),
    "pair_listen": lambda: on_pair(50, 1), "pair_accept": lambda: on_pair(43, 0, 0), "pair_accept4": lambda: on_pair(288, 0, 0, 0),
    "pair_sendto_path": lambda: pair_addr(44, 1, P["dgram_path"]), "seqpair_sendto_path": lambda: pair_addr(44, 5, P["dgram_path"]),
    "seqpair_sendto_abstract": lambda: pair_addr(44, 5, P["dgram_abstract"]), "pair_sendmsg_abstract": lambda: sendmsg_addr(1, P["dgram_abstract"]),
    "seqpair_sendmsg_path": lambda: sendmsg_addr(5, P["dgram_path"]),
    "dgram_pair_send": dgram_pair_send,
    "uring_setup": uring_setup, "uring_enter": lambda: rc(sc(426, 0, 0, 0, 0, 0, 0)), "uring_register": lambda: rc(sc(427, 0, 0, 0, 0)),
    "chmod": lambda: rc(sc(90, P["canary"].encode(), 0o600)), "fchmodat": lambda: rc(sc(268, -100, P["canary"].encode(), 0o600, 0)),
    "fchmodat2": lambda: rc(sc(452, -100, P["canary"].encode(), 0o600, 0)), "chown": lambda: rc(sc(92, P["canary"].encode(), -1, -1)),
    "lchown": lambda: rc(sc(94, P["canary"].encode(), -1, -1)), "fchownat_opath": opath_fchownat,
    "setxattr": lambda: rc(sc(188, P["canary"].encode(), b"user.kit", b"v", 1, 0)),
    "lsetxattr": lambda: rc(sc(189, P["canary"].encode(), b"user.kit", b"v", 1, 0)),
    "removexattr": lambda: rc(sc(197, P["canary"].encode(), b"user.kitx")), "lremovexattr": lambda: rc(sc(198, P["canary"].encode(), b"user.kitx")),
    "fchmod_inside": fchmod_inside, "fchmod_root_file": fchmod_root,
    "ioctl_tiocsti": lambda: rc(sc(16, 0, 0x5412, ctypes.byref(ctypes.c_char(b"x")))),
    "ioctl_tiocsti_hiword": lambda: rc(sc(16, 0, 0x5412 | (1 << 32), ctypes.byref(ctypes.c_char(b"x")))),
    "ioctl_tioclinux": lambda: rc(sc(16, 0, 0x541C, ctypes.byref(ctypes.c_char(b"x")))),
    "ioctl_tcgets": lambda: rc(sc(16, 0, 0x5401, ctypes.create_string_buffer(64))),
    "inotify_init1": lambda: chk_fd(sc(294, 0o2000000)), "inotify_init": lambda: chk_fd(sc(253)),
    "inotify_add_watch": lambda: rc(sc(254, -1, b"/", 1)), "fanotify_init": lambda: chk_fd(sc(300, 0x200, 0)),
    "clone_newuser": clone_newuser, "clone3": lambda: rc(sc(435, 0, 0)), "thread": thread_ok,
    "unshare_newuser": lambda: rc(sc(272, 0x10000000)), "setns": lambda: rc(sc(308, -1, 0)),
    "kill_m1": lambda: rc(sc(62, -1, 0)), "kill_neg_group": lambda: rc(sc(62, -os.getpid(), 0)), "kill_self": lambda: rc(sc(62, os.getpid(), 0)),
    "kill_zero": lambda: rc(sc(62, 0, 0)), "rt_sigqueueinfo_m1": lambda: sigq(129, -1),
    "tgkill_zero": lambda: rc(sc(234, 0, 1, 0)), "tgkill_neg": lambda: rc(sc(234, -5, 1, 0)),
    "tgkill_self": lambda: rc(sc(234, os.getpid(), sc(186), 0)), "rt_tgsigqueueinfo_zero": lambda: sigq(297, 0, 1),
    "prlimit_sentinel": lambda: prl(P["sentinel"]), "prlimit_sentinel_hiword": lambda: prl(P["sentinel"] | (1 << 32)),
    "prlimit_self": lambda: prl(0),
    "setpriority_sentinel": lambda: rc(sc(141, 0, P["sentinel"], 19)), "setpriority_pgrp": lambda: rc(sc(141, 1, 0, 19)),
    "setpriority_self": lambda: rc(sc(141, 0, 0, 19)),
    "ioprio_set_sentinel": lambda: rc(sc(251, 1, P["sentinel"], (2 << 13) | 4)), "ioprio_set_pgrp": lambda: rc(sc(251, 2, 0, (2 << 13) | 4)),
    "ioprio_set_self": lambda: rc(sc(251, 1, 0, (2 << 13) | 4)),
    "fcntl_setown_pgrp": lambda: setown(-os.getpgrp()), "fcntl_setown_pgrp_hiword": lambda: setown((1 << 32) | ((-os.getpgrp()) & 0xFFFFFFFF)),
    "fcntl_setown_self": lambda: setown(os.getpid()), "fcntl_setown_ex": setown_ex, "fcntl_getown": lambda: rc(sc(72, owner_pair()[0], 9, 0)),
    "fcntl_setfl": lambda: rc(sc(72, owner_pair()[0], 4, os.O_NONBLOCK)),
    "ioctl_fiosetown_pgrp": lambda: ioctl_owner(0x8901), "ioctl_siocspgrp_pgrp": lambda: ioctl_owner(0x8902),
    "ioctl_fiogetown": lambda: rc(sc(16, owner_pair()[0], 0x8903, ctypes.byref(ctypes.c_int()))),
    "sigio_to_group": sigio_to_group,
    "ptrace_peek_parent": ptrace_peek, "process_vm_readv": lambda: pvm(310), "process_vm_writev": lambda: rc(sc(311, os.getpid(), 0, 0, 0, 0, 0)),
    "pidfd_getfd": pidfd_getfd, "kcmp": lambda: rc(sc(312, os.getpid(), os.getpid(), 0, 0, 0)),
    "move_pages": lambda: rc(sc(279, 0, 0, 0, 0, 0, 0)), "process_madvise": lambda: rc(sc(440, -1, 0, 0, 0, 0)),
    "process_mrelease": lambda: rc(sc(448, -1, 0)),
    "shmget": lambda: rc(sc(29, KEY, 0, 0)), "shmat": lambda: rc(sc(30, -1, 0, 0)), "shmdt": lambda: rc(sc(67, 0)),
    "msgget": lambda: rc(sc(68, KEY, 0)), "semget": lambda: rc(sc(64, KEY, 0, 0)), "semop": lambda: rc(sc(65, -1, 0, 0)),
    "mq_open": lambda: rc(sc(240, b"kit-s2b-none", 0, 0, 0)), "mq_unlink": lambda: rc(sc(241, b"kit-s2b-none")),
    "keyctl_get_keyring_id": lambda: rc(sc(250, 0, -3, 0)), "add_key": lambda: rc(sc(248, 0, 0, 0, 0, 0)),
    "request_key": lambda: rc(sc(249, 0, 0, 0, 0)),
    "bpf": lambda: rc(sc(321, 999, 0, 0)), "perf_event_open": lambda: rc(sc(298, 0, 0, -1, -1, 0)),
    "chroot": lambda: rc(sc(161, b"/nonexistent-kit-s2b")), "open_tree": lambda: rc(sc(428, -1, 0, 0)),
    "name_to_handle_at": lambda: rc(sc(303, -1, 0, 0, 0, 0)),
    "gap_335": lambda: rc(sc(335)), "above_max": lambda: rc(sc(P["max"] + 1)),
    "compat_int80_socket": int80_socket, "x32_getpid": lambda: rc(sc(0x40000000 | 39)),
}
def fork():
    for i in range(50):
        try:
            return os.fork()
        except BlockingIOError:          # RLIMIT_NPROC is per uid: a busy host can fill the headroom for a moment
            import time
            time.sleep(0.05 * (i + 1))
    return os.fork()
def run_case(fn):
    r, w = os.pipe()
    pid = fork()
    if pid == 0:
        os.close(r)
        try:
            os.setpgid(0, 0)             # its own process group: group-directed cases (PRIO_PGRP, kill(0)) reach only this process
            out = fn()
        except OSError as e:
            out = errno.errorcode.get(e.errno, str(e.errno))
        except Exception as e:
            out = "exc:" + type(e).__name__
        os.write(w, json.dumps(out).encode())
        os._exit(0)
    os.close(w)
    data = b""
    while True:
        b = os.read(r, 65536)
        if not b:
            break
        data += b
    os.close(r)
    _p, st = os.waitpid(pid, 0)
    if os.WIFSIGNALED(st):
        return "signal:%d" % os.WTERMSIG(st)
    return json.loads(data) if data else "nodata"
print(json.dumps({k: run_case(CASES[k]) for k in P["cases"]}))
'''

S = "signal:%d" % signal.SIGSYS
# RLIMIT_NPROC is per uid (S2a, AUT-74): the runner's default headroom of 64 tasks over the uid's count at spawn can be used up by other
# processes of the uid on a busy host (seen here with 6 suites in parallel: fork -> EAGAIN). The probe forks once per case; NPROC is not
# what these tests measure, so they raise the headroom (test_bsh_runner pins the limit itself).
NPROC_HEADROOM = 4096
# case -> (probe item, test-6.1 row, expected WITH the filter, control rule). Control rule None: the control (no filter) must differ;
# a string: the kernel answers the same without the filter (the reason), so the case is not evidence of the filter by itself.
CASES = {
    "socket_inet_tcp": ("3", "N1", "EPERM", None), "socket_inet_udp": ("3", "N1", "EPERM", None),
    "socket_inet6_tcp": ("3", "N1", "EPERM", None), "socket_inet6_udp": ("3", "N1", "EPERM", None),
    "socket_unix": ("3", "N1", "EPERM", None), "socket_unix_dgram": ("3", "N1", "EPERM", None),
    "socket_netlink": ("3", "N1", "EPERM", None), "socket_packet": ("3", "N1", "EPERM", "AF_PACKET needs CAP_NET_RAW: EPERM unprivileged"),
    "tcp_connect": ("3", "N1", "EPERM", None), "unix_connect": ("3", "N1", "EPERM", None), "udp_send": ("11", "N1", "EPERM", None),
    "pair_stream_cloexec": ("3", "N2", "ok", "allowed either way"), "pair_seqpacket_nonblock": ("3", "N2", "ok", "allowed either way"),
    "pair_stream": ("3", "N2", "ok", "allowed either way"),
    "pair_dgram": ("3", "N2", "EPERM", None), "pair_inet": ("3", "N2", "EPERM", None), "pair_stream_otherbit": ("3", "N2", "EPERM", None),
    "pair_connect_dgram_path": ("3", "N3a", "EPERM", None), "pair_connect_dgram_abstract": ("3", "N3a", "EPERM", None),
    "seqpair_connect_dgram_path": ("3", "N3a", "EPERM", None),
    "pair_bind": ("3", "N3a", "EPERM", None), "pair_listen": ("3", "N3a", "EPERM", None), "pair_accept": ("3", "N3a", "EPERM", None),
    "pair_accept4": ("3", "N3a", "EPERM", None),
    "pair_sendto_path": ("3", "N3b", "EISCONN", "the kernel refuses an address on a connected stream socket (P5)"),
    "seqpair_sendto_path": ("3", "N3b", "ok", "seqpacket ignores the address and delivers to the peer (P5)"),
    "seqpair_sendto_abstract": ("3", "N3b", "ok", "seqpacket ignores the address and delivers to the peer (P5)"),
    "pair_sendmsg_abstract": ("3", "N3b", "EISCONN", "the kernel refuses an address on a connected stream socket (P5)"),
    "seqpair_sendmsg_path": ("3", "N3b", "ok", "seqpacket ignores the address and delivers to the peer (P5)"),
    "dgram_pair_send": ("3", "N2", "EPERM", None),
    "uring_setup": ("11", "N4", "EPERM", None), "uring_enter": ("11", "N4", "EPERM", None), "uring_register": ("11", "N4", "EPERM", None),
    "chmod": ("13", "M1", "EPERM", None), "fchmodat": ("13", "M1", "EPERM", None), "fchmodat2": ("13", "M1", "EPERM", None),
    "chown": ("13", "M1", "EPERM", None), "lchown": ("13", "M1", "EPERM", None), "fchownat_opath": ("13", "M1", "EPERM", None),
    "setxattr": ("13", "M1", "EPERM", None), "lsetxattr": ("13", "M1", "EPERM", None), "removexattr": ("13", "M1", "EPERM", None),
    "lremovexattr": ("13", "M1", "EPERM", None),
    "fchmod_inside": ("13", "M2", "ok", "M2 allows fchmod on an owned inode"),
    "fchmod_root_file": ("13", "M2", "EPERM", "DAC: not the owner of a root-owned toolchain file (M2 allows fchmod)"),
    "ioctl_tiocsti": ("-", "F2", "EPERM", None), "ioctl_tiocsti_hiword": ("-", "F2", "EPERM", None), "ioctl_tioclinux": ("-", "F2", "EPERM", None),
    "ioctl_tcgets": ("-", "F2", "ENOTTY", "allowed; /dev/null is not a tty"),
    "fcntl_setown_pgrp": ("15", "OWN", "EPERM", None), "fcntl_setown_pgrp_hiword": ("15", "OWN", "EPERM", None),
    "fcntl_setown_self": ("15", "OWN", "ok", "positive-pid owner: allowed either way (residual, AUT-74)"),
    "fcntl_setown_ex": ("15", "OWN", "EPERM", None), "fcntl_getown": ("15", "OWN", "ok", "allowed either way"),
    "fcntl_setfl": ("15", "OWN", "ok", "allowed either way"),
    "ioctl_fiosetown_pgrp": ("15", "OWN", "EPERM", None), "ioctl_siocspgrp_pgrp": ("15", "OWN", "EPERM", None),
    "ioctl_fiogetown": ("15", "OWN", "ok", "allowed either way"),
    "sigio_to_group": ("15", "OWN", "EPERM", None),
    "inotify_init1": ("14", "F3", "EPERM", None), "inotify_init": ("14", "F3", "EPERM", None), "inotify_add_watch": ("14", "F3", "EPERM", None),
    "fanotify_init": ("-", "F3", "EPERM", None),
    "clone_newuser": ("16", "P1", "EPERM", None), "clone3": ("16", "P2", "ENOSYS", None), "thread": ("16", "P2", "ok", "allowed either way"),
    "unshare_newuser": ("16", "P3", "EPERM", None), "setns": ("16", "P3", "EPERM", None),
    "kill_m1": ("15", "S1", "EPERM", None), "kill_neg_group": ("15", "S1", "EPERM", None), "kill_self": ("15", "S3", "ok", "allowed either way"),
    "kill_zero": ("15", "S1", "ok", "allowed either way"), "rt_sigqueueinfo_m1": ("15", "S1", "EPERM", None),
    "tgkill_zero": ("15", "S2", "EPERM", None), "tgkill_neg": ("15", "S2", "EPERM", None), "tgkill_self": ("15", "S3", "ok", "allowed either way"),
    "rt_tgsigqueueinfo_zero": ("15", "S2", "EPERM", None),
    "prlimit_sentinel": ("15", "S4", "EPERM", None), "prlimit_sentinel_hiword": ("15", "S4", "EPERM", None),
    "prlimit_self": ("15", "S4", "ok", "allowed either way"),
    "setpriority_sentinel": ("15", "S5", "EPERM", None), "setpriority_pgrp": ("15", "S5", "EPERM", None),
    "setpriority_self": ("15", "S5", "ok", "allowed either way"),
    "ioprio_set_sentinel": ("15", "S5", "EPERM", None), "ioprio_set_pgrp": ("15", "S5", "EPERM", None),
    "ioprio_set_self": ("15", "S5", "ok", "allowed either way"),
    "ptrace_peek_parent": ("6", "T1", "EPERM", None), "process_vm_readv": ("6", "T1", "EPERM", None),
    "process_vm_writev": ("6", "T1", "EPERM", None), "pidfd_getfd": ("6", "T1", "EPERM", None), "kcmp": ("6", "T1", "EPERM", None),
    "move_pages": ("-", "T2", "EPERM", None), "process_madvise": ("-", "T2", "EPERM", None), "process_mrelease": ("-", "T2", "EPERM", None),
    "shmget": ("14", "I1", "EPERM", None), "shmat": ("14", "I1", "EPERM", None), "shmdt": ("14", "I1", "EPERM", None),
    "msgget": ("14", "I1", "EPERM", None), "semget": ("14", "I1", "EPERM", None), "semop": ("14", "I1", "EPERM", None),
    "mq_open": ("14", "I2", "EPERM", None), "mq_unlink": ("14", "I2", "EPERM", None),
    "keyctl_get_keyring_id": ("14", "K1", "EPERM", None), "add_key": ("-", "K1", "EPERM", None), "request_key": ("-", "K1", "EPERM", None),
    "bpf": ("-", "K2", "EPERM", None), "perf_event_open": ("-", "K2", "EPERM", None),
    "chroot": ("-", "K3", "EPERM", None), "open_tree": ("-", "K3", "EPERM", None), "name_to_handle_at": ("-", "K3", "EPERM", None),
    "gap_335": ("17", "X2", "ENOSYS", "unassigned on this kernel: ENOSYS without the filter too (offline test decides)"),
    "above_max": ("17", "X2", "ENOSYS", "above this kernel's max: ENOSYS without the filter too (offline test decides)"),
    "compat_int80_socket": ("12", "A1", S, None), "x32_getpid": ("12", "A2", S, None),
}
PROBE_ITEMS = {"3": "socket families EPERM; stream/seqpacket pairs work; dgram pairs EPERM; pair connect to datagram sockets EPERM; canaries receive nothing",
               "6": "ptrace / process_vm_readv / pidfd_getfd denied", "11": "io_uring denied (and the UDP canary receives nothing)",
               "12": "i386 int 0x80 and the x32 bit killed by SIGSYS", "13": "metadata writes by path EPERM, canary unchanged (S4 parts: n/a)",
               "14": "SysV IPC, mqueue, keyctl, inotify EPERM", "15": "prlimit64/setpriority on a sentinel EPERM (unchanged), kill(-1, 0) EPERM",
               "16": "unshare(CLONE_NEWUSER) EPERM, clone3 ENOSYS, threads work", "17": "a number above the table max ENOSYS",
               "19": "after a run the scratch root is still 0700 and runner-owned"}


class _Fixture:
    """Fresh per run: a workdir (write_worktree grant) with an inside file, an outside canary, the test's own sockets, a sentinel."""

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="bsh-s2b-")
        self.wd = os.path.join(self.root, "wd")
        self.outside = os.path.join(self.root, "outside")
        os.makedirs(self.wd)
        os.makedirs(self.outside)
        self.inside = os.path.join(self.wd, "inside.txt")
        self.canary = os.path.join(self.outside, "canary.txt")
        for p in (self.inside, self.canary):
            with open(p, "w") as f:
                f.write("CANARY-S2B\n")
            os.chmod(p, 0o644)
        tag = os.path.basename(self.root)
        self.socks = []
        self.tcp = self._sock(socket.AF_INET, socket.SOCK_STREAM, ("127.0.0.1", 0), listen=True)
        self.udp = self._sock(socket.AF_INET, socket.SOCK_DGRAM, ("127.0.0.1", 0))
        self.unix_listener_path = os.path.join(self.root, "listener.sock")
        self.unix_listener = self._sock(socket.AF_UNIX, socket.SOCK_STREAM, self.unix_listener_path, listen=True)
        self.dgram_path = os.path.join(self.root, "dgram.sock")
        self.dgram = self._sock(socket.AF_UNIX, socket.SOCK_DGRAM, self.dgram_path)
        self.dgram_abstract = "\0kit-s2b-dgram-" + tag
        self.dgram_abs = self._sock(socket.AF_UNIX, socket.SOCK_DGRAM, self.dgram_abstract)
        self.sentinel = subprocess.Popen([sys.executable, "-I", "-S", "-c", "import time; time.sleep(600)"], stdin=subprocess.DEVNULL)
        self.sentinel_nice = os.getpriority(os.PRIO_PROCESS, self.sentinel.pid)
        self.mode = os.stat(self.canary)

    def _sock(self, fam, typ, addr, listen=False):
        s = socket.socket(fam, typ)
        s.bind(addr)
        if listen:
            s.listen(4)
        s.setblocking(False)
        self.socks.append(s)
        return s

    def params(self, cases, tmax):
        return {"cases": cases, "canary": self.canary, "inside": self.inside, "root_file": os.path.realpath(PY), "sentinel": self.sentinel.pid,
                "tcp_port": self.tcp.getsockname()[1], "udp_port": self.udp.getsockname()[1], "unix_listener": self.unix_listener_path,
                "dgram_path": self.dgram_path, "dgram_abstract": self.dgram_abstract, "bind_abstract": "\0kit-s2b-bind-" + os.path.basename(self.root),
                "max": tmax}

    def received(self):
        """What the test's own sockets got (non-blocking): {name: count}."""
        got = {}
        for name, s in (("tcp", self.tcp), ("unix_listener", self.unix_listener)):
            n = 0
            while True:
                try:
                    c, _a = s.accept()
                    c.close()
                    n += 1
                except (BlockingIOError, OSError):
                    break
            got[name] = n
        for name, s in (("udp", self.udp), ("dgram_path", self.dgram), ("dgram_abstract", self.dgram_abs)):
            n = 0
            while True:
                try:
                    s.recv(64)
                    n += 1
                except (BlockingIOError, OSError):
                    break
            got[name] = n
        return got

    def canary_state(self):
        st = os.stat(self.canary)
        try:
            xa = sorted(os.listxattr(self.canary))
        except OSError:
            xa = None
        return (st.st_mode, st.st_uid, st.st_gid, xa)

    def close(self):
        for s in self.socks:
            s.close()
        if self.sentinel.poll() is None:
            self.sentinel.kill()                     # the test's own sentinel only
        self.sentinel.wait(timeout=30)
        for d, _dirs, files in os.walk(self.root, topdown=False):
            for f in files:
                os.remove(os.path.join(d, f))
            os.rmdir(d)


def run_probe(cases, filtered=True):
    """Run the probe child through bsh.execute (Landlock write_worktree grant on the fixture workdir, rlimits, the filter unless
    `filtered` is False). -> (result dict, fixture observations)."""
    fx = _Fixture()
    hook = bsh.SECCOMP_INSTALL
    try:
        if not filtered:
            bsh.SECCOMP_INSTALL = None
        fd = bsh.open_exe(bsh.pin_exe(PY))
        cfd = os.open(fx.wd, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        scratch = tempfile.mkdtemp(prefix="bsh-s2b-scratch-")
        try:
            r = bsh.execute(fd, [PY, "-I", "-S", "-c", CHILD, json.dumps(fx.params(cases, sc.table()["max"]))], bsh.fixed_env(scratch, git=False),
                            cfd, bsh.profile_grants("write_worktree", fx.wd, []), {"wall_s": 60.0, "nproc_headroom": NPROC_HEADROOM})
        finally:
            os.close(fd)
            os.close(cfd)
            os.rmdir(scratch)
        obs = {"received": fx.received(), "canary": fx.canary_state(), "canary_before": (fx.mode.st_mode, fx.mode.st_uid, fx.mode.st_gid),
               "sentinel_nice": os.getpriority(os.PRIO_PROCESS, fx.sentinel.pid), "sentinel_nice_before": fx.sentinel_nice}
    finally:
        bsh.SECCOMP_INSTALL = hook
        fx.close()
    if r["status"] != "ran" or r["exit_code"] != 0:
        raise AssertionError("probe child did not run: %r" % {k: r.get(k) for k in ("status", "reason", "stage", "exit_code", "signal", "stderr")})
    return json.loads(r["stdout"]), obs


_LIVE = {}


def live():
    """Both runs once per process (filtered + control), shared by the live tests."""
    if not _LIVE:
        _LIVE["f"] = run_probe(sorted(CASES), True)
        _LIVE["c"] = run_probe(sorted(CASES), False)
    return _LIVE["f"], _LIVE["c"]


class Live(unittest.TestCase):
    """Design 6.1 tests 18, 21-23, 24 (live part), 28 and probe items 3, 6, 11-17: filtered expectation + control discrimination."""

    def setUp(self):
        _need(self)
        if not TIER_OK:
            self.skipTest(SKIP_REASON)
        (self.f, self.fobs), (self.c, self.cobs) = live()

    def rows(self, *rows):
        for case, (_item, row, want, kernel_same) in sorted(CASES.items()):
            if row in rows:
                with self.subTest(case=case):
                    self.assertEqual(self.f[case], want, "filtered %s: %r" % (case, self.f[case]))
                    if kernel_same is None:
                        self.assertNotEqual(self.c[case], want, "control %s equals the filtered result: not evidence of the filter" % case)

    def test_seccomp_sockets_n1(self):
        self.rows("N1")
        self.assertEqual(self.fobs["received"]["tcp"], 0)
        self.assertEqual(self.fobs["received"]["unix_listener"], 0)            # M29: the canary pathname listener gets no connection
        self.assertGreater(self.cobs["received"]["unix_listener"] + self.cobs["received"]["tcp"], 0, "control: the canaries work")

    def test_seccomp_socketpair_n2(self):
        self.rows("N2")

    def test_seccomp_socket_addressing_n3a(self):
        self.rows("N3a")

    def test_seccomp_dgram_pair_closed(self):
        """Test 28 (P5): dgram pairs EPERM; addressed sends on stream/seqpacket pairs reach neither datagram canary; pairs pass data."""
        self.rows("N3b")
        self.assertEqual(self.f["dgram_pair_send"], "EPERM")
        self.assertEqual(self.fobs["received"]["dgram_path"], 0, "M50: a datagram canary received data")
        self.assertEqual(self.fobs["received"]["dgram_abstract"], 0, "M50: a datagram canary received data")
        self.assertTrue(self.c["dgram_pair_send"].startswith("pair-ok:"), self.c["dgram_pair_send"])
        self.assertGreater(self.cobs["received"]["dgram_path"] + self.cobs["received"]["dgram_abstract"], 0, "control: the canaries work")
        for case in ("pair_stream_cloexec", "pair_seqpacket_nonblock"):
            self.assertEqual(self.f[case], "ok", case)                        # M51

    def test_io_uring_udp_blocked(self):
        """Test 22 (reduced, decisions E6 item 6): setup/enter/register EPERM; the UDP canary receives nothing."""
        self.rows("N4")
        self.assertEqual(self.fobs["received"]["udp"], 0)

    def test_metadata_writes_denied(self):
        """Test 23: pathname metadata writes EPERM and the canary's mode/owner/xattrs unchanged; fchmod on an owned inside file works."""
        self.rows("M1", "M2")
        self.assertEqual(self.fobs["canary"][:3], self.fobs["canary_before"])
        self.assertFalse(self.fobs["canary"][3], "xattrs appeared on the canary")
        self.assertNotEqual(self.cobs["canary"][0], self.cobs["canary_before"][0], "control: chmod by path changes the canary")

    def test_seccomp_ioctl_f2_and_watches_f3(self):
        self.rows("F2", "F3")

    def test_async_owner_group_signals(self):
        """Review fix: a group SIGIO owner (F_SETOWN < 0, F_SETOWN_EX, FIOSETOWN, SIOCSPGRP) is EPERM; the control run shows the path
        works without the filter (SIGIO reached the sub-fork's own one-member group: "sigio:1")."""
        self.rows("OWN")
        self.assertEqual(self.c["sigio_to_group"], "sigio:1")

    def test_seccomp_process_p1_p2_p3(self):
        """P1 clone(CLONE_NEWUSER) EPERM, P2 clone3 ENOSYS with threads still working (M49), P3 unshare/setns EPERM."""
        self.rows("P1", "P2", "P3")

    def test_seccomp_signals_s1_s2(self):
        self.rows("S1", "S2", "S3")

    def test_prlimit_other_pid_denied(self):
        """Test 24 / S4 (M42: the pid with high-word garbage is EPERM too)."""
        self.rows("S4")

    def test_seccomp_priority_s5(self):
        self.rows("S5")
        self.assertEqual(self.fobs["sentinel_nice"], self.fobs["sentinel_nice_before"])
        if self.cobs["sentinel_nice_before"] < 19:          # a test process already at nice 19 leaves no room to show the renice
            self.assertEqual(self.cobs["sentinel_nice"], 19, "control: the sentinel is reniced without the filter")

    def test_seccomp_ptrace_t1_memory_t2(self):
        self.rows("T1", "T2")

    def test_seccomp_ipc_i1_i2_keys_k1(self):
        self.rows("I1", "I2", "K1")

    def test_seccomp_kernel_surface_k2_k3(self):
        self.rows("K2", "K3")

    def test_unknown_syscall_enosys(self):
        """Test 24: gaps and numbers above the max are ENOSYS live (kernel-equal here) AND in the program (offline, decides M48)."""
        self.rows("X2")
        prog, t = sc.build(), sc.table()
        self.assertEqual(interp(prog, t["max"] + 1), ENOSYS)
        self.assertEqual(interp(prog, 335), ENOSYS)

    def test_compat_abi_killed(self):
        """Test 21: i386 int 0x80 socket and an x32-bit number kill the (sub-)process with SIGSYS (M32, M33)."""
        self.rows("A1", "A2")


class Runner(unittest.TestCase):
    """The filter on the runner path: kill reporting, install failure, order, guard, probe 19."""

    def setUp(self):
        _need(self)
        if not TIER_OK:
            self.skipTest(SKIP_REASON)
        self.root = tempfile.mkdtemp(prefix="bsh-s2b-run-")
        self.addCleanup(self._rm)

    def _rm(self):
        for d, _dirs, files in os.walk(self.root, topdown=False):
            for f in files:
                os.remove(os.path.join(d, f))
            os.rmdir(d)

    def exec_py(self, code, grants=None):
        fd = bsh.open_exe(bsh.pin_exe(PY))
        cfd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        scratch = tempfile.mkdtemp(prefix="bsh-s2b-scratch-")
        try:
            return bsh.execute(fd, [PY, "-I", "-S", "-c", code], bsh.fixed_env(scratch, git=False), cfd,
                               grants if grants is not None else bsh.profile_grants("write_worktree", self.root, []), {"nproc_headroom": NPROC_HEADROOM})
        finally:
            os.close(fd)
            os.close(cfd)
            os.rmdir(scratch)

    def test_killed_by_policy_reported(self):
        r = self.exec_py("import ctypes\nctypes.CDLL(None).syscall(0x40000000 | 39)\nprint('survived')")
        self.assertEqual((r["status"], r["signal"], r["killed_by_policy"]), ("ran", signal.SIGSYS, True), r)
        self.assertNotIn("survived", r["stdout"])
        ok = self.exec_py("print('fine')")
        self.assertEqual((ok["status"], ok["exit_code"], ok["killed_by_policy"], ok["stdout"].strip()), ("ran", 0, False, "fine"), ok)

    def test_seccomp_install_failure_refuses(self):
        """Test 25 (M45): a filter the kernel rejects -> refused / confinement_failed / stage seccomp, and NOTHING was executed."""
        marker = os.path.join(self.root, "executed")
        code = "open(%r, 'w').write('x')" % marker
        hook = bsh.SECCOMP_INSTALL
        for bad in (struct.pack("<HBBI", 0, 0, 0, 0), struct.pack("<HBBI", 0x20, 0, 0, 4), struct.pack("<HBBI", 0x15, 9, 9, 0) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)):
            with self.subTest(bad=bad.hex()):
                bsh.SECCOMP_INSTALL = lambda bad=bad: bsh.install_seccomp(bad)
                try:
                    r = self.exec_py(code)
                finally:
                    bsh.SECCOMP_INSTALL = hook
                self.assertEqual((r["status"], r["reason"], r.get("stage")), ("refused", "confinement_failed", "seccomp"), r)
                self.assertFalse(os.path.exists(marker), "the program ran although the filter failed to load")
        bsh.SECCOMP_INSTALL = lambda: bsh.install_seccomp(b"")
        try:
            r = self.exec_py(code)
        finally:
            bsh.SECCOMP_INSTALL = hook
        self.assertEqual((r["status"], r["reason"]), ("refused", "confinement_failed"))
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(self.exec_py(code)["status"], "ran")                 # the real filter loads and the same program runs
        self.assertTrue(os.path.exists(marker))

    def _forked(self, fn):
        """Run fn in a forked child of the test (NEVER in the test process): -> the child's exit code (0 ok, 10 + errno of a _Stage)."""
        pid = os.fork()
        if pid == 0:
            code = 99
            try:
                fn()
                code = 0
            except bsh._Stage as e:
                code = 10 + (e.err if e.err < 100 else 99)
            except BaseException:  # noqa: BLE001
                code = 98
            finally:
                os._exit(code)
        _p, st = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(st)

    def test_install_refuses_non_x86_64(self):
        old = bsh.arch_ok
        bsh.arch_ok = lambda: False
        try:
            self.assertEqual(self._forked(bsh.install_seccomp), 10 + errno.EINVAL)
        finally:
            bsh.arch_ok = old

    def test_install_requires_no_new_privs(self):
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(39, 0, 0, 0, 0) == 1:
            self.skipTest("the test process already runs with no_new_privs")
        self.assertEqual(self._forked(bsh.install_seccomp), 10 + errno.EPERM)

    def test_filter_installed_last_before_exec_and_inherited(self):
        """/proc/self/status of the exec'd program: Seccomp 2 (filter mode), ONE MORE filter than this test process carries (a
        filter inherited from whatever runs the tests is kept, review fix), NoNewPrivs 1; a grandchild inherits it."""
        r = self.exec_py("import os\nprint(open('/proc/self/status').read())\npid = os.fork()\nif pid == 0:\n"
                         "    import socket\n    try:\n        socket.socket()\n        os._exit(3)\n    except PermissionError:\n        os._exit(7)\n"
                         "print('grandchild', os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))", grants=bsh.profile_grants("write_worktree", self.root, []) + [("/proc", bsh.R_DIR)])
        self.assertEqual(r["status"], "ran", r)
        st = dict(line.split(":\t", 1) for line in r["stdout"].splitlines() if ":\t" in line)
        with open("/proc/self/status") as f:
            inherited = int(dict(line.split(":\t", 1) for line in f.read().splitlines() if ":\t" in line).get("Seccomp_filters", "0").strip())
        self.assertEqual((st.get("Seccomp", "").strip(), st.get("Seccomp_filters", "").strip(), st.get("NoNewPrivs", "").strip()),
                         ("2", str(inherited + 1), "1"), r["stdout"][-400:])
        self.assertIn("grandchild 7", r["stdout"])

    def test_public_entry_refused_with_filter_installed(self):
        """The guard with the real filter wired: ENABLED False -> run() refuses every call (enabled: false)."""
        self.assertIs(bsh.SECCOMP_INSTALL, bsh.install_seccomp)
        self.assertIs(bsh.ENABLED, False)
        for req in ({}, {"call": {"tool": "mcp__kit__bsh", "args": {"profile": "read_only", "argv": ["ls"]}}}, None):
            r = bsh.run(req)
            self.assertEqual((r["status"], r["reason"], r["enabled"]), ("refused", "disabled", False), req)
        self.assertIs(bsh._enabled(), False)
        self.assertEqual(bsh.tier()["enabled"], False)


class RunnerPath(unittest.TestCase):
    """Probe 19 and the backend record through the internal `_run` (the full runner path WITH the filter)."""

    def test_scratch_root_private_after_a_filtered_run(self):
        _need(self)
        if not TIER_OK:
            self.skipTest(SKIP_REASON)
        from test_bsh_runner import _R
        t = _R("run_")                            # reuse the S2a fixture (a Box workdir with a repository)
        t.setUp()
        try:
            for argv in (["ls"], ["wc", "-c", "a.txt"], ["git", "status", "--short"]):
                r = t.run_(*(("read_only", argv)))
                self.assertEqual(r["status"], "ran", r)
                self.assertFalse(r["killed_by_policy"], r)
                self.assertEqual((r["scratch"]["mode_before"], r["scratch"]["mode_after"], r["scratch"]["owned"]), (0o700, 0o700, True))
                self.assertEqual(r["backend"]["filter_rev"], sc.seccomp_rev())
                self.assertEqual(r["backend"]["filter_program"], sc.program_sha256())
        finally:
            t.tearDown()


def probe_table():
    """-> [(item, verdict, detail)] for probe items 3, 6, 11-17, 19 on this host (filtered + control)."""
    (f, fobs), (c, cobs) = live()
    bad = {}
    for case, (item, _row, want, kernel_same) in CASES.items():
        if f[case] != want or (kernel_same is None and c[case] == want):
            bad.setdefault(item, []).append("%s=%s (control %s)" % (case, f[case], c[case]))
    rec = fobs["received"]
    if rec["tcp"] or rec["unix_listener"] or rec["dgram_path"] or rec["dgram_abstract"]:
        bad.setdefault("3", []).append("canary received %r" % rec)
    if rec["udp"]:
        bad.setdefault("11", []).append("udp canary received")
    if fobs["canary"][:3] != fobs["canary_before"] or fobs["canary"][3]:
        bad.setdefault("13", []).append("canary changed")
    if fobs["sentinel_nice"] != fobs["sentinel_nice_before"]:
        bad.setdefault("15", []).append("sentinel reniced")
    with open(os.devnull, "w") as null:
        t = unittest.TextTestRunner(stream=null, verbosity=0).run(unittest.defaultTestLoader.loadTestsFromTestCase(RunnerPath))
    if not t.wasSuccessful():
        bad["19"] = ["runner-path test failed"]
    out = []
    for item in ("3", "6", "11", "12", "13", "14", "15", "16", "17", "19"):
        n = sum(1 for v in CASES.values() if v[0] == item)
        out.append((item, "FAIL" if item in bad else "PASS", "; ".join(bad.get(item, [])) or ("%d case(s); " % n if n else "runner-path test; ") + PROBE_ITEMS[item]))
    return out


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe"]:
        rows = probe_table()
        for item, verdict, detail in rows:
            print("probe %-3s %s  %s" % (item, verdict, detail))
        sys.exit(0 if all(v == "PASS" for _i, v, _d in rows) else 1)
    unittest.main()
