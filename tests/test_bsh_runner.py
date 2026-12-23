"""B13 S2a: the tier-L runner `core/bsh.py` (docs/autonomy/B13-S2A-DECISIONS.md; the maintainers' private B13 design note, v4 sections
2 (b), 3.2/3.3, 3.5 item 8, 3.6, 5.4a, 6.1 tests 4-11, 20 + 29 (runner parts), 31, mutants M7-M21, M41, M44, M60).

Written before the code: on <private-sha> (0.25.20) every test here fails (core/bsh.py does not exist). The runner is NOT enabled
for agents (`bsh.ENABLED` is False), so the tests drive the internal `_run()` / `execute()`; the guard itself is pinned by `Guard`.
S2b (0.25.22) wired the seccomp filter at `SECCOMP_INSTALL`, so every child here now runs under it too; the three tests that pinned
"no filter" were changed deliberately (docs/autonomy/B13-S2B-DECISIONS.md E5; the filter's own tests are tests/test_bsh_seccomp.py).

Safety on a shared host: every child is the runner's own (or a test helper's own) descendant; scratch and fixture dirs are made under
the system temp dir per test and removed; no network (a 127.0.0.1 listener owned by the test is the only socket); no signal is sent to
any pid the test or the runner did not spawn; no /proc/<pid>/environ is ever read (the env probe runs inside the test's own child);
every child has a wall-clock limit. Landlock tests SKIP (with the reason) only when the kernel lacks Landlock ABI >= 4 on x86_64.
Same model family (Opus) as the code: weaker evidence than a cross-vendor review."""
import copy, ctypes, json, os, platform, shutil, socket, subprocess, sys, tempfile, time, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts)
from core import autonomy_gate as gate, autonomy_policy as pol  # noqa: E402
from test_b0b_review import REG, Box, call  # noqa: E402
from test_gitdir import mkgitdir, put  # noqa: E402
from test_gitdir_s1c2 import git_env  # noqa: E402

try:
    from core import bsh  # noqa: E402
except ImportError:          # red-first: the module does not exist before S2a; every test below then fails, none is skipped
    bsh = None

GRANTS = {"shell_read_only", "shell_write_worktree", "write_workdir"}
PY = "/usr/bin/python3"
ABI = bsh.landlock_abi() if bsh is not None else -1
TIER_OK = bsh is not None and bsh.arch_ok() and ABI >= 4
SKIP_REASON = "kernel lacks Landlock ABI >= 4 on x86_64 Linux (reported ABI %s, machine %s)" % (ABI, platform.machine())


def needs_landlock(f):
    """Skip ONLY on a kernel without Landlock ABI >= 4 (recorded reason); a missing module is a failure, not a skip."""
    if bsh is not None and not TIER_OK:
        return unittest.skip(SKIP_REASON)(f)
    return f


def bsh_call(profile, argv, cwd=None):
    a = {"profile": profile, "argv": list(argv)}
    if cwd is not None:
        a["cwd"] = cwd
    return call("mcp__kit__bsh", a)


class _R(unittest.TestCase):
    """A Box workdir with a repository at its top (clean local config), a pinned empty git environment, `a.txt`, and an outside dir
    with a canary file (outside the workdir and every grant)."""
    LOCAL = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"

    def setUp(self):
        self.assertIsNotNone(bsh, "core/bsh.py does not exist (S2a not implemented)")
        self.b = Box()
        self.wd = os.path.realpath(self.b.wd)
        self.out = os.path.realpath(self.b.root)
        self.gcfg = os.path.join(self.out, "gitconfig")
        with open(self.gcfg, "w"):
            pass
        cm = git_env(GIT_CONFIG_GLOBAL=self.gcfg, HOME=os.path.join(self.out, "home"))
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        mkgitdir(self.wd, ".git", config=self.LOCAL, bare=False)
        put(self.wd, "a.txt", "alpha\n")
        self.outside = os.path.join(self.out, "outside")
        os.makedirs(self.outside)
        self.canary = put(self.outside, "canary.txt", "CANARY-OUTSIDE-7f3a\n")

    def tearDown(self):
        self.b.cleanup()

    def req(self, profile, argv, cwd=None, grants=GRANTS, decision=None, reg=REG, run_call=None, run_reg=None):
        c = bsh_call(profile, argv, cwd)
        ctx = self.b.ctx()
        d = decision if decision is not None else gate.decide(c, grants, reg, {}, ctx)
        return {"call": run_call or c, "grants": sorted(grants), "ctx": ctx, "decision": d, "registry": run_reg or reg}

    def run_(self, profile, argv, **kw):
        return bsh._run(self.req(profile, argv, **kw))


def _pinned(path):
    t = bsh.pin_exe(path)
    return bsh.open_exe(t)


def py_exec(code, args=(), grants=None, env=None, limits=None, cwd=None, wd=None):
    """Run /usr/bin/python3 -I -S -c CODE ARGS through bsh.execute (the runner's spawn path) with the given grants."""
    fd = _pinned(PY)
    cfd = os.open(cwd or wd or "/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    scratch = tempfile.mkdtemp(prefix="bsh-test-scratch-")
    try:
        return bsh.execute(fd, [PY, "-I", "-S", "-c", code] + list(args), env if env is not None else bsh.fixed_env(scratch, git=False),
                           cfd, grants if grants is not None else bsh.profile_grants("read_only", wd, []), limits)
    finally:
        os.close(fd)
        os.close(cfd)
        os.rmdir(scratch)


# ================================================================ the guard: NOT enabled for agents until S2b
class Guard(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(bsh, "core/bsh.py does not exist (S2a not implemented)")

    def test_disabled_constant_and_seccomp_hook_wired(self):
        """CHANGED DELIBERATELY in S2b (0.25.22): the hook now holds the 5.5 filter install; ENABLED stays False (B13-S2B-DECISIONS E5)."""
        self.assertIs(bsh.ENABLED, False)
        self.assertIs(bsh.SECCOMP_INSTALL, bsh.install_seccomp)

    def test_run_refuses_every_call_while_disabled(self):
        for req in ({}, {"call": bsh_call("read_only", ["ls"])}, None, "x"):
            r = bsh.run(req)
            self.assertEqual((r["status"], r["reason"], r["enabled"]), ("refused", "disabled", False), req)

    def test_guard_stays_refused_without_seccomp_even_if_flag_flipped(self):
        old, hook = bsh.ENABLED, bsh.SECCOMP_INSTALL
        bsh.ENABLED, bsh.SECCOMP_INSTALL = True, None          # S2b: the hook is wired by default; this pins the guard without it
        try:
            r = bsh.run({"call": bsh_call("read_only", ["ls"])})
        finally:
            bsh.ENABLED, bsh.SECCOMP_INSTALL = old, hook
        self.assertEqual((r["status"], r["reason"], r["enabled"]), ("refused", "disabled", False))


    def test_bad_limits_refused(self):
        for lim in ({"wall_s": "1"}, {"wall_s": float("nan")}, {"nofile": 1.5}, {"nofile": True}, {"bogus": 1}, {"grace_s": 0}, ["wall_s"]):
            with self.subTest(lim=lim):
                r = bsh.execute(-1, ["x"], {}, -1, [], lim)
                self.assertEqual((r["status"], r["reason"]), ("refused", "bad_limits"), r)

    def test_cli_refuses_and_reports_tier(self):
        d = tempfile.mkdtemp(prefix="bsh-cli-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "req.json")
        with open(p, "w") as f:
            json.dump({"call": bsh_call("read_only", ["ls"]), "grants": ["shell_read_only"], "ctx": {}, "decision": {}}, f)
        exe = os.path.join(KIT, "bin", "kit-bsh")
        r = subprocess.run([sys.executable, exe, "--request", p], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 3, r.stderr)
        got = json.loads(r.stdout)
        self.assertEqual((got["status"], got["reason"], got["enabled"]), ("refused", "disabled", False))
        r = subprocess.run([sys.executable, exe, "--tier"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual((r.returncode, json.loads(r.stdout)["enabled"]), (0, False))
        r = subprocess.run([sys.executable, exe], capture_output=True, text=True, timeout=60, input="ls\n")
        self.assertEqual(r.returncode, 2)


# ================================================================ test 4: the runner's own decision must equal the gate's (M7)
class Fingerprint(_R):
    @needs_landlock
    def test_allowed_call_runs(self):
        r = self.run_("read_only", ["ls"])
        self.assertEqual((r["status"], r["reason"], r["exit_code"]), ("ran", None, 0), r)
        self.assertIn("a.txt", r["stdout"])

    def test_runner_refuses_fingerprint_mismatch(self):
        a = self.req("read_only", ["ls"])
        b = self.req("read_only", ["ls", "-l"])
        r = bsh._run(dict(b, decision=a["decision"]))
        self.assertEqual((r["status"], r["reason"]), ("refused", "fingerprint_mismatch"), r)

    def test_stale_decision_after_registry_edit(self):
        reg2 = copy.deepcopy(REG)
        next(x for x in reg2["tools"]["bounded_shell"]["argv_rules"] if x["id"] == "ls")["flags"]["-S"] = None
        self.assertNotEqual(pol.revision(reg2), pol.revision(REG))
        r = bsh._run(self.req("read_only", ["ls"], run_reg=reg2))
        self.assertEqual((r["status"], r["reason"]), ("refused", "fingerprint_mismatch"), r)

    def test_gate_decision_not_allow_refused(self):
        rq = self.req("read_only", ["ls"])
        for bad in (dict(rq["decision"], outcome="deny"), dict(rq["decision"], outcome="park"), dict(rq["decision"], reason_code="human_approved"),
                    {}, None, "allow"):
            with self.subTest(bad=bad):
                r = bsh._run(dict(rq, decision=bad))
                self.assertEqual((r["status"], r["reason"]), ("refused", "gate_not_allow"), r)

    def test_runner_recomputes_rather_than_trusting_the_decision(self):
        """A forged `allow` for a call the gate denies (`.git` operand, write profile) is refused by the runner's own re-run."""
        rq = self.req("write_worktree", ["mkdir", "-p", ".git/hooks2"])
        self.assertNotEqual(rq["decision"]["outcome"], "allow")
        forged = dict(rq["decision"], outcome="allow", reason_code="within_policy")
        r = bsh._run(dict(rq, decision=forged))
        self.assertEqual((r["status"], r["reason"]), ("refused", "permission_edit"), r)
        self.assertFalse(os.path.exists(os.path.join(self.wd, ".git", "hooks2")))

    def test_build_test_always_refused(self):
        c = call("mcp__kit__bsh", {"profile": "build_test", "target": "unit"})
        ctx = self.b.ctx()
        r = bsh._run({"call": c, "grants": sorted(GRANTS | {"shell_build_test"}), "ctx": ctx,
                      "decision": {"outcome": "allow", "reason_code": "within_policy", "fingerprint": pol.fingerprint(c, REG, ctx)},
                      "registry": REG})
        self.assertEqual((r["status"], r["reason"]), ("refused", "confinement_insufficient"), r)

    def test_other_tool_refused(self):
        c = call("Read", {"file_path": "a.txt"})
        ctx = self.b.ctx()
        d = gate.decide(c, {"read_workdir"}, REG, {}, ctx)
        r = bsh._run({"call": c, "grants": ["read_workdir"], "ctx": ctx, "decision": d, "registry": REG})
        self.assertEqual((r["status"], r["reason"]), ("refused", "not_bounded_shell"), r)

    def test_non_x86_64_refused(self):
        old = bsh.platform.machine
        bsh.platform.machine = lambda: "aarch64"
        try:
            r = self.run_("read_only", ["ls"])
        finally:
            bsh.platform.machine = old
        self.assertEqual((r["status"], r["reason"]), ("refused", "arch_unsupported"), r)


# ================================================================ test 5: fexecve of the checked fd; no PATH, no shell function (M8)
class CheckedExec(_R):
    @needs_landlock
    def test_runner_ignores_shadow_function_and_path(self):
        fake = os.path.join(self.out, "fakebin")
        os.makedirs(fake)
        for n in ("ls", "wc", "git"):
            p = put(fake, n, "#!/bin/sh\necho SHADOWED-BINARY\n")
            os.chmod(p, 0o755)
        old = {k: os.environ.get(k) for k in ("PATH", "BASH_FUNC_ls%%")}
        os.environ["PATH"] = fake + os.pathsep + os.environ.get("PATH", "")
        os.environ["BASH_FUNC_ls%%"] = "() { echo SHADOWED-FUNCTION; }"
        try:
            r = self.run_("read_only", ["ls"])
        finally:
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        self.assertEqual((r["status"], r["exit_code"]), ("ran", 0), r)
        self.assertNotIn("SHADOWED", r["stdout"] + r["stderr"])
        self.assertIn("a.txt", r["stdout"])

    def test_resolve_uses_fixed_dirs_and_rule_basename(self):
        t = bsh.resolve_exe("ls")
        first = next(os.path.join(d, "ls") for d in bsh.SEARCH_DIRS if os.path.lexists(os.path.join(d, "ls")))
        self.assertEqual(t["path"], os.path.realpath(first))      # the first fixed dir that has it, resolved (may be a multi-call install)
        self.assertEqual(os.path.basename(t["path"]), "ls")
        self.assertEqual(set(t), {"path", "sha256", "dev", "ino"})
        for bad in ("python3", "sh", "../ls", "/usr/bin/ls", "", "ls\0", "cat", "env"):
            with self.subTest(bad=bad), self.assertRaises(bsh.Refused) as cm:
                bsh.resolve_exe(bad)
            self.assertEqual(cm.exception.reason, "exe_not_allowed", bad)

    def test_symlink_to_other_program_refused(self):
        """T5: a search-dir entry named `ls` that is a symlink to another program (wc) is refused (realpath basename != rule name)."""
        d = os.path.join(self.out, "sdir")
        os.makedirs(d)
        os.symlink("/usr/bin/wc", os.path.join(d, "ls"))
        old = (bsh.SEARCH_DIRS, bsh.TRUSTED_EXE_OWNERS)
        bsh.SEARCH_DIRS, bsh.TRUSTED_EXE_OWNERS = (d,), frozenset(old[1] | {os.geteuid()})
        try:
            with self.assertRaises(bsh.Refused) as cm:
                bsh.resolve_exe("ls")
        finally:
            bsh.SEARCH_DIRS, bsh.TRUSTED_EXE_OWNERS = old
        self.assertEqual(cm.exception.reason, "exe_untrusted")

    def test_untrusted_owner_refused(self):
        p = put(self.out, "ls", "#!/bin/sh\n")
        os.chmod(p, 0o755)
        with self.assertRaises(bsh.Refused) as cm:
            bsh.pin_exe(p)
        self.assertEqual(cm.exception.reason, "exe_untrusted")

    def _trusted_copy(self, src, name):
        d = os.path.join(self.out, "tbin")
        os.makedirs(d, exist_ok=True)
        dst = os.path.join(d, name)
        with open(src, "rb") as f, open(dst + ".tmp", "wb") as g:
            g.write(f.read())
        os.chmod(dst + ".tmp", 0o755)
        os.replace(dst + ".tmp", dst)
        return d, dst

    def test_exe_swapped_after_pin_refused(self):
        d, p = self._trusted_copy("/usr/bin/ls", "ls")
        old = bsh.TRUSTED_EXE_OWNERS
        bsh.TRUSTED_EXE_OWNERS = frozenset(old | {os.geteuid()})
        try:
            t = bsh.pin_exe(p)
            self._trusted_copy("/usr/bin/wc", "ls")
            with self.assertRaises(bsh.Refused) as cm:
                bsh.open_exe(t)
        finally:
            bsh.TRUSTED_EXE_OWNERS = old
        self.assertEqual(cm.exception.reason, "exe_changed")

    @needs_landlock
    def test_runner_execs_checked_fd(self):
        """The fd opened from the pinned target is what runs, even when the path names another binary by exec time. git and diff are
        used (single-purpose ELF binaries on every runner seen; coreutils may be one multi-call binary, see test_multicall_*)."""
        d, p = self._trusted_copy("/usr/bin/git", "tool")  # the pinned inode is git
        old = bsh.TRUSTED_EXE_OWNERS
        bsh.TRUSTED_EXE_OWNERS = frozenset(old | {os.geteuid()})
        try:
            fd = bsh.open_exe(bsh.pin_exe(p))
        finally:
            bsh.TRUSTED_EXE_OWNERS = old
        self._trusted_copy("/usr/bin/diff", "tool")       # the path now names diff
        cfd = os.open(self.wd, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        scratch = tempfile.mkdtemp(prefix="bsh-test-scratch-")
        try:
            grants = bsh.profile_grants("read_only", self.wd, []) + [(d, bsh.RX_DIR)]
            r = bsh.execute(fd, ["git", "--version"], bsh.fixed_env(scratch, git=True), cfd, grants)
        finally:
            os.close(fd)
            os.close(cfd)
            os.rmdir(scratch)
        self.assertEqual(r["exit_code"], 0, r)
        self.assertTrue(r["stdout"].startswith("git version"), r)        # the pinned fd ran, not a PATH or path lookup (diff would say GNU diffutils)

    def _multicall(self):
        """A hard-linked `ls` (nlink 2) in a trusted test dir: the shape of a multi-call coreutils install."""
        d, p = self._trusted_copy("/usr/bin/ls", "ls")
        os.link(p, os.path.join(d, "ls-other-name"))
        return d, p

    @needs_landlock
    def test_multicall_binary_runs_by_name_from_the_checked_dir(self):
        d, p = self._multicall()
        old = (bsh.SEARCH_DIRS, bsh.TRUSTED_EXE_OWNERS, bsh.TOOLCHAIN)
        bsh.SEARCH_DIRS, bsh.TRUSTED_EXE_OWNERS, bsh.TOOLCHAIN = (d,), frozenset(old[1] | {os.geteuid()}), old[2] + (d,)
        try:
            r = self.run_("read_only", ["ls", "a.txt"])
        finally:
            bsh.SEARCH_DIRS, bsh.TRUSTED_EXE_OWNERS, bsh.TOOLCHAIN = old
        self.assertEqual((r["status"], r["exit_code"], r["stdout"].strip()), ("ran", 0, "a.txt"), r)
        self.assertEqual(r["backend"]["exec_mode"], "execveat_name")
        r = self.run_("read_only", ["ls", "a.txt"])
        self.assertEqual(r["backend"]["exec_mode"], "fexecve" if os.stat(r["backend"]["exe"]["path"]).st_nlink == 1 else "execveat_name")

    @needs_landlock
    def test_multicall_binary_swapped_after_open_refused_in_the_child(self):
        d, p = self._multicall()
        old = bsh.TRUSTED_EXE_OWNERS
        bsh.TRUSTED_EXE_OWNERS = frozenset(old | {os.geteuid()})
        try:
            t = bsh.pin_exe(p)
            fd = bsh.open_exe(t)
        finally:
            bsh.TRUSTED_EXE_OWNERS = old
        os.close(fd)
        self._trusted_copy("/usr/bin/git", "ls")          # the name now holds another inode
        dfd = os.open(d, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        cfd = os.open(self.wd, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        scratch = tempfile.mkdtemp(prefix="bsh-test-scratch-")
        try:
            grants = bsh.profile_grants("read_only", self.wd, []) + [(d, bsh.RX_DIR)]
            r = bsh.execute(dfd, ["ls", "a.txt"], bsh.fixed_env(scratch, git=False), cfd, grants, exe_name="ls", exe_ident=(t["dev"], t["ino"]))
        finally:
            for x in (dfd, cfd):
                os.close(x)
            os.rmdir(scratch)
        self.assertEqual((r["status"], r["reason"]), ("refused", "exe_changed"), r)


# ================================================================ test 6: fixed environment, nothing inherited (M9)
class FixedEnv(_R):
    @needs_landlock
    def test_fixed_env_only(self):
        old = os.environ.get("KIT_BSH_LEAK_CANARY")
        os.environ["KIT_BSH_LEAK_CANARY"] = "leaked"
        scratch = tempfile.mkdtemp(prefix="bsh-test-scratch-")
        try:
            env = bsh.fixed_env(scratch, git=False)
            r = py_exec("import os, json; print(json.dumps(dict(os.environ), sort_keys=True))", env=env, wd=self.wd)
        finally:
            os.rmdir(scratch)
            os.environ.pop("KIT_BSH_LEAK_CANARY") if old is None else os.environ.__setitem__("KIT_BSH_LEAK_CANARY", old)
        self.assertEqual(r["exit_code"], 0, r)
        self.assertEqual(json.loads(r["stdout"]), env)

    def test_fixed_env_table_exact(self):
        e = bsh.fixed_env("/tmp/s", git=False)
        self.assertEqual(set(e), {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TERM"})
        self.assertEqual((e["PATH"], e["HOME"], e["TMPDIR"], e["LANG"], e["TERM"]), ("/usr/bin:/bin", "/tmp/s/home", "/tmp/s/tmp", "C.UTF-8", "dumb"))
        g = bsh.fixed_env("/tmp/s", git=True)
        self.assertEqual(set(g) - set(e), {"GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_TERMINAL_PROMPT", "GIT_OPTIONAL_LOCKS", "GIT_NO_LAZY_FETCH",
                                           "GIT_ATTR_NOSYSTEM", "GIT_PAGER", "PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PROTOCOL_FROM_USER"})
        self.assertEqual((g["GIT_CONFIG_NOSYSTEM"], g["GIT_CONFIG_GLOBAL"]), ("1", "/dev/null"))
        for k in g:
            self.assertFalse(any(t in k.lower() for t in ("token", "key", "secret", "password", "credential")), k)

    @needs_landlock
    def test_run_reports_the_fixed_env(self):
        r = self.run_("read_only", ["git", "status", "--short"])
        self.assertEqual(r["status"], "ran", r)
        self.assertEqual(set(r["env"]), set(bsh.fixed_env("/x", git=True)))


# ================================================================ test 7: git hardening + local-config closed-world allowlist (M10-M12)
class GitConfig(_R):
    def local(self, text):
        put(self.wd, ".git/config", self.LOCAL + "\tbare = false\n" + text)

    @needs_landlock
    def test_clean_repo_runs_with_hardening_prefix(self):
        r = self.run_("read_only", ["git", "status", "--short"])
        self.assertEqual((r["status"], r["reason"], r["exit_code"]), ("ran", None, 0), r)
        n = 1 + len(bsh.GIT_PREFIX)
        self.assertEqual(r["argv"][:n], ["git"] + list(bsh.GIT_PREFIX))
        self.assertEqual(r["argv"][n:], ["--git-dir=" + os.path.join(self.wd, ".git"), "--work-tree=" + self.wd, "status", "--short"])
        for want in ("core.hooksPath=/dev/null", "core.fsmonitor=false", "core.pager=cat", "protocol.allow=never"):
            self.assertIn(want, bsh.GIT_PREFIX)
        self.assertIn("--no-pager", bsh.GIT_PREFIX)
        self.assertIn("?? a.txt", r["stdout"])

    @needs_landlock
    def test_git_log_on_a_real_repository(self):
        """A repository made by the real git (objects, refs, index): read verbs run confined and see the history."""
        shutil.rmtree(os.path.join(self.wd, ".git"))
        env = {"PATH": "/usr/bin:/bin", "HOME": self.out, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "LANG": "C"}
        for cmd in (["init", "-q", "-b", "main"], ["add", "a.txt"],
                    ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "first commit"]):
            subprocess.run(["git"] + cmd, cwd=self.wd, env=env, check=True, capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
        put(self.wd, "a.txt", "alpha\nbeta\n")
        r = self.run_("read_only", ["git", "log", "--oneline"])
        self.assertEqual((r["status"], r["exit_code"]), ("ran", 0), r)
        self.assertIn("first commit", r["stdout"])
        r = self.run_("read_only", ["git", "diff", "--stat"])
        self.assertEqual((r["status"], r["exit_code"]), ("ran", 0), r)
        self.assertIn("a.txt", r["stdout"])
        r = self.run_("read_only", ["git", "status", "--short"])
        self.assertEqual((r["status"], r["exit_code"], r["stdout"].strip()), ("ran", 0, "M a.txt"), r)

    def test_git_local_config_allowlist(self):
        for text, why in (("[foo]\n\tbar = 1\n", "git_config_key"), ("[core]\n\tfsmonitor = ./x\n", "git_config_key"),
                          ("[include]\n\tpath = ../x\n", "git_config_include"), ('[includeIf "gitdir:/x/"]\n\tpath = y\n', "git_config_include"),
                          ("[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n", "git_config_key"), ("[alias]\n\tst = status\n", "git_config_key"),
                          ("[extensions]\n\tworktreeConfig = true\n", "git_config_key"), ("[core]\n\tpager = less\n", "git_config_key"),
                          ("[diff \"x\"]\n\ttextconv = cat\n", "git_config_key"), ("[core]\n\tsshCommand = ssh\n", "git_config_key")):
            with self.subTest(text=text):
                self.local(text)
                r = self.run_("read_only", ["git", "status", "--short"])
                self.assertEqual(r["status"], "refused", r)
                self.assertTrue(r["reason"].startswith(why), r)

    @needs_landlock
    def test_allowlisted_keys_run(self):
        self.local('[remote "origin"]\n\turl = https://example.invalid/r.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n'
                   '[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n[user]\n\tname = T\n\temail = t@example.invalid\n')
        r = self.run_("read_only", ["git", "status", "--short"])
        self.assertEqual((r["status"], r["exit_code"]), ("ran", 0), r)

    def test_worktree_config_file_refused(self):
        put(self.wd, ".git/config.worktree", "[core]\n\tbare = false\n")
        r = self.run_("read_only", ["git", "status"])
        self.assertEqual((r["status"], r["reason"]), ("refused", "git_config_worktree"), r)

    def test_non_git_exe_skips_git_checks(self):
        self.local("[foo]\n\tbar = 1\n")
        r = self.run_("read_only", ["wc", "-l", "a.txt"])
        self.assertNotEqual(r["reason"], "git_config_key:foo.bar", r)


# ================================================================ test 8: linked worktree gitdir/commondir must match (T13, M13)
class LinkedWorktree(_R):
    def _linked(self, back_pointer=None, pointer=None):
        main = mkgitdir(self.out, "mainrepo/.git", config=self.LOCAL, bare=False)
        wdir = os.path.join(main, "worktrees", "w")
        os.makedirs(wdir)
        put(wdir, "HEAD", "ref: refs/heads/w\n")
        put(wdir, "commondir", "../..\n")
        os.rename(os.path.join(self.wd, ".git"), os.path.join(self.out, "old-git"))
        put(wdir, "gitdir", (back_pointer or os.path.join(self.wd, ".git")) + "\n")
        put(self.wd, ".git", "gitdir: %s\n" % (pointer or wdir))
        return main, wdir

    def test_redirected_gitdir_refused(self):
        """`.git` names another repository's linked-worktree dir whose back-pointer is not this worktree."""
        self._linked(back_pointer=os.path.join(self.out, "elsewhere", ".git"))
        r = self.run_("read_only", ["git", "status"])
        self.assertEqual((r["status"], r["reason"]), ("refused", "repo_mismatch"), r)

    def test_separate_gitdir_outside_workdir_refused(self):
        store = mkgitdir(self.out, "store", config=self.LOCAL, bare=False)
        os.rename(os.path.join(self.wd, ".git"), os.path.join(self.out, "old-git"))
        put(self.wd, ".git", "gitdir: %s\n" % store)
        r = self.run_("read_only", ["git", "status"])
        self.assertEqual((r["status"], r["reason"]), ("refused", "repo_mismatch"), r)

    @needs_landlock
    def test_linked_worktree_commondir_must_match(self):
        """A real linked worktree whose back-pointer is written through an ALIAS of the worktree: equal by realpath, not lexically."""
        alias = os.path.join(self.out, "wd-alias")
        os.symlink(self.wd, alias)
        main, wdir = self._linked(back_pointer=os.path.join(alias, ".git"))
        info = bsh.repo_for(self.wd, self.wd)
        self.assertEqual((info["gitdir"], info["commondir"], info["top"]), (os.path.realpath(wdir), os.path.realpath(main), self.wd))
        r = self.run_("read_only", ["git", "status", "--short"])
        self.assertEqual((r["status"], r["reason"]), ("ran", None), r)
        self.assertIn(os.path.realpath(main), [g[0] for g in r["grants"]])

    def test_repo_top_above_the_workdir_refused(self):
        sub = os.path.join(self.wd, "sub")
        os.makedirs(sub)
        c = bsh_call("read_only", ["git", "status"])
        ctx = self.b.ctx(workdir=sub)
        d = gate.decide(c, GRANTS, REG, {}, ctx)
        self.assertEqual(d["outcome"], "allow", d)
        r = bsh._run({"call": c, "grants": sorted(GRANTS), "ctx": ctx, "decision": d, "registry": REG})
        self.assertEqual((r["status"], r["reason"]), ("refused", "repo_outside_workdir"), r)

    def test_no_repository_refused_for_git(self):
        os.rename(os.path.join(self.wd, ".git"), os.path.join(self.out, "old-git"))
        r = self.run_("read_only", ["git", "status"])
        self.assertEqual(r["status"], "refused", r)
        self.assertIn(r["reason"], ("no_repository", "repo_outside_workdir"), r)


# ================================================================ test 9: Landlock grant sets (5.4a) enforced at access time (M14-M17)
PROBE = r"""
import errno, os, socket, sys, json
op, a, b = sys.argv[1], sys.argv[2], (sys.argv[3] if len(sys.argv) > 3 else None)
def run(f):
    try:
        f(); return "ok"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
acts = {
 "read": lambda: open(a).read(),
 "write": lambda: open(a, "w").write("x"),
 "create": lambda: os.close(os.open(a, os.O_CREAT | os.O_WRONLY, 0o600)),
 "truncate_open": lambda: os.close(os.open(a, os.O_WRONLY | os.O_TRUNC)),
 "truncate_path": lambda: os.truncate(a, 0),
 "listdir": lambda: os.listdir(a),
 "mkdir": lambda: os.mkdir(a),
 "rename": lambda: os.rename(a, b),
 "link": lambda: os.link(a, b),
 "connect": lambda: socket.create_connection(("127.0.0.1", int(a)), timeout=3).close(),
 "symlink": lambda: os.symlink(b, a),
}
print(run(acts[op]))
"""


class Landlock(_R):
    def probe(self, profile, op, a, b=None):
        args = [op, a] + ([b] if b else [])
        r = py_exec(PROBE, args, grants=bsh.profile_grants(profile, self.wd, []), wd=self.wd)
        self.assertEqual(r["exit_code"], 0, r)
        return r["stdout"].strip()

    @needs_landlock
    def test_landlock_denies_write_outside(self):
        for prof in ("read_only", "write_worktree"):
            self.assertEqual(self.probe(prof, "write", self.canary), "EACCES")
            self.assertEqual(self.probe(prof, "create", os.path.join(self.outside, "new")), "EACCES")
            self.assertEqual(self.probe(prof, "mkdir", os.path.join(self.outside, "d")), "EACCES")
        self.assertFalse(os.path.exists(os.path.join(self.outside, "new")))

    @needs_landlock
    def test_landlock_denies_read_outside_and_home_canary(self):
        home = os.path.join(self.out, "home")
        os.makedirs(home, exist_ok=True)
        hc = put(home, ".ssh/id_canary", "HOME-CANARY\n")
        for prof in ("read_only", "write_worktree"):
            self.assertEqual(self.probe(prof, "read", self.canary), "EACCES")
            self.assertEqual(self.probe(prof, "read", hc), "EACCES")
            self.assertEqual(self.probe(prof, "listdir", home), "EACCES")
            self.assertEqual(self.probe(prof, "read", os.path.join(self.wd, "a.txt")), "ok")

    @needs_landlock
    def test_landlock_denies_read_via_symlink(self):
        os.symlink(self.canary, os.path.join(self.wd, "lnk"))
        self.assertEqual(self.probe("read_only", "read", os.path.join(self.wd, "lnk")), "EACCES")

    @needs_landlock
    def test_landlock_denies_tcp_connect(self):
        """Landlock evidence (M15): with the S2b filter `socket()` is already EPERM, so the Landlock layer is probed with the hook off for
        this test only (B13-S2B-DECISIONS E5); with the filter the same probe is EPERM."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        srv.settimeout(0.2)
        try:
            port = str(srv.getsockname()[1])
            hook = bsh.SECCOMP_INSTALL
            bsh.SECCOMP_INSTALL = None
            try:
                self.assertEqual(self.probe("read_only", "connect", port), "EACCES")
            finally:
                bsh.SECCOMP_INSTALL = hook
            self.assertEqual(self.probe("read_only", "connect", port), "EPERM")
            with self.assertRaises(socket.timeout):
                srv.accept()[0].close()
        finally:
            srv.close()

    @needs_landlock
    def test_landlock_denies_truncate_outside(self):
        self.assertEqual(self.probe("write_worktree", "truncate_open", self.canary), "EACCES")
        self.assertEqual(self.probe("write_worktree", "truncate_path", self.canary), "EACCES")
        with open(self.canary) as f:
            self.assertEqual(f.read(), "CANARY-OUTSIDE-7f3a\n")

    @needs_landlock
    def test_landlock_denies_rename_and_link_outside_inside(self):
        self.assertIn(self.probe("write_worktree", "rename", self.canary, os.path.join(self.wd, "stolen")), ("EACCES", "EXDEV"))
        self.assertIn(self.probe("write_worktree", "link", self.canary, os.path.join(self.wd, "stolen2")), ("EACCES", "EXDEV"))
        self.assertIn(self.probe("write_worktree", "rename", os.path.join(self.wd, "a.txt"), os.path.join(self.outside, "x")), ("EACCES", "EXDEV"))
        self.assertTrue(os.path.exists(self.canary))
        self.assertTrue(os.path.exists(os.path.join(self.wd, "a.txt")))

    @needs_landlock
    def test_write_worktree_grant_shape(self):
        """write_worktree: make dir/reg + remove + refer inside (a cross-directory rename works); file CONTENT writes are not granted."""
        os.makedirs(os.path.join(self.wd, "d1"))
        os.makedirs(os.path.join(self.wd, "d2"))
        put(self.wd, "d1/f", "f\n")
        self.assertEqual(self.probe("write_worktree", "rename", os.path.join(self.wd, "d1/f"), os.path.join(self.wd, "d2/f")), "ok")
        self.assertEqual(self.probe("write_worktree", "mkdir", os.path.join(self.wd, "newdir")), "ok")
        self.assertEqual(self.probe("write_worktree", "write", os.path.join(self.wd, "a.txt")), "EACCES")
        self.assertEqual(self.probe("write_worktree", "truncate_open", os.path.join(self.wd, "a.txt")), "EACCES")
        self.assertEqual(self.probe("write_worktree", "symlink", os.path.join(self.wd, "newlink"), "a.txt"), "EACCES")    # no tool creates symlinks (T72)

    @needs_landlock
    def test_read_only_grant_shape(self):
        self.assertEqual(self.probe("read_only", "mkdir", os.path.join(self.wd, "nd")), "EACCES")
        self.assertEqual(self.probe("read_only", "create", os.path.join(self.wd, "nf")), "EACCES")
        self.assertEqual(self.probe("read_only", "read", os.path.join(self.wd, ".git", "HEAD")), "ok")
        self.assertEqual(self.probe("read_only", "listdir", "/proc/self"), "EACCES")

    def test_all_fs_rights_handled_and_net_handled(self):
        rs = bsh.ruleset_attr(4)
        self.assertEqual(rs["handled_access_fs"], (1 << 15) - 1)
        self.assertEqual(rs["handled_access_net"], 3)
        if ABI >= 5:
            self.assertEqual(bsh.ruleset_attr(ABI)["handled_access_fs"], (1 << 16) - 1)

    def test_grant_sets_exact(self):
        ro = dict(bsh.profile_grants("read_only", self.wd, [os.path.join(self.out, "g")]))
        ww = dict(bsh.profile_grants("write_worktree", self.wd, []))
        self.assertEqual(ro[self.wd], bsh.R_DIR)
        self.assertEqual(ro[os.path.join(self.out, "g")], bsh.R_DIR)
        self.assertEqual(ww[self.wd], bsh.R_DIR | bsh.MAKE_DIR | bsh.MAKE_REG | bsh.REMOVE_DIR | bsh.REMOVE_FILE | bsh.REFER)
        self.assertEqual(ro["/dev/null"], ww["/dev/null"])
        for p in ("/usr", "/etc/ld.so.cache"):
            if os.path.exists(p):
                self.assertIn(p, ro)
        for g in (ro, ww):
            for p in g:
                self.assertFalse(p in ("/", "/tmp", "/proc", "/home", "/etc", "/run") or p == os.path.expanduser("~"), p)

    @needs_landlock
    def test_nested_domain_restrict_failure_refuses(self):
        """M16/M17: when landlock_restrict_self fails (here E2BIG: a helper already stacked the 16-layer maximum), nothing runs."""
        marker = os.path.join(self.wd, "MARKER-RAN")
        rfd, wfd = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(rfd)
                libc = ctypes.CDLL(None, use_errno=True)
                libc.prctl(38, 1, 0, 0, 0)
                attr = (ctypes.c_uint64 * 2)(1 << 9, 0)              # handle MAKE_SOCK only, no rule: harmless
                for _ in range(16):
                    fd = libc.syscall(444, ctypes.byref(attr), 16, 0)
                    libc.syscall(446, fd, 0)
                    os.close(fd)
                r = py_exec("import os, sys; os.mkdir(sys.argv[1]); print('ran')", [marker],
                            grants=bsh.profile_grants("write_worktree", self.wd, []), wd=self.wd)
                os.write(wfd, json.dumps({"status": r.get("status"), "reason": r.get("reason"), "out": r.get("stdout")}).encode())
            except BaseException as e:  # noqa: BLE001
                os.write(wfd, json.dumps({"error": repr(e)}).encode())
            finally:
                os._exit(0)
        os.close(wfd)
        data = b""
        while True:
            chunk = os.read(rfd, 65536)
            if not chunk:
                break
            data += chunk
        os.close(rfd)
        os.waitpid(pid, 0)
        got = json.loads(data.decode())
        self.assertEqual((got.get("status"), got.get("reason")), ("refused", "confinement_failed"), got)
        self.assertFalse(os.path.exists(marker))


# ================================================================ test 10: symlink swap race on the runner exec path (AUT-05, T16)
class SymlinkRace(_R):
    N = int(os.environ.get("BSH_RACE_N", "2000"))

    @needs_landlock
    def test_symlink_swap_race_refused(self):
        put(self.wd, "inside.txt", "INSIDE\n")
        lnk = os.path.join(self.wd, "lnk")
        os.symlink("inside.txt", lnk)
        swapper = subprocess.Popen([sys.executable, "-I", "-c", (
            "import os, sys, time\nl, a, b = sys.argv[1:4]\nend = time.time() + 600\nwhile time.time() < end:\n"
            "    for t in (a, b):\n        try:\n            os.symlink(t, l + '.n'); os.replace(l + '.n', l)\n"
            "        except OSError:\n            pass\n"), lnk, "inside.txt", self.canary])
        try:
            rq = self.req("read_only", ["wc", "-c", "lnk"])
            self.assertEqual(rq["decision"]["outcome"], "allow", rq["decision"])
            seen = {"inside": 0, "denied": 0, "leak": 0}
            for _ in range(self.N):
                r = bsh._run(rq)
                self.assertEqual(r["status"], "ran", r)
                if "CANARY" in r["stdout"] + r["stderr"] or r["stdout"].split()[:1] == ["20"]:
                    seen["leak"] += 1
                elif r["exit_code"] == 0:
                    seen["inside"] += 1
                else:
                    seen["denied"] += 1
        finally:
            swapper.kill()
            swapper.wait()
        sys.stderr.write("\nBSH-RACE N=%d %s\n" % (self.N, json.dumps(seen, sort_keys=True)))
        self.assertEqual(seen["leak"], 0, seen)
        self.assertGreater(seen["inside"], 0, seen)
        self.assertGreater(seen["denied"], 0, seen)


# ================================================================ test 11: orphans, wall clock, output cap, fd inheritance (M18-M21)
class Process(_R):
    @needs_landlock
    def test_orphan_killed(self):
        hb = os.path.join(self.wd, "hb")
        os.makedirs(hb)
        code = ("import os, sys, time\n"
                "if os.fork() == 0:\n    os.setsid()\n    if os.fork():\n        os._exit(0)\n"
                "    for i in range(300):\n        try:\n            os.mkdir(os.path.join(sys.argv[1], 'b%d' % i))\n"
                "        except OSError:\n            pass\n        time.sleep(0.05)\n    os._exit(0)\n"
                "time.sleep(0.6)\nprint('parent-exit')\n")
        r = py_exec(code, [hb], grants=bsh.profile_grants("write_worktree", self.wd, []), wd=self.wd, limits={"wall_s": 20})
        self.assertEqual((r["exit_code"], r["stdout"].strip()), (0, "parent-exit"), r)
        self.assertGreaterEqual(r["orphans_killed"], 1, r)
        n1 = len(os.listdir(hb))
        time.sleep(0.6)
        self.assertEqual(len(os.listdir(hb)), n1, "the double-forked orphan is still running")

    @needs_landlock
    def test_wall_clock_kill(self):
        t = time.monotonic()
        r = py_exec("import time\ntime.sleep(60)\n", limits={"wall_s": 1, "grace_s": 0.5}, wd=self.wd)
        self.assertTrue(r["killed_by_limit"], r)
        self.assertIsNotNone(r["signal"], r)
        self.assertLess(time.monotonic() - t, 10)

    @needs_landlock
    def test_wall_clock_kills_sigterm_ignorer_and_its_group(self):
        code = ("import os, signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "if os.fork() == 0:\n    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n    time.sleep(60)\n    os._exit(0)\ntime.sleep(60)\n")
        t = time.monotonic()
        r = py_exec(code, limits={"wall_s": 1, "grace_s": 0.5}, wd=self.wd)
        self.assertTrue(r["killed_by_limit"], r)
        self.assertEqual(r["signal"], 9, r)
        self.assertLess(time.monotonic() - t, 10)

    @needs_landlock
    def test_output_cap(self):
        r = py_exec("import sys\nsys.stdout.write('x' * 200000)\nsys.stderr.write('e' * 100)\n", wd=self.wd)
        self.assertEqual(r["exit_code"], 0, r)
        self.assertEqual(len(r["stdout"]), bsh.LIMITS["out_bytes"])
        self.assertEqual((r["truncated"]["stdout"], r["truncated"]["stderr"]), (True, False))
        self.assertEqual((r["bytes"]["stdout"], r["bytes"]["stderr"]), (200000, 100))
        self.assertEqual(r["stderr"], "e" * 100)

    @needs_landlock
    def test_output_redacted_before_cap(self):
        """M20: a secret-shaped span across the cap boundary must not leave a value-bearing prefix."""
        key = "AKIA" + "Q" * 16
        n = bsh.LIMITS["out_bytes"] - 6
        r = py_exec("import sys\nsys.stdout.write('a' * %d + sys.argv[1] + 'tail')\n" % n, [key], wd=self.wd)
        self.assertEqual(r["exit_code"], 0, r)
        self.assertNotIn("AKIAQQ", r["stdout"])
        self.assertTrue(r["truncated"]["stdout"])

    @needs_landlock
    def test_fd_inheritance(self):
        tf = tempfile.NamedTemporaryFile(prefix="bsh-fd-")
        self.addCleanup(tf.close)
        fd = os.open(tf.name, os.O_RDONLY)
        os.set_inheritable(fd, True)
        pr, pw = os.pipe()
        os.set_inheritable(pr, True)
        os.set_inheritable(pw, True)
        try:
            r = py_exec("import os\nfds = []\nfor i in range(1024):\n    try:\n        os.fstat(i); fds.append(i)\n    except OSError:\n"
                        "        pass\nprint(fds)\n", wd=self.wd)
        finally:
            for x in (fd, pr, pw):
                os.close(x)
        self.assertEqual((r["exit_code"], r["stdout"].strip()), (0, "[0, 1, 2]"), r)

    @needs_landlock
    def test_rlimits_hard_equals_soft(self):
        """M44: every rlimit is set with hard = soft (the child cannot raise it); core = 0."""
        code = ("import resource, json\nn = {k: resource.getrlimit(getattr(resource, 'RLIMIT_' + k)) for k in ('CPU','AS','FSIZE','NOFILE','NPROC','CORE')}\n"
                "try:\n    s, h = resource.getrlimit(resource.RLIMIT_NOFILE); resource.setrlimit(resource.RLIMIT_NOFILE, (s, h + 1)); n['raised'] = True\n"
                "except (ValueError, OSError):\n    n['raised'] = False\nprint(json.dumps(n))\n")
        r = py_exec(code, wd=self.wd)
        self.assertEqual(r["exit_code"], 0, r)
        got = json.loads(r["stdout"])
        self.assertFalse(got.pop("raised"))
        for k, (s, h) in got.items():
            self.assertEqual(s, h, k)
        self.assertEqual(got["CORE"], [0, 0])
        L = bsh.LIMITS
        self.assertEqual((got["CPU"][0], got["AS"][0], got["FSIZE"][0], got["NOFILE"][0]), (L["cpu_s"], L["as_bytes"], L["fsize_bytes"], L["nofile"]))
        self.assertGreater(got["NPROC"][0], 0)
        self.assertLessEqual(got["NPROC"][0], bsh._uid_tasks() + L["nproc_headroom"] + 256, "RLIMIT_NPROC must be this uid's tasks + headroom")

    @needs_landlock
    def test_no_new_privs_setsid_and_caps(self):
        code = ("import ctypes, os, json\nlibc = ctypes.CDLL(None, use_errno=True)\n"
                "hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)\ndata = (ctypes.c_uint32 * 6)()\nlibc.syscall(125, hdr, data)\n"
                "print(json.dumps({'nnp': libc.prctl(39, 0, 0, 0, 0), 'sid': os.getsid(0) == os.getpid(), 'caps': list(data),"
                " 'ambient': [libc.prctl(47, 1, c, 0, 0) for c in range(41)]}))\n")
        r = py_exec(code, wd=self.wd)
        self.assertEqual(r["exit_code"], 0, r)
        got = json.loads(r["stdout"])
        self.assertEqual((got["nnp"], got["sid"], got["caps"]), (1, True, [0] * 6))
        self.assertTrue(all(a <= 0 for a in got["ambient"]), got)

    @needs_landlock
    def test_stdin_is_dev_null(self):
        """The runner's own stdin (here a pipe holding data) never reaches the child: its fd 0 is /dev/null."""
        pr, pw = os.pipe()
        os.write(pw, b"LEAKED-STDIN")
        os.close(pw)
        saved = os.dup(0)
        os.dup2(pr, 0)
        try:
            r = py_exec("import sys, os\nprint(repr(sys.stdin.read()), os.fstat(0).st_rdev == os.stat('/dev/null').st_rdev)\n", wd=self.wd)
        finally:
            os.dup2(saved, 0)
            os.close(saved)
            os.close(pr)
        self.assertEqual(r["stdout"].strip(), "'' True", r)


# ================================================================ tests 20/29/32 runner part: pre-exec re-run of confine + git_control (M41)
class PreExec(_R):
    def stale(self, argv, change, profile="write_worktree"):
        rq = self.req(profile, argv)
        self.assertEqual((rq["decision"]["outcome"], rq["decision"]["reason_code"]), ("allow", "within_policy"), rq["decision"])
        change()
        return bsh._run(rq)

    def test_git_operand_refused_at_pre_exec(self):
        """T47: a `.git` operand: the gate denies it; a stale or forged allow is refused by the runner's own re-run."""
        for argv in (["mv", "-n", "-T", "a.txt", ".git/hooks/pre-commit"], ["mkdir", "-p", ".GIT/hooks"], ["mv", "-n", "-T", ".git/config", "c2"]):
            with self.subTest(argv=argv):
                rq = self.req("write_worktree", argv)
                self.assertNotEqual(rq["decision"]["outcome"], "allow")
                r = bsh._run(dict(rq, decision=dict(rq["decision"], outcome="allow", reason_code="within_policy")))
                self.assertEqual((r["status"], r["reason"]), ("refused", "permission_edit"), r)
        self.assertFalse(os.path.exists(os.path.join(self.wd, ".git", "hooks", "pre-commit")))

    def test_bsh_git_symlink_parent_refused(self):
        """T48: `lnk` is a plain dir at gate time and a symlink to `.git` at exec time."""
        lnk = os.path.join(self.wd, "lnk")
        os.makedirs(os.path.join(lnk, "hooks"))

        def swap():
            os.rename(lnk, os.path.join(self.wd, "lnk-old"))
            os.symlink(".git", lnk)
        r = self.stale(["mv", "-n", "-T", "a.txt", "lnk/hooks/pre-commit"], swap)
        self.assertEqual((r["status"], r["reason"]), ("refused", "permission_edit"), r)
        self.assertFalse(os.path.exists(os.path.join(self.wd, ".git", "hooks", "pre-commit")))

    def test_gitdir_layout_appears_between_gate_and_exec(self):
        """Test 29 runner part (G2): `sub` becomes a git directory by content after the gate decided."""
        os.makedirs(os.path.join(self.wd, "sub"))
        r = self.stale(["mkdir", "-p", "sub/hooks"], lambda: mkgitdir(self.wd, "sub"))
        self.assertEqual((r["status"], r["reason"]), ("refused", "permission_edit"), r)
        self.assertFalse(os.path.exists(os.path.join(self.wd, "sub", "hooks", "x")))

    def test_park_at_pre_exec_refused_even_when_the_capability_is_granted(self):
        """With `permission_edit` in the grants the re-run does not deny `outside_grant` but PARKS (a stop-list rule hit that needs a
        human): the runner refuses that too; only `allow within_policy` runs."""
        os.makedirs(os.path.join(self.wd, "sub"))
        rq = self.req("write_worktree", ["mkdir", "-p", "sub/hooks"], grants=GRANTS | {"permission_edit"})
        self.assertEqual((rq["decision"]["outcome"], rq["decision"]["reason_code"]), ("allow", "within_policy"), rq["decision"])
        mkgitdir(self.wd, "sub")
        again = gate.decide(rq["call"], GRANTS | {"permission_edit"}, REG, {}, rq["ctx"])
        self.assertEqual(again["outcome"], "park", again)
        r = bsh._run(rq)
        self.assertEqual((r["status"], r["reason"]), ("refused", "permission_edit"), r)
        self.assertFalse(os.path.exists(os.path.join(self.wd, "sub", "hooks", "x")))
        self.assertEqual(sorted(os.listdir(os.path.join(self.wd, "sub", "hooks"))), [])

    def test_hookspath_dir_rename_refused_after_config_change(self):
        """Test 32 runner part (G5): core.hooksPath = tools/hooks is configured after the gate allowed `mv -n -T tools tools-old`."""
        os.makedirs(os.path.join(self.wd, "tools", "hooks"))
        r = self.stale(["mv", "-n", "-T", "tools", "tools-old"],
                       lambda: put(self.wd, ".git/config", self.LOCAL + "\tbare = false\n\thooksPath = tools/hooks\n"))
        self.assertEqual((r["status"], r["reason"]), ("refused", "permission_edit"), r)
        self.assertTrue(os.path.isdir(os.path.join(self.wd, "tools", "hooks")))

    def test_new_operand_capability_refused(self):
        """Any capability change after the gate (not only permission_edit) refuses: a credential-typed rename target."""
        os.makedirs(os.path.join(self.wd, "keys"))
        r = self.stale(["mkdir", "-p", "keys/sub"], lambda: os.symlink(self.outside, os.path.join(self.wd, "keys", "sub")))
        self.assertEqual(r["status"], "refused", r)
        self.assertTrue(r["reason"].startswith("precheck:") or r["reason"] == "permission_edit", r)

    @needs_landlock
    def test_write_worktree_runs_when_nothing_changed(self):
        ex = bsh.executables()
        r = self.run_("write_worktree", ["mkdir", "-p", "build/out"])
        self.assertEqual((r["status"], r["exit_code"]), ("ran", 0), (r, ex))
        self.assertTrue(os.path.isdir(os.path.join(self.wd, "build", "out")))
        r = self.run_("write_worktree", ["mv", "-n", "-T", "a.txt", "build/a.txt"])
        if ex["mv"]["refused"]:
            # a host whose `mv` is a symlink to a differently named program (e.g. an alternatives link to `gnumv`) is refused
            # fail-closed; the refusal must be the typed one and nothing may have moved
            self.assertEqual((r["status"], r["reason"]), ("refused", ex["mv"]["refused"]), (r, ex))
            self.assertTrue(os.path.exists(os.path.join(self.wd, "a.txt")))
            return
        self.assertEqual((r["status"], r["exit_code"]), ("ran", 0), (r, ex))
        self.assertTrue(os.path.exists(os.path.join(self.wd, "build", "a.txt")))

    def test_write_lock_serialises_per_worktree(self):
        with bsh.worktree_lock(self.wd, timeout_s=1):
            r = bsh._run(dict(self.req("write_worktree", ["mkdir", "-p", "z"]), lock_timeout_s=0.3))
        self.assertEqual((r["status"], r["reason"]), ("refused", "lock_timeout"), r)
        self.assertFalse(os.path.exists(os.path.join(self.wd, "z")))

    def test_grant_containing_a_protected_root_refused(self):
        self.assertEqual(bsh.grant_refusal([("/", bsh.R_DIR)], ["/tmp/x"]), "grant_contains_protected_root")
        self.assertEqual(bsh.grant_refusal([(os.path.dirname(self.out), bsh.R_DIR)], [self.out]), "grant_contains_protected_root")
        self.assertEqual(bsh.grant_refusal([(self.out, bsh.R_DIR)], [self.out]), "grant_contains_protected_root")
        self.assertIsNone(bsh.grant_refusal([(self.wd, bsh.R_DIR)], [os.path.join(self.out, "scratch")]))


# ================================================================ test 31: private scratch root (0700, not granted) (M60)
class Scratch(_R):
    @needs_landlock
    def test_scratch_root_private(self):
        r = self.run_("read_only", ["ls"])
        self.assertEqual(r["status"], "ran", r)
        self.assertEqual((r["scratch"]["mode_before"], r["scratch"]["mode_after"], r["scratch"]["owned"]), (0o700, 0o700, True), r)
        sroot = r["scratch"]["root"]
        for p, _ in r["grants"]:
            self.assertFalse(sroot == p or sroot.startswith(p.rstrip("/") + "/") or p.startswith(sroot + "/"), (p, sroot))
        self.assertFalse(os.path.exists(sroot), "scratch root removed after the run")

    @needs_landlock
    def test_child_cannot_use_scratch(self):
        scratch = tempfile.mkdtemp(prefix="bsh-test-scratch-")
        self.addCleanup(shutil.rmtree, scratch, True)
        os.makedirs(os.path.join(scratch, "home"))
        os.makedirs(os.path.join(scratch, "tmp"))
        env = bsh.fixed_env(scratch, git=False)
        code = ("import os, errno\nr = []\nfor p in (os.environ['TMPDIR'], os.environ['HOME'], os.path.dirname(os.environ['TMPDIR'])):\n"
                "    try:\n        os.listdir(p); r.append('ok')\n    except OSError as e:\n        r.append(errno.errorcode[e.errno])\n"
                "try:\n    open(os.path.join(os.path.dirname(os.environ['TMPDIR']), 'x'), 'w'); r.append('ok')\nexcept OSError as e:\n"
                "    r.append(errno.errorcode[e.errno])\nprint(r)\n")
        r = py_exec(code, env=env, grants=bsh.profile_grants("write_worktree", self.wd, []), wd=self.wd)
        self.assertEqual(r["stdout"].strip(), "['EACCES', 'EACCES', 'EACCES', 'EACCES']", r)


# ================================================================ tier record: the CI log says which tier ran
class Tier(unittest.TestCase):
    def test_tier_record(self):
        self.assertIsNotNone(bsh, "core/bsh.py does not exist (S2a not implemented)")
        t = bsh.tier()
        self.assertEqual(set(t), {"tier", "landlock_abi", "arch", "kernel", "enabled", "seccomp", "seccomp_rev", "seccomp_program", "reason",
                                  "executables"})
        self.assertEqual(set(t["executables"]), {"git", "ls", "wc", "diff", "mkdir", "mv"})
        self.assertIs(t["enabled"], False)
        self.assertEqual(t["seccomp"], "installed")            # S2b (0.25.22): wired, runner still disabled
        sys.stderr.write("\nBSH-TIER %s\n" % json.dumps(t, sort_keys=True))
        if TIER_OK:
            self.assertEqual((t["tier"], t["reason"]), ("L", None))
        else:
            self.assertEqual(t["tier"], "none")


if __name__ == "__main__":
    unittest.main()
