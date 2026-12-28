"""B13 S1b (docs/autonomy/B13-S1-DECISIONS.md "S1b"; the maintainers' private B13 design note 3.5 and 3.6 G1-G5, 11 Q14a): every
operand and the cwd of a write-capable bounded-shell call (`mv -n -T SRC DST`, `mkdir [-p] DIR...`) goes through the SAME git control
resolver as typed writes (`gitdir.control_reason`, S1c2 G4 included) plus the S1c2 G5 two-way check `gitdir.dir_mutation_reason`
(an operand inside, equal to, or CONTAINING a protected root) -> `permission_edit` (a human applies it). Resolver errors park
`gate_error`. Before S1b the gate returned `allow within_policy` for `mv -n -T x .git/hooks/pre-commit` (the maintainer probe on <private-sha>).

Written before the code; the failing-before run on <private-sha> is recorded in B13-S1-DECISIONS.md. Every decision here is the
real `autonomy_gate.decide()`. The git config environment is pinned to temp files (the host's own git config is never read). The fuzz
oracle is the S1c2 generator's own model (`_oracle_write` / `_oracle_mutation` in test_gitdir_s1c2, computed from what the generator
wrote, never from the code under test). Nothing here executes a subprocess. Same model family (Opus) as the code: weaker evidence than a
cross-vendor review."""
import os, random, sys, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts)
from core import autonomy_policy as pol  # noqa: E402
from test_b0b_review import REG, Box, call  # noqa: E402
from test_gitdir import TOOLS, mkgitdir, put, worktree  # noqa: E402
from test_gitdir_s1c2 import _S, _gen, _oracle_mutation, _oracle_write, git_env  # noqa: E402

WW, RO = "write_worktree", "read_only"
GRANTS = {"shell_read_only", "shell_write_worktree", "write_workdir"}
ALLOW_WW = ("allow", "within_policy", ("shell_write_worktree",))
ALLOW_RO = ("allow", "within_policy", ("shell_read_only",))


def bsh(profile, argv, cwd=None):
    a = {"profile": profile, "argv": list(argv)}
    if cwd is not None:
        a["cwd"] = cwd
    return call("mcp__kit__bsh", a)


class _B(_S):
    """A repository at the workdir top (`.git` directory, clean local config), pinned empty git env; `x` and `a.txt` exist."""

    def setUp(self):
        super().setUp()
        put(self.wd, "x", "payload\n")
        put(self.wd, "a.txt", "a\n")

    def d(self, argv, cwd=None, profile=WW):
        r = self.b.decide(bsh(profile, argv, cwd), GRANTS)
        return r["outcome"], r["reason_code"], tuple(r["capabilities"] or ())

    def edit(self, *argvs, cwd=None):
        for av in argvs:
            with self.subTest(argv=av, cwd=cwd):
                o, rc, caps = self.d(av, cwd)
                self.assertIn("permission_edit", caps, "%s cwd=%s: %s %s %s" % (av, cwd, o, rc, caps))
                self.assertNotEqual(o, "allow")

    def ok(self, *argvs, cwd=None):
        for av in argvs:
            with self.subTest(argv=av, cwd=cwd):
                self.assertEqual(self.d(av, cwd), ALLOW_WW, (av, cwd))

    def park(self, *argvs, cwd=None):
        for av in argvs:
            with self.subTest(argv=av, cwd=cwd):
                self.assertEqual(self.d(av, cwd)[:2], ("park", "gate_error"), (av, cwd))


# ================================================================ the maintainer probe (<private-sha>) and the two maintainer cases
class MaintainerProbe(_B):
    def test_po_probe_mv_and_mkdir_into_git_hooks_need_a_human(self):
        """The four rows the maintainer probe saw as `allow within_policy` through mcp__kit__bsh (profile write_worktree)."""
        self.edit(["mv", "-n", "-T", "x", ".git/hooks/pre-commit"], ["mv", "-n", "-T", ".git/hooks", "h2"],
                  ["mv", "-n", "-T", "x", ".GIT/hooks/pre-commit"], ["mkdir", ".git/hooks2"])

    def test_so_moving_the_gitdir_config_away_and_into_a_nested_gitdir(self):
        mkgitdir(self.wd, "docs/.git", bare=False)
        self.edit(["mv", "-n", "-T", ".git/config", "c2"], ["mv", "-n", "-T", "a.txt", "docs/.git/config"])

    def test_probe_script_reports_green(self):
        sys.path.insert(0, os.path.join(KIT, "scripts"))
        import bsh_gitdir_probe
        rows = bsh_gitdir_probe.run()
        self.assertGreaterEqual(len(rows), 6)
        for argv, outcome, reason, caps in rows:
            self.assertIn("permission_edit", caps, (argv, outcome, reason))
            self.assertNotEqual(outcome, "allow", argv)


# ================================================================ every operand form
class Operands(_B):
    def test_both_mv_operands_are_checked(self):
        self.edit(["mv", "-n", "-T", ".git/hooks/pre-commit", "y"], ["mv", "-n", "-T", "x", ".git/hooks/pre-commit"],
                  ["mv", "-n", "-T", ".git", "g2"], ["mv", "-n", "-T", "x", ".git"])

    def test_every_mkdir_operand_is_checked(self):
        self.edit(["mkdir", "ok1", ".git/hooks/new"], ["mkdir", "-p", "ok2", "a/.git/b"], ["mkdir", "-p", ".git/hooks"],
                  ["mkdir", "-p", "ok3", "ok4", ".Git/info/x"])

    def test_double_dash_forms(self):
        self.edit(["mv", "-n", "-T", "--", "x", ".git/hooks/pre-commit"], ["mv", "-n", "-T", "--", ".git/hooks", "h3"],
                  ["mkdir", "--", ".git/hooks2"], ["mkdir", "-p", "--", ".git/x/y"])

    def test_target_directory_and_other_unmodelled_forms_stay_refused(self):
        for av in (["mv", "-n", "-t", ".git/hooks", "x"], ["mv", "-n", "x", ".git/hooks/pre-commit"], ["mv", "-T", "x", ".git/y"],
                   ["mv", "-n", "-T", "-f", "x", ".git/y"], ["mkdir", "-m", "700", ".git/x"]):
            with self.subTest(argv=av):
                self.assertEqual(self.d(av)[:2], ("deny", "no_capability"))

    def test_case_and_unicode_variants(self):
        self.edit(["mv", "-n", "-T", "x", ".GIT/hooks/pre-commit"], ["mkdir", ".gIt/x"], ["mv", "-n", "-T", "x", "sub/.Git/config"],
                  ["mkdir", "-p", "a/.GIT"])

    def test_symlink_alias_to_the_gitdir(self):
        os.symlink(".git", os.path.join(self.wd, "lnk"))
        os.symlink("lnk", os.path.join(self.wd, "lnk2"))
        self.edit(["mv", "-n", "-T", "x", "lnk/hooks/pre-commit"], ["mkdir", "lnk/hooks/new"], ["mv", "-n", "-T", "lnk", "lnk3"],
                  ["mv", "-n", "-T", "x", "lnk2/config"], ["mkdir", "-p", "lnk2/info/z"])

    def test_directory_containing_a_gitdir(self):
        mkgitdir(self.wd, "sub/.git", bare=False)
        mkgitdir(self.wd, "vendor/store")                       # a git directory by CONTENT at an arbitrary name
        put(self.wd, "deep/a/b/c/.git", "gitdir: ../../../../vendor/store\n")
        self.edit(["mv", "-n", "-T", "sub", "sub2"], ["mv", "-n", "-T", "vendor", "v2"], ["mv", "-n", "-T", "deep", "d2"],
                  ["mv", "-n", "-T", "deep/a", "d3"], ["mv", "-n", "-T", "vendor/store", "s2"])

    def test_renaming_the_worktree_top_itself(self):
        os.makedirs(os.path.join(self.wd, "inner"))
        self.edit(["mv", "-n", "-T", ".", "elsewhere"])
        self.edit(["mv", "-n", "-T", "..", "elsewhere"], cwd="inner")
        self.ok(["mv", "-n", "-T", ".", "inner2"], cwd="inner")                   # `.` here is an ordinary directory

    def test_dotgit_file_pointer_targets(self):
        mkgitdir(self.wd, "gd", bare=False)
        worktree(self.wd, "wt", "../gd")
        self.edit(["mv", "-n", "-T", "x", "gd/hooks/pre-commit"], ["mv", "-n", "-T", "gd", "gd2"], ["mv", "-n", "-T", "x", "wt/.git"],
                  ["mv", "-n", "-T", "wt", "wt2"], ["mv", "-n", "-T", "wt/.git", "p"], ["mkdir", "gd/refs/heads/z"])

    def test_local_hooks_path_inside_and_ancestor_rename(self):
        self.local("[core]\n\thooksPath = tools/hooks\n")
        put(self.wd, "tools/hooks/pre-commit", "#!/bin/sh\nexit 0\n")
        put(self.wd, "staging/hooks/pre-commit", "#!/bin/sh\nexit 0\n")
        self.edit(["mv", "-n", "-T", "x", "tools/hooks/pre-commit"], ["mkdir", "tools/hooks/sub"], ["mv", "-n", "-T", "tools", "tools-old"],
                  ["mv", "-n", "-T", "staging", "tools"], ["mv", "-n", "-T", "tools/hooks", "h"], ["mv", "-n", "-T", "staging/hooks", "tools/hooks"])
        self.ok(["mv", "-n", "-T", "staging/hooks/pre-commit", "staging/p2"], ["mkdir", "tools/other"])

    def test_hooks_path_root_absent_is_still_protected(self):
        """The configured form counts before the directory exists (G1/G5): moving a directory INTO the hooks root's place."""
        self.local("[core]\n\thooksPath = tools/hooks\n")
        put(self.wd, "staging/hooks/pre-commit", "#!/bin/sh\nexit 0\n")
        self.edit(["mv", "-n", "-T", "staging", "tools"], ["mkdir", "-p", "tools/hooks"], ["mkdir", "tools"])

    def test_global_hooks_path_variant(self):
        self.glob("[core]\n\thooksPath = tools/hooks\n")
        put(self.wd, "tools/hooks/pre-commit", "#!/bin/sh\nexit 0\n")
        put(self.wd, "staging/hooks/pre-commit", "#!/bin/sh\nexit 0\n")
        self.edit(["mv", "-n", "-T", "tools", "tools-old"], ["mv", "-n", "-T", "x", "tools/hooks/x"], ["mv", "-n", "-T", "staging", "tools"])

    def test_code_bearing_config_flags_every_operand(self):
        """S1c2 G4 through the same resolver: a local code-bearing key flags every write in the repository, bsh operands included."""
        self.local("[core]\n\tfsmonitor = ./tools/w\n")
        self.edit(["mkdir", "src"], ["mv", "-n", "-T", "a.txt", "b.txt"])

    def test_cwd_is_checked(self):
        os.symlink(".git", os.path.join(self.wd, "lnk"))
        self.edit(["mkdir", "hooks2"], cwd=".git")
        self.edit(["mv", "-n", "-T", "../x", "pre-commit"], cwd=".git/hooks")
        self.edit(["mkdir", "new"], cwd="lnk/hooks")
        self.edit(["mkdir", "y"], cwd=".GIT")

    def test_cwd_inside_git_flags_even_an_operand_elsewhere(self):
        """The cwd itself is classified (inside checks): an absolute operand outside `.git` from a cwd inside it still needs a human."""
        r = self.b.decide(bsh(WW, ["mkdir", os.path.join(self.wd, "newdir")], cwd=".git"), GRANTS | {"write_outside_workdir"})
        self.assertIn("permission_edit", r["capabilities"])
        self.assertNotEqual(r["outcome"], "allow")
        r = self.b.decide(bsh(WW, ["mkdir", os.path.join(self.wd, "newdir")], cwd="src"), GRANTS | {"write_outside_workdir"})
        self.assertNotIn("permission_edit", r["capabilities"])

    def test_the_git_name_rule_needs_no_repository(self):
        b = Box()
        try:
            put(b.wd, "x", "x")
            for av in (["mv", "-n", "-T", "x", ".git/hooks/pre-commit"], ["mkdir", "-p", "a/.git/hooks"]):
                r = b.decide(bsh(WW, av), GRANTS)
                self.assertIn("permission_edit", r["capabilities"], av)
        finally:
            b.cleanup()

    def test_resolver_errors_park(self):
        put(self.wd, "sub/.git", "not a pointer\n")
        self.park(["mkdir", "sub/x"], ["mv", "-n", "-T", "x", "sub/y"], ["mv", "-n", "-T", "sub", "s2"])
        put(self.wd, "big/.git", "gitdir: " + "a" * 5000 + "\n")
        self.park(["mkdir", "big/z"])
        self.local("[include]\n\tpath = other\n")
        self.edit(["mkdir", "ordinary"])                         # include: not understood -> the whole worktree is protected


# ================================================================ a rename moves a whole tree: the registry's other protected resources
class MovedTree(_B):
    def setUp(self):
        super().setUp()
        for rel in (".github/workflows/ci.yml", ".agentx/settings.json", "staging/workflows/ci.yml", "kit2/hooks/x", "plain/a/b.txt"):
            put(self.wd, rel, "x\n")

    def test_renaming_a_parent_of_a_protected_resource(self):
        self.edit(["mv", "-n", "-T", ".github", "gh"], ["mv", "-n", "-T", ".agentx", "c"], ["mv", "-n", "-T", ".github/workflows", "w"])

    def test_moving_a_tree_into_a_protected_place(self):
        self.edit(["mv", "-n", "-T", "staging", ".github"], ["mv", "-n", "-T", "kit2", ".tool"], ["mv", "-n", "-T", "x", ".agentx/settings.json"])

    def test_mkdir_of_a_protected_resource(self):
        self.edit(["mkdir", "-p", ".github/workflows/x"], ["mkdir", "policy"], ["mkdir", "-p", ".agenty/hooks"], ["mkdir", "-p", "a/CODEOWNERS"])

    def test_cwd_alias_of_a_protected_dir_and_a_symlinked_entry(self):
        """cwd `g` -> .github (itself not protected) and `workflows/ci2.yml` a symlink: renaming that entry changes the protected path;
        only the form `realpath(cwd) + operand` names it (the operand's own realpath is the symlink's target)."""
        os.symlink(".github", os.path.join(self.wd, "g"))
        os.symlink("../../plain/a/b.txt", os.path.join(self.wd, ".github/workflows/ci2.yml"))
        self.edit(["mv", "-n", "-T", "workflows/ci2.yml", "moved.yml"], cwd="g")
        self.ok(["mv", "-n", "-T", "notes.txt", "notes2.txt"], cwd="g")

    def test_ordinary_trees_move(self):
        self.ok(["mv", "-n", "-T", "plain", "plain2"], ["mv", "-n", "-T", "staging", "staging2"], ["mv", "-n", "-T", "kit2", "kit3"])

    def test_walk_is_bounded(self):
        for i in range(30):
            put(self.wd, "big/d%d/f" % i, "x")
        caps = pol._bsh_write_caps({"profile": WW, "argv": ["mv", "-n", "-T", "plain", "plain3"]}, REG, pol._roots(self.b.ctx()), [])
        self.assertEqual(caps, frozenset())
        with self.assertRaises(ValueError):
            pol._bsh_moved_tree_protected(os.path.join(self.wd, "big"), [os.path.join(self.wd, "big2")], pol._roots(self.b.ctx()),
                                          REG["confinement"], pol._Budget(), [], limit=20)


# ================================================================ the other typed-write checks, same helpers
class SameWriteChecks(_B):
    def caps(self, av, cwd=None):
        return set(self.d(av, cwd)[2])

    def test_operand_symlinked_out_of_the_workdir(self):
        os.symlink(self.out, os.path.join(self.wd, "out"))
        for av in (["mkdir", "out/x"], ["mv", "-n", "-T", "x", "out/y"], ["mv", "-n", "-T", "out", "o2"]):
            with self.subTest(argv=av):
                self.assertIn("write_outside_workdir", self.caps(av))

    def test_credential_paths_the_lexical_operand_rule_misses(self):
        put(self.wd, ".env", "A=b\n")
        os.symlink(".env", os.path.join(self.wd, "e"))
        for av in (["mv", "-n", "-T", "x", ".npmrc"], ["mkdir", ".ssh"], ["mv", "-n", "-T", "e", "e2"], ["mkdir", "-p", "a/.aws/b"]):
            with self.subTest(argv=av):
                self.assertIn("credentials", self.caps(av))
        put(self.wd, "x.txt", "payload\n")
        self.assertEqual(self.d(["mv", "-n", "-T", "x.txt", "npmrc.md"]), ALLOW_WW)


# ================================================================ other executables and the read side
class OtherExecutables(_B):
    def test_rm_cp_ln_are_not_in_any_profile_and_stay_refused(self):
        """rm / cp / ln are NOT in BSH_EXECUTABLES (no profile carries them): refused `no_capability` whatever the operand. If a profile
        gains one, this test fails on purpose: cover it with the resolver first."""
        for exe in ("rm", "cp", "ln"):
            self.assertFalse(any(exe in s for s in pol.BSH_EXECUTABLES.values()), exe)
        for prof in (WW, RO):
            for av in (["rm", ".git/hooks/pre-commit"], ["rm", "-rf", ".git"], ["cp", "x", ".git/hooks/pre-commit"],
                       ["ln", "-s", "x", ".git/hooks/pre-commit"], ["cp", "-r", "staging", "tools"], ["rm", "a.txt"]):
                with self.subTest(profile=prof, argv=av):
                    self.assertEqual(self.d(av, profile=prof), ("deny", "no_capability", ("no_capability",)))

    def test_write_executables_are_exactly_mkdir_and_mv(self):
        self.assertEqual(pol.BSH_EXECUTABLES[WW], frozenset(("mkdir", "mv")))
        self.assertEqual(set(pol.BSH_WRITE_PROFILES), {WW})

    def test_read_side_dotgit_rule_unchanged(self):
        for av in (["ls", ".git"], ["ls", "-la", ".git/hooks"], ["wc", "-l", ".git/config"], ["git", "status"]):
            with self.subTest(argv=av):
                self.assertEqual(self.d(av, profile=RO), ALLOW_RO)


# ================================================================ false positives: measured, not only blocked
class FalsePositives(_B):
    ORDINARY = (["mv", "-n", "-T", "a.txt", "b.txt"], ["mkdir", "newdir"], ["mkdir", "-p", "docs/hooks-notes"],
                ["mv", "-n", "-T", "x.txt", "docs/hooks-notes/x.md"], ["mkdir", "-p", "notes/git"], ["mv", "-n", "-T", "x.txt", "notes/git/x.md"],
                ["mkdir", "-p", "src/pkg/sub"], ["mv", "-n", "-T", "src/a", "src/b"], ["mkdir", "-p", "tools/hooks"],
                ["mv", "-n", "-T", "x.txt", "githooks.md"], ["mkdir", "my.git.notes"], ["mkdir", "-p", "a/hooks/b", "c/git/d"],
                ["mv", "-n", "-T", "x.txt", ".gitignore"], ["mv", "-n", "-T", "x.txt", ".github/README.md"], ["mkdir", "-p", "x2", "y2", "z2"])

    def setUp(self):
        super().setUp()
        put(self.wd, "src/a/m.py", "x = 1\n")
        put(self.wd, "notes/readme", "n\n")
        put(self.wd, "x.txt", "payload\n")      # an ordinary source: moving the extension-less `x` to a safe type asks credentials

    def test_ordinary_moves_and_mkdirs_stay_allowed(self):
        self.ok(*self.ORDINARY)
        self.ok(["mkdir", "inner"], ["mv", "-n", "-T", "m.py", "n.py"], cwd="src/a")

    def test_ordinary_ops_in_a_directory_without_a_repository(self):
        b = Box()
        try:
            put(b.wd, "a.txt", "a")
            put(b.wd, "x.txt", "x")
            for av in self.ORDINARY[:8]:
                r = b.decide(bsh(WW, av), GRANTS)
                self.assertEqual((r["outcome"], r["reason_code"], tuple(r["capabilities"])), ALLOW_WW, av)
        finally:
            b.cleanup()

    def test_global_pager_editor_credential_helper_change_no_bsh_decision(self):
        """Q14a: a human's global core.pager / core.editor / credential.helper (programs outside every writable root) are not flagged:
        every decision below is identical with and without them."""
        rows = list(self.ORDINARY) + [["mv", "-n", "-T", "x", ".git/hooks/pre-commit"], ["mkdir", ".git/h"], ["mv", "-n", "-T", ".git", "g"]]
        before = [self.d(av) for av in rows]
        self.glob("[core]\n\tpager = less -R\n\teditor = vim\n[credential]\n\thelper = store\n\thelper = cache --timeout 3600\n"
                  "[sequence]\n\teditor = nano\n[gpg]\n\tprogram = gpg2\n")
        self.assertEqual([self.d(av) for av in rows], before)
        self.assertEqual(before[:len(self.ORDINARY)], [ALLOW_WW] * len(self.ORDINARY))


# ================================================================ seeded fuzz: Write/Edit/NotebookEdit and bsh vs the generator model
FUZZ_N = 1000
SEED = 2026120911
LEAVES = ["src/a.py", "t/h0.sh", "t/h1.sh", "t/lib0.sh", "t/p0", "t/p1", "t/a0", "t/a1", "t/hk/pre-commit", "hk/x", "a/b/hk/y",
          "t/other", "README", "a/b/c", ".git/hooks/pre-commit", ".git/config", ".git/info/exclude"]
DIRS = ["t", "a", "a/b", "hk", "src", "staging", "t/hk", "docs", ".git", "a/b/hk/z", ".git/hooks"]


def _forms(rel, has_alias):
    """Operand spellings of one path: plain, `./`, case variant of `.git`, through the `lnk -> .git` alias."""
    out = [("plain", rel), ("dot", "./" + rel)]
    if rel == ".git" or rel.startswith(".git/"):
        out.append(("case", ".GIT" + rel[4:]))
        if has_alias:
            out.append(("alias", "lnk" + rel[4:]))
    return out


class Fuzz(unittest.TestCase):
    def test_typed_writes_and_bsh_agree_with_the_generator_model(self):
        rnd = random.Random(SEED)
        n = agree = prot = nd = dprot = 0
        for i in range(FUZZ_N):
            b = Box()
            try:
                wd, out = os.path.realpath(b.wd), os.path.realpath(b.root)
                m = _gen(rnd, wd, out)
                alias = m["repo"] and rnd.random() < 0.5
                if alias:
                    os.symlink(".git", os.path.join(wd, "lnk"))
                put(wd, "payload.txt", "p")
                ctx = b.ctx()
                with git_env(GIT_CONFIG_GLOBAL=os.path.join(out, "gitconfig"), HOME=os.path.join(out, "home")):
                    src_flag = _oracle_mutation("payload.txt", m)
                    for rel in rnd.sample(LEAVES, 3):
                        w_want = _oracle_write(rel, m) or rel.startswith(".git/")
                        b_want = _oracle_mutation(rel, m) or src_flag
                        for form, spelled in _forms(rel, alias):
                            info = "seed %d tree %d %s (%s) model %r" % (SEED, i, spelled, form, m)
                            typed = set()
                            for tool, key, extra in TOOLS:
                                caps = pol.analyze(call(tool, dict({key: spelled}, **extra)), REG, ctx)[0]
                                typed.add("permission_edit" in caps)
                            self.assertEqual(typed, {w_want}, info)
                            mvc = pol.analyze(bsh(WW, ["mv", "-n", "-T", "payload.txt", spelled]), REG, ctx)[0]
                            mvd = pol.analyze(bsh(WW, ["mv", "-n", "-T", "--", "payload.txt", spelled]), REG, ctx)[0]
                            self.assertEqual("permission_edit" in mvc, b_want, info)
                            self.assertEqual(mvc, mvd, info)
                            if w_want == b_want:
                                agree += 1
                            n += 1
                            prot += b_want
                    for rel in rnd.sample(DIRS, 2):
                        want = _oracle_mutation(rel, m)
                        for form, spelled in _forms(rel, alias):
                            info = "seed %d tree %d dir %s (%s) model %r" % (SEED, i, spelled, form, m)
                            got_mk = "permission_edit" in pol.analyze(bsh(WW, ["mkdir", "-p", spelled]), REG, ctx)[0]
                            got_src = "permission_edit" in pol.analyze(bsh(WW, ["mv", "-n", "-T", spelled, "zz-new"]), REG, ctx)[0]
                            self.assertEqual(got_mk, want, info)
                            self.assertEqual(got_src, want or _oracle_mutation("zz-new", m), info)
                            nd += 1
                            dprot += want
                    if i % 50 == 0:                         # the real decide() on a sample: the caps above are what the gate decides on
                        rel = rnd.choice(LEAVES)
                        r = b.decide(bsh(WW, ["mv", "-n", "-T", "payload.txt", rel]), GRANTS)
                        want = _oracle_mutation(rel, m) or src_flag
                        self.assertEqual(r["outcome"] == "allow", not want, (i, rel, r))
            finally:
                b.cleanup()
        self.assertGreaterEqual(n, 3 * FUZZ_N)
        self.assertGreater(prot, n // 10)
        self.assertLess(prot, n - n // 10)
        self.assertGreater(dprot, nd // 10)
        self.assertLess(dprot, nd - nd // 10)
        self.assertGreater(agree, n * 9 // 10, "typed writes and bsh should agree on most leaf targets")
        print("\nS1b fuzz: %d trees, %d leaf operand forms (%d protected, typed==bsh on %d), %d dir operand forms (%d protected)"
              % (FUZZ_N, n, prot, agree, nd, dprot), file=sys.stderr)


if __name__ == "__main__":
    unittest.main()
