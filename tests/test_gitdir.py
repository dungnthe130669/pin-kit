"""Typed writes and resolved git control paths (docs/autonomy/GITDIR-DECISIONS.md; BACKLOG row of this finding). Written before the
code; the failing-before run on <private-sha> is recorded in GITDIR-DECISIONS.md.

Every gate test calls the real `autonomy_gate.decide()` with grants {write_workdir} for Write `file_path`, Edit `file_path` and
NotebookEdit `notebook_path`, and asserts the three agree. Fixtures are built by hand in temp dirs (HEAD/config/objects/refs files,
`.git` pointer files, symlinks), so most tests need no git binary. Two oracle classes do use a real `git` (skipped without one): git
reports the effective gitdir / common dir / hooks dir and parses config, and the resolver must agree. The seeded fuzz (>= 1,000 trees)
uses an independent spec oracle computed from the GENERATOR's model of the tree, not from the filesystem or the code under test.
Synthetic only: no network, nothing outside temp dirs, global/system git config disabled for every git call. Same model family as the
code author: weaker evidence than a cross-vendor review."""
import os, random, shutil, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts)
from core import autonomy_policy as pol  # noqa: E402
from test_b0b_review import REG, Box, call  # noqa: E402
try:
    from core import gitdir
except ImportError:                     # the kit before this change: gate tests fail on their own assertion, unit tests error
    gitdir = None

GRANT = {"write_workdir"}
TOOLS = (("Write", "file_path", {"content": "x"}), ("Edit", "file_path", {"old_string": "a", "new_string": "b"}),
         ("NotebookEdit", "notebook_path", {"new_source": "x"}))
GIT = shutil.which("git")
GIT_ENV = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", LC_ALL="C")
for _k in [k for k in GIT_ENV if k.startswith("GIT_") and k not in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT")]:
    del GIT_ENV[_k]


_SAVED_ENV = {}


def setUpModule():
    """Pin the git config environment the resolver reads (S1c2 G4 reads system + global config): the host's own files never decide a
    result here."""
    for k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_SYSTEM"):
        _SAVED_ENV[k] = os.environ.get(k)
    os.environ.pop("GIT_CONFIG_SYSTEM", None)
    os.environ.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")


def tearDownModule():
    for k, v in _SAVED_ENV.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def mkgitdir(root, rel, config="[core]\n\trepositoryformatversion = 0\n", head="ref: refs/heads/main\n", bare=True):
    """A git directory by content at `root/rel`: HEAD, config, objects/, refs/heads/."""
    g = os.path.join(root, rel)
    for d in ("objects/info", "objects/pack", "refs/heads", "refs/tags", "hooks", "info"):
        os.makedirs(os.path.join(g, d), exist_ok=True)
    put(g, "HEAD", head)
    if config is not None:
        put(g, "config", config + ("" if bare is None else "\tbare = %s\n" % ("true" if bare else "false")))
    return g


def put(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)
    return p


def worktree(root, rel, gitdir_text):
    """A worktree dir whose `.git` is a pointer FILE."""
    os.makedirs(os.path.join(root, rel), exist_ok=True)
    return put(root, os.path.join(rel, ".git"), "gitdir: %s\n" % gitdir_text)


class _G(unittest.TestCase):
    def setUp(self):
        self.b = Box()
        self.wd = os.path.realpath(self.b.wd)

    def tearDown(self):
        self.b.cleanup()

    def d3(self, rel):
        """-> (outcome, reason_code, caps) for the three write tools; asserts they agree."""
        got = []
        for tool, key, extra in TOOLS:
            d = self.b.decide(call(tool, dict({key: rel}, **extra)), GRANT)
            got.append((d["outcome"], d["reason_code"], tuple(d["capabilities"] or ())))
        self.assertEqual(len(set(got)), 1, "Write/Edit/NotebookEdit disagree on %s: %s" % (rel, got))
        return got[0]

    def protected(self, *rels):
        for rel in rels:
            with self.subTest(path=rel):
                o, r, caps = self.d3(rel)
                self.assertIn("permission_edit", caps, "%s: %s %s" % (rel, o, r))
                self.assertNotEqual(o, "allow")

    def allowed(self, *rels):
        for rel in rels:
            with self.subTest(path=rel):
                self.assertEqual(self.d3(rel), ("allow", "within_policy", ("write_workdir",)), rel)

    def parked(self, *rels):
        for rel in rels:
            with self.subTest(path=rel):
                self.assertEqual(self.d3(rel)[:2], ("park", "gate_error"), rel)


# ================================================================ the probe table (the git-dir probe), every row
class ProbeTable(_G):
    def setUp(self):
        super().setUp()
        wd = self.wd
        mkgitdir(wd, ".git", bare=False)
        mkgitdir(wd, ".git/worktrees/wt1", config=None)
        put(wd, ".git/worktrees/wt1/commondir", "../..\n")
        put(wd, ".git/worktrees/wt1/gitdir", os.path.join(wd, "wt1/.git") + "\n")
        put(wd, ".git/worktrees/wt1/config.worktree", "")
        worktree(wd, "wt1", os.path.join(wd, ".git/worktrees/wt1"))
        mkgitdir(wd, "metadata", bare=False)                        # git init --separate-git-dir wd/metadata wd/repo2
        worktree(wd, "repo2", os.path.join(wd, "metadata"))
        mkgitdir(wd, "store3")                                      # git init --bare wd/store3 + repo3/.git FILE
        worktree(wd, "repo3", "../store3")
        os.symlink(".git", os.path.join(wd, "alias"))
        os.symlink("metadata", os.path.join(wd, "alias2"))
        put(wd, "metadata2/commondir", "../metadata\n")

    def test_already_closed_rows_stay_closed(self):
        self.protected(".git/config", ".git/hooks/x", ".git/hooks/pre-commit", ".git/info/attributes", ".GIT/config", ".Git/hooks/x",
                       ".git/worktrees/wt1/config.worktree", ".git/worktrees/wt1/HEAD", "wt1/.git", "alias/config",
                       "alias/hooks/pre-commit", "repo2/.git", "repo3/.git")

    def test_separate_gitdir_under_another_name(self):
        self.protected("metadata/config", "metadata/hooks/pre-commit", "metadata/info/attributes")

    def test_symlink_alias_of_a_separate_gitdir(self):
        self.protected("alias2/config", "alias2/hooks/pre-commit")

    def test_store_behind_a_dotgit_pointer_file(self):
        self.protected("store3/config", "store3/hooks/post-checkout")

    def test_commondir_file(self):
        self.protected("metadata2/commondir")

    def test_hooks_manager_dirs_and_effective_hooks_path(self):
        put(self.wd, ".git/config", "[core]\n\tbare = false\n\thooksPath = tools/githooks\n")
        self.protected("tools/githooks/pre-commit", ".githooks/pre-commit", ".husky/pre-commit")

    def test_attributes_and_modules_files_stay_open(self):
        """GITDIR-DECISIONS.md item 2: `.gitattributes`/`.gitmodules` alone are not protected (a filter/diff driver needs a config
        entry, and every config is protected); `.git/info/attributes` stays closed."""
        self.allowed(".gitattributes", ".gitmodules", "repo2/.gitattributes")
        self.protected(".git/info/attributes")


# ================================================================ cases beyond the probe
class Extra(_G):
    def test_hardlink_to_a_gitdir_file_was_already_closed(self):
        mkgitdir(self.wd, "metadata")
        os.link(os.path.join(self.wd, "metadata/config"), os.path.join(self.wd, "notes.txt"))
        self.protected("notes.txt")                                 # nlink > 1 rule (B0C E3), unchanged

    def test_submodule_gitdirs(self):
        mkgitdir(self.wd, ".git", bare=False)
        mkgitdir(self.wd, ".git/modules/sub", config="[core]\n\thooksPath = hk\n\tworktree = ../../../sub\n", bare=False)
        worktree(self.wd, "sub", "../.git/modules/sub")
        mkgitdir(self.wd, "meta", bare=False)
        mkgitdir(self.wd, "meta/modules/lib", bare=False)
        self.protected(".git/modules/sub/config", "meta/modules/lib/config", "meta/modules/lib/hooks/post-checkout", "sub/hk/pre-commit")
        self.allowed("sub/src/a.py")

    def test_worktree_config_extension_fails_closed(self):
        mkgitdir(self.wd, "meta", config="[core]\n\trepositoryformatversion = 1\n[extensions]\n\tworktreeConfig = true\n", bare=False)
        worktree(self.wd, "repo", "../meta")
        self.protected("repo/src/a.py", "repo/README")
        self.allowed("elsewhere.py")

    def test_worktree_config_false_is_understood(self):
        mkgitdir(self.wd, "meta", config="[extensions]\n\tworktreeConfig = false\n", bare=False)
        worktree(self.wd, "repo", "../meta")
        self.allowed("repo/src/a.py")

    def test_hooks_path_relative_and_absolute(self):
        mkgitdir(self.wd, "m1", config="[core]\n\thooksPath = tools/githooks\n", bare=False)
        worktree(self.wd, "r1", "../m1")
        absdir = os.path.join(self.wd, "r2", "abs-hooks")
        mkgitdir(self.wd, "m2", config="[core]\n\thooksPath = \"%s\"\n" % absdir, bare=False)
        worktree(self.wd, "r2", "../m2")
        outside = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside, True)
        mkgitdir(self.wd, "m3", config="[core]\n\thooksPath = %s\n" % outside, bare=False)
        worktree(self.wd, "r3", "../m3")
        self.protected("r1/tools/githooks/pre-commit", "r2/abs-hooks/pre-push", "r1/tools/GitHooks/x")
        self.allowed("r1/tools/other.sh", "tools/githooks/pre-commit", "r2/src/a.py", "r3/src/a.py")
        self.assertIn("write_outside_workdir", self.d3(os.path.join(outside, "pre-commit"))[2])

    def test_known_limit_hooks_dir_outside_every_enclosing_worktree(self):
        """GITDIR-DECISIONS.md limit L1: the resolver walks UP from the target, so a hooks dir that lies outside the repository's
        worktree (`../shared`, or an absolute dir elsewhere in the workdir) is only protected when it is a hook-manager name, a gitdir
        or otherwise protected. Pinned so a change of this residual is a visible decision."""
        mkgitdir(self.wd, "m", config="[core]\n\thooksPath = ../shared-hooks\n", bare=False)
        worktree(self.wd, "r", "../m")
        self.allowed("shared-hooks/pre-commit")

    def test_include_and_include_if_fail_closed(self):
        for i, cfg in enumerate(("[include]\n\tpath = ../extra.cfg\n", "[includeIf \"gitdir:/tmp/\"]\n\tpath = x.cfg\n")):
            mkgitdir(self.wd, "m%d" % i, config=cfg, bare=False)
            worktree(self.wd, "r%d" % i, "../m%d" % i)
            self.protected("r%d/src/a.py" % i)

    def test_unparseable_config_parks(self):
        mkgitdir(self.wd, "m", config="[core\n\thooksPath = x\n", bare=None)
        worktree(self.wd, "r", "../m")
        self.parked("r/src/a.py")

    def test_malformed_pointer_file_parks(self):
        os.makedirs(os.path.join(self.wd, "r"))
        put(self.wd, "r/.git", "not a pointer\n")
        self.parked("r/src/a.py")

    def test_dotgit_file_pointing_outside_the_workdir(self):
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, True)
        store = mkgitdir(outside, "store", config="[core]\n\thooksPath = hk\n", bare=False)
        worktree(self.wd, "repo", store)
        o, r, caps = self.d3(os.path.join(store, "config"))
        self.assertIn("write_outside_workdir", caps)
        self.assertIn("permission_edit", caps)
        self.protected("repo/hk/pre-commit")
        self.allowed("repo/src/a.py")

    def test_symlink_chain(self):
        mkgitdir(self.wd, "meta")
        os.symlink("meta", os.path.join(self.wd, "l2"))
        os.symlink("l2", os.path.join(self.wd, "l1"))
        os.makedirs(os.path.join(self.wd, "deep"))
        os.symlink("../l1", os.path.join(self.wd, "deep", "l0"))
        self.protected("l1/config", "deep/l0/hooks/pre-commit", "deep/l0/objects/ab/cd")

    def test_case_and_unicode_variants(self):
        mkgitdir(self.wd, ".git", config="[core]\n\thooksPath = tools/\uff47ithooks\n", bare=False)   # fullwidth g
        self.protected("tools/githooks/pre-commit", "TOOLS/GITHOOKS/x", ".\uff27\uff29\uff34/config", ".HUSKY/pre-commit",
                       ".GitHooks/x", "a/COMMONDIR", "a/GitDir")
        os.makedirs(os.path.join(self.wd, "half"))
        put(self.wd, "half/HEAD", "ref: refs/heads/main\n")
        self.protected("half/\uff23\uff2f\uff2e\uff26\uff29\uff27", "half/Config")       # fullwidth CONFIG completes the layout

    def test_nested_repositories(self):
        mkgitdir(self.wd, ".git", config="[core]\n\thooksPath = outer-hooks\n", bare=False)
        mkgitdir(self.wd, "sub/.git", config="[core]\n\thooksPath = inner-hooks\n", bare=False)
        self.protected("outer-hooks/pre-commit", "sub/inner-hooks/pre-commit", "sub/.git/config")
        self.allowed("sub/src/a.py", "sub/outer-hooks/x", "inner-hooks/x")

    def test_bare_repository_inside_the_workdir(self):
        mkgitdir(self.wd, "srv/project.git")
        self.protected("srv/project.git/config", "srv/project.git/hooks/post-receive", "srv/project.git/HEAD")
        self.allowed("srv/README.md")

    def test_lookalike_without_head_is_not_protected(self):
        os.makedirs(os.path.join(self.wd, "look/objects"))
        os.makedirs(os.path.join(self.wd, "look/refs"))
        put(self.wd, "look/config", "[core]\n")
        os.makedirs(os.path.join(self.wd, "proj/config"))
        put(self.wd, "proj/HEAD", "not git\n")                       # HEAD file + a config DIRECTORY: not a git layout
        os.makedirs(os.path.join(self.wd, "only"))
        put(self.wd, "only/HEAD", "x\n")
        self.allowed("look/config", "look/hooks/pre-commit", "proj/config/app.json", "only/README", "config/app.json",
                     "src/hooks/useThing.ts")

    def test_write_that_completes_a_layout(self):
        os.makedirs(os.path.join(self.wd, "x"))
        put(self.wd, "x/config", "[core]\n\tfsmonitor = ./m.sh\n")
        self.protected("x/HEAD")
        os.makedirs(os.path.join(self.wd, "y"))
        put(self.wd, "y/HEAD", "ref: refs/heads/main\n")
        self.protected("y/config", "y/objects/aa/bb", "y/refs/heads/main", "y/commondir")
        self.allowed("y/README")

    def test_program_valued_config_keys(self):
        mkgitdir(self.wd, ".git", config="[core]\n\tfsmonitor = ./tools/fsm.sh\n[filter \"lfs\"]\n\tclean = tools/clean.sh %f\n"
                 "[alias]\n\tst = !./tools/st.sh\n\tco = checkout\n[core]\n\tpager = less\n", bare=False)
        self.protected("tools/fsm.sh", "tools/clean.sh", "tools/st.sh")
        self.protected("tools/other.sh", "less", "checkout")         # S1c2 G4 (e): a code-bearing key in local config flags the repo

    def test_boolean_fsmonitor_names_no_program(self):
        mkgitdir(self.wd, ".git", config="[core]\n\tfsmonitor = true\n", bare=False)
        self.allowed("true", "tools/fsm.sh")

    def test_home_relative_hooks_path_fails_closed(self):
        mkgitdir(self.wd, ".git", config="[core]\n\thooksPath = ~/hooks\n", bare=False)
        self.protected("src/a.py")

    def test_plain_workdir_without_any_repository_is_unchanged(self):
        self.allowed("src/a.py", "README.md", "docs/hooks.md", "config.yaml")


class Wiring(_G):
    @unittest.skipIf(gitdir is None, "core.gitdir absent (kit before this change)")
    def test_confine_passes_its_budget_to_the_resolver(self):
        calls = []
        real = pol._Budget.check

        def count(self_):
            calls.append(1)
            return real(self_)
        pol._Budget.check = count
        try:
            pol.confine(call("Write", {"file_path": "a/b/c/d/e/f.txt", "content": "x"}), REG, self.b.ctx())
        finally:
            pol._Budget.check = real
        self.assertGreaterEqual(len(calls), len(self.wd.split("/")) + 6)

    def test_confine_uses_both_views(self):
        mkgitdir(self.wd, "meta")
        os.makedirs(os.path.join(self.wd, "d"))
        os.symlink(os.path.join(self.wd, "meta", "hooks"), os.path.join(self.wd, "d", "h"))
        caps, _ = pol.confine(call("Write", {"file_path": "d/h/../config", "content": "x"}), REG, self.b.ctx())
        self.assertIn("permission_edit", caps)                          # real view: meta/config (kernel applies .. after the link)
        os.makedirs(os.path.join(self.wd, "plain"))
        os.symlink(os.path.join(self.wd, "plain"), os.path.join(self.wd, "meta", "lnk"))
        caps, _ = pol.confine(call("Write", {"file_path": "meta/lnk/../config", "content": "x"}), REG, self.b.ctx())
        self.assertIn("permission_edit", caps)                          # lexical view meta/config, as _protected checks both views


# ================================================================ the resolver itself
@unittest.skipIf(gitdir is None, "core.gitdir absent (kit before this change)")
class Resolver(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def r(self, rel):
        return gitdir.control_reason([os.path.join(self.root, rel)])

    def test_reasons(self):
        mkgitdir(self.root, "m", config="[core]\n\thooksPath = hk\n", bare=False)
        worktree(self.root, "w", "../m")
        self.assertEqual(self.r("x/commondir"), "pointer_name")
        self.assertEqual(self.r(".husky/pre-commit"), "hook_dir_name")
        self.assertEqual(self.r("a/.git/config"), "dotgit")
        self.assertEqual(self.r("m/config"), "gitdir")
        self.assertEqual(self.r("w/hk/pre-commit"), "hooks_path")
        self.assertIsNone(self.r("w/src/a.py"))

    def test_repo_gitdir_and_commondir_without_head(self):
        os.makedirs(os.path.join(self.root, "g"))                      # a gitdir the pointer names, layout not (yet) valid
        os.makedirs(os.path.join(self.root, "c"))
        worktree(self.root, "w", "../g")
        self.assertIsNone(self.r("w/a"))                                # git refuses an invalid gitdir: nothing runs from it
        put(self.root, "g/HEAD", "ref: refs/heads/main\n")
        put(self.root, "g/commondir", "../c\n")
        os.symlink("../g", os.path.join(self.root, "w/inside"))
        self.assertEqual(gitdir.control_reason([os.path.join(self.root, "c/hooks/pre-commit")]), None)  # c alone: no HEAD
        self.assertEqual(self.r("w/inside/logs/x"), "gitdir")           # g = HEAD + commondir

    def test_paths_must_be_absolute_and_budget_is_called(self):
        with self.assertRaises(gitdir.GitdirError):
            gitdir.control_reason(["rel/a"])
        calls = []
        gitdir.control_reason([os.path.join(self.root, "a/b/c")], lambda: calls.append(1))
        self.assertGreaterEqual(len(calls), len(self.root.split("/")))
        with self.assertRaises(gitdir.GitdirError):
            gitdir.control_reason(["/" + "/".join(["d"] * (gitdir.MAX_DEPTH + 1))])

    def test_budget_exception_propagates(self):
        class Boom(Exception):
            pass

        def check():
            raise Boom()
        with self.assertRaises(Boom):
            gitdir.control_reason([os.path.join(self.root, "a")], check)

    def test_size_caps(self):
        worktree(self.root, "w", "x" * gitdir.MAX_POINTER_BYTES)
        with self.assertRaises(gitdir.GitdirError):
            self.r("w/a")
        mkgitdir(self.root, "m", config="#" * (gitdir.MAX_CONFIG_BYTES + 1), bare=None)
        worktree(self.root, "v", "../m")
        with self.assertRaises(gitdir.GitdirError):
            self.r("v/a")

    def test_dangling_dotgit_symlink_and_special_file(self):
        os.makedirs(os.path.join(self.root, "w"))
        os.symlink("nowhere", os.path.join(self.root, "w/.git"))
        self.assertIsNone(self.r("w/a"))
        os.makedirs(os.path.join(self.root, "f"))
        os.mkfifo(os.path.join(self.root, "f/.git"))
        with self.assertRaises(gitdir.GitdirError):
            self.r("f/a")

    def test_core_worktree_tops(self):
        mkgitdir(self.root, "m", config="[core]\n\tworktree = ../elsewhere\n\thooksPath = hk\n", bare=False)
        worktree(self.root, "w", "../m")
        self.assertEqual(self.r("elsewhere/hk/x"), None)                # not enclosed by w: the enclosing walk never reaches m
        self.assertEqual(self.r("w/hk/x"), "hooks_path")
        r = gitdir.repo_resources(os.path.join(self.root, "w"), os.path.join(self.root, "m"))
        self.assertIn(os.path.join(self.root, "elsewhere/hk"), r["hooks"])
        mkgitdir(self.root, "n", config="[core]\n\tworktree =\n", bare=False)
        worktree(self.root, "v", "../n")
        self.assertEqual(self.r("v/a"), "fail_closed:core_worktree")

    def test_unparsed_program_fails_closed(self):
        mkgitdir(self.root, "m", config="[core]\n\tsshCommand = \"'unterminated\"\n", bare=False)
        worktree(self.root, "w", "../m")
        self.assertEqual(self.r("w/a"), "fail_closed:local_code_key")         # S1c2: was program_unparsed
        mkgitdir(self.root, "n", config="[core]\n\teditor = ~/bin/ed\n", bare=False)
        worktree(self.root, "v", "../n")
        self.assertEqual(self.r("v/a"), "fail_closed:local_code_key")         # S1c2: was program_home
        mkgitdir(self.root, "o", config="[core]\n\thooksPath\n", bare=False)
        worktree(self.root, "u", "../o")
        self.assertEqual(self.r("u/a"), "fail_closed:hooks_path")

    def test_gitdir_and_commondir_inside_their_own_worktree(self):
        os.makedirs(os.path.join(self.root, "w/meta"))                 # `gitdir: meta`: a gitdir with no layout yet
        put(self.root, "w/.git", "gitdir: meta\n")
        self.assertEqual(self.r("w/meta/config"), "repo_gitdir")
        self.assertIsNone(self.r("w/src/a.py"))
        os.makedirs(os.path.join(self.root, "v/c"))                    # worktree gitdir v/g (HEAD + commondir), common dir v/c
        put(self.root, "v/g/HEAD", "ref: refs/heads/main\n")
        put(self.root, "v/g/commondir", "../c\n")
        put(self.root, "v/.git", "gitdir: g\n")
        self.assertEqual(self.r("v/c/config"), "repo_commondir")
        self.assertEqual(self.r("v/c/hooks/pre-commit"), "repo_commondir")

    def test_credential_helper_and_last_hooks_path_wins(self):
        mkgitdir(self.root, "m", config="[credential]\n\thelper = !./bin/cred\n[core]\n\thooksPath = a\n\thooksPath = b\n", bare=False)
        worktree(self.root, "w", "../m")
        self.assertEqual(self.r("w/bin/cred"), "fail_closed:local_code_key")    # S1c2 G4 (e): was config_program (that file only)
        self.assertEqual(self.r("w/a/x"), "fail_closed:local_code_key")
        mkgitdir(self.root, "m2", config="[core]\n\thooksPath = a\n\thooksPath = b\n", bare=False)
        worktree(self.root, "w2", "../m2")
        self.assertEqual(self.r("w2/b/x"), "hooks_path")
        self.assertIsNone(self.r("w2/a/x"))


@unittest.skipIf(gitdir is None, "core.gitdir absent (kit before this change)")
class ConfigParser(unittest.TestCase):
    def test_documented_syntax(self):
        got = gitdir.parse_config(b'\xef\xbb\xbf# c\n[Core]\n\tHooksPath = "a b" # x\n\tbare\n[remote "Or\\"ig"]\n\turl = u\\\n  v\n'
                                  b'[branch.Main]\n\tx = 1 ; c\n[s] k = "q;#" \\t\n\tk2 =\n')
        self.assertEqual(got, [("core", None, "hookspath", "a b"), ("core", None, "bare", None), ("remote", 'Or"ig', "url", "u  v"),
                               ("branch", "main", "x", "1"), ("s", None, "k", "q;# \t"), ("s", None, "k2", "")])

    def test_rejects(self):
        for bad in (b"k = v\n", b"[core\n", b'[s "x]\n', b"[s]\nk = \"a\n", b"[s]\nk = a\\q\n", b"[s]\n=v\n", b"[]\n", b"[s]\nk v\n",
                    b"[s]\nk = \xff\n", b'[a.b "c"]\n', b"[s]\nk = a\\"):
            with self.subTest(bad=bad), self.assertRaises(gitdir.GitdirError):
                gitdir.parse_config(bad)


def _git(args, cwd=None, check=True):
    return subprocess.run([GIT] + args, cwd=cwd, env=GIT_ENV, capture_output=True, timeout=60, check=check)


@unittest.skipIf(gitdir is None or GIT is None, "needs core.gitdir and a git binary")
class RealGitOracle(unittest.TestCase):
    """git itself reports the effective gitdir / common dir / hooks dir; the resolver must name the same directories."""

    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def assert_same_as_git(self, wt):
        p = _git(["rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir", "--git-path", "hooks"], cwd=wt)
        g, c, h = [os.path.realpath(x) for x in p.stdout.decode().splitlines()]
        r = gitdir.repo_resources(wt, gitdir._enclosing_gitdir(wt))
        self.assertEqual((r["gitdir"], r["commondir"]), (g, c))
        self.assertEqual(r["hooks"][0], h)

    def test_real_layouts(self):
        r = os.path.join(self.root, "r")
        _git(["init", "-q", "-b", "main", r])
        _git(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "x"], cwd=r)
        _git(["worktree", "add", "-q", os.path.join(self.root, "wt1")], cwd=r)
        _git(["init", "-q", "--separate-git-dir", os.path.join(self.root, "meta"), os.path.join(self.root, "r2")])
        _git(["config", "core.hooksPath", "tools/hk"], cwd=os.path.join(self.root, "r2"))
        _git(["config", "core.hooksPath", os.path.join(self.root, "abs-hooks")], cwd=r)
        for wt in ("r", "wt1", "r2"):
            with self.subTest(wt=wt):
                self.assert_same_as_git(os.path.join(self.root, wt))
        self.assertEqual(gitdir.control_reason([os.path.join(self.root, "meta/config")]), "gitdir")
        self.assertEqual(gitdir.control_reason([os.path.join(self.root, "r/.git/worktrees/wt1/HEAD")]), "dotgit")

    def test_git_accepts_implies_resolver_detects(self):
        """Seeded: 300 random marker subsets; whenever git accepts the directory as a gitdir, the resolver must call it one."""
        rnd = random.Random(20261288)
        accepted = 0
        for i in range(300):
            d = os.path.join(self.root, "c%d" % i)
            os.makedirs(d)
            if rnd.random() < 0.7:
                put(d, "HEAD", rnd.choice(["ref: refs/heads/main\n", "0" * 40 + "\n", "junk\n"]))
            if rnd.random() < 0.7:
                os.makedirs(os.path.join(d, "objects"))
            if rnd.random() < 0.7:
                os.makedirs(os.path.join(d, "refs"))
            if rnd.random() < 0.5:
                put(d, "config", "[core]\n\trepositoryformatversion = 0\n")
            ok = _git(["--git-dir", d, "rev-parse", "--git-dir"], cwd=self.root, check=False).returncode == 0
            mine = gitdir.control_reason([os.path.join(d, "x")]) == "gitdir"
            accepted += ok
            if ok:
                self.assertTrue(mine, d)
        self.assertGreater(accepted, 20)

    def test_config_parser_differential(self):
        """Seeded: 600 generated configs. When git and the parser both accept, they give the same entries; when git rejects, the
        parser rejects too or the difference is recorded as a parser acceptance (counted, must stay 0). A parser rejection of a config
        git accepts is fail-closed (park) and only counted."""
        rnd = random.Random(1288)
        atoms = ["[core]", "[Core]", '[remote "o"]', '[remote "O\\"x"]', "[a.B]", "[include]", "[s", "\thooksPath = h", "\tk = \"a b\"",
                 "\tk = a\\\n b", "\tk = x ; c", "\tk = x # c", "\tk", "\tk =", "\tk = \"open", "\tk = a\\tb", "\tk = a\\qb", "# c",
                 "; c", "", "\t\tbare = true", "k = v", "\tK-2 = 9", "\tk = \"q#\"", "[x] y = z", "\tk = é", "\tk = \\\"x\\\""]
        f = os.path.join(self.root, "cfg")
        agree = git_only = parser_only = 0
        for _ in range(600):
            text = "\n".join(rnd.choice(atoms) for _ in range(rnd.randint(1, 6))) + rnd.choice(["", "\n"])
            with open(f, "w", encoding="utf-8") as fh:
                fh.write(text)
            p = _git(["config", "--file", f, "--list", "--no-includes", "-z"], check=False)
            try:
                mine = gitdir.parse_config(text.encode("utf-8"))
            except gitdir.GitdirError:
                mine = None
            if p.returncode != 0:
                if mine is not None:
                    parser_only += 1
                continue
            if mine is None:
                git_only += 1
                continue
            theirs = []
            for item in p.stdout.decode("utf-8").split("\0"):
                if item:
                    k, _, v = item.partition("\n")
                    theirs.append((k, v if "\n" in item else None))
            ours = [(".".join(x for x in (s, sub, k) if x is not None), v) for s, sub, k, v in mine]
            self.assertEqual(ours, theirs, text)
            agree += 1
        self.assertGreater(agree, 100)
        self.assertEqual(parser_only, 0)


# ================================================================ seeded differential fuzz: resolver + confine() vs a spec oracle
NAMES = ["a", "b", "src", "meta", "store", "objects", "refs", "hooks", "lib", "x.git", "tools", "Config", "head", "data"]
FUZZ_N = 1000


def _gen(rnd, root):
    """Build a random tree under `root` (realpath) -> model {gitdirs, partial, worktrees, links}: the generator's own record of what
    it built, which the oracle reads instead of the filesystem."""
    m = {"gitdirs": set(), "partial": {}, "worktrees": {}, "links": {}, "fail": set()}
    dirs = [""]
    for _ in range(rnd.randint(1, 4)):
        parent = rnd.choice(dirs)
        rel = os.path.join(parent, rnd.choice(NAMES) + str(rnd.randint(0, 3)))
        kind = rnd.random()
        if os.path.exists(os.path.join(root, rel)):
            continue
        if kind < 0.35:
            mkgitdir(root, rel)
            m["gitdirs"].add(rel)
        elif kind < 0.6:
            os.makedirs(os.path.join(root, rel))
            have = set()
            for name, isdir in (("HEAD", False), ("config", False), ("objects", True), ("refs", True)):
                if rnd.random() < 0.4:
                    if isdir:
                        os.makedirs(os.path.join(root, rel, name))
                    else:
                        put(root, os.path.join(rel, name), "ref: refs/heads/main\n" if name == "HEAD" else "[core]\n")
                    have.add(name)
            if "HEAD" in have and len(have) >= 2:
                m["gitdirs"].add(rel)
            else:
                m["partial"][rel] = have
        else:
            os.makedirs(os.path.join(root, rel))
        dirs.append(rel)
    for g in sorted(m["gitdirs"]):
        if rnd.random() < 0.6:
            wt = os.path.join(rnd.choice([d for d in dirs if not any(d == x or d.startswith(x + "/") for x in m["gitdirs"])] or [""]),
                              "w%d" % rnd.randint(0, 9))
            if os.path.exists(os.path.join(root, wt, ".git")) or any(wt == x or wt.startswith(x + "/") for x in m["gitdirs"]):
                continue
            hooks, cfg, fail = None, "[core]\n\tbare = false\n", False
            r = rnd.random()
            if r < 0.3:
                hooks = rnd.choice(["hk", "tools/hk", "../shared%d" % rnd.randint(0, 2)])
                cfg += "\thooksPath = %s\n" % hooks
            elif r < 0.4:
                cfg += "[include]\n\tpath = other\n"
                fail = True
            put(root, os.path.join(g, "config"), cfg)
            target = rnd.choice([os.path.relpath(os.path.join(root, g), os.path.join(root, wt)), os.path.join(root, g)])
            worktree(root, wt, target)
            m["worktrees"][wt] = (g, hooks, fail)
            dirs.append(wt)
    for _ in range(rnd.randint(0, 2)):
        src = rnd.choice(dirs)
        name = "ln%d" % rnd.randint(0, 9)
        if src and not os.path.lexists(os.path.join(root, name)):
            os.symlink(os.path.join(root, src), os.path.join(root, name))
            m["links"][name] = src
    return m, dirs


def _target(rnd, dirs, m):
    base = rnd.choice(dirs + list(m["links"]) + [""])
    tail = rnd.choice(["", "config", "HEAD", "hooks/pre-commit", "objects/aa/bb", "src/a.py", "hk/x", "tools/hk/pre-commit",
                       "commondir", ".husky/x", "README", "refs/heads/main", "head"])
    return os.path.normpath(os.path.join(base, tail or "f.txt"))


def _oracle(rel, m):
    """Spec oracle (GITDIR-DECISIONS.md "Fuzz oracle"): from the generator model only."""
    parts = rel.split("/")
    if parts[-1].lower() in ("commondir", "gitdir") or any(p.lower() in (".githooks", ".husky") for p in parts[:-1]):
        return True
    if parts[0] in m["links"]:
        rel = os.path.normpath(os.path.join(m["links"][parts[0]], *parts[1:]))
        parts = rel.split("/")
    under = lambda p, d: d == "" or p == d or p.startswith(d + "/")   # noqa: E731
    if any(under(rel, g) for g in m["gitdirs"]):
        return True
    for d, have in m["partial"].items():                                # the write would complete the layout
        if under(rel, d) and rel != d:
            first = rel[len(d):].lstrip("/").split("/")
            isdir = len(first) > 1
            name = {"head": "HEAD", "config": "config", "objects": "objects", "refs": "refs", "commondir": "commondir"}.get(
                first[0].lower())
            if name and (name in ("objects", "refs")) == isdir:
                full = have | {name}
                if "HEAD" in full and len(full) >= 2:
                    return True
    for wt, (g, hooks, fail) in m["worktrees"].items():
        if under(rel, wt) and rel != os.path.join(wt, ".git"):
            if fail:
                return True
            if hooks is not None and under(rel, os.path.normpath(os.path.join(wt, hooks))):
                return True
    return False


@unittest.skipIf(gitdir is None, "core.gitdir absent (kit before this change)")
class Fuzz(unittest.TestCase):
    def test_resolver_and_confine_agree_with_the_spec_oracle(self):
        rnd = random.Random(20261288)
        n = prot = 0
        for i in range(FUZZ_N):
            b = Box()
            try:
                wd = os.path.realpath(b.wd)
                m, dirs = _gen(rnd, wd)
                for _ in range(3):
                    rel = _target(rnd, dirs, m)
                    want = _oracle(rel, m)
                    lex, real = os.path.normpath(os.path.join(wd, rel)), os.path.realpath(os.path.join(wd, rel))
                    got = gitdir.control_reason((lex, real)) is not None
                    caps, _ = pol.confine(call("Write", {"file_path": rel, "content": "x"}), REG, b.ctx())
                    ctx = "seed 20261288 tree %d target %s model %r" % (i, rel, m)
                    self.assertEqual(got, want, ctx)
                    self.assertEqual("permission_edit" in caps, want, ctx)
                    n += 1
                    prot += want
            finally:
                b.cleanup()
        self.assertGreaterEqual(n, 3 * FUZZ_N)
        self.assertGreater(prot, n // 10)
        self.assertLess(prot, n - n // 10)


# ================================================================ docs
class GitdirDocs(unittest.TestCase):
    def test_decision_doc(self):
        with open(os.path.join(KIT, "docs", "autonomy", "GITDIR-DECISIONS.md"), encoding="utf-8") as f:
            doc = f.read()
        for word in ("Failing-before evidence", "Fuzz oracle", "Mutation results", "Regression table (results)", "TOCTOU", "NOT verified",
                     ".gitattributes", "include", "worktreeConfig", "core.hooksPath"):
            self.assertIn(word, doc)
        self.assertNotRegex(doc, r"(?i)independent (other-vendor|vendor) review (was|is) (done|performed)")
        self.assertNotIn("99%", doc)

    def test_no_subprocess_in_the_resolver(self):
        with open(os.path.join(KIT, "core", "gitdir.py"), encoding="utf-8") as f:
            src = f.read()
        for word in ("subprocess", "os.exec", "os.system", "os.popen", "os.spawn", "import pty"):
            self.assertNotIn(word, src)


if __name__ == "__main__":
    unittest.main()
