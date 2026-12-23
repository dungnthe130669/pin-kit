"""Fixes for the same-family adversarial review R1 of the gitdir surface (docs/autonomy/GITDIR-DECISIONS.md "R1 fixes"), findings F1-F6:

F1 (HIGH) a bounded-shell `mkdir` (or a directory `mv -n -T` destination) completes a git directory layout: the leaf of such an operand is
   a DIRECTORY, and every operand is judged against the union of what the whole call creates.
F2 (MEDIUM) an absolute system/global `core.hooksPath` directory outside every repository: writes INTO it are protected (`hooks_path`), and
   `dir_mutation_reason` agrees with `control_reason` (a differential test).
F3 (MEDIUM) the system/global config FILES themselves (as git resolves them, symlink hops and target included) are protected (`config_file`).
F4 (MEDIUM) path words inside attached options (`-F/p`, `--opt=/p`) and `file://` URLs are resolved; an ambiguous form fails closed.
F5 (LOW) `imap.tunnel`, `instaweb.httpd`, `instaweb.browser`, `instaweb.modulePath`, `help.browser` are program keys.
F6 (LOW) maybe-bool values follow git's own parsing (no whitespace stripping): a value git treats as a command never counts as a boolean.

Written before the code; the failing-before run on <private-sha> is recorded in GITDIR-DECISIONS.md "R1 fixes". Gate tests call the
real `autonomy_gate.decide()`. The git config environment is pinned to temp files (the host's own git config is never read). The fuzz
oracle (F4) is this file's generator model (what each generated word means), never the code under test. Nothing here runs a subprocess.
Same model family (Opus) as the code and the review: weaker evidence than a vendor-independent review."""
import os, random, shutil, sys, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts)
from core import gitdir  # noqa: E402
from test_b0b_review import Box  # noqa: E402
from test_gitdir import put  # noqa: E402
from test_gitdir_s1c2 import _S, git_env  # noqa: E402
from test_bsh_s1b import _B, bsh, GRANTS, ALLOW_WW, WW  # noqa: E402


class _NoRepo(_B):
    """`_B` without the repository at the workdir top (the review's repro: a plain workdir)."""

    def setUp(self):
        super().setUp()
        shutil.rmtree(os.path.join(self.wd, ".git"))


# ================================================================ F1: mkdir / directory mv completes a gitdir layout
class F1Mkdir(_NoRepo):
    def test_review_repro_mkdir_two_leaves_after_head(self):
        """r1: g/hooks/pre-receive and g/HEAD written, then `mkdir -p g/objects g/refs` completes a bare repository."""
        put(self.wd, "g/hooks/pre-receive", "#!/bin/sh\n")
        put(self.wd, "g/HEAD", "ref: refs/heads/main\n")
        self.edit(["mkdir", "-p", "g/objects", "g/refs"])

    def test_single_leaf_mkdir_completes_the_layout(self):
        put(self.wd, "g/HEAD", "ref: refs/heads/main\n")
        self.edit(["mkdir", "g/objects"], ["mkdir", "-p", "g/refs"], ["mkdir", "g/OBJECTS"], ["mkdir", "-p", "--", "g/refs"])

    def test_same_in_a_repository_workdir(self):
        from test_gitdir import mkgitdir
        mkgitdir(self.wd, ".git", config=_S.LOCAL, bare=False)
        put(self.wd, "sub/x/HEAD", "ref: refs/heads/main\n")
        self.edit(["mkdir", "-p", "sub/x/objects"])

    def test_controls_stay_caught(self):
        """r1b: the two-call variant is caught on the second call; non-leaf operands are caught."""
        put(self.wd, "g/HEAD", "ref: refs/heads/main\n")
        os.makedirs(os.path.join(self.wd, "g", "objects"))
        self.edit(["mkdir", "-p", "g/refs"])
        shutil.rmtree(os.path.join(self.wd, "g", "objects"))
        self.edit(["mkdir", "-p", "g/objects/pack", "g/refs/heads"])

    def test_directory_mv_destination_is_a_directory_leaf(self):
        put(self.wd, "g/HEAD", "ref: refs/heads/main\n")
        os.makedirs(os.path.join(self.wd, "staging"))
        self.edit(["mv", "-n", "-T", "staging", "g/objects"], ["mv", "-n", "-T", "staging", "g/refs"])

    def test_symlink_mv_destination_counts_as_either_type(self):
        put(self.wd, "g/HEAD", "ref: refs/heads/main\n")
        os.makedirs(os.path.join(self.wd, "d"))
        os.symlink("d", os.path.join(self.wd, "ln"))
        self.edit(["mv", "-n", "-T", "ln", "g/objects"])

    def test_file_mv_destination_named_like_a_dir_marker_is_not_a_layout(self):
        put(self.wd, "g/HEAD", "ref: refs/heads/main\n")
        self.ok(["mv", "-n", "-T", "a.txt", "g/objects"])

    def test_ordinary_mkdirs_stay_allowed(self):
        self.ok(["mkdir", "-p", "src/pkg/tests"], ["mkdir", "-p", "objects", "refs"], ["mkdir", "-p", "a/objects", "b/refs"],
                ["mkdir", "-p", "docs/refs", "docs/objects"])
        put(self.wd, "notes/HEAD.md", "x\n")
        self.ok(["mkdir", "-p", "notes/objects", "notes/refs"])


class F1Resolver(unittest.TestCase):
    """The resolver API itself: `created` = every (path, is_dir) the call creates (is_dir None: either type)."""

    def setUp(self):
        self.d = os.path.realpath(__import__("tempfile").mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        cm = git_env()
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)

    def cr(self, paths, created=()):
        return gitdir.control_reason([os.path.join(self.d, p) for p in paths],
                                     created=[(os.path.join(self.d, p), k) for p, k in created])

    def test_leaf_directory(self):
        put(self.d, "x/HEAD", "h\n")
        self.assertIsNone(self.cr(["x/objects"]))
        self.assertEqual(self.cr(["x/objects"], [("x/objects", True)]), "gitdir")
        self.assertIsNone(self.cr(["x/objects"], [("x/objects", False)]))
        self.assertEqual(self.cr(["x/objects"], [("x/objects", None)]), "gitdir")

    def test_sibling_operands_see_each_other(self):
        """Union: `x` is empty; the call creates x/HEAD (a file) and x/objects (a dir); each operand alone completes nothing."""
        os.makedirs(os.path.join(self.d, "x"))
        both = [("x/HEAD", False), ("x/objects", True)]
        self.assertIsNone(self.cr(["x/objects"], [("x/objects", True)]))
        self.assertEqual(self.cr(["x/objects"], both), "gitdir")
        self.assertEqual(self.cr(["x/HEAD"], both), "gitdir")
        self.assertEqual(self.cr(["x/other"], both), "gitdir")
        self.assertIsNone(self.cr(["y/other"], both))

    def test_the_same_path_with_two_kinds_is_either(self):
        put(self.d, "x/HEAD", "h\n")
        self.assertEqual(self.cr(["x/objects"], [("x/objects", False), ("x/objects", True)]), "gitdir")
        self.assertEqual(self.cr(["x/objects"], [("x/objects", True), ("x/objects", False)]), "gitdir")

    def test_bsh_created_set(self):
        """`_bsh_created`: every mkdir operand and its ancestors are directories (three forms); a mv destination has the source's type."""
        from core import autonomy_policy as pol
        from test_b0b_review import REG
        os.makedirs(os.path.join(self.d, "src"))
        put(self.d, "f", "x")
        os.symlink("src", os.path.join(self.d, "ln"))
        m = pol.bsh_match(["mkdir", "-p", "a/b", "c"], WW, REG)
        got = dict(pol._bsh_created(m, self.d, self.d))
        for rel in ("a/b", "a", "c", ""):
            self.assertIs(got.get(os.path.normpath(os.path.join(self.d, rel))), True, rel)
        for src, kind in (("src", True), ("f", False), ("ln", None), ("absent", None)):
            m = pol.bsh_match(["mv", "-n", "-T", src, "dst"], WW, REG)
            self.assertEqual(pol._bsh_created(m, self.d, self.d), [(os.path.join(self.d, "dst"), kind)], src)

    def test_dir_mutation_reason_takes_the_same_created_set(self):
        put(self.d, "x/HEAD", "h\n")
        p = os.path.join(self.d, "x/refs")
        self.assertIsNone(gitdir.dir_mutation_reason([p]))
        self.assertEqual(gitdir.dir_mutation_reason([p], created=[(p, True)]), "gitdir")

    def test_created_validation(self):
        for bad in ([("rel/x", True)], [(1, True)], [("/a\0b", True)], [("/a", "yes")], ["/a"]):
            with self.subTest(bad=bad):
                with self.assertRaises(gitdir.GitdirError):
                    gitdir.control_reason([os.path.join(self.d, "q")], created=bad)


# ================================================================ F2: absolute global hooksPath outside every repository
class F2GlobalHooks(_NoRepo):
    def setUp(self):
        super().setUp()
        self.hooks = os.path.join(self.wd, "shared-hooks")
        os.makedirs(self.hooks)
        put(self.wd, "stage.sh", "x\n")

    def test_review_repro_writes_and_moves_into_it(self):
        self.glob("[core]\n\thooksPath = %s\n" % self.hooks)
        self.protected("shared-hooks/pre-commit", "shared-hooks/sub/x")
        self.edit(["mv", "-n", "-T", "stage.sh", "shared-hooks/post-checkout"], ["mkdir", "shared-hooks/d"],
                  ["mv", "-n", "-T", "shared-hooks", "sh-old"])
        self.allowed("stage2.sh", "shared-hooks-notes/x")
        self.ok(["mkdir", "shared-hooks-notes"])

    def test_home_form_and_symlinked_form(self):
        home = os.path.join(self.out, "home")
        os.makedirs(home, exist_ok=True)
        os.symlink(self.hooks, os.path.join(home, "hk"))
        self.glob("[core]\n\thooksPath = ~/hk\n")
        self.protected("shared-hooks/pre-push")

    def test_inside_a_repository_with_a_local_override_it_is_still_protected(self):
        """The global dir stays every OTHER repository's hooks dir even where a local hooksPath overrides it."""
        from test_gitdir import mkgitdir
        mkgitdir(self.wd, ".git", config="[core]\n\thooksPath = .myhooks\n", bare=False)
        self.glob("[core]\n\thooksPath = %s\n" % self.hooks)
        self.protected("shared-hooks/pre-commit", ".myhooks/pre-commit")
        self.allowed("src/a.py")

    def test_relative_global_hooks_path_is_per_repository_only(self):
        self.glob("[core]\n\thooksPath = shared-hooks\n")
        self.allowed("shared-hooks/pre-commit")                 # no repository here: a relative value names no directory


class F2Differential(_S):
    """`dir_mutation_reason` and `control_reason` agree on the global absolute hooks dir: inside or equal -> both `hooks_path`; an ancestor
    -> control None, mutation `dir_contains:hooks_path`; a sibling -> both None."""

    def test_agreement(self):
        shutil.rmtree(os.path.join(self.wd, ".git"))
        hooks = os.path.join(self.wd, "a", "hk")
        os.makedirs(hooks)
        self.glob("[core]\n\thooksPath = %s\n" % hooks)
        rows = {"a/hk": ("hooks_path", "hooks_path"), "a/hk/pre-commit": ("hooks_path", "hooks_path"),
                "a/hk/x/y": ("hooks_path", "hooks_path"), "a": (None, "dir_contains:hooks_path"), ".": (None, "dir_contains:hooks_path"),
                "a/hk2": (None, None), "b": (None, None), "a/h": (None, None)}
        for rel, (want_c, want_m) in rows.items():
            with self.subTest(rel=rel):
                p = os.path.normpath(os.path.join(self.wd, rel))
                self.assertEqual((gitdir.control_reason([p]), gitdir.dir_mutation_reason([p])), (want_c, want_m))


# ================================================================ F3: the system/global config files themselves
class F3ConfigFiles(_NoRepo):
    def setUp(self):
        super().setUp()
        self.target = put(self.wd, "dotfiles/gitconfig", "")
        self.home = os.path.join(self.out, "home")
        os.makedirs(self.home, exist_ok=True)

    def test_review_repro_symlinked_home_gitconfig(self):
        os.symlink(self.target, os.path.join(self.home, ".gitconfig"))
        with git_env(HOME=self.home, GIT_CONFIG_GLOBAL=None):
            self.protected("dotfiles/gitconfig")
            self.edit(["mv", "-n", "-T", "x", "dotfiles/gitconfig"], ["mv", "-n", "-T", "dotfiles", "df2"])
            self.allowed("dotfiles/other")

    def test_renaming_the_directory_that_holds_the_config_name(self):
        """The lexical name counts too: renaming the home dir that holds a symlinked `.gitconfig` changes what git reads (kills m17)."""
        h = os.path.join(self.wd, "h")
        os.makedirs(h)
        os.symlink(self.target, os.path.join(h, ".gitconfig"))
        with git_env(HOME=h, GIT_CONFIG_GLOBAL=None, XDG_CONFIG_HOME=os.path.join(self.out, "xdg")):
            self.edit(["mv", "-n", "-T", "h", "h-old"])
            self.ok(["mv", "-n", "-T", "a.txt", "h-notes.txt"])

    def test_git_config_global_inside_the_workdir(self):
        with git_env(HOME=self.home, GIT_CONFIG_GLOBAL=self.target):
            self.protected("dotfiles/gitconfig")

    def test_xdg_and_absent_files_are_protected_before_they_exist(self):
        with git_env(HOME=self.wd, XDG_CONFIG_HOME=os.path.join(self.wd, "xdg"), GIT_CONFIG_GLOBAL=None):
            self.protected("xdg/git/config", ".gitconfig")
            self.edit(["mkdir", "-p", "xdg/git/config"])
            self.allowed("xdg/git/ignore-notes", "gitconfig.md")

    def test_git_config_system_inside_the_workdir(self):
        with git_env(HOME=self.home, GIT_CONFIG_NOSYSTEM=None, GIT_CONFIG_SYSTEM=self.target):
            self.protected("dotfiles/gitconfig")

    def test_symlink_hops_are_protected_too(self):
        hop = os.path.join(self.wd, "dotfiles", "hop")
        os.symlink(self.target, hop)
        os.symlink(hop, os.path.join(self.home, ".gitconfig"))
        with git_env(HOME=self.home, GIT_CONFIG_GLOBAL=None):
            self.protected("dotfiles/hop", "dotfiles/gitconfig")
            self.edit(["mv", "-n", "-T", "x", "dotfiles/hop"])

    def test_no_config_file_in_the_workdir_changes_nothing(self):
        self.allowed("dotfiles/gitconfig")


# ================================================================ F4: attached options and file:// URLs
class F4Resolve(unittest.TestCase):
    H = "/hh/u"

    def rc(self, v):
        return gitdir.resolve_command(v, self.H)

    def test_review_forms(self):
        self.assertIn(("abs", "/w/ssh_config"), self.rc("ssh -F/w/ssh_config"))
        self.assertIn(("abs", "/w/keys"), self.rc("less -k/w/keys"))
        self.assertIn(("abs", "/w/t.cfg"), self.rc("tool --cfg file:///w/t.cfg"))
        self.assertIn(("abs", "/w/t.cfg"), self.rc("tool --cfg=file:///w/t.cfg"))
        self.assertIn(("abs", "/w/c"), self.rc("tool --cfg=/w/c"))
        self.assertIn(("abs", "/hh/u/c"), self.rc("tool -F~/c"))
        self.assertIn(("rel", "./c"), self.rc("tool -F./c"))
        self.assertIn(("abs", "/w/c"), self.rc("tool key=/w/c"))
        self.assertIn(("abs", "/w/c"), self.rc("tool a:/w/c"))

    def test_ambiguous_forms_fail_closed(self):
        for v in ("ssh -Fx/y", "tool --cfg/x", "tool file://host/p", "tool file://./p", "tool -F~u/x", "tool file:///a%2Fb",
                  "tool x@file:///p", "tool --a=-b/c"):
            with self.subTest(v=v):
                self.assertIsNone(self.rc(v))

    def test_remote_urls_and_plain_options_name_no_file(self):
        self.assertEqual(self.rc("tool --url https://example.invalid/x -R --color"), [])
        self.assertEqual(self.rc("tool --url=ssh://h/x"), [])
        self.assertEqual(self.rc("less -R"), [])

    def test_script_refs_resolve_attached_options_too(self):
        self.assertIn("/w/conf", gitdir._script_refs("exec ssh -F/w/conf \"$@\"\n"))
        self.assertIn("/w/t", gitdir._script_refs("tool --cfg=file:///w/t\n"))
        self.assertIsNone(gitdir._script_refs("tool -Fx/y\n"))
        self.assertEqual(gitdir._script_refs("curl -fsSL https://example.invalid/x\n"), [])


class F4Gate(_S):
    def test_review_repro(self):
        for cfg, rel in (("[core]\n\tsshCommand = ssh -F%s/ssh_config\n", "ssh_config"), ("[core]\n\tpager = less -k%s/keys\n", "keys"),
                         ("[diff \"x\"]\n\ttextconv = tool --cfg file://%s/t.cfg\n", "t.cfg")):
            with self.subTest(rel=rel):
                self.glob(cfg % self.wd)
                self.protected(rel)
                self.allowed("src/a.py")

    def test_ambiguous_global_value_flags_every_repository(self):
        self.glob("[core]\n\tsshCommand = ssh -Fconf/x\n")
        self.protected("src/a.py")


# F4 fuzz: the generator decides what each word names (its model), the resolver is checked against it
_PLAIN = ("-R", "--color", "x", "-v", "--", "-", "auth", "--timeout", "3600")


def _word(rnd, wd, home):
    """-> (word, ("abs"|"rel", path) | None | "FAIL"): the meaning of the word by construction."""
    p = "/".join(rnd.choice(("a", "b", "c.cfg", "d")) for _ in range(rnd.randint(1, 3)))
    ab = wd + "/" + p
    r = rnd.randrange(14)
    if r == 0:
        return rnd.choice(_PLAIN), None
    if r == 1:
        return ab, ("abs", ab)
    if r == 2:
        return "-" + rnd.choice("FkIc") + ab, ("abs", ab)
    if r == 3:
        return "--" + rnd.choice(("cfg", "file", "config")) + "=" + ab, ("abs", ab)
    if r == 4:
        return "file://" + ab, ("abs", ab)
    if r == 5:
        return "--cfg=file://" + ab, ("abs", ab)
    if r == 6:
        return rnd.choice(("key", "opt", "x")) + "=" + ab, ("abs", ab)
    if r == 7:
        return rnd.choice(("https", "ssh", "git")) + "://example.invalid/" + p, None
    if r == 8:
        return "-" + rnd.choice("FkI") + rnd.choice("xyz") + "/" + p, "FAIL"
    if r == 9:
        return "file://host" + ab, "FAIL"
    if r == 10:
        return "-F~/" + p, ("abs", os.path.normpath(home + "/" + p))
    if r == 11:
        return "./" + p, ("rel", "./" + p)
    if r == 12:
        return "--" + rnd.choice(("cfg", "x")) + "/" + p, "FAIL"
    return "-F./" + p, ("rel", "./" + p)


class F4Fuzz(unittest.TestCase):
    N = 2000

    def test_resolver_against_the_generator_model(self):
        rnd = random.Random(20261210)
        wd, home = "/w/k", "/hh/u"
        disagree = []
        for i in range(self.N):
            words = [rnd.choice(("tool", "/usr/bin/tool", "ssh", "less"))]
            want, fail = [], False
            for _ in range(rnd.randint(1, 4)):
                w, m = _word(rnd, wd, home)
                words.append(w)
                if m == "FAIL":
                    fail = True
                elif m is not None:
                    want.append((m[0], os.path.normpath(m[1]) if m[0] == "abs" else m[1]))
            if words[0].startswith("/"):
                want.append(("abs", words[0]))
            got = gitdir.resolve_command(" ".join(words), home)
            if fail:
                ok = got is None
            else:
                ok = got is not None and all(x in got for x in want)
            if not ok:
                disagree.append((" ".join(words), want, fail, got))
        self.assertEqual(disagree[:5], [], "%d/%d disagree" % (len(disagree), self.N))


# ================================================================ F5: program keys from git 2.43.0 git-config(1)
class F5Keys(_S):
    KEYS = (("imap", None, "tunnel"), ("instaweb", None, "httpd"), ("instaweb", None, "browser"), ("instaweb", None, "modulepath"),
            ("help", None, "browser"))

    def test_kind(self):
        for k in self.KEYS:
            with self.subTest(key=k):
                self.assertEqual(gitdir.kind_of(*k, "x"), "prog")
        for k in (("imap", None, "host"), ("instaweb", None, "port"), ("help", None, "format"), ("help", None, "autocorrect")):
            with self.subTest(key=k):
                self.assertIsNone(gitdir.kind_of(*k, "x"))

    def test_review_repro(self):
        self.glob("[imap]\n\ttunnel = %s/t.sh\n" % self.wd)
        self.protected("t.sh")
        self.allowed("src/a.py")
        self.glob("")
        self.local("[imap]\n\ttunnel = ./x\n")
        self.protected("src/a.py")



class Docs(unittest.TestCase):
    def test_docs_record_the_derivation(self):
        with open(os.path.join(KIT, "docs", "autonomy", "GITDIR-DECISIONS.md"), encoding="utf-8") as f:
            doc = f.read()
        for s in ("imap.tunnel", "instaweb.httpd", "instaweb.browser", "instaweb.modulePath", "help.browser", "R1 fixes",
                  "not an audit of git's source", "gitcvs.dbDriver", "NOT verified (R1 fixes)"):
            self.assertIn(s, doc)


# ================================================================ F6: git's maybe-bool, exactly
class F6Bool(_S):
    def test_bool_parse(self):
        for v, want in ((None, True), ("", False), ("true", True), ("TRUE", True), ("Yes", True), ("on", True), ("1", True),
                        ("false", False), ("No", False), ("OFF", False), ("0", False),
                        (" on", None), ("on ", None), (" 1", None), ("\ttrue", None), ("2", None), ("0x1", None), ("1k", None),
                        ("tru", None), ("ON\n", None), ("ｏｎ", None), ("on\u200b", None)):
            with self.subTest(v=v):
                self.assertIs(gitdir._bool(v), want)

    def test_whitespace_maybe_bool_is_a_command(self):
        for sec, key in (("core", "fsmonitor"), ("pager", "log")):
            for v in (" on", "true ", "\tfalse"):
                with self.subTest(sec=sec, v=v):
                    self.assertEqual(gitdir.kind_of(sec, None, key, v), "prog")

    def test_review_repro_local_quoted(self):
        self.local('[core]\n\tfsmonitor = " on"\n')
        self.protected("src/a.py")
        self.local("[core]\n\tfsmonitor = true\n")
        self.allowed("src/a.py")


if __name__ == "__main__":
    unittest.main()
