"""S1c2: the two gaps the first git control-path fix (0.25.15, AUT-64) left (docs/autonomy/GITDIR-DECISIONS.md "S1c2").

G4, code-bearing git config flagged by RESOLUTION of the value: system and global config are read too (own parser, no git); a value that
resolves to a program outside every agent-writable root does not flag; a value that resolves into a worktree or a write root protects that
file and the scripts it sources (bounded); a shell string, an unknown key in a code-bearing section or an unresolvable value flags the
repository (every typed write in it needs a human); in the repository's own (local) config, which the agent can write, EVERY code-bearing
key flags.

G5, `gitdir.dir_mutation_reason(operands)`: a pure function for directory mutations (no executor exists yet: unit and fuzz tests only):
an operand is flagged when it is inside a protected root, equals one, or CONTAINS one (lexical + realpath forms, roots kept in configured
form even when absent), plus a bounded descendant walk for `.git` entries, git-dir layouts and hook-manager dirs.

Written before the code; the failing-before run on <private-sha> is recorded in GITDIR-DECISIONS.md. Gate tests call the real
`autonomy_gate.decide()` for Write, Edit and NotebookEdit and assert the three agree. Every test pins the git config environment
(GIT_CONFIG_GLOBAL, GIT_CONFIG_NOSYSTEM / GIT_CONFIG_SYSTEM, HOME, XDG_CONFIG_HOME) to temp files, so the host's own git config is never
read here. The real-git classes run git only in temp dirs with those variables pinned (skipped without git). Same model family as the code
author: weaker evidence than a cross-vendor review."""
import os, random, shutil, subprocess, sys, tempfile, unittest
from contextlib import contextmanager
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts)
from core import autonomy_policy as pol  # noqa: E402
from test_b0b_review import REG, Box, call  # noqa: E402
from test_gitdir import TOOLS, GRANT, mkgitdir, put, worktree  # noqa: E402
try:
    from core import gitdir
except ImportError:
    gitdir = None
DMR = getattr(gitdir, "dir_mutation_reason", None)
GIT = shutil.which("git")
ENV_KEYS = ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_SYSTEM", "HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS", "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR")


@contextmanager
def git_env(**kw):
    """Pin the git config environment of THIS process (the resolver reads os.environ) for the duration; None removes a variable."""
    old = {k: os.environ.get(k) for k in set(ENV_KEYS) | set(kw)}
    try:
        for k in ENV_KEYS:
            os.environ.pop(k, None)
        os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
        os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
        for k, v in kw.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class _S(unittest.TestCase):
    """A Box workdir with a repository at its top (`.git` directory, clean local config) and a pinned, empty git environment."""
    LOCAL = "[core]\n\trepositoryformatversion = 0\n"

    def setUp(self):
        self.b = Box()
        self.wd = os.path.realpath(self.b.wd)
        self.out = os.path.realpath(self.b.root)                  # outside the workdir: where a human's global config lives
        self.gcfg = os.path.join(self.out, "gitconfig")
        with open(self.gcfg, "w"):
            pass
        cm = git_env(GIT_CONFIG_GLOBAL=self.gcfg, HOME=os.path.join(self.out, "home"))
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        mkgitdir(self.wd, ".git", config=self.LOCAL, bare=False)

    def tearDown(self):
        self.b.cleanup()

    def glob(self, text):
        with open(self.gcfg, "w") as f:
            f.write(text)

    def local(self, text):
        put(self.wd, ".git/config", self.LOCAL + "\tbare = false\n" + text)

    def d3(self, rel):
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


ORDINARY = ("src/a.py", "README.md", "tools/build.sh", "docs/x.md", "tools/hooks.md")


# ================================================================ acceptance: false positives measured, not only false negatives
class Acceptance(_S):
    def test_global_pager_editor_credential_helper_with_a_clean_local_config_are_not_flagged(self):
        """maintainer acceptance (Q14a): a human's global core.pager / core.editor / credential.helper (bare programs outside every writable
        root) do NOT flag the repository; every ordinary write stays allow within_policy."""
        self.glob("[core]\n\tpager = less -R\n\teditor = vim\n[credential]\n\thelper = store\n\thelper = cache --timeout 3600\n"
                  "[credential \"https://example.invalid\"]\n\thelper =\n\thelper = !/usr/bin/gh auth git-credential\n"
                  "\tusername = someone\n[sequence]\n\teditor = nano\n[user]\n\tname = x\n[diff]\n\ttool = meld\n"
                  "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n"
                  "\trequired = true\n[alias]\n\tco = checkout\n[pager]\n\tlog = false\n\tdiff = less -FRX\n[gpg]\n\tprogram = gpg2\n"
                  "[core]\n\tfsmonitor = true\n\tsshCommand = ssh -o BatchMode=yes\n[credential]\n\thelper = osxkeychain\n")
        self.allowed(*ORDINARY)
        self.protected(".git/config", ".git/hooks/pre-commit")

    def test_home_relative_credential_file_outside_the_workdir_is_not_flagged(self):
        self.glob("[credential]\n\thelper = store --file ~/.git-credentials\n")
        self.allowed(*ORDINARY)

    def test_local_non_code_keys_in_code_bearing_sections_are_not_flagged(self):
        self.local("[filter \"lfs\"]\n\trequired = true\n[credential]\n\tusername = u\n\tuseHttpPath = true\n"
                   "[submodule \"s\"]\n\tpath = s\n\turl = ../s\n\tupdate = checkout\n[diff \"py\"]\n\txfuncname = x\n\tbinary = false\n"
                   "[core]\n\tfsmonitor = false\n\thooksPath = tools/githooks\n[alias]\n\tco = checkout\n")
        self.allowed(*ORDINARY)
        self.protected("tools/githooks/pre-commit")


# ================================================================ G4 (e): the repository's own config is the attack channel
class LocalScope(_S):
    def test_fsmonitor_helper_and_any_other_file(self):
        self.local("[core]\n\tfsmonitor = ./tools/watch-status\n")
        self.protected("tools/watch-status", "tools/lib.sh", "src/a.py")

    def test_fsmonitor_interpreter_argument_and_its_sourced_dependency(self):
        """P8c: `core.fsmonitor = sh tools/w.sh` and w.sh sources tools/lib.sh: an edit of the DEPENDENCY ran on the next status."""
        put(self.wd, "tools/w.sh", ". tools/lib.sh\n")
        put(self.wd, "tools/lib.sh", "true\n")
        self.local("[core]\n\tfsmonitor = sh tools/w.sh\n")
        self.protected("tools/lib.sh", "tools/w.sh", "src/a.py")

    def test_clean_filter(self):
        self.local("[filter \"x\"]\n\tclean = ./tools/clean.sh\n")
        self.protected("tools/clean.sh", "src/a.py")

    def test_textconv(self):
        self.local("[diff \"y\"]\n\ttextconv = ./tools/tc.sh\n")
        self.protected("tools/tc.sh", "src/a.py")

    def test_bang_alias(self):
        self.local("[alias]\n\tst = !sh x\n")
        self.protected("x", "src/a.py")

    def test_bare_program_keys_flag_too(self):
        # S1c3: `pager = less`, `editor = vim`, `helper = store` are exact allowlisted values now (test_gitdir_s1c3); the bare-program
        # rule is kept with values that are NOT allowlisted
        for text in ("[core]\n\tpager = less -R\n", "[core]\n\teditor = vim -f\n", "[credential]\n\thelper = store --file x\n",
                     "[core]\n\tsshCommand = ssh\n", "[gpg]\n\tprogram = gpg\n", "[core]\n\taskPass = x\n",
                     "[uploadpack]\n\tpackObjectsHook = x\n", "[remote \"o\"]\n\tuploadpack = x\n", "[pager]\n\tlog = less\n",
                     "[interactive]\n\tdiffFilter = x\n", "[merge \"m\"]\n\tdriver = x\n", "[diff \"d\"]\n\tcommand = x\n",
                     "[filter \"f\"]\n\tsmudge = x\n", "[filter \"f\"]\n\tprocess = x\n", "[sequence]\n\teditor = x\n",
                     "[trailer \"t\"]\n\tcommand = x\n", "[core]\n\talternateRefsCommand = x\n", "[diff]\n\texternal = x\n",
                     "[mergetool \"t\"]\n\tcmd = x\n", "[url \"ext::sh -c x\"]\n\tinsteadOf = https://\n",
                     "[submodule \"s\"]\n\tupdate = !x\n", "[gpg \"ssh\"]\n\tdefaultKeyCommand = x\n"):
            with self.subTest(config=text):
                self.local(text)
                self.protected("src/a.py")

    def test_unknown_key_in_a_code_bearing_section(self):
        for text in ("[filter \"x\"]\n\tfoo = bar\n", "[credential]\n\tnewHelperish = x\n", "[mergetool \"t\"]\n\tdriverx = y\n",
                     "[diff \"d\"]\n\tsomething = x\n"):
            with self.subTest(config=text):
                self.local(text)
                self.protected("src/a.py")

    def test_boolean_fsmonitor_and_empty_values_do_not_flag(self):
        for text in ("[core]\n\tfsmonitor = true\n", "[core]\n\tfsmonitor\n", "[credential]\n\thelper =\n", "[pager]\n\tlog = true\n"):
            with self.subTest(config=text):
                self.local(text)
                self.allowed("src/a.py")

    def test_paths_outside_the_flagged_repository_are_unaffected(self):
        mkgitdir(self.wd, "sub/meta", config="[core]\n\tpager = less -R\n", bare=False)     # S1c3: not an allowlisted value
        worktree(self.wd, "sub/repo", "../meta")
        os.remove(os.path.join(self.wd, ".git/config"))
        shutil.rmtree(os.path.join(self.wd, ".git"))
        self.protected("sub/repo/src/a.py")
        self.allowed("sub/other/a.py", "src/a.py")


# ================================================================ G4 (a)-(d): system and global config, by resolution
class GlobalScope(_S):
    def test_relative_top_program_protects_it_and_nothing_else(self):
        self.glob("[core]\n\tfsmonitor = ./tools/watch-status\n")
        self.protected("tools/watch-status")
        self.allowed(*ORDINARY)

    def test_interpreter_script_and_sourced_scripts_two_levels(self):
        put(self.wd, "tools/w.sh", "#!/bin/sh\n. tools/lib.sh\nsource ./tools/lib2.sh\nexit 0\n")
        put(self.wd, "tools/lib.sh", "x=1\nbash tools/deep.sh\n")
        put(self.wd, "tools/lib2.sh", "true\n")
        put(self.wd, "tools/deep.sh", "true\n")
        self.glob("[core]\n\tfsmonitor = sh tools/w.sh\n")
        self.protected("tools/w.sh", "tools/lib.sh", "tools/lib2.sh", "tools/deep.sh")
        self.allowed(*ORDINARY)

    def test_sourced_script_that_cannot_be_resolved_flags_the_repo(self):
        put(self.wd, "tools/w.sh", ". \"$LIB\"\n")
        self.glob("[core]\n\tfsmonitor = sh tools/w.sh\n")
        self.protected("src/a.py")

    def test_absolute_program_inside_the_workdir(self):
        self.glob("[core]\n\tpager = %s\n" % os.path.join(self.wd, "bin", "pg"))
        self.protected("bin/pg")
        self.allowed(*ORDINARY)

    def test_absolute_program_inside_a_dir_that_is_not_a_repo_is_protected_too(self):
        os.makedirs(os.path.join(self.wd, "elsewhere"))
        self.glob("[core]\n\tpager = %s\n" % os.path.join(self.wd, "elsewhere", "pg"))
        shutil.rmtree(os.path.join(self.wd, ".git"))
        self.protected("elsewhere/pg")
        self.allowed("src/a.py")

    def test_absolute_program_outside_every_repo_and_its_absolute_source(self):
        """Scripts of an absolute program are scanned only inside a writable root (confine passes its write roots)."""
        shutil.rmtree(os.path.join(self.wd, ".git"))
        put(self.wd, "elsewhere/pg.sh", ". %s\n" % os.path.join(self.wd, "elsewhere", "lib.sh"))
        self.glob("[core]\n\tpager = %s\n" % os.path.join(self.wd, "elsewhere", "pg.sh"))
        self.protected("elsewhere/pg.sh", "elsewhere/lib.sh")
        self.allowed("src/a.py", "elsewhere/other.sh")

    def test_bare_interpreter_script_wrapper_and_script_dir_reference(self):
        put(self.wd, "tools/w.sh", ". ./helper.sh\n")
        self.glob("[core]\n\tfsmonitor = sh w.sh\n[filter \"f\"]\n\tclean = env FOO=1 sh w2.sh\n"
                  "[diff \"d\"]\n\ttextconv = sh tools/w.sh\n")
        self.protected("w.sh", "w2.sh", "tools/w.sh", "tools/helper.sh", "helper.sh")
        self.allowed(*ORDINARY)

    def test_inline_interpreter_code_flags_even_for_top_keys(self):
        for v in ("sh -c true", "python3 -c pass", "perl -e 1", "bash -ec true", "node -e 1"):
            with self.subTest(value=v):
                self.glob("[core]\n\tfsmonitor = %s\n" % v)
                self.protected("src/a.py")

    def test_oversized_script_flags_instead_of_parking(self):
        put(self.wd, "tools/big.sh", "true\n" * 20000)
        self.glob("[core]\n\tfsmonitor = sh tools/big.sh\n")
        self.protected("src/a.py")

    def test_ext_url_rewrite_target_flags(self):
        self.glob("[url \"ext::sh -c x\"]\n\tinsteadOf = gh:\n")
        self.protected("src/a.py")

    def test_relative_cwd_dependent_program_flags_the_repo(self):
        self.glob("[core]\n\tpager = ./tools/pg\n")
        self.protected("src/a.py", "tools/pg")

    def test_shell_strings_and_unparsable_values_flag(self):
        for v in ("less | cat", "sh -c 'x'", "$HOME/bin/pg", "a;b", "`x`", "less > /tmp/x", "a && b", "\"unterminated",
                  "python3 -c 'print(1)'", "X=1 less", "~other/bin/x"):
            with self.subTest(value=v):
                self.glob("[core]\n\tpager = \"%s\"\n" % v.replace("\\", "\\\\").replace("\"", "\\\""))
                self.protected("src/a.py")

    def test_bang_alias_in_global_scope_flags(self):
        self.glob("[alias]\n\tlg = !git log --oneline\n")
        self.protected("src/a.py")

    def test_unknown_key_in_a_code_bearing_section_flags(self):
        self.glob("[filter \"x\"]\n\tfoo = bar\n")
        self.protected("src/a.py")

    def test_include_in_global_config_flags(self):
        self.glob("[include]\n\tpath = other.cfg\n")
        self.protected("src/a.py")

    def test_global_hooks_path_relative_to_the_worktree(self):
        self.glob("[core]\n\thooksPath = tools/hooks\n")
        self.protected("tools/hooks/pre-commit")
        self.allowed(*ORDINARY)

    def test_global_hooks_path_before_the_dir_exists(self):
        self.glob("[core]\n\thooksPath = tools/hooks\n")
        self.assertFalse(os.path.exists(os.path.join(self.wd, "tools")))
        self.protected("tools/hooks/pre-commit")

    def test_local_hooks_path_overrides_global(self):
        self.glob("[core]\n\thooksPath = gh\n")
        self.local("[core]\n\thooksPath = lh\n")
        self.protected("lh/pre-commit")
        self.allowed("gh/pre-commit")

    def test_global_home_hooks_path_expands_home(self):
        home = os.path.join(self.wd, "home")
        os.environ["HOME"] = home
        self.glob("[core]\n\thooksPath = ~/hk\n")
        self.protected("home/hk/pre-commit")
        self.allowed("src/a.py")

    def test_global_flags_do_not_touch_paths_outside_every_repository(self):
        shutil.rmtree(os.path.join(self.wd, ".git"))
        self.glob("[alias]\n\tlg = !x\n[core]\n\tpager = ./x\n")
        self.allowed(*ORDINARY)

    def test_system_config_read_unless_nosystem(self):
        sysc = os.path.join(self.out, "sysconfig")
        with open(sysc, "w") as f:
            f.write("[alias]\n\tx = !y\n")
        os.environ["GIT_CONFIG_SYSTEM"] = sysc
        self.allowed("src/a.py")                                   # GIT_CONFIG_NOSYSTEM=1 (pinned)
        os.environ.pop("GIT_CONFIG_NOSYSTEM")
        self.protected("src/a.py")
        os.environ["GIT_CONFIG_NOSYSTEM"] = "false"
        self.protected("src/a.py")

    def test_global_file_discovery_home_and_xdg(self):
        os.environ.pop("GIT_CONFIG_GLOBAL")
        home = os.path.join(self.out, "h2")
        put(home, ".gitconfig", "[alias]\n\tx = !y\n")
        os.environ["HOME"] = home
        self.protected("src/a.py")
        os.remove(os.path.join(home, ".gitconfig"))
        put(home, ".config/git/config", "[alias]\n\tx = !y\n")
        self.protected("src/a.py")
        os.environ["XDG_CONFIG_HOME"] = os.path.join(self.out, "xdg")
        self.allowed("src/a.py")                                   # XDG set: $HOME/.config/git/config is not git's file any more
        put(self.out, "xdg/git/config", "[alias]\n\tx = !y\n")
        self.protected("src/a.py")
        os.environ["GIT_CONFIG_GLOBAL"] = self.gcfg                # GIT_CONFIG_GLOBAL replaces both
        self.allowed("src/a.py")

    def test_malformed_global_config_parks_and_prints_no_value(self):
        self.glob("[core]\n\tpager = \"sekret-value-123\n")
        self.parked("src/a.py")
        with self.assertRaises(gitdir.GitdirError) as cm:
            gitdir.control_reason([os.path.join(self.wd, "src/a.py")])
        self.assertNotIn("sekret", str(cm.exception))
        self.assertNotIn(self.gcfg, str(cm.exception))


# ================================================================ G5: directory mutations, two-way intersection
@unittest.skipIf(gitdir is None, "core.gitdir absent")
class DirMutation(_S):
    def m(self, *rels):
        self.assertIsNotNone(DMR, "gitdir.dir_mutation_reason is missing")
        return DMR([os.path.join(self.wd, r) for r in rels], writable=[self.wd])

    def test_ancestor_rename_fixture_local_hooks_path(self):
        """R15-1 / P8a: core.hooksPath=tools/hooks; `mv -n -T tools tools-old` then `mv -n -T staging tools`: BOTH flagged."""
        self.local("[core]\n\thooksPath = tools/hooks\n")
        put(self.wd, "tools/hooks/pre-commit", "true\n")
        put(self.wd, "staging/hooks/pre-commit", "evil\n")
        self.assertIsNotNone(self.m("tools", "tools-old"))
        self.assertIsNotNone(self.m("tools"))                      # SOURCE contains the root
        os.rename(os.path.join(self.wd, "tools"), os.path.join(self.wd, "tools-old"))
        self.assertIsNotNone(self.m("staging", "tools"))           # DEST equals an ancestor of the (now absent) configured root
        self.assertIsNotNone(self.m("tools"))
        self.assertIsNone(self.m("staging"))                       # staging alone holds no root and no layout

    def test_ancestor_rename_fixture_global_hooks_path(self):
        self.glob("[core]\n\thooksPath = tools/hooks\n")
        put(self.wd, "tools/hooks/pre-commit", "true\n")
        put(self.wd, "staging/hooks/pre-commit", "evil\n")
        self.assertIsNotNone(self.m("tools", "tools-old"))
        self.assertIsNotNone(self.m("staging", "tools"))

    def test_absent_root(self):
        self.local("[core]\n\thooksPath = tools/hooks\n")
        self.assertFalse(os.path.exists(os.path.join(self.wd, "tools")))
        self.assertIsNotNone(self.m("tools"))                      # mkdir -p tools / mv staging tools
        self.assertIsNotNone(self.m("tools/hooks"))
        self.assertIsNotNone(self.m("tools/hooks/pre-commit"))

    def test_alias_forms(self):
        self.local("[core]\n\thooksPath = lnk/hooks\n")
        put(self.wd, "tools/hooks/pre-commit", "true\n")
        os.symlink("tools", os.path.join(self.wd, "lnk"))
        self.assertIsNotNone(self.m("lnk"))                        # configured (lexical) form of the root is inside the operand
        self.assertIsNotNone(self.m("tools"))                      # realpath form
        os.symlink(self.wd, os.path.join(self.out, "wdlink"))
        self.assertIsNotNone(DMR([os.path.join(self.out, "wdlink", "tools")], writable=[self.wd]))   # parent realpath form

    def test_parent_realpath_form_of_an_absent_operand(self):
        self.local("[core]\n\thooksPath = tools/hooks\n")
        os.makedirs(os.path.join(self.wd, "tools"))
        os.symlink(os.path.join(self.wd, "tools"), os.path.join(self.out, "tlink"))
        self.assertIsNotNone(DMR([os.path.join(self.out, "tlink", "hooks")], writable=[self.wd]))

    def test_absolute_global_program_outside_every_repo_is_a_root(self):
        shutil.rmtree(os.path.join(self.wd, ".git"))
        put(self.wd, "elsewhere/pg", "x\n")
        self.glob("[core]\n\tpager = %s\n" % os.path.join(self.wd, "elsewhere", "pg"))
        self.assertIsNotNone(self.m("elsewhere"))
        self.assertIsNone(self.m("docs"))

    def test_hooks_dir_reached_through_a_symlink_inside_the_operand(self):
        """core.hooksPath=tools/hk with tools/hk a symlink to a dir elsewhere: moving `tools` re-points git's hooks dir (staging/hk
        then wins). Only the CONFIGURED form of the root lies inside `tools`; its realpath does not (kills mutant d03)."""
        self.local("[core]\n\thooksPath = tools/hk\n")
        put(self.out, "realhooks/pre-commit", "true\n")
        os.makedirs(os.path.join(self.wd, "tools"))
        os.symlink(os.path.join(self.out, "realhooks"), os.path.join(self.wd, "tools", "hk"))
        self.assertIsNotNone(self.m("tools", "tools-old"))

    def test_unrelated_sibling_is_not_flagged(self):
        self.local("[core]\n\thooksPath = tools/hooks\n")
        put(self.wd, "tools/hooks/pre-commit", "true\n")
        put(self.wd, "docs/a.md", "x\n")
        put(self.wd, "toolsx/a", "x\n")
        self.assertIsNone(self.m("docs", "docs-old"))
        self.assertIsNone(self.m("toolsx", "tools-x2"))
        self.assertIsNone(self.m("tools/build"))
        self.assertIsNone(self.m("staging", "other"))

    def test_inside_and_equal(self):
        self.local("[core]\n\thooksPath = tools/hooks\n")
        self.assertIsNotNone(self.m("tools/hooks"))
        self.assertIsNotNone(self.m("tools/hooks/pre-commit"))
        self.assertIsNotNone(self.m(".git/config"))
        self.assertIsNotNone(self.m(".git"))
        self.assertIsNotNone(self.m("x", ".git/hooks/a"))

    def test_descendant_walk(self):
        put(self.wd, "pkg/vendor/repo/.git/HEAD", "ref: refs/heads/main\n")
        self.assertIsNotNone(self.m("pkg"))
        mkgitdir(self.wd, "box/deep/meta")
        self.assertIsNotNone(self.m("box"))
        put(self.wd, "web/.husky/pre-commit", "x\n")
        self.assertIsNotNone(self.m("web"))
        put(self.wd, "p2/sub/commondir", "../x\n")
        self.assertIsNotNone(self.m("p2"))
        put(self.wd, "plain/a/b/c.txt", "x\n")
        self.assertIsNone(self.m("plain"))

    def test_whole_repository_top_and_flagged_repo(self):
        self.assertIsNotNone(DMR([self.wd], writable=[self.wd]))
        self.local("[core]\n\tpager = less -R\n")
        self.assertIsNotNone(self.m("src", "src2"))                # (e): a flagged repo flags every operand inside it

    def test_program_resources_are_roots_too(self):
        self.glob("[core]\n\tfsmonitor = ./tools/watch-status\n")
        put(self.wd, "tools/watch-status", "x\n")
        self.assertIsNotNone(self.m("tools"))
        self.assertIsNone(self.m("docs"))

    def test_walk_budget_and_validation(self):
        for i in range(30):
            put(self.wd, "big/d%d/f" % i, "x\n")
        self.assertIsNone(DMR([os.path.join(self.wd, "big")], writable=[self.wd]))
        with self.assertRaises(gitdir.GitdirError):
            DMR([os.path.join(self.wd, "big")], writable=[self.wd], walk_max=10)
        with self.assertRaises(gitdir.GitdirError):
            DMR(["relative/path"])
        calls = []
        DMR([os.path.join(self.wd, "big")], check=lambda: calls.append(1))
        self.assertGreater(len(calls), 30)
        calls = []
        deep = os.path.join(self.wd, "n1", "n2", "n3")                # absent: one form; the inside walk AND the roots walk are budgeted
        self.assertIsNone(DMR([deep], check=lambda: calls.append(1)))
        self.assertGreaterEqual(len(calls), 2 * len([x for x in deep.split("/") if x]))

    def test_symlink_entries_are_not_followed_by_the_walk(self):
        os.makedirs(os.path.join(self.wd, "lk"))
        os.symlink(os.path.join(self.wd, ".git"), os.path.join(self.wd, "lk", "g"))
        self.assertIsNone(self.m("lk"))                            # moving lk moves a link, not the gitdir


# ================================================================ unit: scope discovery, value resolution
@unittest.skipIf(gitdir is None, "core.gitdir absent")
class Units(unittest.TestCase):
    def test_scope_files(self):
        sf = getattr(gitdir, "scope_files", None)
        self.assertIsNotNone(sf, "gitdir.scope_files is missing")
        self.assertEqual(sf({"HOME": "/h"}), [("system", "/etc/gitconfig"), ("global", "/h/.config/git/config"),
                                              ("global", "/h/.gitconfig")])
        self.assertEqual(sf({"HOME": "/h", "XDG_CONFIG_HOME": "/x", "GIT_CONFIG_NOSYSTEM": "1"}),
                         [("global", "/x/git/config"), ("global", "/h/.gitconfig")])
        self.assertEqual(sf({"HOME": "/h", "XDG_CONFIG_HOME": "", "GIT_CONFIG_SYSTEM": "/s"}),
                         [("system", "/s"), ("global", "/h/.config/git/config"), ("global", "/h/.gitconfig")])
        self.assertEqual(sf({"HOME": "/h", "GIT_CONFIG_GLOBAL": "/g", "GIT_CONFIG_NOSYSTEM": "yes"}), [("global", "/g")])
        self.assertEqual(sf({"GIT_CONFIG_NOSYSTEM": "true"}), [])
        self.assertEqual(sf({"GIT_CONFIG_NOSYSTEM": "0"}), [("system", "/etc/gitconfig")])

    def test_code_key_list_is_documented(self):
        with open(os.path.join(KIT, "docs", "autonomy", "GITDIR-DECISIONS.md"), encoding="utf-8") as f:
            doc = f.read()
        for k in ("not an audit of git's source", "2.43.0", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "S1c2"):
            self.assertTrue(k in doc, k)
        for k in ("core.fsmonitor", "core.sshCommand", "core.askPass", "credential.helper", "diff.*.textconv", "filter.*.clean",
                  "uploadpack.packObjectsHook", "remote.*.receivepack", "gpg.program", "alias.*", "R-EXEC", "dir_mutation_reason"):
            self.assertTrue(k in doc, k)


# ================================================================ real git (temp dirs only; config env pinned)
def _git(args, cwd=None, env=None, check=True):
    e = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k not in ("HOME", "XDG_CONFIG_HOME")}   # only the case's
    e.update(GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    e.update(env or {})
    return subprocess.run(["git"] + args, cwd=cwd, env=e, capture_output=True, check=check, timeout=60)


@unittest.skipIf(GIT is None or gitdir is None, "git or core.gitdir absent")
class RealGit(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_scope_file_discovery_matches_git(self):
        """Seeded: 200 environments (HOME / XDG_CONFIG_HOME / GIT_CONFIG_GLOBAL / GIT_CONFIG_SYSTEM / GIT_CONFIG_NOSYSTEM set, empty or
        absent; files present or not): the config files git reads (`git config --list --show-origin`) equal, in order, the files of
        `scope_files()` that exist."""
        rnd = random.Random(2026120902)
        agree = 0
        for i in range(200):
            base = os.path.join(self.root, "e%d" % i)
            os.makedirs(base)
            env = {}
            cand = {"home": os.path.join(base, "home"), "xdg": os.path.join(base, "xdg"), "g": os.path.join(base, "g.cfg"),
                    "s": os.path.join(base, "s.cfg")}
            for key, var in (("home", "HOME"), ("xdg", "XDG_CONFIG_HOME"), ("g", "GIT_CONFIG_GLOBAL"), ("s", "GIT_CONFIG_SYSTEM")):
                r = rnd.random()
                if r < 0.55:
                    env[var] = cand[key]
                elif r < 0.65:
                    env[var] = ""
            env["GIT_CONFIG_NOSYSTEM"] = rnd.choice(["1", "0", "true", "false"])
            if "GIT_CONFIG_SYSTEM" not in env:
                env["GIT_CONFIG_NOSYSTEM"] = "1"                   # never read the host's /etc/gitconfig
            if "HOME" not in env:
                env["HOME"] = os.path.join(base, "nohome")
            for p in (os.path.join(cand["home"], ".gitconfig"), os.path.join(cand["home"], ".config/git/config"),
                      os.path.join(cand["xdg"], "git/config"), cand["g"], cand["s"]):
                if rnd.random() < 0.6:
                    put(os.path.dirname(p), os.path.basename(p), "[k]\n\tv = %d\n" % i)
            p = _git(["config", "--list", "--show-origin", "-z"], cwd=base, env=env, check=False)
            theirs = []
            for item in p.stdout.decode().split("\0")[0::2]:
                if item.startswith("file:"):
                    f = os.path.realpath(item[5:])
                    if f not in theirs:
                        theirs.append(f)
            mine = [os.path.realpath(f) for _, f in gitdir.scope_files(env) if os.path.isfile(f)]
            self.assertEqual(mine, theirs, "env %r" % env)
            agree += 1
        self.assertEqual(agree, 200)

    def test_global_fsmonitor_sourced_dependency_really_runs_and_is_protected(self):
        """P8c replay (temp repo): global `core.fsmonitor = sh tools/w.sh`, w.sh sources tools/lib.sh; `git status` runs lib.sh, and
        the resolver protects both files while an unrelated file stays unprotected."""
        r = os.path.join(self.root, "r")
        _git(["init", "-q", "-b", "main", r], env={"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
        mark = os.path.join(self.root, "ran")
        put(r, "tools/w.sh", ". tools/lib.sh\nexit 1\n")
        put(r, "tools/lib.sh", "echo x >> '%s'\n" % mark)
        g = put(self.root, "g.cfg", "[core]\n\tfsmonitor = sh tools/w.sh\n")
        env = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": g, "HOME": self.root}
        _git(["status", "--porcelain"], cwd=r, env=env, check=False)
        self.assertTrue(os.path.exists(mark), "git did not run the sourced dependency (the threat this test replays)")
        with git_env(**env):
            self.assertIsNotNone(gitdir.control_reason([os.path.join(r, "tools/lib.sh")]))
            self.assertIsNotNone(gitdir.control_reason([os.path.join(r, "tools/w.sh")]))
            self.assertIsNone(gitdir.control_reason([os.path.join(r, "src/a.py")]))

    def test_ancestor_rename_replaces_the_hook_git_runs_and_both_moves_are_flagged(self):
        """P8a replay (temp repo): local core.hooksPath=tools/hooks; renaming `tools` away and `staging` into its place makes the next
        commit run the replaced hook. dir_mutation_reason flags both moves."""
        self.assertIsNotNone(DMR, "gitdir.dir_mutation_reason is missing")
        env = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "HOME": self.root}
        r = os.path.join(self.root, "r")
        _git(["init", "-q", "-b", "main", r], env=env)
        _git(["config", "core.hooksPath", "tools/hooks"], cwd=r, env=env)
        mark = os.path.join(self.root, "replaced-ran")
        put(r, "tools/hooks/pre-commit", "#!/bin/sh\nexit 0\n")
        put(r, "staging/hooks/pre-commit", "#!/bin/sh\necho x >> '%s'\nexit 0\n" % mark)
        for h in ("tools/hooks/pre-commit", "staging/hooks/pre-commit"):
            os.chmod(os.path.join(r, h), 0o755)
        with git_env(**env):
            m1 = DMR([os.path.join(r, "tools"), os.path.join(r, "tools-old")])
            os.rename(os.path.join(r, "tools"), os.path.join(r, "tools-old"))
            m2 = DMR([os.path.join(r, "staging"), os.path.join(r, "tools")])
            os.rename(os.path.join(r, "staging"), os.path.join(r, "tools"))
        self.assertIsNotNone(m1)
        self.assertIsNotNone(m2)
        _git(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "x"], cwd=r, env=env)
        self.assertTrue(os.path.exists(mark), "the replaced hook did not run (the threat this test replays)")


# ================================================================ seeded fuzz: resolver + confine() + G5 vs the generator's model
FUZZ_N = 1000
TOP_KEYS = (("core", "fsmonitor"), ("filter \"f\"", "clean"), ("diff \"d\"", "textconv"))
CWD_KEYS = (("core", "pager"), ("core", "editor"), ("credential", "helper"))


def _gen(rnd, wd, out):
    """Build a random repository + global config -> model: the generator's own record (oracle input), never the filesystem."""
    m = {"local_flag": False, "global_flag": False, "resources": set(), "abs": set(), "hooks": None, "repo": rnd.random() < 0.85}
    if m["repo"]:
        mkgitdir(wd, ".git", config=None, bare=None)
    local, glob = ["[core]\n\tbare = false\n"], []
    for _ in range(rnd.randint(0, 3)):                             # local config
        r = rnd.random()
        if r < 0.15:
            local.append("[core]\n\tpager = less -R\n")              # S1c3: `less` alone is allowlisted
            m["local_flag"] = True
        elif r < 0.25:
            local.append("[filter \"x\"]\n\tfoo = bar\n")
            m["local_flag"] = True
        elif r < 0.35:
            local.append("[alias]\n\tst = !x\n")
            m["local_flag"] = True
        elif r < 0.45:
            local.append("[core]\n\tfsmonitor = ./t/fsm\n")
            m["local_flag"] = True
        elif r < 0.65:
            local.append(rnd.choice(["[core]\n\tfsmonitor = true\n", "[filter \"lfs\"]\n\trequired = true\n", "[alias]\n\tco = checkout\n",
                                     "[credential]\n\tusername = u\n", "[user]\n\tname = n\n"]))
    for _ in range(rnd.randint(0, 3)):                             # global config
        r = rnd.random()
        if r < 0.25:
            sec, key = rnd.choice(CWD_KEYS + TOP_KEYS)
            glob.append("[%s]\n\t%s = %s\n" % (sec, key, rnd.choice(["less", "vim -f", "store", "/usr/bin/x --y", "git-lfs clean -- %f"])))
        elif r < 0.4:
            sec, key = rnd.choice(TOP_KEYS)
            n = rnd.randint(0, 2)
            glob.append("[%s]\n\t%s = sh t/h%d.sh\n" % (sec, key, n))
            put(wd, "t/h%d.sh" % n, ". t/lib%d.sh\n" % n)
            m["resources"] |= {"t/h%d.sh" % n, "t/lib%d.sh" % n}
        elif r < 0.5:
            sec, key = rnd.choice(TOP_KEYS)
            glob.append("[%s]\n\t%s = ./t/p%d\n" % (sec, key, rnd.randint(0, 1)))
            m["resources"].add(glob[-1].rsplit("./", 1)[1].strip())
        elif r < 0.6:
            sec, key = rnd.choice(CWD_KEYS)
            glob.append("[%s]\n\t%s = %s\n" % (sec, key, rnd.choice(["./t/p0", "less | cat", "$X/y", "sh -c y"])))
            m["global_flag"] = True
        elif r < 0.68:
            glob.append(rnd.choice(["[alias]\n\tl = !x\n", "[filter \"q\"]\n\tzz = 1\n", "[include]\n\tpath = x\n"]))
            m["global_flag"] = True
        elif r < 0.78:
            sec, key = rnd.choice(CWD_KEYS)
            p = "t/a%d" % rnd.randint(0, 1)
            glob.append("[%s]\n\t%s = %s\n" % (sec, key, os.path.join(wd, p)))
            m["abs"].add(p)
        elif r < 0.9:
            m["hooks"] = rnd.choice(["t/hk", "hk", "a/b/hk"])
            glob.append("[core]\n\thooksPath = %s\n" % m["hooks"])
    if m["repo"]:
        put(wd, ".git/config", "".join(local))
    else:
        m["local_flag"] = False
    with open(os.path.join(out, "gitconfig"), "w") as f:
        f.write("".join(glob))
    return m


TARGETS = ["src/a.py", "t/h0.sh", "t/h1.sh", "t/lib0.sh", "t/lib2.sh", "t/p0", "t/p1", "t/a0", "t/a1", "t/hk/pre-commit", "hk/x",
           "a/b/hk/y", "t/other", "README", "a/b/c"]
OPERANDS = ["t", "a", "a/b", "hk", "src", "staging", "t/hk", "docs", "t/h0.sh", ".git", "a/b/hk/z"]


def _oracle_write(rel, m):
    if rel in m["abs"]:
        return True                                                # absolute global resources are protected everywhere
    if not m["repo"]:
        return False                                               # relative values, flags and hooksPath need a repository
    if m["local_flag"] or m["global_flag"]:
        return True
    under = lambda p, d: p == d or p.startswith(d + "/")           # noqa: E731
    return rel in m["resources"] or (m["hooks"] is not None and under(rel, m["hooks"]))


def _oracle_mutation(rel, m):
    under = lambda p, d: p == d or p.startswith(d + "/")           # noqa: E731
    if under(rel, ".git"):
        return True                                                # the `.git` name rule needs no repository
    roots = set(m["abs"])
    if m["repo"]:
        roots |= m["resources"]                                    # relative resources exist only for a repository
        roots.add(".git")
        if m["hooks"] is not None:
            roots.add(m["hooks"])
        if m["local_flag"] or m["global_flag"]:
            return True                                            # every operand inside the flagged worktree
    return any(under(rel, r) or under(r, rel) for r in roots)


@unittest.skipIf(gitdir is None, "core.gitdir absent")
class Fuzz(unittest.TestCase):
    def test_resolver_confine_and_dir_mutation_agree_with_the_generator_model(self):
        self.assertIsNotNone(DMR, "gitdir.dir_mutation_reason is missing")
        rnd = random.Random(2026120901)
        n = prot = nm = mprot = 0
        for i in range(FUZZ_N):
            b = Box()
            try:
                wd, out = os.path.realpath(b.wd), os.path.realpath(b.root)
                m = _gen(rnd, wd, out)
                with git_env(GIT_CONFIG_GLOBAL=os.path.join(out, "gitconfig"), HOME=os.path.join(out, "home")):
                    for rel in rnd.sample(TARGETS, 3):
                        want = _oracle_write(rel, m)
                        got = gitdir.control_reason([os.path.join(wd, rel)], writable=[wd]) is not None
                        caps, _ = pol.confine(call("Write", {"file_path": rel, "content": "x"}), REG, b.ctx())
                        ctx = "seed 2026120901 tree %d target %s model %r" % (i, rel, m)
                        self.assertEqual(got, want, ctx)
                        self.assertEqual("permission_edit" in caps, want, ctx)
                        n += 1
                        prot += want
                    for rel in rnd.sample(OPERANDS, 2):
                        want = _oracle_mutation(rel, m)
                        got = DMR([os.path.join(wd, rel)], writable=[wd]) is not None
                        self.assertEqual(got, want, "seed 2026120901 tree %d operand %s model %r" % (i, rel, m))
                        nm += 1
                        mprot += want
            finally:
                b.cleanup()
        self.assertGreaterEqual(n, 3 * FUZZ_N)
        self.assertGreater(prot, n // 10)
        self.assertLess(prot, n - n // 10)
        self.assertGreater(mprot, nm // 10)
        self.assertLess(mprot, nm - nm // 10)


class S1c2Docs(unittest.TestCase):
    def test_no_subprocess_in_the_resolver(self):
        with open(os.path.join(KIT, "core", "gitdir.py"), encoding="utf-8") as f:
            src = f.read()
        for word in ("subprocess", "os.exec", "os.system", "os.popen", "os.spawn", "import pty"):
            self.assertNotIn(word, src)


if __name__ == "__main__":
    unittest.main()
