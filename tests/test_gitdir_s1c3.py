"""S1c3: an EXACT-VALUE allowlist for code-bearing git config, applied in every scope including the repository's own (local) config
(docs/autonomy/GITDIR-DECISIONS.md "S1c3").

Problem (L10): under S1c2 G4 (e) a repository whose local config holds ANY code-bearing key is flagged, so every typed write in it needs a
human. Common, harmless local values (`credential.helper = !gh auth git-credential`, `core.pager = less`, `core.editor = vim`, the
`git lfs install --local` filter) flagged whole repositories. The fix: a code-bearing key whose COMPLETE value (as git reads it, after
its own unquoting) equals an entry of a registry-data allowlist (`git_config_allowlist` in core/data/capabilities.json, agent-unwritable,
part of policy_revision) does not flag. Matching is on the key (section and key case-insensitive, subsection case-sensitive, exactly as
git) AND on the exact value string: no glob, no regex, no prefix, no trimming. Every value of a multi-valued key, and every later
override of a last-one-wins key, must itself be allowlisted. include/includeIf still fail closed. Any other code-bearing key still flags.

Written before the code; the failing-before run on <private-sha> is recorded in GITDIR-DECISIONS.md "S1c3". Gate tests call the
real `autonomy_gate.decide()`. The git config environment is pinned to temp files (the host's own git config is never read). The fuzz
oracle is this file's generator model (what it wrote), never the code under test. Nothing here runs a subprocess. Same model family
(Opus) as the code: weaker evidence than a cross-vendor review."""
import copy, os, random, sys, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts)
from core import autonomy_policy as pol, gitdir  # noqa: E402
from test_b0b_review import REG, Box, call  # noqa: E402
from test_gitdir import mkgitdir, put  # noqa: E402
from test_gitdir_s1c2 import _S, ORDINARY, git_env  # noqa: E402

GH = "!gh auth git-credential"
ALLOWED_LOCAL = (
    "[credential]\n\thelper = %s\n" % GH,
    "[credential]\n\thelper = store\n",
    "[credential]\n\thelper = cache\n",
    "[credential]\n\thelper = osxkeychain\n",
    "[core]\n\tpager = less\n", "[core]\n\tpager = vim\n", "[core]\n\tpager = nano\n", "[core]\n\tpager = cat\n",
    "[core]\n\teditor = less\n", "[core]\n\teditor = vim\n", "[core]\n\teditor = nano\n", "[core]\n\teditor = cat\n",
    "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n"
    "\trequired = true\n",
)
LFS = ALLOWED_LOCAL[-1]
# near misses: each must flag the repository (S1c2 G4 (e) unchanged for them)
NEAR_MISSES = (
    "[credential]\n\thelper = \"%s; evil\"\n" % GH,                   # appended command (quoted: unquoted `;` starts a comment)
    "[credential]\n\thelper = \"%s \"\n" % GH,                        # trailing space INSIDE the value (quoted: git keeps it)
    "[credential]\n\thelper = \" %s\"\n" % GH,                        # leading space inside the value
    "[credential]\n\thelper = !/tmp/gh auth git-credential\n",        # a different program path
    "[credential]\n\thelper = !./gh auth git-credential\n",           # a relative program path
    "[credential]\n\thelper = !gh  auth git-credential\n",            # two spaces (git keeps inner whitespace)
    "[credential]\n\thelper = !GH_HOST=x gh auth git-credential\n",   # env prefix
    "[credential]\n\thelper = !env X=1 gh auth git-credential\n",     # env wrapper
    "[credential]\n\thelper = !gh auth git-credential --hostname x\n",  # extra argument
    "[credential]\n\thelper = !Gh auth git-credential\n",             # value case differs
    "[credential]\n\thelper = gh auth git-credential\n",              # no `!`: another command to git
    "[credential]\n\thelper = !gh auth git-credentia\n",              # prefix of the entry
    "[credential]\n\thelper = %s\n\thelper = \"%s; evil\"\n" % (GH, GH),  # a later same-key value
    "[credential]\n\thelper = store\n\thelper = !./x\n",              # multi-valued: one value not allowlisted
    "[credential]\n\thelper = !./x\n\thelper = store\n",              # ... in either order
    "[core]\n\tpager = ./tools/p\n\tpager = less\n",                  # last-one-wins key: an EARLIER value still has to be allowlisted
    "[credential]\n\thelper\n",                                        # no `=`: a boolean true, not the entry
    "[credential \"https://example.invalid\"]\n\thelper = %s\n" % GH,  # a subsection key that differs
    "[credential]\n\thelper = store --file x\n",                       # store with arguments
    "[core]\n\tpager = less -R\n", "[core]\n\tpager = /usr/bin/less\n", "[core]\n\tpager = ./less\n", "[core]\n\tpager = LESS\n",
    "[core]\n\tpager = \"less \"\n", "[core]\n\tpager = less\n\tpager = ./tools/p\n", "[core]\n\teditor = vim -c x\n",
    "[core]\n\teditor = vi\n", "[core]\n\teditor = emacs\n", "[sequence]\n\teditor = vim\n", "[core]\n\tpager = less\n[pager]\n\tlog = less\n",
    "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f x\n", "[filter \"LFS\"]\n\tclean = git-lfs clean -- %f\n",
    "[filter \"lfs2\"]\n\tclean = git-lfs clean -- %f\n", "[filter \"lfs\"]\n\tclean = git-lfs clean %f\n",
    "[filter \"lfs\"]\n\tprocess = git-lfs filter-process --skip\n", "[filter \"lfs\"]\n\tsmudge = git-lfs smudge -- %f\n\tfoo = x\n",
    "[core]\n\tpager = less\n[include]\n\tpath = x\n",                 # include still fails closed
    "[core]\n\tpager = less\n[includeIf \"gitdir:/x/\"]\n\tpath = x\n",  # includeIf still fails closed
    "[core]\n\tpager = less\n\tfsmonitor = ./tools/watch-status\n",    # allowlisted key AND another code key
    "[credential]\n\thelper = %s\n[alias]\n\tst = !sh x\n" % GH,
)


def _flagged_entry(section, sub, key, value, allow):
    """Model of the matcher: True when the entry would flag under G4 (e) with `allow` (a set of (section, sub, key, value))."""
    return (section, sub, key, value) not in allow


class _A(_S):
    """A repository with a pinned, empty git environment (S1c2 `_S`)."""

    def edit_all(self, configs):
        for text in configs:
            with self.subTest(config=text):
                self.local(text)
                self.protected("src/a.py", "README.md")


# ================================================================ acceptance: allowlisted local values do not flag
class Acceptance(_A):
    def test_each_allowlisted_local_value_keeps_ordinary_writes_allowed(self):
        """maintainer probe: local core.pager=less, core.editor=vim, credential.helper=!gh auth git-credential flagged the whole repository;
        with the exact-value allowlist every ordinary write stays allow within_policy."""
        for text in ALLOWED_LOCAL:
            with self.subTest(config=text):
                self.local(text)
                self.allowed(*ORDINARY)
                self.protected(".git/config", ".git/hooks/pre-commit")

    def test_all_allowlisted_local_values_together_and_multi_valued_helper(self):
        self.local("[credential]\n\thelper =\n\thelper = store\n\thelper = cache\n\thelper = %s\n\thelper = osxkeychain\n"
                   "[core]\n\tpager = less\n\teditor = vim\n\tpager = cat\n" % GH + LFS)
        self.allowed(*ORDINARY)

    def test_git_case_rules_and_unquoting(self):
        """Section and key are case-insensitive in git; the value is compared after git's own unquoting (what git runs)."""
        for text in ("[CORE]\n\tPAGER = less\n", "[Credential]\n\tHelper = \"%s\"\n" % GH, "[core]\n\tpager = \"less\"\n",
                     "[core]\n\tpager = le\\\nss\n", "[core]\n\tpager = less   # trailing comment\n", "[filter.lfs]\n\tclean = git-lfs clean -- %f\n"):
            with self.subTest(config=text):
                self.local(text)
                self.allowed("src/a.py")

    def test_global_scope_unchanged_and_allowlist_applies_there_too(self):
        self.glob("[credential]\n\thelper = %s\n[core]\n\tpager = less\n\teditor = vim\n" % GH + LFS)
        self.allowed(*ORDINARY)
        self.glob("[core]\n\tpager = less | cat\n")
        self.protected("src/a.py")

    def test_bounded_shell_write_in_an_allowlisted_repository_is_allowed(self):
        from test_bsh_s1b import GRANTS, ALLOW_WW, bsh, WW
        put(self.wd, "a.txt", "a\n")
        self.local("[credential]\n\thelper = %s\n[core]\n\tpager = less\n" % GH)
        r = self.b.decide(bsh(WW, ["mv", "-n", "-T", "a.txt", "b.txt"]), GRANTS)
        self.assertEqual((r["outcome"], r["reason_code"], tuple(r["capabilities"])), ALLOW_WW)
        r = self.b.decide(bsh(WW, ["mv", "-n", "-T", "a.txt", ".git/hooks/pre-commit"]), GRANTS)
        self.assertIn("permission_edit", r["capabilities"])


# ================================================================ near misses flag
class NearMisses(_A):
    def test_every_near_miss_still_flags_the_repository(self):
        self.edit_all(NEAR_MISSES)

    def test_routes_caught_before_stay_caught_next_to_an_allowlisted_value(self):
        put(self.wd, "tools/w.sh", ". tools/lib.sh\n")
        put(self.wd, "tools/lib.sh", "true\n")
        base = "[credential]\n\thelper = %s\n[core]\n\tpager = less\n" % GH
        for text, extra in (("[core]\n\tfsmonitor = ./tools/watch-status\n", "tools/watch-status"),
                            ("[core]\n\tfsmonitor = sh tools/w.sh\n", "tools/lib.sh"),
                            ("[filter \"x\"]\n\tclean = ./tools/clean.sh\n", "tools/clean.sh"),
                            ("[diff \"y\"]\n\ttextconv = ./tools/tc.sh\n", "tools/tc.sh"),
                            ("[alias]\n\tst = !sh x\n", "x")):
            with self.subTest(config=text):
                self.local(base + text)
                self.protected(extra, "src/a.py")
        self.local(base + "[core]\n\thooksPath = tools/hooks\n")
        self.protected("tools/hooks/pre-commit")
        self.allowed("src/a.py")

    def test_hooks_path_rename_still_caught_with_the_allowlist(self):
        self.local("[core]\n\tpager = less\n\thooksPath = tools/hooks\n")
        allow = pol.git_allowlist(REG)
        for ops in ([os.path.join(self.wd, "tools")], [os.path.join(self.wd, "staging"), os.path.join(self.wd, "tools")]):
            self.assertIsNotNone(gitdir.dir_mutation_reason(ops, writable=[self.wd], allowlist=allow))
        self.assertIsNone(gitdir.dir_mutation_reason([os.path.join(self.wd, "docs")], writable=[self.wd], allowlist=allow))
        self.assertIsNotNone(gitdir.dir_mutation_reason([os.path.join(self.wd, "docs")], writable=[self.wd]))   # no allowlist: flagged

    def test_no_allowlist_given_is_the_strict_s1c2_behaviour(self):
        self.local("[core]\n\tpager = less\n")
        p = [os.path.join(self.wd, "src/a.py")]
        self.assertEqual(gitdir.control_reason(p, writable=[self.wd]), "fail_closed:local_code_key")
        self.assertIsNone(gitdir.control_reason(p, writable=[self.wd], allowlist=pol.git_allowlist(REG)))
        self.assertEqual(gitdir.control_reason(p, writable=[self.wd], allowlist=frozenset()), "fail_closed:local_code_key")


# ================================================================ the registry data and its validator
VALID = [{"section": "core", "subsection": None, "key": "pager", "values": ["less"]}]


def _reg_with(entries):
    r = copy.deepcopy(REG)
    r["git_config_allowlist"] = entries
    return r


class Registry(unittest.TestCase):
    def test_registry_carries_exactly_the_initial_entries(self):
        got = {(e["section"], e["subsection"], e["key"]): list(e["values"]) for e in REG["git_config_allowlist"]}
        self.assertEqual(got, {
            ("credential", None, "helper"): [GH, "store", "cache", "osxkeychain"],
            ("core", None, "pager"): ["less", "vim", "nano", "cat"],
            ("core", None, "editor"): ["less", "vim", "nano", "cat"],
            ("filter", "lfs", "clean"): ["git-lfs clean -- %f"],
            ("filter", "lfs", "smudge"): ["git-lfs smudge -- %f"],
            ("filter", "lfs", "process"): ["git-lfs filter-process"],
            ("filter", "lfs", "required"): ["true"]})
        self.assertEqual(pol.registry_errors(REG), [])
        self.assertIn(("credential", None, "helper", GH), pol.git_allowlist(REG))

    def test_registry_file_is_kit_installation_data(self):
        """The allowlist lives in core/data/capabilities.json: a typed write to it is permission_edit (kit_installation)."""
        self.assertEqual(os.path.realpath(pol.REGISTRY_PATH), os.path.realpath(os.path.join(KIT, "core", "data", "capabilities.json")))
        with open(pol.REGISTRY_PATH, encoding="utf-8") as f:
            self.assertIn("git_config_allowlist", f.read())

    def test_validator_accepts_a_minimal_entry_and_an_absent_list(self):
        self.assertEqual(pol.registry_errors(_reg_with(VALID)), [])
        r = copy.deepcopy(REG)
        del r["git_config_allowlist"]
        self.assertEqual(pol.registry_errors(r), [])
        self.assertEqual(pol.git_allowlist(r), frozenset())

    def test_validator_refuses_malformed_or_over_broad_entries(self):
        def e(**kw):
            d = dict(VALID[0])
            d.update(kw)
            return [d]
        bad = {
            "empty value": e(values=[""]), "empty list": e(values=[]), "glob": e(values=["les*"]), "regex": e(values=["^less$"]),
            "char class": e(values=["l[e]ss"]), "question": e(values=["les?"]), "leading space": e(values=[" less"]),
            "trailing space": e(values=["less "]), "double space": e(values=["less  -R"]), "tab": e(values=["less\t-R"]),
            "newline": e(values=["less\n"]), "path": e(values=["/usr/bin/less"]), "relative path": e(values=["./less"]),
            "slash arg": e(values=["less x/y"]), "tilde": e(values=["~/bin/less"]), "env prefix": e(values=["X=1 less"]),
            "interpreter": e(values=["sh x"]), "bare shell": e(values=["bash"]), "stdin interpreter": e(values=["python3 -u"]), "inline code": e(values=["python3 -c x"]), "wrapper": e(values=["env less"]),
            "bang on pager": e(values=["!less"]), "shell meta": e(values=["less;evil"]), "pipe": e(values=["less | cat"]),
            "dollar": e(values=["$PAGER"]), "quote": e(values=["'less'"]), "duplicate value": e(values=["less", "less"]),
            "long value": e(values=["a" * 129]), "too many values": e(values=["v%d" % i for i in range(9)]),
            "non-string value": e(values=[1]), "values not list": e(values="less"), "uppercase section": e(section="Core"),
            "uppercase key": e(key="Pager"), "bad section": e(section="co re"), "empty subsection": e(subsection=""),
            "subsection newline": e(subsection="a\nb"), "extra field": [dict(VALID[0], match="prefix")],
            "missing field": [{"section": "core", "key": "pager", "values": ["less"]}],
            "bang alias": [{"section": "alias", "subsection": None, "key": "st", "values": ["!less"]}],
            "alias at all": [{"section": "alias", "subsection": None, "key": "st", "values": ["true"]}],
            "pager section": [{"section": "pager", "subsection": None, "key": "log", "values": ["less"]}],
            "unknown key of a code section": [{"section": "filter", "subsection": "lfs", "key": "foo", "values": ["x"]}],
            "include": [{"section": "include", "subsection": None, "key": "path", "values": ["x"]}],
            "hookspath": [{"section": "core", "subsection": None, "key": "hookspath", "values": ["x"]}],
            "non code key": [{"section": "user", "subsection": None, "key": "name", "values": ["x"]}],
            "ext url": [{"section": "remote", "subsection": "o", "key": "url", "values": ["ext::x"]}],
            "worktree key": [{"section": "core", "subsection": None, "key": "worktree", "values": ["x"]}],
            "duplicate entry": VALID + VALID,
            "too many entries": [{"section": "filter", "subsection": "f%d" % i, "key": "clean", "values": ["p"]} for i in range(17)],
            "not a list": {"core.pager": "less"},
        }
        for name, entries in bad.items():
            with self.subTest(case=name):
                self.assertNotEqual(pol.registry_errors(_reg_with(entries)), [], name)
                with self.assertRaises((gitdir.GitdirError, ValueError)):
                    gitdir.compile_allowlist(entries)

    def test_the_budgets_are_exact(self):
        self.assertEqual(gitdir.allowlist_errors([{"section": "filter", "subsection": "f%d" % i, "key": "clean", "values": ["p"]}
                                                  for i in range(16)]), [])
        self.assertEqual(gitdir.allowlist_errors([dict(VALID[0], values=["v%d" % i for i in range(8)])]), [])
        self.assertEqual(gitdir.allowlist_errors([dict(VALID[0], values=["a" * 63 + " " + "b" * 64])]), [])     # 128 characters
        self.assertNotEqual(gitdir.allowlist_errors([dict(VALID[0], values=["a" * 64 + " " + "b" * 64])]), [])  # 129

    def test_validator_messages_carry_no_value(self):
        errs = pol.registry_errors(_reg_with([dict(VALID[0], values=["CANARYVAL1 x/y"])]))
        self.assertTrue(errs)
        self.assertFalse(any("CANARYVAL1" in x for x in errs), errs)

    def test_policy_revision_covers_the_allowlist(self):
        r = _reg_with(VALID)
        self.assertNotEqual(pol.revision(r), pol.revision(REG))


# ================================================================ the matcher (unit)
class Matcher(unittest.TestCase):
    def setUp(self):
        self.allow = pol.git_allowlist(REG)

    def test_exact_key_and_value(self):
        m = lambda *a: gitdir.allowlisted(self.allow, *a)        # noqa: E731
        self.assertTrue(m("credential", None, "helper", GH))
        self.assertTrue(m("filter", "lfs", "clean", "git-lfs clean -- %f"))
        self.assertFalse(m("filter", "LFS", "clean", "git-lfs clean -- %f"))       # subsection is case-sensitive
        self.assertFalse(m("credential", "https://x", "helper", GH))
        self.assertFalse(m("credential", None, "helper", GH + " "))
        self.assertFalse(m("credential", None, "helper", GH[:-1]))
        self.assertFalse(m("credential", None, "helper", None))
        self.assertFalse(m("core", None, "pager", "Less"))
        self.assertFalse(m("sequence", None, "editor", "vim"))
        self.assertFalse(gitdir.allowlisted(frozenset(), "core", None, "pager", "less"))
        self.assertFalse(gitdir.allowlisted(None, "core", None, "pager", "less"))

    def test_compile_is_a_frozenset_of_exact_tuples(self):
        a = gitdir.compile_allowlist(VALID)
        self.assertEqual(a, frozenset({("core", None, "pager", "less")}))


# ================================================================ seeded fuzz: >= 1,000 generated local configs vs the generator model
FUZZ_N = 1200
SEED = 2026120931
_GOOD = [("credential", None, "helper", v) for v in (GH, "store", "cache", "osxkeychain")] + \
        [("core", None, k, v) for k in ("pager", "editor") for v in ("less", "vim", "nano", "cat")] + \
        [("filter", "lfs", "clean", "git-lfs clean -- %f"), ("filter", "lfs", "smudge", "git-lfs smudge -- %f"),
         ("filter", "lfs", "process", "git-lfs filter-process")]
_NEUTRAL = ["[user]\n\tname = n\n", "[core]\n\tfsmonitor = true\n", "[filter \"lfs\"]\n\trequired = true\n", "[alias]\n\tco = checkout\n",
            "[credential]\n\tusername = u\n", "[credential]\n\thelper =\n"]


def _mutate(rnd, value):
    """A near miss of an allowlisted value (never equal to any entry by construction; asserted by the generator)."""
    return rnd.choice([value + " ", " " + value, value + "; x", value[:-1], value.upper() if value.upper() != value else value + "X",
                       value.replace(" ", "  ", 1) if " " in value else value + " -x", "/tmp/" + value.lstrip("!"),
                       "X=1 " + value.lstrip("!"), value + " --y"])


def _q(v):
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _gen3(rnd):
    """-> (config text, model flagged under the allowlist, model flagged without it)."""
    parts, flag_allow, flag_none, any_code = ["[core]\n\tbare = false\n"], False, False, False
    good = {(s, sub, k, v) for s, sub, k, v in _GOOD}
    for _ in range(rnd.randint(0, 4)):
        r = rnd.random()
        s, sub, k, v = rnd.choice(_GOOD)
        if r < 0.45:
            val = v
        elif r < 0.75:
            val = _mutate(rnd, v)
            assert (s, sub, k, val) not in good
        elif r < 0.85:                                             # a different subsection, same key and value
            if s == "core":                                        # `[core "x"] pager` is not a key git reads: use sequence.editor
                s, sub, k = "sequence", None, "editor"
            else:
                sub = {"lfs": "LFS", None: "https://example.invalid"}[sub] if rnd.random() < 0.7 else (sub or "") + "2"
            val = v
        else:
            parts.append(rnd.choice(_NEUTRAL))
            continue
        head = "[%s]" % s if sub is None else "[%s %s]" % (s, _q(sub))
        parts.append("%s\n\t%s = %s\n" % (head, k, _q(val) if (val != val.strip() or "  " in val or ";" in val) else val))
        any_code = True
        flag_none = True
        if (s, sub, k, val) not in good:
            flag_allow = True
    r = rnd.random()
    if r < 0.08:
        parts.append("[include]\n\tpath = x\n")
        flag_allow = flag_none = True
    elif r < 0.16:
        parts.append("[core]\n\tfsmonitor = ./t/fsm\n")
        flag_allow = flag_none = True
    rnd.shuffle(parts)
    return "".join(parts), flag_allow, flag_none, any_code


class Fuzz(unittest.TestCase):
    def test_gate_and_resolver_agree_with_the_generator_model(self):
        rnd = random.Random(SEED)
        allow = pol.git_allowlist(REG)
        n = relaxed = flagged = 0
        for i in range(FUZZ_N):
            b = Box()
            try:
                wd, out = os.path.realpath(b.wd), os.path.realpath(b.root)
                text, fa, fn, _ = _gen3(rnd)
                mkgitdir(wd, ".git", config=None, bare=None)
                put(wd, ".git/config", text)
                g = os.path.join(out, "gitconfig")
                with open(g, "w"):
                    pass
                with git_env(GIT_CONFIG_GLOBAL=g, HOME=os.path.join(out, "home")):
                    p = [os.path.join(wd, "src/a.py")]
                    ctx = "seed %d config %d %r" % (SEED, i, text)
                    self.assertEqual(gitdir.control_reason(p, writable=[wd], allowlist=allow) is not None, fa, ctx)
                    self.assertEqual(gitdir.control_reason(p, writable=[wd]) is not None, fn, ctx)
                    caps, _ = pol.confine(call("Write", {"file_path": "src/a.py", "content": "x"}), REG, b.ctx())
                    self.assertEqual("permission_edit" in caps, fa, ctx)
                    self.assertEqual(gitdir.dir_mutation_reason([os.path.join(wd, "src")], writable=[wd], allowlist=allow) is not None,
                                     fa, ctx)
                n += 1
                flagged += fa
                relaxed += fn and not fa
            finally:
                b.cleanup()
        self.assertGreaterEqual(n, 1000)
        self.assertGreater(relaxed, n // 10)                         # the allowlist relaxes a real share of the configs
        self.assertGreater(flagged, n // 5)                          # and near misses keep a real share flagged


class S1c3Docs(unittest.TestCase):
    def test_decisions_section_and_named_residual(self):
        with open(os.path.join(KIT, "docs", "autonomy", "GITDIR-DECISIONS.md"), encoding="utf-8") as f:
            doc = f.read()
        self.assertIn("## S1c3: exact-value allowlist", doc)
        sec = doc.split("## S1c3: exact-value allowlist", 1)[1]
        for word in ("PATH", "R-EXEC", "AUT-69", "git-lfs", "not an audit", "last-one-wins", "include"):
            self.assertIn(word, sec)

    def test_no_subprocess_in_the_resolver(self):
        with open(os.path.join(KIT, "core", "gitdir.py"), encoding="utf-8") as f:
            src = f.read()
        for word in ("subprocess", "os.exec", "os.system", "os.popen", "os.spawn", "import pty"):
            self.assertNotIn(word, src)


if __name__ == "__main__":
    unittest.main()
