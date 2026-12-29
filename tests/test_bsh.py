"""B13 stage S1 (docs/autonomy/B13-S1-DECISIONS.md): the kit-side PURE parts of the bounded shell. No runner exists here: nothing in this
file executes a subprocess. Written before the code; the failing-before run on <private-sha> is recorded in B13-S1-DECISIONS.md.

Spec: the maintainers' private B13 design note (not in this repo), sections 3 and 6 (tests 1-3, 15, 17; oracles O1 and O2), summarised in
B13-S1-DECISIONS.md. Oracle independence: `oracle_match` below is written from the rule TABLE in the registry JSON and its own character
sets; it calls nothing from core.autonomy_policy (test_o2_oracle_is_independent_of_production checks the text). tests/fixtures/
b13s1-baseline.json holds what the 0.25.14 kit returned (tests/_bsh_corpus.py --gen on <private-sha>). Synthetic only: temp dirs, made-up values.
The design and this implementation are from the same model family (Opus design, Sonnet code): weaker evidence than a cross-vendor review."""
import copy, json, os, random, sys, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts)
import _bsh_corpus  # noqa: E402
from core import autonomy_policy as pol  # noqa: E402
from test_b0b_review import ALL, Box, REG, call  # noqa: E402

OLD = json.load(open(_bsh_corpus.FIXTURE))
OLD_REVISION = "0a2a52aaf1f8203ff0db88ea11a4b97fc050a1b77ef3944dd47be902c3fbd110"
RO, WW, BT = "read_only", "write_worktree", "build_test"
CAP = {RO: "shell_read_only", WW: "shell_write_worktree", BT: "shell_build_test"}
OUTSIDE, CRED = "write_outside_workdir", "credentials"
GRANTS = {"shell_read_only", "shell_write_worktree"}


def bsh(profile, argv=None, cwd=None, **kw):
    a = {"profile": profile}
    if argv is not None:
        a["argv"] = list(argv)
    if cwd is not None:
        a["cwd"] = cwd
    a.update(kw)
    return call("mcp__kit__bsh", a)


def caps(c, reg=REG):
    return pol.classify(c, reg)


def mutated(fn):
    r = copy.deepcopy(REG)
    fn(r)
    return r


def rule(r, rid):
    return next(x for x in r["tools"]["bounded_shell"]["argv_rules"] if x["id"] == rid)


# (profile, argv, expected rule id): every rule has at least one row; each is a call the rule must accept
SAMPLES = [
    (RO, ["git", "status"], "git-status"), (RO, ["git", "status", "--short", "--branch"], "git-status"),
    (RO, ["git", "status", "-s", "-b"], "git-status"), (RO, ["git", "status", "--porcelain", "--", "src", "a.txt"], "git-status"),
    (RO, ["git", "status", "--untracked-files=no"], "git-status"),
    (RO, ["git", "diff"], "git-diff"), (RO, ["git", "diff", "--stat", "--cached"], "git-diff"), (RO, ["git", "diff", "HEAD~1", "HEAD"], "git-diff"),
    (RO, ["git", "diff", "HEAD", "--", "a.txt"], "git-diff"), (RO, ["git", "diff", "--unified=5", "--", "a.txt"], "git-diff"),
    (RO, ["git", "diff", "-U3"], "git-diff"), (RO, ["git", "diff", "--name-only", "--", "src"], "git-diff"),
    (RO, ["git", "log"], "git-log"), (RO, ["git", "log", "--oneline", "--max-count=5", "HEAD"], "git-log"),
    (RO, ["git", "log", "-n3", "--format=%h %s"], "git-log"), (RO, ["git", "log", "--format=%h", "--", "src"], "git-log"),
    (RO, ["git", "log", "--follow", "--", "a.txt"], "git-log"), (RO, ["git", "log", "--", "a+b.txt"], "git-log"), (RO, ["git", "log", "--max-count", "3"], "git-log"),
    (RO, ["git", "show"], "git-show"), (RO, ["git", "show", "--stat", "HEAD"], "git-show"), (RO, ["git", "show", "--name-only", "HEAD~2"], "git-show"),
    (RO, ["git", "ls-files"], "git-ls-files"), (RO, ["git", "ls-files", "--others", "--exclude-standard"], "git-ls-files"),
    (RO, ["git", "ls-files", "--", "src"], "git-ls-files"),
    (RO, ["git", "rev-parse", "HEAD"], "git-rev-parse"), (RO, ["git", "rev-parse", "--short", "HEAD"], "git-rev-parse"),
    (RO, ["git", "rev-parse", "--show-toplevel"], "git-rev-parse"),
    (RO, ["git", "branch", "--show-current"], "git-current-branch"),
    (RO, ["ls"], "ls"), (RO, ["ls", "-la"], "ls"), (RO, ["ls", "-lah", "src"], "ls"), (RO, ["ls", "--", "a.txt"], "ls"), (RO, ["ls", "-R", "."], "ls"),
    (RO, ["wc", "-l", "a.txt"], "wc"), (RO, ["wc", "-lwc", "a.txt", "b.txt"], "wc"), (RO, ["wc", "a.txt"], "wc"),
    (RO, ["diff", "-u", "a.txt", "b.txt"], "diff"), (RO, ["diff", "-q", "a", "b"], "diff"),
    (WW, ["mkdir", "-p", "a/b"], "mkdir"), (WW, ["mkdir", "x"], "mkdir"), (WW, ["mv", "-n", "-T", "a.txt", "b.txt"], "mv-noclobber"),
]
# (profile, argv): well formed, matches NO rule -> {no_capability}: deny and replan, never a human question
NO_RULE = [
    (RO, ["sh", "-c", "ls"]), (RO, ["bash", "x.sh"]), (RO, ["env", "ls"]), (RO, ["xargs", "rm"]), (RO, ["cat", "a"]), (RO, ["rm", "-rf", "x"]),
    (RO, ["python3", "-c", "1"]), (RO, ["make", "test"]),
    (RO, ["git", "-c", "core.pager=sh -c id", "log"]), (RO, ["git", "--exec-path=/tmp", "status"]), (RO, ["git", "commit", "-m", "x"]),
    (RO, ["git", "push"]), (RO, ["git", "log", "--output=x"]), (RO, ["git", "diff", "--output=x"]), (RO, ["git", "diff", "--ext-diff"]),
    (RO, ["git", "diff", "--no-index", "a", "b"]), (RO, ["git", "log", "--format=%(trailers)"]), (RO, ["git", "log", "--format=%GG"]),
    (RO, ["git", "status", "--porcelain=v2"]), (RO, ["git", "branch"]), (RO, ["git", "branch", "-D", "x"]),
    (RO, ["git", "branch", "--show-current", "x"]), (RO, ["git", "rev-parse", "--", "a"]), (RO, ["git", "diff", "--", "-x"]),
    (RO, ["git", "log", "--max-count=5x"]), (RO, ["git", "log", "-n", "x"]), (RO, ["git", "log", "--max-count"]), (RO, ["git", "status", "--sho"]),
    (RO, ["git", "log", "-"]), (RO, ["git", "show", "-"]), (RO, ["git", "rev-parse", "-"]), (RO, ["git", "diff", "-", "HEAD"]),
    (RO, ["git", "ls-files", "--exclude-from=x"]), (RO, ["git", "log", "-- ", "a"]),
    (RO, ["./git", "status"]), (RO, ["/usr/bin/git", "status"]), (RO, ["/tmp/git", "status"]), (RO, ["ɡit", "status"]), (RO, ["git ", "status"]),
    (RO, ["GIT", "status"]), (RO, ["git"]), (RO, ["gi"]),
    (RO, ["ls", "-L"]), (RO, ["ls", "-l", "a", "-a"]), (RO, ["ls", "--al"]), (RO, ["ls", "--all=1"]), (RO, ["ls", "$HOME"]), (RO, ["ls", "~"]),
    (RO, ["ls", "~/x"]), (RO, ["ls", "${HOME}"]), (RO, ["ls", "`id`"]), (RO, ["ls", "a|b"]), (RO, ["ls", "a&b"]), (RO, ["ls", "a>b"]),
    (RO, ["ls", "a<b"]), (RO, ["ls", "a b"]), (RO, ["ls", "a\nb"]), (RO, ["ls", "a;id"]), (RO, ["ls", "--", "-la"]), (RO, ["ls", "-"]),
    (RO, ["ls", ""]), (RO, ["ls", "ａ"]), (RO, ["ls", "a$b"]), (RO, ["ls", "a~b"]), (RO, ["ls", "a`b"]), (RO, ["ls", "a(b)"]), (RO, ["ls", "a!b"]), (RO, ["ls", "a#b"]),
    (RO, ["ls", "a^b"]), (RO, ["ls", "a*"]), (RO, ["ls", "{a,b}"]), (RO, ["ls", "a'b"]), (RO, ["ls", 'a"b']), (RO, ["ls", "a\\b"]),
    (RO, ["wc", "-l", "--files0-from=x"]), (RO, ["wc", "$(id)"]), (RO, ["wc", "-l", "a;b"]), (RO, ["diff", "a"]), (RO, ["diff", "a", "b", "c"]),
    (RO, ["diff", "-u", "-r", "a", "b"]),
    (WW, ["mv", "a", "b"]), (WW, ["mv", "-n", "a", "b"]), (WW, ["mv", "-n", "-T", "a"]), (WW, ["mv", "-n", "-T", "a", "b", "c"]),
    (WW, ["mv", "-T", "-n", "a", "b"]), (WW, ["mv", "-n", "-T", "-f", "a", "b"]), (WW, ["mkdir", "-m", "777", "x"]), (WW, ["mkdir", "-m=777", "x"]),
    (WW, ["rm", "-rf", "x"]), (WW, ["cp", "a", "b"]), (WW, ["ln", "-s", "a", "b"]), (WW, ["touch", "a"]),
    # the profile must equal the rule's profile (M1)
    (WW, ["git", "status"]), (WW, ["ls"]), (RO, ["mkdir", "-p", "a"]), (RO, ["mv", "-n", "-T", "a", "b"]), (WW, ["wc", "a"]),
]
# (profile, argv, extra capabilities the operand rules add)
OPERAND = [
    (RO, ["ls", ".."], {OUTSIDE}), (RO, ["ls", "../.."], {OUTSIDE}), (RO, ["ls", "a/../b"], {OUTSIDE}), (RO, ["ls", "a/.."], {OUTSIDE}),
    (RO, ["wc", "-l", "/etc/passwd"], {OUTSIDE}), (RO, ["ls", "/"], {OUTSIDE}), (RO, ["git", "log", "../x"], {OUTSIDE}),
    (RO, ["git", "diff", "--", "../other/f.txt"], {OUTSIDE}), (RO, ["diff", "a", "/etc/hosts"], {OUTSIDE}),
    (RO, ["wc", ".env"], {CRED}), (RO, ["wc", "config/.env.local"], {CRED}), (RO, ["ls", "key.pem"], {CRED}), (RO, ["wc", "id_rsa"], {CRED}),
    (RO, ["ls", "secrets"], {CRED}), (RO, ["git", "log", "--", "credentials.json"], {CRED}), (RO, ["wc", "a/id_ed25519"], {CRED}),
    (RO, ["git", "diff", "--", "../other/secret.txt"], {OUTSIDE, CRED}),
    (WW, ["mv", "-n", "-T", "a", "../x"], {OUTSIDE}), (WW, ["mkdir", "-p", "/tmp/x"], {OUTSIDE}), (WW, ["mv", "-n", "-T", ".env", "b"], {CRED}),
    (RO, ["ls", "."], set()), (RO, ["ls", "a..b"], set()), (RO, ["ls", "..a"], set()), (RO, ["wc", "envelope.txt"], set()),
]
MALFORMED = {
    "argv_not_list": {"profile": RO, "argv": "git status"}, "argv_tuple": {"profile": RO, "argv": ("git", "status")}, "argv_empty": {"profile": RO, "argv": []},
    "argv_int": {"profile": RO, "argv": ["git", 1]}, "argv_none_word": {"profile": RO, "argv": ["git", None]},
    "nul_in_argv0": {"profile": RO, "argv": ["git\0", "status"]}, "nul_in_operand": {"profile": RO, "argv": ["ls", "a\0b"]},
    "words_65": {"profile": RO, "argv": ["ls"] + ["a"] * 64}, "word_4097_bytes": {"profile": RO, "argv": ["ls", "a" * 4097]},
    "word_multibyte_over": {"profile": RO, "argv": ["ls", "é" * 2049]}, "lone_surrogate": {"profile": RO, "argv": ["ls", "\ud800"]},
    "profile_missing": {"argv": ["ls"]}, "profile_unknown": {"profile": "root", "argv": ["ls"]}, "profile_int": {"profile": 1, "argv": ["ls"]},
    "argv_missing": {"profile": RO}, "cwd_int": {"profile": RO, "argv": ["ls"], "cwd": 5}, "cwd_empty": {"profile": RO, "argv": ["ls"], "cwd": ""},
    "cwd_nul": {"profile": RO, "argv": ["ls"], "cwd": "a\0b"}, "unknown_key": {"profile": RO, "argv": ["ls"], "shell": "x"},
    "target_not_str": {"profile": BT, "target": 5}, "target_missing": {"profile": BT},
}


class RegistryTests(unittest.TestCase):
    """Test 1: test_registry_accepts_bsh_rules / test_registry_rejects_bad_bsh."""

    def test_registry_accepts_bsh_rules(self):
        self.assertEqual(pol.registry_errors(REG), [])
        caps_ = {c["id"]: c for c in REG["capabilities"]}
        for cid in CAP.values():
            c = caps_[cid]
            self.assertEqual((c["reversible"], c["outward"], c["data_scopes"], c["deny_class"]), (True, False, ["workdir"], None), cid)
        t = REG["tools"]["bounded_shell"]
        self.assertEqual((t["capabilities"], t["arg_keys"]), ([], ["profile", "argv", "cwd", "target"]))
        self.assertEqual(REG["aliases"]["mcp__kit__bsh"], "bounded_shell")
        ids = [r["id"] for r in t["argv_rules"]]
        self.assertEqual(len(ids), len(set(ids)))
        for want in {rid for _p, _a, rid in SAMPLES}:
            self.assertIn(want, ids)
        self.assertEqual(pol.BSH_PROFILES, (RO, WW, BT))
        self.assertEqual(pol.BSH_EXECUTABLES, {RO: frozenset({"git", "ls", "wc", "diff"}), WW: frozenset({"mkdir", "mv"})})
        bt = [r for r in t["argv_rules"] if r["profile"] == BT]
        self.assertEqual(bt, [{"id": "build-test-target", "profile": BT, "capabilities": ["shell_build_test"]}])
        self.assertIs(REG["tools"]["shell"].get("unbounded"), True)

    def test_registry_rejects_bad_bsh(self):
        def at(fn):
            return lambda r: fn(r["tools"]["bounded_shell"], r)

        bad = {
            "rule_capability_with_deny_class": at(lambda t, r: rule(r, "ls").update(capabilities=["credentials"])),
            "rule_capability_unknown": at(lambda t, r: rule(r, "ls").update(capabilities=["nope"])),
            "rule_capability_not_the_profile_one": at(lambda t, r: rule(r, "ls").update(capabilities=["shell_write_worktree"])),
            "rule_capability_empty": at(lambda t, r: rule(r, "ls").update(capabilities=[])),
            "executable_outside_bsh_executables": at(lambda t, r: rule(r, "ls").update(argv=["cat"])),
            "shell_as_executable": at(lambda t, r: rule(r, "ls").update(argv=["sh"])),
            "interpreter_as_executable": at(lambda t, r: rule(r, "ls").update(argv=["python3"])),
            "executable_in_the_wrong_profile": at(lambda t, r: rule(r, "mkdir").update(profile=RO, capabilities=["shell_read_only"])),
            "path_in_executable": at(lambda t, r: rule(r, "ls").update(argv=["/bin/ls"])),
            "duplicate_id": at(lambda t, r: t["argv_rules"].append(copy.deepcopy(rule(r, "ls")))),
            "duplicate_argv_other_id": at(lambda t, r: t["argv_rules"].append(dict(copy.deepcopy(rule(r, "ls")), id="ls2"))),
            "argv_prefix_of_another_rule": at(lambda t, r: t["argv_rules"].append(dict(copy.deepcopy(rule(r, "git-diff")), id="g2", argv=["git", "diff", "--stat"]))),
            "unknown_flag_kind": at(lambda t, r: rule(r, "ls")["flags"].update({"-q": "free"})),
            "free_form_flag_value": at(lambda t, r: rule(r, "git-log")["flags"].update({"--grep": "string"})),
            "flag_kind_true": at(lambda t, r: rule(r, "ls")["flags"].update({"-q": True})),
            "bad_flag_name": at(lambda t, r: rule(r, "ls")["flags"].update({"x": None})),
            "flag_both_allowed_and_forbidden": at(lambda t, r: rule(r, "ls")["forbidden"].update({"-l": "no"})),
            "forbidden_without_reason": at(lambda t, r: rule(r, "ls")["forbidden"].update({"-L": ""})),
            "unknown_operand_kind": at(lambda t, r: rule(r, "ls").update(operands="anything")),
            "missing_verified": at(lambda t, r: rule(r, "ls").pop("verified")),
            "unknown_rule_key": at(lambda t, r: rule(r, "ls").update(extra=1)),
            "missing_rule_key": at(lambda t, r: rule(r, "ls").pop("operands")),
            "unknown_profile": at(lambda t, r: rule(r, "ls").update(profile="root")),
            "build_test_argv_rule": at(lambda t, r: t["argv_rules"].append({"id": "make-x", "profile": BT, "argv": ["make"], "flags": {}, "forbidden": {},
                                                                              "operands": "none", "verified": "x", "capabilities": ["shell_build_test"]})),
            "build_test_rule_with_argv_key": at(lambda t, r: rule(r, "build-test-target").update(argv=["make"])),
            "build_test_rule_wrong_capability": at(lambda t, r: rule(r, "build-test-target").update(capabilities=["shell_read_only"])),
            "git_verb_commit": at(lambda t, r: rule(r, "git-status").update(argv=["git", "commit"])),
            "git_verb_checkout": at(lambda t, r: rule(r, "git-status").update(argv=["git", "checkout"])),
            "git_flag_before_verb": at(lambda t, r: rule(r, "git-status").update(argv=["git", "-c", "status"])),
            "git_without_verb": at(lambda t, r: rule(r, "git-status").update(argv=["git"])),
            "git_branch_without_show_current": at(lambda t, r: rule(r, "git-current-branch").update(argv=["git", "branch"])),
            "git_branch_with_operands": at(lambda t, r: rule(r, "git-current-branch").update(operands="paths")),
            "git_branch_with_flags": at(lambda t, r: rule(r, "git-current-branch")["flags"].update({"-D": None})),
            "fixed_word_with_space": at(lambda t, r: rule(r, "mv-noclobber").update(argv=["mv", "-n -T"])),
            "fixed_word_nul": at(lambda t, r: rule(r, "mv-noclobber").update(argv=["mv", "-n\0"])),
            "argv_not_list": at(lambda t, r: rule(r, "ls").update(argv="ls")),
            "empty_argv": at(lambda t, r: rule(r, "ls").update(argv=[])),
            "bounded_shell_capabilities_not_empty": at(lambda t, r: t.update(capabilities=["read_workdir"])),
            "bounded_shell_unbounded": at(lambda t, r: t.update(unbounded=True)),
            "argv_rules_not_a_list": at(lambda t, r: t.update(argv_rules={})),
            "operand_rules_not_a_list": at(lambda t, r: t.update(operand_rules={})),
            "operand_rule_bad_pattern": at(lambda t, r: t["operand_rules"].append({"pattern": "(", "capabilities": ["credentials"]})),
            "operand_rule_unknown_capability": at(lambda t, r: t["operand_rules"].append({"pattern": "x", "capabilities": ["nope"]})),
            "operand_rule_no_capability": at(lambda t, r: t["operand_rules"].append({"pattern": "x", "capabilities": []})),
            "operand_rule_extra_key": at(lambda t, r: t["operand_rules"].append({"pattern": "x", "capabilities": ["credentials"], "x": 1})),
            "operand_rule_pattern_not_str": at(lambda t, r: t["operand_rules"].append({"pattern": 1, "capabilities": ["credentials"]})),
            "operand_rules_missing": at(lambda t, r: t.pop("operand_rules")),
            "argv_rules_missing": at(lambda t, r: t.pop("argv_rules")),
            "argv_rules_on_another_class": lambda r: r["tools"]["read"].update(argv_rules=[]),
            "second_class_with_the_same_shape": lambda r: r["tools"].update(bsh2=copy.deepcopy(r["tools"]["bounded_shell"])),
            "unknown_tool_key": at(lambda t, r: t.update(foo=1)),
            "git_write_rule_removed": lambda r: r["tools"]["write"].update(arg_rules=r["tools"]["write"]["arg_rules"][:1]),
            "git_write_rule_wrong_capability": lambda r: r["tools"]["write"]["arg_rules"][1].update(capabilities=["write_outside_workdir"]),
            "git_write_rule_misses_root_git": lambda r: r["tools"]["write"]["arg_rules"][1].update(pattern="[/\\\\]\\.git([/\\\\]|$)"),
            "alias_to_unknown_class": lambda r: r["aliases"].update({"mcp__kit__bsh": "bounded_nothing"}),
        }
        for name, fn in sorted(bad.items()):
            with self.subTest(case=name):
                self.assertTrue(pol.registry_errors(mutated(fn)), name)
        # the same mutations are refused by load_registry through a file, not only by the validator
        r = mutated(bad["rule_capability_with_deny_class"])
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.json")
            json.dump(r, open(p, "w"))
            with self.assertRaises(ValueError):
                pol.load_registry(p)

    def test_registry_kind_rev_is_a_known_typed_kind_and_exec_profiles_do_not_get_it(self):
        self.assertEqual(pol.BSH_FLAG_KINDS, pol.FLAG_KINDS + ("rev", "git_format"))
        self.assertEqual(pol.FLAG_KINDS, (None, "int", "literal", "input_path"))      # exec_profiles keep the old kind set
        r = mutated(lambda r: r["exec_profiles"]["profiles"]["ls"]["flags"].update({"-q": "rev"}))
        self.assertTrue(pol.registry_errors(r))
        ok = mutated(lambda r: rule(r, "git-log")["flags"].update({"--since-rev": "rev"}))
        self.assertEqual(pol.registry_errors(ok), [])
        for v, want in (("HEAD", True), ("HEAD~2", True), ("v1.0", True), ("-x", False), ("", False), ("a b", False), ("a;b", False), ("/x", False), ("a$b", False),
                        ("x" * 200, True), ("x" * 201, False), ("\u0261", False)):
            m = pol.bsh_match(["git", "log", "--since-rev=" + v], RO, ok)
            self.assertEqual(m is not None, want, v)

    def test_git_write_rule_matches_every_dot_git_spelling(self):
        for p in (".git/config", ".git", "sub/.git/hooks/pre-commit", "a/b/.git", "x\\.git\\config", ".GIT/config", "./.git/info/attributes"):
            for tool, key in (("Write", "file_path"), ("Edit", "file_path"), ("NotebookEdit", "notebook_path")):
                with self.subTest(path=p, tool=tool):
                    self.assertIn("permission_edit", caps(call(tool, {key: p})), p)
        for p in (".gitignore", ".github/w.yml", "a.git/x", "foo/.gitattributes", "legit.txt", "a/.gitmodules", "x.gitx"):
            with self.subTest(path=p):
                self.assertNotIn("permission_edit", caps(call("Write", {"file_path": p})), p)

    def test_git_write_is_a_rule_hit_through_the_gate(self):
        b = Box()
        try:
            d = b.decide(call("Write", {"file_path": ".git/config", "content": "x"}), {"write_workdir", "permission_edit"})
            self.assertEqual(d["outcome"], "park", d)
            self.assertEqual(d["reason_code"], "rule.permission_edit", d)
        finally:
            b.cleanup()


class ClassifyTests(unittest.TestCase):
    """Test 2: test_classify_bsh_rule_match / test_classify_bsh_no_match_is_no_capability (+ M1, M2, M6 rows)."""

    def test_classify_bsh_rule_match(self):
        seen = set()
        for profile, argv, rid in SAMPLES:
            with self.subTest(argv=argv):
                self.assertEqual(caps(bsh(profile, argv)), frozenset({CAP[profile]}), argv)
                m = pol.bsh_match(argv, profile, REG)
                self.assertIsNotNone(m, argv)
                self.assertEqual(m["rule"]["id"], rid, argv)
                seen.add(rid)
        self.assertEqual(seen, {r["id"] for r in REG["tools"]["bounded_shell"]["argv_rules"]} - {"build-test-target"})

    def test_classify_bsh_no_match_is_no_capability(self):
        for profile, argv in NO_RULE:
            with self.subTest(argv=argv, profile=profile):
                self.assertEqual(caps(bsh(profile, argv)), frozenset({pol.NO_CAPABILITY}), argv)
                self.assertIsNone(pol.bsh_match(argv, profile, REG), argv)

    def test_classify_operand_rules_add_capabilities(self):
        for profile, argv, extra in OPERAND:
            with self.subTest(argv=argv):
                self.assertEqual(caps(bsh(profile, argv)), frozenset({CAP[profile]}) | extra, argv)

    def test_classify_cwd(self):
        self.assertEqual(caps(bsh(RO, ["ls"], cwd="sub/dir")), frozenset({"shell_read_only"}))
        self.assertEqual(caps(bsh(RO, ["ls"], cwd=".")), frozenset({"shell_read_only"}))
        for cwd in ("..", "../..", "/etc", "a/../..", "/", "x/.."):
            with self.subTest(cwd=cwd):
                self.assertEqual(caps(bsh(RO, ["ls"], cwd=cwd)), frozenset({"shell_read_only", OUTSIDE}))
        self.assertEqual(caps(bsh(RO, ["ls"], cwd="~")), frozenset({"shell_read_only", OUTSIDE}))

    def test_classify_malformed_raises_value_error(self):
        for name, args in sorted(MALFORMED.items()):
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    pol.classify({"goal_id": "g-001", "tool": "mcp__kit__bsh", "args": args}, REG)

    def test_classify_64_words_is_the_limit(self):
        self.assertEqual(caps(bsh(RO, ["ls"] + ["a"] * 63)), frozenset({"shell_read_only"}))
        with self.assertRaises(ValueError):
            caps(bsh(RO, ["ls"] + ["a"] * 64))
        self.assertEqual(caps(bsh(RO, ["ls", "a" * 4095])), frozenset({"shell_read_only"}))

    def test_classify_is_pure_and_lexical(self):
        def boom(*a, **k):
            raise AssertionError("classify touched the filesystem or the environment")
        with mock.patch("os.stat", boom), mock.patch("os.lstat", boom), mock.patch("os.path.realpath", boom), mock.patch("os.listdir", boom), \
                mock.patch("os.open", boom), mock.patch("builtins.open", boom), mock.patch("os.getcwd", boom):
            self.assertEqual(caps(bsh(RO, ["git", "status"])), frozenset({"shell_read_only"}))
            self.assertEqual(caps(bsh(RO, ["ls", "../x"], cwd="..")), frozenset({"shell_read_only", OUTSIDE}))
            self.assertEqual(caps(bsh(RO, ["sh", "-c", "x"])), frozenset({pol.NO_CAPABILITY}))

    def test_role_ceiling_counts_every_rule_and_operand_rule(self):
        """A role holding the bounded shell could exercise any rule and any operand rule: caps_of_tools must not under-approximate."""
        got = pol.caps_of_tools(["mcp__kit__bsh"], REG)
        self.assertEqual(got, frozenset({"shell_read_only", "shell_write_worktree", "shell_build_test", OUTSIDE, CRED}))
        self.assertEqual(pol.caps_of_tools(["bounded_shell"], REG), got)
        self.assertEqual(pol.caps_of_tools(["Bash"], REG), frozenset(ALL))
        self.assertNotIn("shell_read_only", pol.caps_of_tools(["Read", "Grep", "Write"], REG))

    def test_bsh_class_alias_spelling_is_the_same_class(self):
        a = bsh(RO, ["git", "status"])
        b = dict(a, tool="bounded_shell")
        self.assertEqual(caps(a), caps(b))

    def test_build_test_classifies_to_its_capability_only_for_a_valid_target(self):
        self.assertEqual(caps(bsh(BT, target="unit")), frozenset({"shell_build_test"}))
        for tgt in ("Unit", "", "a b", "a;b", "../x", "u" * 65, "-x", "a/b", "ɡ"):
            with self.subTest(target=tgt):
                self.assertEqual(caps(bsh(BT, target=tgt)), frozenset({pol.NO_CAPABILITY}), tgt)
        self.assertEqual(caps(bsh(BT, ["make", "test"], target="unit")), frozenset({pol.NO_CAPABILITY}))     # argv never comes from the model
        self.assertEqual(caps(bsh(RO, ["ls"], target="unit")), frozenset({pol.NO_CAPABILITY}))


class MatchArgvTests(unittest.TestCase):
    """Test 3: match_profile keeps its behaviour; match_argv is the one matcher."""

    def test_match_profile_unchanged(self):
        ep = REG["exec_profiles"]
        rows = OLD["match_profile"]
        self.assertGreaterEqual(len(rows), 1000)
        self.assertEqual(_bsh_corpus.match_profile_corpus(REG), [c for c, _ in rows])        # the corpus itself is stable
        bad = [(c, old, pol.match_profile(c, ep)) for c, old in rows if pol.match_profile(c, ep) != old]
        self.assertEqual(bad[:3], [], "match_profile differs from 0.25.14 on %d corpus rows" % len(bad))
        self.assertGreater(sum(1 for _c, old in rows if old is not None), 100)               # and the corpus has real matches

    def test_match_profile_is_the_tokenisation_precondition_plus_match_argv(self):
        ep = REG["exec_profiles"]
        n = 0
        for cmd, old in OLD["match_profile"]:
            if old is None:
                continue
            words = cmd.split()
            m = pol.match_argv(words[1:], ep["profiles"][words[0]])
            self.assertIsNotNone(m, cmd)
            self.assertEqual({"profile": words[0], "paths": m["paths"], "operands": m["operands"]}, old, cmd)
            n += 1
        self.assertGreater(n, 100)

    def test_match_argv_rules(self):
        p = {"flags": {"-l": None, "-n": "int", "--name": "literal", "--in": "input_path"}, "forbidden": {"-x": "no"}, "operands": "paths", "verified": "t"}
        ok = [([], {"paths": [], "operands": []}), (["-l", "a"], {"paths": ["a"], "operands": ["a"]}), (["-ln5", "a"], {"paths": ["a"], "operands": ["a"]}),
              (["-n", "5"], {"paths": [], "operands": []}), (["--name=x", "a"], {"paths": ["a"], "operands": ["a"]}),
              (["--in", "f"], {"paths": ["f"], "operands": []}), (["--", "-l"], {"paths": ["-l"], "operands": ["-l"]}), (["-", "a"], {"paths": ["-", "a"], "operands": ["-", "a"]})]
        for words, want in ok:
            with self.subTest(words=words):
                m = pol.match_argv(words, p)
                self.assertIsNotNone(m, words)
                self.assertEqual({k: m[k] for k in ("paths", "operands")}, want)
        for words in (["a", "-l"], ["-l", "a", "-n", "5"], ["--nam=x"], ["--name"], ["--name=a b"], ["-x"], ["-lx"], ["-n", "x"], ["-n"], ["--l"], ["-l=1"],
                      ["--in"], ["-z"], ["a", "--", "b"], ["-l", "\0"], ["\0"], [5], ["a", None]):
            with self.subTest(words=words):
                self.assertIsNone(pol.match_argv(words, p), words)

    def test_operands_none_refuses_every_operand_for_raw_shell_profiles(self):
        p = {"flags": {"-l": None}, "forbidden": {}, "operands": "none", "verified": "t"}
        self.assertEqual(pol.match_argv(["-l"], p), {"paths": [], "operands": [], "split": None})
        for words in (["a"], ["-l", "a"], ["--", "a"], ["-"]):
            self.assertIsNone(pol.match_argv(words, p), words)
        ep = {"search_dirs": ["/usr/bin"], "profiles": {"pwdlike": dict(p)}}
        self.assertEqual(pol.match_profile("pwdlike -l", ep), {"profile": "pwdlike", "paths": [], "operands": []})
        self.assertIsNone(pol.match_profile("pwdlike -l a", ep))

    def test_match_argv_dd_after_operands_is_opt_in(self):
        p = {"flags": {"-l": None}, "forbidden": {}, "operands": "paths", "verified": "t"}
        self.assertIsNone(pol.match_argv(["a", "--", "b"], p))
        m = pol.match_argv(["a", "--", "b"], p, dd_after_operands=True)
        self.assertEqual((m["operands"], m["split"]), (["a", "b"], 1))
        self.assertIsNone(pol.match_argv(["a", "-l"], p, dd_after_operands=True))        # a flag after an operand is still refused (M3)
        self.assertEqual(pol.match_argv(["--", "-l"], p, dd_after_operands=True)["split"], 0)
        self.assertIsNone(pol.match_argv(["-l"], p)["split"])


class DescriptorTests(unittest.TestCase):
    """Tests 15 and 17: byte-identical default, optional ctx.bsh not in canonical_ctx; plus the gate behaviour of bsh calls."""
    BSH = {"tier": "L", "fs_abi": 4, "filter_rev": "r1", "probe_sha256": "a" * 64, "probe_at": "2026-12-09T00:00:00Z", "ok": True}

    def setUp(self):
        self.b = Box()
        self.b.put("a.txt", "hello\n")
        self.b.put("src/m.py", "x = 1\n")

    def tearDown(self):
        self.b.cleanup()

    def norm(self, o):
        s = pol.canonical(o).replace(os.path.realpath(self.b.root), "<ROOT>").replace(os.path.realpath(KIT), "<KIT>")
        return json.loads(s)

    def test_bash_still_unbounded(self):
        for tool in ("Bash", "PowerShell"):
            c = call(tool, {"command": "git status"})
            self.assertEqual(caps(c), frozenset(ALL), tool)
            d = self.b.decide(c, ALL)
            self.assertNotEqual(d["outcome"], "allow", d)
            d = self.b.decide(c, GRANTS)
            self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "outside_grant"), d)
        self.assertIs(REG["tools"]["shell"]["unbounded"], True)
        self.assertEqual(REG["aliases"]["Bash"], "shell")

    def test_non_bsh_descriptor_identical(self):
        allcaps = {c["id"] for c in REG["capabilities"]}
        ctx = self.b.ctx()
        with_bsh = self.b.ctx(bsh=dict(self.BSH))
        for label, tool, args in _bsh_corpus.nonbsh_calls():
            old = OLD["calls"][label]
            c = call(tool, args)
            with self.subTest(call=label):
                if "error" in old:
                    with self.assertRaises(ValueError):
                        pol.analyze(c, REG, ctx)
                    self.assertEqual([self.b.decide(c, allcaps)[k] for k in ("outcome", "reason_code")], old["decide"])
                    continue
                cp, desc, fp = pol.analyze(c, REG, ctx)
                new3 = set(CAP.values())
                later = {"network_internal", "session_internal"} if "unbounded" in old["caps"] else set()   # D-161: added after the baseline
                self.assertEqual(sorted(set(cp) - new3 - later), old["caps"])      # `unbounded` holds EVERY capability, so Bash/PowerShell gain the 3 new ids
                self.assertEqual(set(cp) & new3, new3 if old["caps"] and "unbounded" in old["caps"] else set())
                self.assertEqual(sorted(desc), old["desc_keys"])
                self.assertEqual(desc["v"], old["v"])
                self.assertEqual(desc.get("bindable"), old["bindable"])
                d = self.b.decide(c, allcaps)
                self.assertEqual((d["outcome"], d["reason_code"]), (old["outcome"], old["reason_code"]))
                cp2, desc2, fp2 = pol.analyze(c, REG, with_bsh)
                self.assertEqual((cp2, desc2, fp2), (cp, desc, fp), "ctx.bsh changed a non-bsh descriptor")
        self.assertNotEqual(pol.revision(REG), OLD_REVISION)       # the ONE change every registry edit makes

    def test_only_policy_revision_differs_for_non_bsh_between_registries(self):
        """Same call, same ctx, a registry that differs only by one irrelevant capability: only policy_revision (and the fingerprint) move."""
        r2 = mutated(lambda r: r["capabilities"].append({"id": "extra_cap", "reversible": True, "outward": False, "data_scopes": ["workdir"], "deny_class": None}))
        c = call("Read", {"file_path": "a.txt"})
        _c1, d1, f1 = pol.analyze(c, REG, self.b.ctx())
        _c2, d2, f2 = pol.analyze(c, r2, self.b.ctx())
        self.assertNotEqual(f1, f2)
        d1, d2 = dict(d1), dict(d2)
        d1.pop("policy_revision"), d2.pop("policy_revision")
        self.assertEqual(d1, d2)

    def test_ctx_bsh_optional(self):
        base = pol.canonical_ctx(self.b.ctx())
        self.assertEqual(self.norm(base), OLD["canonical_ctx"])
        self.assertNotIn("bsh", base)
        self.assertEqual(pol.canonical_ctx(self.b.ctx(bsh=dict(self.BSH))), base)           # NOT in canonical_ctx (M25)
        self.assertIn("bsh", pol.CTX_UNBOUND)
        self.assertNotIn("bsh", pol.CTX_BOUND)
        c = bsh(RO, ["git", "status"])
        _cp, d0, f0 = pol.analyze(c, REG, self.b.ctx())
        _cp, d1, f1 = pol.analyze(c, REG, self.b.ctx(bsh=dict(self.BSH)))
        self.assertEqual(d0["bsh"]["backend"], None)
        self.assertEqual(d1["bsh"]["backend"], self.BSH)
        self.assertNotEqual(f0, f1)                            # a different backend/probe is a different action
        self.assertEqual(d0["ctx"], d1["ctx"])
        _cp, d2, f2 = pol.analyze(c, REG, self.b.ctx(bsh=dict(self.BSH, probe_sha256="b" * 64)))
        self.assertNotEqual(f1, f2)

    def test_ctx_bsh_malformed_is_refused(self):
        bad = {"none": None, "not_dict": "L", "missing_key": {k: v for k, v in self.BSH.items() if k != "ok"}, "extra_key": dict(self.BSH, x=1),
               "tier_x": dict(self.BSH, tier="X"), "abi_str": dict(self.BSH, fs_abi="4"), "abi_bool": dict(self.BSH, fs_abi=True),
               "abi_neg": dict(self.BSH, fs_abi=-1), "sha_short": dict(self.BSH, probe_sha256="abc"), "sha_upper": dict(self.BSH, probe_sha256="A" * 64),
               "ok_int": dict(self.BSH, ok=1), "rev_empty": dict(self.BSH, filter_rev=""), "at_int": dict(self.BSH, probe_at=5)}
        for name, v in sorted(bad.items()):
            with self.subTest(case=name):
                ctx = self.b.ctx(bsh=v)
                for c in (bsh(RO, ["ls"]), call("Read", {"file_path": "a.txt"})):
                    with self.assertRaises(ValueError):
                        pol.analyze(c, REG, ctx)
                d = self.b.decide(bsh(RO, ["ls"]), GRANTS, ctx=ctx)
                self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)

    def test_bsh_gate_outcomes(self):
        ok = self.b.decide(bsh(RO, ["git", "status"]), GRANTS)
        self.assertEqual((ok["outcome"], ok["reason_code"]), ("allow", "within_policy"), ok)
        self.assertEqual(set(ok["capabilities"]), {"shell_read_only"})
        ok = self.b.decide(bsh(WW, ["mkdir", "-p", "new/dir"]), GRANTS)
        self.assertEqual((ok["outcome"], ok["reason_code"]), ("allow", "within_policy"), ok)
        d = self.b.decide(bsh(RO, ["git", "status"]), {"read_workdir"})
        self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "outside_grant"), d)
        d = self.b.decide(bsh(RO, ["sh", "-c", "id"]), ALL)
        self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "no_capability"), d)       # no human question, whatever the grants
        d = self.b.decide(bsh(RO, ["ls", ".."]), GRANTS)
        self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "outside_grant"), d)
        d = self.b.decide(bsh(RO, ["ls", ".."]), ALL)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "rule.irreversible"), d)
        d = self.b.decide(bsh(RO, ["wc", ".env"]), ALL)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "rule.credentials"), d)
        d = self.b.decide(bsh(RO, ["ls"] + ["a"] * 64), ALL)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)

    def test_bsh_descriptor_shape_and_cwd(self):
        wd = os.path.realpath(self.b.wd)
        os.makedirs(os.path.join(wd, "sub"))
        cp, desc, fp = pol.analyze(bsh(RO, ["git", "status"], cwd="sub"), REG, self.b.ctx())
        self.assertEqual(desc["cwd"], os.path.join(wd, "sub"))
        self.assertEqual(desc["tool"], "bounded_shell")
        self.assertEqual(desc["bsh"], {"rule": "git-status", "backend": None})
        self.assertEqual(desc["v"], 2)
        self.assertEqual(cp, frozenset({"shell_read_only"}))
        _cp, desc2, fp2 = pol.analyze(bsh(RO, ["git", "status", "--short"], cwd="sub"), REG, self.b.ctx())
        self.assertNotEqual(fp, fp2)
        _cp, desc3, fp3 = pol.analyze(bsh(RO, ["git", "status"]), REG, self.b.ctx())
        self.assertNotEqual(fp, fp3)
        _cp, desc4, _fp = pol.analyze(bsh(RO, ["sh", "-c", "x"]), REG, self.b.ctx())
        self.assertEqual(desc4["bsh"]["rule"], None)

    def test_bsh_cwd_symlink_out_of_the_workdir_is_outside(self):
        out = os.path.join(self.b.root, "elsewhere")
        os.makedirs(out)
        os.symlink(out, os.path.join(self.b.wd, "lnk"))
        cp, desc, _fp = pol.analyze(bsh(RO, ["ls"], cwd="lnk"), REG, self.b.ctx())
        self.assertEqual(desc["cwd"], os.path.realpath(out))
        self.assertEqual(cp, frozenset({"shell_read_only", OUTSIDE}))
        d = self.b.decide(bsh(RO, ["ls"], cwd="lnk"), GRANTS)
        self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "outside_grant"), d)

    def test_bsh_top_level_cwd_is_refused(self):
        c = bsh(RO, ["ls"])
        c["cwd"] = "sub"
        with self.assertRaises(ValueError):
            pol.analyze(c, REG, self.b.ctx())

    def test_build_test_is_refused_in_s1_whatever_the_probe(self):
        c = bsh(BT, target="unit")
        for ctx in (self.b.ctx(), self.b.ctx(bsh=dict(self.BSH)), self.b.ctx(bsh=dict(self.BSH, ok=False))):
            cp, _desc, _fp = pol.analyze(c, REG, ctx)
            self.assertEqual(cp, frozenset({pol.NO_CAPABILITY}))
            d = self.b.decide(c, ALL, ctx=ctx)
            self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "no_capability"), d)
        self.assertIs(pol.BSH_BUILD_TEST_ENABLED, False)

    def test_no_runner_and_no_exec_in_the_kit_diff(self):
        """S1b (item 4b): keyed on execution IMPORTS/CALLS found by the AST (tests/test_no_runner.py), not on words: a data key named
        landlock_abi / seccomp_rev is not execution. The S1 substring grep is gone. CHANGED DELIBERATELY in S2a (0.25.21): core/bsh.py and
        bin/kit-bsh now exist on purpose (the runner, NOT enabled for agents); what this test keeps is the gate path's freedom from
        execution. The runner's containment (only importer bin/kit-bsh, ENABLED False) is pinned in tests/test_no_runner.py."""
        import test_no_runner
        for rel in ("core/autonomy_policy.py", "core/autonomy_gate.py", "core/gitdir.py"):
            with open(os.path.join(KIT, rel), encoding="utf-8") as f:
                self.assertEqual(test_no_runner.execution_uses(f.read()), [], rel)


# ---------------------------------------------------------------------------------------------------------------- O1 / O2
# The independent reference matcher. It reads only the registry TABLE (json) and the character sets below; it imports nothing from core.
LET, DIG = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
PATH_FIRST = set(LET + DIG + "_./")
PATH_REST = set(LET + DIG + "_./+=:,@%-")
REV_FIRST = set(LET + DIG + "_.")
REV_REST = set(LET + DIG + "._/~^-")
FMT = set(LET + DIG + "%: ._<>|-")
SHORT = set(LET + DIG)


def o_path(s):
    return 1 <= len(s) <= 4096 and s[0] in PATH_FIRST and all(ch in PATH_REST for ch in s)


def o_rev(s):
    return 1 <= len(s) <= 200 and s[0] in REV_FIRST and all(ch in REV_REST for ch in s)


def o_fmt(s):
    return 1 <= len(s) <= 80 and all(ch in FMT for ch in s) and "%G" not in s


def o_int(s):
    return 1 <= len(s) <= 9 and all(ch in DIG for ch in s)


def o_lit(s):
    return 1 <= len(s) <= 200 and all(ch in set(LET + DIG + "_.:") for ch in s)


def o_inp(s):
    return 1 <= len(s) <= 4096 and s[0] in set(LET + DIG + "_.") and all(ch in set(LET + DIG + "_./:+=-") for ch in s)


KIND = {"int": o_int, "literal": o_lit, "input_path": o_inp, "rev": o_rev, "git_format": o_fmt}


def oracle_rest(words, r):
    """-> (operands, split) or None. Event-list formulation: classify every word into events first, then validate the event order."""
    flags, forb = r["flags"], r["forbidden"]
    ev, i, dd = [], 0, False
    while i < len(words):
        w = words[i]
        i += 1
        if dd or w == "-" or w[:1] != "-":
            ev.append(("op", w))
            continue
        if w == "--":
            dd = True
            ev.append(("dd", None))
            continue
        if w[:2] == "--":
            name, sep, val = w.partition("=")
            names = [(name, sep, val)]
        else:
            names = []
            for pos in range(1, len(w)):
                f = "-" + w[pos]
                if f in forb or f not in flags:
                    return None
                if flags[f] is not None:
                    names.append((f, "short", w[pos + 1:]))
                    break
                ev.append(("flag", None))
        for name, sep, val in names:
            if name in forb or name not in flags:
                return None
            kind = flags[name]
            ev.append(("flag", None))
            if kind is None:
                if sep:
                    return None
                continue
            if sep in ("", "short") and not (sep == "short" and val):
                if i >= len(words):
                    return None
                val, i = words[i], i + 1
            if not KIND[kind](val):
                return None
    first_op = next((k for k, e in enumerate(ev) if e[0] == "op"), None)
    if first_op is not None and any(e[0] == "flag" for e in ev[first_op:]):
        return None
    ops = [v for k, v in ev if k == "op"]
    split = None
    for k, v in ev:
        if k == "dd":
            split = len([1 for k2, _ in ev[:ev.index((k, v))] if k2 == "op"])
            break
    return ops, split


def oracle_operands_ok(kind, ops, split):
    if kind == "none":
        return not ops and split is None
    if kind == "paths":
        return all(o_path(x) for x in ops)
    if kind == "two_paths":
        return len(ops) == 2 and all(o_path(x) for x in ops)
    if kind == "revs":
        return split is None and all(o_rev(x) for x in ops)
    if kind == "revs_then_paths":
        cut = len(ops) if split is None else split
        return all(o_rev(x) for x in ops[:cut]) and all(o_path(x) for x in ops[cut:])
    raise AssertionError(kind)


def oracle_match(argv, profile, rules):
    """-> None or (rule id, sorted operand list). Written from the rule TABLE only."""
    if profile not in ("read_only", "write_worktree"):
        return None
    for r in rules:
        if r["profile"] != profile or "argv" not in r:
            continue
        n = len(r["argv"])
        if len(argv) < n or any(argv[k] != r["argv"][k] for k in range(n)):
            continue
        if any(not isinstance(w, str) or "\0" in w for w in argv):
            return None
        res = oracle_rest(argv[n:], r)
        if res is None:
            return None
        ops, split = res
        if not oracle_operands_ok(r["operands"], ops, split):
            return None
        return r["id"], sorted(ops)
    return None


POOL = ["--", "-", "", " ", "-l", "-a", "-la", "-R", "--all", "--stat", "--cached", "--oneline", "--format=%h", "--format=%GG", "--format=%(x)", "--max-count=3",
        "--max-count", "3", "-n", "-n5", "--output=x", "--ext-diff", "-U3", "--unified=2", "HEAD", "HEAD~1", "HEAD^", "a..b", "../x", "/etc/passwd", "~", "$HOME", "`id`",
        "a;b", "a|b", "a$b", "a~b", "a b", "a\nb", "a\0b", "ɡit", "ａ", "-x", "--x", "--=", "=", "a=b", ".env", "src/a.py", "a.txt", "b.txt", "-p", "-n", "-T", "-e", "x" * 201,
        "a" * 4097, "-1", "--short", "-s", "-b", "--branch", "--porcelain", "--porcelain=2", "--untracked-files=no", "--untracked-files", "--show-current", "--sho",
        "--follow", "--others", "--exclude-standard", "--short=7", "--name-only", "-q", "-u", "-N", "-r", "-L", "--files0-from=x", "--show-toplevel"]


def generate_cases(n, seed=13):
    rnd = random.Random(seed)
    base = [(p, a) for p, a, _ in SAMPLES] + [(p, a) for p, a in NO_RULE] + [(p, a) for p, a, _ in OPERAND]
    out = []
    for k in range(n):
        p, a = rnd.choice(base)
        a = list(a)
        for _ in range(rnd.choice((0, 1, 1, 2, 3))):
            op = rnd.randrange(9)
            if op == 0 and len(a) > 1:
                del a[rnd.randrange(1, len(a))]
            elif op == 1 and len(a) > 1:
                i = rnd.randrange(1, len(a))
                a.insert(i, a[i])
            elif op == 2 and len(a) > 2:
                i = rnd.randrange(1, len(a) - 1)
                a[i], a[i + 1] = a[i + 1], a[i]
            elif op == 3:
                a.insert(rnd.randrange(1, len(a) + 1), rnd.choice(POOL))
            elif op == 4 and len(a) > 1:
                a[rnd.randrange(1, len(a))] = rnd.choice(POOL)
            elif op == 5:
                a.append(rnd.choice(POOL))
            elif op == 6:
                a.insert(rnd.randrange(1, len(a) + 1), "--")
            elif op == 7:
                a = a[:1] + ["a"] * rnd.choice((62, 63, 64)) if rnd.random() < 0.3 else a
            elif op == 8:
                p = rnd.choice((RO, WW, RO, "build_test", "x"))
        out.append((p, a))
    return out


class OracleTests(unittest.TestCase):
    N = 1500
    @classmethod
    def setUpClass(cls):
        cls.RULES = REG["tools"].get("bounded_shell", {}).get("argv_rules", [])
        cls.cases = generate_cases(cls.N)

    def test_o1_o2_generator_is_big_seeded_and_exercises_both_sides(self):
        self.assertGreaterEqual(len(self.cases), 1000)
        self.assertEqual(generate_cases(50), self.cases[:50])
        matched = sum(1 for p, a in self.cases if oracle_match(a, p, self.RULES))
        self.assertGreater(matched, 150)
        self.assertGreater(len(self.cases) - matched, 300)
        flat = [w for _p, a in self.cases for w in a]
        for needle in ("\0", "", "--", "ɡit"):
            self.assertTrue(any(needle in w if needle else w == "" for w in flat), repr(needle))
        self.assertTrue(any(len(a) >= 65 for _p, a in self.cases) or any(len(a) == 64 for _p, a in self.cases))

    def test_o2_independent_oracle_agrees_with_match_argv(self):
        bad = []
        for p, a in self.cases:
            if p not in (RO, WW):
                continue
            m = pol.bsh_match(a, p, REG)
            o = oracle_match(a, p, self.RULES)
            got = None if m is None else (m["rule"]["id"], sorted(m["operands"]))
            if got != o:
                bad.append((p, a, got, o))
        self.assertEqual(bad[:5], [], "%d disagreement(s), first: %r" % (len(bad), bad[:1]))

    def test_o2_oracle_knows_the_table_samples(self):
        for p, a, rid in SAMPLES:
            self.assertEqual(oracle_match(a, p, self.RULES)[0], rid, a)
        for p, a in NO_RULE:
            self.assertIsNone(oracle_match(a, p, self.RULES), a)

    def test_o2_oracle_is_independent_of_production(self):
        import inspect
        src = inspect.getsource(sys.modules[__name__])
        body = src[src.index("# The independent reference matcher"):src.index("POOL = [")]
        for needle in ("pol.", "autonomy_policy", "match_argv", "bsh_match", "classify(", "_bsh_", "BSH_", "import re", "re.compile", "re.match", "re.search", "re.fullmatch"):
            self.assertNotIn(needle, body, needle)

    def test_o1_gate_runner_agreement(self):
        """S1 has no runner. The runner will call autonomy_policy.analyze() on the same registry and ctx and exec only when it equals the
        gate's decision. Here the stand-in is a SECOND analyze() on a registry reloaded from the JSON: same caps, same fingerprint, and an
        allow only for a rule match (O2). The real gate/runner O1 lands with the runner (S2)."""
        b = Box()
        reg2 = json.loads(json.dumps(REG))
        n_allow = n_err = 0
        try:
            ctx = b.ctx()
            for p, a in self.cases[:1200]:
                c = bsh(p, a)
                try:
                    cp = pol.classify(c, REG)
                except ValueError:
                    n_err += 1
                    with self.assertRaises(ValueError):
                        pol.analyze(c, reg2, ctx)
                    d = b.decide(c, GRANTS, ctx=ctx)
                    self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), (p, a))
                    continue
                cp1, _d1, f1 = pol.analyze(c, REG, ctx)
                cp2, _d2, f2 = pol.analyze(c, reg2, ctx)
                self.assertEqual((cp1, f1), (cp2, f2), (p, a))
                # cwd is "." so analyze adds nothing to classify but the read_only operand credential rules (filesystem checks)
                self.assertLessEqual(cp, cp1, (p, a))
                self.assertLessEqual(cp1 - cp, {"credentials"} if p == RO else set(), (p, a))
                d = b.decide(c, GRANTS, ctx=ctx)
                if d["outcome"] == "allow":
                    n_allow += 1
                    self.assertIsNotNone(oracle_match(a, p, self.RULES), (p, a))      # never an allow without a rule match
                    self.assertEqual(cp1 - GRANTS, set())
                else:
                    self.assertTrue(oracle_match(a, p, self.RULES) is None or cp1 - GRANTS or d["outcome"] == "park", (p, a, d))
                if oracle_match(a, p, self.RULES) is None:
                    self.assertEqual(cp1, frozenset({pol.NO_CAPABILITY}), (p, a))
                    self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "no_capability"), (p, a))
        finally:
            b.cleanup()
        self.assertGreater(n_allow, 50)
        self.assertGreater(n_err, 5)


if __name__ == "__main__":
    unittest.main()
