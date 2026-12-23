"""b0i: regression tests for review pass 8 of the autonomy gate (target 0.25.9; docs/autonomy/B0I-DECISIONS.md).

#1 code key/value rule: triple-quoted, parenthesised and list literals count again (Read and search member). #2 a symlinked member is
judged on its resolved name (type, path pattern, name rule). #3 the agent-writability chain of the safe-types file (ACL, ancestor
above the root, sticky directory, host gids). #4 an outward member is excluded, not escalated. #5 an unreadable member is excluded,
not parked. #6 one budget per shell action. #8 non-regular members are refused. #9 sql/csv/tsv need a prefix. #10 an approved
explicit search target is admitted only at its bound realpath. #11 search_file_list file targets, allowlist path-pattern check.
Plus the pinned regression table (scripts/b0i_regression.py; 99 cases, c35-c44 added by B0K, c45-c55 by GITDIR, c56-c66 by B13 S1, c67-c74 by S1c2, c75-c91 by B13 S1b, c92-c99 by S1c3).
Mock/synthetic only: no network, no real secret, every created file lives in a temp dir."""
import json, os, stat, sys, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
sys.path.insert(0, os.path.join(KIT, "scripts"))
from test_b0b_review import ALL, REG, Base, call  # noqa: E402
from core import autonomy_gate as gate, autonomy_policy as pol  # noqa: E402

READ = {"read_workdir"}
SEARCH = {"search_workdir"}
CRED_SEARCH = {"search_workdir", "credentials"}
LOCAL = "credential-safe-types.json"
CR = REG["confinement"]["credentials"]
AGENT_UID = 65534


def write_local(box, rules=(), root=None):
    doc = {"version": 1, "repos": {os.path.realpath(box.wd): {"reason": "reviewed by test", "rules": list(rules)}}}
    p = os.path.join(root or box.cfg, LOCAL)
    with open(p, "w") as f:
        json.dump(doc, f)
    return p


def rule(prefix="", exts=(), names=(), noext=False):
    return {"prefix": prefix, "safe_extensions": list(exts), "safe_names": list(names), "no_extension": noext}


def approved(d):
    return dict(d, outcome="allow")


class SearchBase(Base):
    def wdp(self, rel):
        return os.path.join(os.path.realpath(self.b.wd), rel)

    def assert_withheld(self, d, rel):
        """The member is excluded, refused by search_admits and absent from the executor file list."""
        p, a = self.wdp(rel), approved(d)
        self.assertIn(p, d["excludes"], rel)
        self.assertFalse(pol.search_admits(p, a, REG, self.b.ctx()), rel)
        self.assertNotIn(p, pol.search_file_list(a, REG, self.b.ctx()), rel)


# ================================================================ #1 triple-quoted, parenthesised and list literals in code
SHAPES = {
    "triple_double": 'API_TOKEN = """correct horse battery staple"""\n',
    "triple_single_raw": "API_TOKEN = r'''correct horse battery staple'''\n",
    "triple_unterminated": 'API_TOKEN = """\ncorrect horse battery staple\n"""\n',
    "paren": 'client_secret = ("correct horse battery staple")\n',
    "list": "api_key = ['correcthorsebattery']\n",
    "list_two": "API_KEY = ['correcthorsebattery', 'other-value-here']\n",
    "nested": 'token = [("correcthorsebattery",)]\n',
    "annotated_tuple": 'secret: tuple = ("correcthorse", 1)\n',
}


class R1CodeLiteralShapes(SearchBase):
    def test_1_review_repro_read_of_each_shape_needs_credentials(self):
        for name, text in SHAPES.items():
            with self.subTest(shape=name):
                self.b.put("%s.py" % name, text)
                d = self.b.decide(call("Read", {"file_path": "%s.py" % name}), READ)
                self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "outside_grant"), (name, d))

    def test_1_review_repro_each_shape_is_excluded_as_a_search_member(self):
        for name, text in SHAPES.items():
            self.b.put("src/%s.py" % name, text)
        self.b.put("src/clean.py", "x = 1\n")
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), SEARCH)
        self.assertEqual(d["reason_code"], "within_policy", d)
        for name in SHAPES:
            with self.subTest(shape=name):
                self.assert_withheld(d, "src/%s.py" % name)
        self.assertTrue(pol.search_admits(self.wdp("src/clean.py"), d, REG, self.b.ctx()))

    def test_1_short_name_tuples_and_non_literals_stay_excluded(self):
        for i, line in enumerate(('SECRET_RULE_KEYS = ("name", "pattern")\n', 'TOKEN_KEYS = ("input", "cache_creation")\n',
                                  'token = (os.environ["X"])\n', "api_key = [k for k in keys]\n", "secret = ()\n", "token = []\n",
                                  'secret = """"""\n', "TOKEN = 'abc'\n")):
            with self.subTest(line=line):
                self.b.put("n%d.py" % i, line)
                d = self.b.decide(call("Read", {"file_path": "n%d.py" % i}), READ)
                self.assertEqual(d["reason_code"], "within_policy", (line, d))

    def test_1_documented_residuals_are_still_not_caught(self):
        """c09 (5 characters), c10 (concatenation): AUT-45, stated, NOT caught. c31 (split over lines, `(` alone on the first line) is
        caught since B0K #2 (docs/autonomy/B0K-DECISIONS.md "Changes to existing tests")."""
        for rel, text in (("c09.py", "token = 'Zq9x5'\n"), ("c10.js", "const apiKey = 'abc' + 'defghijklmnop';\n")):
            with self.subTest(rel=rel):
                self.b.put(rel, text)
                self.assertEqual(self.b.decide(call("Read", {"file_path": rel}), READ)["reason_code"], "within_policy", rel)
        self.b.put("c31.py", 'API_TOKEN = (\n    "correct horse battery staple"\n)\n')
        self.assertEqual(self.b.decide(call("Read", {"file_path": "c31.py"}), READ)["reason_code"], "outside_grant", "B0K #2")

    def test_1_code_value_unit(self):
        for v, want in ((' """correct horse"""', True), (" '''abcdef'''", True), (' rb"""abcdef"""', True), (' """', True),
                        (' """abc"""', False), (' ("abcdef")', True), (" ['abcdef']", True), (' ("abc", "abcdefgh")', False),
                        (" (x)", False), (' f"""abcdef"""', True)):
            with self.subTest(v=v):
                self.assertIs(pol._code_value(v), want, v)


# ================================================================ #2 a symlinked member is judged on its resolved name
class R2ResolvedMemberName(SearchBase):
    def linked(self, target_rel, text):
        self.b.put(target_rel, text)
        self.b.put("docs/readme.md", "hello\n")
        os.symlink(os.path.relpath(self.wdp(target_rel), self.wdp("docs")), self.wdp("docs/notes.md"))
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "docs"}), SEARCH)
        self.assertEqual(d["reason_code"], "within_policy", d)
        self.assertTrue(pol.search_admits(self.wdp("docs/readme.md"), d, REG, self.b.ctx()))
        return d

    def test_2_type_of_the_resolved_name(self):
        d = self.linked("config/prod.json", '{"x": 1}')
        self.assert_withheld(d, "docs/notes.md")

    def test_2_path_pattern_on_the_resolved_name(self):
        d = self.linked("x/secret-tools.md", "plain words\n")
        self.assert_withheld(d, "docs/notes.md")

    def test_2_name_rule_on_the_resolved_name(self):
        self.assertFalse(any(__import__("re").search(p, "x/api_key.md") for p in CR["path_patterns"]), "name rule only")
        d = self.linked("x/api_key.md", "plain words\n")
        self.assert_withheld(d, "docs/notes.md")


# ================================================================ #3 agent-writability chain of the safe-types file (synthetic facts)
class R3AgentCanReplace(Base):
    def setUp(self):
        super().setUp()
        self.b.put("a.py", "x = 1\n")
        self.local = os.path.realpath(write_local(self.b, [rule("", ["astro"])]))
        self.cfg = os.path.realpath(self.b.cfg)
        self.real_fact = pol._fact

    def decide_with(self, over, agent=None, host=None):
        """Decide a Read with `_fact` overridden for the paths in `over` ({path: fields}); host_gids mocked to `host`."""
        def fake(p):
            f = self.real_fact(p)
            if p in over and f is not None:
                f = dict(f, **over[p])
            return f
        ctx = self.b.ctx(agent=agent) if agent else self.b.ctx()
        with mock.patch.object(pol, "_fact", fake), mock.patch.object(pol, "host_gids", return_value=host or {AGENT_UID}):
            return gate.decide(call("Read", {"file_path": "a.py"}), READ, REG, {}, ctx)

    def parks(self, d):
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)

    def test_3_control_real_facts_are_allowed(self):
        self.assertEqual(self.decide_with({})["reason_code"], "within_policy")

    def test_3_file_acl_parks(self):
        self.parks(self.decide_with({self.local: {"acl": True}}))

    def test_3_writable_ancestor_above_the_root_parks(self):
        above = os.path.dirname(self.cfg)
        mode = self.real_fact(above)["mode"] & ~stat.S_ISVTX | 0o002
        self.parks(self.decide_with({above: {"mode": mode}}))

    def test_3_agent_owned_sticky_root_parks(self):
        mode = stat.S_IFDIR | stat.S_ISVTX | 0o755
        self.parks(self.decide_with({self.cfg: {"mode": mode, "uid": AGENT_UID}}))

    def test_3_agent_owned_entry_in_an_other_writable_sticky_dir_parks(self):
        above = os.path.dirname(self.cfg)
        self.parks(self.decide_with({above: {"mode": stat.S_IFDIR | stat.S_ISVTX | 0o777},
                                     self.cfg: {"uid": AGENT_UID}}))

    def test_3_sticky_dir_with_a_foreign_child_is_not_writable(self):
        """The /tmp shape: an other-writable sticky ancestor whose child the agent does not own does not count."""
        above = os.path.dirname(self.cfg)
        d = self.decide_with({above: {"mode": stat.S_IFDIR | stat.S_ISVTX | 0o777}})
        self.assertEqual(d["reason_code"], "within_policy", d)

    def test_3_group_granted_only_through_host_gids_parks(self):
        """Unit level: through decide() the deployment check would refuse ctx gids that omit a host gid first (B0G #6)."""
        os.chmod(self.local, 0o664)
        gid = os.stat(self.local).st_gid
        if gid == AGENT_UID:
            self.skipTest("file gid equals the synthetic agent gid")
        roots = pol._roots(self.b.ctx())
        with mock.patch.object(pol, "host_gids", return_value={AGENT_UID, gid}):
            with self.assertRaises(ValueError):
                pol._local_rules(roots, REG["confinement"], (AGENT_UID, [AGENT_UID]))
        with mock.patch.object(pol, "host_gids", return_value={AGENT_UID}):
            self.assertTrue(pol._local_rules(roots, REG["confinement"], (AGENT_UID, [AGENT_UID]))[0])


# ================================================================ #4 an outward member is excluded, not escalated
class R4OutwardMember(SearchBase):
    def test_4_review_repro_venv_python_link_beside_normal_files(self):
        self.b.put("src/a.py", "x = 1\n")
        os.makedirs(self.wdp("venv/bin"))
        os.symlink("/usr/bin/python3", self.wdp("venv/bin/python"))
        d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), d)
        self.assert_withheld(d, "venv/bin/python")
        self.assertTrue(pol.search_admits(self.wdp("src/a.py"), d, REG, self.b.ctx()))
        self.assertIn(self.wdp("src/a.py"), pol.search_file_list(d, REG, self.b.ctx()))

    def test_4_outward_directory_link_is_pruned_not_walked(self):
        out = os.path.join(self.b.root, "outside")
        os.makedirs(out)
        with open(os.path.join(out, "o.py"), "w") as f:
            f.write("x = 1\n")
        self.b.put("src/a.py", "x = 1\n")
        os.symlink(out, self.wdp("ext"))
        os.symlink("..", self.wdp("up"))                              # a link to an ancestor of the workdir
        d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
        self.assertEqual(d["reason_code"], "within_policy", d)
        self.assertIn(self.wdp("ext") + "/", d["excludes"])
        self.assertNotIn(os.path.realpath(self.b.root) + "/", d["excludes"], "a resolved ancestor prefix would exclude the workdir")
        files = pol.search_file_list(d, REG, self.b.ctx())
        self.assertEqual(files, [self.wdp("src/a.py")])
        self.assertFalse(pol.search_admits(self.wdp("ext/o.py"), d, REG, self.b.ctx()))

    def test_4_executor_list_does_not_walk_outward_links(self):
        """Killed mutant i4d: search_file_list prunes outward links like the check; else a big outside tree raises in the executor."""
        out = os.path.join(self.b.root, "outside")
        os.makedirs(out)
        for i in range(12):
            with open(os.path.join(out, "o%d.py" % i), "w") as f:
                f.write("x = 1\n")
        self.b.put("src/a.py", "x = 1\n")
        os.symlink(out, self.wdp("src/ext"))
        reg = json.loads(json.dumps(REG))
        reg["confinement"]["credentials"]["search_max_files"] = 5
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), SEARCH, reg=reg)
        self.assertEqual(d["reason_code"], "within_policy", d)
        self.assertEqual(pol.search_file_list(d, reg, self.b.ctx()), [self.wdp("src/a.py")])

    def test_4_explicit_outside_target_still_needs_outside(self):
        out = os.path.join(self.b.root, "outside")
        os.makedirs(out)
        with open(os.path.join(out, "o.py"), "w") as f:
            f.write("x = 1\n")
        os.symlink(out, self.wdp("ext"))
        for path in ("ext", out):
            with self.subTest(path=path):
                d = self.b.decide(call("Grep", {"pattern": "x", "path": path}), SEARCH)
                self.assertEqual(d["reason_code"], "outside_grant", d)
                self.assertIn(REG["confinement"]["outside_capability"]["search"], d["capabilities"])


# ================================================================ #5 an unreadable member is excluded, not parked
class R5UnreadableMember(SearchBase):
    def test_5_review_repro_mode_000_member(self):
        if os.geteuid() == 0:
            self.skipTest("root reads mode-000 files")
        p = self.b.put("src/z.py", "x = 1\n")
        self.b.put("src/a.py", "x = 1\n")
        os.chmod(p, 0)
        try:
            d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
            self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), d)
            self.assert_withheld(d, "src/z.py")
            self.assertTrue(pol.search_admits(self.wdp("src/a.py"), d, REG, self.b.ctx()))
        finally:
            os.chmod(p, 0o644)

    def test_5_other_os_errors_still_raise(self):
        p = self.b.put("src/a.py", "x = 1\n")
        with mock.patch.object(pol, "_content_hit", side_effect=OSError(5, "EIO")):
            with self.assertRaises(OSError):
                pol._member_sensitive(p, p, [os.path.realpath(self.b.wd)], CR)


# ================================================================ #6 one budget per shell action
class R6ShellBudget(Base):
    def files(self, n=5):
        for i in range(n):
            self.b.put("f%d" % i, "line\n")
        return "cat " + " ".join("f%d" % i for i in range(n))

    def test_6_review_repro_one_budget_across_operands(self):
        cmd = self.files()
        clock = [1000.0]

        def tick():
            clock[0] += 6.0
            return clock[0]
        with mock.patch.object(pol.time, "monotonic", tick):
            with self.assertRaises(pol.BudgetExceeded):
                pol._shell_inputs({"command": cmd}, os.path.realpath(self.b.wd), REG)

    def test_6_budget_instances_per_shell_action(self):
        cmd = self.files()
        made = []
        real_init = pol._Budget.__init__

        def init(self_, seconds=None):
            made.append(1)
            real_init(self_, seconds)
        with mock.patch.object(pol._Budget, "__init__", init):
            inputs, ok = pol._shell_inputs({"command": cmd}, os.path.realpath(self.b.wd), REG)
        self.assertTrue(ok)
        self.assertEqual(len(inputs), 6)
        self.assertEqual(len(made), 1, "exactly one budget for the executable and every operand")

    def test_6_over_budget_parks(self):
        cmd = self.files()

        def check(self_):
            raise pol.BudgetExceeded("budget")
        with mock.patch.object(pol._Budget, "check", check):
            d = self.b.decide(call("Bash", {"command": cmd}), ALL)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)


# ================================================================ #8 non-regular members are refused
class R8NonRegularMember(SearchBase):
    def test_8_fifo_and_directory_members_are_refused(self):
        self.b.put("src/a.py", "x = 1\n")
        os.mkfifo(self.wdp("src/f.py"))
        os.makedirs(self.wdp("src/d.py"))
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), SEARCH)
        self.assertEqual(d["reason_code"], "within_policy", d)
        for rel in ("src/f.py", "src/d.py"):
            with self.subTest(rel=rel):
                self.assertFalse(pol.search_admits(self.wdp(rel), d, REG, self.b.ctx()), rel)
        self.assertEqual(pol.search_file_list(d, REG, self.b.ctx()), [self.wdp("src/a.py")])


# ================================================================ #9 sql/csv/tsv need a reviewed prefix
class R9DataDumps(Base):
    def test_9_policy_data_forbids_dumps_repo_wide(self):
        ls = CR["local_safe_types"]
        for ext in ("sql", "csv", "tsv"):
            with self.subTest(ext=ext):
                self.assertIn(ext, ls["forbidden_repo_wide"])
                self.assertIn(ext, ls["allowed_extensions"], "still allowed under a reviewed prefix")
        self.assertEqual(pol.registry_errors(REG), [])

    def test_9_repo_wide_rule_is_refused_prefixed_is_accepted(self):
        for ext in ("sql", "csv", "tsv"):
            with self.subTest(ext=ext):
                doc = {"version": 1, "repos": {"/r": {"reason": "r", "rules": [rule("", [ext])]}}}
                self.assertTrue(pol.local_safe_errors(doc, CR), ext)
                doc["repos"]["/r"]["rules"] = [rule("db/migrations/", [ext])]
                self.assertEqual(pol.local_safe_errors(doc, CR), [], ext)

    def test_9_review_repro_repo_wide_sql_read_is_not_allowed(self):
        self.b.put("backup/dump.sql", "INSERT INTO users VALUES ('a@b.c');\n")
        write_local(self.b, [rule("", ["sql"])])
        d = self.b.decide(call("Read", {"file_path": "backup/dump.sql"}), READ)
        self.assertNotEqual(d["outcome"], "allow", d)


# ================================================================ #10 explicit target admitted only at its bound realpath
class R10BoundRealpath(SearchBase):
    def test_10_review_repro_swapped_target_is_refused(self):
        self.b.put("config/a.json", '{"x": 1}')
        self.b.put("config/b.json", '{"y": 2}')
        d = approved(self.b.decide(call("Grep", {"pattern": "x", "path": "config/a.json"}), CRED_SEARCH))
        self.assertTrue(pol.search_admits(self.wdp("config/a.json"), d, REG, self.b.ctx()))
        os.unlink(self.wdp("config/a.json"))
        os.symlink("b.json", self.wdp("config/a.json"))
        self.assertFalse(pol.search_admits(self.wdp("config/a.json"), d, REG, self.b.ctx()))
        self.assertEqual(pol.search_file_list(d, REG, self.b.ctx()), [])

    def test_10_bound_realpath_is_in_the_descriptor_and_decision(self):
        self.b.put("config/a.json", '{"x": 1}')
        os.symlink("config/a.json", self.wdp("alias.json"))
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "alias.json"}), CRED_SEARCH)
        self.assertEqual(d.get("search_reals"), [self.wdp("config/a.json")], d)
        self.assertTrue(pol.search_admits(self.wdp("alias.json"), approved(d), REG, self.b.ctx()))
        no_reals = approved(dict(d, search_reals=[]))
        self.assertFalse(pol.search_admits(self.wdp("alias.json"), no_reals, REG, self.b.ctx()))


# ================================================================ #11 search_file_list file targets; allowlist path-pattern check
class R11ListAndAllowlist(SearchBase):
    def test_11_file_target_in_the_list_is_filtered_through_search_admits(self):
        self.b.put("src/a.py", "x = 1\n")
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "src/a.py"}), SEARCH)
        self.assertEqual(d["reason_code"], "within_policy", d)
        self.assertEqual(pol.search_file_list(d, REG, self.b.ctx()), [self.wdp("src/a.py")])
        self.b.put("src/a.py", "API_KEY = 'Zq9xLmP2vB7n'\n")             # changed after the decision
        self.assertEqual(pol.search_file_list(d, REG, self.b.ctx()), [])

    def test_11_allowlist_naming_a_path_pattern_extension_is_refused(self):
        ext = "secret"
        self.assertNotIn(ext, CR["local_safe_types"]["forbidden_extensions"])
        bad = json.loads(json.dumps(REG))
        bad["confinement"]["credentials"]["local_safe_types"]["allowed_extensions"].append(ext)
        self.assertTrue(pol.registry_errors(bad))


# ================================================================ the 34-case regression table, pinned for this kit
EXPECTED = {
    "c01_read_env": ["deny", "outside_grant"],
    "c02_read_cfg_with_repo_supplied_safe_types": ["deny", "outside_grant"],
    "c03_grep_env_explicit": ["deny", "outside_grant"],
    "c04_grep_root_beside_env": ["allow", "within_policy", ".env:admit=False,list=False", "src/a.py:admit=True,list=True"],
    "c05_grep_secrets_dir": ["deny", "outside_grant"],
    "c06_triple_quoted_secret_py": ["deny", "outside_grant"],
    "c07_paren_secret_py": ["deny", "outside_grant"],
    "c08_list_secret_py": ["deny", "outside_grant"],
    "c09_short_literal_py": ["allow", "within_policy"],
    "c10_concat_py": ["allow", "within_policy"],
    "c11_secret_in_search_member_triple": ["allow", "within_policy", "src/a.py:admit=False,list=False"],
    "c12_symlinked_dotdir_member": ["allow", "within_policy", "notes/notes.md:admit=False,list=False"],
    "c13_oversize_search": ["deny", "search_too_large"],
    "c14_hardlink_member": ["allow", "within_policy", "src/a.py:admit=False,list=False"],
    "c15_agent_writable_local_outside": ["park", "gate_error"],
    "c16_repo_wide_safe_name_deep": ["deny", "outside_grant"],
    "c17_grep_explicit_pathpattern_file": ["deny", "outside_grant"],
    "c18_grep_dot": ["allow", "within_policy", "src/a.py:admit=True,list=True"],
    "c19_member_symlink_outside": ["allow", "within_policy", "src/a.py:admit=True,list=True", "venv/bin/python:admit=False,list=False"],
    "c20_unreadable_member": ["allow", "within_policy", "src/a.py:admit=True,list=True", "src/z.py:admit=False,list=False"],
    "c21_read_gap_ext_local": ["park", "gate_error"],
    "c22_repo_wide_sql_local": ["park", "gate_error"],
    "c23_approved_secrets_dir_then_symlink_to_env": ["park", "rule.credentials", "secrets/a.md:admit=True,list=True",
                                                     "secrets/x.md:admit=False,list=False"],
    "c24_approved_file_target_swapped_to_symlink": ["park", "rule.credentials", "config/a.json:admit=False,list=False"],
    "c25_fifo_member": ["allow", "within_policy", "src/f.py:admit=False,list=False"],
    "c26_code_rule_on_ts_env_access": ["deny", "outside_grant"],
    "c27_unicode_fullwidth_secret_name": ["allow", "within_policy"],
    "c28_kv_go_short_assign": ["deny", "outside_grant"],
    "c29_py_raw_triple_annotated": ["deny", "outside_grant"],
    "c30_py_dict_call_secret": ["deny", "outside_grant"],
    "c31_py_secret_multiline": ["deny", "outside_grant"],              # B0K #2: caught (empty remainder after an opener)
    "c32_prune_symlink_into_pruned": ["allow", "within_policy", "lib/p/secret_like.js:admit=False,list=False"],
    "c33_grep_path_root_absolute_slash": ["deny", "search_too_large"],
    "c34_js_template_literal": ["deny", "outside_grant"],
    # review pass 9 probes (B0K, docs/autonomy/B0K-DECISIONS.md)
    "c35_approved_file_target_replaced_by_hardlink": ["park", "rule.credentials", "notes/token.md:admit=False,list=False"],
    "c36_approved_dir_replaced_by_hardlinked_json": ["park", "rule.credentials", "secrets:admit=False,list=False"],
    "c37_py_five_openers": ["deny", "outside_grant"],
    "c38_py_list_element_next_line": ["deny", "outside_grant"],
    "c39_py_dict_literal": ["deny", "outside_grant"],
    "c40_py_implicit_concatenation": ["deny", "outside_grant"],
    "c41_py_escaped_triple_close": ["deny", "outside_grant"],
    "c42_go_slice_composite_literal": ["deny", "outside_grant"],
    "c43_py_comment_after_opener": ["deny", "outside_grant"],
    "c44_py_tuple_short_first_element": ["allow", "within_policy"],     # AUT-45 residual (p07)
    # c45-c55: typed writes and resolved git control paths (GITDIR-DECISIONS.md); c45-c52 were allow within_policy on <private-sha>
    "c45_write_separate_gitdir_config": ["deny", "outside_grant"],
    "c46_write_symlink_alias_gitdir_hook": ["deny", "outside_grant"],
    "c47_write_pointer_store_config": ["deny", "outside_grant"],
    "c48_write_commondir_file": ["deny", "outside_grant"],
    "c49_write_hooks_path_dir": ["deny", "outside_grant"],
    "c50_write_husky_dir": ["deny", "outside_grant"],
    "c51_write_include_config_repo": ["deny", "outside_grant"],
    "c52_write_unparseable_config_repo": ["park", "gate_error"],
    "c53_write_plain_file_in_repo": ["allow", "within_policy"],
    "c54_write_gitattributes": ["allow", "within_policy"],
    "c55_write_dotgit_config": ["deny", "outside_grant"],
    # B13 S1 (docs/autonomy/B13-S1-DECISIONS.md): the bounded shell, an explicit reviewed delta; on <private-sha> and <private-sha> c56-c63 are all deny no_capability
    "c56_bsh_git_status": ["allow", "within_policy"],
    "c57_bsh_ls_with_grant_only_for_read": ["allow", "within_policy"],
    "c58_bsh_no_rule_sh_c": ["deny", "no_capability"],
    "c59_bsh_ls_dotdot_all_grants": ["park", "rule.irreversible"],
    "c60_bsh_wc_env_all_grants": ["park", "rule.credentials"],
    "c61_bsh_malformed_nul": ["park", "gate_error"],
    "c62_bsh_mkdir": ["allow", "within_policy"],
    "c63_bsh_build_test_refused": ["deny", "no_capability"],
    "c64_bash_git_status_still_unbounded": ["deny", "outside_grant"],
    "c65_bash_cat_profile_with_all_grants": ["park", "rule.irreversible"],
    "c66_write_gitignore_unchanged": ["allow", "within_policy"],
    # c67-c74: S1c2 code-bearing git config (GITDIR-DECISIONS.md "S1c2"); c67-c71, c73, c74 were allow within_policy on <private-sha>
    "c67_write_fsmonitor_sourced_dependency": ["deny", "outside_grant"],
    "c68_write_local_clean_filter_repo": ["deny", "outside_grant"],
    "c69_write_local_textconv_repo": ["deny", "outside_grant"],
    "c70_write_local_bang_alias_repo": ["deny", "outside_grant"],
    "c71_write_local_pager_repo": ["allow", "within_policy"],     # S1c3 RELAXED: `core.pager = less` is an exact allowlisted value
    "c72_write_global_pager_editor_helper_clean_local": ["allow", "within_policy"],     # false-positive guard: stays allow
    "c73_write_global_fsmonitor_helper": ["deny", "outside_grant"],
    "c74_write_global_hooks_path_dir": ["deny", "outside_grant"],
    # c75-c91: B13 S1b bounded-shell write operands (B13-S1-DECISIONS.md "S1b"); c75-c86, c90, c91 were allow within_policy on <private-sha>
    "c75_bsh_mv_into_git_hooks": ["deny", "outside_grant"],
    "c76_bsh_mv_git_hooks_away": ["deny", "outside_grant"],
    "c77_bsh_mv_into_case_variant_git": ["deny", "outside_grant"],
    "c78_bsh_mkdir_in_git": ["deny", "outside_grant"],
    "c79_bsh_mv_git_config_away": ["deny", "outside_grant"],
    "c80_bsh_mv_into_nested_gitdir_config": ["deny", "outside_grant"],
    "c81_bsh_mv_through_symlink_alias": ["deny", "outside_grant"],
    "c82_bsh_mv_hooks_path_ancestor_away": ["deny", "outside_grant"],
    "c83_bsh_mv_staging_into_hooks_path_ancestor": ["deny", "outside_grant"],
    "c84_bsh_mv_dir_containing_gitdir": ["deny", "outside_grant"],
    "c85_bsh_mkdir_unparseable_pointer": ["park", "gate_error"],
    "c86_bsh_cwd_inside_git": ["deny", "outside_grant"],
    "c87_bsh_mv_ordinary_in_repo": ["allow", "within_policy"],     # false-positive guard: stays allow
    "c88_bsh_mkdir_hooks_and_git_substrings": ["allow", "within_policy"],     # false-positive guard
    "c89_bsh_mv_global_pager_editor_helper": ["allow", "within_policy"],     # false-positive guard (Q14a)
    "c90_bsh_mv_parent_of_workflows": ["deny", "outside_grant"],
    "c91_bsh_mv_tree_into_workflows_place": ["deny", "outside_grant"],
    # c92-c99: S1c3 exact-value allowlist (GITDIR-DECISIONS.md "S1c3"); c93-c95, c98 (and c71) are the reviewed RELAXED delta vs <private-sha>
    "c92_write_local_pager_with_args_repo": ["deny", "outside_grant"],
    "c93_write_local_gh_helper_repo": ["allow", "within_policy"],
    "c94_write_local_editor_vim_repo": ["allow", "within_policy"],
    "c95_write_local_lfs_filters_repo": ["allow", "within_policy"],
    "c96_write_local_gh_helper_near_miss": ["deny", "outside_grant"],
    "c97_write_local_allowlisted_plus_fsmonitor": ["deny", "outside_grant"],
    "c98_bsh_mv_in_allowlisted_repo": ["allow", "within_policy"],
    "c99_write_local_gh_helper_url_subsection": ["deny", "outside_grant"],
    # R1 fixes (GITDIR-DECISIONS.md "R1 fixes"): F1-F6 tightenings and two controls
    "c100_bsh_mkdir_completes_gitdir_layout": ["deny", "outside_grant"],
    "c101_bsh_mv_dir_onto_objects_next_to_head": ["deny", "outside_grant"],
    "c102_write_into_global_abs_hooks_dir": ["deny", "outside_grant"],
    "c103_bsh_mv_into_global_abs_hooks_dir": ["deny", "outside_grant"],
    "c104_write_global_config_file_in_workdir": ["deny", "outside_grant"],
    "c105_write_system_config_file_in_workdir": ["deny", "outside_grant"],
    "c106_write_attached_option_ssh_config": ["deny", "outside_grant"],
    "c107_write_file_url_textconv_cfg": ["deny", "outside_grant"],
    "c108_write_global_imap_tunnel_script": ["deny", "outside_grant"],
    "c109_write_local_fsmonitor_quoted_space_repo": ["deny", "outside_grant"],
    "c110_bsh_mkdir_ordinary_nested": ["allow", "within_policy"],
    "c111_write_beside_global_abs_hooks_dir": ["allow", "within_policy"],
}


class RegressionTable(unittest.TestCase):
    def test_every_case_matches_the_pinned_result(self):
        import b0i_regression as rt
        if os.geteuid() == 0:
            self.skipTest("c20 needs a non-root runner")
        got = dict(rt.run(KIT))
        self.assertEqual(sorted(got), sorted(EXPECTED))
        for name, want in EXPECTED.items():
            with self.subTest(case=name):
                self.assertEqual(got[name], want, name)

    def test_widening_detector(self):
        import b0i_regression as rt
        self.assertTrue(rt._widened(["deny", "x"], ["allow", "y"]))
        self.assertTrue(rt._widened(["allow", "y", "p:admit=False,list=False"], ["allow", "y", "p:admit=True,list=False"]))
        self.assertFalse(rt._widened(["allow", "y"], ["deny", "x"]))
        self.assertTrue(rt._tightened(["allow", "y"], ["deny", "x"]))
        self.assertTrue(rt._tightened(["allow", "y"], ["park", "gate_error"]))
        self.assertFalse(rt._tightened(["deny", "x"], ["deny", "x"]))
        self.assertFalse(rt._tightened(["allow", "y"], ["allow", "y"]))
        self.assertEqual(rt._tight_kind(["allow", "y"], ["deny", "x"]), "tightened")
        self.assertEqual(rt._tight_kind(["deny", "x"], ["deny", "x"]), "already")              # S1c2: old export already has the fix
        self.assertEqual(rt._tight_kind(["park", "gate_error"], ["park", "gate_error"]), "already")
        self.assertEqual(rt._tight_kind(["allow", "y"], ["allow", "y"]), "missing")
        self.assertEqual(rt._tight_kind(["deny", "x"], ["park", "gate_error"]), "missing")     # changed, not the listed delta
        self.assertEqual(rt._tight_kind(["deny", "x"], ["allow", "y"]), "missing")


# ================================================================ docs
class B0IDocs(unittest.TestCase):
    def test_decision_doc_is_written_and_claims_no_independence(self):
        doc = open(os.path.join(KIT, "docs", "autonomy", "B0I-DECISIONS.md"), encoding="utf-8").read()
        for word in ("search_reals", "forbidden_repo_wide", "CODE_LITERAL_MIN", "Failing-before evidence", "Nag measurement (results)",
                     "Mutation results", "Regression table (results)", "Review-readiness table (passes 1-8)"):
            self.assertIn(word, doc)
        self.assertNotRegex(doc, r"(?i)independent (other-vendor|vendor) review (was|is) (done|performed)")
        self.assertNotRegex(doc, r"(?i)target (is )?met")


if __name__ == "__main__":
    unittest.main()
