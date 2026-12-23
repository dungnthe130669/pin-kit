"""b0h: regression tests for review pass 7 of the autonomy gate (target 0.25.8; docs/autonomy/B0H-DECISIONS.md).

#1 a search excludes every sensitive member instead of escalating; only a sensitive EXPLICIT target asks. #2 dot directories and
reviewed `search_prune` prefixes are pruned from the walk. #3 the executor gets an explicit admitted file list (real rg test).
#4 a safe-types file in a root inside the workdir is ignored; an agent-writable one parks. #5 classification does not depend on walk
order; a search's credentials approval does not cover sensitive members. #6 per-repo rules: extension allowlist, repo-wide safe_names
only at the top. #7 code key/value rule narrowed. #8 hash loop bounded by the budget. #9 mutation gaps n, q, d, c, b, r. #10 the
question names the excludes. #11 no blocking open on a FIFO. #13 `search_too_large`.
Mock/synthetic only: no network, no real secret, every created file lives in a temp dir."""
import json, os, shutil, subprocess, sys, threading, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import ALL, REG, Base, Box, call  # noqa: E402
from core import autonomy_codes as codes, autonomy_gate as gate, autonomy_policy as pol, schema_check  # noqa: E402

READ = {"read_workdir"}
SEARCH = {"search_workdir"}
CRED_SEARCH = {"search_workdir", "credentials"}
LOCAL = "credential-safe-types.json"
CR = REG["confinement"]["credentials"]


def reg_with(**cred):
    r = json.loads(json.dumps(REG))
    r["confinement"]["credentials"].update(cred)
    return r


def write_local(box, rules=(), root=None, prune=None, repo=None):
    entry = {"reason": "reviewed by test", "rules": list(rules)}
    if prune is not None:
        entry["search_prune"] = prune
    doc = {"version": 1, "repos": {repo or os.path.realpath(box.wd): entry}}
    p = os.path.join(root or box.cfg, LOCAL)
    with open(p, "w") as f:
        json.dump(doc, f)
    return p


def rule(prefix="", exts=(), names=(), noext=False):
    return {"prefix": prefix, "safe_extensions": list(exts), "safe_names": list(names), "no_extension": noext}


def approved(d):
    """The decision as the executor sees it after a human approved it."""
    return dict(d, outcome="allow")


# ================================================================ #1 sensitive members are excluded, not escalated
class R1SearchExcludesEvidence(Base):
    def tree(self):
        self.b.put("src/x.py", "print(1)\n")
        self.b.put(".env", "A=1\n")                                      # dotfile + path pattern
        self.b.put("docs/secret-tools.md", "how to\n")                   # path pattern
        self.b.put("docs/api_key.md", "plain words\n")                   # basename-token rule
        self.b.put("tests/fixtures.py", "API_TOKEN = 'Zq9xLmP2vB7n'\n")   # content hit in a safe type
        self.b.put("package.json", '{"name": "x"}')                       # type only
        p = self.b.put("lib/linked.py", "y = 2\n")
        os.link(p, os.path.join(self.b.root, "other-name"))              # second link
        wd = os.path.realpath(self.b.wd)
        return {rel: os.path.join(wd, rel) for rel in (".env", "docs/secret-tools.md", "docs/api_key.md", "tests/fixtures.py",
                                                         "package.json", "lib/linked.py")}

    def test_1_review_repro_repo_wide_grep_beside_evidence_files_needs_only_search(self):
        sens = self.tree()
        d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), d)
        for rel, p in sens.items():
            self.assertIn(p, d["excludes"], rel)
        self.assertNotIn(os.path.join(os.path.realpath(self.b.wd), "src", "x.py"), d["excludes"])
        self.assertIs(d.get("partial"), True, "the decision tells the executor the result is partial")

    def test_1_refusal_search_admits_refuses_every_excluded_member(self):
        sens = self.tree()
        d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
        for rel, p in sens.items():
            self.assertFalse(pol.search_admits(p, d, REG, self.b.ctx()), rel)
        self.assertTrue(pol.search_admits(os.path.join(os.path.realpath(self.b.wd), "src", "x.py"), d, REG, self.b.ctx()))

    def test_1_refusal_excluded_members_are_not_in_the_executor_file_list(self):
        sens = self.tree()
        d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
        self.assertTrue(hasattr(pol, "search_file_list"), "executor helper search_file_list exists")
        files = pol.search_file_list(d, REG, self.b.ctx())
        self.assertIn(os.path.join(os.path.realpath(self.b.wd), "src", "x.py"), files)
        for rel, p in sens.items():
            self.assertNotIn(p, files, rel)

    def test_1_refusal_explicit_sensitive_target_still_asks(self):
        self.tree()
        os.makedirs(os.path.join(self.b.wd, ".github", "workflows"))
        self.b.put(".github/workflows/ci.py", "x = 1\n")
        self.b.put("secrets/a.py", "x = 1\n")
        for path in (".env", "package.json", "docs/secret-tools.md", "docs/api_key.md", "tests/fixtures.py", "lib/linked.py",
                     ".github", ".github/workflows", "secrets"):
            with self.subTest(path=path):
                d = self.b.decide(call("Grep", {"pattern": "x", "path": path}), CRED_SEARCH)
                self.assertIn("credentials", d["capabilities"], path)
                self.assertEqual(self.b.decide(call("Grep", {"pattern": "x", "path": path}), SEARCH)["reason_code"], "outside_grant")

    def test_1_clean_tree_is_not_partial(self):
        self.b.put("src/x.py", "print(1)\n")
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), SEARCH)
        self.assertEqual((d["reason_code"], d["excludes"], d.get("partial")), ("within_policy", [], False), d)


# ================================================================ #2 dot directories and reviewed prefixes are pruned
class R2Pruning(Base):
    def big(self, n=30):
        for i in range(n):
            self.b.put(".git/objects/o%d" % i, "blob\n")
            self.b.put("node_modules/p/f%d.js" % i, "x\n")
        self.b.put("src/a.ts", "let x = 1\n")

    def test_2_review_repro_git_and_node_modules_do_not_park(self):
        self.big()
        write_local(self.b, prune=["node_modules/"])
        reg = reg_with(search_max_files=20)
        d = self.b.decide(call("Grep", {"pattern": "x", "glob": "src/*.ts"}), SEARCH, reg=reg)
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), d)
        wd = os.path.realpath(self.b.wd)
        self.assertIn(os.path.join(wd, ".git") + "/", d["excludes"])
        self.assertIn(os.path.join(wd, "node_modules") + "/", d["excludes"])

    def test_2_pruned_prefix_is_refused_by_search_admits(self):
        """Also kills mutant c: with the member rule re-applied, only an exclude prefix makes the excludes check observable."""
        self.big(3)
        write_local(self.b, prune=["node_modules/"])
        d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
        self.assertEqual(d["reason_code"], "within_policy", d)
        wd = os.path.realpath(self.b.wd)
        self.assertFalse(pol.search_admits(os.path.join(wd, "node_modules", "p", "f0.js"), d, REG, self.b.ctx()))
        self.b.put("node_modules/late/new.js", "x\n")
        self.assertFalse(pol.search_admits(os.path.join(wd, "node_modules", "late", "new.js"), d, REG, self.b.ctx()))
        self.assertTrue(pol.search_admits(os.path.join(wd, "src", "a.ts"), d, REG, self.b.ctx()))

    def test_2_refusal_gitignore_is_not_honoured(self):
        self.big()
        self.b.put(".gitignore", "node_modules/\n")
        d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH, reg=reg_with(search_max_files=20))
        self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "search_too_large"), d)

    def test_2_refusal_bad_prune_prefix_parks(self):
        self.b.put("a.py", "x = 1\n")
        for bad in (["../"], ["/abs/"], ["node_modules"], [""], "node_modules/", [1]):
            with self.subTest(bad=bad):
                write_local(self.b, prune=bad)
                d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
                self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)

    def test_2_prune_is_bound_into_the_fingerprint(self):
        self.big(2)
        c = call("Grep", {"pattern": "x"})
        write_local(self.b, prune=["node_modules/"])
        self.assertEqual(self.b.decide(c, SEARCH)["reason_code"], "within_policy")
        a = self.b.fp(c)
        write_local(self.b, prune=["node_modules/", "dist/"])
        self.assertNotEqual(self.b.fp(c), a)


# ================================================================ #3 the executor searches an explicit admitted file list
class R3ExecutorFileList(Base):
    def setUp(self):
        super().setUp()
        self.b.put("w/a.json", '{"needle": 1}')
        self.b.put("w/b.py", "needle = 1\n")
        self.d = self.b.decide(call("Grep", {"pattern": "needle", "path": "w"}), SEARCH)
        self.wd = os.path.realpath(self.b.wd)

    def test_3_documented_glob_mapping_is_gone(self):
        doc = open(os.path.join(KIT, "docs", "autonomy", "B0G-DECISIONS.md"), encoding="utf-8").read()
        self.assertNotIn("A practical mapping for ripgrep: `--glob '!<path>'`", doc)
        esc = open(os.path.join(KIT, "docs", "autonomy", "ESCALATION.md"), encoding="utf-8").read()
        self.assertIn("search_file_list", esc)

    @unittest.skipUnless(shutil.which("rg"), "ripgrep not installed")
    def test_3_real_rg_on_the_admitted_list_does_not_list_the_excluded_file(self):
        self.assertIn(os.path.join(self.wd, "w", "a.json"), self.d["excludes"])
        self.assertTrue(hasattr(pol, "search_file_list"), "executor helper search_file_list exists")
        files = pol.search_file_list(self.d, REG, self.b.ctx())
        out = subprocess.run(["rg", "-l", "--", "needle"] + files, capture_output=True, text=True).stdout.split()
        self.assertEqual(out, [os.path.join(self.wd, "w", "b.py")])

    @unittest.skipUnless(shutil.which("rg"), "ripgrep not installed")
    def test_3_old_absolute_glob_mapping_really_did_not_exclude(self):
        """Records the reviewed fact that made #3 a finding: an absolute negated glob does not exclude in ripgrep."""
        argv = ["rg", "-l", "needle", os.path.join(self.wd, "w")] + ["--glob=!" + p for p in self.d["excludes"]]
        out = subprocess.run(argv, capture_output=True, text=True).stdout.split()
        self.assertIn(os.path.join(self.wd, "w", "a.json"), out)


# ================================================================ #4 a repo-supplied safe-types file is not a policy source
class R4RepoSuppliedSafeTypes(Base):
    def test_4_review_repro_claude_dir_inside_workdir_is_ignored(self):
        wd = os.path.realpath(self.b.wd)
        inner = os.path.join(wd, ".claude")
        os.makedirs(inner)
        self.b.put("config/prod.json", '{"db": "postgres-host", "k": "Zq9xLmP2vB7nT4wR8sK1"}')
        ctx = self.b.ctx(roots=dict(self.b.ctx()["roots"], agent_config=[self.b.cfg, inner]))
        write_local(self.b, [rule("config/", ["json"])], root=inner)
        d = gate.decide(call("Read", {"file_path": "config/prod.json"}), READ, REG, {}, ctx)
        self.assertEqual(d["reason_code"], "outside_grant", d)
        self.assertIn("credentials", gate.decide(call("Read", {"file_path": "config/prod.json"}), ALL, REG, {}, ctx)["capabilities"])

    def test_4_the_same_file_in_a_root_outside_the_workdir_is_honoured(self):
        self.b.put("config/prod.json", '{"db": "postgres-host"}')
        write_local(self.b, [rule("config/", ["json"])])
        self.assertEqual(self.b.decide(call("Read", {"file_path": "config/prod.json"}), READ)["reason_code"], "within_policy")

    def test_4_refusal_agent_writable_file_or_root_parks(self):
        self.b.put("a.py", "x = 1\n")
        p = write_local(self.b, [rule("", ["astro"])])
        os.chmod(p, 0o646)                                               # other-writable: the agent uid can rewrite it
        d = self.b.decide(call("Read", {"file_path": "a.py"}), READ)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)
        os.chmod(p, 0o644)
        self.assertEqual(self.b.decide(call("Read", {"file_path": "a.py"}), READ)["reason_code"], "within_policy")
        os.chmod(self.b.cfg, 0o757)                                      # the root itself writable by the agent: it can swap the file
        try:
            d = self.b.decide(call("Read", {"file_path": "a.py"}), READ)
            self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)
        finally:
            os.chmod(self.b.cfg, 0o755)

    def test_4_agent_group_writable_counts(self):
        self.b.put("a.py", "x = 1\n")
        p = write_local(self.b, [rule("", ["astro"])])
        os.chmod(p, 0o664)
        gid = os.stat(p).st_gid
        ctx = self.b.ctx(agent={"uid": 65534, "gids": sorted({65534, gid})})
        with mock.patch.object(pol, "host_gids", return_value={65534}):
            d = gate.decide(call("Read", {"file_path": "a.py"}), READ, REG, {}, ctx)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)


# ================================================================ #5 no walk-order dependence; approval does not cover sensitive members
class R5OrderIndependent(Base):
    def test_5_review_repro_excludes_do_not_depend_on_walk_order(self):
        self.b.put("a/aa.json", '{"x": 1}')
        self.b.put("a/m.py", "password = 'hunter2hunter2'\n")
        self.b.put("a/zz.json", '{"x": 1}')
        self.b.put("a/b/c.yaml", "x: 1\n")
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "a"}), ALL)
        wd = os.path.realpath(self.b.wd)
        self.assertNotIn("credentials", d["capabilities"], d)
        for rel in ("a/aa.json", "a/m.py", "a/zz.json", "a/b/c.yaml"):
            self.assertIn(os.path.join(wd, rel), d["excludes"], rel)
            self.assertFalse(pol.search_admits(os.path.join(wd, rel), approved(d), REG, self.b.ctx()), rel)

    def test_5_credentials_approval_of_a_search_does_not_cover_sensitive_members(self):
        self.b.put(".cfg/aa.json", '{"x": 1}')
        self.b.put(".cfg/m.py", "password = 'hunter2hunter2'\n")
        self.b.put(".cfg/ok.py", "x = 1\n")
        self.b.put(".cfg/zz.json", '{"x": 1}')
        self.b.put(".cfg/b/c.yaml", "x: 1\n")
        self.b.put(".cfg/.inner/s.py", "x = 1\n")
        d = self.b.decide(call("Grep", {"pattern": "x", "path": ".cfg"}), CRED_SEARCH)
        self.assertIn("credentials", d["capabilities"], d)
        wd = os.path.realpath(self.b.wd)
        a = approved(d)
        for rel in (".cfg/aa.json", ".cfg/m.py", ".cfg/zz.json", ".cfg/b/c.yaml"):
            self.assertIn(os.path.join(wd, rel), d["excludes"], rel)
            self.assertFalse(pol.search_admits(os.path.join(wd, rel), a, REG, self.b.ctx()), rel)
        self.assertFalse(pol.search_admits(os.path.join(wd, ".cfg/.inner/s.py"), a, REG, self.b.ctx()))
        self.assertTrue(pol.search_admits(os.path.join(wd, ".cfg/ok.py"), a, REG, self.b.ctx()))
        self.b.put(".cfg/late.json", "{}")
        self.b.put(".cfg/late.py", "y = 2\n")
        self.assertFalse(pol.search_admits(os.path.join(wd, ".cfg/late.json"), a, REG, self.b.ctx()))
        self.assertTrue(pol.search_admits(os.path.join(wd, ".cfg/late.py"), a, REG, self.b.ctx()))
        self.b.put("elsewhere.py", "z = 3\n")
        self.assertFalse(pol.search_admits(os.path.join(wd, "elsewhere.py"), a, REG, self.b.ctx()))   # outside the approved target

    def test_5_files_outside_the_search_target_are_refused(self):
        """Killed mutant h5c: search_admits refuses a safe file that lies outside the search's explicit targets."""
        self.b.put("src/a.py", "x = 1\n")
        self.b.put("other/b.py", "y = 2\n")
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), SEARCH)
        wd = os.path.realpath(self.b.wd)
        self.assertEqual(d.get("search_targets"), [os.path.join(wd, "src")], d)
        self.assertTrue(pol.search_admits(os.path.join(wd, "src", "a.py"), d, REG, self.b.ctx()))
        self.assertFalse(pol.search_admits(os.path.join(wd, "other", "b.py"), d, REG, self.b.ctx()))

    def test_5_approved_explicit_file_target_is_admitted(self):
        p = self.b.put("package.json", '{"name": "x"}')
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "package.json"}), CRED_SEARCH)
        self.assertIn("credentials", d["capabilities"])
        self.assertTrue(pol.search_admits(os.path.realpath(p), approved(d), REG, self.b.ctx()))


# ================================================================ #6 allowlist of per-repo extensions; repo-wide safe_names at the top only
class R6LocalAllowlist(Base):
    GAPS = ("ppk", "tfstate", "tfvars", "asc", "crt", "cer", "der", "age", "gpg", "sops", "kubeconfig", "envrc", "cnf", "sqlite", "db",
            "dump", "bak")

    def test_6_review_repro_gap_extensions_are_refused(self):
        for ext in self.GAPS:
            for prefix in ("", "x/"):
                with self.subTest(ext=ext, prefix=prefix):
                    doc = {"version": 1, "repos": {"/r": {"reason": "x", "rules": [rule(prefix, [ext])]}}}
                    self.assertTrue(pol.local_safe_errors(doc, CR), ext)

    def test_6_review_repro_repo_wide_safe_name_matches_only_at_the_top(self):
        self.b.put("settings.json", '{"a": 1}')
        self.b.put("config/settings.json", '{"a": 1}')
        write_local(self.b, [rule("", names=["settings.json"])])
        self.assertEqual(self.b.decide(call("Read", {"file_path": "settings.json"}), READ)["reason_code"], "within_policy")
        self.assertIn("credentials", self.b.decide(call("Read", {"file_path": "config/settings.json"}), ALL)["capabilities"])
        write_local(self.b, [rule("config/", names=["settings.json"])])
        self.assertEqual(self.b.decide(call("Read", {"file_path": "config/settings.json"}), READ)["reason_code"], "within_policy")

    def test_6_names_need_an_allowed_extension_or_bare_name(self):
        for names, ok in ((["prod.tfstate"], False), (["kubeconfig"], False), (["dockerfile"], True), (["package.json"], True),
                          (["notes.txt"], True)):
            with self.subTest(names=names):
                doc = {"version": 1, "repos": {"/r": {"reason": "x", "rules": [rule("", names=names)]}}}
                self.assertEqual(pol.local_safe_errors(doc, CR) == [], ok, names)

    def test_6_markup_and_prefixed_config_stay_allowed(self):
        doc = {"version": 1, "repos": {"/r": {"reason": "x", "rules": [rule("", ["astro", "svg"]), rule("migrations/", ["sql"]),
                                                                        rule("schemas/", ["json", "yaml"])]}}}
        self.assertEqual(pol.local_safe_errors(doc, CR), [])

    def test_6_registry_refuses_an_allowlist_with_a_forbidden_extension(self):
        self.assertIn("allowed_extensions", CR["local_safe_types"])
        for ext in ("pem", "env", "kdbx"):
            with self.subTest(ext=ext):
                bad = json.loads(json.dumps(REG))
                bad["confinement"]["credentials"]["local_safe_types"]["allowed_extensions"].append(ext)
                self.assertTrue(pol.registry_errors(bad), ext)
                bad = json.loads(json.dumps(REG))
                bad["confinement"]["credentials"]["safe_types"]["safe_extensions"].append(ext)
                self.assertTrue(pol.registry_errors(bad), ext)


# ================================================================ #7 code key/value rule
class R7CodeKeyValue(Base):
    def hit(self, rel, text):
        self.b.put(rel, text)
        return "credentials" in self.b.decide(call("Read", {"file_path": rel}), ALL)["capabilities"]

    CODE_FP = ('_SAFE_TOKEN = re.compile(r"[a-z0-9]+\\Z")\n', '_ARGV = {"kit-hook-secret-scan": _spec("--mode --exit-style")}\n',
               'SECRET_RULE_KEYS = ("name", "pattern")\n', 'TOKEN_KEYS = ("input", "cache_creation")\n',
               "token = st.get('launch')\n", "api_key = os.environ['X']\n", "password = None\n", 'auth = self.auth_header\n',
               'secret = Path(b.wd, sec).read_bytes()\n', "TOKEN_LIMIT = 100000\n", "token = tok\n", "API_TOKEN = 'abc'\n")

    def test_7_review_repro_code_identifiers_do_not_count(self):
        for i, line in enumerate(self.CODE_FP):
            with self.subTest(line=line):
                self.assertFalse(self.hit("c%d.py" % i, line), line)

    def test_7_refusal_literal_secrets_in_code_still_count(self):
        hits = {"a.py": 'API_KEY = "Zq9xLmP2vB7n"\n', "b.py": 'password: str = "hunter22x"\n', "c.go": 'token := "abcdef123"\n',
                "d.ts": 'const cfg = {client_secret: "Zq9xLmP2"}\n', "e.py": "SECRET = r'abcdefgh'\n", "f.py": "auth = Zq9x-LmP2-vB7n\n",
                "g.js": "const apiKey = `Zq9xLmP2vB7n`;\n", "h.cs": 'var token = @"Zq9xLmP2vB7n";\n',
                "i.py": "password = 'Tr0ub4dor&3'\n", "j.py": 'cfg = {"token": "abcdef"}\n', "k.rb": "TOKEN = 'abcdef12'\n"}
        for rel, text in hits.items():
            with self.subTest(rel=rel):
                self.assertTrue(self.hit(rel, text), rel)

    def test_7_refusal_config_prose_and_shell_keep_the_old_rule(self):
        hits = {"n.md": 'TOKEN_KEYS = ("input", "cache_creation")\n', "s.sh": "TOKEN=$(cat /run/x)\n",
                "t.txt": "token: abc\n", "u.sh": "export API_KEY=abc\n"}
        for rel, text in hits.items():
            with self.subTest(rel=rel):
                self.assertTrue(self.hit(rel, text), rel)

    def test_7_code_rule_needs_both_names_to_be_code(self):
        self.b.put("real.txt", 'TOKEN_KEYS = ("input", "cache_creation")\n')
        os.symlink("real.txt", os.path.join(self.b.wd, "alias.py"))
        self.assertIn("credentials", self.b.decide(call("Read", {"file_path": "alias.py"}), ALL)["capabilities"])

    def test_7_policy_data_lists_code_extensions_only_from_safe_types(self):
        code = CR.get("kv_code_extensions")
        self.assertTrue(code, "kv_code_extensions is policy data")
        self.assertTrue(set(code) <= set(CR["safe_types"]["safe_extensions"]))
        self.assertFalse(set(code) & {"sh", "bash", "zsh", "fish", "ps1", "md", "txt", "html", "htm", "vue", "svelte", "rst"})


# ================================================================ #8 the content hash is bounded by the budget
class R8HashBudget(Base):
    def test_8_review_repro_big_file_hash_stops_at_the_budget(self):
        p = os.path.join(self.b.wd, "big.py")
        with open(p, "wb") as f:
            f.truncate(64 << 20)                                         # sparse: 64 chunks of 1 MiB
        n = [0]

        def check(self_):
            n[0] += 1
            if n[0] > 4:
                raise ValueError("budget")
        with mock.patch.object(pol._Budget, "check", check):
            d = self.b.decide(call("Read", {"file_path": "big.py"}), ALL)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)
        self.assertLessEqual(n[0], 6)


# ================================================================ #9 surviving mutants n, q, d, c (c: R2Pruning), b, r
class R9MutationGaps(Base):
    def test_9n_repo_wide_no_extension_is_refused(self):
        doc = {"version": 1, "repos": {"/r": {"reason": "x", "rules": [rule("", noext=True)]}}}
        self.assertTrue(any("no_extension" in e for e in pol.local_safe_errors(doc, CR)))
        self.b.put("a.py", "x = 1\n")
        write_local(self.b, [rule("", noext=True)])
        self.assertEqual(self.b.decide(call("Read", {"file_path": "a.py"}), READ)["reason_code"], "gate_error")

    def test_9q_safe_name_with_a_forbidden_extension_is_refused(self):
        for prefix in ("", "deploy/"):
            with self.subTest(prefix=prefix):
                doc = {"version": 1, "repos": {"/r": {"reason": "x", "rules": [rule(prefix, names=["prod.env"])]}}}
                self.assertTrue(pol.local_safe_errors(doc, CR))

    def test_9d_hard_linked_local_file_parks(self):
        self.b.put("a.py", "x = 1\n")
        p = write_local(self.b, [rule("", ["astro"])])
        os.link(p, os.path.join(self.b.root, "second-name.json"))
        d = self.b.decide(call("Read", {"file_path": "a.py"}), READ)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)

    def _consumed(self, reg, c):
        caps = sorted(pol.analyze(c, reg, self.b.ctx())[0])
        return caps, {("g-001", self.b.fp(c, reg)): {"status": "consumed", "answer": "approve", "execution_id": "esc-1",
                                                      "receipt": None, "capabilities": caps}}

    def test_9r_reuse_refused_when_read_carries_another_stop_list_capability(self):
        reg = json.loads(json.dumps(REG))
        reg["tools"]["read"]["arg_rules"] = [{"args": ["file_path"], "pattern": "\\.json$", "capabilities": ["irreversible"]}]
        self.b.put("package.json", '{"name": "x"}')
        c = call("Read", {"file_path": "package.json"})
        caps, state = self._consumed(reg, c)
        self.assertIn("irreversible", caps)
        d = self.b.decide(c, set(caps), reg=reg, state=state)
        self.assertNotEqual(d["reason_code"], "human_approved", d)

    def test_9b_reuse_refused_when_credentials_itself_is_outward(self):
        reg = json.loads(json.dumps(REG))
        for cap in reg["capabilities"]:
            if cap["id"] == "credentials":
                cap["outward"] = True
        self.assertEqual(pol.registry_errors(reg), [])
        self.b.put("package.json", '{"name": "x"}')
        c = call("Read", {"file_path": "package.json"})
        caps, state = self._consumed(reg, c)
        d = self.b.decide(c, set(caps), reg=reg, state=state)
        self.assertNotEqual(d["reason_code"], "human_approved", d)


# ================================================================ #10 the question names the excludes; the doc says what is bound
class R10ShownAndBound(Base):
    def test_10_question_states_the_excluded_paths(self):
        self.b.put(".cfg/a.json", "{}")
        self.b.put(".cfg/b.py", "x = 1\n")
        d, esc, _ = self.b.gate(call("Grep", {"pattern": "x", "path": ".cfg"}), CRED_SEARCH, {})
        self.assertTrue(d["escalate"], d)
        self.assertIn("1 path(s) excluded", esc["question"])
        self.assertIn("action.excludes", esc["question"])

    def test_10_docs_say_what_is_bound_and_shown(self):
        doc = open(os.path.join(KIT, "docs", "autonomy", "B0G-DECISIONS.md"), encoding="utf-8").read()
        self.assertNotIn("Its canonical content and sha256 go into the descriptor", doc)
        self.assertNotIn("shown to\n  any approver", doc)
        self.assertNotIn("shown to any approver", doc)


# ================================================================ #11 no blocking open on a FIFO
class R11NoBlockingOpen(Base):
    def run_bounded(self, fn, fifo):
        res = {}

        def target():
            try:
                res["v"] = fn()
            except Exception as e:  # noqa: BLE001
                res["e"] = e
        t = threading.Thread(target=target, daemon=True)
        t.start()
        t.join(5.0)
        if t.is_alive():                                                 # unblock the stuck reader (O_RDWR never blocks on Linux)
            res["blocked"] = True
            os.close(os.open(fifo, os.O_RDWR))
            t.join(5.0)
        return res

    def test_11_review_repro_content_hit_on_a_fifo_does_not_block(self):
        fifo = os.path.join(self.b.wd, "swap.py")
        os.mkfifo(fifo)
        res = self.run_bounded(lambda: pol._content_hit(os.path.realpath(fifo), CR), fifo)
        self.assertNotIn("blocked", res, "returned without blocking: %r" % res)
        self.assertEqual(res.get("v"), True, "a non-regular object is a hit: %r" % res)

    def test_11_sha_file_on_a_fifo_does_not_block(self):
        fifo = os.path.join(self.b.wd, "swap2.py")
        os.mkfifo(fifo)
        with mock.patch.object(pol.os.path, "isfile", return_value=True):
            res = self.run_bounded(lambda: pol._sha_file(os.path.realpath(fifo)), fifo)
        self.assertNotIn("blocked", res, "returned without blocking: %r" % res)
        self.assertIsNone(res["v"])


# ================================================================ #13 search_too_large
class R13SearchTooLarge(Base):
    def test_13_review_repro_oversize_search_is_a_dedicated_deny(self):
        for i in range(30):
            self.b.put("src/f%d.py" % i, "x = 1\n")
        d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH, reg=reg_with(search_max_files=10))
        self.assertEqual((d["outcome"], d["reason_code"], d["escalate"]), ("deny", "search_too_large", False), d)

    def test_13_slow_search_is_a_dedicated_deny_and_read_still_parks(self):
        self.b.put("src/a.py", "x = 1\n")
        with mock.patch.object(pol, "CONFINE_BUDGET_S", -1.0):
            d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
            r = self.b.decide(call("Read", {"file_path": "src/a.py"}), READ)
        self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "search_too_large"), d)
        self.assertEqual((r["outcome"], r["reason_code"]), ("park", "gate_error"), r)

    def test_13_code_is_in_the_closed_set_schema_and_docs(self):
        self.assertIn("search_too_large", codes.NON_ESCALATION_CODES)
        self.assertEqual(codes.OUTCOME_OF.get("search_too_large"), "deny")
        s = schema_check.load_autonomy("escalation.schema.json")
        self.assertIn("search_too_large", s["properties"]["reason_code"]["enum"])
        esc = open(os.path.join(KIT, "docs", "autonomy", "ESCALATION.md"), encoding="utf-8").read()
        self.assertIn("search_too_large", esc)

    def test_13_gate_logs_a_valid_record(self):
        for i in range(30):
            self.b.put("src/f%d.py" % i, "x = 1\n")
        d, esc, lr = self.b.gate(call("Grep", {"pattern": "x"}), SEARCH, {}, reg=reg_with(search_max_files=10))
        self.assertEqual(d["reason_code"], "search_too_large", d)
        self.assertIsNotNone(esc)
        self.assertEqual(self.b.verify(), [])


# ================================================================ docs
class B0HDocs(unittest.TestCase):
    def test_decision_doc_is_written_and_claims_no_independence(self):
        doc = open(os.path.join(KIT, "docs", "autonomy", "B0H-DECISIONS.md"), encoding="utf-8").read()
        for word in ("search_prune", "search_file_list", "search_too_large", "kv_code_extensions", "allowed_extensions",
                     "Failing-before evidence", "Nag measurement (results)", "Mutation results", "Review-readiness table (passes 1-7)"):
            self.assertIn(word, doc)
        self.assertNotRegex(doc, r"(?i)independent (other-vendor|vendor) review (was|is) (done|performed)")
        self.assertNotRegex(doc, r"(?i)target (is )?met")


if __name__ == "__main__":
    unittest.main()
