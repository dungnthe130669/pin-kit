"""b0g: regression tests for review pass 6 of the autonomy gate (target 0.25.6; docs/autonomy/B0G-DECISIONS.md).

#1 (HIGH, availability) the type rule + single-use approvals asked too often: a) a consumed read-only `credentials` approval is reusable
for identical bytes, b) a search excludes files sensitive by TYPE only (bound `excludes`, executor contract `search_admits`) instead of
asking, c) a per-repository extension of the safe set lives in the protected agent_config root and is bound into every fingerprint.
Each widening has REFUSAL tests. #2 quadratic content scan, #3 search through a symlinked directory, #4 camelCase single-word keys,
#5 bare-value secrets (basename tokens, URL userinfo, `-u user:pass`), #6 gids derived from the host, #8 tests the mutation run found
missing, #9 a reject survives a capability superset, #10 an open entry with a stale set is re-opened once, #12 schema models credentials.
Mock/synthetic only: no network, no real secret, every created file lives in a temp dir."""
import json, os, pwd, re, sys, time, unicodedata, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import AGENT, ALL, REG, Base, Box, approve, call, withheld  # noqa: E402
from core import autonomy_gate as gate, autonomy_policy as pol, schema_check  # noqa: E402

READ = {"read_workdir"}
SEARCH = {"search_workdir"}
CRED_READ = {"read_workdir", "credentials"}
LOCAL = "credential-safe-types.json"


def fact(uid=1000, gid=1000, mode=0o40755, acl=False):
    return {"uid": uid, "gid": gid, "mode": mode, "acl": acl}


def answer(state, key, ans="approve"):
    state[key] = dict(state[key], status="answered", answer=ans)


# ================================================================ #1 a) reusable read-only approvals
class R1aReusableReadApproval(Base):
    def _approve_and_consume(self, c, grants):
        state = {}
        d = self.b.gate(c, grants, state)[0]
        self.assertTrue(d["escalate"], d)
        (key, _), = state.items()
        answer(state, key)
        d = self.b.gate(c, grants, state, step="s2")[0]
        self.assertEqual(d["reason_code"], "human_approved", d)
        return state, key

    def test_1a_review_repro_reread_of_identical_bytes_is_allowed(self):
        self.b.put("package.json", '{"name":"x"}')
        c = call("Read", {"file_path": "package.json"})
        state, key = self._approve_and_consume(c, CRED_READ)
        for step in ("s3", "s4"):
            d = self.b.gate(c, CRED_READ, state, step=step)[0]
            self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "human_approved"), d)
            self.assertFalse(d["escalate"])
        self.assertEqual(self.b.verify(), [])

    def test_1a_refusal_changed_bytes_ask_again(self):
        self.b.put("package.json", '{"name":"x"}')
        c = call("Read", {"file_path": "package.json"})
        state, _ = self._approve_and_consume(c, CRED_READ)
        self.b.put("package.json", '{"name":"y"}')
        d = self.b.gate(c, CRED_READ, state, step="s3")[0]
        self.assertEqual(d["reason_code"], "rule.credentials", d)

    def test_1a_refusal_write_approval_stays_single_use(self):
        c = call("Write", {"file_path": ".env.x", "content": "A=1"})
        g = {"write_workdir", "credentials"}
        state, _ = self._approve_and_consume(c, g)
        self.assertNotEqual(self.b.gate(c, g, state, step="s3")[0]["reason_code"], "human_approved")

    def test_1a_refusal_search_approval_stays_single_use(self):
        self.b.put("d/.env", "A=1\n")                                     # explicit path-pattern target: the search escalates (B0H #1)
        c = call("Grep", {"pattern": "x", "path": "d/.env"})
        g = {"search_workdir", "credentials"}
        state, _ = self._approve_and_consume(c, g)
        self.assertNotEqual(self.b.gate(c, g, state, step="s3")[0]["reason_code"], "human_approved")

    def test_1a_refusal_other_goal_and_other_capability_set(self):
        self.b.put("package.json", '{"name":"x"}')
        c = call("Read", {"file_path": "package.json"})
        state, key = self._approve_and_consume(c, CRED_READ)
        self.assertEqual(self.b.decide(call("Read", {"file_path": "package.json"}, goal="g-002"), CRED_READ, state=state)["reason_code"],
                         "rule.credentials")
        state[key] = dict(state[key], capabilities=["credentials", "permission_edit", "read_workdir"])
        self.assertNotEqual(self.b.decide(c, CRED_READ, state=state)["reason_code"], "human_approved")

    def test_1a_refusal_reuse_needs_a_read_only_set(self):
        """A consumed read entry whose stored (and current) set held an outward or other stop-list capability is never reusable."""
        reg = json.loads(json.dumps(REG))
        for cap in reg["capabilities"]:
            if cap["id"] == "read_workdir":
                cap.update(outward=True, reversible=False, deny_class="rule.outward_release")
        self.b.put("package.json", '{"name":"x"}')
        c = call("Read", {"file_path": "package.json"})
        caps = sorted(pol.analyze(c, reg, self.b.ctx())[0])
        state = {("g-001", self.b.fp(c, reg)): {"status": "consumed", "answer": "approve", "execution_id": "esc-1", "receipt": None,
                                                 "capabilities": caps}}
        self.assertNotEqual(self.b.decide(c, CRED_READ, reg=reg, state=state)["reason_code"], "human_approved")


# ================================================================ #1 b) a search excludes type-only files
class R1bSearchExcludes(Base):
    def test_1b_review_repro_grep_beside_package_json_needs_only_search(self):
        self.b.put("pkg/package.json", '{"name":"x"}')
        self.b.put("pkg/a.py", "x = 1\n")
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "pkg", "glob": "*.py"}), SEARCH)
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), d)
        self.assertIn(os.path.join(os.path.realpath(self.b.wd), "pkg", "package.json"), d["excludes"])
        self.assertNotIn(os.path.join(os.path.realpath(self.b.wd), "pkg", "a.py"), d["excludes"])

    def test_1b_excludes_are_bound_into_the_fingerprint(self):
        self.b.put("pkg/a.py", "x = 1\n")
        c = call("Grep", {"pattern": "x", "path": "pkg"})
        before = self.b.fp(c)
        self.b.put("pkg/new.json", "{}")
        self.assertNotEqual(self.b.fp(c), before)

    def test_1b_refusal_explicit_sensitive_target_still_asks(self):
        self.b.put("pkg/package.json", '{"name":"x"}')
        for path in ("pkg/package.json", ".github", ".github/workflows"):
            with self.subTest(path=path):
                os.makedirs(os.path.join(self.b.wd, ".github", "workflows"), exist_ok=True)
                self.b.put(".github/workflows/ci.py", "x = 1\n")
                self.assertIn("credentials", self.b.decide(call("Grep", {"pattern": "x", "path": path}), ALL)["capabilities"], path)

    def test_1b_refusal_path_name_content_and_link_evidence_still_asks(self):
        """B0H #1 policy change: evidence in a MEMBER is excluded and refused by the executor contract (withheld), never searched; the
        same file as the EXPLICIT target still asks."""
        cases = {"path_pattern": ("d/.env", "A=1\n"), "secret_in_name": ("d/client_secret.py", "x = 1\n"),
                 "content_hit": ("d/app.py", 'cfg = {"password": "Tr0ub4dor&3"}\n'), "name_token": ("d/token.txt", "plain words\n")}
        for name, (rel, text) in cases.items():
            with self.subTest(case=name):
                b = Box()
                try:
                    b.put("d/a.py", "x = 1\n")
                    b.put(rel, text)
                    self.assertTrue(withheld(b, b.decide(call("Grep", {"pattern": "x", "path": "d"}), ALL), rel), name)
                    self.assertIn("credentials", b.decide(call("Grep", {"pattern": "x", "path": rel}), ALL)["capabilities"], name)
                finally:
                    b.cleanup()
        p = self.b.put("e/a.py", "x = 1\n")
        os.link(p, os.path.join(self.b.root, "other-name"))
        self.assertTrue(withheld(self.b, self.b.decide(call("Grep", {"pattern": "x", "path": "e"}), ALL), "e/a.py"))
        self.assertIn("credentials", self.b.decide(call("Grep", {"pattern": "x", "path": "e/a.py"}), ALL)["capabilities"])

    def test_1b_search_admits_is_the_executor_seam(self):
        self.b.put("pkg/package.json", '{"name":"x"}')
        self.b.put("pkg/a.py", "x = 1\n")
        c = call("Grep", {"pattern": "x", "path": "pkg"})
        d = self.b.decide(c, SEARCH)
        wd = os.path.realpath(self.b.wd)
        ok = lambda rel: pol.search_admits(os.path.join(wd, rel), d, REG, self.b.ctx())   # noqa: E731
        self.assertTrue(ok("pkg/a.py"))
        self.assertFalse(ok("pkg/package.json"))                          # excluded at check time
        self.b.put("pkg/late.yaml", "k: v\n")
        self.assertFalse(ok("pkg/late.yaml"))                             # created after the check: type rule re-applied
        self.b.put("pkg/.env", "A=1\n")
        self.assertFalse(ok("pkg/.env"))
        self.b.put("pkg/.hidden/b.py", "x = 1\n")
        self.assertFalse(ok("pkg/.hidden/b.py"))
        self.assertFalse(pol.search_admits("/etc/hostname", d, REG, self.b.ctx()))
        os.symlink(os.path.join(wd, "pkg", "package.json"), os.path.join(wd, "pkg", "alias.py"))
        self.assertFalse(ok("pkg/alias.py"))                              # resolves to an excluded/type-sensitive file


# ================================================================ #1 c) per-repository safe-set extension in agent_config
class R1cLocalSafeTypes(Base):
    def local(self, rules, repo=None, root=None):
        doc = {"version": 1, "repos": {repo or os.path.realpath(self.b.wd): {"reason": "reviewed by test", "rules": rules}}}
        with open(os.path.join(root or self.b.cfg, LOCAL), "w") as f:
            json.dump(doc, f)

    def rc(self, rel, grants=ALL):
        return self.b.decide(call("Read", {"file_path": rel}), grants)

    def test_1c_astro_and_svg_become_safe_types_for_this_repo_only(self):
        self.b.put("src/pages/index.astro", "---\nconst title = 'x'\n---\n<h1>{title}</h1>\n")
        self.b.put("public/logo.svg", "<svg xmlns='http://www.w3.org/2000/svg'></svg>\n")
        self.assertIn("credentials", self.rc("src/pages/index.astro")["capabilities"])
        self.local([{"prefix": "", "safe_extensions": ["astro", "svg"], "safe_names": [], "no_extension": False}])
        for rel in ("src/pages/index.astro", "public/logo.svg"):
            self.assertEqual(self.rc(rel, READ)["reason_code"], "within_policy", rel)
        other = Box()
        try:
            other.put("x.astro", "<h1/>\n")
            self.local([{"prefix": "", "safe_extensions": ["astro"], "safe_names": [], "no_extension": False}],
                       repo=os.path.realpath(self.b.wd), root=other.cfg)
            self.assertIn("credentials", other.decide(call("Read", {"file_path": "x.astro"}), ALL)["capabilities"])
        finally:
            other.cleanup()

    def test_1c_prefix_rules_allow_config_types_only_under_a_reviewed_prefix(self):
        self.b.put("schemas/a.json", '{"type": "object"}')
        self.b.put("package.json", '{"name": "x"}')
        self.b.put("bin/tool", "#!/bin/sh\necho hi\n")
        self.local([{"prefix": "schemas/", "safe_extensions": ["json"], "safe_names": [], "no_extension": False},
                    {"prefix": "bin/", "safe_extensions": [], "safe_names": [], "no_extension": True}])
        self.assertEqual(self.rc("schemas/a.json", READ)["reason_code"], "within_policy")
        self.assertEqual(self.rc("bin/tool", READ)["reason_code"], "within_policy")
        self.assertIn("credentials", self.rc("package.json")["capabilities"])

    def test_1c_refusal_forbidden_extensions_park(self):
        self.b.put("a.py", "x = 1\n")
        for rule in ({"prefix": "", "safe_extensions": ["json"], "safe_names": [], "no_extension": False},
                     {"prefix": "", "safe_extensions": ["yaml"], "safe_names": [], "no_extension": False},
                     {"prefix": "keys/", "safe_extensions": ["pem"], "safe_names": [], "no_extension": False},
                     {"prefix": "x/", "safe_extensions": ["env"], "safe_names": [], "no_extension": False},
                     {"prefix": "", "safe_extensions": [], "safe_names": [".npmrc"], "no_extension": False},
                     {"prefix": "", "safe_extensions": [], "safe_names": ["id_rsa"], "no_extension": False},
                     {"prefix": "../", "safe_extensions": ["astro"], "safe_names": [], "no_extension": False},
                     {"prefix": "/abs/", "safe_extensions": ["astro"], "safe_names": [], "no_extension": False},
                     {"prefix": "", "safe_extensions": [".astro"], "safe_names": [], "no_extension": False},
                     {"prefix": "", "safe_extensions": ["astro"]}):
            with self.subTest(rule=rule):
                self.local([rule])
                d = self.rc("a.py", READ)
                self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)

    def test_1c_refusal_dotfiles_path_and_content_evidence_stay_sensitive(self):
        self.local([{"prefix": "", "safe_extensions": ["astro", "svg"], "safe_names": [], "no_extension": False}])
        self.b.put(".hidden/x.astro", "<h1/>\n")
        self.b.put("secret-page.astro", "<h1/>\n")
        self.b.put("p.astro", "---\nconst password = 'Tr0ub4dor&3'\n---\n")
        self.b.put("i.svg", "<svg><metadata>postgres://app:Tr0ub4dor3@db/app</metadata></svg>\n")
        for rel in (".hidden/x.astro", "secret-page.astro", "p.astro", "i.svg"):
            with self.subTest(rel=rel):
                self.assertIn("credentials", self.rc(rel)["capabilities"], rel)

    def test_1c_refusal_file_outside_agent_config_or_symlinked_is_not_honoured(self):
        self.b.put("x.astro", "<h1/>\n")
        self.local([{"prefix": "", "safe_extensions": ["astro"], "safe_names": [], "no_extension": False}], root=self.b.wd)
        self.assertIn("credentials", self.rc("x.astro")["capabilities"])  # inside the workdir: not a policy source
        os.symlink(os.path.join(self.b.wd, LOCAL), os.path.join(self.b.cfg, LOCAL))
        d = self.rc("x.astro", READ)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)

    def test_1c_local_policy_is_bound_and_protected(self):
        self.b.put("x.py", "x = 1\n")
        c = call("Read", {"file_path": "x.py"})
        base = self.b.fp(c)
        self.local([{"prefix": "", "safe_extensions": ["astro"], "safe_names": [], "no_extension": False}])
        fp1 = self.b.fp(c)
        self.assertNotEqual(fp1, base)
        self.local([{"prefix": "", "safe_extensions": ["astro", "svg"], "safe_names": [], "no_extension": False}])
        self.assertNotEqual(self.b.fp(c), fp1)
        w = self.b.decide(call("Write", {"file_path": os.path.join(self.b.cfg, LOCAL), "content": "{}"}), ALL)
        self.assertIn("permission_edit", w["capabilities"])


# ================================================================ #2 quadratic content scan
class R2BoundedScan(Base):
    def test_2_review_repro_long_kv_line_is_bounded(self):
        self.b.put("kv.py", " a=1" * 80000)
        n = [0]
        real = pol.sensitive_key

        def counting(*a, **kw):
            n[0] += 1
            return real(*a, **kw)
        t0 = time.monotonic()
        with mock.patch.object(pol, "sensitive_key", counting):
            d = self.b.decide(call("Read", {"file_path": "kv.py"}), ALL)
        self.assertLessEqual(n[0], 20000, "sensitive_key calls")
        self.assertIn("credentials", d["capabilities"])                  # over the match cap: counted as a hit (fail closed)
        self.assertLess(time.monotonic() - t0, 60.0)                      # generous: the cap, not the clock, is the assertion

    def test_2_captured_value_is_bounded(self):
        vals = [m.group(2) for m in pol._KV.finditer("password=" + "x" * 5000 + " other=1")]
        self.assertTrue(vals)
        self.assertLessEqual(max(len(v) for v in vals), 512)
        self.assertTrue(pol.structured_hit('cfg = {"user": "u", "password": "Tr0ub4dor&3"}\n', REG["confinement"]["credentials"]
                                           ["sensitive_keys"]))          # a key later on the line is still visited

    def test_2_too_many_matches_on_one_line_is_a_hit(self):
        self.b.put("m.py", ", ".join("k%d=1" % i for i in range(300)) + "\n")
        self.assertIn("credentials", self.b.decide(call("Read", {"file_path": "m.py"}), ALL)["capabilities"])

    def test_2_search_scans_content_only_of_members_not_already_sensitive(self):
        """B0H #5 changes the B0G rule "stop scanning once credentials is found" (it made excludes depend on walk order): every member
        is classified, but content is scanned only for a member no other rule already made sensitive (path, name, link, type)."""
        self.b.put("d/.env", "A=1\n")
        for i in range(40):
            self.b.put("d/sub/f%d.py" % i, "x = %d\n" % i)
            self.b.put("d/sub/g%d.json" % i, "{}")
        n = [0]
        real = pol.content_sensitive

        def counting(*a, **kw):
            n[0] += 1
            return real(*a, **kw)
        with mock.patch.object(pol, "content_sensitive", counting):
            d = self.b.decide(call("Grep", {"pattern": "x", "path": "d"}), ALL)
        self.assertTrue(withheld(self.b, d, "d/.env"))
        self.assertEqual(n[0], 40)

    def test_2_wall_clock_budget_parks(self):
        self.b.put("a.py", "x = 1\n")
        with mock.patch.object(pol, "CONFINE_BUDGET_S", -1.0, create=True):
            d = self.b.decide(call("Read", {"file_path": "a.py"}), READ)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)
        self.assertEqual(self.b.decide(call("Read", {"file_path": "a.py"}), READ)["reason_code"], "within_policy")


# ================================================================ #3 symlinked directory inside a search
class R3SymlinkedDirectory(Base):
    def test_3_review_repro_search_through_symlinked_dir_sees_the_target(self):
        self.b.put("vault/settings.json", '{"password": "Tr0ub4dor&3"}')
        self.b.put("src/a.py", "x = 1\n")
        os.symlink("../vault", os.path.join(self.b.wd, "src", "cfg"))
        d = self.b.decide(call("Grep", {"pattern": "password", "path": "src"}), ALL)
        wd = os.path.realpath(self.b.wd)
        ex = d.get("excludes", [])
        self.assertTrue("credentials" in d["capabilities"]
                        or {os.path.join(wd, "src", "cfg", "settings.json"), os.path.join(wd, "vault", "settings.json")} <= set(ex), d)
        self.b.put("vault/notes.py", 'cfg = {"password": "Tr0ub4dor&3"}\n')
        d = self.b.decide(call("Grep", {"pattern": "password", "path": "src"}), ALL)   # B0H #1: excluded through the link, refused
        self.assertTrue(withheld(self.b, d, "src/cfg/notes.py") and withheld(self.b, d, "vault/notes.py"), d)
        self.assertIn(os.path.join(wd, "src", "cfg", "notes.py"), d["excludes"])

    def test_3_symlink_cycle_terminates_and_outside_link_is_outside(self):
        self.b.put("src/a.py", "x = 1\n")
        os.symlink(".", os.path.join(self.b.wd, "src", "loop"))
        os.symlink("..", os.path.join(self.b.wd, "src", "up"))
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), SEARCH)
        self.assertEqual(d["reason_code"], "within_policy", d)
        os.makedirs(os.path.join(self.b.root, "elsewhere"))
        with open(os.path.join(self.b.root, "elsewhere", "b.py"), "w") as f:
            f.write("y = 2\n")
        os.symlink(os.path.join(self.b.root, "elsewhere"), os.path.join(self.b.wd, "src", "out"))
        # B0I #4 (policy change, docs/autonomy/B0I-DECISIONS.md): an outward link under an inside target is pruned and withheld,
        # not escalated to `read_outside_roots`; its files stay unreadable for the search executor.
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), SEARCH)
        self.assertEqual(d["reason_code"], "within_policy", d)
        self.assertNotIn("read_outside_roots", d["capabilities"])
        self.assertIn(os.path.join(os.path.realpath(self.b.wd), "src", "out") + "/", d["excludes"])
        self.assertFalse(pol.search_admits(os.path.join(os.path.realpath(self.b.wd), "src", "out", "b.py"), d, REG, self.b.ctx()))


# ================================================================ #4 camelCase single-word terms
class R4CamelCaseKeys(Base):
    HITS = ('cfg = {"passWord": "abc12"}\n', "userPassWord: hunter\n", 'PassPhrase = "x"\n', 'APIkey = "abc"\n', "sessionKEY: k1\n")
    MISSES = ("author: Jane\n", "tokens = 3\n", "authorName: Jane\n", "passenger = 2\n")

    def hit(self, text):
        self.b.put("notes.txt", text)
        return "credentials" in self.b.decide(call("Read", {"file_path": "notes.txt"}), ALL)["capabilities"]

    def test_4_review_repro_camel_case_terms_are_detected(self):
        for text in self.HITS:
            with self.subTest(text=text):
                self.assertTrue(self.hit(text), text)

    def test_4_single_tokens_are_not_widened(self):
        for text in self.MISSES:
            with self.subTest(text=text):
                self.assertFalse(self.hit(text), text)
        terms = REG["confinement"]["credentials"]["sensitive_keys"]
        self.assertFalse(pol.sensitive_key("author", terms))
        self.assertTrue(pol.sensitive_key("APIkey", terms))


# ================================================================ #5 bare-value secrets: names, URL userinfo, -u user:pass
class R5BareValues(Base):
    def caps(self, rel, text):
        self.b.put(rel, text)
        return self.b.decide(call("Read", {"file_path": rel}), ALL)["capabilities"]

    def test_5_review_repro_bare_values_are_detected(self):
        cases = {"token.txt": "hunter2-correct-horse-battery\n", "api_key.md": "Tr0ub4dor&3\n", "client_secret.txt": "x\n",
                 "deploy.sh": "curl -u admin:Tr0ub4dor3 https://x\n", "conn.py": 'DB = "postgres://app:Tr0ub4dor3@db/app"\n',
                 "c2.sh": "curl --user admin:Tr0ub4dor3 https://x\n"}
        for rel, text in cases.items():
            with self.subTest(rel=rel):
                self.assertIn("credentials", self.caps(rel, text), rel)

    def test_5_negatives_do_not_nag(self):
        cases = {"run.sh": "docker run -u 1000:1000 img\n", "auth.ts": "export function login() { return 1 }\n",
                 "tokenizer.md": "How the tokenizer splits words.\n", "links.md": "See https://example.com/a:b and git@host:x\n",
                 "token.py": "def count(): return 3\n"}
        for rel, text in cases.items():
            with self.subTest(rel=rel):
                self.assertNotIn("credentials", self.caps(rel, text), rel)

    def test_5_name_rule_also_feeds_search(self):
        self.b.put("d/a.py", "x = 1\n")
        self.b.put("d/api_key.md", "plain\n")
        self.assertTrue(withheld(self.b, self.b.decide(call("Grep", {"pattern": "x", "path": "d"}), ALL), "d/api_key.md"))   # B0H #1
        self.assertIn("credentials", self.b.decide(call("Grep", {"pattern": "x", "path": "d/api_key.md"}), ALL)["capabilities"])


# ================================================================ #6 gids derived from the host
class R6HostGids(unittest.TestCase):
    INSTALL = "/srv/kit"
    AG = {"uid": 2000, "gids": [2000, 3000]}

    def facts(self):
        f = {"/": fact(0, 0), "/srv": fact(0, 0), "/srv/kit": fact(), "/srv/kit/core": fact()}
        inst = {k: v for k, v in f.items() if k.startswith("/srv/kit")}
        return {"install": inst, "ancestors": {k: v for k, v in f.items() if k not in inst}, "sys_path": []}

    def errs(self, os_gids):
        return pol.deployment_errors(self.INSTALL, ["/work"], self.AG, 1000, self.facts(), os_gids=os_gids)

    def test_6_ctx_gids_must_include_the_host_gids(self):
        self.assertEqual(self.errs({2000, 3000}), [])
        self.assertEqual(self.errs({2000}), [])                          # more ctx gids than the host's: conservative, accepted
        self.assertTrue(self.errs({2000, 3000, 4000}))                    # the adapter hid a group
        self.assertTrue(self.errs(None))                                  # no passwd entry

    def test_6_review_repro_empty_gids_for_a_real_user_are_refused(self):
        try:
            pw = pwd.getpwuid(AGENT["uid"])
        except KeyError:
            self.skipTest("no passwd entry for the synthetic agent uid on this host")
        b = Box()
        try:
            self.assertEqual(pol.deployment_check(b.ctx()), [])
            errs = pol.deployment_check(b.ctx(agent={"uid": pw.pw_uid, "gids": []}))
            self.assertTrue(any("gid" in e for e in errs), errs)
            unknown = next(u for u in range(4000000000, 4000001000) if not _has_pw(u))
            self.assertTrue(pol.deployment_check(b.ctx(agent={"uid": unknown, "gids": []})))
        finally:
            b.cleanup()


def _has_pw(uid):
    try:
        pwd.getpwuid(uid)
        return True
    except KeyError:
        return False


# ================================================================ #8 tests the mutation run found missing
class MutationGaps(unittest.TestCase):
    INSTALL = "/srv/kit"
    AG = {"uid": 2000, "gids": [2000, 3000]}

    def facts(self, drop=(), **over):
        f = {"/": fact(0, 0), "/srv": fact(0, 0), "/srv/kit": fact(), "/srv/kit/core": fact(),
             "/srv/kit/core/autonomy_gate.py": fact(mode=0o100644)}
        f.update(over)
        for k in drop:
            f.pop(k)
        inst = {k: v for k, v in f.items() if k == "/srv/kit" or k.startswith("/srv/kit/")}
        return {"install": inst, "ancestors": {k: v for k, v in f.items() if k not in inst}, "sys_path": []}

    def errs(self, facts):
        return pol.deployment_errors(self.INSTALL, ["/work"], self.AG, 1000, facts)

    def test_m3_agent_owned_sticky_ancestor_is_refused(self):
        self.assertTrue(self.errs(self.facts(**{"/srv": fact(2000, 0, 0o41777)})))

    def test_m7_fold_check_in_cred_type_is_equivalent_today(self):
        """Removing the NFKC fold from cred_type cannot change a result while safe types are ASCII: for every code point whose
        str.lower() is ASCII, NFKC+casefold gives the same string. This fails (and the fold check becomes load-bearing) if either changes."""
        for cp in range(sys.maxunicode + 1):
            c = chr(cp)
            lo = c.lower()
            if lo.isascii():
                self.assertEqual(unicodedata.normalize("NFKC", c).casefold(), lo, hex(cp))
        cr = REG["confinement"]["credentials"]
        self.assertTrue(all(x.isascii() for x in cr["safe_types"]["safe_extensions"] + cr["safe_types"]["safe_names"]))
        self.assertTrue(pol.cred_type(("/w/x.ｐｙ",), cr, ["/w"]))
        self.assertFalse(pol.cred_type(("/w/MaKefile",), cr, ["/w"]))

    def test_m10_symlink_inside_install_is_refused_even_if_not_writable(self):
        e = self.errs(self.facts(**{"/srv/kit/core/x.py": fact(uid=0, gid=0, mode=0o120755)}))
        self.assertTrue(any("symlink" in x for x in e), e)

    def test_m11_missing_chain_fact_is_refused(self):
        e = self.errs(self.facts(drop=("/srv",)))
        self.assertTrue(any("missing fact" in x for x in e), e)

    def test_m12_install_inside_log_or_agent_config_root_is_refused(self):
        b = Box()
        try:
            for roots in ({"log": [os.path.dirname(KIT)], "checkpoint": [], "agent_config": [], "evidence": []},
                          {"log": [], "checkpoint": [], "agent_config": [KIT], "evidence": []},
                          {"log": [], "checkpoint": [os.path.join(KIT, "x")], "agent_config": [], "evidence": []},
                          {"log": [], "checkpoint": [], "agent_config": [], "evidence": [os.path.join(KIT, "ev")]}):
                with self.subTest(roots=roots):
                    self.assertTrue(pol.deployment_check(b.ctx(roots=roots)), roots)
        finally:
            b.cleanup()

    def test_m21_agent_owned_sys_path_entry_under_root_owned_parent_is_refused(self):
        f = self.facts()
        f["sys_path"] = [{"/opt/lib/agentdir": fact(2000), "/opt/lib": fact(0, 0), "/opt": fact(0, 0), "/": fact(0, 0)}]
        e = self.errs(f)
        self.assertTrue(any("sys.path entry is writable" in x for x in e), e)


# ================================================================ #9 a reject survives a capability superset
class R9RejectStands(Base):
    G = {"write_workdir", "credentials", "permission_edit"}

    def test_9_review_repro_hardlink_does_not_launder_a_reject(self):
        p = self.b.put("secret-notes.txt", "x\n")
        c = call("Write", {"file_path": "secret-notes.txt", "content": "y"})
        caps = sorted(pol.analyze(c, REG, self.b.ctx())[0])
        self.assertEqual(caps, ["credentials", "write_workdir"])
        state = {("g-001", self.b.fp(c)): {"status": "answered", "answer": "reject", "capabilities": caps}}
        os.link(p, os.path.join(self.b.root, "second-name"))              # adds permission_edit, fingerprint unchanged
        d = self.b.decide(c, self.G, state=state)
        self.assertIn("permission_edit", d["capabilities"])
        self.assertEqual(d["reason_code"], "human_rejected", d)

    def test_9_reject_without_or_with_malformed_set_stands_and_approve_is_still_voided(self):
        c = call("Write", {"file_path": ".env.x", "content": "A=1"})
        key = ("g-001", self.b.fp(c))
        for stored in (None, "credentials", ["credentials", "write_workdir"]):
            with self.subTest(stored=stored):
                e = {"status": "answered", "answer": "reject"}
                if stored is not None:
                    e["capabilities"] = stored
                self.assertEqual(self.b.decide(c, self.G, state={key: e})["reason_code"], "human_rejected")
        e = {"status": "answered", "answer": "reject", "capabilities": ["credentials", "real_money", "write_workdir"]}
        self.assertEqual(self.b.decide(c, self.G, state={key: e})["reason_code"], "rule.credentials")   # not a superset: other action
        e = {"status": "answered", "answer": "approve", "capabilities": ["credentials"]}
        self.assertEqual(self.b.decide(c, self.G, state={key: e})["reason_code"], "rule.credentials")


# ================================================================ #10 an open entry with a stale set is re-opened once
class R10OpenEntryReopened(Base):
    G = {"write_workdir", "credentials", "permission_edit"}

    def test_10_review_repro_stale_open_entry_asks_once_with_the_new_set(self):
        p = self.b.put(".env.x", "A=1\n")
        c = call("Write", {"file_path": ".env.x", "content": "A=2"})
        state = {}
        d = self.b.gate(c, self.G, state)[0]
        self.assertEqual(d["reason_code"], "rule.credentials")
        (key, first), = state.items()
        os.link(p, os.path.join(self.b.root, "second-name"))
        d = self.b.gate(c, self.G, state, step="s2")[0]
        self.assertTrue(d["escalate"], d)                                 # asked again, with the new set
        self.assertEqual(state[key]["status"], "open")
        self.assertEqual(state[key]["capabilities"], ["credentials", "permission_edit", "write_workdir"])
        self.assertNotEqual(state[key]["escalation_id"], first["escalation_id"])
        d = self.b.gate(c, self.G, state, step="s3")[0]
        self.assertEqual(d["reason_code"], "gate_open", d)                # once: no ping-pong
        answer(state, key)
        self.assertEqual(self.b.gate(c, self.G, state, step="s4")[0]["reason_code"], "human_approved")
        self.assertEqual(self.b.verify(), [])


# ================================================================ #12 the schema models confinement.credentials
class R12SchemaModelsCredentials(unittest.TestCase):
    def test_12_registry_without_safe_types_is_refused_by_schema_and_validator(self):
        schema = schema_check.load_autonomy("capabilities.schema.json")
        self.assertEqual(schema_check.validate(REG, schema), [])
        for path in (("safe_types",), ("sensitive_keys",), ("safe_types", "safe_extensions"), ("content_patterns",)):
            with self.subTest(drop=path):
                bad = json.loads(json.dumps(REG))
                node = bad["confinement"]["credentials"]
                for k in path[:-1]:
                    node = node[k]
                del node[path[-1]]
                self.assertTrue(schema_check.validate(bad, schema), path)
                self.assertTrue(pol.registry_errors(bad), path)
        bad = json.loads(json.dumps(REG))
        bad["confinement"]["credentials"]["safe_types"]["safe_extensions"].append("Py")
        self.assertTrue(schema_check.validate(bad, schema))
        self.assertIn("envelope", schema["properties"]["tools"].get("title", ""))


# ================================================================ docs
class B0GDocs(unittest.TestCase):
    def test_decision_doc_and_contract_are_written(self):
        doc = open(os.path.join(KIT, "docs", "autonomy", "B0G-DECISIONS.md"), encoding="utf-8").read()
        for word in ("search_admits", "excludes", "credential-safe-types.json", "equivalent mutant", "Nag measurement (results)",
                     "Failing-before evidence"):
            self.assertIn(word, doc)
        self.assertNotRegex(doc, r"(?i)independent (other-vendor|vendor) review (was|is) (done|performed)")
        esc = open(os.path.join(KIT, "docs", "autonomy", "ESCALATION.md"), encoding="utf-8").read()
        self.assertIn("search_admits", esc)
        self.assertTrue(re.search(r"reusable", esc))


if __name__ == "__main__":
    unittest.main()
