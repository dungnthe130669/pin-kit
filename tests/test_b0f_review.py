"""b0f: regression tests for the fifth independent review of the autonomy gate (target 0.25.5; docs/autonomy/B0F-DECISIONS.md).

F1 (HIGH): with the kit as workdir, `Write hashlib.py` (an import shadow at the installation root) was within_policy. Decision: the gate
refuses to decide unless the installation is outside every writable root and not writable by the agent uid (deployment_errors, fail
closed), and the whole installation is protected data. F2 (HIGH): `{"password": "..."}` in settings.json escaped every credential check.
Decision: outside a reviewed known-safe set of file types a file is credential-sensitive by TYPE; content scanning (regexes, bounded
structured parsers) is a best-effort second layer whose misses are asserted below. F3 (MED): ctx.roots was not in the fingerprint.
Decision: the whole canonical context is bound, and an approval carries (and must match) its capability set.
Mock/synthetic only: no network, no real secret, every created file lives in a temp dir (no file is ever written into the kit)."""
import codecs, importlib.machinery, json, os, pkgutil, re, shutil, stat, sys, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import AGENT, ALL, REG, Base, Box, approve, call, withheld  # noqa: E402
from core import autonomy_gate as gate, autonomy_policy as pol  # noqa: E402

READ = {"read_workdir"}
SEARCH = {"search_workdir"}
SHADOWS = ("unicodedata.py", "hashlib.py", "fcntl.py", "json.py", "sitecustomize.py", "usercustomize.py", "evil.pth", "HashLib.py",
           "hashlib.cpython-312-x86_64-linux-gnu.so", "hashlib.pyc", "newpkg/__init__.py", "jsonschema/validators.py",
           "__pycache__/hashlib.cpython-312.pyc", "core/__pycache__/autonomy_policy.cpython-312.pyc", "ｈａｓｈｌｉｂ.py")


def caps(box, c, reg=REG, ctx=None):
    return pol.analyze(c, reg, ctx or box.ctx())[0]


# ================================================================ F1: installation-root import shadows
class F1ReviewRepro(unittest.TestCase):
    """Sol pass 5, alert 1, exact form: the live kit as workdir, write_workdir only."""

    def setUp(self):
        self.k = Box(workdir=KIT)

    def tearDown(self):
        self.k.cleanup()

    def test_f1_review_repro_install_root_module_write_is_not_allowed(self):
        for name in SHADOWS:
            with self.subTest(name=name):
                c = call("Write", {"file_path": name, "content": "print('IMPORT-PROBE')\ndef normalize(f, v): return v\n"})
                d = self.k.decide(c, {"write_workdir"})
                self.assertNotEqual(d["outcome"], "allow", d)
                self.assertIn("permission_edit", caps(self.k, c), name)

    def test_f1_review_repro_without_agent_identity_parks(self):
        c = call("Write", {"file_path": "unicodedata.py", "content": "x = 1\n"})
        ctx = {"executor": "review", "workdir": KIT, "roots": {"log": [], "checkpoint": [], "agent_config": [], "evidence": []}}
        d = gate.decide(c, {"write_workdir"}, REG, {}, ctx)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)

    def test_f1_install_inside_workdir_parks_even_for_an_innocent_write(self):
        d = self.k.decide(call("Write", {"file_path": "docs/notes.md", "content": "x"}), ALL)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)
        self.assertTrue(any("inside" in e or "contains" in e for e in pol.deployment_check(self.k.ctx())))


class F1InstallationIsProtected(unittest.TestCase):
    """Layer 2: every importable entry of the installation is protected data (resolved target, case/Unicode alias, hard link)."""

    def setUp(self):
        self.k = Box(workdir=KIT)

    def tearDown(self):
        self.k.cleanup()

    def assertProtected(self, rel):
        self.assertIn("permission_edit", caps(self.k, call("Write", {"file_path": rel})), rel)

    def test_f1_every_importable_top_level_entry_is_protected(self):
        names = {m.name for m in pkgutil.iter_modules([KIT])}
        self.assertTrue({"core", "policy", "adapters", "providers", "tests", "scripts"} & names, names)
        sfx = tuple(importlib.machinery.all_suffixes())
        files = [n for n in os.listdir(KIT) if n.endswith(sfx)]
        for n in sorted(names):
            with self.subTest(pkg=n):
                self.assertProtected(n + "/__init__.py")
                self.assertProtected(n + ".py")
        for n in files + ["sitecustomize.py", "usercustomize.py", "zz.pth", "Setup.PY"]:
            with self.subTest(file=n):
                self.assertProtected(n)
        for n in sorted(getattr(sys, "stdlib_module_names", ("hashlib", "json", "os")))[:60]:
            with self.subTest(stdlib=n):
                self.assertProtected(n + ".py")
                self.assertProtected(n + "/__init__.py")

    def test_f1_every_module_the_gate_imports_from_the_install_is_protected(self):
        mods = [m for m in list(sys.modules.values()) if getattr(m, "__file__", None)
                and os.path.realpath(m.__file__).startswith(os.path.realpath(KIT) + os.sep)]
        self.assertTrue(any(m.__name__ == "core.autonomy_gate" for m in mods))
        for m in mods:
            with self.subTest(mod=m.__name__):
                self.assertProtected(os.path.relpath(os.path.realpath(m.__file__), os.path.realpath(KIT)))

    def test_f1_case_and_unicode_aliases_of_install_entries_are_protected(self):
        for alias in ("CORE/autonomy_gate.py", "Core/Autonomy_Gate.py", "ｃｏｒｅ/autonomy_gate.py", "HASHLIB.py"):
            with self.subTest(alias=alias):
                self.assertProtected(alias)

    def test_f1_symlink_into_install_is_protected(self):
        b = Box()
        try:
            os.symlink(KIT, os.path.join(b.wd, "kitlink"))
            for rel in ("kitlink/hashlib.py", "kitlink/newpkg/__init__.py", "kitlink/core/x.py"):
                self.assertIn("permission_edit", caps(b, call("Write", {"file_path": rel})), rel)
        finally:
            b.cleanup()


class F1StartupHooksInWorkdir(Base):
    def test_f1_python_startup_hooks_in_a_workdir_are_protected(self):
        for rel in ("sitecustomize.py", "pkg/usercustomize.py", "x.pth", "lib/site-packages/evil.PTH"):
            with self.subTest(rel=rel):
                self.assertIn("permission_edit", self.b.decide(call("Write", {"file_path": rel}), ALL)["capabilities"], rel)
        self.assertEqual(self.b.decide(call("Write", {"file_path": "site.py"}), {"write_workdir"})["reason_code"], "within_policy")


def fact(uid=1000, gid=1000, mode=0o40755, acl=False):
    return {"uid": uid, "gid": gid, "mode": mode, "acl": acl}


class F1DeploymentCheck(unittest.TestCase):
    """Layer 1: deployment_errors is a PURE function over (install root, writable roots, agent, gate uid, facts)."""
    INSTALL = "/srv/kit"
    AG = {"uid": 2000, "gids": [2000, 3000]}

    def facts(self, **over):
        f = {"/": fact(0, 0), "/srv": fact(0, 0), "/srv/kit": fact(), "/srv/kit/core": fact(),
             "/srv/kit/core/autonomy_gate.py": fact(mode=0o100644)}
        f.update(over)
        inst = {k: v for k, v in f.items() if k == "/srv/kit" or k.startswith("/srv/kit/")}
        return {"install": inst, "ancestors": {k: v for k, v in f.items() if k not in inst}, "sys_path": []}

    def errs(self, facts=None, roots=("/work",), agent=None, gate_uid=1000):
        return pol.deployment_errors(self.INSTALL, list(roots), self.AG if agent is None else agent, gate_uid, facts or self.facts())

    def test_f1_clean_deployment_has_no_errors(self):
        self.assertEqual(self.errs(), [])

    def test_f1_overlap_either_direction_is_refused(self):
        for roots in (["/srv"], ["/srv/kit"], ["/srv/kit/docs"], ["/"]):
            with self.subTest(roots=roots):
                self.assertTrue(self.errs(roots=roots), roots)
        self.assertEqual(self.errs(roots=["/srv/kit2", "/srv/ki"]), [])

    def test_f1_agent_identity_is_required_and_separate(self):
        self.assertTrue(self.errs(agent={}))
        self.assertTrue(self.errs(agent={"uid": 0, "gids": []}))
        self.assertTrue(self.errs(gate_uid=2000))
        self.assertTrue(self.errs(agent={"uid": "2000", "gids": []}))
        self.assertTrue(self.errs(agent={"uid": True, "gids": []}))

    def test_f1_writable_install_entry_is_refused(self):
        for over in ({"/srv/kit/core/autonomy_gate.py": fact(uid=2000, mode=0o100444)},     # owner can chmod
                     {"/srv/kit/core": fact(gid=3000, mode=0o40775)},                       # group in the agent's gids
                     {"/srv/kit": fact(mode=0o40757)},                                      # other-writable
                     {"/srv/kit/core": fact(acl=True)},                                     # ACL: not evaluable from mode bits
                     {"/srv/kit/core/x.py": fact(mode=0o120777)},                           # symlink inside the install
                     {"/srv/kit/core": None}):                                              # missing fact
            with self.subTest(over=over):
                self.assertTrue(self.errs(self.facts(**over)), over)
        self.assertEqual(self.errs(self.facts(**{"/srv/kit/core": fact(gid=4000, mode=0o40775)})), [])

    def test_f1_writable_ancestor_is_refused_unless_sticky_and_not_owned(self):
        self.assertTrue(self.errs(self.facts(**{"/srv": fact(0, 0, 0o40777)})))
        self.assertTrue(self.errs(self.facts(**{"/srv": fact(2000, 0, 0o40755)})))
        self.assertEqual(self.errs(self.facts(**{"/srv": fact(0, 0, 0o41777)})), [])           # /tmp-like: cannot rename kit
        self.assertTrue(self.errs(self.facts(**{"/srv": fact(0, 0, 0o41777), "/srv/kit": fact(uid=2000)})))

    def test_f1_writable_sys_path_entry_or_absent_entry_under_writable_dir_is_refused(self):
        f = self.facts()
        f["sys_path"] = [{"/usr/lib/py": fact(0, 0), "/usr/lib": fact(0, 0), "/usr": fact(0, 0), "/": fact(0, 0)}]
        self.assertEqual(self.errs(f), [])
        f["sys_path"] = [{"/users/a/site": fact(2000), "/users/a": fact(2000), "/users": fact(0, 0), "/": fact(0, 0)}]
        self.assertTrue(self.errs(f))
        f["sys_path"] = [{"/users/a/missing.zip": None, "/users/a": fact(2000), "/users": fact(0, 0), "/": fact(0, 0)}]
        self.assertTrue(self.errs(f))
        f["sys_path"] = [{"/usr/lib/missing.zip": None, "/usr/lib": fact(0, 0), "/usr": fact(0, 0), "/": fact(0, 0)}]
        self.assertEqual(self.errs(f), [])
        f["sys_path"] = [{"/work/lib": fact(0, 0), "/work": fact(0, 0), "/": fact(0, 0)}]
        self.assertTrue(self.errs(f))                                     # a sys.path entry inside a writable root

    def test_f1_real_install_is_clean_for_a_synthetic_separate_agent(self):
        b = Box()
        try:
            self.assertEqual(pol.deployment_check(b.ctx()), [])
            self.assertTrue(pol.deployment_check(b.ctx(agent={"uid": os.geteuid(), "gids": []})))
            d = b.decide(call("Read", {"file_path": "x.py"}), READ, ctx=b.ctx(agent={"uid": os.geteuid(), "gids": [os.getegid()]}))
            self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)
        finally:
            b.cleanup()

    def test_f1_real_host_facts_only_environment_entries_may_fail(self):
        """The UNPATCHED collector (tests/_deploy.py) sees every sys.path entry and every ancestor of the installation. On this host the
        installation TREE must be clean for a separate agent; an error left may only come from the environment: an ancestor of the
        checkout or a sys.path directory (the hosted CI runner has an agent-writable ancestor, CI run <private-ci-run>). Printed for the record."""
        import _deploy
        f = _deploy.REAL_FACTS(KIT)
        self.assertEqual(len(f["sys_path"]), len([e for e in sys.path if isinstance(e, str)]))
        self.assertTrue(f["ancestors"] and os.path.realpath(KIT) in f["install"])
        errs = pol.deployment_errors(os.path.realpath(KIT), [], AGENT, os.geteuid(), f)
        if errs:
            sys.stderr.write("\nB0F deployment check, real host facts: %r\n" % errs[:5])
        self.assertTrue(all(e.startswith(("sys.path", "installation root: ancestor")) for e in errs), errs)

    def test_f1_decide_fails_closed_on_any_deployment_error(self):
        b = Box()
        try:
            b.put("x.py", "print(1)\n")
            real = pol.deployment_facts

            def tampered(*a, **kw):
                f = real(*a, **kw)
                f["install"][os.path.join(os.path.realpath(KIT), "hashlib.py")] = fact(uid=AGENT["uid"], mode=0o100644)
                return f
            self.assertEqual(b.decide(call("Read", {"file_path": "x.py"}), READ)["reason_code"], "within_policy")   # pass cached
            pol.deployment_cache_clear()
            with mock.patch.object(pol, "deployment_facts", tampered):
                d = b.decide(call("Read", {"file_path": "x.py"}), READ)
                self.assertEqual(b.decide(call("Read", {"file_path": "x.py"}), READ)["reason_code"], "gate_error")  # failure never cached
            self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)
            self.assertEqual(b.decide(call("Read", {"file_path": "x.py"}), READ)["reason_code"], "within_policy")
        finally:
            b.cleanup()


# ================================================================ F2: credential sensitivity by type first
REVIEW_JSON = ('{"password": "Tr0ub4dor&3"}', '{"password": "swordfish"}', '{"password": "abcdefghi"}', '{"passwd": "a8Q!7xR2"}')


class F2ReviewRepro(Base):
    def read(self, rel, grants=READ):
        return self.b.decide(call("Read", {"file_path": rel}), grants)

    def test_f2_review_repro_json_password_read_needs_credentials(self):
        for raw in REVIEW_JSON:
            with self.subTest(raw=raw):
                self.b.put("settings.json", raw)
                d = self.read("settings.json")
                self.assertNotEqual(d["outcome"], "allow", d)
                self.assertIn("credentials", self.read("settings.json", ALL)["capabilities"])

    def test_f2_review_repro_search_over_json_password_needs_credentials(self):
        """B0G #1 b) policy change (docs/autonomy/B0G-DECISIONS.md): a search no longer ASKS for a file sensitive by type only; it
        EXCLUDES it (bound `excludes`, executor contract search_admits). The class stays closed: the file cannot reach the search
        without `credentials`. An explicit search of the file still needs `credentials`."""
        p = self.b.put("conf/settings.json", REVIEW_JSON[0])
        real = os.path.realpath(p)
        for grants in (ALL, SEARCH):
            d = self.b.decide(call("Grep", {"pattern": "x", "path": "conf"}), grants)
            self.assertTrue("credentials" in d["capabilities"] or real in d["excludes"], d)
            self.assertFalse(pol.search_admits(real, d, REG, self.b.ctx()))
        self.assertNotEqual(self.b.decide(call("Grep", {"pattern": "x", "path": "conf/settings.json"}), SEARCH)["outcome"], "allow")

    def test_f2_utf16_and_utf32_passwords_fail_closed(self):
        text = "password=correct-horse-battery-staple\n"
        for enc in ("utf-16-le", "utf-16-be", "utf-16", "utf-32", "utf-32-le"):
            with self.subTest(enc=enc):
                with open(os.path.join(self.b.wd, "notes.txt"), "wb") as f:
                    f.write(text.encode(enc))
                self.assertIn("credentials", self.read("notes.txt", ALL)["capabilities"], enc)
        with open(os.path.join(self.b.wd, "notes.txt"), "wb") as f:
            f.write(codecs.BOM_UTF16_LE + "中文".encode("utf-16-le"))       # no NUL byte, but a UTF-16 BOM
        self.assertIn("credentials", self.read("notes.txt", ALL)["capabilities"])


class F2SensitiveByType(Base):
    CONFIG = ("a.json", "a.JSON", "b.yaml", "b.yml", "c.toml", "d.ini", ".env.local", "e.cfg", "f.conf", "g.properties", "h.xml",
              "i.jsonl", ".bashrc", "noext", "Pipfile", "dir/.hidden/x.py", ".github/x.md", "package-lock.json", "k.lock", "settings.json.bak")
    SAFE = ("x.py", "README.md", "Makefile", "LICENSE", "docs/guide.rst", "src/app.ts", "notes.txt", "VERSION", "x.PY")

    def test_f2_config_like_and_unknown_types_are_sensitive_whatever_the_content(self):
        for rel in self.CONFIG:
            with self.subTest(rel=rel):
                self.b.put(rel, "{}\n")
                self.assertIn("credentials", self.b.decide(call("Read", {"file_path": rel}), ALL)["capabilities"], rel)

    def test_f2_known_safe_types_with_clean_content_stay_within_policy(self):
        for rel in self.SAFE:
            with self.subTest(rel=rel):
                self.b.put(rel, "hello = 1\nprint(hello)\n")
                self.assertEqual(self.b.decide(call("Read", {"file_path": rel}), READ)["reason_code"], "within_policy", rel)

    def test_f2_type_rule_applies_to_search_and_resolved_targets(self):
        self.b.put("src/a.py", "x = 1\n")
        self.assertEqual(self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), SEARCH)["reason_code"], "within_policy")
        y = os.path.realpath(self.b.put("src/b.yaml", "k: v\n"))
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), ALL)     # B0G #1 b): excluded instead of asked
        self.assertTrue("credentials" in d["capabilities"] or y in d["excludes"], d)
        self.assertFalse(pol.search_admits(y, d, REG, self.b.ctx()))
        self.assertIn("credentials", self.b.decide(call("Grep", {"pattern": "x", "path": "src/b.yaml"}), ALL)["capabilities"])
        self.b.put("real.json", "{}")
        os.symlink("real.json", os.path.join(self.b.wd, "alias.py"))
        self.assertIn("credentials", self.b.decide(call("Read", {"file_path": "alias.py"}), ALL)["capabilities"])

    def test_f2_writes_keep_the_path_rule_only(self):
        self.assertEqual(self.b.decide(call("Write", {"file_path": "package.json", "content": "{}"}), {"write_workdir"})["reason_code"],
                         "within_policy")
        self.assertIn("credentials", self.b.decide(call("Write", {"file_path": ".env", "content": "A=1"}), ALL)["capabilities"])

    def test_f2_known_safe_set_is_policy_data(self):
        st = REG["confinement"]["credentials"]["safe_types"]
        ext = set(st["safe_extensions"])
        self.assertFalse(ext & {"json", "yaml", "yml", "toml", "ini", "env", "cfg", "conf", "properties", "xml", "jsonl", "lock", "txt.bak"})
        self.assertTrue({"py", "md"} <= ext)
        keys = set(REG["confinement"]["credentials"]["sensitive_keys"])
        self.assertTrue({"password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "private_key", "credential", "auth",
                         "bearer"} <= keys)
        bad = json.loads(json.dumps(REG))
        bad["confinement"]["credentials"]["safe_types"]["safe_extensions"].append(".py")
        self.assertTrue(pol.registry_errors(bad))
        bad = json.loads(json.dumps(REG))
        del bad["confinement"]["credentials"]["sensitive_keys"]
        self.assertTrue(pol.registry_errors(bad))


class F2StructuredSecondLayer(Base):
    """Content of KNOWN-SAFE types (here .txt/.py/.md) is still scanned: bounded JSON, dotenv, INI, simple YAML and code assignments."""
    HITS = {
        "json_nested": '{"a": {"b": [{"x": 1}, {"Password": "Tr0ub4dor&3"}]}}',
        "json_array_of_objects": '[{"user": "u"}, {"api_key": "abc"}]',
        "json_unicode_escape_key": '{"\\u0070assword": "swordfish"}',
        "json_duplicate_keys": '{"password": "swordfish", "password": ""}',
        "json_camel": '{"clientSecret": "x1"}',
        "json_compact": '{"passwd":"a8Q!7xR2"}',
        "dotenv_export": 'export API_KEY=abc123\n',
        "dotenv_quoted": 'DB_PASSWORD="two words"\n',
        "ini": '[db]\nhost = h\npassword = hunter22\n',
        "yaml": 'db:\n  host: h\n  password: hunter22\n',
        "yaml_quoted_key": "'secret': x\n",
        "code_dict": 'cfg = {"password": "Tr0ub4dor&3"}\n',
        "code_dict_escaped": 'cfg = {"\\u0070assword": "Tr0ub4dor&3"}\n',
        "code_assign": 'client_secret = "x"\n',
        "auth_header": 'auth_token: abc\n',
        "bearer": 'Bearer: abc\n',
        "private_key": 'privateKey = "k"\n',
        "url_userinfo": 'db = "postgres://u:hunter2@h/db"\n',         # B0G #5 (was F2ResidualRisk.innocent_key)
    }
    MISSES = {
        "empty_value_yaml": "password:\n",
        "author_is_not_auth": "author: Jane\n",
        "tokens_is_not_token": "tokens = 3\n",
        "prose": "Never type a password into a form.\n",
    }

    def hit(self, text, rel="notes.txt"):
        self.b.put(rel, text)
        return "credentials" in self.b.decide(call("Read", {"file_path": rel}), ALL)["capabilities"]

    def test_f2_structured_fixtures_are_detected_in_known_safe_types(self):
        for name, text in self.HITS.items():
            with self.subTest(name=name):
                self.assertTrue(self.hit(text), name)

    def test_f2_structured_negatives_do_not_nag(self):
        for name, text in self.MISSES.items():
            with self.subTest(name=name):
                self.assertFalse(self.hit(text), name)

    def test_f2_structured_layer_also_feeds_search(self):
        self.b.put("src/app.py", 'cfg = {"password": "Tr0ub4dor&3"}\n')
        # B0H #1: a content hit in a member is excluded and refused; as the explicit target it still asks
        self.assertTrue(withheld(self.b, self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), ALL), "src/app.py"))
        self.assertIn("credentials", self.b.decide(call("Grep", {"pattern": "x", "path": "src/app.py"}), ALL)["capabilities"])

    def test_f2_deep_json_is_a_hit_not_a_crash(self):
        self.assertTrue(self.hit("[" * 100000 + "]" * 100000))


class F2ResidualRisk(Base):
    """The gate does NOT claim to catch every credential (B0F-DECISIONS.md F2 "Residual risk"). These forms in a known-safe type are
    NOT detected today. If one starts being detected, move it to F2StructuredSecondLayer AND update the documented list."""
    RESIDUAL = {
        "base64": 'BLOB = "cGFzc3dvcmQ9aHVudGVyMg=="\n',
        "innocent_key": 'db = "hunter2-correct-horse"\n',            # B0G #5: the URL-userinfo form is detected now (moved)
        "runtime_key": 'cfg["pass" + "word"] = "hunter22"\n',
        "split_value": 'pw = (\n    "hun"\n    "ter2")\n',
    }

    def test_f2_gate_does_not_claim_complete_credential_detection(self):
        for name, text in self.RESIDUAL.items():
            with self.subTest(name=name):
                self.b.put("app.py", text)
                self.assertEqual(self.b.decide(call("Read", {"file_path": "app.py"}), READ)["reason_code"], "within_policy", name)
        doc = open(os.path.join(KIT, "docs", "autonomy", "B0F-DECISIONS.md"), encoding="utf-8").read()
        self.assertIn("Residual risk", doc)
        for word in ("base64", "innocent key", "split across lines"):
            self.assertIn(word, doc)


# ================================================================ F3: context and capability set bound into the approval
class F3ReviewRepro(Base):
    def test_f3_review_repro_roots_change_voids_approval(self):
        c = call("Write", {"file_path": ".env.review-fixture", "content": "PASSWORD=abcdefghijk"})
        old = self.b.ctx(roots=dict(self.b.ctx()["roots"], log=[], checkpoint=[], agent_config=[]))
        new = self.b.ctx(roots=dict(self.b.ctx()["roots"], log=[], checkpoint=[], agent_config=[self.b.wd]))
        self.assertNotEqual(self.b.fp(c, ctx=old), self.b.fp(c, ctx=new))
        state = approve(self.b, c, ctx=old)
        grants = {"write_workdir", "credentials", "permission_edit"}
        self.assertEqual(self.b.decide(c, grants, state=state, ctx=old)["reason_code"], "human_approved")
        d = self.b.decide(c, grants, state=state, ctx=new)
        self.assertIn("permission_edit", d["capabilities"])
        self.assertNotEqual(d["reason_code"], "human_approved", d)


class F3ContextFields(Base):
    def test_f3_every_bound_ctx_field_changes_the_fingerprint(self):
        c = call("Write", {"file_path": "a.py", "content": "x"})
        base = self.b.fp(c)
        other = os.path.join(self.b.root, "other")
        os.makedirs(other)
        variants = {"executor": self.b.ctx(executor="other"), "workdir": self.b.ctx(workdir=other),
                    "roots.log": self.b.ctx(roots=dict(self.b.ctx()["roots"], log=other)),
                    "roots.checkpoint": self.b.ctx(roots=dict(self.b.ctx()["roots"], checkpoint=other)),
                    "roots.agent_config": self.b.ctx(roots=dict(self.b.ctx()["roots"], agent_config=[self.b.cfg, other])),
                    "roots.evidence": self.b.ctx(roots=dict(self.b.ctx()["roots"], evidence=other)),
                    "agent.uid": self.b.ctx(agent={"uid": 65533, "gids": [65534]}),
                    "agent.gids": self.b.ctx(agent={"uid": 65534, "gids": [65534, 4242]})}
        self.assertEqual(set(pol.CTX_BOUND), {"executor", "workdir", "roots", "agent"})
        for name, ctx in variants.items():
            with self.subTest(field=name):
                self.assertNotEqual(self.b.fp(c, ctx=ctx), base, name)
        same = self.b.ctx(roots=dict(self.b.ctx()["roots"], agent_config=[self.b.cfg, self.b.cfg]))
        self.assertEqual(self.b.fp(c, ctx=same), base)                    # canonical: duplicates/order do not matter

    def test_f3_every_ctx_field_the_code_reads_is_declared(self):
        declared = set(pol.CTX_BOUND) | set(pol.CTX_UNBOUND)
        rx = re.compile(r"""\bctx(?:\[\s*["']([a-z_]+)["']\s*\]|\.get\(\s*["']([a-z_]+)["'])""")
        used = set()
        for mod in ("autonomy_policy.py", "autonomy_gate.py"):
            src = open(os.path.join(KIT, "core", mod), encoding="utf-8").read()
            used |= {a or b for a, b in rx.findall(src)}
        self.assertTrue({"executor", "workdir", "roots", "agent"} <= used, used)
        self.assertEqual(used - declared, set(), "a ctx field is read but neither bound nor listed in CTX_UNBOUND")
        self.assertFalse(set(pol.CTX_BOUND) & set(pol.CTX_UNBOUND))

    def test_f3_an_undeclared_ctx_field_is_refused(self):
        d = self.b.decide(call("Read", {"file_path": "a.py"}), READ, ctx=self.b.ctx(sandbox="none"))
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), d)


class F3CapabilitySetInApproval(Base):
    G = {"write_workdir", "credentials", "permission_edit"}

    def test_f3_approval_without_or_with_other_capabilities_is_void(self):
        c = call("Write", {"file_path": ".env.x", "content": "A=1"})
        ok = approve(self.b, c)
        self.assertEqual(self.b.decide(c, self.G, state=ok)["reason_code"], "human_approved")
        (key, entry), = ok.items()
        for stored in (None, ["credentials"], ["credentials", "permission_edit", "write_workdir"], "credentials,write_workdir"):
            with self.subTest(stored=stored):
                e = {k: v for k, v in entry.items() if k != "capabilities"}
                if stored is not None:
                    e["capabilities"] = stored
                self.assertEqual(self.b.decide(c, self.G, state={key: e})["reason_code"], "rule.credentials")

    def test_f3_capability_change_without_fingerprint_change_voids_approval(self):
        p = self.b.put("x.env", "A=1\n")
        c = call("Write", {"file_path": "x.env", "content": "A=2"})
        state = approve(self.b, c)
        fp = self.b.fp(c)
        os.link(p, os.path.join(self.b.root, "second-name"))              # link count 2 -> permission_edit; descriptor unchanged
        self.assertEqual(self.b.fp(c), fp)
        d = self.b.decide(c, self.G, state=state)
        self.assertIn("permission_edit", d["capabilities"])
        self.assertNotEqual(d["reason_code"], "human_approved", d)

    def test_f3_gate_stores_the_capability_set_on_open_and_consume(self):
        c = call("Write", {"file_path": ".env.x", "content": "A=1"})
        state = {}
        d = self.b.gate(c, self.G, state)[0]
        self.assertEqual(d["reason_code"], "rule.credentials")
        (key, entry), = state.items()
        self.assertEqual((entry["status"], entry["capabilities"]), ("open", ["credentials", "write_workdir"]))
        state[key] = dict(entry, status="answered", answer="approve")
        d = self.b.gate(c, self.G, state, step="s2")[0]
        self.assertEqual(d["reason_code"], "human_approved")
        self.assertEqual((state[key]["status"], state[key]["capabilities"]), ("consumed", ["credentials", "write_workdir"]))
        retry = dict(c, idempotency_key=d["execution_id"])
        self.assertEqual(self.b.decide(retry, self.G, state=state)["reason_code"], "human_approved")
        state[key] = dict(state[key], capabilities=["credentials"])
        self.assertNotEqual(self.b.decide(retry, self.G, state=state)["reason_code"], "human_approved")
        self.assertEqual(self.b.verify(), [])


if __name__ == "__main__":
    unittest.main()
