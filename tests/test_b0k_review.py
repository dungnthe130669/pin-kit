"""b0k: regression tests for review pass 9 of the autonomy gate (target 0.25.10; docs/autonomy/B0K-DECISIONS.md).

#1 an approved explicit search target replaced by a hardlink, or an approved directory replaced by a hardlinked file, is refused.
#2 the code key/value parser fails closed on unterminated openers, too many openers, `{` openers, Go `[]T{`, implicit concatenation and
an escaped triple-quote close (one named row per R9 probe form p01-p18). #4 an approved outside search admits and lists its members.
#5 EPERM counts as unreadable. #6/#8 a tampered or absent `search_reals` admits nothing. #7 the question states exclusions by class.
Mock/synthetic only: no network, no real secret, every created file lives in a temp dir."""
import errno, json, os, shutil, sys, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import REG, call  # noqa: E402
from test_b0i_review import CR, CRED_SEARCH, READ, SEARCH, SearchBase, approved  # noqa: E402
from core import autonomy_gate as gate, autonomy_policy as pol  # noqa: E402

OUTSIDE = REG["confinement"]["outside_capability"]["search"]
LONG = "correcthorsebatterystaple"


# ================================================================ #1 hardlink / directory replacement of an approved explicit target
class K1HardlinkedTarget(SearchBase):
    def test_1_review_repro_s1_target_replaced_by_a_hardlink_is_refused(self):
        self.b.put("notes/token.md", "plain words\n")
        self.b.put("other/api_key.md", "other words\n")
        d = approved(self.b.decide(call("Grep", {"pattern": "x", "path": "notes/token.md"}), CRED_SEARCH))
        self.assertTrue(pol.search_admits(self.wdp("notes/token.md"), d, REG, self.b.ctx()), "control: the approved target")
        os.unlink(self.wdp("notes/token.md"))
        os.link(self.wdp("other/api_key.md"), self.wdp("notes/token.md"))
        self.assertFalse(pol.search_admits(self.wdp("notes/token.md"), d, REG, self.b.ctx()))
        self.assertEqual(pol.search_file_list(d, REG, self.b.ctx()), [])

    def test_1_review_repro_s2_directory_replaced_by_a_hardlinked_file_is_refused(self):
        self.b.put("secrets/a.md", "hi\n")
        self.b.put("cfg/prod.json", '{"x": 1}')
        d = approved(self.b.decide(call("Grep", {"pattern": "x", "path": "secrets"}), CRED_SEARCH))
        shutil.rmtree(self.wdp("secrets"))
        os.link(self.wdp("cfg/prod.json"), self.wdp("secrets"))
        self.assertFalse(pol.search_admits(self.wdp("secrets"), d, REG, self.b.ctx()))
        self.assertNotIn(self.wdp("secrets"), pol.search_file_list(d, REG, self.b.ctx()))

    def test_1_search_reals_holds_explicit_file_targets_only(self):
        self.b.put("secrets/a.md", "hi\n")
        self.b.put("notes/token.md", "plain words\n")
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "secrets"}), CRED_SEARCH)
        self.assertEqual(d["search_reals"], [], d)
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "notes/token.md"}), CRED_SEARCH)
        self.assertEqual(d["search_reals"], [self.wdp("notes/token.md")], d)


# ================================================================ #2 parser forms (R9 probes); one named row each
# (name, file, text, expected outcome of a Read with read_workdir only). "deny" = asks for credentials (fail closed).
PROBES = [
    ("p01_five_openers", "p01.py", 'token = ((((("%s")))))\n' % LONG, "deny"),
    ("p02_list_element_on_next_line", "p02.py", 'API_KEY = [\n    "%s",\n]\n' % LONG, "deny"),
    ("p02_as_written_plural_key_RESIDUAL", "p02b.py", 'API_KEYS = [\n    "%s",\n]\n' % LONG, "allow"),
    ("p03_dict_literal", "p03.py", 'token = {"v": "%s"}\n' % LONG, "deny"),
    ("p04_paren_implicit_concatenation", "p04.py", 'secret = ("ab" "%s")\n' % LONG, "deny"),
    ("p05_escaped_triple_close", "p05.py", 'TOKEN = """ab\\"""%s"""\n' % LONG, "deny"),
    ("p06_triple_implicit_concatenation", "p06.py", "token = '''ab''' '''%s'''\n" % LONG, "deny"),
    ("p07_tuple_short_first_element_RESIDUAL", "p07.py", "token = ('ab', '%s')\n" % LONG, "allow"),
    ("p08_conditional_RESIDUAL", "p08.py", 'token = "x" if DEBUG else "%s"\n' % LONG, "allow"),
    ("p09_csharp_raw_triple", "p09.cs", 'var token = @"""%s""";\n' % LONG, "deny"),
    ("p10_set_literal", "p10.py", 'token = {"%s"}\n' % LONG, "deny"),
    ("p11_reconstructed_js_comment_after_opener", "p11.js", 'const token = [  // the key\n  "%s"];\n' % LONG, "deny"),
    ("p12_js_object_list_value", "p12.js", 'const cfg = { apiKey: ["%s"] };\n' % LONG, "deny"),
    ("p13_go_slice_composite_literal", "p13.go", 'token := []string{"%s"}\n' % LONG, "deny"),
    ("p14_rust_vec_macro_RESIDUAL", "p14.rs", 'let token = vec!["%s"];\n' % LONG, "allow"),
    ("p15_kotlin_listof_RESIDUAL", "p15.kt", 'val token = listOf("%s")\n' % LONG, "allow"),
    ("p16_reconstructed_paren_element_on_next_line", "p16.py", 'secret = (\n    "%s"\n)\n' % LONG, "deny"),
    ("p17_comment_after_opener", "p17.py", 'token = (  # comment\n  "%s")\n' % LONG, "deny"),
    ("p18_raw_bytes_tuple", "p18.py", "token = (rb'%s',)\n" % LONG, "deny"),
]


class K2ParserProbes(SearchBase):
    def test_2_review_repro_each_probe_form(self):
        for name, rel, text, want in PROBES:
            with self.subTest(probe=name):
                self.b.put(rel, text)
                d = self.b.decide(call("Read", {"file_path": rel}), READ)
                exp = ("deny", "outside_grant") if want == "deny" else ("allow", "within_policy")
                self.assertEqual((d["outcome"], d["reason_code"]), exp, (name, d["outcome"], d["reason_code"]))

    def test_2_unit_opener_count_and_closed_shapes(self):
        """Up to _OPENERS_MAX openers the first element decides; past it, fail closed. Empty literals stay benign."""
        self.assertEqual(pol._OPENERS_MAX, 4)
        for v, want in ((' (((("ab"))))', False), (' ((((("ab")))))', True), (' [("abc", 1)]', False), (" {}", False),
                        (" []", False), (" ()", False), (" (", True), (" [  # c", True), (" ( // c", True), (" [ /* c */", True),
                        (' {"v": 1}', True), (' []string{"ab"}', True), (" []string{}", False), (' [4]int{1}', True),
                        (' "ab" "cd"', True), (' "abcdef"', True), (' "ab"', False), (' "ab", "cdefgh"', False),
                        (' """ab\\"""', True), (' """abcdef"""', True), (' """ab"""', False)):
            with self.subTest(v=v):
                self.assertIs(pol._code_value(v), want, v)

    def test_2_probe_forms_are_withheld_as_search_members(self):
        for name, rel, text, want in PROBES:
            self.b.put("src/" + rel, text)
        self.b.put("src/clean.py", "x = 1\n")
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), SEARCH)
        self.assertEqual(d["reason_code"], "within_policy", d)
        a = approved(d)
        for name, rel, text, want in PROBES:
            with self.subTest(probe=name):
                self.assertIs(pol.search_admits(self.wdp("src/" + rel), a, REG, self.b.ctx()), want == "allow", name)
        self.assertTrue(pol.search_admits(self.wdp("src/clean.py"), a, REG, self.b.ctx()))


# ================================================================ #4 approved outside search: members admitted and listed
class K4OutsideTarget(SearchBase):
    def test_4_outward_target_with_outside_granted_lists_its_members(self):
        out = os.path.join(self.b.root, "outside")
        os.makedirs(os.path.join(out, "sub"))
        for rel in ("o.py", "sub/p.py"):
            with open(os.path.join(out, rel), "w") as f:
                f.write("x = 1\n")
        os.symlink(out, self.wdp("ext"))
        d = self.b.decide(call("Grep", {"pattern": "x", "path": "ext"}), SEARCH | {OUTSIDE})
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), d)
        self.assertEqual(d["excludes"], [], "an approved outside search withholds nothing here")
        ro = os.path.realpath(out)
        files = pol.search_file_list(d, REG, self.b.ctx())
        self.assertEqual(files, [os.path.join(ro, "o.py"), os.path.join(ro, "sub/p.py")])
        for p in files:
            self.assertTrue(pol.search_admits(p, d, REG, self.b.ctx()), p)


# ================================================================ #5 EPERM is unreadable, not an error
class K5Eperm(SearchBase):
    def test_5_eperm_member_is_sensitive_not_raised(self):
        p = self.b.put("src/a.py", "x = 1\n")
        with mock.patch.object(pol, "_content_hit", side_effect=OSError(errno.EPERM, "EPERM")):
            self.assertTrue(pol._member_sensitive(p, p, [os.path.realpath(self.b.wd)], CR))

    def test_5_eperm_member_is_withheld_from_a_search(self):
        self.b.put("src/a.py", "x = 1\n")
        self.b.put("src/z.py", "x = 2\n")
        real = pol._content_hit

        def hit(path, *a, **kw):
            if path.endswith("z.py"):
                raise OSError(errno.EPERM, "EPERM")
            return real(path, *a, **kw)
        with mock.patch.object(pol, "_content_hit", hit):
            d = self.b.decide(call("Grep", {"pattern": "x", "path": "src"}), SEARCH)
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), d)
        self.assertIn(self.wdp("src/z.py"), d["excludes"])


# ================================================================ #6 / #8 tampered or absent search_reals admits nothing
class K6TamperedReals(SearchBase):
    def test_6_tampered_or_absent_search_reals_admit_nothing(self):
        self.b.put("notes/token.md", "plain words\n")
        self.b.put("notes/other.md", "other\n")
        d = approved(self.b.decide(call("Grep", {"pattern": "x", "path": "notes/token.md"}), CRED_SEARCH))
        target = self.wdp("notes/token.md")
        self.assertTrue(pol.search_admits(target, d, REG, self.b.ctx()), "control")
        variants = {
            "absent_key": {k: v for k, v in d.items() if k != "search_reals"},
            "empty_list": dict(d, search_reals=[]),
            "none": dict(d, search_reals=None),
            "string_not_list": dict(d, search_reals=target),
            "other_path": dict(d, search_reals=[self.wdp("notes/other.md")]),
            "non_string_entries": dict(d, search_reals=[1, None, {"p": target}]),
        }
        for name, dd in variants.items():
            with self.subTest(variant=name):
                self.assertFalse(pol.search_admits(target, dd, REG, self.b.ctx()), name)
                self.assertEqual(pol.search_file_list(dd, REG, self.b.ctx()), [], name)

    def test_6_contract_is_stated_in_aut50(self):
        with open(os.path.join(KIT, "docs", "BACKLOG.md"), encoding="utf-8") as f:
            txt = f.read()
        row = next(line for line in txt.splitlines() if line.startswith("| AUT-50 |"))
        self.assertIn("unmodified", row)


# ================================================================ #7 exclusions by class in the question, no excluded path
class K7ExcludeClasses(SearchBase):
    def test_7_review_repro_question_states_counts_per_class_and_no_path(self):
        if os.geteuid() == 0:
            self.skipTest("root reads mode-000 files")
        self.b.put("src/a.py", "x = 1\n")
        self.b.put("src/conf.json", '{"x": 1}')                       # secret: type outside the safe set
        z = self.b.put("src/z.py", "x = 2\n")                          # unreadable
        os.makedirs(self.wdp("venv/bin"))
        os.symlink("/usr/bin/python3", self.wdp("venv/bin/python"))   # outside
        os.chmod(z, 0)
        try:
            d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
        finally:
            os.chmod(z, 0o644)
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), d)
        self.assertIn("exclude_counts", d)
        counts = d["exclude_counts"]
        self.assertEqual(sum(counts.values()), len(d["excludes"]), counts)
        self.assertEqual(counts["unreadable"], 1, counts)               # lexical == resolved: one entry
        self.assertEqual(counts["outside"], 2, counts)                  # lexical link + resolved outside path
        self.assertGreaterEqual(counts["secret"], 1, counts)
        q = gate._question(dict(d, rule_id="deny.credentials", reason_code="rule.credentials", fingerprint="f" * 64), "item-1")
        for cls in ("secret", "outside", "unreadable", "pruned"):
            self.assertIn("%s: %d" % (cls, counts.get(cls, 0)), q)
        for p in d["excludes"]:
            self.assertNotIn(p, q, "no excluded path in the question")
        self.assertNotIn("z.py", q)
        self.assertNotIn("conf.json", q)

    def test_7_pruned_prefix_has_its_own_class(self):
        from test_b0i_review import write_local
        self.b.put("src/a.py", "x = 1\n")
        self.b.put("node_modules/m/i.js", "x = 1\n")
        p = write_local(self.b, [])
        with open(p) as f:
            doc = json.load(f)
        doc["repos"][os.path.realpath(self.b.wd)]["search_prune"] = ["node_modules/"]
        with open(p, "w") as f:
            json.dump(doc, f)
        d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
        self.assertEqual(d["reason_code"], "within_policy", d)
        self.assertIn("exclude_counts", d)
        self.assertEqual(d["exclude_counts"].get("pruned"), 1, d["exclude_counts"])
        self.assertEqual(d["exclude_counts"].get("secret", 0), 0, d["exclude_counts"])

    def test_7_counts_are_in_the_record_action(self):
        self.b.put(".env", "A=1\n")
        self.b.put("src/a.py", "x = 1\n")
        d = self.b.decide(call("Grep", {"pattern": "x"}), SEARCH)
        self.assertIn("exclude_counts", d)
        self.assertIn("exclude_counts", d["action"])
        self.assertEqual(d["action"]["exclude_counts"], d["exclude_counts"])


# ================================================================ docs
class B0KDocs(unittest.TestCase):
    def test_decision_doc_is_written_and_claims_no_independence(self):
        with open(os.path.join(KIT, "docs", "autonomy", "B0K-DECISIONS.md"), encoding="utf-8") as f:
            doc = f.read()
        missing = [w for w in ("_multiply_linked", "exclude_counts", "AUT-45", "AUT-56", "Failing-before evidence",
                               "Nag measurement (results)", "Mutation results", "Regression table (results)",
                               "Review-readiness table (passes 1-9)") if w not in doc]
        self.assertEqual(missing, [])
        self.assertNotRegex(doc, r"(?i)independent (other-vendor|vendor) review (was|is) (done|performed)")
        self.assertNotRegex(doc, r"(?i)target (is )?met")


if __name__ == "__main__":
    unittest.main()
