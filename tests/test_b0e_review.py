"""b0e: regression tests for the fourth independent review of the autonomy gate (target 0.25.4; docs/autonomy/B0E-DECISIONS.md).

Finding (HIGH): an approval of `python3 -m unittest test_alias`, where `test_alias.py` is a symlink to a file OUTSIDE the workdir, survived
a change of the symlink's referent (the tree binding recorded the link text). This was the fourth round of one class: "bind an approval
to the code a shell command will execute from the workdir". The decision (E0) is to stop doing that: no default executable profile may
run workdir code, so `python3 -m unittest` in any operand form is `unbindable_action`, and the registry validator refuses any profile
whose executable is not a pure reader. cat/ls/wc on symlinks bind the REFERENT (E1). Mock/synthetic only, no network; no test code of
the fixture is ever executed."""
import copy, os, shutil, sys, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import ALL, REG, approve, call  # noqa: E402
from test_b0d_review import ShellBase, reg_with  # noqa: E402
from core import autonomy_policy as pol  # noqa: E402

READ_GRANTS = {"read_workdir", "search_workdir"}
UNITTEST_FORMS = ("python3 -m unittest", "python3 -m unittest test_alias", "python3 -m unittest test_alias.py",
                  "python3 -m unittest pkg.test_alias", "python3 -m unittest pkg.test_alias.T.test_a", "python3 -m unittest pkg/test_alias.py",
                  "python3 -m unittest discover", "python3 -m unittest -v test_alias", "python3 -m unittest -k test_a test_alias",
                  "python3 -m unittest -- test_alias", "python3 -m unittest -b -f -q test_alias")
# executables that can run code named by (or found next to) their arguments: interpreters, shells, build/test drivers, program-text
# tools. The invariant must refuse every one of them however its profile is spelled (not a list the policy relies on: the validator
# uses an allowlist, this is only the probe set).
CODE_RUNNERS = ("python3", "python", "perl", "ruby", "node", "sh", "bash", "dash", "awk", "gawk", "sed", "make", "git", "env", "xargs",
                "find", "npm", "pytest", "tox", "busybox", "vim", "less", "tar")


class E0SymlinkReferentRepro(ShellBase):
    """Sol pass 4, alert 1, exact form: real symlink, real fingerprint, the referent changes, the link text does not."""

    def setUp(self):
        super().setUp()
        self.out = os.path.join(self.b.root, "shared")
        os.makedirs(self.out)
        self.impl = os.path.join(self.out, "test_impl.py")
        with open(self.impl, "w") as f:
            f.write("import unittest\nclass T(unittest.TestCase):\n    def test_a(self): pass\n")
        os.symlink(os.path.relpath(self.impl, self.b.wd), os.path.join(self.b.wd, "test_alias.py"))

    def test_e0_review_repro_symlink_referent_change(self):
        c = call("Bash", {"command": "python3 -m unittest test_alias"})
        state = approve(self.b, c)
        with open(self.impl, "a") as f:
            f.write("raise SystemExit('changed after approval')\n")
        d = self.b.decide(c, ALL, REG, state)
        self.assertNotEqual(d["reason_code"], "human_approved", d)
        self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "unbindable_action"), d)

    def test_e0_review_repro_through_gate_is_not_consumed_as_an_approval(self):
        c = call("Bash", {"command": "python3 -m unittest test_alias"})
        state = approve(self.b, c)
        with open(self.impl, "a") as f:
            f.write("X = 2\n")
        d = self.b.gate(c, ALL, state)[0]
        self.assertEqual(d["reason_code"], "unbindable_action", d)
        self.assertEqual(self.b.verify(), [])

    def test_e0_every_unittest_operand_form_is_unbindable(self):
        os.makedirs(os.path.join(self.b.wd, "pkg"))
        os.symlink(self.impl, os.path.join(self.b.wd, "pkg", "test_alias.py"))
        for cmd in UNITTEST_FORMS:
            with self.subTest(cmd=cmd):
                self.assertEqual(self.reason(cmd), "unbindable_action", cmd)
                self.assertFalse(self.stale_reuse(cmd, "pkg/helper.py", "X = 1\n", "X = 2\n"), cmd)


class E0NoCodeRunningProfiles(ShellBase):
    """The class cannot return through a new profile: the validator refuses any profile whose executable is not a pure reader."""

    def test_e0_default_profiles_are_exactly_the_pure_readers(self):
        p = REG["exec_profiles"]["profiles"]
        self.assertEqual(set(p), {"cat", "ls", "wc"})
        self.assertEqual(pol.registry_errors(REG), [])
        self.assertTrue(set(p) <= pol.PURE_READERS)
        for name, prof in p.items():
            with self.subTest(name=name):
                self.assertIn(prof["operands"], ("paths", "none"))
                self.assertEqual(set(prof), {"flags", "forbidden", "operands", "verified"})

    def test_e0_validator_refuses_every_code_runner_profile(self):
        base = copy.deepcopy(REG["exec_profiles"]["profiles"]["cat"])
        for name in CODE_RUNNERS:
            with self.subTest(name=name):
                prof = copy.deepcopy(base)
                errs = pol.registry_errors(reg_with(lambda r: r["exec_profiles"]["profiles"].__setitem__(name, prof)))
                self.assertNotEqual(errs, [], name)

    def test_e0_validator_refuses_a_reader_name_that_resolves_to_a_code_runner(self):
        # B0D's `real` pattern let a profile name resolve to another basename (python3 -> python3.12); it is gone: the resolved basename
        # must BE the profile name, so a `real` key that would admit python3 behind `cat` is itself a validator error
        errs = pol.registry_errors(reg_with(lambda r: r["exec_profiles"]["profiles"]["cat"].__setitem__("real", "^(cat|python3.*)$")))
        self.assertNotEqual(errs, [])

    def test_e0_validator_refuses_tree_binding_and_test_id_operands(self):
        for k, v in (("bind", "workdir_tree"), ("bind", "inputs"), ("prefix", ["-m", "unittest"]), ("operands", "test_ids")):
            with self.subTest(k=k, v=v):
                errs = pol.registry_errors(reg_with(lambda r: r["exec_profiles"]["profiles"]["cat"].__setitem__(k, v)))
                self.assertNotEqual(errs, [], (k, v))

    def test_e0_dead_tree_binding_is_gone(self):
        for attr in ("_tree", "BIND_KINDS", "_TEST_ID", "_TEST_PATH"):
            self.assertFalse(hasattr(pol, attr), attr)
        self.assertNotIn("test_ids", pol.OPERAND_KINDS)

    def test_e0_resolved_executable_must_be_a_pure_reader(self):
        tmp = os.path.join(self.b.root, "bin")
        os.makedirs(tmp)
        py = os.path.realpath(sys.executable)
        os.symlink(py, os.path.join(tmp, "cat"))
        r = reg_with(lambda r: r["exec_profiles"].__setitem__("search_dirs", [tmp]))
        self.b.put("a.txt", "x\n")
        self.assertEqual(self.reason("cat a.txt", r), "unbindable_action")       # `cat` here would really be python
        os.unlink(os.path.join(tmp, "cat"))
        os.symlink(os.path.realpath("/usr/bin/cat"), os.path.join(tmp, "cat"))
        self.assertNotEqual(self.reason("cat a.txt", r), "unbindable_action")    # the real reader through a symlink: still bindable


class E1ReaderSymlinks(ShellBase):
    """cat/ls/wc operands that are symlinks (inside -> inside, inside -> outside, dangling, directory component) bind the REFERENT:
    content, identity and resolved path. Raw shell stays unbounded, so it also needs every grant (read outside, credentials)."""

    def setUp(self):
        super().setUp()
        self.out = os.path.join(self.b.root, "outside")
        os.makedirs(self.out)
        self.b.put("inside.txt", "one\n")
        self.b.put("inside2.txt", "one\n")
        self.write(os.path.join(self.out, "o.txt"), "one\n")
        os.symlink(os.path.join(self.b.wd, "inside.txt"), os.path.join(self.b.wd, "in_link"))
        os.symlink(os.path.join(self.out, "o.txt"), os.path.join(self.b.wd, "out_link"))
        os.symlink(self.out, os.path.join(self.b.wd, "out_dir"))
        os.symlink(os.path.join(self.out, "later.txt"), os.path.join(self.b.wd, "dangling"))

    @staticmethod
    def write(p, text, mode="w"):
        with open(p, mode) as f:
            f.write(text)

    def survives(self, cmd, change):
        c = call("Bash", {"command": cmd})
        state = approve(self.b, c)
        change()
        return self.b.decide(c, ALL, REG, state)["reason_code"] == "human_approved"

    def test_e1_referent_content_change_breaks_the_approval(self):
        cases = (("in_link", os.path.join(self.b.wd, "inside.txt")), ("out_link", os.path.join(self.out, "o.txt")),
                 ("out_dir/o.txt", os.path.join(self.out, "o.txt")))
        for prog in ("cat", "cat -n", "cat --", "wc -l", "wc", "ls -l"):
            for op, referent in cases:
                cmd = "%s %s" % (prog, op)
                with self.subTest(cmd=cmd):
                    self.assertTrue(self.bindable(cmd), cmd)
                    self.assertFalse(self.survives(cmd, lambda: self.write(referent, "two\n", "a")), cmd)

    def test_e1_binding_names_the_referent(self):
        d = self.b.decide(call("Bash", {"command": "cat out_link in_link"}), ALL)
        paths = [i["path"] for i in d["inputs"]]
        self.assertIn(os.path.realpath(os.path.join(self.out, "o.txt")), paths)
        self.assertIn(os.path.realpath(os.path.join(self.b.wd, "inside.txt")), paths)
        self.assertNotIn(os.path.join(self.b.wd, "out_link"), paths)
        for i in d["inputs"]:
            self.assertIsNotNone(i["sha256"], i)

    def test_e1_retargeting_the_link_breaks_the_approval_even_with_equal_content(self):
        def retarget():
            os.unlink(os.path.join(self.b.wd, "in_link"))
            os.symlink(os.path.join(self.b.wd, "inside2.txt"), os.path.join(self.b.wd, "in_link"))
        for cmd in ("cat in_link", "wc -c in_link", "ls -l in_link"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.survives(cmd, retarget), cmd)
                os.unlink(os.path.join(self.b.wd, "in_link"))
                os.symlink(os.path.join(self.b.wd, "inside.txt"), os.path.join(self.b.wd, "in_link"))

    def test_e1_dangling_link_that_later_resolves_breaks_the_approval(self):
        for cmd in ("cat dangling", "wc dangling"):
            with self.subTest(cmd=cmd):
                p = os.path.join(self.out, "later.txt")
                self.assertFalse(self.survives(cmd, lambda: self.write(p, "now here\n")), cmd)
                os.unlink(p)

    def test_e1_directory_link_retarget_breaks_ls(self):
        other = os.path.join(self.b.root, "other")
        os.makedirs(other)

        def retarget():
            os.unlink(os.path.join(self.b.wd, "out_dir"))
            os.symlink(other, os.path.join(self.b.wd, "out_dir"))
        self.assertFalse(self.survives("ls -l out_dir", retarget))

    def test_e1_outside_or_credential_referents_need_every_grant(self):
        self.write(os.path.join(self.out, ".netrc"), "machine example.invalid login sample password sample-pass-value\n")
        os.symlink(os.path.join(self.out, ".netrc"), os.path.join(self.b.wd, "notes.txt"))
        for cmd in ("cat out_link", "cat notes.txt", "wc notes.txt", "ls -l out_dir"):
            with self.subTest(cmd=cmd):
                d = self.b.decide(call("Bash", {"command": cmd}), READ_GRANTS)
                self.assertEqual(d["outcome"], "deny", d)
                self.assertNotEqual(d["reason_code"], "human_approved", d)


if __name__ == "__main__":
    unittest.main()
