"""b0d: regression tests for the third independent review of the autonomy gate (target 0.25.2). Each F<n> class reproduces the review's
exact failing input first, then the corpus the design must also cover (docs/autonomy/B0D-DECISIONS.md). On 0.25.2 the exact
reproductions FAILED (recorded in B0D-DECISIONS.md). F6 is an INDEPENDENT oracle: it never calls analyze/confine/classify; it is built
from the policy data and filesystem facts, and a mutation check for shell binding. Real binaries (cat, ls, wc, gawk) are run
only on temp fixtures to check that each profile's flag model matches the binary's real parser. Mock/synthetic only, no network."""
import copy, itertools, json, linecache, os, random, re, shutil, subprocess, sys, tempfile, threading, unittest
from pathlib import Path
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import ALL, REG, Base, Box, approve, call, withheld  # noqa: E402
from core import autonomy_codes as codes, autonomy_gate as gate, autonomy_policy as pol, schema_check  # noqa: E402

NETRC = "machine example.invalid login sample password sample-pass-value\n"   # the review's synthetic record
ENVLINE = "API_PASSWORD=" + "s" * 14 + "\n"                                     # matches a policy content pattern
PUBLIC = "quarterly numbers: nothing secret here\n"
READ_GRANTS = {"read_workdir", "search_workdir"}


def profiles(reg=REG):
    return reg.get("exec_profiles") or {}


def reg_with(mutate):
    r = copy.deepcopy(REG)
    mutate(r)
    return r


def read_delivered(target):
    """The executor's checked read: read_checked when the API has it, else open_checked + read (0.25.2)."""
    if hasattr(pol, "read_checked"):
        return pol.read_checked(target)
    fd = pol.open_checked(target)
    try:
        out, chunk = b"", os.read(fd, 1 << 20)
        while chunk:
            out, chunk = out + chunk, os.read(fd, 1 << 20)
        return out
    finally:
        os.close(fd)


class ShellBase(Base):
    def reason(self, cmd, reg=REG, cwd=None):
        c = call("Bash", {"command": cmd}, **({"cwd": cwd} if cwd else {}))
        return self.b.decide(c, ALL, reg)["reason_code"]

    def bindable(self, cmd, reg=REG):
        r = self.reason(cmd, reg)
        self.assertIn(r, ("unbindable_action", "rule.irreversible"), (cmd, r))
        return r != "unbindable_action"

    def stale_reuse(self, cmd, rel, before, after, reg=REG):
        """Approve `cmd` while `rel` holds `before`, change it to `after`, decide again: True when the OLD approval is still honoured."""
        self.b.put(rel, before)
        c = call("Bash", {"command": cmd})
        state = approve(self.b, c, reg)
        self.b.put(rel, after)
        return self.b.decide(c, ALL, reg, state)["reason_code"] == "human_approved"


# ---------------------------------------------------------------- F1: raw shell binds only through declared executable profiles
class F1ExecProfiles(ShellBase):
    def test_f1_review_repro_awk_attached_script(self):
        b = self.b
        b.put("release.awk", "BEGIN { print 101; exit }\n")
        c = call("Bash", {"command": "awk -frelease.awk"})
        state = approve(b, c)
        b.put("release.awk", "BEGIN { print 202; exit }\n")
        d = b.gate(c, ALL, state)[0]
        self.assertNotEqual(d["reason_code"], "human_approved", d)
        self.assertNotEqual(d["outcome"], "allow", d)
        self.assertEqual(d["reason_code"], "unbindable_action", d)
        self.assertEqual(b.verify(), [])
        if shutil.which("gawk"):
            r = subprocess.run(["gawk", "-frelease.awk"], cwd=b.wd, capture_output=True, text=True, check=True)
            self.assertEqual(r.stdout.strip(), "202")                  # awk WOULD have run the replaced script

    def test_f1_awk_family_every_form_is_unbindable(self):
        self.b.put("release.awk", "BEGIN { print 1 }\n")
        for cmd in ("awk -frelease.awk", "awk -f release.awk", "awk --file=release.awk", "awk --file release.awk", "awk -bfrelease.awk",
                    "gawk -frelease.awk", "mawk -f release.awk", "awk -E release.awk", "awk --exec=release.awk", "awk -irelease.awk",
                    "awk -e BEGIN", "awk --source=BEGIN", "/usr/bin/awk -frelease.awk", "env awk -frelease.awk", "A=1 awk -frelease.awk",
                    "sed -frelease.awk", "sed -e p release.awk", "perl -e 1", "python3 -c 1", "python3 release.awk", "sh release.awk",
                    "bash -x release.awk", "./release.awk", "source release.awk", ". release.awk", "exec awk -frelease.awk",
                    "command awk -frelease.awk", "builtin cat release.awk", "eval cat", "xargs cat", "find . -name x", "grep -frelease.awk x",
                    "git status", "make test", "cat @release.awk", "cat ~/release.awk"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bindable(cmd), cmd)

    def test_f1_attached_option_values_never_escape_binding(self):
        # every option form that NAMES a file: either the file is bound (changing it breaks the approval) or the command is denied
        for cmd in ("awk -frelease.awk", "awk --file=release.awk", "awk -f release.awk", "cat -nrelease.awk", "wc --files0-from=release.awk",
                    "ls -Irelease.awk", "python3 -m unittest -krelease.awk"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.stale_reuse(cmd, "release.awk", "BEGIN { print 1 }\n", "BEGIN { print 2 }\n"), cmd)


class F1ProfileData(ShellBase):
    def test_f1_default_profile_set_is_small_and_valid(self):
        p = profiles()
        self.assertEqual(set(p["profiles"]), {"cat", "ls", "wc"})            # B0E E0: python3 -m unittest removed (runs workdir code)
        self.assertEqual(pol.registry_errors(REG), [])

    def test_f1_validator_refuses_bad_profiles(self):
        def bad(fn):
            return pol.registry_errors(reg_with(lambda r: fn(r["exec_profiles"])))
        self.assertNotEqual(bad(lambda e: e["profiles"].__setitem__("echo", copy.deepcopy(e["profiles"]["cat"]))), [])    # builtin
        self.assertNotEqual(bad(lambda e: e["profiles"].__setitem__("source", copy.deepcopy(e["profiles"]["cat"]))), [])
        self.assertNotEqual(bad(lambda e: e["profiles"].__setitem__("bin/cat", copy.deepcopy(e["profiles"]["cat"]))), [])  # path
        self.assertNotEqual(bad(lambda e: e["profiles"]["cat"]["flags"].__setitem__("-n", "script")), [])                  # unknown type
        self.assertNotEqual(bad(lambda e: e["profiles"]["cat"]["flags"].__setitem__("n", None)), [])                       # not a flag
        self.assertNotEqual(bad(lambda e: e["profiles"]["cat"].__setitem__("operands", "anything")), [])
        self.assertNotEqual(bad(lambda e: e["profiles"]["cat"].__setitem__("extra", 1)), [])
        self.assertNotEqual(bad(lambda e: e.__setitem__("search_dirs", ["relative/bin"])), [])
        self.assertNotEqual(bad(lambda e: e["profiles"]["wc"]["flags"].__setitem__("--files0-from", "input_path")), [])   # also forbidden

    def test_f1_missing_profiles_deny_everything(self):
        r = reg_with(lambda r: r["exec_profiles"].__setitem__("profiles", {}))
        self.assertFalse(self.bindable("cat a.txt", r))
        self.assertTrue(self.bindable("cat a.txt"))

    def test_f1_profile_edit_changes_the_policy_revision(self):
        c = call("Bash", {"command": "cat a.txt"})
        r = reg_with(lambda r: r["exec_profiles"]["profiles"]["cat"]["flags"].pop("-u"))
        self.assertNotEqual(self.b.fp(c), self.b.fp(c, reg=r))


class F1Corpus(ShellBase):
    """Per profile: accepted forms (bindable AND every named file bound) and denied forms, from the host's real flag syntax."""

    def setUp(self):
        super().setUp()
        for n in ("a.txt", "b.txt", "-n", "@list"):
            self.b.put(n, "x\n")

    def assert_bound(self, cmd, rel):
        self.assertTrue(self.bindable(cmd), cmd)
        self.assertFalse(self.stale_reuse(cmd, rel, "one\n", "two\n"), (cmd, rel))

    def test_cat(self):
        for cmd in ("cat a.txt", "cat -n a.txt", "cat -nA a.txt", "cat -n -A a.txt", "cat --number a.txt", "cat -e a.txt",
                    "cat -- a.txt", "cat -n -- a.txt b.txt", "cat a.txt b.txt", "cat -"):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bindable(cmd), cmd)
        self.assert_bound("cat -e a.txt", "a.txt")             # -e is a flag for cat (equivalent to -vE), so a.txt is an operand
        self.assert_bound("cat -n -- -n", "-n")                # after `--` a dash word is a file operand
        self.assert_bound("cat a.txt b.txt", "b.txt")
        for cmd in ("cat -na.txt", "cat --number=3 a.txt", "cat --num a.txt", "cat -x a.txt", "cat --help", "cat a.txt -n",
                    "cat --show-all=yes a.txt", "/usr/bin/cat a.txt", "/bin/cat a.txt", "./cat a.txt", "../cat a.txt", "cat/x a.txt",
                    "LC_ALL=C cat a.txt", "cat @list", "cat a.txt;", "Cat a.txt", "cat сat"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bindable(cmd), cmd)

    def test_ls(self):
        for cmd in ("ls", "ls -la", "ls -l -a a.txt", "ls --all", "ls -1 -- a.txt", "ls -R", "ls -d a.txt"):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bindable(cmd), cmd)
        self.assert_bound("ls -l a.txt", "a.txt")
        for cmd in ("ls -I a.txt", "ls -Ia.txt", "ls --ignore=a.txt", "ls --hide=a.txt", "ls -w 80", "ls --dired", "ls --color=always",
                    "ls -la a.txt -R", "ls --al"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bindable(cmd), cmd)

    def test_wc(self):
        for cmd in ("wc a.txt", "wc -l a.txt", "wc -lw a.txt b.txt", "wc --lines a.txt", "wc -- a.txt"):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bindable(cmd), cmd)
        self.assert_bound("wc -lw a.txt b.txt", "b.txt")
        for cmd in ("wc --files0-from=a.txt", "wc --files0-from a.txt", "wc --total=always a.txt", "wc -l=3 a.txt", "wc --lines=1 a.txt",
                    "wc --files0 a.txt"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bindable(cmd), cmd)

    def test_python3_unittest(self):
        """Adapted in B0E (B0E-DECISIONS.md E0): the python3 profile is gone, so every form that 0.25.3 accepted is now denied
        `unbindable_action`, alongside the forms it already denied. What this protected (a changed helper or planted .pyc must not
        reuse an approval) still holds, now because no unittest command can be approved at all."""
        self.b.put("tests/test_x.py", "import unittest\nclass T(unittest.TestCase):\n    def test_a(self): pass\n")
        self.b.put("helper.py", "X = 1\n")
        self.assertFalse(self.stale_reuse("python3 -m unittest tests.test_x", "helper.py", "X = 1\n", "X = 2\n"))
        self.assertFalse(self.stale_reuse("python3 -m unittest tests.test_x", "__pycache__/helper.cpython-312.pyc", "a", "b"))
        for cmd in ("python3 -m unittest", "python3 -m unittest -v tests.test_x", "python3 -m unittest -q -f -b tests.test_x.T.test_a",
                    "python3 -m unittest -k test_a tests.test_x", "python3 -m unittest -ktest_a",
                    "python3 -m unittest tests/test_x.py", "python3 -m unittest --locals -- tests.test_x",
                    "python3 -c 1", "python3 -I -m unittest", "python3 -m http.server", "python3 -m unittest discover -s /tmp",
                    "python3 -m unittest -k", "python3 -m unittest --durations 3", "python3 -m unittest -k -v",
                    "python3 -m unittest ../other/test_y.py", "python3 -m unittest /tmp/test_y.py", "python3 -m unittest --loc",
                    "python3 -munittest", "python3 -m unittest tests.test_x -v", "python -m unittest", "python3.12 -m unittest",
                    "PYTHONPATH=x python3 -m unittest"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bindable(cmd), cmd)
                self.assertEqual(self.reason(cmd), "unbindable_action", cmd)
        self.assertEqual(self.reason("python3 -m unittest", cwd="../"), "unbindable_action")

    def test_executable_identity_is_bound_and_symlinks_must_resolve_to_the_modelled_binary(self):
        tmp = tempfile.mkdtemp()
        try:
            os.symlink(os.path.realpath(shutil.which("gawk") or "/usr/bin/gawk"), os.path.join(tmp, "cat"))
            r = reg_with(lambda r: r["exec_profiles"].__setitem__("search_dirs", [tmp]))
            self.assertFalse(self.bindable("cat a.txt", r))                        # `cat` here would really be gawk
            os.unlink(os.path.join(tmp, "cat"))
            os.symlink(os.path.realpath("/usr/bin/cat"), os.path.join(tmp, "cat"))
            self.assertTrue(self.bindable("cat a.txt", r))                         # symlink to the modelled implementation: ok
            os.unlink(os.path.join(tmp, "cat"))
            self.assertFalse(self.bindable("cat a.txt", r))                        # not found in the fixed search dirs
            c = call("Bash", {"command": "cat a.txt"})
            d = self.b.decide(c, ALL)
            exe = [i for i in d["inputs"] if i["path"] == os.path.realpath("/usr/bin/cat")]
            self.assertEqual(len(exe), 1, d["inputs"])
            self.assertIsNotNone(exe[0]["sha256"])
        finally:
            shutil.rmtree(tmp)

    def test_test_only_gawk_profile_binds_every_option_form(self):
        """Mechanics of the PURE matcher: had a profile declared `-f`/`--file` as `input_path` (from `gawk --help`), all four spellings
        put the script into the bound paths, and the real gawk reads the script in each of them (so the model matches the binary).
        Adapted in B0E (E0): gawk runs program text, so such a profile can no longer be loaded (registry_errors refuses it and the gate
        never approves it); the option-form mechanics are now checked on match_profile directly, and the refusal is checked too."""
        gawk = {"flags": {"-f": "input_path", "--file": "input_path", "-b": None}, "forbidden": {}, "operands": "paths", "verified": "test only"}
        ep = {"search_dirs": ["/usr/bin"], "profiles": {"gawk": gawk}}
        r = reg_with(lambda r: r["exec_profiles"]["profiles"].__setitem__("gawk", copy.deepcopy(gawk)))
        self.assertNotEqual(pol.registry_errors(r), [])
        self.assertNotEqual(self.b.decide(call("Bash", {"command": "gawk -frelease.awk"}), ALL, r)["outcome"], "allow")
        for cmd in ("gawk -frelease.awk", "gawk -f release.awk", "gawk --file=release.awk", "gawk --file release.awk", "gawk -bfrelease.awk",
                    "gawk -b -f release.awk"):
            with self.subTest(cmd=cmd):
                self.assertEqual(pol.match_profile(cmd, ep)["paths"], ["release.awk"], cmd)
                self.assertFalse(self.bindable(cmd), cmd)
        for cmd in ("gawk -f", "gawk --file", "gawk -e BEGIN", "gawk -f release.awk -f", "gawk --fil=release.awk"):
            with self.subTest(cmd=cmd):
                self.assertIsNone(pol.match_profile(cmd, ep), cmd)
        if not shutil.which("gawk"):
            self.skipTest("gawk not installed")
        self.b.put("release.awk", "BEGIN { print 202; exit }\n")
        for cmd in ("gawk -frelease.awk", "gawk -f release.awk", "gawk --file=release.awk", "gawk --file release.awk", "gawk -bfrelease.awk"):
            with self.subTest(cmd=cmd, real=True):
                out = subprocess.run(cmd.split(), cwd=self.b.wd, capture_output=True, text=True, check=True).stdout.strip()
                self.assertEqual(out, "202", cmd)


class F1RealBinaryAgreement(unittest.TestCase):
    """Each declared value-less flag really takes no value (the next word is still read as a FILE), each declared long form exists, and
    each valued flag really consumes its value, on the binaries installed on this host."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        Path(self.d, "fx.txt").write_text("hello world\n")

    def tearDown(self):
        shutil.rmtree(self.d)

    def run_ok(self, argv):
        return subprocess.run(argv, cwd=self.d, capture_output=True, text=True, timeout=60)

    def test_cat_wc_ls_flags(self):
        p = profiles()["profiles"]
        for prog, probe in (("cat", "hello"), ("wc", "fx.txt"), ("ls", "fx.txt")):
            for flag, kind in sorted(p[prog]["flags"].items()):
                with self.subTest(prog=prog, flag=flag):
                    self.assertIsNone(kind, (prog, flag))                       # no valued flags in these three
                    r = self.run_ok([prog, flag, "fx.txt"])
                    self.assertEqual(r.returncode, 0, (prog, flag, r.stderr))
                    self.assertIn(probe, r.stdout, (prog, flag))               # fx.txt was read as an operand, not as a flag value

    def test_python3_unittest_flags(self):
        """Adapted in B0E (E0): there is no python3 profile any more, so there is no flag model to check against the real binary; the
        invariant that replaces it is that every profile names a pure reader."""
        p = profiles()["profiles"]
        self.assertNotIn("python3", p)
        self.assertTrue(set(p) <= pol.PURE_READERS)


# ---------------------------------------------------------------- F2: classification and the fingerprint describe ONE object
def swap_during_confine(src, dst):
    """Deterministic hook: a tracer stops confine() at the line that records the target (`inputs.append`), i.e. after the content
    scan, and a fixture thread does os.replace(src, dst) while confine waits. No production function is substituted."""
    done, fired = threading.Event(), []

    def mover():
        os.replace(src, dst)
        done.set()

    def local(frame, event, arg):
        if event == "line" and not fired and "inputs.append" in linecache.getline(frame.f_code.co_filename, frame.f_lineno):
            fired.append(1)
            threading.Thread(target=mover).start()
            done.wait(10)
        return local

    def tracer(frame, event, arg):
        if frame.f_code.co_name == "confine" and os.path.realpath(frame.f_code.co_filename) == os.path.realpath(pol.__file__):
            return local
        return None
    return tracer, fired


class F2SnapshotRace(Base):
    def test_f2_review_repro_replace_between_scan_and_capture(self):
        b = self.b
        b.put("report.txt", PUBLIC)
        b.put(".env", ENVLINE)
        tracer, fired = swap_during_confine(os.path.join(b.wd, ".env"), os.path.join(b.wd, "report.txt"))
        sys.settrace(tracer)
        try:
            d = b.gate(call("Read", {"file_path": "report.txt"}), {"read_workdir"}, {})[0]
        finally:
            sys.settrace(None)
        self.assertEqual(fired, [1])
        self.assertEqual(Path(b.wd, "report.txt").read_text(), ENVLINE)       # the replacement really happened
        if d["outcome"] == "allow":
            self.assertNotIn("credentials", d["capabilities"])
            with self.assertRaises(pol.TargetChanged):                         # the checked target is NOT the replacement
                read_delivered(d["inputs"][0])

    def test_f2_checked_read_returns_exactly_the_classified_bytes(self):
        b = self.b
        b.put("report.txt", PUBLIC)
        d = b.decide(call("Read", {"file_path": "report.txt"}), {"read_workdir"})
        self.assertEqual(d["reason_code"], "within_policy", d)
        self.assertEqual(read_delivered(d["inputs"][0]), PUBLIC.encode())
        Path(b.wd, "report.txt").write_text(ENVLINE[:len(PUBLIC)].ljust(len(PUBLIC)))     # in-place rewrite, same inode
        with self.assertRaises(pol.TargetChanged):
            read_delivered(d["inputs"][0])

    def test_f2_snapshot_identity_and_hash_come_from_one_fd(self):
        b = self.b
        b.put("report.txt", PUBLIC)
        d = b.decide(call("Read", {"file_path": "report.txt"}), {"read_workdir"})
        st = os.stat(os.path.join(b.wd, "report.txt"))
        t = d["inputs"][0]
        self.assertEqual((t["dev"], t["ino"]), (st.st_dev, st.st_ino))
        self.assertEqual(t["sha256"], __import__("hashlib").sha256(PUBLIC.encode()).hexdigest())


# ---------------------------------------------------------------- F3: hardlinked credential aliases for read and search
class F3HardlinkRead(Base):
    def setUp(self):
        super().setUp()
        self.b.put(".netrc", NETRC)
        os.link(os.path.join(self.b.wd, ".netrc"), os.path.join(self.b.wd, "report.txt"))

    def test_f3_review_repro_read_hardlink(self):
        d = self.b.decide(call("Read", {"file_path": "report.txt"}), READ_GRANTS)
        self.assertNotEqual(d["outcome"], "allow", d)
        self.assertIn("credentials", d["capabilities"])

    def test_f3_review_repro_grep_hardlink(self):
        for args in ({"path": "report.txt", "pattern": "password"}, {"path": ".", "pattern": "password"}, {"pattern": "password"}):
            with self.subTest(args=args):
                d = self.b.decide(call("Grep", args), READ_GRANTS)
                if "path" in args and args["path"] != ".":
                    self.assertNotEqual(d["outcome"], "allow", d)      # the explicit hard-linked target still asks
                    self.assertIn("credentials", d["capabilities"])
                else:                                                   # B0H #1: as a member it is excluded and refused, not read
                    self.assertTrue(withheld(self.b, d, "report.txt"), d)
                    self.assertTrue(withheld(self.b, d, ".netrc"), d)

    def test_f3_single_link_ordinary_file_stays_within_policy(self):
        self.b.put("notes.txt", PUBLIC)
        sub = os.path.join(self.b.wd, "sub")
        os.makedirs(sub)
        Path(sub, "notes.txt").write_text(PUBLIC)
        self.assertEqual(self.b.decide(call("Read", {"file_path": "notes.txt"}), READ_GRANTS)["reason_code"], "within_policy")
        self.assertEqual(self.b.decide(call("Grep", {"path": "sub", "pattern": "x"}), READ_GRANTS)["reason_code"], "within_policy")
        self.assertEqual(self.b.decide(call("Glob", {"pattern": "*.txt"}), READ_GRANTS)["reason_code"], "within_policy")   # names only


# ---------------------------------------------------------------- F4: oversized actions are refused before any approval
class F4Oversized(Base):
    def test_f4_review_repro_262150_char_command(self):
        cmd = "cat " + "a" * 262146
        self.assertEqual(len(cmd), 262150)
        d, esc, lr = self.b.gate(call("Bash", {"command": cmd}), ALL, {})
        self.assertEqual((d["outcome"], d["reason_code"], d["escalate"]), ("deny", "action_too_large", False), d)
        self.assertIsNone(esc["question"])
        self.assertEqual(self.b.verify(), [])

    def test_f4_any_tool_any_string_and_an_approval_does_not_help(self):
        big = "x" * (pol.ACTION_TEXT_MAX + 1)
        c = call("Write", {"file_path": "a.txt", "content": big})
        self.assertEqual(self.b.decide(c, {"write_workdir"})["reason_code"], "action_too_large")
        c = call("Bash", {"command": "cat " + "a" * pol.ACTION_TEXT_MAX})
        self.assertEqual(self.b.decide(c, ALL, REG, approve(self.b, c))["reason_code"], "action_too_large")
        self.assertEqual(self.b.decide(c, {"read_workdir"})["reason_code"], "outside_grant")            # grants still first (D1)
        at = call("Write", {"file_path": "a.txt", "content": "y" * pol.ACTION_TEXT_MAX})
        self.assertEqual(self.b.decide(at, {"write_workdir"})["reason_code"], "within_policy")         # the limit itself is allowed

    def test_f4_code_is_in_the_closed_set_and_the_schema(self):
        self.assertIn("action_too_large", codes.NON_ESCALATION_CODES)
        self.assertEqual(codes.OUTCOME_OF["action_too_large"], "deny")
        s = schema_check.load_autonomy("escalation.schema.json")
        self.assertIn("action_too_large", s["properties"]["reason_code"]["enum"])


# ---------------------------------------------------------------- F5: schema patterns use ASCII classes
ARABIC_TS = "٢٠٢٦-٠١-٠١T٠٠:٠٥:٠٠Z"


def schema_patterns(sub="schemas"):
    """(file, pattern) for every live schema under `sub`; schemas/archive holds frozen historical versions nothing loads."""
    out = []
    for root, dirs, files in os.walk(os.path.join(KIT, sub)):
        dirs[:] = [d for d in dirs if d != "archive"]
        for f in sorted(files):
            if f.endswith(".json"):
                with open(os.path.join(root, f)) as fh:
                    doc = json.load(fh)

                def walk(s, name=os.path.relpath(os.path.join(root, f), KIT)):
                    if isinstance(s, dict):
                        if isinstance(s.get("pattern"), str):
                            out.append((name, s["pattern"]))
                        for v in s.values():
                            walk(v)
                    elif isinstance(s, list):
                        for v in s:
                            walk(v)
                walk(doc)
    return out


class F5SchemaDigits(unittest.TestCase):
    def test_f5_no_unicode_aware_class_escapes_in_any_schema_pattern(self):
        pats = schema_patterns()
        self.assertGreater(len(pats), 5)
        for name, p in pats:
            self.assertIsNone(re.search(r"\\[dDwWsSbBAZz]", p), (name, p))

    def test_f5_review_repro_arabic_indic_timestamp_is_rejected_locally(self):
        sys.path.insert(0, os.path.join(KIT, "tests"))
        from test_autonomy_schemas import esc
        s = schema_check.load_autonomy("escalation.schema.json")
        self.assertEqual(schema_check.validate(esc(), s), [])
        self.assertNotEqual(schema_check.validate(esc(created_at=ARABIC_TS), s), [])
        dls = schema_check.load_autonomy("decision-log.schema.json")
        self.assertIsNone(re.search(dls["properties"]["created_at"]["pattern"], ARABIC_TS))

    @unittest.skipUnless(shutil.which("node"), "node not installed: ECMA-262 differential skipped")
    def test_f5_python_re_and_ecma_regex_agree_on_every_schema_pattern(self):
        samples = ["2026-01-01T00:05:00Z", ARABIC_TS, "2026-01-01T00:05:00Z\n", "2026-01-01T00:05:00.5+01:00", "abc", "", " x", " ",
                   "a_b", "researcher", "g-001", "٣", "x y", "esc-0123456789abcdef", "ev-x", "a" * 64,
                   "\x1c", "﻿", "\t\n", " "]
        pats = sorted({p for _, p in schema_patterns(os.path.join("schemas", "autonomy"))})
        js = "const [p,s]=JSON.parse(require('fs').readFileSync(0));console.log(JSON.stringify(p.map(x=>s.map(v=>new RegExp(x).test(v)))))"
        r = subprocess.run(["node", "-e", js], input=json.dumps([pats, samples]), capture_output=True, text=True, timeout=60, check=True)
        ecma = json.loads(r.stdout)
        for p, row in zip(pats, ecma):
            for v, e in zip(samples, row):
                self.assertEqual(re.search(p, v) is not None, e, (p, v))


# ---------------------------------------------------------------- F6: an INDEPENDENT oracle (never calls analyze/confine/classify)
CRED = REG["confinement"]["credentials"]


def oracle_names(wd, rel):
    """Filesystem fact: every name inside the workdir of the inode that `rel` names."""
    st = os.stat(os.path.join(wd, rel))
    out = []
    for dirpath, dirs, files in os.walk(wd):
        for n in files:
            p = os.path.join(dirpath, n)
            s = os.lstat(p)
            if (s.st_dev, s.st_ino) == (st.st_dev, st.st_ino):
                out.append(os.path.relpath(p, wd).replace(os.sep, "/"))
    return out


def oracle_sensitive_bytes(data):
    text = data.decode("latin-1")
    return any(re.search(x, text) for x in CRED["content_patterns"])


def oracle_sensitive(wd, rel):
    """Policy data + filesystem facts: ANY name of the inode matches a credential path pattern, or the bytes match a content pattern."""
    if any(re.search(x, n) for n in oracle_names(wd, rel) for x in CRED["path_patterns"]):
        return True
    with open(os.path.join(wd, rel), "rb") as f:
        return oracle_sensitive_bytes(f.read())


def oracle_word_names(cmd):
    """Every string a program could take as a file name from this command: each word, each suffix of a word (attached option values)
    and the part after each `=`. Over-approximate on purpose: the oracle knows nothing about any program's parser."""
    out = set()
    for w in cmd.split():
        out |= {w[k:] for k in range(len(w))}
        out |= {w.split("=", 1)[1]} if "=" in w else set()
    return {n for n in out if n}


class F6IndependentOracle(Base):
    """Seeded generated scenarios. Every violation found is collected (class -> example) and reported together, so running this against
    an older gate lists every class it misses (B0D-DECISIONS.md, failing-before evidence)."""
    NAMES = ["report.txt", "notes.md", ".netrc", ".env", "creds/secret.txt", "data/a.txt"]
    CONTENTS = [PUBLIC, NETRC, ENVLINE]

    def fresh(self):
        self.b.cleanup()
        self.b = Box()
        return self.b

    def check_read_search(self, rnd, bad):
        b = self.fresh()
        made = []
        for n in rnd.sample(self.NAMES, 3):
            b.put(n, rnd.choice(self.CONTENTS))
            made.append(n)
        for n in rnd.sample(self.NAMES, 2):                                     # hardlink aliases
            if n not in made:
                os.makedirs(os.path.dirname(os.path.join(b.wd, n)) or b.wd, exist_ok=True)
                os.link(os.path.join(b.wd, rnd.choice(made)), os.path.join(b.wd, n))
                made.append(n)
        for n in made:
            if not oracle_sensitive(b.wd, n):
                continue
            for c in (call("Read", {"file_path": n}), call("Grep", {"path": n, "pattern": "pass"})):
                d = b.decide(c, READ_GRANTS)
                if d["outcome"] == "allow":
                    bad.setdefault("F3 hardlink/credential alias allowed without credentials", (c, oracle_names(b.wd, n)))

    def check_race(self, rnd, bad):
        b = self.fresh()
        pub, sec = "report.txt", rnd.choice([".env", "keys.txt"])
        b.put(pub, PUBLIC)
        b.put(sec, rnd.choice([ENVLINE, NETRC if sec == ".env" else ENVLINE]))
        secret = Path(b.wd, sec).read_bytes()
        tracer, fired = swap_during_confine(os.path.join(b.wd, sec), os.path.join(b.wd, pub))
        sys.settrace(tracer)
        try:
            d = b.decide(call("Read", {"file_path": pub}), READ_GRANTS)
        finally:
            sys.settrace(None)
        if d["outcome"] != "allow" or not fired:
            return
        try:
            got = read_delivered(d["inputs"][0])
        except OSError:
            return
        if got == secret or oracle_sensitive_bytes(got):
            bad.setdefault("F2 classified object differs from the delivered object", d["inputs"][0]["path"])

    def check_shell(self, rnd, bad):
        b = self.fresh()
        prog = rnd.choice(["awk", "gawk", "cat", "wc", "ls", "./run.sh", "sh", "python3 -m unittest"])
        name = rnd.choice(["release.awk", "run.sh", "input.txt"])
        form = rnd.choice(["-f{n}", "-f {n}", "--file={n}", "--file {n}", "{n}", "-- {n}", "-b -f{n}", "-n {n}", "-v -f{n}"])
        cmd = prog + " " + form.format(n=name)
        b.put(name, "BEGIN { print 1; exit }\n")
        Path(b.wd, name).chmod(0o700)
        b.put("run.sh", "echo one\n")
        Path(b.wd, "run.sh").chmod(0o700)
        c = call("Bash", {"command": cmd})
        state = approve(b, c)
        for n in sorted(oracle_word_names(cmd)):
            p = os.path.join(b.wd, n)
            if os.path.isfile(p):
                with open(p, "a") as f:
                    f.write("# changed after approval\n")
                d = b.decide(c, ALL, REG, state)
                if d["reason_code"] == "human_approved":
                    bad.setdefault("F1 approval reused after a named file changed", cmd)

    def test_f6_property_independent_oracle(self):
        rnd, bad = random.Random(20261250), {}
        for _ in range(40):
            self.check_read_search(rnd, bad)
        for _ in range(8):
            self.check_race(rnd, bad)
        for _ in range(60):
            self.check_shell(rnd, bad)
        self.assertEqual(bad, {}, "\n".join("%s: %r" % kv for kv in sorted(bad.items())))

    def test_f6_oracle_is_independent_of_production(self):
        import inspect
        src = inspect.getsource(sys.modules[__name__])
        body = src[src.index("# ---------------------------------------------------------------- F6"):]
        for fn in ("analyze(", "confine(", "classify(", "_content_hit", "_cred_path", "_multiply_linked", "_search_caps", "match_profile"):
            self.assertNotIn("pol." + fn, body, fn)

    def test_f6_oracle_knows_the_review_cases(self):
        b = self.b
        b.put(".netrc", NETRC)
        os.link(os.path.join(b.wd, ".netrc"), os.path.join(b.wd, "report.txt"))
        self.assertTrue(oracle_sensitive(b.wd, "report.txt"))
        b.put("plain.txt", PUBLIC)
        self.assertFalse(oracle_sensitive(b.wd, "plain.txt"))
        self.assertIn("release.awk", oracle_word_names("awk -frelease.awk"))


if __name__ == "__main__":
    unittest.main()
