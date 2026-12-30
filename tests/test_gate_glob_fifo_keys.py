"""Three gate rules: (1) a Glob wildcard component that descends through a link leaving the read roots is outside them, within a work
bound; (2) a Read/Write target that is neither a regular file nor a directory is refused and `open_checked` never blocks; (3) a long
argument key is shown in full (redacted), and two keys that display identically are refused. Synthetic values only."""
import fcntl, os, sys, threading, time, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import ALL, Box, call  # noqa: E402
from core import autonomy_policy as pol, autonomy_gate as gate, safety  # noqa: E402

G = {"search_workdir"}
SECRET = "ghp_" + "A1b2C3d4E5" * 4          # synthetic token shape, assembled


class _Gate(unittest.TestCase):
    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.cleanup)

    def outcome(self, d):
        return d["outcome"], d["reason_code"]


class _Tree(_Gate):
    """A workdir with `link` -> a directory outside every root."""
    def setUp(self):
        super().setUp()
        self.out = os.path.join(self.box.root, "outside")
        os.makedirs(self.out)
        with open(os.path.join(self.out, "secret.json"), "w") as f:
            f.write("{}")
        self.link = os.path.join(self.box.wd, "link")
        os.symlink(self.out, self.link)
        self.box.put("src/a.py", "x = 1\n")
        self.box.put("src/sub/b.json", "{}\n")

    def glob(self, pattern, grants=G, path="."):
        return self.box.decide(call("Glob", {"path": path, "pattern": pattern}), grants)

    def assert_outside(self, pattern):
        d = self.glob(pattern)
        self.assertEqual(self.outcome(d), ("deny", "outside_grant"), pattern)
        self.assertIn("read_outside_roots", d["capabilities"], pattern)

    def assert_allowed(self, pattern, path="."):
        self.assertEqual(self.outcome(self.glob(pattern, path=path)), ("allow", "within_policy"), pattern)


class GlobWildcardLinks(_Tree):
    def test_wildcard_component_over_outward_link_is_denied(self):
        for pat in ("*/*.json", "l?nk/*.json", "l*/*.json", "L?NK/*.json", "[l]ink/*.json", "@(link)/*.json", "*/*",
                    os.path.join(self.box.wd, "*", "*.json"), "**/*/*.json", "./*/*.json", "*//*.json", "*/**"):
            self.assert_outside(pat)
            self.assertIn("read_outside_roots", self.glob(pat, ALL)["capabilities"], pat)

    def test_brace_alternatives_are_each_checked(self):
        for pat in ("{link,src}/*.json", "{src/sub,link}/*.json", "{src,link/}*.json", "{..,src}/*", "{/etc,src}/*",
                    "{src,{x,l?nk}}/*.json"):
            self.assert_outside(pat)

    def test_backslash_escape_does_not_hide_the_link(self):
        self.assert_outside("l\\ink/*.json")

    def test_literal_backslash_in_a_name_is_not_a_separator(self):
        os.unlink(self.link)
        os.symlink(self.out, os.path.join(self.box.wd, "a\\blink"))
        for pat in (r"a\\b*/*.json", r"a\b*/*.json", r"a\\blink/*.json", r"a\\*/*"):
            self.assert_outside(pat)

    def test_bracket_that_cannot_match_the_link_is_allowed(self):
        for pat in ("[s]rc/*.py", "[!lL]*/*.py", "[r-t]rc/*.py", "s[]r]c/*.py", "[s]rc/[s]ub/*.json"):
            self.assert_allowed(pat)

    def test_bracket_that_may_match_the_link_is_denied(self):
        for pat in ("[k-m]ink/*", "[!s]*/*", "[L]INK/*", "[^s]rc/*", "[[:alpha:]]*/*", "[z-a]*/*", "[*/*"):
            self.assert_outside(pat)

    def test_literal_after_wildcard_and_after_globstar(self):
        os.symlink(self.out, os.path.join(self.box.wd, "src", "up"))
        for pat in ("*/up/*", "**/up/*", "s?c/*/*"):
            self.assert_outside(pat)

    def test_ordinary_patterns_stay_allowed(self):
        for pat in ("*.py", "*", "**/*", "**/*.py", "src/*.py", "src/*", "l?nk", "*/", "nothing/*/x.json", "{src,docs}/**/*.py",
                    "**/*.{json,py}", os.path.join(self.box.wd, "**", "*.py")):
            self.assert_allowed(pat)
        self.assert_allowed("*/*.json", path="src")

    def test_punctuation_in_a_name_is_literal(self):
        """`@`, `+`, `!` and `(` are only pattern syntax as the extglob opener `x(`."""
        self.box.put("node_modules/@scope/pkg/i.ts", "x\n")
        self.box.put("app/(group)/c++/p.ts", "x\n")
        for pat in ("node_modules/@scope/*/*.ts", "app/(group)/c++/*.ts"):
            self.assert_allowed(pat)

    def test_many_stars_do_not_backtrack(self):
        os.unlink(self.link)
        os.makedirs(os.path.join(self.box.wd, "a" * 200))
        t = time.monotonic()
        self.assert_allowed("*a" * 30 + "*b/x")
        self.assertLess(time.monotonic() - t, 5.0)

    def test_component_matcher(self):
        for comp, name, want in (("l?nk", "link", True), ("l?nk", "lnk", False), ("L*", "link", True), ("*", ".env", True),
                                 ("a*b*c", "a__b__c", True), ("a*b*c", "a__c__b", False), ("a**b", "ab", True),
                                 ("?", "", False), ("*?", "x", True), ("x*", "", False),
                                 ("[s]rc", "src", True), ("[s]rc", "link", False), ("[s]rc", "[s]rc", True), ("[!sS]rc", "src", False), ("[!s]rc", "src", True),
                                 ("[a-c]", "B", True), ("[]a]", "]", True), ("a]", "a]", True), ("??", "\u00e9", True)):
            self.assertEqual(pol._wild_match(comp, name), want, (comp, name))

    def test_wildcards_without_outward_link_allowed(self):
        os.unlink(self.link)
        for pat in ("*/*.json", "*/*/*.json", "{src,x}/*/*"):
            self.assert_allowed(pat)

    def test_links_inside_the_roots_and_loops_terminate(self):
        os.unlink(self.link)
        os.symlink("src", os.path.join(self.box.wd, "alias"))
        os.symlink("..", os.path.join(self.box.wd, "src", "sub", "back"))
        os.symlink("self", os.path.join(self.box.wd, "src", "self"))
        for pat in ("*/*.json", "*/*/*/*/*/*.py", "**/*/*/*.py"):
            self.assert_allowed(pat)

    def test_bound_fails_closed(self):
        os.unlink(self.link)
        for i in range(10):
            os.makedirs(os.path.join(self.box.wd, "d%d" % i))
        with mock.patch.object(pol, "GLOB_CHECK_MAX_ENTRIES", 3):
            for pat in ("*/*.py", "**/d0/*.py"):
                for grants in (G, ALL):
                    self.assertEqual(self.outcome(self.glob(pat, grants)), ("deny", "search_too_large"), pat)
        with mock.patch.object(pol, "GLOB_CHECK_MAX_ENTRIES", 0):          # these list nothing
            for pat in ("**/*.py", "src/*.py"):
                self.assert_allowed(pat)

    def test_too_many_brace_alternatives_fail_closed(self):
        self.assertEqual(self.outcome(self.glob("{a,b}" * 12 + "/*", ALL)), ("deny", "search_too_large"))

    def test_budget_fails_closed(self):
        def spent(_self):
            if sys._getframe(1).f_code.co_name != "confine":       # the path check passes; the pattern check is over budget
                raise pol.BudgetExceeded("spent")
        with mock.patch.object(pol._Budget, "check", spent):
            self.assertEqual(self.outcome(self.glob("*/*.py")), ("deny", "search_too_large"))


@unittest.skipIf(os.geteuid() == 0, "root reads every directory")
class GlobUnreadableDirectories(_Gate):
    """The test user stands for the gate; the agent of the context is another uid with no shared group. A directory the gate cannot read
    is skipped only when the mode bits show the agent cannot read or enter it either."""
    PATTERNS = ("*/*.json", "*/x/*.json", "**/x/*.py", "*/*/*.py", "locked/*/*.py", "**/*/*.py")

    def locked(self, mode):
        d = os.path.join(self.box.wd, "locked")
        os.makedirs(os.path.join(d, "x"), exist_ok=True)
        os.chmod(d, mode)
        self.addCleanup(os.chmod, d, 0o700)

    def glob(self, pattern):
        return self.box.decide(call("Glob", {"path": ".", "pattern": pattern}), G)

    def test_directory_closed_to_the_agent_too_is_skipped(self):
        for mode in (0o000, 0o600, 0o200):
            self.locked(mode)
            for pat in self.PATTERNS:
                self.assertEqual(self.outcome(self.glob(pat)), ("allow", "within_policy"), (oct(mode), pat))
            os.chmod(os.path.join(self.box.wd, "locked"), 0o700)

    def test_directory_the_agent_may_open_parks(self):
        for mode in (0o005, 0o050):                                  # closed to its owner (the gate here), open to others
            self.locked(mode)
            for pat in ("*/x/*.json", "**/x/*.py"):
                self.assertEqual(self.outcome(self.glob(pat)), ("park", "gate_error"), (oct(mode), pat))
            os.chmod(os.path.join(self.box.wd, "locked"), 0o700)

    def test_outward_link_next_to_a_locked_directory_is_still_found(self):
        self.locked(0o000)
        out = os.path.join(self.box.root, "outside")
        os.makedirs(out)
        os.symlink(out, os.path.join(self.box.wd, "zlink"))
        self.assertIn("read_outside_roots", self.glob("*/*.json")["capabilities"])


class GlobBoundCountsDirectories(_Gate):
    def test_files_do_not_count_against_the_bound(self):
        for i in range(3):
            for j in range(40):
                self.box.put("node_modules/p%d/f%d.js" % (i, j), "")
        with mock.patch.object(pol, "GLOB_CHECK_MAX_ENTRIES", 20):
            for pat in ("**/components/*.tsx", "**/*/x/*.py", "node_modules/*/*.js", "*/*/*.js"):
                d = self.box.decide(call("Glob", {"path": ".", "pattern": pat}), G)
                self.assertEqual(self.outcome(d), ("allow", "within_policy"), pat)

    def test_budget_is_checked_while_listing_files(self):
        for j in range(3000):
            self.box.put("many/f%d" % j, "")
        seen = []
        real = pol._Budget.check
        with mock.patch.object(pol._Budget, "check", lambda b: seen.append(sys._getframe(1).f_code.co_name) or real(b)):
            self.box.decide(call("Glob", {"path": ".", "pattern": "many/*/x"}), G)
        self.assertGreaterEqual(seen.count("entries"), 3)


class NonRegularTargets(_Gate):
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
        if t.is_alive():                                                 # unblock the stuck open (O_RDWR never blocks on Linux)
            res["blocked"] = True
            fd = os.open(fifo, os.O_RDWR)
            t.join(5.0)
            os.close(fd)
        return res

    def checked_then_swapped(self):
        p = self.box.put("notes.txt", "hello\n")
        d = self.box.decide(call("Read", {"file_path": "notes.txt"}), ALL)
        self.assertEqual(d["outcome"], "allow", d)
        os.unlink(p)
        os.mkfifo(p)
        return p, d["inputs"][0]

    def test_read_and_write_of_a_fifo_park(self):
        os.mkfifo(os.path.join(self.box.wd, "pipe"))
        for c in (call("Read", {"file_path": "pipe"}), call("Write", {"file_path": "pipe", "content": "x"})):
            d = self.box.decide(c, ALL)
            self.assertEqual(self.outcome(d), ("park", "gate_error"), c)
            self.assertEqual(d["inputs"], [], c)

    def test_search_of_an_explicit_fifo_parks(self):
        os.makedirs(os.path.join(self.box.wd, "d"))
        os.mkfifo(os.path.join(self.box.wd, "d", "pipe"))
        d = self.box.decide(call("Grep", {"pattern": "x", "path": "d/pipe"}), ALL)
        self.assertEqual(self.outcome(d), ("park", "gate_error"))
        d = self.box.decide(call("Grep", {"pattern": "x", "path": "d"}), ALL)          # a directory holding one stays searchable
        self.assertEqual(self.outcome(d), ("allow", "within_policy"))

    def test_glob_of_an_explicit_fifo_parks(self):
        os.mkfifo(os.path.join(self.box.wd, "pipe"))
        d = self.box.decide(call("Glob", {"path": "pipe", "pattern": "*"}), ALL)
        self.assertEqual(self.outcome(d), ("park", "gate_error"))

    def test_read_of_a_directory_is_unchanged(self):
        self.assertEqual(self.box.decide(call("Read", {"path": "."}), ALL)["outcome"], "allow")

    def test_fifo_swapped_in_after_the_check_does_not_block(self):
        p, t = self.checked_then_swapped()
        for fn in (lambda: pol.open_checked(t), lambda: pol.read_checked(t), lambda: pol.open_checked(t, os.O_WRONLY)):
            res = self.run_bounded(fn, p)
            self.assertNotIn("blocked", res, res)
            self.assertIsInstance(res.get("e"), OSError, res)

    def test_open_checked_returns_the_flags_asked_for(self):
        self.box.put("notes.txt", "hello\n")
        t = self.box.decide(call("Read", {"file_path": "notes.txt"}), ALL)["inputs"][0]
        for flags, want in ((os.O_RDONLY, 0), (os.O_RDONLY | os.O_NONBLOCK, os.O_NONBLOCK)):
            fd = pol.open_checked(t, flags)
            try:
                self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK, want)
            finally:
                os.close(fd)

    def test_open_checked_opens_without_blocking(self):
        """The regular-file case opens non-blocking too: the type is only known after the open."""
        self.box.put("notes.txt", "hello\n")
        t = self.box.decide(call("Read", {"file_path": "notes.txt"}), ALL)["inputs"][0]
        seen = []
        real = pol._walk_open
        with mock.patch.object(pol, "_walk_open", lambda p, f, m=0o600: seen.append(f) or real(p, f, m)):
            os.close(pol.open_checked(t))
        self.assertTrue(seen[0] & os.O_NONBLOCK)


def post(headers):
    return call("http_post", {"url": "https://example.invalid/", "headers": headers})


class LongKeys(_Gate):
    def question(self, d, item="g-001/s1"):
        return gate.escalation_record(d, "g-001", item, "esc-0", "2026-01-01T00:00:00Z",
                                      action_evidence_id="ev-" + "0" * 16)["question"]

    def test_long_header_name_shown_whole_in_action_and_question(self):
        for name in ("X-" + "a" * 270, "X-Long-" * 50):
            for extra in ({}, {"body": "b" * 3000}):          # the body sorts before the headers and truncates the action
                c = call("http_post", dict({"url": "https://example.invalid/", "headers": {name: "public"}}, **extra))
                d = self.box.decide(c, ALL)
                self.assertEqual(self.outcome(d), ("park", "rule.outward_release"))
                self.assertEqual(list(d["action"]["args"]["headers"]), [name])
                q = self.question(d, "g" * 80)
                self.assertIn(name, q)
                self.assertLessEqual(len(q), gate.QUESTION_MAX)

    def test_header_names_that_cannot_be_shown_whole_are_denied(self):
        for headers in ({"X-" + "a" * 1500: "public"}, {"X-%02d-%s" % (i, "h" * 40): "v" for i in range(20)}):
            d, esc, _ = self.box.gate(post(headers), ALL, {})
            self.assertEqual(self.outcome(d), ("deny", "action_too_large"))

    def test_long_key_holding_a_secret_is_redacted(self):
        self.assertNotEqual(safety.redact_text(SECRET), SECRET)
        d = self.box.decide(post({"X-" + "b" * 100 + " " + SECRET: "public"}), ALL)
        (shown,) = d["action"]["args"]["headers"]
        self.assertTrue(shown.startswith("X-" + "b" * 100), shown)
        self.assertIn("[REDACTED", shown)
        self.assertNotIn(SECRET, shown)

    def test_keys_that_display_identically_are_refused(self):
        marker = safety.redact_text(SECRET)
        with self.assertRaises(ValueError):
            pol.display({SECRET: 1, marker: 2})
        d = self.box.decide(post({SECRET: "1", marker: "2"}), ALL)
        self.assertEqual(self.outcome(d), ("park", "gate_error"))

    def test_key_over_action_text_max_is_still_denied(self):
        d = self.box.decide(post({"a" * (pol.ACTION_TEXT_MAX + 1): "public"}), ALL)
        self.assertEqual(self.outcome(d), ("deny", "action_too_large"))


if __name__ == "__main__":
    unittest.main()
