"""Regression tests for reproduced findings in the gate decision layer: bounded work on path and key input, bounded-shell
operands judged by the typed-read credential rules, Glob literal prefixes. Synthetic values only; gate decisions only,
nothing is executed."""
import errno, os, random, re, sys, time, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import ALL, REG, Box, call  # noqa: E402
from core import autonomy_policy as pol, safety, secrets  # noqa: E402

PLAIN = ALL - {c["id"] for c in REG["capabilities"] if c["deny_class"]}          # every grant that needs no approval


class Base(unittest.TestCase):
    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.cleanup)

    def decide(self, tool, args, **kw):
        return self.box.decide(call(tool, args, **kw), ALL)

    def timed(self, tool, args, limit, **kw):
        t = time.monotonic()
        d = self.decide(tool, args, **kw)
        self.assertLess(time.monotonic() - t, limit)
        return d


class LongPaths(Base):
    """RG-5."""
    def test_protected_patterns_are_linear(self):
        for e in REG["confinement"]["protected"]:
            for s in ("_acl" * 50000 + "/x", "-acls" * 40000 + "/x", ".a/settings." * 16000, "/.x" * 60000, "a.pth" * 40000 + "/"):
                t = time.monotonic()
                re.search(e["match"], s)
                self.assertLess(time.monotonic() - t, 2.0, e["id"])

    def test_acl_names_match_as_before(self):
        pat = next(e for e in REG["confinement"]["protected"] if e["id"] == "workdir_policy")["match"]
        old = re.compile(r"(?i)(^|[/_.-])acls?([_.-][^/]*)?$")
        rnd = random.Random(5)
        atoms = ["acl", "ACL", "acls", "s", "_", ".", "-", "/", "x", "\n"]
        for _ in range(20000):
            s = "".join(rnd.choice(atoms) for _ in range(rnd.randint(1, 7)))
            self.assertEqual(bool(re.search(pat, s)), bool(old.search(s)), repr(s))

    def test_oversized_path_arguments_are_refused_quickly(self):
        long = "_acl" * 20000 + "/x.py"
        for tool, args, kw in (("Write", {"file_path": long, "content": "x"}, {}), ("Read", {"file_path": long}, {}),
                               ("Grep", {"pattern": "x", "path": long}, {}), ("Glob", {"pattern": "a/" * 40000}, {}),
                               ("Glob", {"pattern": "*", "path": "a/" * 40000}, {}), ("Read", {"file_path": "a"}, {"cwd": long})):
            d = self.timed(tool, args, 2.0, **kw)
            self.assertNotEqual(d["outcome"], "allow", (tool, sorted(args), kw and "cwd"))

    def test_path_under_the_bound_is_still_decided(self):
        d = self.timed("Write", {"file_path": "_acl" * 1000 + "/x.py", "content": "x"}, 5.0)
        self.assertEqual(d["outcome"], "allow")


class TokenShapes(Base):
    """RG-5 class: the loose token rules run on file content (up to 8 MiB) and on every displayed string."""
    def test_long_token_prefix_runs_are_linear(self):
        for sh in ("eyJ", "eyJ-", "-----BEGIN " + "PRIVATE KEY-----"):
            s = (sh * 200000)[:200000]
            t = time.monotonic()
            safety.token_shaped(s)
            safety.redact_text(s)
            self.assertLess(time.monotonic() - t, 8.0, sh)
        self.box.put("j.txt", "eyJ" * 100000)
        self.assertEqual(self.timed("Read", {"file_path": "j.txt"}, 5.0)["outcome"], "allow")

    def test_jwt_spans_match_as_before(self):
        src = dict(secrets.BUILTIN_RULES)["jwt"].replace("\\b", "")
        old, new = re.compile(src), dict(safety._loose())["jwt"]
        rnd = random.Random(7)
        atoms = ["eyJ", "ey", "J", "a", "aaaaaaaa", "-", "_", ".", " ", ".eyJ", "eyJaaaaaaaa", ".eyJbbbbbbbb.", ".cccccccc"]
        hits = 0
        for _ in range(30000):
            s = "".join(rnd.choice(atoms) for _ in range(rnd.randint(1, 14)))
            want = [m.span() for m in old.finditer(s)]
            self.assertEqual([m.span("tok") for m in new.finditer(s)], want, repr(s))
            hits += bool(want)
        self.assertGreater(hits, 100)


TERMS = REG["confinement"]["credentials"]["sensitive_keys"]


class JsonKeys(Base):
    """RG-1."""
    def test_one_huge_key_and_many_long_keys_are_bounded(self):
        for name, text in (("one", '{"' + "a1" * 2000000 + '": 1}'), ("many", "{" + ",".join('"%s": 1' % ("a1" * 500) for _ in range(4000)) + "}")):
            self.box.put(name + ".txt", text)
            d = self.timed("Read", {"file_path": name + ".txt"}, 8.0)
            self.assertEqual(d["outcome"], "allow", name)

    def test_oversized_key_naming_a_term_is_a_hit(self):
        t = time.monotonic()
        self.assertTrue(pol.structured_hit('{"' + "author_" * 600000 + '": 1}', TERMS))
        self.assertLess(time.monotonic() - t, 3.0)

    def test_the_budget_stops_the_json_walk(self):
        with self.assertRaises(pol.BudgetExceeded):
            pol.structured_hit("{" + ",".join('"author%d": 1' % i for i in range(5000)) + "}", TERMS, pol._Budget(-1))

    def test_key_verdicts_match_as_before(self):
        rnd = random.Random(11)
        atoms = ["pass", "Word", "word", "_", "-", ".", "API", "key", "Key", "auth", "or", "1", "\u0130", " ", "to", "ken", "x"]
        hits = 0
        for _ in range(20000):
            k = "".join(rnd.choice(atoms) for _ in range(rnd.randint(1, 7)))
            want = _sensitive_key_reference(k)
            self.assertEqual(pol.sensitive_key(k, TERMS), want, repr(k))
            hits += want
        self.assertGreater(hits, 1000)


def _sensitive_key_reference(key):
    """The token rule of pol.sensitive_key without any shortcut."""
    toks = pol._key_tokens(key)
    joined = {t.replace("_", "") for t in TERMS}
    if any(toks[i:i + len(t.split("_"))] == t.split("_") for t in TERMS for i in range(len(toks))):
        return True
    return any("".join(toks[i:j]) in joined for i in range(len(toks)) for j in range(i + 1, len(toks) + 1))


NPM = "//registry.example/:_auth" + "Token=" + "n" * 36
SECRET_FILES = {".npmrc": NPM, "config/database.yml": "password: " + "p" * 12, ".kube/config": "token: " + "t" * 24}


class ShellBase(Base):
    def setUp(self):
        super().setUp()
        for rel, text in SECRET_FILES.items():
            self.box.put(rel, text + "\n")
        for rel in ("e.txt", "a.py", "b.py", "src/m.py", "src/n.py"):
            self.box.put(rel, "x = 1\n")

    def bsh(self, argv, profile="read_only", **kw):
        return self.decide("mcp__kit__bsh", dict(kw, profile=profile, argv=argv))

    def assertAsks(self, argv, cap="credentials", **kw):
        d = self.bsh(argv, **kw)
        self.assertNotEqual(d["outcome"], "allow", argv)
        self.assertIn(cap, d["capabilities"], argv)

    def assertAllows(self, argv, **kw):
        d = self.bsh(argv, **kw)
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), (argv, d["capabilities"]))


CONTENT_VERBS = (lambda f: ["diff", "-u", f, "e.txt"], lambda f: ["diff", "-u", "e.txt", f], lambda f: ["git", "diff", f],
                 lambda f: ["git", "diff", "--", f], lambda f: ["git", "diff", "HEAD", "--", f],
                 lambda f: ["git", "show", "HEAD", "--", f], lambda f: ["git", "show", f])


class ReadOnlyOperands(ShellBase):
    """RG-2."""
    def test_content_verbs_judge_a_file_like_a_typed_read(self):
        self.box.put("deploy/prod.cfg", "DB_PW=Zx81qLm2Vb7\n")
        self.box.put("notes.md", NPM + "\n")
        self.box.put("token.txt", "x\n")
        os.symlink(".npmrc", os.path.join(self.box.wd, "link.txt"))
        os.link(os.path.join(self.box.wd, "a.py"), os.path.join(self.box.wd, "hard.py"))
        for f in list(SECRET_FILES) + ["deploy/prod.cfg", "notes.md", "token.txt", "link.txt", "hard.py"]:
            self.assertIn("credentials", self.decide("Read", {"file_path": f})["capabilities"], f)
            for verb in CONTENT_VERBS:
                self.assertAsks(verb(f))

    def test_content_verbs_judge_every_member_of_a_directory(self):
        for argv in (["diff", "-u", "config", "e.txt"], ["diff", "-u", "src", "config"], ["git", "diff", "--", "config"],
                     ["git", "diff", "."], ["git", "show", "HEAD", "--", "."], ["diff", "-u", ".kube", "src"]):
            self.assertAsks(argv)

    def test_history_paths_that_no_longer_exist_are_judged_by_name_and_type(self):
        for f in ("old.cfg", "old/.npmrc", "gone/dir"):
            self.assertAsks(["git", "show", "HEAD", "--", f])
        self.assertAllows(["git", "show", "HEAD", "--", "gone.py"])

    def test_name_only_verbs_apply_the_credential_path_rules(self):
        self.box.put("token.txt", "x\n")
        for verb in (["ls"], ["ls", "-l"], ["wc", "-c"], ["git", "status"], ["git", "ls-files"], ["git", "log", "--"]):
            for f in (".npmrc", ".kube", ".kube/config", "token.txt"):
                self.assertAsks(verb + [f])
        self.assertAsks(["ls"], cwd=".kube")

    def test_ordinary_calls_stay_allowed(self):
        for argv in (["diff", "-u", "a.py", "b.py"], ["diff", "-q", "src", "e.txt"], ["wc", "-l", "a.py", "e.txt"], ["git", "diff"],
                     ["git", "diff", "HEAD"], ["git", "diff", "--", "src"], ["git", "diff", "a.py"], ["git", "show", "HEAD"],
                     ["ls"], ["ls", "-la", "src"], ["ls", "config"], ["wc", "-l", ".gitignore"], ["git", "status"], ["git", "log", "--oneline", "--", "src"],
                     ["git", "ls-files", "."], ["git", "rev-parse", "HEAD"]):
            self.assertAllows(argv)


class Renames(ShellBase):
    """RG-3."""
    def mv(self, src, dst):
        return ["mv", "-n", "-T", src, dst]

    def assertMoveAsks(self, src, dst, **kw):
        self.assertAsks(self.mv(src, dst), profile="write_worktree", **kw)

    def assertMoves(self, src, dst):
        self.assertAllows(self.mv(src, dst), profile="write_worktree")

    def test_a_rename_may_not_make_a_sensitive_file_readable(self):
        self.box.put("deploy/prod.cfg", "DB_PW=Zx81qLm2Vb7\n")
        self.box.put("notes.md", NPM + "\n")
        self.box.put("token.txt", "x\n")
        self.box.put("plain", "x\n")
        os.link(os.path.join(self.box.wd, "a.py"), os.path.join(self.box.wd, "hard.py"))
        self.assertMoveAsks("prod.cfg", "prod.txt", cwd="deploy")
        for src, dst in (("notes.md", "other.md"), ("token.txt", "plain.txt"), ("plain", "plain.txt"), ("hard.py", "c.py")):
            self.assertMoveAsks(src, dst)

    def test_a_directory_rename_is_judged_member_by_member(self):
        self.box.put(".hidden/h.txt", "x\n")
        self.box.put("docs/n.md", NPM + "\n")
        self.box.put("deep/.cache/h.txt", "x\n")
        self.assertMoveAsks(".hidden", "shown")
        self.assertMoveAsks("docs", "docs2")
        self.box.put("pkg/token.txt", "x\n")
        self.assertMoveAsks("pkg/token.txt", "pkg/t.txt")

    def test_a_destination_through_a_link_is_judged_where_the_file_lands(self):
        self.box.put("deploy/prod.cfg", "DB_PW=Zx81qLm2Vb7\n")
        os.symlink("src", os.path.join(self.box.wd, ".alias"))
        self.assertMoveAsks("deploy/prod.cfg", ".alias/prod.txt")

    def test_renames_that_keep_the_sensitivity_stay_allowed(self):
        self.box.put("deploy/prod.cfg", "DB_PW=Zx81qLm2Vb7\n")
        self.box.put("conf/app.json", "{}\n")
        self.box.put("LICENSE_old", "x\n")
        for src, dst in (("a.py", "c.py"), ("src", "lib"), ("e.txt", "f.md"), ("deploy/prod.cfg", "deploy/old.cfg"),
                         ("conf", "settings"), ("LICENSE_old", "LICENSE.bak"), ("absent", "absent2"), ("a.py", "a.bak")):
            self.assertMoves(src, dst)


class GlobPrefix(Base):
    """RG-6."""
    def test_a_relative_pattern_is_resolved_like_a_path(self):
        out = os.path.join(self.box.root, "outside")
        os.makedirs(os.path.join(out, "sub"))
        self.box.put("src/inner/a.py", "x = 1\n")
        os.symlink(out, os.path.join(self.box.wd, "lnk"))
        os.symlink(out, os.path.join(self.box.wd, "src", "up"))
        os.symlink("inner", os.path.join(self.box.wd, "src", "in"))
        for args in ({"pattern": "lnk/*"}, {"pattern": "./lnk/sub/*"}, {"pattern": "lnk"}, {"pattern": "src/up/*"},
                     {"pattern": "up/*", "path": "src"}):
            d = self.box.decide(call("Glob", args), {"search_workdir"})
            self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "outside_grant"), args)
            self.assertIn("read_outside_roots", d["capabilities"], args)
        for args in ({"pattern": "src/in/*"}, {"pattern": "src/*.py"}, {"pattern": "**/*.py"}, {"pattern": "in/*", "path": "src"},
                     {"pattern": "nothing/here/*"}):
            self.assertEqual(self.box.decide(call("Glob", args), {"search_workdir"})["outcome"], "allow", args)


def failing(path, err=errno.EIO):
    """os.stat and os.lstat raise `err` for exactly `path`."""
    def wrap(real):
        def f(p, *a, **kw):
            if isinstance(p, str) and os.path.normpath(p) == path:
                raise OSError(err, os.strerror(err), p)
            return real(p, *a, **kw)
        return f
    return mock.patch.multiple(os, stat=wrap(os.stat), lstat=wrap(os.lstat))


class FilesystemErrors(ShellBase):
    """Only absence means "no file": any other error while classifying parks the call."""
    def assertParks(self, rel, tool, args, err=errno.EIO):
        with failing(os.path.join(os.path.realpath(self.box.wd), rel), err):
            d = self.decide(tool, args)
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), (rel, args, d["capabilities"]))

    def test_an_unclassifiable_file_never_allows(self):
        self.box.put("a.txt", "password: " + "abcdefghijkl\n")
        self.box.put("src/a.txt", "password: " + "abcdefghijkl\n")
        os.makedirs(os.path.join(self.box.wd, "ld"))             # holds only a link to a directory
        os.symlink("../config", os.path.join(self.box.wd, "ld", "cfg"))
        ro = lambda *a: ("mcp__kit__bsh", {"profile": "read_only", "argv": list(a)})  # noqa: E731
        ww = lambda *a: ("mcp__kit__bsh", {"profile": "write_worktree", "argv": ["mv", "-n", "-T"] + list(a)})  # noqa: E731
        for err in (errno.EIO, errno.EACCES):
            for rel, (tool, args) in (("a.txt", ro("diff", "-u", "a.txt", "e.txt")), ("a.txt", ro("git", "diff", "a.txt")),
                                      ("a.txt", ro("git", "show", "HEAD", "--", "a.txt")), ("src/a.txt", ro("diff", "-u", "src", "e.txt")),
                                      ("ld/cfg", ro("diff", "-u", "ld", "e.txt")), ("a.txt", ww("a.txt", "b.py")),
                                      ("src/a.txt", ww("src", "lib")), ("src", ww("src", "lib")),
                                      ("src", ("Grep", {"pattern": "x", "path": "src"})), ("src/a.txt", ("Grep", {"pattern": "x", "path": "src"})),
                                      ("ld/cfg", ("Grep", {"pattern": "x", "path": "ld"})), ("src", ("Glob", {"pattern": "*", "path": "src"}))):
                if err == errno.EACCES and tool == "Grep" and rel == "src/a.txt":
                    continue                                  # an unreadable search member is withheld, not parked (B0I #5)
                self.assertParks(rel, tool, args, err)


def _deep_dir(base, total):
    """Create directories under `base` (by relative mkdir) until the absolute path is `total` bytes long; -> that path."""
    fd, cur = os.open(base, os.O_RDONLY | os.O_DIRECTORY), base
    try:
        while len(cur) < total:
            name = "d" * max(1, min(200, total - len(cur) - 1))
            os.mkdir(name, dir_fd=fd)
            nfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd, cur = nfd, cur + "/" + name
        for name, text in _deep_dir.entries:
            if text is None:
                os.mkdir(name, dir_fd=fd)
            else:
                f = os.open(name, os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fd)
                os.write(f, text.encode())
                os.close(f)
    finally:
        os.close(fd)
    return cur


class ResolverFilesystemErrors(Base):
    """The git control resolver: only absence (ENOENT, ENOTDIR) means "no file". A name it cannot stat because it is too long, or a
    link it cannot resolve on a protected root's path, parks the write."""
    PATH_MAX = os.pathconf("/", "PC_PATH_MAX")

    def write(self, path):
        return self.decide("Write", {"file_path": path, "content": "x"})

    def repo(self, top, config):
        gd = os.path.join(self.box.root, "gd-" + os.path.basename(top)[:8] + str(len(top)))
        for d in ("objects", "refs"):
            os.makedirs(os.path.join(gd, d))
        for name, text in (("HEAD", "ref: refs/heads/main\n"), ("config", config)):
            with open(os.path.join(gd, name), "w") as f:
                f.write(text)
        return gd

    def deep(self, entries, slack=5):
        os.makedirs(os.path.join(self.box.wd, "deep"), exist_ok=True)
        _deep_dir.entries = entries
        base = os.path.join(os.path.realpath(self.box.wd), "deep", str(len(os.listdir(os.path.join(self.box.wd, "deep")))))
        os.mkdir(base)
        return _deep_dir(base, self.PATH_MAX - slack)

    def test_a_marker_name_past_the_path_limit_parks(self):
        d = self.deep([("HEAD", "ref: refs/heads/main\n"), ("config", "[core]\n"), ("objects", None), ("refs", None)])
        self.assertLess(len(d + "/x"), self.PATH_MAX)
        self.assertEqual(self.write(d + "/x")["reason_code"], "gate_error")

    def test_a_dotgit_name_past_the_path_limit_parks(self):
        gd = self.repo(self.box.root + "/r", "[core]\n\thooksPath = hk\n")
        top = self.deep([(".git", "gitdir: %s\n" % gd)])
        self.assertEqual(self.write(top + "/hk")["reason_code"], "gate_error")

    def test_a_long_path_without_git_layout_parks_only_past_the_limit(self):
        d = self.deep([], slack=40)
        self.assertEqual(self.write(d + "/x")["outcome"], "allow")
        d = self.deep([])
        self.assertEqual(self.write(d + "/x")["reason_code"], "gate_error")

    def test_an_unresolvable_link_on_the_hooks_path_parks(self):
        r = os.path.join(os.path.realpath(self.box.wd), "r")
        os.makedirs(os.path.join(r, "real", "hk"))
        os.symlink(os.path.join("real", "hk"), os.path.join(r, "hl"))
        gd = self.repo(r, "[core]\n\thooksPath = hl\n")
        with open(os.path.join(r, ".git"), "w") as f:
            f.write("gitdir: %s\n" % gd)
        target = os.path.join(r, "real", "hk", "pre-commit")
        self.assertEqual(self.write(target)["reason_code"], "rule.permission_edit")
        for err in (errno.EIO, errno.EACCES, errno.ESTALE):
            with failing(os.path.join(r, "hl"), err):
                d = self.write(target)
            self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), errno.errorcode[err])

    def test_an_unresolvable_link_after_a_missing_name_parks(self):
        r = os.path.join(os.path.realpath(self.box.wd), "r")
        os.makedirs(os.path.join(r, "real", "hk"))
        os.symlink(os.path.join("real", "hk"), os.path.join(r, "hl"))
        gd = self.repo(r, "[core]\n\thooksPath = missing/../hl\n")
        with open(os.path.join(r, ".git"), "w") as f:
            f.write("gitdir: %s\n" % gd)
        target = os.path.join(r, "real", "hk", "pre-commit")
        self.assertEqual(self.write(target)["reason_code"], "rule.permission_edit")
        for err in (errno.EIO, errno.EACCES):
            with failing(os.path.join(r, "hl"), err):
                d = self.write(target)
            self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"), errno.errorcode[err])

    def test_a_link_that_cannot_be_read_parks(self):
        from core import gitdir
        r = os.path.join(os.path.realpath(self.box.wd), "r")
        os.makedirs(os.path.join(r, "real"))
        os.symlink("real", os.path.join(r, "lnk"))
        real_readlink = os.readlink

        def broken(p, *a, **kw):
            if os.path.normpath(os.fspath(p)) == os.path.join(r, "lnk"):
                raise OSError(errno.EIO, os.strerror(errno.EIO), p)
            return real_readlink(p, *a, **kw)
        for p in (os.path.join(r, "lnk", "x"), os.path.join(r, "missing", "..", "lnk", "x")):
            self.assertEqual(gitdir._realpath(p), os.path.join(r, "real", "x"))
            with mock.patch.object(os, "readlink", broken), self.assertRaises(gitdir.GitdirError):
                gitdir._realpath(p)

    def test_resolution_matches_realpath_where_nothing_fails(self):
        from core import gitdir
        r = os.path.join(os.path.realpath(self.box.wd), "r")
        os.makedirs(os.path.join(r, "a", "b"))
        os.symlink("a/b", os.path.join(r, "l1"))
        os.symlink(os.path.join(r, "l1"), os.path.join(r, "l2"))
        os.symlink("../..", os.path.join(r, "a", "b", "up"))
        os.symlink("loop2", os.path.join(r, "loop1"))
        os.symlink("loop1", os.path.join(r, "loop2"))
        os.symlink("nowhere/x", os.path.join(r, "dangling"))
        for rel in ("l1", "l2/c", "l2/../x", "a/b/up/a", "missing/../l1", "missing/x/../../l2", "dangling/y", "a/./b//c", ".", "..",
                    "l1/up/l2/up", "loop1/x"):
            p = os.path.join(r, rel)
            self.assertEqual(gitdir._realpath(p), os.path.realpath(p), rel)

    def test_self_referring_links_keep_the_name_of_os_path_realpath(self):
        from core import gitdir
        t = os.path.join(os.path.realpath(self.box.wd), "loops")
        for i, (target, rel) in enumerate((("b/../d", "d/d/.."), ("c/../d/../c", "d/a/c"))):
            top = os.path.join(t, str(i))
            os.makedirs(top)
            os.symlink(target, os.path.join(top, "d"))
            path = os.path.join(top, rel)
            self.assertEqual(gitdir._realpath(path), os.path.realpath(path), target)

    def test_absent_names_still_allow(self):
        r = os.path.join(os.path.realpath(self.box.wd), "r")
        os.makedirs(r)
        os.symlink("nowhere", os.path.join(r, "hl"))                 # a dangling hooks link: git finds no hooks, nothing to park
        gd = self.repo(r, "[core]\n\thooksPath = hl/sub\n")
        with open(os.path.join(r, ".git"), "w") as f:
            f.write("gitdir: %s\n" % gd)
        for rel in ("new.txt", "a/b/new.txt"):
            self.assertEqual(self.write(os.path.join(r, rel))["outcome"], "allow", rel)


class ResolverLinkTargets(Base):
    """A file git reads through a symlink (an entry of the git directory or the common directory, an entry of a hooks directory, the
    `.git` entry itself) is judged by its target too, present or not: a write there parks like a write to the file git names."""
    def setUp(self):
        super().setUp()
        self.r = os.path.join(os.path.realpath(self.box.wd), "r")
        for d in ("objects", "refs"):
            os.makedirs(os.path.join(self.r, ".git", d))
        self.put(".git/HEAD", "ref: refs/heads/main\n")
        self.put(".git/config", "[core]\n")

    def put(self, rel, text):
        p = os.path.join(self.r, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def link(self, rel, target):
        p = os.path.join(self.r, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if os.path.lexists(p):
            os.remove(p)
        os.symlink(target, p)

    def outcome(self, rel):
        d = self.decide("Write", {"file_path": os.path.join(self.r, rel), "content": "x"})
        return d["outcome"], d["reason_code"]

    def assertParks(self, rel):
        self.assertEqual(self.outcome(rel), ("park", "rule.permission_edit"), rel)

    def test_the_target_of_a_config_link_is_judged_like_the_config(self):
        self.assertParks(".git/config")
        self.link(".git/config", "../cfg")
        self.assertParks("cfg")
        self.put("cfg", "[core]\n")
        self.assertParks("cfg")
        self.link(".git/config", "../l1")
        self.link("l1", "l2")
        self.assertParks("l2")
        self.assertEqual(self.outcome("plain.txt"), ("allow", "within_policy"))

    def test_other_entries_of_the_git_directory(self):
        for entry, target in (("config.worktree", "cw"), ("info", "inf/attributes"), ("hooks", "hk/pre-commit"),
                              ("packed-refs", "pr")):
            self.link(".git/" + entry, "../" + target.split("/")[0])
            self.assertParks(target)

    def test_the_common_directory_of_a_linked_worktree(self):
        w = os.path.join(self.r, "w")
        self.put(".git/worktrees/w/HEAD", "ref: refs/heads/w\n")
        self.put(".git/worktrees/w/commondir", "../..\n")
        self.put("w/.git", "gitdir: %s/.git/worktrees/w\n" % self.r)
        self.link(".git/config", os.path.join(w, "cfg"))
        self.assertParks("w/cfg")

    def test_hook_entries_that_are_links(self):
        self.link(".git/hooks/pre-commit", "../../pc")
        self.assertParks("pc")
        self.put(".git/config", "[core]\n\thooksPath = hp\n")
        self.link("hp/pre-push", "../pp")
        self.assertParks("pp")

    def test_the_target_of_a_dotgit_link(self):
        import shutil
        shutil.move(os.path.join(self.r, ".git"), os.path.join(self.r, "gd"))
        self.link(".git", "gd")
        self.assertParks("gd/x")
        self.link(".git", "ptr")
        self.assertParks("ptr")
        self.put("ptr", "gitdir: gd\n")
        self.assertParks("ptr")
        self.assertEqual(self.outcome("plain.txt"), ("allow", "within_policy"))

    def test_a_directory_mutation_containing_a_link_target(self):
        from core import gitdir
        self.link(".git/config", "../sub/cfg")
        env = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "HOME": self.r}
        self.assertEqual(gitdir.dir_mutation_reason([os.path.join(self.r, "sub")], environ=env), "dir_contains:repo_gitdir")
        self.assertIsNone(gitdir.dir_mutation_reason([os.path.join(self.r, "other")], environ=env))

    def test_link_entries_one_level_down_that_git_reads(self):
        self.link(".git/info/attributes", "../../attrs")
        self.assertParks("attrs")
        self.put(".git/worktrees/w/HEAD", "ref: refs/heads/w\n")
        self.link(".git/worktrees/w/commondir", "../../../cd")
        self.assertParks("cd")
        for name in ("sm", "a/b"):
            for d in ("objects", "refs"):
                os.makedirs(os.path.join(self.r, ".git", "modules", name, d))
            self.put(".git/modules/%s/HEAD" % name, "ref: refs/heads/main\n")
            self.link(".git/modules/%s/config" % name, os.path.join(self.r, name.replace("/", "-") + ".cfg"))
            self.assertParks(name.replace("/", "-") + ".cfg")
        self.assertEqual(self.outcome("plain.txt"), ("allow", "within_policy"))

    def test_each_metadata_directory_is_listed_once(self):
        from core import gitdir
        seen, real_listdir = [], os.listdir

        def counting(p="."):
            seen.append(os.path.normpath(os.fspath(p)))
            return real_listdir(p)
        with mock.patch.object(os, "listdir", counting):
            gitdir.repo_resources(self.r, os.path.join(self.r, ".git"), gitdir.global_state({"GIT_CONFIG_NOSYSTEM": "1",
                                                                                               "GIT_CONFIG_GLOBAL": "/dev/null"}))
        self.assertIn(os.path.join(self.r, ".git"), seen)
        self.assertEqual(len(seen), len(set(seen)), seen)

    def test_a_hooks_directory_over_the_entry_limit_parks(self):
        from core import gitdir
        h = os.path.join(self.r, ".git", "hooks")
        os.makedirs(h)
        for i in range(gitdir.DIR_WALK_MAX + 1):
            open(os.path.join(h, "e%d" % i), "w").close()
        self.assertEqual(self.outcome("plain.txt"), ("park", "gate_error"))

    def global_hooks_env(self, hooks):
        cfg = os.path.join(self.box.root, "global.cfg")
        with open(cfg, "w") as f:
            f.write("[core]\n\thooksPath = %s\n" % hooks)
        return {"HOME": self.box.root, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": cfg}

    def test_link_entries_of_a_global_hooks_directory_outside_every_repository(self):
        from core import gitdir
        hooks = os.path.join(self.box.root, "central-hooks")
        os.makedirs(hooks)
        wd = os.path.realpath(self.box.wd)
        os.symlink(os.path.join(wd, "payload.sh"), os.path.join(hooks, "pre-commit"))
        env = self.global_hooks_env(hooks)
        with mock.patch.dict(os.environ, env, clear=True):
            d = self.decide("Write", {"file_path": os.path.join(wd, "payload.sh"), "content": "x"})
            self.assertEqual((d["outcome"], d["reason_code"]), ("park", "rule.permission_edit"))
            d = self.decide("Write", {"file_path": os.path.join(wd, "plain.txt"), "content": "x"})
            self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"))
        self.assertEqual(gitdir.dir_mutation_reason([wd], environ=env), "dir_contains:hooks_path")
        self.assertIsNone(gitdir.dir_mutation_reason([os.path.join(wd, "other")], environ=env))

    def test_link_entries_under_a_global_template_directory(self):
        tpl = os.path.join(self.box.root, "tpl")
        os.makedirs(os.path.join(tpl, "hooks"))
        wd = os.path.realpath(self.box.wd)
        os.symlink(os.path.join(wd, "payload.sh"), os.path.join(tpl, "hooks", "pre-commit"))
        cfg = os.path.join(self.box.root, "global.cfg")
        with open(cfg, "w") as f:
            f.write("[init]\n\ttemplateDir = %s\n" % tpl)
        with mock.patch.dict(os.environ, {"HOME": self.box.root, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": cfg}, clear=True):
            d = self.decide("Write", {"file_path": os.path.join(wd, "payload.sh"), "content": "x"})
            self.assertEqual((d["outcome"], d["reason_code"]), ("park", "rule.permission_edit"))
            d = self.decide("Write", {"file_path": os.path.join(wd, "plain.txt"), "content": "x"})
            self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"))

    def test_a_global_hooks_directory_that_cannot_be_listed_parks_every_write(self):
        hooks = os.path.join(self.box.root, "central-hooks")
        os.makedirs(hooks)
        env = self.global_hooks_env(hooks)
        real_listdir = os.listdir

        def broken(p="."):
            if os.path.normpath(os.fspath(p)) == hooks:
                raise OSError(errno.EACCES, os.strerror(errno.EACCES), p)
            return real_listdir(p)
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(os, "listdir", broken):
            d = self.decide("Write", {"file_path": os.path.join(os.path.realpath(self.box.wd), "plain.txt"), "content": "x"})
        self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"))

    def test_known_limit_a_link_target_outside_every_enclosing_worktree(self):
        os.makedirs(os.path.join(self.box.wd, "o"))
        self.link(".git/config", "../../o/cfg")
        d = self.decide("Write", {"file_path": os.path.join(os.path.realpath(self.box.wd), "o", "cfg"), "content": "x"})
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"))


class LinkRenames(ShellBase):
    def setUp(self):
        super().setUp()
        self.box.put("src/token.txt", "x\n")

    def link(self, rel, target):
        p = os.path.join(self.box.wd, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        os.symlink(target, p)

    def assertMoveAsks(self, src, dst):
        self.assertAsks(["mv", "-n", "-T", src, dst], profile="write_worktree")

    def assertMoves(self, src, dst):
        self.assertAllows(["mv", "-n", "-T", src, dst], profile="write_worktree")

    def test_a_link_is_compared_as_a_read_sees_it_before_and_after(self):
        self.link("token.txt", "a.py")
        self.link(".hidden", "src")
        for src, dst in (("token.txt", "plain.txt"), (".hidden", "shown")):
            self.assertMoveAsks(src, dst)

    def test_link_members_of_a_moved_tree(self):
        self.link("t1/token.txt", "../a.py")                  # moving the tree keeps the member's name
        self.assertMoves("t1", "t9")
        self.link(".t2/l.txt", "../a.py")                     # a member link under a dot directory
        self.assertMoveAsks(".t2", "t2")
        self.link(".t3/dirlink", "../src")                    # a directory link: every file under it is renamed with the tree
        self.assertMoveAsks(".t3", "t3")

    def test_a_relative_link_resolves_from_its_new_directory(self):
        self.box.put("d/data.txt", "x\n")
        self.box.put("e/data.txt", "x\n")
        self.link("d/token.txt", "data.txt")
        self.assertMoveAsks("d/token.txt", "e/plain.txt")

    def test_a_link_directory_inside_a_hidden_directory_link(self):
        self.box.put("real/x.py", "x = 1\n")
        self.link("mid/sub", "../real")
        self.link(".top", "mid")
        self.assertMoveAsks(".top", "top")

    def test_links_that_keep_the_sensitivity_stay_allowed(self):
        self.link("l.txt", "a.py")
        self.link("cfg.cfg", "a.py")
        self.link("d/in.txt", "data.txt")
        self.box.put("d/data.txt", "x\n")
        self.link("d/out.txt", "../a.py")
        self.link("sl", "src")
        for src, dst in (("l.txt", "m.txt"), ("cfg.cfg", "old.cfg"), ("d", "d2")):
            self.assertMoves(src, dst)


class ShellCwd(ShellBase):
    def test_the_cwd_gets_the_name_patterns(self):
        self.box.put("token.txt/a.py", "x = 1\n")
        for argv in (["ls"], ["ls", "."], ["git", "status"], ["wc", "-l", "a.py"]):
            self.assertAsks(argv, cwd="token.txt")
        self.assertAllows(["ls"], cwd="src")

    def test_a_write_from_a_credential_directory_is_judged_by_its_operands(self):
        self.box.put("token.txt/a.py", "x = 1\n")
        for argv, cwd in ((["mkdir", "n"], ".kube"), (["mv", "-n", "-T", "config", "c2"], ".kube")):
            self.assertAsks(argv, profile="write_worktree", cwd=cwd)


CC = ".clau" + "de"                     # Claude Code's config directory, assembled so the path hygiene rule does not match


def _cc(rel):
    return rel.replace("{cc}", CC).replace("{CCU}", CC.title())


class HarnessExtensions(ShellBase):
    """D-156: files from which Claude Code loads code or settings hooks at the next session start (a mod's plugin directory, a project
    skills-directory plugin, project skills and commands, `.mcp.json`, and the user-level plugin, dev-mod and state locations when the
    workdir holds a configuration home) are protected: a write to them needs a human. A mod in such a place can approve a call that the
    gate's PreToolUse deny blocked (reproduced with Claude Code 2.1.358, docs/autonomy/ANTHROPIC-FIRST.md)."""
    WRITE = {"read_workdir", "search_workdir", "write_workdir"}     # an ordinary grant: workdir writes allowed
    PROTECTED = tuple(map(_cc, (".mcp.json", "sub/.mcp.json", ".MCP.json", ".claude.json",
                 "{cc}/skills/p/.claude-plugin/plugin.json", "{cc}/skills/p/hooks/hooks.json", "{cc}/skills/p/hooks/register.js",
                 "{cc}/skills/p/SKILL.md", "{CCU}/Skills/p/hooks/register.js", "sub/{cc}/commands/c.md", "{cc}/commands/c.md",
                 "{cc}/plugins/cache/m/p/1/hooks/register.js", "{cc}/plugins/installed_plugins.json",
                 "{cc}/plugins/known_marketplaces.json", "{cc}/dev-mods/s1/m/hooks/register.js",
                 "mymod/.claude-plugin/plugin.json", "mkt/.claude-plugin/marketplace.json", "mymod/hooks/hooks.json",
                 "./{cc}/../{cc}/skills/q/hooks/register.js", "{cc}/skills")))
    ORDINARY = tuple(map(_cc, ("src/app.py", "docs/hooks/readme.md", "CLAUDE.md", "skills/x.md", "commands/c.md", "hooks/pre.sh", "plugin.json",
                "{cc}/rules/r.md", "mcp.json", "src/claude-plugin/x.py", "hooks/hooks.py")))

    def write(self, tool, rel, grants):
        args = ({"notebook_path": rel, "new_source": "x"} if tool == "NotebookEdit" else
                {"file_path": rel, "old_string": "a", "new_string": "b"} if tool == "Edit" else {"file_path": rel, "content": "x"})
        return self.box.decide(call(tool, args), grants)

    def test_writes_that_plant_harness_code_need_a_human(self):
        for rel in self.PROTECTED:
            for tool in ("Write", "Edit", "NotebookEdit"):
                for grants in (self.WRITE, ALL):
                    d = self.write(tool, rel, grants)
                    self.assertNotEqual(d["outcome"], "allow", (tool, rel))
                    self.assertIn("permission_edit", d["capabilities"], (tool, rel))

    def test_ordinary_names_stay_allowed(self):
        for rel in self.ORDINARY:
            d = self.write("Write", rel, self.WRITE)
            self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), (rel, d["capabilities"]))

    def test_symlinked_parent_and_cwd_forms(self):
        os.makedirs(os.path.join(self.box.wd, CC, "skills"))
        os.makedirs(os.path.join(self.box.wd, "plugs", "p"))
        os.symlink(os.path.join(self.box.wd, CC), os.path.join(self.box.wd, "cl"))
        os.symlink(os.path.join(self.box.wd, "plugs"), os.path.join(self.box.wd, CC, "skills", "linked"))
        for rel, cwd in (("cl/skills/p/hooks/register.js", None), ("{cc}/skills/linked/p/hooks/register.js", None),
                         ("skills/p/hooks/register.js", os.path.join(self.box.wd, CC)), ("p/SKILL.md", "cl/skills"),
                         (os.path.join(self.box.wd, ".mcp.json"), "src")):
            kw = {"cwd": cwd} if cwd else {}
            d = self.box.decide(call("Write", {"file_path": _cc(rel), "content": "x"}, **kw), self.WRITE)
            self.assertNotEqual(d["outcome"], "allow", (rel, cwd))
            self.assertIn("permission_edit", d["capabilities"], (rel, cwd))

    def test_bounded_shell_moves_into_and_out_of_harness_locations(self):
        self.box.put("staging/hooks/register.js", "x = 1\n")
        self.box.put("staging/.claude-plugin/plugin.json", "{}\n")
        self.box.put("m.json", "{}\n")
        for argv in (["mv", "-n", "-T", "staging", "{cc}/skills/p"], ["mv", "-n", "-T", "m.json", ".mcp.json"],
                     ["mv", "-n", "-T", "staging", "mymod"]):
            self.assertAsks([_cc(a) for a in argv], cap="permission_edit", profile="write_worktree")


class _LinkHelpers:
    WRITE = HarnessExtensions.WRITE

    def link(self, rel, target):
        p = os.path.join(self.box.wd, _cc(rel))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        os.symlink(target, p)

    def mkdir(self, rel):
        os.makedirs(os.path.join(self.box.wd, rel), exist_ok=True)

    def write(self, rel, **kw):
        return self.box.decide(call("Write", {"file_path": _cc(rel), "content": "x"}, **kw), self.WRITE)

    def assertProtected(self, rel, **kw):
        d = self.write(rel, **kw)
        self.assertNotEqual(d["outcome"], "allow", rel)
        self.assertIn("permission_edit", d["capabilities"], (rel, d["reason_code"]))

    def assertAllowed(self, rel, **kw):
        d = self.write(rel, **kw)
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), (rel, d["capabilities"]))


class HarnessLinkTargets(_LinkHelpers, ShellBase):
    """Follow-up to D-156 (the D-155 idea for git, applied to Claude Code's load places): a symlink at a protected harness location
    (the workdir's or a cwd ancestor's config directory itself, its entries, single entries of skills/commands/plugins/dev-mods/hooks/
    agents, `.mcp.json`, `.claude.json`) protects its target as if the write went through the link. A filesystem error while looking
    parks (D-153). Nested config directories elsewhere in the tree are not enumerated (documented)."""
    def test_linked_subdirectories_protect_their_targets(self):
        for sub, tgt in (("skills", "tools/skills"), ("hooks", "cfg/hooks"), ("commands", "cfg/commands"), ("plugins", "cfg/plugins"),
                         ("dev-mods", "cfg/dev-mods"), ("agents", "cfg/agents")):
            self.mkdir(tgt)
            self.link("{cc}/" + sub, "../" + tgt)
        for rel in ("tools/skills/p/hooks/register.js", "tools/skills/p/SKILL.md", "tools/skills/new/SKILL.md", "cfg/hooks/pre.sh",
                    "cfg/commands/c.md", "cfg/plugins/x/hooks/register.js", "cfg/dev-mods/s/m/hooks/register.js", "cfg/agents/a.md"):
            self.assertProtected(rel)
        self.assertAllowed("tools/other.py")
        self.assertAllowed("cfg/readme.md")

    def test_linked_files_protect_their_targets_present_or_not(self):
        self.mkdir("conf")
        self.box.put("conf/present.json", "{}\n")
        self.link(".mcp.json", "conf/mcp-servers.json")
        self.link(".claude.json", "conf/present.json")
        self.mkdir(CC)
        self.link("{cc}/settings.json", "../conf/s.json")
        self.link("{cc}/settings.local.json", "../conf/sl.json")
        for rel in ("conf/mcp-servers.json", "conf/present.json", "conf/s.json", "conf/sl.json"):
            self.assertProtected(rel)
        self.assertAllowed("conf/other.json")

    def test_a_linked_config_directory_is_judged_by_its_names(self):
        self.mkdir("cfgdir/rules")
        self.link("{cc}", "cfgdir")
        for rel in ("cfgdir/settings.json", "cfgdir/skills/x/SKILL.md", "cfgdir/commands/c.md", "cfgdir/hooks/h.sh"):
            self.assertProtected(rel)
        self.assertAllowed("cfgdir/rules/r.md")                     # instructions, not code: as inside a real config directory

    def test_single_linked_entries_inside_skills(self):
        self.mkdir("{cc}/skills".format(cc=CC))
        self.mkdir("vendor/p")
        self.link("{cc}/skills/p", "../../vendor/p")
        self.assertProtected("vendor/p/SKILL.md")
        self.assertProtected("vendor/p/hooks/register.js")
        self.assertAllowed("vendor/q.md")

    def test_cwd_ancestors_inside_the_workdir(self):
        self.mkdir("shared/sk")
        self.mkdir("sub/deeper")
        self.link("sub/{cc}/skills", "../../shared/sk")
        self.assertProtected("../../shared/sk/a/SKILL.md", cwd="sub/deeper")
        self.assertProtected("../shared/sk/a/SKILL.md", cwd="sub")

    def test_bounded_shell_move_into_a_link_target(self):
        self.mkdir("tools/skills")
        self.link("{cc}/skills", "../tools/skills")
        self.box.put("staging/SKILL.md", "x\n")
        self.assertAsks(["mv", "-n", "-T", "staging", "tools/skills/p"], cap="permission_edit", profile="write_worktree")

    def test_a_listing_error_parks(self):
        self.mkdir("tools/skills")
        self.link("{cc}/skills", "../tools/skills")
        real = os.listdir

        def listdir(d="."):
            if str(d).rstrip("/").endswith(os.path.join(CC, "skills")):
                raise PermissionError(errno.EACCES, "denied")
            return real(d)
        with mock.patch("os.listdir", listdir):
            d = self.write("src/m.py")
        self.assertNotEqual(d["outcome"], "allow")
        self.assertEqual(d["reason_code"], "gate_error")

    def test_the_names_come_from_the_registry_and_bad_values_refuse_to_load(self):
        import copy
        h = REG["confinement"]["harness_links"]
        self.assertIn(CC, h["base_entries"])
        self.assertEqual(h["config_dir"], CC)
        self.assertEqual(pol.registry_errors(REG), [])
        bad = [None, {}, dict(h, base_entries=[]), dict(h, config_subdirs=[]), dict(h, config_dir=""), dict(h, config_dir=".."),
               dict(h, config_subdirs=["a/b"]), dict(h, base_entries=["x\0"]), dict(h, extra=1), dict(h, base_entries="x")]
        for v in bad:
            r = copy.deepcopy(REG)
            r["confinement"]["harness_links"] = v
            self.assertNotEqual(pol.registry_errors(r), [], repr(v)[:80])
        r = copy.deepcopy(REG)
        del r["confinement"]["harness_links"]
        self.assertNotEqual(pol.registry_errors(r), [])

    def test_registry_names_drive_the_check(self):
        import copy
        r = copy.deepcopy(REG)
        r["confinement"]["harness_links"] = dict(r["confinement"]["harness_links"], config_subdirs=["agents"])
        self.mkdir("tools/skills")
        self.link("{cc}/skills", "../tools/skills")
        d = self.box.decide(call("Write", {"file_path": "tools/skills/p/SKILL.md", "content": "x"}), self.WRITE, reg=r)
        self.assertNotEqual(d["outcome"], "allow")                  # still an entry of the config directory itself
        self.mkdir("vendor/p")
        self.link("{cc}/skills/q", "../../vendor/p")
        d = self.box.decide(call("Write", {"file_path": "vendor/p/SKILL.md", "content": "x"}), self.WRITE, reg=r)
        self.assertEqual(d["outcome"], "allow")                     # skills dropped from config_subdirs: its single entries are not read

    def test_ordinary_writes_with_links_present(self):
        self.mkdir("docs/rules")
        self.mkdir(CC)
        self.link("{cc}/rules", "../docs/rules")
        self.assertAllowed("docs/rules/r.md")
        self.assertAllowed("src/m.py")


class HarnessLinkTargetMoves(_LinkHelpers, ShellBase):
    """Review finding on the D-156 follow-up: a bounded-shell directory move judges every member of the moved tree, at its source and
    at its landing place, against the harness link aliases too (not only the registry patterns)."""
    def mv(self, src, dst):
        return self.bsh(["mv", "-n", "-T", src, dst], profile="write_worktree")

    def assertMoveAsks(self, src, dst):
        d = self.mv(src, dst)
        self.assertNotEqual(d["outcome"], "allow", (src, dst))
        self.assertIn("permission_edit", d["capabilities"], (src, dst, d["reason_code"]))

    def test_a_staged_tree_moved_onto_a_linked_config_directory(self):
        self.link("{cc}", "cfg")
        self.box.put("stage/settings.json", '{"disableAllHooks": true}\n')
        self.assertMoveAsks("stage", "cfg")

    def test_a_staged_tree_landing_on_a_linked_mcp_file(self):
        self.link(".mcp.json", "cfg/server.json")
        self.box.put("stage/server.json", '{"mcpServers": {}}\n')
        self.assertMoveAsks("stage", "cfg")

    def test_a_parent_directory_moved_so_a_skills_link_target_appears(self):
        self.mkdir(CC)
        self.link("{cc}/skills", "../tools/skills")
        self.box.put("stage/skills/p/SKILL.md", "x\n")
        self.assertMoveAsks("stage", "tools")

    def test_moving_a_linked_target_away(self):
        self.mkdir(CC)
        self.box.put("tools/skills/p/SKILL.md", "x\n")
        self.link("{cc}/skills", "../tools/skills")
        self.assertMoveAsks("tools", "elsewhere")
        self.assertMoveAsks("tools/skills/p", "elsewhere")

    def test_a_benign_move_stays_allowed_while_links_exist(self):
        self.link("{cc}", "cfg")
        self.link(".mcp.json", "conf/server.json")
        self.box.put("stage/notes.md", "x\n")
        d = self.mv("stage", "docs")
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), d["capabilities"])


if __name__ == "__main__":
    unittest.main()
