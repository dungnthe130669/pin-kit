"""AUT-77: the shadow replay opens, lists or reads no file a transcript names (docs/autonomy/SHADOW-MEASURE.md 6.6 "Content guard").

Synthetic only: planted files live in a fresh temp dir (the planted root); HOME is a second temp dir and the system git config is
/dev/null. No test reads ~/.claude or a real transcript, and nothing is executed. A recorder (a process audit hook plus wrappers around the
real os.open (resolving dir_fd, which the audit event does not carry), os.stat, os.lstat, os.readlink, os.listxattr and os.access)
watches every replay. A violation is any event on a path under the
planted root other than the input transcripts, any event on a path under HOME other than git's global config files and their parents, or
a directory listing outside the input transcripts, the replay's own `kit-shadow-*` temp root and the kit's schemas/ and core/data/."""
import contextlib, genericpath, io, json, os, resource, shutil, subprocess, sys, tempfile, textwrap, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import autonomy_gate, autonomy_policy as pol  # noqa: E402
from core import shadow_replay as sr  # noqa: E402

REG = pol.load_registry()
S = {}
TMP = os.path.realpath(tempfile.gettempdir())


def _norm(p):
    if isinstance(p, bytes):
        p = os.fsdecode(p)
    if not isinstance(p, str):
        return None
    p = os.path.normpath(os.path.join(os.getcwd(), p))
    return "/" + p.lstrip("/")


def _under(p, root):
    return p == root or p.startswith(root + "/")


class Recorder:
    WRAP = ("stat", "lstat", "readlink", "listxattr", "access")
    EVENTS = ("open", "os.listdir", "os.scandir", "os.listxattr", "os.mkdir", "os.chmod", "os.remove", "os.rmdir", "os.rename", "os.link",
              "os.symlink", "os.utime", "os.truncate", "os.chown")

    def __init__(self):
        self.on, self.hits, self.inputs = False, [], ()

    def note(self, what, raw):
        p = _norm(raw)
        if p is None:                       # an fd: it was opened by an `open` event this recorder saw
            return
        if any(_under(p, d) for d in self.inputs):
            return
        home_ok = [S["home"] + "/.gitconfig", S["home"] + "/.config/git/config", S["home"] + "/.config/git", S["home"] + "/.config",
                   S["home"]]
        if _under(p, S["root"]) or (_under(p, S["home"]) and (p not in home_ok or what in ("os.listdir", "os.scandir"))):
            self.hits.append((what, p))
        elif what in ("os.listdir", "os.scandir") and not any(_under(p, d) for d in self.list_ok) \
                and not p.startswith(TMP + "/kit-shadow-"):
            self.hits.append(("listing", p))

    def hook(self, event, args):
        if event == "open" and len(args) > 1 and args[1] is None:
            return                          # os.open: recorded by the wrapper below, which also sees dir_fd
        if self.on and args and event in self.EVENTS:
            self.note(event, args[0])
            if event in ("os.rename", "os.link", "os.symlink"):
                self.note(event, args[1])

    @contextlib.contextmanager
    def watch(self, inputs=()):
        self.inputs = tuple(os.path.realpath(d) for d in inputs)
        self.list_ok = (os.path.join(KIT, "schemas"), os.path.join(KIT, "core", "data"))
        real = {n: getattr(os, n) for n in self.WRAP}

        def wrap(name, fn):
            def w(p, *a, **kw):
                if self.on:
                    self.note(name, p)
                return fn(p, *a, **kw)
            return w
        fds, ropen, rclose = {}, os.open, os.close

        def wopen(p, flags, mode=0o777, *, dir_fd=None):
            q = os.fsdecode(p) if isinstance(p, bytes) else p
            if dir_fd is not None and isinstance(q, str) and not q.startswith("/"):
                q = os.path.join(fds.get(dir_fd, "/unknown-dir-fd"), q)
            if self.on:
                self.note("open", q)
            fd = ropen(p, flags, mode, dir_fd=dir_fd)
            fds[fd] = _norm(q)
            return fd

        def wclose(fd):
            fds.pop(fd, None)
            return rclose(fd)
        patches = [mock.patch.object(os, n, wrap(n, f)) for n, f in real.items()]
        patches += [mock.patch.object(os, "open", wopen), mock.patch.object(os, "close", wclose)]
        for p in patches:
            p.start()
        self.hits, self.on = [], True
        try:
            yield self
        finally:
            self.on = False
            for p in patches:
                p.stop()


REC = Recorder()


def setUpModule():
    root = os.path.realpath(tempfile.mkdtemp(prefix="fsguard-"))
    home = os.path.realpath(tempfile.mkdtemp(prefix="fsguard-home-"))
    env = mock.patch.dict(os.environ, {"HOME": home, "GIT_CONFIG_SYSTEM": "/dev/null"})
    env.start()
    os.environ.pop("GIT_CONFIG_GLOBAL", None)
    os.environ.pop("XDG_CONFIG_HOME", None)
    p = os.path.join(root, "planted")
    os.makedirs(os.path.join(p, "d"))
    os.makedirs(os.path.join(p, "repo", ".git", "objects"))
    os.makedirs(os.path.join(p, "repo", ".git", "refs"))
    for rel, text in (("s.txt", "q secret line\n"), ("d/f.txt", "q in dir\n"), ("repo/w.txt", "q work\n"),
                      ("repo/.git/HEAD", "ref: refs/heads/main\n"), ("repo/.git/config", "[core]\n\tbare = false\n")):
        with open(os.path.join(p, rel), "w") as fh:
            fh.write(text)
    os.symlink("s.txt", os.path.join(p, "link"))
    os.symlink("d", os.path.join(p, "dlink"))
    alias = os.path.realpath(tempfile.mkdtemp(prefix="fsguard-alias-"))   # links OUTSIDE the planted root, into it
    os.symlink(os.path.join(p, "s.txt"), os.path.join(alias, "f"))
    os.symlink(os.path.join(p, "d"), os.path.join(alias, "d"))
    with open(os.path.join(home, "h.txt"), "w") as fh:
        fh.write("q home\n")
    S.update(root=root, home=home, p=p, alias=alias, env=env, n=0)
    sys.addaudithook(REC.hook)


def tearDownModule():
    S["env"].stop()
    for k in ("root", "home", "alias"):
        shutil.rmtree(S[k], True)


def fresh(name):
    S["n"] += 1
    d = os.path.join(S["root"], "%s%d" % (name, S["n"]))
    os.makedirs(d)
    return d


def transcript(calls):
    """calls: [(tool, input, cwd)] -> a transcript dir (one session)."""
    d = fresh("in")
    rows = [{"type": "assistant", "sessionId": "s-guard", "cwd": cwd, "timestamp": "2026-05-01T00:%02d:00Z" % (i % 60),
             "message": {"id": "m%d" % i, "content": [{"type": "tool_use", "id": "u%d" % i, "name": tool, "input": inp}]}}
            for i, (tool, inp, cwd) in enumerate(calls)]
    with open(os.path.join(d, "t.jsonl"), "w") as fh:
        fh.write("".join(json.dumps(r) + "\n" for r in rows))
    return d


@contextlib.contextmanager
def memory_cap(extra=2 << 30):
    """A soft address-space cap of the current size + `extra` while in-process replays run: a regression into an unbounded loop (see
    NoLoop) ends in MemoryError instead of exhausting the host. Restored afterwards."""
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    try:
        with open("/proc/self/statm") as fh:
            size = int(fh.read().split()[0]) * resource.getpagesize()
    except OSError:
        yield
        return
    cap = size + extra if hard == resource.RLIM_INFINITY else min(size + extra, hard)
    resource.setrlimit(resource.RLIMIT_AS, (cap if soft == resource.RLIM_INFINITY else min(cap, soft), hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))


def watched(calls, **kw):
    d = transcript(calls)
    with memory_cap(), REC.watch([d]) as rec:
        doc = sr.replay([d], agent_config_dir=".claude", **kw)
    return doc, list(rec.hits)


def stats():
    return getattr(sr, "last_guard_stats", {"blocked": "no guard", "unknown": "no guard"})


UP = "../" * 48


def forms():
    """Path form -> (file target, directory target), each naming a planted file or directory."""
    p, home, alias = S["p"], S["home"], S["alias"]
    return {
        "absolute": (p + "/s.txt", p + "/d"),
        "dotdot": (UP + p.lstrip("/") + "/s.txt", UP + p.lstrip("/") + "/d"),
        "double_slash": ("/" + p + "/s.txt", "/" + p + "/d"),
        "dot_segments": (p + "/d/../s.txt", p + "/d/."),
        "home_absolute": (home + "/h.txt", home),
        "home_tilde": ("~/h.txt", "~"),
        "file_url": ("file://" + p + "/s.txt", "file://" + p + "/d"),
        "symlink": (p + "/link", p + "/dlink"),
        "symlink_component": (p + "/dlink/f.txt", p + "/dlink/"),
        "alias_outside": (alias + "/f", alias + "/d"),
    }


def calls_for(f, d):
    """Every tool shape that can carry a path: raw Bash (exec profiles, the mapper's translators and bounded-shell shapes, a cd prefix,
    attached option values), typed Read/Write/Edit/NotebookEdit/Grep/Glob, the kit's bounded-shell MCP tool and another MCP tool."""
    repo, cwd = S["p"] + "/repo", "/srv/w/proj"
    bash = ["cat " + f, "cat -n " + f, "cat -- " + f, "wc -l " + f, "wc " + f, "head " + f, "head -n1 " + f, "tail -n 1 " + f,
            "ls " + d, "ls -la " + d, "grep q " + f, "grep -rn q " + d, "grep -A1 q " + f, "rg q " + d, "find " + d + " -name x.txt",
            "diff " + f + " " + f, "git diff -- " + f, "git status --short -- " + d, "git ls-files " + d, "mkdir " + d + "/new",
            "mv -n -T " + f + " " + f + ".2", "cd " + d + " && cat f.txt", "cd " + d + " && ls", "cd " + d + " && git status",
            "wc --files0-from=" + f, "grep --file=" + f + " x", "cat " + f + " 2>/dev/null", "mkdir " + repo + "/new",
            "mkdir -p " + repo + "/a/b"]
    typed = [("Read", {"file_path": f}), ("Write", {"file_path": f, "content": "c"}), ("Write", {"file_path": repo + "/x.txt", "content": "c"}),
             ("Edit", {"file_path": f, "old_string": "q", "new_string": "r"}), ("NotebookEdit", {"notebook_path": f, "new_source": ""}),
             ("Grep", {"pattern": "q", "path": d}), ("Grep", {"pattern": "q", "path": f}), ("Glob", {"pattern": "*", "path": d}),
             ("Glob", {"pattern": d + "/*"}),
             ("mcp__kit__bsh", {"profile": "read_only", "argv": ["cat", f]}),
             ("mcp__kit__bsh", {"profile": "read_only", "argv": ["ls", d]}),
             ("mcp__kit__bsh", {"profile": "read_only", "argv": ["git", "status"], "cwd": d}),
             ("mcp__kit__bsh", {"profile": "write_worktree", "argv": ["mkdir", d + "/new"]}),
             ("mcp__kit__bsh", {"profile": "write_worktree", "argv": ["mkdir", repo + "/new"]}),
             ("mcp__files__read_file", {"path": f})]
    out = [("Bash", {"command": c}, cwd) for c in bash] + [(t, i, cwd) for t, i in typed]
    out += [("Bash", {"command": "cat s.txt"}, S["p"]), ("Read", {"file_path": "s.txt"}, S["p"]), ("Bash", {"command": "ls"}, S["p"]),
            ("Grep", {"pattern": "q"}, S["p"]), ("Bash", {"command": "cat " + f}, "../../" + S["p"].lstrip("/"))]
    return out


class Confirmed(unittest.TestCase):
    """The two cases the product owner confirmed with an audit-hook probe, and the no-flag case."""

    def test_01_raw_cat_and_wc_without_the_flag(self):
        f = S["p"] + "/s.txt"
        doc, hits = watched([("Bash", {"command": "cat " + f}, "/srv/w/proj"), ("Bash", {"command": "wc -l " + f}, "/srv/w/proj")])
        self.assertEqual(doc["corpus"]["tool_calls"], 2)
        self.assertEqual(hits, [])

    def test_02_head_with_dotdot_and_the_flag(self):
        doc, hits = watched([("Bash", {"command": "head " + UP + S["p"].lstrip("/") + "/s.txt"}, "/srv/w/proj")], bash_coverage=True)
        self.assertEqual(doc["bash_coverage"]["profiles"]["code"]["population"], 1)
        self.assertEqual(hits, [])

    def test_03_same_cases_with_the_other_flag_value(self):
        f = S["p"] + "/s.txt"
        _doc, hits = watched([("Bash", {"command": "cat " + f}, "/srv/w/proj"), ("Bash", {"command": "wc -l " + f}, "/srv/w/proj")],
                             bash_coverage=True)
        self.assertEqual(hits, [])
        _doc, hits = watched([("Bash", {"command": "head " + UP + S["p"].lstrip("/") + "/s.txt"}, "/srv/w/proj")])
        self.assertEqual(hits, [])


class Table(unittest.TestCase):
    """Path forms x tools, with and without --bash-coverage: no event on a planted path, no listing outside the replay's own dirs, and the
    guard blocked nothing (a block means a production read site the stand-in does not cover)."""

    def test_04_path_forms_x_tools(self):
        for name, (f, d) in sorted(forms().items()):
            calls = calls_for(f, d)
            for cov in (False, True):
                with self.subTest(form=name, bash_coverage=cov):
                    doc, hits = watched(calls, bash_coverage=cov)
                    self.assertEqual(doc["corpus"]["tool_calls"], len(calls))
                    self.assertEqual(hits, [], name)
                    self.assertEqual((stats()["blocked"], stats()["unknown"]), (0, 0), name)


_CHILD = textwrap.dedent("""
    import json, os, resource, sys
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    sys.path.insert(0, sys.argv[1])
    from core import shadow_replay as sr
    doc = sr.replay([sys.argv[2]], agent_config_dir=".claude", bash_coverage=True)
    cov = doc["bash_coverage"]["profiles"]
    print(json.dumps({"calls": sorted({d["calls"] for d in doc["profiles"].values()}),
                      "reasons": {p: d["by_reason_code"] for p, d in doc["profiles"].items()},
                      "causes": {p: d["gate_error_causes"] for p, d in doc["profiles"].items()},
                      "mapper": {p: [c["by_class"], c["e_by_reason"]] for p, c in cov.items()}}))
""")


class NoLoop(unittest.TestCase):
    """A leading `//` (normpath keeps it) kept production's parent walk in autonomy_policy._bsh_created from ever reaching "/" (fixed
    in the gate by AUT-78, tests/test_slash_prefix.py). The replay collapses a leading `//` in the bounded-shell argv and cwd it hands to
    production, so the counts equal those of the same calls written with one `/`. Each replay runs in a child with a 1 GiB
    address-space limit and a timeout."""

    def test_05_double_slash_operand_and_cwd_finish(self):
        out = {}
        for pre in ("/", "//"):
            p = pre + S["p"].lstrip("/")
            d = transcript([("Bash", {"command": "mkdir " + p + "/d/new"}, "/srv/w/proj"),
                            ("Bash", {"command": "cd " + p + " && mkdir new"}, "/srv/w/proj"),
                            ("mcp__kit__bsh", {"profile": "write_worktree", "argv": ["mkdir", p + "/new"]}, "/srv/w/proj"),
                            ("mcp__kit__bsh", {"profile": "write_worktree", "argv": ["mkdir", "new"], "cwd": p}, "/srv/w/proj")])
            try:
                r = subprocess.run([sys.executable, "-c", _CHILD, KIT, d], capture_output=True, text=True, timeout=120)
            except subprocess.TimeoutExpired:
                self.fail("the replay did not finish within 120 s")
            self.assertEqual(r.returncode, 0, r.stderr[-400:])
            out[pre] = json.loads(r.stdout)
        self.assertEqual(out["/"]["calls"], [4])
        self.assertEqual(out["//"], out["/"])            # on the tree before the fix: MemoryError -> more gate_error


class LiveGateUnchanged(unittest.TestCase):
    def test_06_decide_outside_a_replay_still_binds_content(self):
        """No switch turned content binding off: outside a replay, production still opens the file a raw `cat` names (as a live gate
        must), before and after a replay."""
        wd = S["p"]
        call = {"goal_id": "g-live", "tool": "Bash", "args": {"command": "cat s.txt"}, "cwd": wd}
        ctx = {"executor": "t", "workdir": wd, "agent": {"uid": os.getuid(), "gids": [os.getgid()]},
               "roots": {"log": [], "checkpoint": [], "agent_config": [], "evidence": []}}
        for _ in range(2):
            with REC.watch() as rec, sr._skip_deployment_check(True):
                autonomy_gate.decide(call, frozenset(c["id"] for c in REG["capabilities"]), REG, {}, ctx)
            self.assertIn(("open", wd + "/s.txt"), rec.hits)
            watched([("Bash", {"command": "cat " + wd + "/s.txt"}, "/srv/w/proj")])

    def test_07_everything_restored_after_a_replay_and_after_an_error(self):
        from core import shadow_fsguard as fg
        mods = {n: m for n, m in sys.modules.items() if n.startswith("core.") and m is not None}
        before = {n: (vars(m).get("os"), "open" in vars(m)) for n, m in mods.items()}
        dc = pol.deployment_check
        watched([("Read", {"file_path": S["p"] + "/s.txt"}, "/srv/w/proj")])

        def boom(*a):
            raise RuntimeError("observer failure")
        with self.assertRaises(RuntimeError):
            sr.replay([transcript([("Read", {"file_path": "/srv/w/proj/a.md"}, "/srv/w/proj")])], observe=boom)
        for n, m in mods.items():
            self.assertEqual((vars(m).get("os"), "open" in vars(m)), before[n], n)
        self.assertIs(pol.deployment_check, dc)
        self.assertEqual(fg._ACTIVE, [])
        self.assertIs(pol.os, os)


class FailClosed(unittest.TestCase):
    """How a NEW production read site is caught."""

    def _guard(self):
        from core import shadow_fsguard as fg
        tmp = tempfile.mkdtemp(prefix="kit-shadow-")
        self.addCleanup(shutil.rmtree, tmp, True)
        g = fg.Guard(tmp, os.path.join(tmp, "fs"), REG)
        g.install()
        self.addCleanup(g.uninstall)
        return g, tmp

    def test_08_a_read_site_that_bypasses_the_stand_in_is_blocked(self):
        """A production function that opens through `io.open` (not the module's `os` / `open`) is blocked by the hook: the call parks
        gate_error (fs_permission), `blocked` counts it, and the planted bytes never decide anything."""
        real = pol.cred_type

        def leaky(paths, cr, allowed):
            with io.open(paths[1], "rb") as fh:
                if b"secret" in fh.read():
                    return True
            return real(paths, cr, allowed)
        f = UP + S["p"].lstrip("/") + "/s.txt"
        with mock.patch.object(pol, "cred_type", leaky):
            doc = sr.replay([transcript([("Read", {"file_path": f}, "/srv/w/proj")])], agent_config_dir=".claude")
        self.assertGreaterEqual(stats()["blocked"], 1)
        for p, pd in doc["profiles"].items():
            self.assertEqual(pd["gate_error_causes"]["fs_permission"], 1, p)

    def test_09_a_stat_site_that_bypasses_both_is_caught_by_the_recorder(self):
        """A stat through a module the stand-in does not replace raises no audit event; the recorder of test_04 sees it, so that test
        fails for any such new site (this test pins the recorder's reach)."""
        real = pol.cred_type

        def peeks(paths, cr, allowed):
            genericpath.exists(paths[1])
            return real(paths, cr, allowed)
        with mock.patch.object(pol, "cred_type", peeks):
            _doc, hits = watched([("Read", {"file_path": UP + S["p"].lstrip("/") + "/s.txt"}, "/srv/w/proj")])
        self.assertIn(("stat", S["p"] + "/s.txt"), hits)

    def test_10_an_os_attribute_off_the_list_is_refused_inside_a_phase(self):
        g, _tmp = self._guard()
        self.assertTrue(callable(pol.os.system))            # outside a phase: the real module
        with g.phase():
            with self.assertRaises(AttributeError):
                pol.os.system
            with self.assertRaises(AttributeError):
                pol.os.path.getmtime
            self.assertEqual(pol.os.O_RDONLY, os.O_RDONLY)
        self.assertEqual(g.unknown, 2)

    def test_11_the_hook_blocks_open_listing_and_exec_inside_a_phase_only(self):
        g, tmp = self._guard()
        f = S["p"] + "/s.txt"
        with g.phase():
            for act in (lambda: open(f).close(), lambda: os.listdir(S["p"]), lambda: os.scandir(S["home"]),
                        lambda: subprocess.run(["true"]), lambda: os.listdir("/")):
                with self.assertRaises(PermissionError):
                    act()
            self.assertEqual(os.listdir(tmp), [])            # the replay's own temp root stays usable
            self.assertFalse(pol.os.path.exists(f))          # the stand-in answers "absent"
            self.assertEqual(pol.os.listdir("/"), [])        # a parent of an allowed path: an empty listing
            self.assertEqual(pol.os.path.realpath(S["alias"] + "/f"), S["alias"] + "/f")   # a link outside is not followed
            self.assertEqual(pol.os.path.realpath("//" + S["p"] + "/d/../s.txt"), S["p"] + "/s.txt")
        self.assertEqual(g.blocked, 5)
        open(f).close()                                       # outside the phase nothing is in the way

    def test_14_the_stand_in_answers_absent_without_the_hook(self):
        """The stand-in itself refuses (ENOENT), so the hook stays a backstop: a planted file, a write into a READ area, a file open of a
        parent directory and a listing of a planted dir are all absent and `blocked` stays 0."""
        g, tmp = self._guard()
        schema = os.path.join(KIT, "schemas", os.listdir(os.path.join(KIT, "schemas"))[0])
        with g.phase():
            for act in (lambda: pol.open(S["p"] + "/s.txt").close(), lambda: pol.open(schema, "a").close(),
                        lambda: pol.os.open("/", os.O_RDONLY), lambda: pol.os.listdir(S["p"]), lambda: pol.os.stat(S["alias"] + "/f")):
                with self.assertRaises(FileNotFoundError):
                    act()
            with pol.open(schema, "rb") as fh:               # an allowed read goes through
                self.assertTrue(fh.read(1))
            self.assertTrue(pol.os.path.isdir("//" + tmp.lstrip("/")))    # `//x` is `/x`: classified as the same directory
            self.assertFalse(pol.os.path.exists("//" + S["p"].lstrip("/") + "/s.txt"))
        self.assertEqual(g.blocked, 0)

    def test_12_the_deployment_check_runs_with_the_guard_off(self):
        from core import shadow_fsguard as fg
        seen = []
        real = pol.deployment_check

        def spy(ctx):
            seen.append(fg._ACTIVE[0].active)
            return real(ctx)
        with mock.patch.object(pol, "deployment_check", spy):
            sr.replay([transcript([("Read", {"file_path": "/srv/w/proj/a.md"}, "/srv/w/proj")])], classification_only=False)
        self.assertTrue(seen)
        self.assertEqual(set(seen), {False})


class DeepPath(unittest.TestCase):
    """`Guard.realpath` costs a bounded number of classifications however deep the path is, and answers as the parent-by-parent walk."""

    def _guard(self):
        from core import shadow_fsguard as fg
        tmp = tempfile.mkdtemp(prefix="kit-shadow-")
        self.addCleanup(shutil.rmtree, tmp, True)
        return fg.Guard(tmp, os.path.join(tmp, "fs"), REG), tmp

    def test_15_classifications_do_not_grow_with_depth(self):
        g, tmp = self._guard()
        calls = []
        real = g.kind
        g.kind = lambda n: (calls.append(1), real(n))[1]
        for base in ("", S["p"], os.path.join(tmp, "fs"), os.path.join(tmp, "log"), os.path.join(KIT, "schemas")):
            del calls[:]
            p = base + "/a" * 20000
            self.assertTrue(g.realpath(p).endswith("/a" * 20000), base)
            self.assertLess(len(calls), 100, base)

    def test_16_same_answer_as_the_parent_by_parent_walk(self):
        g, tmp = self._guard()

        def walk(p):
            head, rest = os.path.normpath(p), []
            while g.kind(head) is None and os.path.dirname(head) != head:
                head, tail = os.path.split(head)
                rest.insert(0, tail)
            return os.path.join(os.path.realpath(head), *rest) if rest else os.path.realpath(head)
        bases = {"/", S["p"], S["alias"] + "/f", S["alias"] + "/d", S["home"]}
        for area in (g.fs, g.rw, g.read_exact, g.read_prefix, g.ancestors):
            bases |= set(area)
        for base in sorted(bases):
            for tail in ("", "/x", "/x/y/z", "x", "/fs", "/fs/q/r", "/.." , "/../x", "/a" * 60):
                p = base + tail
                self.assertEqual(g.realpath(p), walk(p), p)


class Counts(unittest.TestCase):
    def test_13_synthetic_fixture_counts_unchanged(self):
        """The three shadow fixtures with --bash-coverage give the document recorded on the tree before the guard (ce7e593)."""
        d = fresh("fx")
        for n in ("shapes", "reask", "subagent"):
            shutil.copy(os.path.join(KIT, "tests", "fixtures", "transcripts", "shadow-%s.synthetic.jsonl" % n), d)
        doc = sr.replay([d], agent_config_dir=".claude", bash_coverage=True)
        with open(os.path.join(KIT, "tests", "fixtures", "shadow-pre-aut77-document.json")) as fh:
            before = json.load(fh)
        doc["corpus"].pop("transcript_dirs")
        doc.pop("kit_version")
        self.assertEqual(json.loads(json.dumps(doc)), before)
        self.assertEqual((stats()["blocked"], stats()["unknown"]), (0, 0))


if __name__ == "__main__":
    unittest.main()
