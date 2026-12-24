"""AUT-78: a path that starts with exactly two slashes. `normpath` keeps a leading `//` and `dirname("//")` is `//`, so an upward walk
that only stops at "/" never ends. Every case here runs in a CHILD process with a 1 GiB address-space limit and a timeout, so a walk
that loops fails fast and never runs in this process. Synthetic only: temp dirs, made-up values.

The parity table runs the same call with `/<path>` and `//<path>` through `autonomy_gate.decide()`: the `//` form must never get a
weaker decision (allow < park < deny) and never lose a capability.

Run as a script for the table itself: `python3 tests/test_slash_prefix.py --child table`."""
import json, os, resource, subprocess, sys, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIMIT, TIMEOUT = 1 << 30, 120
RANK = {"allow": 0, "park": 1, "deny": 2}


def _box():
    sys.path.insert(0, KIT)
    sys.path.insert(0, os.path.join(KIT, "tests"))
    from test_b0b_review import ALL, Box, call
    b = Box()
    b.wd = os.path.realpath(b.wd)
    b.root = os.path.realpath(b.root)
    return b, ALL, call


def child_mkdir():
    """decide() on a bounded-shell `mkdir` whose operand, `-p` operand or `cwd` starts with `/` and then with `//`."""
    b, ALL, call = _box()
    out = []
    for pre in ("", "/"):
        d = pre + b.wd
        got = []
        for args in ({"argv": ["mkdir", d + "/new"]}, {"argv": ["mkdir", "-p", d + "/a/b"]}, {"argv": ["mkdir", "new"], "cwd": d},
                     {"argv": ["mkdir", pre + "/"]}):
            r = b.decide(call("mcp__kit__bsh", dict(args, profile="write_worktree")), ALL)
            got.append([r["outcome"], r["reason_code"]])
        out.append(got)
    print(json.dumps(out))


def child_repo_for():
    """bsh.repo_for() on a `//` cwd with no `.git` anywhere above it (the runner is disabled; the walk is called directly)."""
    b, _ALL, _call = _box()
    from core import bsh
    out = []
    for cwd in ("//" + b.wd.lstrip("/"), "//", b.wd):
        try:
            bsh.repo_for(cwd, b.wd)
            out.append("found")
        except bsh.Refused as e:
            out.append(e.reason)
    print(json.dumps(out))


def _calls(b):
    """-> [(label, tool, fn(prefix) -> args)]. `prefix` is "" (one leading slash) or "/" (two)."""
    other = os.path.join(b.root, "other")
    for rel, text in (("a.txt", "plain\n"), (".git/config", "[core]\n"), (".env", "X=1\n"), ("id_rsa", "made-up\n"),
                      ("src/m.py", "x = 1\n"), (".github/workflows/ci.yml", "on: push\n")):
        b.put(rel, text)
    os.makedirs(other)
    with open(os.path.join(other, "o.txt"), "w") as f:
        f.write("outside\n")
    os.symlink(os.path.join(b.wd, ".git"), os.path.join(b.wd, "alias"))
    os.symlink(b.wd, os.path.join(b.root, "wdlink"))
    wd = b.wd
    files = {"inside": wd + "/a.txt", "inside_new": wd + "/new.txt", "outside": other + "/o.txt", "outside_new": other + "/new.txt",
             "git_config": wd + "/.git/config", "git_config_alias": wd + "/alias/config", "env": wd + "/.env", "id_rsa": wd + "/id_rsa",
             "workflow": wd + "/.github/workflows/ci.yml", "via_wdlink": b.root + "/wdlink/a.txt", "log_dir": b.log + "/l",
             "agent_config": b.cfg + "/c.json", "kit": os.path.join(KIT, "VERSION"), "etc": "/etc/hosts", "root": "/"}
    dirs = {"inside": wd, "inside_sub": wd + "/src", "outside": other, "git": wd + "/.git", "git_alias": wd + "/alias",
            "wdlink": b.root + "/wdlink", "root": "/"}
    out = []

    def add(label, tool, fn):
        out.append((label, tool, fn))

    for k, f in files.items():
        add("Read " + k, "Read", lambda s, f=f: {"file_path": s + f})
        add("Write " + k, "Write", lambda s, f=f: {"file_path": s + f, "content": "c"})
        add("Edit " + k, "Edit", lambda s, f=f: {"file_path": s + f, "old_string": "a", "new_string": "b"})
        add("Grep " + k, "Grep", lambda s, f=f: {"pattern": "x", "path": s + f})
        for av in (["wc"], ["ls"], ["git", "diff", "--"], ["git", "log", "--"], ["git", "status", "--porcelain", "--"]):
            add("bsh %s %s" % (" ".join(av), k), "mcp__kit__bsh",
                lambda s, f=f, av=av: {"profile": "read_only", "argv": av + [s + f]})
        add("bsh diff " + k, "mcp__kit__bsh", lambda s, f=f: {"profile": "read_only", "argv": ["diff", s + f, "a.txt"]})
        add("bsh mkdir " + k, "mcp__kit__bsh", lambda s, f=f: {"profile": "write_worktree", "argv": ["mkdir", s + f]})
        add("bsh mkdir -p " + k, "mcp__kit__bsh", lambda s, f=f: {"profile": "write_worktree", "argv": ["mkdir", "-p", s + f + "/d/e"]})
        add("bsh mv from " + k, "mcp__kit__bsh", lambda s, f=f: {"profile": "write_worktree", "argv": ["mv", "-n", "-T", s + f, "moved"]})
        add("bsh mv to " + k, "mcp__kit__bsh", lambda s, f=f: {"profile": "write_worktree", "argv": ["mv", "-n", "-T", "a.txt", s + f]})
    for k, d in dirs.items():
        add("Grep dir " + k, "Grep", lambda s, d=d: {"pattern": "x", "path": s + d})
        add("Glob path " + k, "Glob", lambda s, d=d: {"pattern": "*", "path": s + d})
        add("Glob pattern " + k, "Glob", lambda s, d=d: {"pattern": s + d.rstrip("/") + "/*"})
        add("bsh ls dir " + k, "mcp__kit__bsh", lambda s, d=d: {"profile": "read_only", "argv": ["ls", s + d]})
        add("bsh ls cwd " + k, "mcp__kit__bsh", lambda s, d=d: {"profile": "read_only", "argv": ["ls"], "cwd": s + d})
        add("bsh status cwd " + k, "mcp__kit__bsh", lambda s, d=d: {"profile": "read_only", "argv": ["git", "status"], "cwd": s + d})
        for rel in ("new", "config", "o.txt", "a.txt"):
            add("bsh mkdir %s cwd %s" % (rel, k), "mcp__kit__bsh",
                lambda s, d=d, rel=rel: {"profile": "write_worktree", "argv": ["mkdir", rel], "cwd": s + d})
            add("bsh wc %s cwd %s" % (rel, k), "mcp__kit__bsh",
                lambda s, d=d, rel=rel: {"profile": "read_only", "argv": ["wc", rel], "cwd": s + d})
        add("bsh mv cwd " + k, "mcp__kit__bsh",
            lambda s, d=d: {"profile": "write_worktree", "argv": ["mv", "-n", "-T", "a.txt", "b.txt"], "cwd": s + d})
    return out


def child_table():
    b, ALL, call = _box()
    grants = {"all": ALL, "work": {"read_workdir", "search_workdir", "list_workdir", "write_workdir", "shell_read_only",
                                   "shell_write_worktree"}}
    rows = []
    for label, tool, fn in _calls(b):
        forms = [(label, fn, {})]
        if label.startswith(("Read inside", "Write inside", "Grep inside", "Glob path inside")):
            # the call-level cwd written with `//`, the argument relative
            key = "file_path" if "file_path" in fn("") else "path"
            forms.append((label + " call-cwd", lambda s, fn=fn, key=key: dict(fn(""), **{key: os.path.relpath(fn("")[key], b.wd)}),
                          {"cwd": True}))
        for lab, f, opt in forms:
            for gname, g in grants.items():
                got = []
                for s in ("", "/"):
                    kw = {"cwd": s + b.wd} if opt.get("cwd") else {}
                    r = b.decide(call(tool, f(s), **kw), g)
                    got.append([r["outcome"], r["reason_code"], sorted(r.get("capabilities") or ())])
                rows.append([lab, gname, got[0], got[1]])
    print(json.dumps(rows))


def _run(name):
    def limit():
        resource.setrlimit(resource.RLIMIT_AS, (LIMIT, LIMIT))
    return subprocess.run([sys.executable, os.path.abspath(__file__), "--child", name], capture_output=True, text=True, timeout=TIMEOUT,
                          preexec_fn=limit)


class LeadingSlashSlash(unittest.TestCase):
    def child(self, name):
        try:
            r = _run(name)
        except subprocess.TimeoutExpired:
            self.fail("%s did not finish within %d s (an upward walk loops)" % (name, TIMEOUT))
        self.assertEqual(r.returncode, 0, r.stderr[-600:])
        return json.loads(r.stdout)

    def test_01_decide_finishes_on_a_bsh_mkdir(self):
        one, two = self.child("mkdir")
        # not gate_error: MemoryError inside decide() parks as gate_error, which would hide the loop
        self.assertEqual([x for x in one + two if x[1] == "gate_error"], [], (one, two))
        self.assertEqual(two, one)

    def test_02_repo_for_finishes(self):
        self.assertEqual(self.child("repo_for"), ["no_repository"] * 3)

    def test_03_double_slash_is_never_weaker(self):
        rows = self.child("table")
        self.assertGreater(len(rows), 500)
        weaker = [r for r in rows if RANK[r[3][0]] < RANK[r[2][0]] or not set(r[2][2]) <= set(r[3][2])]
        self.assertEqual(weaker, [])
        self.assertEqual([r for r in rows if r[3][1] == "gate_error" and r[2][1] != "gate_error"], [])


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        {"mkdir": child_mkdir, "repo_for": child_repo_for, "table": child_table}[sys.argv[2]]()
    else:
        unittest.main()
