"""B13 runner containment gate, keyed on EXECUTION in code, not on words (docs/autonomy/B13-S1-DECISIONS.md "S1b", item 4b;
docs/autonomy/B13-S2A-DECISIONS.md "test_no_runner").

CHANGED DELIBERATELY in S2a (0.25.21). Before S2a this file pinned "no runner yet": core/bsh.py, core/bsh_runner.py and bin/kit-bsh had to
be ABSENT. S2a adds the tier-L runner core/bsh.py and its CLI bin/kit-bsh on purpose, so that absence check is replaced by the
guarantees that still matter while the runner is NOT enabled for agents:
  (a) core/bsh.py is the ONLY new executing module in core/ (it joins KNOWN_EXECUTING), and the gate path (autonomy_policy,
      autonomy_gate, gitdir) still never executes;
  (b) within core/ only core/bsh.py imports ctypes or names the Landlock / prctl / fexecve machinery in code (so nothing else can spawn
      or confine a process for the bounded shell); bin/kit-bsh itself executes nothing (it only calls bsh.run);
  (c) NO module of the loop, executor, adapter, provider or MCP paths (core/, adapters/, providers/, every bin/ script) imports core.bsh;
      the one allowed importer is bin/kit-bsh (wiring the runner into the loop is stage S6, a reviewed change that edits this file);
  (d) `bsh.ENABLED` is False and `bsh.run()` refuses every call with `enabled: false`. CHANGED DELIBERATELY in S2b (0.25.22):
      `bsh.SECCOMP_INSTALL` now holds the 5.5 filter install (`bsh.install_seccomp`) instead of None, and the refusal is pinned WITH it
      wired (docs/autonomy/B13-S2B-DECISIONS.md E5); the filter's builder core/bsh_seccomp.py is pure (no execution import or call:
      it is NOT in KNOWN_EXECUTING, so the scan below fails if it ever gains one);
  (e) no other runner module exists (core/bsh_runner.py stays absent).
Why: S2a must ship the runner without making it reachable; S2b (seccomp) and S6 (wiring) are separate reviewed stages.

The AST scan itself is unchanged: it parses every module under core/ and finds execution IMPORTS (subprocess, pty, ctypes,
multiprocessing, a landlock/seccomp/prctl binding, also through `__import__` / `importlib.import_module` / `from os import ...`) and
execution CALLS (`os.system`, `os.popen`, `os.spawn*`, `os.posix_spawn*`, `os.fork*`, `os.exec*`, `os.fexecve`, also through
`getattr(os, "...")`). String constants, dict keys, comments and docstrings are NOT execution and are allowed. Read-only; nothing here
executes either."""
import ast, glob, os, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXEC_MODULES = frozenset({"subprocess", "pty", "ctypes", "multiprocessing", "pexpect", "landlock", "seccomp", "pyseccomp", "prctl",
                          "python_prctl", "_posixsubprocess"})
OS_EXEC = frozenset({"system", "popen", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
                     "posix_spawn", "posix_spawnp", "fork", "forkpty", "fexecve", "execl", "execle", "execlp", "execlpe", "execv", "execve",
                     "execvp", "execvpe"})
# modules that executed child processes BEFORE B13 (0.25.17); the gate path is not among them
KNOWN_EXECUTING = frozenset({"bench", "conformance", "evalrunner", "evidence_store", "hook_contract", "kpi", "run_lifecycle", "secrets",
                             "tier_smoke", "bsh"})      # bsh: the B13 S2a runner (0.25.21), the only module added on purpose
RUNNER = "bsh"
RUNNER_CLI = "bin/kit-bsh"
CONFINE_NAMES = ("landlock", "prctl", "fexecve", "subreaper", "close_range", "capset")
# a dynamic `getattr(os, name)` that is NOT execution, pinned exactly: shadow_replay._NoFsyncOs, the pass-through `os` proxy whose only
# own attribute is a no-op fsync (SHADOW-DECISIONS.md S9). Any other dynamic os attribute access counts as possible execution.
KNOWN_DYNAMIC = {"shadow_replay": ["getattr(..., None)"]}
GATE_PATH = ("autonomy_policy", "autonomy_gate", "gitdir")


def _const_str(n):
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None


def execution_uses(src):
    """Python source -> sorted list of execution imports/calls found by the AST (never by text)."""
    hits = set()
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Import):
            hits |= {"import " + a.name for a in n.names if a.name.split(".")[0] in EXEC_MODULES}
        elif isinstance(n, ast.ImportFrom) and n.module:
            top = n.module.split(".")[0]
            if top in EXEC_MODULES:
                hits.add("from " + n.module)
            elif top == "os":
                hits |= {"from os import " + a.name for a in n.names if a.name in OS_EXEC or a.name == "*"}
        elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in ("os", "posix") and n.attr in OS_EXEC:
            hits.add("%s.%s" % (n.value.id, n.attr))
        elif isinstance(n, ast.Call):
            f = n.func
            name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else None)
            arg0 = _const_str(n.args[0]) if n.args else None
            if name in ("__import__", "import_module") and (arg0 is None or arg0.split(".")[0] in EXEC_MODULES | {"os", "posix"}):
                hits.add("%s(%s)" % (name, arg0))
            if (name == "getattr" and len(n.args) >= 2 and isinstance(n.args[0], ast.Name) and n.args[0].id in ("os", "posix")):
                attr = _const_str(n.args[1])
                if attr is None or attr in OS_EXEC:
                    hits.add("getattr(..., %r)" % attr)
    return sorted(hits)


def scan_core():
    out = {}
    for f in sorted(glob.glob(os.path.join(KIT, "core", "*.py"))):
        with open(f, encoding="utf-8") as fh:
            uses = execution_uses(fh.read())
        if uses:
            out[os.path.basename(f)[:-3]] = uses
    return out


def code_names(src, words):
    """Identifiers and attribute names in CODE (never strings/comments) that contain one of `words` (case-insensitive)."""
    hits = set()
    for n in ast.walk(ast.parse(src)):
        name = n.id if isinstance(n, ast.Name) else (n.attr if isinstance(n, ast.Attribute) else (n.name if isinstance(n, (ast.FunctionDef, ast.ClassDef)) else None))
        if name and any(w in name.lower() for w in words):
            hits.add(name)
    return sorted(hits)


def imports_runner(src, inside_core):
    """True when the source imports core.bsh in any form (absolute, `from core import bsh`, relative inside core/, dynamic)."""
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Import) and any(a.name == "core.bsh" or a.name.startswith("core.bsh.") or (inside_core and a.name == "bsh") for a in n.names):
            return True
        if isinstance(n, ast.ImportFrom):
            mod = n.module or ""
            if mod == "core.bsh" or mod.startswith("core.bsh."):
                return True
            if (mod == "core" or (inside_core and n.level and mod == "")) and any(a.name == "bsh" for a in n.names):
                return True
            if inside_core and n.level and mod == "bsh":
                return True
        if isinstance(n, ast.Call):
            f = n.func
            name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else None)
            arg0 = _const_str(n.args[0]) if n.args else None
            if name in ("__import__", "import_module") and (arg0 is None or arg0 == "core.bsh" or arg0.endswith(".bsh")):
                return True
    return False


class NoRunner(unittest.TestCase):
    def test_no_new_executing_module_and_gate_path_clean(self):
        got = scan_core()
        for m, uses in KNOWN_DYNAMIC.items():
            self.assertEqual(got.pop(m, None), uses, m)
        self.assertEqual(set(got) - KNOWN_EXECUTING, set(), "a core module gained an execution import/call: %r" % got)
        for m in GATE_PATH:
            self.assertNotIn(m, got, (m, got.get(m)))

    def test_runner_modules_exactly(self):
        """(e) the runner is core/bsh.py + bin/kit-bsh; no second runner module."""
        for rel in ("core/bsh.py", RUNNER_CLI):
            self.assertTrue(os.path.isfile(os.path.join(KIT, rel)), rel)
        for rel in ("core/bsh_runner.py", "core/runner.py", "bin/kit-bsh-runner"):
            self.assertFalse(os.path.exists(os.path.join(KIT, rel)), rel)

    def test_only_the_runner_confines_or_uses_ctypes(self):
        """(b) ctypes and the confinement machinery (as code identifiers/attributes, not prose) only in core/bsh.py; kit-bsh executes nothing."""
        for f in sorted(glob.glob(os.path.join(KIT, "core", "*.py"))):
            name = os.path.basename(f)[:-3]
            if name == RUNNER:
                continue
            with open(f, encoding="utf-8") as fh:
                src = fh.read()
            uses = execution_uses(src)
            self.assertFalse([u for u in uses if "ctypes" in u], (name, uses))
            self.assertEqual(code_names(src, CONFINE_NAMES), [], name)
        with open(os.path.join(KIT, RUNNER_CLI), encoding="utf-8") as fh:
            self.assertEqual(execution_uses(fh.read()), [], RUNNER_CLI)

    def test_no_loop_executor_or_mcp_path_imports_the_runner(self):
        """(c) only bin/kit-bsh imports core.bsh (S6 wires it into the loop)."""
        files = sorted(glob.glob(os.path.join(KIT, "core", "*.py")) + glob.glob(os.path.join(KIT, "adapters", "*.py"))
                       + glob.glob(os.path.join(KIT, "providers", "*.py")) + glob.glob(os.path.join(KIT, "bin", "*"))
                       + glob.glob(os.path.join(KIT, "scripts", "*.py")))
        importers = []
        for f in files:
            with open(f, encoding="utf-8") as fh:
                src = fh.read()
            if imports_runner(src, inside_core=f.startswith(os.path.join(KIT, "core") + os.sep)):
                importers.append(os.path.relpath(f, KIT))
        self.assertEqual(importers, [RUNNER_CLI])

    def test_runner_not_enabled(self):
        """(d) the guard: disabled constant, the seccomp hook wired (S2b), every call still refused with enabled: false."""
        import sys
        sys.path.insert(0, KIT)
        from core import bsh
        self.assertIs(bsh.ENABLED, False)
        self.assertIs(bsh.SECCOMP_INSTALL, bsh.install_seccomp)       # S2b: the filter is wired, the runner is still refused
        r = bsh.run({"call": {"tool": "mcp__kit__bsh", "args": {"profile": "read_only", "argv": ["ls"]}}})
        self.assertEqual((r["status"], r["reason"], r["enabled"]), ("refused", "disabled", False))

    def test_import_detector_finds_forms(self):
        for src in ("import core.bsh\n", "from core import bsh\n", "from core.bsh import run\n", "from core import safety, bsh as b\n",
                    "import importlib\nimportlib.import_module('core.bsh')\n", "__import__('core.bsh')\n"):
            with self.subTest(src=src):
                self.assertTrue(imports_runner(src, inside_core=False))
        self.assertTrue(imports_runner("from . import bsh\n", inside_core=True))
        self.assertTrue(imports_runner("import bsh\n", inside_core=True))
        self.assertFalse(imports_runner("x = 'core.bsh'\n# from core import bsh\n", inside_core=False))

    def test_data_key_names_are_not_execution(self):
        """The design names for ctx.bsh keys are DATA: a string or a dict key named landlock_abi / seccomp_rev is allowed."""
        src = ('KEYS = {"tier", "landlock_abi", "seccomp_rev", "probe_sha256"}\n'
               'def f(b):\n    """mentions subprocess, os.exec and prctl in prose only"""\n    return b["landlock_abi"], b.get("seccomp_rev")\n'
               '# import subprocess  (a comment)\n')
        self.assertEqual(execution_uses(src), [])

    def test_execution_forms_are_found(self):
        cases = {"import subprocess\n": "import subprocess", "import ctypes.util\n": "import ctypes.util",
                 "from subprocess import run\n": "from subprocess", "from os import execv\n": "from os import execv",
                 "from os import *\n": "from os import *", "import os\nos.system('x')\n": "os.system",
                 "import os\nos.execvp('a', ['a'])\n": "os.execvp", "import os\nos.posix_spawn('a', [], {})\n": "os.posix_spawn",
                 "import os\nos.fexecve(3, [], {})\n": "os.fexecve", "import os\nos.fork()\n": "os.fork",
                 "__import__('subprocess')\n": "__import__(subprocess)", "import importlib\nimportlib.import_module('pty')\n": "import_module(pty)",
                 "import os\ngetattr(os, 'system')('x')\n": "getattr(..., 'system')", "import landlock\n": "import landlock",
                 "from seccomp import SyscallFilter\n": "from seccomp", "import prctl\n": "import prctl",
                 "m = 'subprocess'\n__import__(m)\n": "__import__(None)"}
        for src, want in cases.items():
            with self.subTest(src=src):
                self.assertIn(want, execution_uses(src))


if __name__ == "__main__":
    unittest.main()
