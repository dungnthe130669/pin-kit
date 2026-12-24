"""Engineering guards (b), (c), (d) from docs/ENGINEERING-GUARDS.md: AST lints that make whole BUG CLASSES impossible to reintroduce.
 (b) no truncating/non-atomic file write outside the allowlist: builtin/io/codecs/Path/tarfile `.open` with a w/x/+ or dynamic mode, `os.open` with
     O_TRUNC or writable-without-O_APPEND/O_EXCL flags, Path.write_text/write_bytes
 (c) no float()/int() parse of CLI/env input outside core.safety.parse_number/parse_int
 (d) no slice-then-redact: a `[:N]` / `[0:N]` slice is forbidden unless the line is marked `# trunc-ok: <why>`
Scope: core/, adapters/, bin/ (extension-less scripts included), providers/, recursively. Allowlists are (file, enclosing function) -> reason, never a
whole file; an allowlist entry that exempts nothing fails the suite. Self-tests prove each lint fires on each known evasion."""
import os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guardlib as G

# (file, function) -> reason: places that legitimately write non-atomically
WRITE_ALLOW = {
    ("core/safety.py", "write_atomic"): "the atomic writer itself: fdopen of the mkstemp temp file, fsynced then os.replace'd",
    ("bin/mock-agent", "emit"): "simulates an external agent CLI: deliberately plain writes, like the real tools it stands in for",
    ("bin/mock-agent", "main"): "simulates an external agent CLI: deliberately plain writes, like the real tools it stands in for",
    ("core/bench.py", "make_tar"): "tarfile writes into an in-memory BytesIO buffer, not a file",
    ("core/shadow_fsguard.py", "os_open"): "the shadow replay's stand-in for production's os.open (AUT-77): production's own flags are passed "
                                          "unchanged to the real call, and a write is allowed only inside the replay's temp root",
    ("core/shadow_fsguard.py", "open"): "the shadow replay's stand-in for production's builtin open (AUT-77): production's own mode is passed "
                                       "unchanged to the real call, and a write is allowed only inside the replay's temp root",
    ("core/autonomy_policy.py", "_walk_open"): "descriptor walk used by open_checked (executor contract: caller's flags by design; "
                                               "O_TRUNC is stripped and applied by ftruncate only after the identity check, absent "
                                               "targets get O_EXCL) and by the gate's read-only snapshot",
}
# (file, function) -> reason: float()/int() calls that parse INTERNAL data (never CLI/env/operator text)
PARSE_ALLOW = {
    ("bin/mock-agent", "main"): "test double: exit code of its own scenario file",
    ("core/safety.py", "bucket"): "int() of an already finite-checked whole number",
    ("core/safety.py", "parse_number"): "the one parser itself",
    ("core/gate.py", "parse_exact"): "RFC3339 / decimal digit groups already matched by a strict regex",
    ("core/gate.py", "parse_time"): "RFC3339 digit groups already matched by a strict regex",
    ("core/gate.py", "pass_rate"): "Fraction maths on validated numbers",
    ("core/gate.py", "evaluate"): "Fraction maths on validated numbers",
    ("core/gate.py", "write_result"): "epoch seconds of now() / validated numbers",
    ("core/sim.py", "generate"): "synthetic data generator maths",
    ("core/bench.py", "patch_size"): "benchmark arithmetic on kit-generated numbers",
    ("core/bench.py", "kit_config"): "benchmark arithmetic on kit-generated numbers",
    ("core/kpi.py", "pct"): "percentile index arithmetic over kit-generated records",
    ("core/records_kpi.py", "_pct"): "percentile index arithmetic",
    ("core/trace_summary.py", "quantiles"): "percentile index arithmetic",
    ("core/audit.py", "_rotate_locked"): "segment index from a kit-owned file name matched by SEG_RE",
    ("core/run_lifecycle.py", "proc_ticks"): "/proc stat fields",
    ("core/run_lifecycle.py", "ident"): "pid from our own state",
    ("core/run_lifecycle.py", "_group_has_live_member"): "/proc stat fields",
    ("core/run_lifecycle.py", "violation"): "epoch seconds of now()",
    ("core/run_lifecycle.py", "finalize"): "epoch seconds of now()",
    ("core/run_lifecycle.py", "supervise"): "epoch seconds of now()",
    ("core/run_lifecycle.py", "_new_state"): "epoch seconds of now()",
    ("adapters/generic_jsonl.py", "get_path"): "list index from an operator-authored mapping path; ValueError/IndexError handled",
    ("adapters/generic_jsonl.py", "__init__"): "exit-code keys of an operator-authored mapping file",
    ("adapters/neutral.py", "ts"): "float() of an isinstance-checked number inside try/except OverflowError + isfinite",
    ("core/retention.py", "_remove_one"): "epoch milliseconds of now()",
    ("core/run_lifecycle.py", "scan_token"): "/proc directory names",
    ("core/run_lifecycle.py", "stat"): "/proc stat fields (scan_token classifier: flags, start ticks, session id)",
    ("core/run_lifecycle.py", "_classify"): "/proc directory name (pid) compared with the session id",
    ("core/run_lifecycle.py", "_real_uid"): "/proc/<pid>/status Uid field",
    ("core/run_lifecycle.py", "_boot_epoch"): "/proc/stat btime field",
    ("providers/__init__.py", "cost"): "int() of token buckets already validated by core.safety.valid_usage",
    ("core/bsh.py", "_children"): "pids from the kernel-written /proc/self/task/<tid>/children list of the runner's own supervisor",
}


def _read(p):
    with open(p) as f:
        return f.read()


def _scan(hits_fn, allow):
    bad, used = [], set()
    for p in G.py_files(*G.SCOPE_DIRS):
        b, u = G.apply_allow(hits_fn(_read(p), G.rel(p)), G.rel(p), allow)
        bad += b
        used |= u
    return bad, used


class WriteGuard(unittest.TestCase):
    def test_no_nonatomic_write_outside_allowlist(self):
        bad, used = _scan(G.write_hits, WRITE_ALLOW)
        self.assertEqual(bad, [])
        self.assertEqual(set(WRITE_ALLOW) - used, set(), "stale WRITE_ALLOW entries (they exempt nothing)")

    def test_lint_fires_on_every_evasion(self):
        cases = {
            'open("x","w")': 1, 'open(p, mode="wb")': 1, 'open(p, "r+")': 1, 'open(p, "x")': 1, 'open(p, m)': 1, 'open(p, mode=m)': 1,
            'Path(p).open("w")': 1, 'p.open(mode="w")': 1, 'p.open(m)': 1, 'io.open(p, "w")': 1, 'codecs.open(p, "w")': 1, 'tarfile.open(p, "w")': 1,
            'os.fdopen(fd, "wb")': 1, 'os.open(p, os.O_WRONLY | os.O_TRUNC)': 1, 'os.open(p, os.O_RDWR)': 1, 'os.open(p, os.O_WRONLY | os.O_CREAT)': 1,
            'os.open(p, flags)': 1, 'os.open(p, os.O_RDONLY | os.O_TRUNC)': 1, 'Path(p).write_text("x")': 1, 'Path(p).write_bytes(b)': 1,
        }
        for src, n in cases.items():
            self.assertEqual(len(G.write_hits("def f():\n    " + src + "\n", "t")), n, src)

    def test_lint_allows_safe_forms(self):
        for src in ('open(p)', 'open(p, "r")', 'open(p, "rb")', 'open(p, "a")', 'Path(p).open()', 'Path(p).open("r")', 'os.open(p, os.O_RDONLY)',
                    'os.open(p, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)', 'os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL)',
                    'tarfile.open(p)', 'open(p, "w")  # stream-ok: child output sink'):
            self.assertEqual(G.write_hits("def f():\n    " + src + "\n", "t"), [], src)

    def test_discovery_is_recursive_and_covers_bin_scripts(self):
        files = [G.rel(p) for p in G.py_files(*G.SCOPE_DIRS)]
        self.assertIn("bin/kit-run", files)
        self.assertIn("bin/mock-agent", files)
        self.assertIn("core/run_lifecycle.py", files)
        import tempfile
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "core", "sub", "deeper"))
        open(os.path.join(d, "core", "sub", "deeper", "x.py"), "w").close()
        old = G.KIT
        G.KIT = d
        try:
            self.assertEqual([G.rel(p) for p in G.py_files("core")], ["core/sub/deeper/x.py"])
        finally:
            G.KIT = old


class ParseGuard(unittest.TestCase):
    def test_no_float_int_parse_outside_the_one_parser(self):
        bad, used = _scan(G.parse_hits, PARSE_ALLOW)
        self.assertEqual(bad, [])
        self.assertEqual(set(PARSE_ALLOW) - used, set(), "stale PARSE_ALLOW entries (they exempt nothing)")

    def test_lint_fires(self):
        self.assertEqual(len(G.parse_hits("def f(a):\n    return float(a) + int(a) + int(3)\n", "t.py")), 2)

    def test_allowlisted_whole_files_are_not_exempt(self):
        """The old allowlist exempted core/safety.py, bin/mock-agent, core/sim.py ... wholesale: a NEW function there must still be caught."""
        src = "def parse_number(v):\n    return int(v)\ndef brand_new(v):\n    return int(v)\n"
        bad, _ = G.apply_allow(G.parse_hits(src, "core/safety.py"), "core/safety.py", PARSE_ALLOW)
        self.assertEqual(len(bad), 1)
        self.assertIn("brand_new", bad[0])
        bad, _ = G.apply_allow(G.parse_hits("def fresh(v):\n    return float(v)\n", "bin/mock-agent"), "bin/mock-agent", PARSE_ALLOW)
        self.assertEqual(len(bad), 1)


class SliceGuard(unittest.TestCase):
    def test_no_unmarked_slice_anywhere_in_scope(self):
        bad = []
        for p in G.py_files(*G.SCOPE_DIRS):
            b, _ = G.apply_allow(G.slice_hits(_read(p), G.rel(p)), G.rel(p), {})
            bad += b
        self.assertEqual(bad, [])

    def test_lint_fires(self):
        src = "x = redact(v[:60])\ny = v[:5]  # trunc-ok: list\nz = v[1:]\n"
        self.assertEqual(len(G.slice_hits(src, "t")), 1)

    def test_lint_fires_on_zero_lower_bound_and_bin_style_scripts(self):
        self.assertEqual(len(G.slice_hits("x = v[0:60]\n", "t")), 1)
        self.assertEqual(len(G.slice_hits("x = v[0:n]\ny = v[:n]\nz = v[0:-1]\nw = v[0:5:2]\n", "t")), 2)
        self.assertEqual(G.slice_hits("x = v[0:60]  # trunc-ok: list\n", "t"), [])
        # bin/ scripts are extension-less: discovery must hand them to the lint
        self.assertTrue(any(G.rel(p).startswith("bin/") for p in G.py_files("bin")))

    def test_allowlists_have_reasons(self):
        for d in (WRITE_ALLOW, PARSE_ALLOW):
            self.assertTrue(all(isinstance(k, tuple) and len(k) == 2 and k[0] != "*" and k[1] != "*" for k in d))
            self.assertTrue(all(isinstance(v, str) and len(v) > 8 for v in d.values()))


if __name__ == "__main__":
    unittest.main()
