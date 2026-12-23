"""0.20.0: regression tests for independent re-review #6 (B01-B09, ABI1-ABI6). Each test fails on 0.19.0 and passes on 0.20.0.
Mock-only, synthetic token shapes. Run with `make adversarial`."""
import ast, contextlib, glob, io, json, os, re, subprocess, sys, tempfile, threading, time, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402
import adapters  # noqa: F401,E402
from core import audit, config, gate, hook_contract as hc, retention, run_lifecycle as rl, run_record, safety, secrets
from test_kitp18 import running_run
from test_retention import mk_run
BIN = os.path.join(KIT, "bin")
GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"   # synthetic
M = 1000000


# ------------------------------------------------------------------ B01
class B01HookPathNeverCarriesKey(unittest.TestCase):
    def test_short_key_with_glued_token_is_opaque_in_redaction_path(self):
        key = ("k" + GH)[:32]                                  # short identifier, token glued to a word char: boundary scanner misses the key
        key = "ab" + GH[:30]
        self.assertTrue(re.match(r"[A-Za-z_][A-Za-z0-9_]{0,31}\Z", key))
        d = hc.decide_secret_scan({"tool_input": {key: "v " + GH}}, mode="report")
        blob = json.dumps(d)
        self.assertTrue(d["redactions"])
        self.assertNotIn(key, blob)
        self.assertNotIn(GH[:12], blob)

    def test_plain_safe_key_stays_readable(self):
        d = hc.decide_secret_scan({"tool_input": {"command": GH}}, mode="report")
        self.assertIn("tool_input.command", json.dumps(d))


# ------------------------------------------------------------------ B02 / ABI2
def two_model_record():
    from adapters import neutral
    tr = neutral.build("claude-code", [neutral.turn(0.0, "claude-haiku-5-5", {"input": M, "output": 0}),
                                       neutral.turn(1.0, "claude-opus-5-5", {"input": 5 * M, "output": 0})])
    d = tempfile.mkdtemp()
    running_run(d, "mm")
    cfg = {"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "claude-sonnet-5-5"}}
    with mock.patch.object(type(adapters.get("claude-code")), "trace_for", return_value=tr):
        rl.finalize(d, "mm", cfg, exit_code=0, stdout="")
    return d, tr, os.path.join(d, "records", "mm.json")


class B02OneRecordPricing(unittest.TestCase):
    def test_record_trace_and_core_agree_on_two_model_lifecycle(self):
        d, tr, rec_path = two_model_record()
        rec = json.load(open(rec_path))
        self.assertEqual(set(rec["usage_by_model"]), {"claude-haiku-5-5", "claude-opus-5-5"})
        lo, hi = rl.price_by_model({}, tr)
        self.assertGreater(hi, 19)
        tf = os.path.join(d, "t.json")
        json.dump(tr, open(tf, "w"))
        outs = []
        for flag, f in (("--record", rec_path), ("--trace", tf)):
            r = subprocess.run([os.path.join(BIN, "kit-cost"), flag, f, "--json"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            outs.append(json.loads(r.stdout))
        for o in outs:
            self.assertEqual((o["usd_low"], o["usd_high"]), (lo, hi))                      # was 3.0 for --record
        self.assertEqual(rec["cost"]["usd"], lo)

    def test_multi_model_record_without_breakdown_is_refused(self):
        d, tr, rec_path = two_model_record()
        rec = json.load(open(rec_path))
        del rec["usage_by_model"]
        f = os.path.join(d, "legacy.json")
        json.dump(rec, open(f, "w"))
        r = subprocess.run([os.path.join(BIN, "kit-cost"), "--record", f, "--json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 3)
        self.assertIsNone(json.loads(r.stdout)["usd_high"])

    def test_validator_rejects_partial_usage_with_verified_total(self):
        _, _, rec_path = two_model_record()
        rec = json.load(open(rec_path))
        self.assertEqual(run_record.validate(rec), [])
        bad = json.loads(json.dumps(rec))
        bad["usage_complete"] = False
        self.assertTrue(any("usage_complete" in e for e in run_record.validate(bad)))
        with self.assertRaises(ValueError):
            run_record.write_record(tempfile.mkdtemp(), bad)
        bad2 = json.loads(json.dumps(rec))
        bad2["usage_by_model"]["claude-opus-5-5"]["input"] += 1                            # breakdown no longer sums to tokens
        self.assertTrue(run_record.validate(bad2))


# ------------------------------------------------------------------ B03
class B03CompilerDiagnosticsNotEchoed(unittest.TestCase):
    def test_duplicate_group_name_with_secret_in_name(self):
        grp = "g" + GH[:20].replace("_", "")
        pat = "(?P<%s>a)(?P<%s>b)" % (grp, grp)
        with self.assertRaises(ValueError) as cm:
            secrets.compile_rules([{"name": "rule1", "pattern": pat}])
        self.assertNotIn(grp, str(cm.exception))

    def test_lifecycle_violation_does_not_persist_it(self):
        grp = "g" + GH[:20].replace("_", "")
        d = tempfile.mkdtemp()
        p = running_run(d, "m")
        open(p.out(1, "stdout"), "w").write("hello")
        cfg = {"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "m"}, "policy": {"secrets_policy": "deny-on-detect"},
               "secrets": {"rules": [{"name": "r1", "pattern": "(?P<%s>a)(?P<%s>b)" % (grp, grp)}]}}
        fin = rl.finalize(d, "m", cfg, exit_code=0, stdout="")
        blob = json.dumps(fin) + "".join(open(f).read() for f in glob.glob(os.path.join(d, "*.jsonl")))
        self.assertTrue(any(v["code"] == "secret-scan-misconfigured" for v in fin["violations"]))
        self.assertNotIn(grp, blob)


# ------------------------------------------------------------------ B04
TOKEN_NAME = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


class B04ErrorsRedactIdentifiers(unittest.TestCase):
    def test_check_tier_does_not_print_token_shaped_tier_map_keys(self):
        cfg = {"models": {TOKEN_NAME: "m"}}
        with self.assertRaises(config.ConfigError) as cm:
            config.check_tier(cfg, "other")
        self.assertNotIn(TOKEN_NAME, str(cm.exception))

    def test_load_state_missing_name_does_not_echo(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "runs"))
        name = "x" + TOKEN_NAME[:12] + "abc"[:0]
        with self.assertRaises(rl.LifecycleError) as cm:
            rl.load_state(d, TOKEN_NAME)
        self.assertNotIn(TOKEN_NAME, str(cm.exception))

    def test_ast_no_raise_interpolates_user_controlled_names_unredacted(self):
        """Scan core/, adapters/, providers/: every f-string / %-format / .format inside a `raise X(...)` message may only interpolate
        constants, ints (%d / %f), redaction calls, or an explicit trusted-identifier allowlist."""
        SAFE_CALLS = {"redact_identifier", "_shown", "_opaque", "_ri", "safe_text", "frag", "len", "int"}
        TRUSTED = {"where", "kind", "current", "CONFIG_VERSION", "SANDBOX_LEVELS", "SECRETS_ORDER", "SCOPES", "TEMPLATES",
                   "sorted(POLICY_RULES)", "sorted(SECRETS_ALIASES)", "sorted(EVAL_GATE_RULES)", "sorted(r)",
                   "sorted(cat['providers'])", "sorted(unknown)", "', '.join(map(str, LEGACY_VERSIONS))", "a[0]", "timeout",
                   "style", "new", "k", "kk", "why", "msg", "errs", "ex"}
        # k/kk/msg/why/errs/ex are only trusted where the call-site redacts them: enforced by the dedicated checks below, so they are
        # NOT accepted raw: remove them again and require the redaction call form.
        TRUSTED -= {"k", "kk", "why", "msg", "errs", "ex", "style", "new"}

        def interps(node):
            if isinstance(node, ast.JoinedStr):
                return [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
                specs = re.findall(r"%[-#0 +]*\d*(?:\.\d+)?([a-zA-Z%])", node.left.value)
                specs = [s for s in specs if s != "%"]
                r = node.right
                args = list(r.elts) if isinstance(r, ast.Tuple) else [r]
                return [a for a, s in zip(args, specs + ["s"] * len(args)) if s not in "dif"]
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
                return list(node.args)
            return []

        def safe(e):
            if isinstance(e, ast.Constant):
                return True
            if isinstance(e, ast.Call):
                f = e.func
                n = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
                if n in SAFE_CALLS:
                    return True
                if n == "join" and all(safe(a.elt) if isinstance(a, (ast.GeneratorExp, ast.ListComp)) else safe(a) for a in e.args):
                    return True
                if n == "sorted" and e.args and isinstance(e.args[0], (ast.GeneratorExp, ast.ListComp)):
                    return safe(e.args[0].elt)
            if isinstance(e, ast.ListComp):
                return safe(e.elt)
            if isinstance(e, ast.IfExp):
                return safe(e.body) and safe(e.orelse)
            if isinstance(e, ast.BoolOp):
                return all(safe(v) for v in e.values)
            if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mod):
                return all(safe(x) for x in interps(e))
            return ast.unparse(e) in TRUSTED

        bad = []
        for f in sorted(glob.glob(os.path.join(KIT, "core", "*.py")) + glob.glob(os.path.join(KIT, "adapters", "*.py")) + glob.glob(os.path.join(KIT, "providers", "*.py"))):
            for n in ast.walk(ast.parse(open(f).read())):
                if isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call):
                    for a in n.exc.args:
                        for x in interps(a):
                            if not safe(x):
                                bad.append("%s:%d %s" % (os.path.relpath(f, KIT), n.lineno, ast.unparse(x)))
        self.assertEqual(bad, [])


# ------------------------------------------------------------------ B05
class B05LockIdentity(unittest.TestCase):
    def test_lock_run_retries_when_inode_replaced_between_open_and_flock(self):
        d = tempfile.mkdtemp()
        p = rl.Paths(d, "r")
        os.makedirs(p.dir)
        open(p.lock, "w").close()
        import fcntl
        real = fcntl.flock
        calls = {"n": 0}

        def flock(fh, op):
            if calls["n"] == 0:                                   # GC/name reuse swaps the file after our open, before our flock succeeds
                calls["n"] += 1
                os.unlink(p.lock)
                open(p.lock, "w").close()
            return real(fh, op)
        with mock.patch.object(rl.fcntl, "flock", side_effect=flock):
            lk = rl.lock_run(p)
        try:
            a, b = os.fstat(lk.fileno()), os.stat(p.lock)
            self.assertEqual((a.st_dev, a.st_ino), (b.st_dev, b.st_ino))                   # lock held on the CURRENT file
        finally:
            lk.close()

    def test_lock_run_on_vanished_dir_is_rungone(self):
        d = tempfile.mkdtemp()
        with self.assertRaises(rl.RunGone):
            rl.lock_run(rl.Paths(d, "nope"))

    def test_stress_replacement_by_lock_holder_never_leaves_sender_on_stale_inode(self):
        """GC/name reuse replaces runs/<n>/lock while HOLDING it (as _remove_one + start do). A sender that acquires via lock_run must
        always hold the file currently at the path for its whole critical section (fstat == stat)."""
        d = tempfile.mkdtemp()
        p = rl.Paths(d, "r")
        os.makedirs(p.dir)
        open(p.lock, "a").close()
        stop = time.time() + 2.0
        bad, n = [], [0]

        def replacer():
            while time.time() < stop:
                try:
                    lk = rl.lock_run(p, blocking=False)
                except (rl.RunGone, OSError):
                    continue
                with lk:
                    os.unlink(p.lock)
                    open(p.lock, "a").close()                       # name reuse: new incarnation, new inode
        def sender():
            while time.time() < stop:
                try:
                    lk = rl.lock_run(p)
                except (rl.RunGone, OSError):
                    continue
                with lk:
                    n[0] += 1
                    a = os.fstat(lk.fileno())
                    for _ in range(20):
                        b = os.stat(p.lock)
                        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
                            bad.append(1)
                        time.sleep(0.0002)
        ts = [threading.Thread(target=replacer) for _ in range(2)] + [threading.Thread(target=sender) for _ in range(3)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertGreater(n[0], 20)
        self.assertEqual(bad, [])


# ------------------------------------------------------------------ B06
class B06GcVsAfterRegistration(unittest.TestCase):
    def test_child_started_during_gc_snapshot_cannot_dangle(self):
        """A `start --after target` racing GC's dependency snapshot: either GC sees the child and keeps the target, or the child's
        registration fails because the target is gone. Never: target removed AND a queued child naming it."""
        d = tempfile.mkdtemp()
        mk_run(d, "target", age_days=9)
        tf = os.path.join(d, "b.md")
        open(tf, "w").write("x")
        real = rl.list_runs
        th = []
        out = {}

        def racy_list(root):
            rows = real(root)
            if not th:
                def go():
                    try:
                        rl.start(root, "kid", "claude-code", d, tf, {"schema_version": 2, "tier": "t", "models": {"t": "m"}}, after=["target"])
                        out["started"] = True
                    except rl.LifecycleError as ex:
                        out["err"] = str(ex)
                t = threading.Thread(target=go)
                th.append(t)
                t.start()
                time.sleep(0.4)                                  # the child tries to register right after GC's snapshot
            return rows
        with mock.patch.object(rl, "list_runs", side_effect=racy_list):
            res = retention.gc(d, {}, older_than=1)
        th[0].join(15)
        removed = "target" in res["removed"]
        kid_dir = os.path.isdir(rl.Paths(d, "kid").dir)
        self.assertFalse(removed and kid_dir, (res, out))
        if removed:
            self.assertIn("no such run", out.get("err", ""))

    def test_start_after_waits_for_gc_lock_and_sees_removal(self):
        d = tempfile.mkdtemp()
        mk_run(d, "target", age_days=9)
        tf = os.path.join(d, "b.md")
        open(tf, "w").write("x")
        got = {}
        with rl.gc_lock(d):                                       # GC mid-removal
            def go():
                try:
                    rl.start(d, "kid", "claude-code", d, tf, {"schema_version": 2, "tier": "t", "models": {"t": "m"}}, after=["target"])
                except rl.LifecycleError as ex:
                    got["err"] = str(ex)
            t = threading.Thread(target=go)
            t.start()
            time.sleep(0.3)
            self.assertTrue(t.is_alive())                         # start blocked on the shared lock: registration is serialized with removal
            self.assertFalse(os.path.isdir(rl.Paths(d, "kid").dir))
            import shutil
            shutil.rmtree(rl.Paths(d, "target").dir)
        t.join(10)
        self.assertIn("no such run", got.get("err", ""))


# ------------------------------------------------------------------ B07
def gcfg(**kw):
    g = {"suite": "s", "min_pass_rate": 0.9, "results_dir": "res"}
    g.update(kw)
    return {"schema_version": 2, "policy": {"eval_gate": g}}


def put(d, name, obj):
    os.makedirs(os.path.join(d, "res"), exist_ok=True)
    open(os.path.join(d, "res", name), "w").write(obj if isinstance(obj, str) else json.dumps(obj))


class B07MalformedNewestDenies(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        now = time.time()
        put(self.d, "old.json", {"schema_version": 1, "suite": "s", "model": "m", "passed": 10, "total": 10, "finished_at": now - 1000})
        self.now = now

    def codes(self):
        return [c for c, _ in gate.evaluate(gcfg(), "t", "m", self.d)]

    def test_baseline_pass_allows(self):
        self.assertEqual(self.codes(), [])

    def test_newest_missing_suite_denies(self):
        put(self.d, "new.json", {"schema_version": 1, "model": "m", "passed": 0, "total": 10, "finished_at": self.now - 10})
        self.assertEqual(self.codes(), ["eval-gate-malformed"])

    def test_newest_non_string_suite_and_nan_denies(self):
        put(self.d, "new.json", '{"suite": 7, "model": "m", "passed": NaN, "total": 10, "finished_at": %s}' % (self.now - 10))
        self.assertEqual(self.codes(), ["eval-gate-malformed"])

    def test_non_string_model_in_matching_suite_denies(self):
        put(self.d, "new.json", {"suite": "s", "model": ["m"], "passed": 10, "total": 10, "finished_at": self.now - 10})
        self.assertEqual(self.codes(), ["eval-gate-malformed"])

    def test_malformed_older_than_the_pass_does_not_deny(self):
        put(self.d, "ancient.json", {"model": "m", "finished_at": self.now - 5000})
        self.assertEqual(self.codes(), [])

    def test_malformed_without_any_timestamp_denies(self):
        put(self.d, "x.json", {"foo": 1})
        self.assertEqual(self.codes(), ["eval-gate-malformed"])


# ------------------------------------------------------------------ B08
class B08NullGateMerge(unittest.TestCase):
    def test_outer_null_then_numeric_lower_resolves_without_typeerror(self):
        for k, low in (("min_pass_rate", 0.8), ("max_age_days", 3)):
            R = config.resolve([("org", {"schema_version": 2, "policy": {"eval_gate": {"suite": "s", k: None}}}),
                                ("proj", {"schema_version": 2, "policy": {"eval_gate": {k: low}}})])
            self.assertEqual(R["config"]["policy"]["eval_gate"][k], low)

    def test_numeric_then_null_keeps_numeric_and_numeric_only_tightens(self):
        R = config.resolve([("org", {"schema_version": 2, "policy": {"eval_gate": {"suite": "s", "min_pass_rate": 0.9, "max_age_days": 5}}}),
                            ("t", {"schema_version": 2, "policy": {"eval_gate": {"min_pass_rate": None, "max_age_days": None}}}),
                            ("p", {"schema_version": 2, "policy": {"eval_gate": {"min_pass_rate": 0.5, "max_age_days": 30}}})])
        g = R["config"]["policy"]["eval_gate"]
        self.assertEqual((g["min_pass_rate"], g["max_age_days"]), (0.9, 5))
        self.assertTrue(R["violations"])

    def test_all_null_is_gate_off(self):
        R = config.resolve([("o", {"schema_version": 2, "policy": {"eval_gate": {"min_pass_rate": None}}})])
        self.assertIsNone(R["config"]["policy"]["eval_gate"].get("min_pass_rate"))


# ------------------------------------------------------------------ B09
class B09EveryDocumentedFlagParses(unittest.TestCase):
    def test_every_flag_in_usage_blocks_parses(self):
        src = open(os.path.join(BIN, "kit-run")).read()
        ns = {}
        exec(src[src.index("def opts("):src.index("def show(")], {"os": os, "sys": sys, "json": json}, ns)
        doc = src.split('"""')[1] + open(os.path.join(KIT, "docs", "LIFECYCLE.md")).read().split("## State machine")[0]
        pairs = re.findall(r"\[?(--[a-z][a-z-]*)(?:\s+([A-Z][A-Z=_.|a-z-]*))?", doc)
        flags = {}
        for f, arg in pairs:
            if f in ("--org", "--team", "--project", "--legacy-exit") and False:
                continue
            flags[f] = bool(arg) and arg[0].isupper() or flags.get(f, False)
        self.assertIn("--settle-timeout", flags)
        for f, valued in sorted(flags.items()):
            if f in ("--wait", "--json", "--dry-run", "--prune-records", "--restart", "--loop", "--legacy-exit", "--force"):
                valued = False
            if valued:
                self.assertIn(f, ns["VALUED"] if "VALUED" in ns else set(), f)
        # and end to end: the documented bounded cancel reaches rl.cancel
        d = tempfile.mkdtemp()
        env = dict(os.environ, KIT_RUN_STATE=d)
        r = subprocess.run([os.path.join(BIN, "kit-run"), "cancel", "nosuch", "--settle-timeout", "1"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 6, r.stderr)                                       # unknown run (6), not usage (2)


# ------------------------------------------------------------------ ABI5
class ABI5AuditAnchoring(unittest.TestCase):
    def test_crash_gap_verify_behaviour(self):
        d = tempfile.mkdtemp()
        audit.append(d, "start", "a", {})
        audit.append(d, "start", "b", {})
        ad = audit.audit_dir(d)
        head_before = open(os.path.join(ad, "HEAD")).read()
        audit.append(d, "start", "c", {})
        open(os.path.join(ad, "HEAD"), "w").write(head_before)                             # crash after line append, before HEAD update
        v, vs = audit.verify(d), audit.verify(d, strict=True)
        self.assertTrue(v["ok"] and any("crash gap" in w for w in v["warnings"]), v)
        self.assertFalse(vs["ok"])
        self.assertTrue(any("crash gap" in e for e in vs["errors"]))
        audit.append(d, "start", "d", {})                                                  # next append heals it
        self.assertTrue(audit.verify(d, strict=True)["ok"])

    def test_non_gap_mismatch_still_error_in_both_modes(self):
        d = tempfile.mkdtemp()
        for i in range(3):
            audit.append(d, "start", "r%d" % i, {})
        ad = audit.audit_dir(d)
        open(os.path.join(ad, "HEAD"), "w").write(json.dumps({"seq": 1, "hash": "0" * 64}))
        self.assertFalse(audit.verify(d)["ok"])

    def test_forged_checkpoint_prefix_deletion_is_the_documented_limit(self):
        d = tempfile.mkdtemp()
        t0 = time.time() - 100 * 86400
        for i in range(8):
            audit.append(d, "start", "run-%d" % i, {}, now=t0 + i * 86400)
            if i % 2:
                audit.rotate(d)
        ad = audit.audit_dir(d)
        head = open(os.path.join(ad, "HEAD")).read()
        segs = sorted(f for f in os.listdir(ad) if audit.SEG_RE.match(f))
        first = os.path.join(ad, segs[0])
        raw = [l for l in open(first, "rb").read().split(b"\n") if l]
        last = json.loads(raw[-1])
        os.unlink(first)
        json.dump({"seq": last["seq"], "hash": audit.line_hash(raw[-1]), "pruned_lines": len(raw), "prev_checkpoint": audit.GENESIS},
                  open(os.path.join(ad, audit.CHECKPOINT), "w"))
        v = audit.verify(d, strict=True)
        self.assertTrue(v["ok"], v)                                                       # HEAD anchoring cannot see a forged prefix
        self.assertEqual(open(os.path.join(ad, "HEAD")).read(), head)
        doc = open(os.path.join(KIT, "docs", "SECURITY-MODEL.md")).read()
        self.assertIn("HEAD anchoring", doc)
        self.assertIn("Checkpoint authentication", doc)
        self.assertIn("Crash gap", doc)


# ------------------------------------------------------------------ ABI6
class ABI6AdapterContract(unittest.TestCase):
    def test_unreadable_trace_returns_typed_error_result(self):
        d = tempfile.mkdtemp()
        sid = "11111111-2222-3333-4444-555555555555"
        ad = adapters.get("claude-code")
        path = ad.find_log(d, sid) or os.path.join(d, sid + ".jsonl")
        open(path, "w").write("{}\n")
        with mock.patch("builtins.open", side_effect=PermissionError("denied")):
            t = ad.trace(path)
        self.assertEqual(t["error"], "trace-unreadable")
        self.assertIsNone(ad.usage(t))
        self.assertFalse(ad.usage_complete(t))
        with mock.patch.object(type(ad), "trace", side_effect=PermissionError("denied")):
            self.assertEqual(ad.trace_for(d, sid)["error"], "trace-unreadable")

    def test_finalize_treats_error_result_as_unknown_usage(self):
        from adapters import base
        d = tempfile.mkdtemp()
        running_run(d, "e")
        cfg = {"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "claude-sonnet-5-5"}}
        with mock.patch.object(type(adapters.get("claude-code")), "trace_for", return_value=base.trace_error("trace-unreadable")):
            fin = rl.finalize(d, "e", cfg, exit_code=0, stdout="")
        self.assertIsNone(fin["tokens"])
        self.assertIn("trace-unreadable", fin.get("reason") or "")

    def test_usage_complete_false_for_summary_true_zero_events(self):
        ad = adapters.get("claude-code")
        t = {"events": [], "summary": {"usage_complete": True, "usage_known": True, "tokens": {"input": 1, "cache_creation": 0, "cache_read": 0, "output": 1},
                                       "models": ["m"], "n_turns": 1}}
        self.assertFalse(ad.usage_complete(t))
        t["events"] = [{"kind": "turn", "usage": {"input": 1, "output": 1}}]
        self.assertTrue(ad.usage_complete(t))
        t["events"].append({"kind": "turn", "usage": None})
        self.assertFalse(ad.usage_complete(t))


if __name__ == "__main__":
    unittest.main()
