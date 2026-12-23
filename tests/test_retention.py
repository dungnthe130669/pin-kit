"""0.12.0 retention/GC: monotonic config keys, kit-run gc (never a running run, race protection), kit-audit compact with chain
preservation, recover --loop. Mock-first: no model, no network, no real agent."""
import fcntl, json, os, shutil, signal, subprocess, sys, tempfile, threading, time, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402  (test-only: stamps schema_version on version-less layer dicts)
import adapters  # noqa: F401,E402  (registers the adapter registry with core)
sys.path.insert(0, os.path.join(KIT, "tests"))
from core import audit, config, retention, run_lifecycle as rl

BIN = os.path.join(KIT, "bin")
DAY = 86400


def tmp():
    d = tempfile.mkdtemp(prefix="kit-ret-")
    return d


def mk_run(root, name, state="succeeded", age_days=0.0, size=100, after=None, parent=None, supervisor=None):
    """Synthetic run dir with a schema-valid state (no process)."""
    p = rl.Paths(root, name)
    os.makedirs(p.dir)
    st = rl._new_state(name, "claude-code", "sonnet", "m", "p", "/tmp", "workspace-write", 1, after or [], parent, 0,
                       {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}, {}, p.default_logs())
    t = time.time() - age_days * DAY
    st.update(state=state, created_epoch=t - 5, ended_epoch=t if state in rl.TERMINAL else None, supervisor=supervisor)
    rl.save_state(p, st)
    open(p.brief, "w").write("brief")
    with open(os.path.join(p.dir, "stdout.1.log"), "w") as f:
        f.write("x" * size)
    return p


class ConfigMonotonic(unittest.TestCase):
    def layer(self, **kw):
        return dict(kw)

    def test_lower_layer_cannot_extend_retention(self):
        org = {"retention": {"days": 30, "max_bytes": 1000}, "audit": {"keep_days": 90}}
        proj = {"retention": {"days": 90, "max_bytes": 5000}, "audit": {"keep_days": 365}}
        r = config.resolve([("org", org), ("project", proj)])
        self.assertEqual(r["config"]["retention"], {"days": 30, "max_bytes": 1000})
        self.assertEqual(r["config"]["audit"]["keep_days"], 90)
        self.assertEqual(sorted(v["key"] for v in r["violations"]), ["audit.keep_days", "retention.days", "retention.max_bytes"])

    def test_lower_layer_may_shorten_and_adopt(self):
        r = config.resolve([("org", {"retention": {"days": 30}}), ("team", {"retention": {"days": 7, "max_bytes": 10}}),
                            ("project", {"audit": {"keep_days": 5, "max_bytes": 77}})])
        self.assertEqual(r["violations"], [])
        self.assertEqual(r["config"]["retention"], {"days": 7, "max_bytes": 10})
        self.assertEqual(r["config"]["audit"], {"keep_days": 5, "max_bytes": 77})

    def test_order_independent_of_extension_attempt_in_middle(self):
        r = config.resolve([("org", {"retention": {"days": 30}}), ("team", {"retention": {"days": 60}}), ("project", {"retention": {"days": 20}})])
        self.assertEqual(r["config"]["retention"]["days"], 20)
        self.assertEqual(len(r["violations"]), 1)

    def test_invalid_values_rejected(self):
        for bad in ({"retention": {"days": 0}}, {"retention": {"days": "x"}}, {"retention": {"days": True}}, {"retention": 3},
                    {"audit": {"keep_days": -1}}, {"retention": {"max_bytes": 0}}):
            with self.assertRaises(config.ConfigError, msg=bad):
                config.validate(bad)


class Plan(unittest.TestCase):
    def test_age_and_keep_last_and_protection(self):
        d = tmp()
        mk_run(d, "old1", age_days=50); mk_run(d, "old2", age_days=40); mk_run(d, "new1", age_days=1); mk_run(d, "new2", age_days=0.1)
        mk_run(d, "live", state="running", age_days=60, supervisor=rl.ident(os.getpid()))
        mk_run(d, "queued-after", state="queued", age_days=60, after=["old2"], supervisor=rl.ident(os.getpid()))
        os.makedirs(os.path.join(d, "runs", "stray")); open(os.path.join(d, "runs", "stray", "junk"), "w").write("x")   # no state
        r = retention.plan(d, {}, older_than=10)
        self.assertEqual(sorted(x["name"] for x in r["remove"]), ["old1"])             # old2 is a dependency of a queued run
        prot = {x["name"]: x["reason"] for x in r["kept_protected"]}
        self.assertIn("referenced by", prot["old2"]); self.assertIn("not finished", prot["live"])
        r = retention.plan(d, {}, keep_last=1)
        self.assertEqual(sorted(x["name"] for x in r["remove"]), ["new1", "old1"])
        r = retention.plan(d, {}, older_than=10, keep_last=3)                         # newest 3 finished are protected from the flag
        self.assertEqual(r["remove"], [])

    def test_nothing_configured_refuses(self):
        with self.assertRaises(ValueError):
            retention.plan(tmp(), {})

    def test_flag_cannot_extend_config_ceiling(self):
        d = tmp()
        mk_run(d, "a", age_days=20); mk_run(d, "b", age_days=1)
        cfg = {"retention": {"days": 10}}
        r = retention.plan(d, cfg, older_than=100, keep_last=5)           # flag tries to keep more; config ceiling wins, even over keep-last
        self.assertEqual([x["name"] for x in r["remove"]], ["a"])
        self.assertIn("config ceiling", r["remove"][0]["reason"])
        r = retention.plan(d, cfg, older_than=0.5)                         # a flag may tighten
        self.assertEqual(sorted(x["name"] for x in r["remove"]), ["a", "b"])

    def test_max_bytes_oldest_first_and_over_budget(self):
        d = tmp()
        for i, n in enumerate(("a", "b", "c")):
            mk_run(d, n, age_days=30 - i, size=10000)
        mk_run(d, "live", state="running", size=50000, supervisor=rl.ident(os.getpid()))
        r = retention.plan(d, {}, max_bytes=40000)
        self.assertEqual([x["name"] for x in r["remove"]], ["a", "b", "c"])        # live run's 50 kB alone exceeds the budget
        self.assertTrue(r["over_budget"])
        r = retention.plan(d, {"retention": {"max_bytes": 80000}}, max_bytes=10 ** 9)
        self.assertEqual([x["name"] for x in r["remove"]], ["a"])
        self.assertFalse(r["over_budget"])


class Gc(unittest.TestCase):
    def test_removes_dirs_keeps_records_and_audit(self):
        d = tmp()
        mk_run(d, "a", age_days=9); mk_run(d, "b", age_days=0)
        os.makedirs(os.path.join(d, "records")); open(os.path.join(d, "records", "a.json"), "w").write("{}")
        audit.append(d, "start", "a", {})
        r = retention.gc(d, {"retention": {"days": 5}})
        self.assertEqual(r["removed"], ["a"])
        self.assertFalse(os.path.exists(os.path.join(d, "runs", "a")))
        self.assertTrue(os.path.isdir(os.path.join(d, "runs", "b")))
        self.assertTrue(os.path.exists(os.path.join(d, "records", "a.json")))
        self.assertFalse(os.path.exists(os.path.join(d, retention.TRASH)))
        self.assertTrue(audit.verify(d, strict=True)["ok"])
        self.assertEqual(audit.read(d)[-1]["event"], "gc")
        mk_run(d, "c", age_days=9)
        json.dump({"generation": rl.read_json(rl.Paths(d, "c").state)["generation"]}, open(os.path.join(d, "records", "c.json"), "w"))
        retention.gc(d, {"retention": {"days": 5}}, prune_records=True)
        self.assertFalse(os.path.exists(os.path.join(d, "records", "c.json")))            # --prune-records removes the KPI record too

    def test_dry_run_changes_nothing(self):
        d = tmp()
        mk_run(d, "a", age_days=9)
        r = retention.gc(d, {}, older_than=1, dry_run=True)
        self.assertEqual([x["name"] for x in r["remove"]], ["a"]); self.assertEqual(r["removed"], [])
        self.assertTrue(os.path.isdir(os.path.join(d, "runs", "a")))

    def test_held_lock_blocks_removal(self):
        d = tmp()
        p = mk_run(d, "a", age_days=9)
        with open(p.lock, "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)                                    # e.g. a `send` in progress
            r = retention.gc(d, {}, older_than=1)
        self.assertEqual(r["removed"], [])
        self.assertIn("lock held", r["skipped"][0]["reason"])
        self.assertTrue(os.path.isdir(p.dir))

    def test_state_flip_between_plan_and_remove_is_caught(self):
        d = tmp()
        p = mk_run(d, "a", age_days=9)
        pl = retention.plan(d, {}, older_than=1)
        self.assertEqual(len(pl["remove"]), 1)
        st = rl.read_json(p.state); st.update(state="queued", rounds=2, supervisor=rl.ident(os.getpid()), ended_epoch=None); rl.save_state(p, st)   # a send won the race
        ok, why = retention._remove_one(d, "a", False)
        self.assertFalse(ok); self.assertIn("not finished", why)
        self.assertTrue(os.path.isdir(p.dir))


class RealProcesses(unittest.TestCase):
    def setUp(self):
        import e2e_run_matrix as m
        self.env = m.Env(tmp())

    def test_cli_gc_never_removes_a_running_run_and_dry_run(self):
        e = self.env
        self.assertEqual(e.start("done1", "claude-code")[0], 0)
        rc, _, _ = e.start("busy", "claude-code", "slow", wait=False)
        self.assertEqual(rc, 0)
        time.sleep(0.5)
        self.assertEqual(e.st("busy")["state"], "running")
        rc, out, err = e.kr("gc", "--keep-last", "0", "--dry-run")
        self.assertEqual(rc, 0, err); self.assertIn("done1", out); self.assertNotIn("busy", out)
        rc, out, err = e.kr("gc", "--yes", "--older-than", "0.0000001")
        self.assertEqual(rc, 0, err)
        self.assertFalse(os.path.isdir(os.path.join(e.state, "runs", "done1")))
        self.assertEqual(e.st("busy")["state"], "running")
        self.assertEqual(e.kr("wait", "busy")[0], 0)                           # it still finishes normally
        self.assertEqual(e.st("busy")["state"], "succeeded")
        self.assertEqual(e.kr("gc")[0], 2)                                      # nothing configured -> refused
        rc, out, err = e.kr("gc", "--yes", "--json", "--older-than", "0.0000001")
        self.assertEqual(json.loads(out)["removed"], ["busy"])
        r = audit.verify(e.state, strict=True)
        self.assertTrue(r["ok"], r)

    def test_concurrent_gc_and_send_never_corrupt(self):
        e = self.env
        self.assertEqual(e.start("r1", "claude-code")[0], 0)
        res = {}
        def send():
            res["send"] = e.kr("send", "r1", "again", "--wait")
        def gcr():
            res["gc"] = e.kr("gc", "--yes", "--keep-last", "0")
        ts = [threading.Thread(target=send), threading.Thread(target=gcr)]
        for t in ts: t.start()
        for t in ts: t.join()
        gone = not os.path.isdir(os.path.join(e.state, "runs", "r1"))
        if gone:                                                                # gc won: send must have failed cleanly (6), no half run
            self.assertIn(res["send"][0], (6, 1)); self.assertFalse(os.path.exists(os.path.join(e.state, "runs", "r1")))
        else:                                                                   # send won: run is intact and finished
            self.assertEqual(e.st("r1")["state"], "succeeded"); self.assertEqual(e.st("r1")["rounds"], 2)
        self.assertEqual(res["gc"][0], 0)

    def test_recover_loop_settles_orphan_and_stops_on_sigterm(self):
        e = self.env
        os.makedirs(os.path.join(e.state, "runs", "orph"))
        open(os.path.join(e.state, "runs", "orph", "brief.txt"), "w").write("t")
        os.utime(os.path.join(e.state, "runs", "orph", "brief.txt"), (1e9, 1e9))      # older than the start grace window
        rc, out, err = e.kr("recover", "--interval", "1", "--max-iterations", "2")
        self.assertEqual(rc, 0, err); self.assertIn("orph  orphan-brief -> lost", out)
        self.assertEqual(len(out.splitlines()), 1)                                  # iteration 2 had nothing to do -> silent
        pr = subprocess.Popen([os.path.join(BIN, "kit-run"), "--state-dir", e.state, "recover", "--loop", "--interval", "1"], stdout=subprocess.PIPE, text=True)
        time.sleep(1.5)
        pr.send_signal(signal.SIGTERM)
        self.assertEqual(pr.wait(timeout=10), 0)

    def test_recover_loop_skips_while_lock_held(self):
        e = self.env
        os.makedirs(os.path.join(e.state, "runs", "orph")); open(os.path.join(e.state, "runs", "orph", "brief.txt"), "w").write("t")
        with open(os.path.join(e.state, ".recover.lock"), "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            rc, out, _ = e.kr("recover", "--interval", "1", "--max-iterations", "1")
        self.assertEqual((rc, out), (0, ""))
        self.assertFalse(os.path.exists(os.path.join(e.state, "runs", "orph", "state.json")))


class Compact(unittest.TestCase):
    def fill(self, n=12, base_age_days=100, step_days=10):
        """n events, one segment per event pair (rotate), oldest first; timestamps spread via `now`."""
        d = tmp()
        t0 = time.time() - base_age_days * DAY
        for i in range(n):
            audit.append(d, "start", "run-%d" % i, {"adapter": "claude-code"}, now=t0 + i * step_days * DAY / 2)
            if i % 2:
                audit.rotate(d)
        return d

    def test_compact_prunes_old_rotated_segments_and_keeps_chain_strict(self):
        d = self.fill()
        before = audit.verify(d)
        self.assertTrue(before["ok"]); segs0 = before["segments"]
        r = audit.compact(d, keep_days=45)
        self.assertTrue(r["pruned"]); self.assertLess(len(r["pruned"]), segs0)
        v = audit.verify(d, strict=True)
        self.assertTrue(v["ok"], v); self.assertEqual(v["warnings"], [])
        self.assertEqual(v["lines"] + r["lines"], before["lines"])
        cp = r["checkpoint"]
        self.assertEqual(cp["pruned_lines"], r["lines"])
        first = audit.read(d)[0]
        self.assertEqual(first["seq"], cp["seq"] + 1); self.assertEqual(first["prev"], cp["hash"])   # checkpoint holds the previous chain head
        audit.append(d, "start", "after", {})
        self.assertTrue(audit.verify(d, strict=True)["ok"])

    def test_compact_never_touches_current_segment_or_all_segments(self):
        d = self.fill()
        audit.compact(d, keep_days=0.0001)
        self.assertTrue(os.path.isfile(os.path.join(audit.audit_dir(d), "audit.jsonl")) or audit.read(d))
        self.assertTrue(audit.verify(d, strict=True)["ok"])
        d2 = tmp(); audit.append(d2, "start", "x", {}, now=time.time() - 400 * DAY); audit.rotate(d2)   # only a rotated segment, no current
        r = audit.compact(d2, keep_days=1)
        self.assertEqual(r["pruned"], [])
        self.assertTrue(audit.verify(d2, strict=True)["ok"])

    def test_dry_run_and_noop(self):
        d = self.fill()
        files = sorted(os.listdir(audit.audit_dir(d)))
        r = audit.compact(d, keep_days=45, dry_run=True)
        self.assertTrue(r["pruned"]); self.assertEqual(sorted(os.listdir(audit.audit_dir(d))), files)
        self.assertEqual(audit.compact(d, keep_days=100000)["pruned"], [])
        self.assertEqual(audit.compact(d, keep_days=None)["pruned"], [])

    def test_second_compact_chains_checkpoints(self):
        d = self.fill()
        r1 = audit.compact(d, keep_days=70)
        r2 = audit.compact(d, keep_days=30)
        self.assertTrue(r1["pruned"] and r2["pruned"])
        cp = json.load(open(os.path.join(audit.audit_dir(d), audit.CHECKPOINT)))
        self.assertEqual(cp["pruned_lines"], r1["lines"] + r2["lines"])
        self.assertNotEqual(cp["prev_checkpoint"], audit.GENESIS)
        self.assertTrue(audit.verify(d, strict=True)["ok"])

    def test_tamper_after_compact_is_detected(self):
        d = self.fill()
        audit.compact(d, keep_days=45)
        ad = audit.audit_dir(d)
        segs = sorted(f for f in os.listdir(ad) if audit.SEG_RE.match(f))
        # 1. edit a surviving line
        p = os.path.join(ad, segs[0]); orig = open(p).read()
        open(p, "w").write(orig.replace("run-", "RUN-", 1))
        self.assertFalse(audit.verify(d)["ok"]); open(p, "w").write(orig)
        self.assertTrue(audit.verify(d)["ok"])
        # 2. forged checkpoint hash
        cpp = os.path.join(ad, audit.CHECKPOINT); cp = open(cpp).read()
        open(cpp, "w").write(cp.replace(json.loads(cp)["hash"][:6], "000000"))
        self.assertFalse(audit.verify(d, strict=True)["ok"]); open(cpp, "w").write(cp)
        # 3. checkpoint removed -> first line no longer at genesis: warning, strict error
        os.unlink(cpp)
        v = audit.verify(d); self.assertTrue(v["ok"] and v["warnings"]); self.assertFalse(audit.verify(d, strict=True)["ok"])
        open(cpp, "w").write(cp)
        # 4. a middle segment removed
        if len(segs) > 1:
            os.unlink(os.path.join(ad, segs[1])); self.assertFalse(audit.verify(d)["ok"])

    def test_interrupted_compact_still_verifies_and_rerun_finishes(self):
        d = self.fill()
        ad = audit.audit_dir(d)
        shutil.copytree(ad, ad + ".bak")
        audit.compact(d, keep_days=45)
        cp = open(os.path.join(ad, audit.CHECKPOINT)).read()
        shutil.rmtree(ad); shutil.copytree(ad + ".bak", ad)                     # simulate: checkpoint written, segments not yet deleted
        open(os.path.join(ad, audit.CHECKPOINT), "w").write(cp)
        self.assertTrue(audit.verify(d, strict=True)["ok"])
        audit.compact(d, keep_days=45)
        self.assertTrue(audit.verify(d, strict=True)["ok"])

    def test_cli_compact_uses_config_and_flag_only_shortens(self):
        d = self.fill()
        cfg = os.path.join(d, "cfg.json"); json.dump({"schema_version": 2, "audit": {"keep_days": 45}}, open(cfg, "w"))
        k = [os.path.join(BIN, "kit-audit")]
        r = subprocess.run(k + ["compact", "--state-dir", d], capture_output=True, text=True); self.assertEqual(r.returncode, 2)   # nothing configured
        r = subprocess.run(k + ["compact", "--state-dir", d, "--config", cfg, "--keep-days", "9999", "--dry-run"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("would prune", r.stdout); self.assertNotIn("0 segment", r.stdout)   # config 45 wins over 9999
        r = subprocess.run(k + ["compact", "--state-dir", d, "--config", cfg, "--yes", "--json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr); self.assertTrue(json.loads(r.stdout)["pruned"])
        r = subprocess.run(k + ["verify", "--state-dir", d, "--strict"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(audit.read(d)[-1]["event"], "compact")


if __name__ == "__main__":
    unittest.main()
