"""R01 hardening (docs/R01-INDETERMINATE.md): a live process whose /proc/<pid>/environ is empty (execve in flight) or unreadable
(own uid, e.g. a setuid descendant) is INDETERMINATE, never "gone". settled(), recover(), cancel(), kill_token() and GC must not rule
it out; the hold is bounded by the run's own timeout. The mid-exec view is injected deterministically through rl._read_environ
(persisting beyond the bounded re-reads); real `sleep` processes carry the token. No sleep is part of any fix."""
import io, os, signal, subprocess, sys, tempfile, threading, time, unittest
from contextlib import contextmanager
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402
import adapters  # noqa: F401,E402
from core import retention, run_lifecycle as rl, safety  # noqa: E402

EST = {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}
DEAD_SUP = {"pid": 2 ** 22 + 5, "ticks": 1}


def tmp():
    return tempfile.mkdtemp(prefix="r01ind-")


def spawn(token):
    """Like the supervisor's launch: the token in the environment and a NEW session (the agent is a session leader)."""
    return subprocess.Popen(["sleep", "60"], env=dict(os.environ, KIT_LAUNCH_TOKEN=token), start_new_session=True)


@contextmanager
def environ_view(pid, empty_reads=None, raise_exc=None):
    """Inject the kernel's view of /proc/<pid>/environ for ONE pid: `empty_reads` = number of reads that return b'' (None = until the
    test sets view["exec_done"] = True), `raise_exc` = exception raised on every read. Every other pid reads the real file."""
    real, n = rl._read_environ, {"reads": 0, "exec_done": False}

    def view(p):
        if int(p) == pid:
            n["reads"] += 1
            if raise_exc is not None:
                raise raise_exc
            if (n["reads"] <= empty_reads) if empty_reads is not None else not n["exec_done"]:
                return b""
        return real(p)
    with mock.patch.object(rl, "_read_environ", view):
        yield n


@contextmanager
def flicker_view(pid, empty_when):
    """Reads of /proc/<pid>/environ are numbered 1, 2, ...; read i returns b'' when empty_when(i), else the real file."""
    real, n = rl._read_environ, {"reads": 0}

    def view(p):
        if int(p) == pid:
            n["reads"] += 1
            if empty_when(n["reads"]):
                return b""
        return real(p)
    with mock.patch.object(rl, "_read_environ", view):
        yield n


def bound_passed(epoch_offset=10):
    return time.time() - rl.DEFAULT_TIMEOUT_S - rl.settle_timeout_default() - epoch_offset


def orphan(root, name, token, epoch=None, timeout_s=None):
    """A run whose supervisor died in the R01 window: launch token recorded, agent identity never persisted."""
    p = rl.Paths(root, name)
    os.makedirs(p.dir)
    st = rl._new_state(name, "claude-code", "sonnet", "m", "p", "/tmp", "workspace-write", timeout_s, [], None, 0, EST, {}, p.default_logs())
    t = time.time() - 3600
    st.update(state="running", created_epoch=t, supervisor=DEAD_SUP, agent=None,
              launch={"token": token, "epoch": time.time() - 1 if epoch is None else epoch})
    rl.save_state(p, st)
    safety.write_text_atomic(p.brief, "b")
    return p


def terminal(token, epoch=None):
    return {"state": "succeeded", "timeout_s": None, "launch": {"token": token, "epoch": time.time() - 1 if epoch is None else epoch}}


def pids(entries):
    return [e["pid"] for e in entries]


class Classify(unittest.TestCase):
    def setUp(self):
        self.t = os.urandom(16).hex()
        self.since = time.time()                                      # the launch epoch: the token is minted, then the agent spawned
        self.pr = spawn(self.t)

    def tearDown(self):
        self.pr.kill()
        self.pr.wait()

    def test_persistent_empty_environ_is_indeterminate_not_absent(self):
        with environ_view(self.pr.pid):
            sc = rl.scan_token(self.t, self.since)
        self.assertEqual(sc.found, [])
        e = [e for e in sc.indeterminate if e["pid"] == self.pr.pid]
        self.assertEqual([(x["why"], x["ticks"]) for x in e], [("empty", rl.proc_ticks(self.pr.pid))])

    def test_permission_denied_own_uid_is_indeterminate(self):
        with environ_view(self.pr.pid, raise_exc=PermissionError(13, "denied")), mock.patch.object(rl, "_real_uid", return_value=os.getuid()):
            sc = rl.scan_token(self.t, self.since)
        self.assertEqual([e["why"] for e in sc.indeterminate if e["pid"] == self.pr.pid], ["unreadable"])

    def test_permission_denied_foreign_uid_is_absent(self):
        real_uid = rl._real_uid
        with environ_view(self.pr.pid, raise_exc=PermissionError(13, "denied")), \
                mock.patch.object(rl, "_real_uid", side_effect=lambda p: os.getuid() + 1 if int(p) == self.pr.pid else real_uid(p)):
            sc = rl.scan_token(self.t, self.since)
        self.assertNotIn(self.pr.pid, pids(sc.indeterminate))
        self.assertNotIn(self.pr.pid, pids(sc.found))

    def test_empty_environ_of_a_foreign_uid_is_absent(self):
        real_uid = rl._real_uid
        with environ_view(self.pr.pid), \
                mock.patch.object(rl, "_real_uid", side_effect=lambda p: os.getuid() + 1 if int(p) == self.pr.pid else real_uid(p)):
            self.assertNotIn(self.pr.pid, pids(rl.scan_token(self.t, self.since).indeterminate))

    def test_process_older_than_the_launch_cannot_be_the_agent(self):
        with environ_view(self.pr.pid):
            self.assertIn(self.pr.pid, pids(rl.scan_token(self.t, self.since).indeterminate))
            sc = rl.scan_token(self.t, since=time.time() + 60)        # launched (token minted) after this process started
        self.assertNotIn(self.pr.pid, pids(sc.indeterminate))

    def test_process_in_a_session_older_than_the_launch_cannot_be_the_agent(self):
        """A session leader started before the launch; its later child (token, empty environ) started after it. The agent always gets
        a NEW session, so that child cannot be the agent or its descendant. Slack 0 + since = the child's own start isolates the rule."""
        leader = subprocess.Popen(["sh", "-c", "sleep 0.2; sleep 60 & wait"], env=dict(os.environ, KIT_LAUNCH_TOKEN=self.t),
                                  start_new_session=True)
        try:
            child, end = None, time.time() + 5
            while child is None and time.time() < end:                # test setup only: find the shell's `sleep 60` child
                for e in os.listdir("/proc"):
                    try:
                        with open("/proc/%s/stat" % e) as f:
                            ppid = f.read().rsplit(")", 1)[1].split()[1]
                        with open("/proc/%s/cmdline" % e, "rb") as f:
                            cmd = f.read()
                        if e.isdigit() and ppid == str(leader.pid) and cmd == b"sleep\x0060\x00":
                            child = int(e)
                    except (OSError, IndexError):
                        continue
                time.sleep(0.02)
            self.assertIsNotNone(child)
            tck = os.sysconf("SC_CLK_TCK")
            since = rl._boot_epoch() + rl.proc_ticks(child) / tck
            self.assertLess(rl._boot_epoch() + rl.proc_ticks(leader.pid) / tck, since)
            with environ_view(child), mock.patch.object(rl, "START_SLACK_S", 0.0):
                self.assertNotIn(child, pids(rl.scan_token(self.t, since).indeterminate))
                self.assertIn(child, pids(rl.scan_token(self.t).indeterminate), "without a launch epoch nothing is excluded")
        finally:
            os.killpg(leader.pid, 9)
            leader.wait()

    def test_zombie_with_empty_environ_is_absent(self):
        z = subprocess.Popen(["true"], env=dict(os.environ, KIT_LAUNCH_TOKEN=self.t), start_new_session=True)
        end = time.time() + 5
        while time.time() < end and rl.is_alive(rl.ident(z.pid)):
            time.sleep(0.01)                                          # test setup only: wait until `true` is a zombie (not reaped)
        try:
            with environ_view(z.pid):
                sc = rl.scan_token(self.t, self.since)
            self.assertNotIn(z.pid, pids(sc.indeterminate))
        finally:
            z.wait()

    def test_token_pids_is_the_found_view(self):
        end = time.time() + 5
        while time.time() < end and not rl.token_pids(self.t):
            time.sleep(0.01)                                          # test setup only: Popen returned, exec of sleep may still run
        self.assertEqual(rl.token_pids(self.t), [self.pr.pid])


class EnvironFlicker(unittest.TestCase):
    """A token read followed by empty re-reads of the same live incarnation is found or indeterminate, never absent."""
    def setUp(self):
        self.t = os.urandom(16).hex()
        self.since = time.time()
        self.pr = spawn(self.t)
        self.needle = b"\0" + rl.LAUNCH_ENV.encode() + b"=" + self.t.encode() + b"\0"
        time.sleep(0.2)                                               # test setup only: let `sleep` finish its own exec

    def tearDown(self):
        self.pr.kill()
        self.pr.wait()

    def test_token_then_one_empty_reread_is_found(self):
        with flicker_view(self.pr.pid, lambda i: i == 2):
            self.assertEqual(rl.scan_token(self.t, self.since).found, [rl.ident(self.pr.pid)])

    def test_alternating_empty_reads_are_found(self):
        with flicker_view(self.pr.pid, lambda i: i % 2 == 0):
            self.assertIn(self.pr.pid, pids(rl.scan_token(self.t, self.since).found))
        with flicker_view(self.pr.pid, lambda i: i % 2 == 0):
            self.assertFalse(rl.settled(terminal(self.t, epoch=self.since)))

    def test_alternating_empty_reads_kill_token_kills(self):
        with flicker_view(self.pr.pid, lambda i: i % 2 == 0):
            rest = rl.kill_token(self.t, grace=2.0, since=self.since)
        self.assertIsNotNone(self.pr.wait(timeout=10))
        self.assertEqual(rest.found + rest.indeterminate, [])

    def test_token_then_persistently_empty_is_indeterminate(self):
        with flicker_view(self.pr.pid, lambda i: i >= 2):
            r = rl._classify(str(self.pr.pid), self.needle, self.since)
        self.assertEqual(r, (rl.INDETERMINATE, "empty", rl.proc_ticks(self.pr.pid)))
        with flicker_view(self.pr.pid, lambda i: i >= 2):
            sc = rl.scan_token(self.t, self.since)
        self.assertIn(self.pr.pid, pids(sc.indeterminate))
        self.assertNotIn(self.pr.pid, pids(sc.found))

    def test_seen_token_is_not_overruled_by_the_launch_filter(self):
        with flicker_view(self.pr.pid, lambda i: i >= 2):
            r = rl._classify(str(self.pr.pid), self.needle, time.time() + 100)
        self.assertEqual(r[0], rl.INDETERMINATE)

    def test_token_then_a_failing_reread_is_indeterminate_with_its_reason(self):
        real = rl._read_environ
        for exc, why in ((PermissionError(13, "denied"), "unreadable"), (OSError(5, "io"), "error")):
            n = {"reads": 0}

            def view(p):
                if int(p) == self.pr.pid:
                    n["reads"] += 1
                    if n["reads"] >= 2:
                        raise exc
                return real(p)
            with mock.patch.object(rl, "_read_environ", view):
                r = rl._classify(str(self.pr.pid), self.needle, self.since)
            self.assertEqual(r, (rl.INDETERMINATE, why, rl.proc_ticks(self.pr.pid)), why)


class BootEpoch(unittest.TestCase):
    """The boot time in wall-clock seconds moves with the wall clock; a value from before a forward step would date a fresh process
    before its launch and exclude it."""
    def test_boot_epoch_follows_a_wall_clock_step(self):
        a = rl._boot_epoch()
        with mock.patch("time.time", return_value=time.time() + 60):
            b = rl._boot_epoch()
        self.assertAlmostEqual(b - a, 60, delta=1)

    def test_fresh_process_after_a_forward_clock_step_is_indeterminate(self):
        with open("/proc/stat") as f:
            real = int([x for x in f if x.startswith("btime ")][0].split()[1])
        pr = None
        try:
            rl._boot_epoch.cache_clear()
            with mock.patch.object(rl, "open", lambda *a, **k: io.StringIO("btime %d\n" % (real - 60)), create=True):
                rl._boot_epoch()                                      # read while the wall clock was still 60 s behind
            t, since = os.urandom(16).hex(), time.time()
            pr = spawn(t)
            time.sleep(0.2)
            with environ_view(pr.pid):
                self.assertIn(pr.pid, pids(rl.scan_token(t, since).indeterminate))
        finally:
            rl._boot_epoch.cache_clear()
            if pr:
                pr.kill()
                pr.wait()


class Settled(unittest.TestCase):
    def setUp(self):
        self.t = os.urandom(16).hex()
        self.pr = spawn(self.t)

    def tearDown(self):
        self.pr.kill()
        self.pr.wait()

    def test_settled_false_while_indeterminate_persists(self):
        with environ_view(self.pr.pid):
            self.assertFalse(rl.settled(terminal(self.t)))

    def test_settled_false_while_unreadable_own_uid(self):
        with environ_view(self.pr.pid, raise_exc=PermissionError(13, "denied")), mock.patch.object(rl, "_real_uid", return_value=os.getuid()):
            self.assertFalse(rl.settled(terminal(self.t)))

    def test_indeterminate_stops_blocking_at_the_bound(self):
        st = terminal(self.t, epoch=bound_passed())
        self.assertLess(rl.indeterminate_bound(st), time.time())
        with environ_view(self.pr.pid):
            self.assertTrue(rl.settled(st), "a forever-indeterminate process holds the run at most timeout_s + settle after launch")

    def test_bound_uses_the_run_timeout(self):
        st = terminal(self.t, epoch=1000.0)
        st["timeout_s"] = 30
        self.assertEqual(rl.indeterminate_bound(st), 1000.0 + 30 + rl.settle_timeout_default())
        st["timeout_s"] = None
        self.assertEqual(rl.indeterminate_bound(st), 1000.0 + rl.DEFAULT_TIMEOUT_S + rl.settle_timeout_default())

    def test_indeterminate_that_resolves_to_found_stays_unsettled(self):
        with environ_view(self.pr.pid) as view:
            self.assertFalse(rl.settled(terminal(self.t)))
            view["exec_done"] = True
            self.assertEqual(rl.scan_token(self.t).found, [rl.ident(self.pr.pid)])          # exec completed: the token is visible
            self.assertFalse(rl.settled(terminal(self.t)))

    def test_indeterminate_that_resolves_to_absent_settles(self):
        st = terminal(self.t)
        with environ_view(self.pr.pid):
            self.assertFalse(rl.settled(st))
            self.pr.kill()
            self.pr.wait()
            self.assertTrue(rl.settled(st))

    def test_gc_keeps_a_run_with_an_indeterminate_candidate(self):
        root = tmp()
        st = dict(terminal(self.t), name="g1")
        with environ_view(self.pr.pid):
            self.assertIsNotNone(retention._blocked(root, "g1", st, [st]))


class Recover(unittest.TestCase):
    def setUp(self):
        self.t = os.urandom(16).hex()
        self.pr = spawn(self.t)
        self.root = tmp()

    def tearDown(self):
        self.pr.kill()
        self.pr.wait()

    def test_recover_does_not_declare_lost_while_indeterminate(self):
        p = orphan(self.root, "r1", self.t)
        with environ_view(self.pr.pid):
            rows = rl.recover(self.root, {})
        self.assertEqual(rows[0]["action"], "skipped-indeterminate")
        self.assertEqual(rl.read_json(p.state)["state"], "running")
        self.assertIsNone(self.pr.poll(), "not provably ours: not signalled")

    def test_recover_kills_once_it_resolves_to_found(self):
        p = orphan(self.root, "r1", self.t)
        with environ_view(self.pr.pid) as view:
            self.assertEqual(rl.recover(self.root, {})[0]["action"], "skipped-indeterminate")
            view["exec_done"] = True
            rows = rl.recover(self.root, {})                          # next supervision tick: exec completed, token visible
        self.assertEqual((rows[0]["action"], rows[0]["state"]), ("reconciled", "lost"))
        self.assertIsNotNone(self.pr.wait(timeout=10))
        self.assertEqual(rl.read_json(p.state)["state"], "lost")

    def test_recover_finalizes_once_it_resolves_to_absent(self):
        orphan(self.root, "r1", self.t)
        with environ_view(self.pr.pid):
            self.assertEqual(rl.recover(self.root, {})[0]["action"], "skipped-indeterminate")
            self.pr.kill()
            self.pr.wait()
            rows = rl.recover(self.root, {})
        self.assertEqual((rows[0]["action"], rows[0]["state"]), ("reconciled", "lost"))

    def test_recover_bound_finalizes_and_names_the_pids_without_signalling(self):
        p = orphan(self.root, "r1", self.t, epoch=bound_passed())
        with environ_view(self.pr.pid):
            rows = rl.recover(self.root, {})
        self.assertEqual((rows[0]["action"], rows[0]["state"]), ("reconciled", "lost"))
        self.assertIn("indeterminate", rl.read_json(p.state)["reason"])
        self.assertIn(str(self.pr.pid), rl.read_json(p.state)["reason"])
        self.assertIsNone(self.pr.poll(), "never proven ours: left alone, recorded in the reason")

    def test_cancel_of_an_orphan_with_an_indeterminate_candidate_is_unsettled(self):
        p = orphan(self.root, "r1", self.t)
        with environ_view(self.pr.pid):
            with self.assertRaises(rl.LifecycleError) as cm:
                rl.cancel(self.root, "r1", {}, timeout=0.5)
        self.assertEqual(cm.exception.code, rl.EXIT_UNSETTLED)
        self.assertIn("indeterminate", str(cm.exception))
        self.assertEqual(rl.read_json(p.state)["state"], "running")

    def test_recover_honours_a_pending_cancel_marker(self):
        self.pr.kill()
        self.pr.wait()
        p = orphan(self.root, "r1", self.t)
        safety.write_atomic(p.cancel, b"")
        rows = rl.recover(self.root, {})
        self.assertEqual((rows[0]["action"], rows[0]["state"]), ("reconciled", "cancelled"))

    def test_wait_honours_a_pending_cancel_marker(self):
        self.pr.kill()
        self.pr.wait()
        p = orphan(self.root, "r1", self.t)
        safety.write_atomic(p.cancel, b"")
        self.assertEqual(rl.wait(self.root, "r1", timeout=5)[1]["state"], "cancelled")

    def test_recover_restart_never_restarts_over_a_pending_cancel(self):
        time.sleep(0.2)                                               # test setup only: let `sleep` finish its own exec
        p = orphan(self.root, "r1", self.t, epoch=time.time())
        st = rl.read_json(p.state)
        st["session_id"] = "sess-1"
        rl.save_state(p, st)
        rounds = st.get("rounds")
        with environ_view(self.pr.pid), self.assertRaises(rl.LifecycleError) as cm:
            rl.cancel(self.root, "r1", {}, timeout=0.1)
        self.assertEqual(cm.exception.code, rl.EXIT_UNSETTLED)
        self.assertTrue(os.path.exists(p.cancel))
        with mock.patch.object(rl, "spawn_supervisor") as sp, mock.patch.object(rl, "_await_registration"):
            rows = rl.recover(self.root, {}, restart=True)
        self.assertEqual(sp.call_count, 0)
        self.assertEqual((rows[0]["action"], rows[0]["state"], rows[0].get("restart_refused")), ("reconciled", "cancelled", "cancel pending"))
        self.assertEqual(rl.read_json(p.state).get("rounds"), rounds)
        self.assertTrue(os.path.exists(p.cancel))
        self.assertIsNotNone(self.pr.wait(timeout=10))

    def test_a_cancel_arriving_during_the_kill_is_not_finalized_lost(self):
        p = orphan(self.root, "r1", self.t)
        real = rl.kill_token

        def kill_then_cancel(*a, **k):
            out = real(*a, **k)
            safety.write_atomic(p.cancel, b"")
            return out
        with mock.patch.object(rl, "kill_token", kill_then_cancel):
            rows = rl.recover(self.root, {})
        self.assertEqual(rows[0]["state"], "cancelled")

    def test_recover_with_one_empty_reread_kills_and_finalizes(self):
        time.sleep(0.2)                                               # test setup only: let `sleep` finish its own exec
        orphan(self.root, "r1", self.t)
        with flicker_view(self.pr.pid, lambda i: i == 2):
            rows = rl.recover(self.root, {})
        self.assertEqual((rows[0]["action"], rows[0]["state"]), ("reconciled", "lost"))
        self.assertIsNotNone(self.pr.wait(timeout=10))

    def test_recover_token_then_persistently_empty_is_skipped(self):
        time.sleep(0.2)
        p = orphan(self.root, "r1", self.t)
        with flicker_view(self.pr.pid, lambda i: i >= 2):
            rows = rl.recover(self.root, {})
        self.assertEqual(rows[0]["action"], "skipped-indeterminate")
        self.assertEqual(rl.read_json(p.state)["state"], "running")
        self.assertIsNone(self.pr.poll())


class CallerTimeout(unittest.TestCase):
    """wait/cancel on a persistently indeterminate orphan return within the caller's timeout; cutting the wait short never declares
    the run lost."""
    def setUp(self):
        self.t = os.urandom(16).hex()
        self.since = time.time()
        self.pr = spawn(self.t)
        time.sleep(0.2)                                               # test setup only: let `sleep` finish its own exec
        self.root = tmp()
        env = mock.patch.dict(os.environ, {"KIT_RUN_SETTLE_TIMEOUT": "1"})
        env.start()
        self.addCleanup(env.stop)

    def tearDown(self):
        self.pr.kill()
        self.pr.wait()

    def timed(self, fn):
        t = time.time()
        out = fn()
        self.assertLess(time.time() - t, 1.5)
        return out

    def test_wait_returns_at_the_caller_timeout(self):
        p = orphan(self.root, "r1", self.t, epoch=self.since, timeout_s=3)
        with environ_view(self.pr.pid):
            code, st = self.timed(lambda: rl.wait(self.root, "r1", timeout=0.1))
        self.assertEqual((code, st["state"]), (rl.EXIT_WAIT_TIMEOUT, "running"))
        self.assertEqual(rl.read_json(p.state)["state"], "running")
        self.assertIsNone(self.pr.poll())

    def test_cancel_returns_at_the_caller_timeout(self):
        p = orphan(self.root, "r1", self.t, epoch=self.since, timeout_s=3)
        with environ_view(self.pr.pid), self.assertRaises(rl.LifecycleError) as cm:
            t = time.time()
            try:
                rl.cancel(self.root, "r1", {}, timeout=0.01)
            finally:
                self.assertLess(time.time() - t, 1.5)
        self.assertEqual(cm.exception.code, rl.EXIT_UNSETTLED)
        self.assertIn("indeterminate", str(cm.exception))
        self.assertEqual(rl.read_json(p.state)["state"], "running")

    def test_a_cut_short_wait_past_the_bound_does_not_finalize_but_recover_does(self):
        p = orphan(self.root, "r1", self.t, epoch=bound_passed())
        with environ_view(self.pr.pid):
            code, st = self.timed(lambda: rl.wait(self.root, "r1", timeout=0.1))
            self.assertEqual((code, st["state"]), (rl.EXIT_WAIT_TIMEOUT, "running"))
            rows = rl.recover(self.root, {})
        self.assertEqual((rows[0]["action"], rows[0]["state"]), ("reconciled", "lost"))
        self.assertIn(str(self.pr.pid), rl.read_json(p.state)["reason"])
        self.assertIsNone(self.pr.poll())

    def test_wait_with_zero_timeout_still_reconciles_a_dead_orphan(self):
        self.pr.kill()
        self.pr.wait()
        orphan(self.root, "r1", self.t)
        code, st = rl.wait(self.root, "r1", timeout=0)
        self.assertEqual(st["state"], "lost")


@contextmanager
def verify_view(pid, data=b""):
    """Scans read the real environ of `pid`; every other classification (the check right before a signal) reads the token once and
    then `data`. -> the signals sent to pid through kill_token."""
    real_env, real_scan, real_classify, real_kill = rl._read_environ, rl.scan_token, rl._classify, os.kill
    view, sent = {"scan": False, "reads": 0}, []

    def env(p):
        if int(p) == pid and not view["scan"]:
            view["reads"] += 1
            if view["reads"] >= 2:
                return data
        return real_env(p)

    def scan(*a, **k):
        view["scan"] = True
        try:
            return real_scan(*a, **k)
        finally:
            view["scan"] = False

    def classify(*a, **k):
        view["reads"] = 0
        return real_classify(*a, **k)

    def kill(p, sig):
        if p == pid:
            sent.append(sig)
        real_kill(p, sig)
    with mock.patch.object(rl, "_read_environ", env), mock.patch.object(rl, "scan_token", scan), \
            mock.patch.object(rl, "_classify", classify), mock.patch.object(rl.os, "kill", kill):
        yield sent


@contextmanager
def reused_after(pid, name):
    """Once rl.<name>() has returned, `pid` belongs to someone else: other start ticks, an environment without the token."""
    real_call, real_env, real_ticks, gone = getattr(rl, name), rl._read_environ, rl.proc_ticks, []

    def call(*a, **k):
        r = real_call(*a, **k)
        gone.append(1)
        return r

    def env(p):
        return b"OTHER=1\0" if gone and int(p) == pid else real_env(p)

    def ticks(p):
        t = real_ticks(p)
        return t + 1000 if gone and int(p) == pid and t is not None else t
    with mock.patch.object(rl, name, call), mock.patch.object(rl, "_read_environ", env), mock.patch.object(rl, "proc_ticks", ticks):
        yield


class ReusedPid(unittest.TestCase):
    """The identity held and recorded as proven is the one whose environment was read, never the next user of its PID."""
    def setUp(self):
        self.t = os.urandom(16).hex()
        self.pr = spawn(self.t)
        time.sleep(0.2)                                               # test setup only: let `sleep` finish its own exec
        self.proved = rl.ident(self.pr.pid)
        self.root = tmp()

    def tearDown(self):
        self.pr.kill()
        self.pr.wait()

    def test_a_pid_reused_after_the_scan_is_not_held_recorded_or_signalled(self):
        p = orphan(self.root, "r1", self.t, epoch=bound_passed())
        with reused_after(self.pr.pid, "scan_token"):
            rows = rl.recover(self.root, {})
        self.assertEqual((rows[0]["action"], rows[0].get("state")), ("reconciled", "lost"))
        self.assertNotIn("proven", rl.read_json(p.state)["launch"])
        self.assertIsNone(self.pr.poll())

    def test_a_pid_reused_after_the_kill_result_is_recorded_as_the_process_that_was_read(self):
        p = orphan(self.root, "r1", self.t, epoch=bound_passed())
        with verify_view(self.pr.pid), reused_after(self.pr.pid, "kill_token"):
            rl.recover(self.root, {})
        self.assertEqual(rl.read_json(p.state)["launch"]["proven"], [self.proved])
        self.assertIsNone(self.pr.poll())


class ProvenSurvivor(unittest.TestCase):
    """A process proven to carry the token that is still running after the kill keeps the run unfinalized, whatever the check right
    before the signal said about it."""
    def setUp(self):
        self.t = os.urandom(16).hex()
        self.since = time.time()
        self.pr = spawn(self.t)
        time.sleep(0.2)                                               # test setup only: let `sleep` finish its own exec
        self.root = tmp()

    def tearDown(self):
        self.pr.kill()
        self.pr.wait()

    def test_recover_never_declares_lost_while_a_found_pid_cannot_be_verified(self):
        p = orphan(self.root, "r1", self.t, epoch=self.since)
        with verify_view(self.pr.pid) as sent:
            rows = rl.recover(self.root, {})
        self.assertEqual(rows[0]["action"], "skipped-indeterminate")
        self.assertEqual(rl.read_json(p.state)["state"], "running")
        self.assertEqual((sent, self.pr.poll()), ([], None), "unverified: not signalled, so not gone")

    def test_a_found_survivor_blocks_past_the_bound(self):
        p = orphan(self.root, "r1", self.t, epoch=bound_passed())
        with verify_view(self.pr.pid):
            rows = rl.recover(self.root, {})
        self.assertEqual((rows[0]["action"], rl.read_json(p.state)["state"]), ("skipped-indeterminate", "running"))

    def test_the_proof_outlives_the_recover_tick_that_made_it(self):
        p = orphan(self.root, "r1", self.t, epoch=bound_passed())
        with verify_view(self.pr.pid):
            rl.recover(self.root, {})
        with environ_view(self.pr.pid):                               # from now on every read is empty
            rows = rl.recover(self.root, {})
            self.assertEqual((rows[0]["action"], rl.read_json(p.state)["state"]), ("skipped-indeterminate", "running"))
            self.assertFalse(rl.settled(rl.read_json(p.state)))
        self.pr.kill()
        self.pr.wait()
        rows = rl.recover(self.root, {})
        self.assertEqual((rows[0]["action"], rows[0]["state"]), ("reconciled", "lost"))

    def test_a_pid_proven_by_a_scan_stays_held_when_later_reads_rule_it_out(self):
        scans = []
        with verify_view(self.pr.pid, b"OTHER=1\0"):
            real = rl.scan_token                                      # the view's scan: it reads the real environ

            def once(*a, **k):
                scans.append(1)
                return real(*a, **k) if len(scans) == 1 else rl.TokenScan([], [])
            with mock.patch.object(rl, "scan_token", once):
                rest = rl.kill_token(self.t, grace=0.2, since=self.since)
        self.assertEqual(rest.found, [rl.ident(self.pr.pid)])
        self.assertIsNone(self.pr.poll())

    def test_the_caller_timeout_still_holds_for_an_unverifiable_found_pid(self):
        p = orphan(self.root, "r1", self.t, epoch=self.since)
        with verify_view(self.pr.pid):
            t = time.time()
            code, _ = rl.wait(self.root, "r1", timeout=0.1)
            self.assertLess(time.time() - t, 1.5)
        self.assertEqual((code, rl.read_json(p.state)["state"]), (rl.EXIT_WAIT_TIMEOUT, "running"))


class CancelRestartRace(unittest.TestCase):
    """Publishing a cancel and the automatic restart are ordered by one lock: recover never restarts over a cancel."""
    def setUp(self):
        self.root = tmp()
        self.p = orphan(self.root, "r1", "0" * 32)
        st = rl.read_json(self.p.state)
        st.update(session_id="sess-1", launch=None, cwd=self.root)
        rl.save_state(self.p, st)
        for name, kw in (("spawn_supervisor", {}), ("_await_registration", {}), ("pre_launch_policy", {"return_value": []})):
            m = mock.patch.object(rl, name, **kw)
            setattr(self, name.strip("_"), m.start())
            self.addCleanup(m.stop)

    def test_a_cancel_published_after_the_restart_check_is_not_restarted_over(self):
        real_send, real_write = rl.send, safety.write_atomic
        entered, release, out = threading.Event(), threading.Event(), []

        def delayed_write(path, data, *a):
            if path == self.p.cancel:
                entered.set()
                release.wait(10)
            return real_write(path, data, *a)

        thread = threading.Thread(target=lambda: out.append(rl.cancel(self.root, "r1", {}, timeout=1)[0]))

        def late_send(*a, **k):
            release.set()
            thread.join(10)
            return real_send(*a, **k)
        with mock.patch.object(rl, "send", late_send), mock.patch.object(safety, "write_atomic", delayed_write):
            thread.start()
            self.assertTrue(entered.wait(10))
            rows = rl.recover(self.root, {}, restart=True)
        self.assertEqual((rows[0]["action"], rows[0].get("restart_refused")), ("reconciled", "cancel pending"))
        self.assertEqual(self.spawn_supervisor.call_count, 0)
        self.assertTrue(os.path.exists(self.p.cancel))
        self.assertEqual(len(out), 1)

    def test_a_cancel_of_the_just_reconciled_run_stops_the_restart(self):
        real_send = rl.send

        def cancel_then_send(*a, **k):
            self.assertEqual(rl.cancel(self.root, "r1", {}, timeout=1)[0], rl.EXIT_OK)
            return real_send(*a, **k)
        with mock.patch.object(rl, "send", cancel_then_send):
            rows = rl.recover(self.root, {}, restart=True)
        self.assertEqual(rows[0].get("restart_refused"), "cancel pending")
        self.assertEqual(self.spawn_supervisor.call_count, 0)

    def test_an_explicit_send_still_clears_an_earlier_cancel(self):
        rl.recover(self.root, {})
        rl.cancel(self.root, "r1", {}, timeout=1)
        rl.send(self.root, "r1", "again", {})
        self.assertFalse(os.path.exists(self.p.cancel))
        self.assertEqual(self.spawn_supervisor.call_count, 1)

    def test_publishing_a_cancel_waits_for_neither_the_run_lock_nor_outlives_gc(self):
        with rl.lock_run(self.p):                                     # a reconcile in flight holds the run lock during its kills
            thread = threading.Thread(target=rl.cancel, args=(self.root, "r1", {}), kwargs={"timeout": 5})
            thread.start()
            end = time.time() + 5
            while not os.path.exists(self.p.cancel) and time.time() < end:
                time.sleep(0.01)
            self.assertTrue(os.path.exists(self.p.cancel))
        thread.join(30)
        ok, why = retention._remove_one(self.root, "r1", False)
        self.assertTrue(ok, why)
        with self.assertRaises(rl.LifecycleError):
            rl.cancel(self.root, "r1", {})
        self.assertFalse(os.path.exists(self.p.dir))


class KillToken(unittest.TestCase):
    def setUp(self):
        self.t = os.urandom(16).hex()
        self.since = time.time()
        self.pr = spawn(self.t)

    def tearDown(self):
        self.pr.kill()
        self.pr.wait()

    def test_persistent_indeterminate_is_reported_not_signalled(self):
        with environ_view(self.pr.pid):
            rest = rl.kill_token(self.t, grace=0.2, since=self.since)
        self.assertIn(self.pr.pid, pids(rest.indeterminate))
        self.assertIsNone(self.pr.poll())

    def test_indeterminate_matching_the_recorded_identity_is_killed(self):
        with environ_view(self.pr.pid):
            rest = rl.kill_token(self.t, grace=2.0, since=self.since, expect=[rl.ident(self.pr.pid)])
        self.assertIsNotNone(self.pr.wait(timeout=10))
        self.assertNotIn(self.pr.pid, pids(rest.indeterminate))

    def test_recorded_identity_with_other_ticks_is_not_killed(self):
        other = dict(rl.ident(self.pr.pid))
        other["ticks"] += 1                                           # same pid number, different incarnation (pid reuse)
        with environ_view(self.pr.pid):
            rl.kill_token(self.t, grace=0.2, since=self.since, expect=[other])
        self.assertIsNone(self.pr.poll())

    def test_indeterminate_that_resolves_to_found_during_the_wait_is_killed(self):
        with environ_view(self.pr.pid, empty_reads=3 * (rl.EXEC_WINDOW_RETRIES + 1)):
            rest = rl.kill_token(self.t, grace=2.0, since=self.since)
        self.assertIsNotNone(self.pr.wait(timeout=10))
        self.assertNotIn(self.pr.pid, pids(rest.found + rest.indeterminate))

    def test_deadline_stops_the_wait_on_an_indeterminate_pid(self):
        with environ_view(self.pr.pid):
            t = time.time()
            rest = rl.kill_token(self.t, grace=2.0, since=self.since, deadline=time.time() + 0.1)
            self.assertLess(time.time() - t, 1.0)
        self.assertIn(self.pr.pid, pids(rest.indeterminate))
        self.assertIsNone(self.pr.poll())

    def test_passed_deadline_does_not_shorten_the_kill_of_a_found_pid(self):
        rl.kill_token(self.t, grace=2.0, since=self.since, deadline=time.time() - 1)
        self.assertIsNotNone(self.pr.wait(timeout=10))

    def test_passed_deadline_still_escalates_a_signalled_pid_that_then_reads_empty(self):
        t = os.urandom(16).hex()
        pr = subprocess.Popen(["sleep", "60"], env=dict(os.environ, KIT_LAUNCH_TOKEN=t), start_new_session=True,
                              preexec_fn=lambda: signal.signal(signal.SIGTERM, signal.SIG_IGN))
        try:
            time.sleep(0.2)
            real_kill, sent = os.kill, []

            def kill(pid, sig):
                sent.append(pid)
                real_kill(pid, sig)
            with flicker_view(pr.pid, lambda i: pr.pid in sent), mock.patch.object(rl.os, "kill", kill):
                rl.kill_token(t, grace=0.3, since=self.since, deadline=time.time() - 1)
            self.assertIsNotNone(pr.wait(timeout=10))
        finally:
            pr.kill()
            pr.wait()


if __name__ == "__main__":
    unittest.main()
