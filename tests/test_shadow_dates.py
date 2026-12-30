"""kit-shadow --since/--until, --fsync/--no-fsync, progress on stderr, budget coverage (SHADOW-MEASURE.md 6.4, SHADOW-DECISIONS.md S8-S10).
Synthetic fixtures ONLY (built in a temp dir or tests/fixtures/transcripts/shadow-*.synthetic.jsonl); nothing here reads ~/.claude."""
import atexit, json, os, re, shutil, sys, tempfile, time, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import test_shadow_replay as T  # noqa: E402
import shadow_bench  # noqa: E402
from core import decision_log, safety, shadow_replay as sr  # noqa: E402

_ROOT = tempfile.mkdtemp(prefix="shadowdates-")
atexit.register(shutil.rmtree, _ROOT, True)
_N = [0]


def fresh():
    _N[0] += 1
    p = os.path.join(_ROOT, "d%d" % _N[0])
    os.makedirs(p)
    return p


def call_line(sid, ts, uid, path="/srv/synth/proj/a.txt"):
    d = {"type": "assistant", "sessionId": sid, "cwd": "/srv/synth/proj",
         "message": {"id": "m-" + uid, "content": [{"type": "tool_use", "id": uid, "name": "Read", "input": {"file_path": path}}]}}
    if ts is not None:
        d["timestamp"] = ts
    return json.dumps(d)


def human_line(sid, ts):
    return json.dumps({"type": "user", "sessionId": sid, "cwd": "/srv/synth/proj", "timestamp": ts, "message": {"role": "user", "content": "synthetic prompt"}})


def dated_corpus():
    """A: 3 calls (09-30 23:59:59 out; 10-01 00:00:00 in; 10-01 12:00 in).  B: 2 calls on 12-09 (out).  C straddles 12-08/12-09.
    D: one call without timestamp, one with an unparsable timestamp, one human turn in window."""
    d = fresh()
    rows = [
        call_line("A", "2026-09-30T23:59:59Z", "a1"), call_line("A", "2026-10-01T00:00:00Z", "a2"), call_line("A", "2026-10-01T12:00:00Z", "a3"),
        call_line("B", "2026-12-09T00:00:00Z", "b1"), call_line("B", "2026-12-09T09:00:00Z", "b2"),
        human_line("C", "2026-12-08T23:59:59Z"), call_line("C", "2026-12-08T23:59:59Z", "c1"), call_line("C", "2026-12-09T00:00:00Z", "c2"),
        call_line("D", None, "d1"), call_line("D", "not-a-date", "d2"), human_line("D", "2026-11-01T00:00:00Z"),
        # same message re-emitted (dedupe by id) outside the window: must not be counted twice
        call_line("B", "2026-12-09T09:00:00Z", "b2"),
    ]
    T.wr(os.path.join(d, "x.jsonl"), "\n".join(rows) + "\n")
    return d


def window(doc):
    return doc["corpus"]["window"]


class Window(unittest.TestCase):
    def test_01_no_filter_counts_everything_and_reports_open_window(self):
        p, doc, _ = T.replay([dated_corpus()])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(doc["corpus"]["tool_calls"], 9)
        w = window(doc)
        self.assertEqual((w["requested_since"], w["requested_until"]), (None, None))
        self.assertEqual((w["calls_excluded"], w["lines_excluded"], w["sessions_excluded"], w["no_timestamp_calls"]), (0, 0, 0, 0))

    def test_02_inclusive_boundaries_and_exclusion_counts(self):
        p, doc, _ = T.replay([dated_corpus()], ["--since", "2026-10-01", "--until", "2026-12-08"])
        self.assertEqual(p.returncode, 0, p.stderr)
        c, w = doc["corpus"], window(doc)
        self.assertEqual(c["tool_calls"], 3)                                  # a2 a3 (since inclusive), c1 (until inclusive, 23:59:59)
        self.assertEqual((w["requested_since"], w["requested_until"]), ("2026-10-01", "2026-12-08"))
        self.assertEqual(w["calls_excluded"], 4)                              # by date: a1 (before), b1 b2 c2 (after); b2 re-emitted once only
        self.assertEqual(w["no_timestamp_calls"], 2)
        self.assertEqual(c["date_min"], "2026-10-01")
        self.assertEqual(c["date_max"], "2026-12-08")
        for prof, pp in doc["profiles"].items():
            self.assertEqual(pp["calls"], 3, prof)

    def test_03_single_day_since_equals_until(self):
        doc = T.replay([dated_corpus()], ["--since", "2026-10-01", "--until", "2026-10-01"])[1]
        self.assertEqual(doc["corpus"]["tool_calls"], 2)
        self.assertEqual((doc["corpus"]["date_min"], doc["corpus"]["date_max"]), ("2026-10-01", "2026-10-01"))

    def test_04_open_ended_since_only_and_until_only(self):
        a = T.replay([dated_corpus()], ["--since", "2026-12-09"])[1]
        self.assertEqual(a["corpus"]["tool_calls"], 3)                        # b1 b2 c2
        b = T.replay([dated_corpus()], ["--until", "2026-09-30"])[1]
        self.assertEqual(b["corpus"]["tool_calls"], 1)                        # a1

    def test_05_straddling_session_is_counted_per_call(self):
        doc = T.replay([dated_corpus()], ["--since", "2026-10-01", "--until", "2026-12-08"])[1]
        w = window(doc)
        # A (a1 out, a2 a3 in), C (c1 in, c2 out) and D (no-timestamp calls out, human turn in) straddle; B has no included line
        self.assertEqual(w["sessions_straddling"], 3)
        self.assertEqual(w["sessions_excluded"], 1)                           # B
        self.assertEqual(doc["corpus"]["sessions"], 3)                        # A, C, D(human turn in window)
        self.assertEqual(doc["corpus"]["sessions_with_calls"], 2)             # A, C
        self.assertEqual(doc["corpus"]["human_turns"], 2)                     # C, D

    def test_06_calls_without_timestamp_never_silently_included(self):
        doc = T.replay([dated_corpus()], ["--since", "2026-01-01"])[1]
        self.assertEqual(window(doc)["no_timestamp_calls"], 2)
        self.assertEqual(doc["corpus"]["tool_calls"], 9 - 2)
        full = T.replay([dated_corpus()])[1]
        self.assertEqual(full["corpus"]["tool_calls"], 9)                     # no filter: included, as before

    def test_07_dates_in_output_are_the_included_ones_only(self):
        doc = T.replay([dated_corpus()], ["--since", "2026-10-01", "--until", "2026-10-01"])[1]
        self.assertEqual(doc["corpus"]["date_max"], "2026-10-01")
        empty = T.replay([dated_corpus()], ["--since", "2030-01-01"])[1]
        self.assertEqual(empty["corpus"]["tool_calls"], 0)
        self.assertEqual((empty["corpus"]["date_min"], empty["corpus"]["date_max"]), (sr.UNAVAILABLE, sr.UNAVAILABLE))

    def test_08_malformed_dates_and_reversed_range_are_usage_errors(self):
        d = dated_corpus()
        for args in (["--since", "2026-13-01"], ["--until", "2026-02-30"], ["--since", "2026-1-1"], ["--since", ""], ["--until", "20261001"],
                     ["--since", "2026-10-01T00:00"], ["--since", " 2026-10-01"], ["--until", "2026-10-01\n"], ["--since", "١٢٣٤-١٢-٠١"],
                     ["--since", "2026-12-08", "--until", "2026-12-07"], ["--since", "2026-10-01", "--since", "2026-10-02"]):
            p, doc, out = T.replay([d], args)
            self.assertEqual(p.returncode, 2, args)
            self.assertIsNone(doc, args)
            self.assertNotIn("Traceback", p.stderr)
            self.assertNotIn("2026", p.stderr, "the bad value must not be echoed")
        p, doc, _ = T.replay([d], ["--since", "2026-12-08", "--until", "2026-12-08"])
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_09_determinism_with_a_window(self):
        d = dated_corpus()
        a = T.rd(T.replay([d], ["--since", "2026-10-01", "--until", "2026-12-08"])[2])
        b = T.rd(T.replay([d], ["--since", "2026-10-01", "--until", "2026-12-08"])[2])
        self.assertEqual(a, b)

    def test_10_no_new_field_carries_a_path_or_text(self):
        doc = T.replay([dated_corpus()], ["--since", "2026-10-01", "--until", "2026-12-08"])[1]
        w = window(doc)
        self.assertEqual(sorted(w), ["calls_excluded", "lines_excluded", "no_timestamp_calls", "no_timestamp_lines", "requested_since",
                                     "requested_until", "sessions_excluded", "sessions_straddling"])
        for k, v in w.items():
            if k.startswith("requested_"):
                self.assertRegex(v, r"^\d{4}-\d\d-\d\d$")
            else:
                self.assertIsInstance(v, int, k)
        cov = doc["coverage"]
        self.assertEqual(sorted(cov), ["calls_not_read", "files_not_read", "sessions_not_read"])
        self.assertTrue(all(isinstance(v, int) for v in cov.values()))

    def test_11_planted_secret_corpus_with_window_and_progress(self):
        d = T.planted_corpus()
        p, doc, out = T.replay([d], ["--since", "2026-03-01", "--until", "2026-12-31", "--progress-every", "1"])
        self.assertEqual(p.returncode, 0, p.stderr)
        text = T.rd(out)
        for c in T.CANARIES:
            self.assertNotIn(c, text + p.stdout + p.stderr, c)
        for v in T.secret_templates().values():
            self.assertNotIn(v, text + p.stderr + p.stdout)
        self.assertTrue(p.stderr.strip(), "progress was requested every call: stderr must not be empty")


class Budget(unittest.TestCase):
    def test_12_budget_stop_reports_what_was_not_read(self):
        d = T.corpus("shapes", "reask", "subagent")
        full = T.replay([d])[1]
        self.assertEqual(full["coverage"], {"files_not_read": 0, "calls_not_read": 0, "sessions_not_read": 0})
        doc = T.replay([d], ["--max-calls", "5"])[1]
        self.assertFalse(doc["complete"])
        n = doc["corpus"]["tool_calls"]
        self.assertEqual(n, 5)
        self.assertEqual(n + doc["coverage"]["calls_not_read"], full["corpus"]["tool_calls"])
        self.assertGreater(doc["coverage"]["files_not_read"], 0)
        doc = T.replay([d], ["--max-files", "1"])[1]
        self.assertEqual(doc["coverage"]["files_not_read"], 2)
        self.assertEqual(doc["corpus"]["tool_calls"] + doc["coverage"]["calls_not_read"], full["corpus"]["tool_calls"])
        self.assertEqual(doc["corpus"]["sessions"] + doc["coverage"]["sessions_not_read"], full["corpus"]["sessions"])
        doc = T.replay([d], ["--max-seconds", "0"])[1]
        self.assertEqual(doc["corpus"]["tool_calls"], 0)
        self.assertEqual(doc["coverage"]["calls_not_read"], full["corpus"]["tool_calls"])
        self.assertEqual(doc["coverage"]["files_not_read"], 3)

    def test_13_window_exclusions_are_not_counted_as_unread(self):
        d = dated_corpus()
        doc = T.replay([d], ["--since", "2026-10-01", "--until", "2026-12-08", "--max-seconds", "0"])[1]
        self.assertFalse(doc["complete"])
        self.assertEqual(doc["coverage"]["calls_not_read"], 3)
        self.assertEqual(window(doc)["calls_excluded"], 4)


def norm(doc):
    """Everything except wall-clock time and the fsync setting itself."""
    return json.dumps({k: v for k, v in doc.items() if k not in ("time_elapsed", "fsync", "elapsed_seconds")}, sort_keys=True)


class Fsync(unittest.TestCase):
    def test_14_equivalence_on_all_three_fixtures(self):
        for name in ("shapes", "reask", "subagent"):
            d = T.corpus(name)
            rows = {}
            for flag in ("--fsync", "--no-fsync"):
                got = []
                p, doc, _ = T.replay([d], [flag])
                self.assertEqual(p.returncode, 0, (flag, p.stderr))
                rows[flag] = doc
            a, b = rows["--fsync"], rows["--no-fsync"]
            self.assertEqual(norm(a), norm(b), name)
            self.assertTrue(a["fsync"])
            self.assertFalse(b["fsync"])

    def test_15_per_call_decisions_identical(self):
        d = T.corpus("shapes", "reask", "subagent")
        seen = {}
        for fs in (True, False):
            got = []
            sr.replay([d], fsync=fs, observe=lambda p, c, x, dec: got.append((p, dec["outcome"], dec["reason_code"], tuple(dec["capabilities"]))))
            seen[fs] = got
        self.assertEqual(len(seen[True]), (12 + 2 + 4) * 4)
        self.assertEqual(seen[True], seen[False])

    def test_16_default_is_no_fsync(self):
        d = T.corpus("shapes")
        p, doc, _ = T.replay([d])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIs(doc["fsync"], False)
        self.assertIs(sr.replay([d])["fsync"], False)
        n = [0]
        real = os.fsync
        os.fsync = lambda fd: (n.__setitem__(0, n[0] + 1), real(fd))[1]
        try:
            sr.replay([d])
            quiet = n[0]
            sr.replay([d], fsync=True)
            loud = n[0] - quiet
        finally:
            os.fsync = real
        self.assertEqual(quiet, 0)
        self.assertGreater(loud, 12)

    def test_17_fsync_flag_still_works_and_flags_conflict_is_last_wins(self):
        d = T.corpus("shapes")
        self.assertTrue(T.replay([d], ["--fsync"])[1]["fsync"])
        self.assertFalse(T.replay([d], ["--fsync", "--no-fsync"])[1]["fsync"])

    def test_18_nothing_leaks_outside_the_replay(self):
        d = T.corpus("shapes")
        orig = (os.fsync, safety._fsync_dir, decision_log.os, safety.os)
        tmp = fresh()
        os.environ["TMPDIR"], old = tmp, os.environ.get("TMPDIR")
        tempfile.tempdir = None
        try:
            sr.replay([d], fsync=False)
            self.assertEqual(orig, (os.fsync, safety._fsync_dir, decision_log.os, safety.os))
            self.assertEqual(os.listdir(tmp), [])
            # restored even when the replay raises
            with self.assertRaises(RuntimeError):
                sr.replay([d], fsync=False, observe=lambda *a: (_ for _ in ()).throw(RuntimeError("x")))
            self.assertEqual(orig, (os.fsync, safety._fsync_dir, decision_log.os, safety.os))
            self.assertEqual(os.listdir(tmp), [])
            # a write outside the replay is still durable afterwards
            n = [0]
            real = os.fsync
            os.fsync = lambda fd: (n.__setitem__(0, n[0] + 1), real(fd))[1]
            try:
                safety.write_json_atomic(os.path.join(tmp, "o.json"), {"a": 1})
            finally:
                os.fsync = real
            self.assertGreater(n[0], 0)
        finally:
            if old is None:
                os.environ.pop("TMPDIR", None)
            else:
                os.environ["TMPDIR"] = old
            tempfile.tempdir = None

    def test_19_real_paths_never_used(self):
        d = T.corpus("shapes")
        home = fresh()
        p, doc, _ = T.replay([d], env={"HOME": home, "TMPDIR": home})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(os.listdir(home), [])


class Progress(unittest.TestCase):
    LINE = re.compile(r"^kit-shadow: progress files=\d+ calls=\d+ elapsed=\d+s profile=(read|code|po|all)$")

    def test_20_progress_lines_are_counts_only(self):
        d = T.corpus("shapes", "reask", "subagent")
        p, doc, _ = T.replay([d], ["--progress-every", "5"])
        self.assertEqual(p.returncode, 0, p.stderr)
        lines = [x for x in p.stderr.splitlines() if x]
        self.assertGreaterEqual(len(lines), 3)
        for x in lines:
            self.assertRegex(x, self.LINE)
        self.assertNotIn(d, p.stderr)

    def test_21_zero_prints_nothing_and_default_is_quiet_below_500(self):
        d = T.corpus("shapes", "reask", "subagent")
        self.assertEqual(T.replay([d], ["--progress-every", "0"])[0].stderr, "")
        self.assertEqual(T.replay([d])[0].stderr, "")

    def test_22_progress_does_not_change_the_document(self):
        d = T.corpus("shapes", "reask", "subagent")
        a = norm(T.replay([d], ["--progress-every", "1"])[1])
        b = norm(T.replay([d], ["--progress-every", "0"])[1])
        self.assertEqual(a, b)


class Speed(unittest.TestCase):
    # A backstop only: a fixed floor measures the host as much as the code (24-28 calls/s on a loaded one, 62-68 on an idle one).
    # 10 still fails the fsync mode (3-5 calls/s). A slowdown against the previous version is `make speed BASE=<ref>`.
    MIN_CALLS_PER_S = 10.0

    def test_23_at_least_10_calls_per_second_with_four_profiles(self):
        d = fresh()
        shadow_bench.scaled_corpus(d, 12)
        t = time.monotonic()
        doc = sr.replay([d], fsync=False)
        dt = time.monotonic() - t
        n = doc["corpus"]["tool_calls"]
        self.assertEqual(n, 12 * 18)
        self.assertEqual(len(doc["profiles"]), 4)
        sys.stderr.write("test_23: %.1f calls/s (%d calls, 4 profiles) " % (n / dt, n))
        self.assertGreaterEqual(n / dt, self.MIN_CALLS_PER_S, "calls/s=%.1f" % (n / dt))


if __name__ == "__main__":
    unittest.main()
