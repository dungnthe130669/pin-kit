"""Importer wait derivation (docs/TIME-AWARENESS.md): wait_kind / wait_seconds from queued_at/started_at/ended_at + a neutral wait_reason hint."""
import json, os, subprocess, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = lambda s: "2026-01-01T%sZ" % s
MAP = {"approval": "human_gate", "cooldown": "calendar_gate", "blocked_by": "dependency", "throttled": "rate_limit", "immediate": "none"}


def _load(path):
    if not os.path.exists(path):
        return None
    with open(path) as f:
        return json.load(f)


def _import(states, wait_map=MAP):
    d = tempfile.mkdtemp()
    os.makedirs(os.path.join(d, "state"))
    for i, st in enumerate(states):
        with open(os.path.join(d, "state", "r%d.json" % i), "w") as f:
            json.dump(dict({"session_id": "s%d" % i, "cwd": "/w"}, **st), f)
    cfg = {"state_dir": "state", "fields": {"queued_at": "queued_at", "started_at": "started_at", "ended_at": "ended_at", "wait_reason": "wait_reason"}}
    if wait_map is not None:
        cfg["wait_map"] = wait_map
    with open(os.path.join(d, "cfg.json"), "w") as f:
        json.dump(cfg, f)
    out = os.path.join(d, "out")
    r = subprocess.run([os.path.join(KIT, "bin", "kit-import"), "--format", "lane-state", "--config", os.path.join(d, "cfg.json"), "--out", out],
                       capture_output=True, text=True)
    return r, out, [_load(os.path.join(out, "runs", "r%d.json" % i)) for i in range(len(states))]


class WaitImport(unittest.TestCase):
    # (label, state, expected (queued_at kept?, wait_kind, wait_seconds))
    TABLE = [
        ("hint gate + measured", dict(queued_at=T("00:00:00"), started_at=T("00:10:00"), ended_at=T("00:20:00"), wait_reason="approval"), ("human_gate", 600)),
        ("calendar gate", dict(queued_at=T("00:00:00"), started_at=T("01:00:00"), ended_at=T("02:00:00"), wait_reason="cooldown"), ("calendar_gate", 3600)),
        ("hint case/space tolerant", dict(queued_at=T("00:00:00"), started_at=T("00:00:30"), ended_at=T("00:01:00"), wait_reason=" Throttled "), ("rate_limit", 30)),
        ("no hint, waited -> unknown + measured", dict(queued_at=T("00:00:00"), started_at=T("00:05:00"), ended_at=T("00:06:00")), ("unknown", 300)),
        ("hint not in map -> unknown + measured", dict(queued_at=T("00:00:00"), started_at=T("00:05:00"), ended_at=T("00:06:00"), wait_reason="zzz"), ("unknown", 300)),
        ("non-string hint ignored", dict(queued_at=T("00:00:00"), started_at=T("00:05:00"), ended_at=T("00:06:00"), wait_reason=7), ("unknown", 300)),
        ("measured zero -> none/0", dict(queued_at=T("00:00:00"), started_at=T("00:00:00"), ended_at=T("00:01:00")), ("none", 0)),
        ("none hint, zero wait", dict(queued_at=T("00:00:00"), started_at=T("00:00:00"), ended_at=T("00:01:00"), wait_reason="immediate"), ("none", 0)),
        ("none hint contradicted by measured wait -> unknown + measured", dict(queued_at=T("00:00:00"), started_at=T("00:02:00"), ended_at=T("00:03:00"), wait_reason="immediate"), ("unknown", 120)),
        ("none hint, no queued_at -> known none", dict(started_at=T("00:00:00"), ended_at=T("00:01:00"), wait_reason="immediate"), ("none", 0)),
        ("no queued_at, no hint -> not knowable", dict(started_at=T("00:00:00"), ended_at=T("00:01:00")), (None, None)),
        ("gate hint, no queued_at -> kind only, no seconds", dict(started_at=T("00:00:00"), ended_at=T("00:01:00"), wait_reason="approval"), ("human_gate", None)),
        ("no started_at -> seconds not knowable", dict(queued_at=T("00:00:00"), ended_at=T("00:01:00")), (None, None)),
        ("no started_at, gate hint -> kind only", dict(queued_at=T("00:00:00"), ended_at=T("00:01:00"), wait_reason="approval"), ("human_gate", None)),
        ("started before queued (skew) -> dropped, not negative", dict(queued_at=T("00:05:00"), started_at=T("00:00:00"), ended_at=T("00:10:00")), (None, None)),
        ("skew with gate hint -> kind only", dict(queued_at=T("00:05:00"), started_at=T("00:00:00"), ended_at=T("00:10:00"), wait_reason="approval"), ("human_gate", None)),
        ("ended before queued -> dropped", dict(queued_at=T("00:09:00"), started_at=T("00:09:30"), ended_at=T("00:01:00")), (None, None)),
        ("unparseable queued_at -> dropped", dict(queued_at="soon", started_at=T("00:00:00"), ended_at=T("00:01:00")), (None, None)),
        ("non-string timestamps -> dropped", dict(queued_at=5, started_at=T("00:00:00"), ended_at=T("00:01:00")), (None, None)),
        ("wait clamped to lead time (started after ended)", dict(queued_at=T("00:00:00"), started_at=T("00:30:00"), ended_at=T("00:10:00")), ("unknown", 600)),
        ("no ended_at: no lead cap needed", dict(queued_at=T("00:00:00"), started_at=T("00:10:00")), ("unknown", 600)),
    ]

    def test_table(self):
        r, out, recs = _import([s for _, s, _ in self.TABLE])
        self.assertEqual(r.returncode, 0, r.stderr)
        for (label, st, (kind, secs)), rec in zip(self.TABLE, recs):
            with self.subTest(label):
                self.assertIsNotNone(rec, "record was skipped (validator refused it)")
                self.assertEqual((rec["wait_kind"], rec["wait_seconds"]), (kind, secs))

    def test_queued_at_kept_only_when_consistent(self):
        _, _, recs = _import([self.TABLE[0][1], self.TABLE[14][1]])
        self.assertEqual(recs[0]["queued_at"], T("00:00:00"))
        self.assertIsNone(recs[1]["queued_at"])             # skewed queued_at is not written (validator would refuse it)

    def test_no_wait_map_means_every_hint_unknown(self):
        _, _, recs = _import([self.TABLE[0][1]], wait_map=None)
        self.assertEqual((recs[0]["wait_kind"], recs[0]["wait_seconds"]), ("unknown", 600))

    def test_bad_map_value_refused(self):
        r, _, _ = _import([self.TABLE[0][1]], wait_map={"x": "not_a_kind"})
        self.assertNotEqual(r.returncode, 0)

    def test_every_produced_record_validates(self):
        _, out, recs = _import([s for _, s, _ in self.TABLE])
        for i, rec in enumerate(recs):
            v = subprocess.run([os.path.join(KIT, "bin", "kit-validate-record"), os.path.join(out, "runs", "r%d.json" % i)], capture_output=True, text=True)
            self.assertEqual(v.returncode, 0, "%s: %s" % (self.TABLE[i][0], v.stdout + v.stderr))

    def test_kpi_by_wait_kind_populated(self):
        _, out, _ = _import([s for _, s, _ in self.TABLE])
        k = json.loads(subprocess.run([os.path.join(KIT, "bin", "kit-kpi"), "--records", os.path.join(out, "runs"), "--json"],
                                      capture_output=True, text=True, check=True).stdout)
        bw = k["time"]["by_wait_kind"] if "time" in k else k["by_wait_kind"]
        for kind in ("human_gate", "calendar_gate", "rate_limit", "unknown", "none"):
            self.assertIn(kind, bw)
        self.assertEqual(bw["human_gate"]["total_seconds"], 600)
        self.assertEqual(bw["calendar_gate"]["n"], 1)
        tm = k["time"] if "time" in k else k
        self.assertLess(tm["unknown_wait"], len(self.TABLE))     # not "every record unknown_wait" any more


if __name__ == "__main__":
    unittest.main()
