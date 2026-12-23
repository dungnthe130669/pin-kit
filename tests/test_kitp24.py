"""0.24.0: time-awareness (wasted-wait detection). Record schema v5 (queued_at, wait_kind, wait_seconds), kit-kpi time metrics and
--wait-report, kit-gate-audit, and the kit-sim calendar-gate vs backtest scenario. Mock/synthetic only. Run with `make adversarial`."""
import json, os, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import records_kpi, run_record, sim, upgrade  # noqa: E402
BIN = os.path.join(KIT, "bin")
DAY = 86400


def cli(tool, *args):
    return subprocess.run([os.path.join(BIN, tool)] + list(args), capture_output=True, text=True, timeout=120)


def rec(name="a", queued="2026-01-01T00:00:00Z", started="2026-01-01T00:10:00Z", ended="2026-01-01T01:00:00Z", kind=None, secs=None, **kw):
    r = run_record.new_record(name, "x", "/c", started, ended_at=ended, outcome="done", queued_at=queued, wait_kind=kind, wait_seconds=secs, **kw)
    return r


class SchemaV5(unittest.TestCase):
    def test_version_and_defaults_are_null(self):
        self.assertEqual(run_record.SCHEMA_VERSION, 5)
        self.assertEqual(run_record.load_schema()["properties"]["schema_version"]["enum"], [5])
        r = run_record.new_record("a", "x", "/c", "2026-01-01T00:00:00Z")
        self.assertEqual((r["queued_at"], r["wait_kind"], r["wait_seconds"]), (None, None, None))
        self.assertEqual(run_record.validate(r), [])

    def test_wait_kind_enum_is_the_closed_set(self):
        self.assertEqual(run_record.WAIT_KINDS, ("none", "human_gate", "calendar_gate", "dependency", "rate_limit", "unknown"))
        enum = run_record.load_schema()["properties"]["wait_kind"]["enum"]
        self.assertEqual([c for c in enum if c is not None], list(run_record.WAIT_KINDS))

    def test_validator(self):
        self.assertEqual(run_record.validate(rec(kind="calendar_gate", secs=600)), [])
        self.assertEqual(run_record.validate(rec(kind="none", secs=0)), [])
        self.assertEqual(run_record.validate(rec(kind="none", secs=None)), [])
        self.assertTrue(run_record.validate(rec(kind="made-up", secs=5)))
        self.assertTrue(run_record.validate(rec(kind="human_gate", secs=-1)))
        self.assertTrue(run_record.validate(rec(kind="human_gate", secs="5")))
        self.assertTrue(run_record.validate(rec(kind="human_gate", secs=float("nan"))))
        self.assertTrue(run_record.validate(rec(kind="none", secs=30)))           # "none" cannot carry a wait
        self.assertTrue(run_record.validate(rec(kind=None, secs=30)))             # seconds need a kind: never invented
        self.assertTrue(run_record.validate(rec(queued="2026-01-01T02:00:00Z")))  # queued after started
        self.assertTrue(run_record.validate(rec(queued="not-a-date")))
        self.assertTrue(run_record.validate(rec(kind="human_gate", secs=99999)))  # wait longer than queued->ended

    def test_upgrader_v4_to_v5_adds_nulls_and_keeps_meaning(self):
        v4 = {k: v for k, v in rec().items() if k not in ("queued_at", "wait_kind", "wait_seconds")}
        v4["schema_version"] = 4
        out, _ = upgrade.upgrade_record(v4)
        self.assertEqual((out["schema_version"], out["queued_at"], out["wait_kind"], out["wait_seconds"]), (5, None, None, None))
        for k in v4:
            if k != "schema_version":
                self.assertEqual(out[k], v4[k])
        self.assertEqual(run_record.read(v4)[0]["outcome"], "done")
        for old in (1, 2, 3):
            o, _ = upgrade.upgrade_record(dict(v4, schema_version=old, usage_known=False))
            self.assertEqual((o["schema_version"], o["wait_kind"]), (5, None))
        with self.assertRaises(upgrade.UpgradeError):
            upgrade.upgrade_record(dict(v4, schema_version=6))

    def test_example_record_is_valid_v5(self):
        with open(os.path.join(KIT, "schemas", "run-record.example.json")) as f:
            ex = json.load(f)
        self.assertEqual(ex["schema_version"], 5)
        self.assertEqual(run_record.validate(ex), [])


class KpiTime(unittest.TestCase):
    def recs(self):
        return [
            rec("a", "2026-01-01T00:00:00Z", "2026-01-01T00:10:00Z", "2026-01-01T01:00:00Z", "human_gate", 600),       # lead 3600, wait 600
            rec("b", "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", "2026-01-02T01:00:00Z", "calendar_gate", DAY),   # lead 90000, wait 86400
            rec("c", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2026-01-01T00:30:00Z", "none", 0),               # lead 1800, wait 0
            rec("d", None, "2026-01-01T00:00:00Z", "2026-01-01T00:30:00Z", None, None),                                # nothing known
            rec("e", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2026-01-01T00:30:00Z", None, None),              # lead known, wait unknown
        ]

    def test_time_block(self):
        T = records_kpi.compute(self.recs())["time"]
        self.assertEqual(T["lead_seconds"]["n"], 4)                       # d has no queued_at: not invented from started_at
        self.assertEqual(T["lead_seconds"]["p50"], 2700.0)                # median of 1800, 1800, 3600, 90000
        self.assertEqual(T["wait_seconds"]["n"], 3)                       # e: wait unknown, not counted as zero
        self.assertEqual(T["active_seconds"]["n"], 3)
        self.assertEqual(T["by_wait_kind"]["calendar_gate"], {"n": 1, "total_seconds": DAY, "p50": DAY, "p95": DAY})
        self.assertEqual(T["by_wait_kind"]["human_gate"]["total_seconds"], 600)
        self.assertEqual(T["by_wait_kind"]["none"]["total_seconds"], 0)
        # idle ratio = sum(wait)/sum(lead) over records where both are known (a, b, c)
        self.assertAlmostEqual(T["idle_ratio"], (600 + DAY + 0) / (3600 + 90000 + 1800), places=6)
        self.assertEqual(T["unknown_wait"], 2)                            # d and e: wait_kind null

    def test_no_data_is_n_a_never_zero(self):
        T = records_kpi.compute([run_record.new_record("a", "x", "/c", "2026-01-01T00:00:00Z", ended_at="2026-01-01T00:01:00Z")])["time"]
        self.assertEqual(T["lead_seconds"], {"n": 0, "p50": None, "p95": None})
        self.assertIsNone(T["idle_ratio"])
        self.assertEqual(T["by_wait_kind"], {})
        self.assertIn("n/a", records_kpi.render(records_kpi.compute([])))

    def test_legacy_records_without_the_fields_do_not_crash(self):
        r = {k: v for k, v in rec().items() if k not in ("queued_at", "wait_kind", "wait_seconds")}
        self.assertIsNone(records_kpi.compute([r])["time"]["idle_ratio"])

    def test_render_shows_time_section(self):
        self.assertIn("## Time (lead / active / wait)", records_kpi.render(records_kpi.compute(self.recs())))

    def test_wait_report_cli_lists_avoidable_waits_sorted(self):
        d = tempfile.mkdtemp()
        for r in self.recs():
            run_record.write_record(d, r)
        out = cli("kit-kpi", "--records", d, "--wait-report", "--json")
        self.assertEqual(out.returncode, 0, out.stderr)
        rows = json.loads(out.stdout)["avoidable_waits"]
        self.assertEqual([(x["name"], x["wait_kind"], x["wait_seconds"]) for x in rows],
                         [("b", "calendar_gate", DAY), ("a", "human_gate", 600)])
        txt = cli("kit-kpi", "--records", d, "--wait-report")
        self.assertEqual(txt.returncode, 0)
        self.assertLess(txt.stdout.index("calendar_gate"), txt.stdout.index("human_gate"))

    def test_wait_report_needs_records(self):
        self.assertEqual(cli("kit-kpi", "--wait-report").returncode, 2)

    def test_kpi_records_cli_json_has_time(self):
        d = tempfile.mkdtemp()
        run_record.write_record(d, rec())
        self.assertIn("time", json.loads(cli("kit-kpi", "--records", d, "--json").stdout))


class GateAudit(unittest.TestCase):
    def gates(self, rows):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "gates.json")
        with open(p, "w") as f:
            json.dump(rows, f)
        return p

    ROWS = [{"name": "soak-14d", "kind": "calendar_gate", "min_wait_seconds": 14 * DAY, "replay_alternative": True},
            {"name": "embargo", "kind": "calendar_gate", "min_wait_seconds": 7 * DAY, "replay_alternative": False},
            {"name": "signoff", "kind": "human_gate", "min_wait_seconds": 3600, "replay_alternative": True},
            {"name": "quota", "kind": "rate_limit", "min_wait_seconds": 60, "replay_alternative": False}]

    def test_flags_only_calendar_gates_with_a_replay_alternative(self):
        r = cli("kit-gate-audit", self.gates(self.ROWS), "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        by = {g["name"]: g for g in out["gates"]}
        self.assertTrue(by["soak-14d"]["avoidable"])
        self.assertIn("backtest", by["soak-14d"]["suggestion"].lower())
        self.assertFalse(by["embargo"]["avoidable"])
        self.assertFalse(by["signoff"]["avoidable"])
        self.assertFalse(by["quota"]["avoidable"])
        self.assertEqual(out["avoidable_count"], 1)
        self.assertEqual(out["avoidable_seconds"], 14 * DAY)

    def test_text_output_marks_avoidable(self):
        r = cli("kit-gate-audit", self.gates(self.ROWS))
        self.assertEqual(r.returncode, 0)
        self.assertIn("AVOIDABLE", r.stdout)
        self.assertIn("AVOIDABLE soak-14d", r.stdout)
        self.assertNotIn("AVOIDABLE embargo", r.stdout)

    def test_exit_zero_unless_strict(self):
        p = self.gates(self.ROWS)
        self.assertEqual(cli("kit-gate-audit", p).returncode, 0)
        self.assertEqual(cli("kit-gate-audit", p, "--strict").returncode, 1)
        self.assertEqual(cli("kit-gate-audit", self.gates(self.ROWS[1:]), "--strict").returncode, 0)

    def test_gates_object_form(self):
        self.assertEqual(cli("kit-gate-audit", self.gates({"gates": self.ROWS}), "--json").returncode, 0)

    def test_malformed_input_is_a_usage_error_not_a_traceback(self):
        bad = [[{"name": "x"}], [{"name": "x", "kind": "weird", "min_wait_seconds": 1, "replay_alternative": True}],
               [{"name": "x", "kind": "calendar_gate", "min_wait_seconds": -1, "replay_alternative": True}],
               [{"name": "x", "kind": "calendar_gate", "min_wait_seconds": "9", "replay_alternative": True}],
               [{"name": "x", "kind": "calendar_gate", "min_wait_seconds": 1, "replay_alternative": "yes"}],
               [{"name": "x", "kind": "calendar_gate", "min_wait_seconds": 1, "replay_alternative": True, "extra": 1}],
               [{"name": "", "kind": "calendar_gate", "min_wait_seconds": 1, "replay_alternative": True}],
               [5], "x", {"gates": 3}, None, []]
        for b in bad:
            r = cli("kit-gate-audit", self.gates(b))
            self.assertEqual(r.returncode, 2, (b, r.stdout, r.stderr))
            self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(cli("kit-gate-audit").returncode, 2)
        self.assertEqual(cli("kit-gate-audit", "/nonexistent/g.json").returncode, 2)
        self.assertEqual(cli("kit-gate-audit", self.gates(self.ROWS), "--bogus").returncode, 2)
        dup = self.ROWS + [dict(self.ROWS[0])]
        self.assertEqual(cli("kit-gate-audit", self.gates(dup)).returncode, 2)       # duplicate gate name

    def test_help(self):
        self.assertEqual(cli("kit-gate-audit", "--help").returncode, 0)


class SimCalendarGateVsBacktest(unittest.TestCase):
    def run_sim(self, scenario, n=20):
        d = tempfile.mkdtemp()
        sp = os.path.join(d, "sc.json")
        with open(sp, "w") as f:
            json.dump(scenario, f)
        r = cli("kit-sim", "--out", os.path.join(d, "o"), "--n", str(n), "--seed", "3", "--scenario", sp)
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = os.path.join(d, "o", "runs")
        recs, bad = records_kpi.load_records(runs)
        self.assertEqual(bad, 0)
        return recs

    GATED = {"name": "gated", "gate": {"kind": "calendar_gate", "wait_seconds": 14 * DAY}}
    N_HIST = 500
    REPLAY = {"name": "replay", "gate": {"kind": "calendar_gate", "wait_seconds": 14 * DAY, "replay": {"records": N_HIST, "seconds_per_record": 2.0}}}

    def test_records_are_valid_and_carry_the_fields(self):
        for sc in (self.GATED, self.REPLAY):
            for r in self.run_sim(sc, 5):
                self.assertEqual(run_record.validate(r), [])
                self.assertIsNotNone(r["queued_at"])
                self.assertIn(r["wait_kind"], run_record.WAIT_KINDS)

    def test_lead_time_delta(self):
        g = records_kpi.compute(self.run_sim(self.GATED), include_synthetic=True)["time"]
        b = records_kpi.compute(self.run_sim(self.REPLAY), include_synthetic=True)["time"]
        self.assertGreater(g["lead_seconds"]["p50"], 14 * DAY)
        self.assertLess(b["lead_seconds"]["p50"], 14 * DAY / 100)          # backtest: minutes, not weeks
        delta = g["lead_seconds"]["p50"] - b["lead_seconds"]["p50"]
        self.assertGreater(delta, 13.9 * DAY)
        self.assertGreater(g["idle_ratio"], 0.99)
        self.assertLess(b["idle_ratio"], 0.01)
        self.assertEqual(g["by_wait_kind"]["calendar_gate"]["n"], 20)
        self.assertEqual(b["by_wait_kind"]["none"]["total_seconds"], 0)
        # the backtest is ACTIVE time: it is at least N_HIST * seconds_per_record
        self.assertGreaterEqual(b["active_seconds"]["p50"], self.N_HIST * 2.0)

    def test_gate_audit_agrees_the_gate_was_avoidable(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "g.json")
        json.dump([{"name": "soak", "kind": "calendar_gate", "min_wait_seconds": 14 * DAY, "replay_alternative": True}], open(p, "w"))
        self.assertEqual(json.loads(cli("kit-gate-audit", p, "--json").stdout)["avoidable_seconds"], 14 * DAY)

    def test_scenario_validation(self):
        for g in ({"kind": "weird", "wait_seconds": 1}, {"kind": "calendar_gate", "wait_seconds": -1}, {"kind": "calendar_gate"},
                  {"kind": "calendar_gate", "wait_seconds": 1, "replay": {"records": 0, "seconds_per_record": 1}},
                  {"kind": "calendar_gate", "wait_seconds": 1, "replay": {"records": 5}}, "x"):
            d = tempfile.mkdtemp()
            sp = os.path.join(d, "s.json")
            json.dump({"name": "s", "gate": g}, open(sp, "w"))
            r = cli("kit-sim", "--out", d + "/o", "--n", "2", "--scenario", sp)
            self.assertEqual(r.returncode, 2, (g, r.stderr))

    def test_default_scenario_unchanged_apart_from_null_fields(self):
        a = sim.generate(sim.load_scenario(), 1, 10)
        for r, _ in a:
            self.assertEqual((r["queued_at"], r["wait_kind"], r["wait_seconds"]), (None, None, None))


class LifecycleQueuedAt(unittest.TestCase):
    def test_lifecycle_record_carries_queued_at_from_the_state_not_invented_waits(self):
        sys.path.insert(0, os.path.join(KIT, "tests"))
        import _cfgcompat  # noqa: F401
        from core import run_lifecycle as rl
        from test_kitp18 import running_run
        d = tempfile.mkdtemp()
        running_run(d, "q1")
        cfg = {"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "claude-sonnet-5-5"}}
        rl.finalize(d, "q1", cfg, exit_code=0, stdout="")
        with open(os.path.join(d, "records", "q1.json")) as f:
            r = json.load(f)
        self.assertIsNotNone(r["queued_at"])
        self.assertIsNone(r["wait_kind"])
        self.assertIsNone(r["wait_seconds"])
        self.assertEqual(run_record.validate(r), [])


if __name__ == "__main__":
    unittest.main()
