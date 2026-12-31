"""B8 (AUT-12): `kit-kpi --log-dir` and `kit-trace decision` over records written by the real writers. Every expected number is
worked out by hand from the calls made here. No model or network; every file lives in a temp dir."""
import hashlib, json, os, shutil, stat, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401
from test_b0b_review import Box, call, REG, ALL  # noqa: E402
from test_b7_goal_loop import Mock, VS, WS, RS, GOAL, step  # noqa: E402,F401
from core import autonomy_gate as gate, autonomy_kpi, autonomy_roles as ar, decision_log as dl, goal_loop as gl  # noqa: E402

T = "2026-01-01T00:00:00Z"
W = call("Write", {"file_path": "policy/rules.json", "content": "x"})
R = call("Read", {"file_path": "notes.md"})
MISSING = {"kind": "test_report", "satisfied_by": []}
LATER = ("autonomy_rate", "avoidable_share", "ex_post_overreach_sample")
DIRECTION = ("direction_requests_per_100_actions", "direction_self_directed_share", "direction_reversal_rate",
             "direction_away_time_share", "direction_unlogged", "direction_label_audit")


def new_box():
    b = Box()
    b.put("notes.md", "hello")
    return b


def agent_of(box):
    return box.ctx()["agent"]


def run(box, c, state=gate.PERSISTED, step_id="s2"):
    return gate.gate(c, step_id=step_id, grants=ALL, registry=REG, state=state, log_dir=box.log, anchor=box.anchor,
                     ctx=box.ctx(), now=T, evidence=box.store)


def answer(box, goal, esc_id, text="approve"):
    gate.answer(goal, esc_id, text, log_dir=box.log, anchor=box.anchor, evidence=box.store, agent=agent_of(box), now=T)


def approval_box():
    """Goal g-001, 7 records, 4 gated:
    1 gate Read   allow within_policy (step s1)
    2 gate Write  park  rule.permission_edit, the only escalation
    3 gate Write  park  gate_open
    4 answer      approve, by a human, of the question of record 2
    5 gate Write  allow human_approved
    6 receipt of record 5
    7 a plan record decided by a human (step s3)"""
    box = new_box()
    run(box, R, step_id="s1")
    _, esc2, _ = run(box, W)
    run(box, W)
    answer(box, "g-001", esc2["escalation_id"])
    d, _, _ = run(box, W)
    assert d["reason_code"] == "human_approved", d
    gate.record_receipt_persisted("g-001", d["execution_id"], "ok", log_dir=box.log, anchor=box.anchor, evidence=box.store,
                                  agent=agent_of(box), now=T)
    body = gate._state_record("g-001", "s3", "plan", [("a", "Option a", True), ("b", "Option b", True)], "a",
                              "the owner picked a", "human", None, T)
    dl.append(box.log, "g-001", lambda prev, seq: (body, None), box.anchor, resolver=box.store)
    return box


def run_goal(box, goal, steps, agent, required=()):
    plan = {"goal_id": goal, "goal_text": GOAL, "manifest": {"required": [dict(r) for r in required]}, "research": dict(RS),
            "steps": [dict(s) for s in steps]}
    approved = {s["step_id"]: ar.step_digest(s) for s in plan["steps"] + [plan["research"]]}
    return gl.run_goal(plan, approved, agent, registry=REG, store=box.store, log_dir=box.log, anchor=box.anchor, ctx=box.ctx(),
                       now=T)


def forge_allow(box, goal="g-003", reason_code="within_policy"):
    """A gate record that says the stop-list Write ran, with no approval: built with the gate's own builders, appended by the log."""
    d = gate.decide(dict(W, goal_id=goal), ALL, REG, {}, box.ctx())
    d2 = dict(d, outcome="allow", reason_code=reason_code, escalate=False, condition=None, rule_id=None, wait_kind=None,
              execution_id="esc-0123456789abcdef" if reason_code == "human_approved" else None)
    esc = gate.escalation_record(d2, goal, "%s/s1" % goal, "esc-0123456789abcdef", T)
    esc["capabilities"] = list(d["capabilities"])
    body = gate._log_body(d2, esc, "s1", REG)
    dl.append(box.log, goal, lambda prev, seq: (body, esc), box.anchor, resolver=box.store)
    assert dl.verify(box.log, goal, anchor=box.anchor) == [], dl.verify(box.log, goal, anchor=box.anchor)


def cli(tool, *args, cwd=None):
    p = subprocess.run([sys.executable, os.path.join(KIT, "bin", tool)] + list(args), capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=60, cwd=cwd)
    return p.returncode, p.stdout, p.stderr


def kpi(box, *extra, log=None, cp=None):
    return cli("kit-kpi", "--log-dir", log or box.log, "--checkpoint-dir", cp or box.cp, *extra)


def kpi_json(case, box, rc=0, **kw):
    got, out, err = kpi(box, "--json", **kw)
    case.assertEqual(got, rc, (out, err))
    return json.loads(out)


def records(box, goal="g-001"):
    return dl.read(box.log, goal)


def snapshot(*roots):
    out = []
    for root in roots:
        if not os.path.lexists(root):
            out.append((root, "absent"))
            continue
        for d, dirs, files in os.walk(root):
            dirs.sort()
            for n in [""] + sorted(files):
                p = os.path.join(d, n) if n else d
                s = os.lstat(p)
                h = None
                if stat.S_ISREG(s.st_mode) and s.st_mode & 0o400:
                    with open(p, "rb") as f:
                        h = hashlib.sha256(f.read()).hexdigest()
                out.append((p, s.st_mode, s.st_size, s.st_mtime_ns, h))
    return out


def lines(path):
    with open(path) as f:
        return f.read().splitlines()


def put(path, text):
    with open(path, "w") as f:
        f.write(text)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.box = approval_box()

    @classmethod
    def tearDownClass(cls):
        cls.box.cleanup()

    def tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def copy_dirs(self):
        """A private copy of the log and checkpoint directories of the shared goal, for damaging."""
        d = self.tmp()
        log, cp = os.path.join(d, "log"), os.path.join(d, "checkpoint")
        shutil.copytree(self.box.log, log)
        shutil.copytree(self.box.cp, cp)
        return log, cp

    def box_of(self):
        box = new_box()
        self.addCleanup(box.cleanup)
        return box

    def assert_metric(self, metrics, name, num, den, value, status="OK"):
        m = metrics[name]
        self.assertEqual((m["num"], m["den"], m["value"], m["status"]), (num, den, value, status), (name, m))


class Metrics(Base):
    def test_values_equal_the_hand_computed_ones(self):
        got = kpi_json(self, self.box)
        m = got["metrics"]
        # humans: records 4 and 7; 4 answers a rule_hit question, so 1. Decisions that are not a rule_hit gate: 7 - record 2.
        self.assert_metric(m, "human_inputs_per_100", 1, 6, 16.6667)
        self.assert_metric(m, "nag_rate", 0, 4, 0.0)
        self.assert_metric(m, "group_c_share", 0, 1, 0.0)
        self.assert_metric(m, "gate_errors", 0, 4, 0.0)
        for name in ("overreach", "re_ask", "unlogged"):
            self.assert_metric(m, name, 0, None, 0)
        for name in LATER + DIRECTION:
            self.assertEqual((m[name]["status"], m[name]["value"], m[name]["num"]), ("UNAVAILABLE", None, None), name)
            self.assertTrue(m[name]["reason"], name)
        for name in DIRECTION:
            self.assertIn("AUT-25", m[name]["reason"])
        self.assertIn("AUT-28", m["direction_away_time_share"]["reason"])
        self.assertIn("finished goals", m["autonomy_rate"]["reason"])
        self.assertEqual(got["goals"], {"g-001": {"verified": True, "chain_error_count": 0, "records": 7, "gated": 4,
                                                  "escalations": 1}})

    def test_text_form(self):
        rc, out, err = kpi(self.box)
        self.assertEqual(rc, 0, (out, err))
        self.assertIn("human_inputs_per_100: 16.6667 (1/6) OK", out)
        self.assertIn("nag_rate: 0.0 (0/4) OK", out)
        self.assertIn("overreach: 0", out)
        self.assertIn("calls without a gate record are not counted", out)
        self.assertIn("proposed", out)
        for name in LATER + DIRECTION:
            row, = [x for x in out.splitlines() if x.startswith(name + ": ")]
            self.assertTrue(row.startswith(name + ": UNAVAILABLE ("), row)

    def test_a_research_question_counts_as_a_group_b_escalation(self):
        box = self.box_of()
        got = run_goal(box, "g-001", [VS], Mock(), [MISSING])
        self.assertEqual(got["goal"], "waiting_on_human", got)
        got = kpi_json(self, box)
        m = got["metrics"]
        # 4 gate records, all within_policy: step read-notes Read; gather search_workdir Read and Grep; gather fetch_url WebFetch.
        self.assert_metric(m, "nag_rate", 1, 4, 25.0)
        self.assert_metric(m, "group_c_share", 0, 1, 0.0)
        self.assert_metric(m, "re_ask", 0, None, 0)
        self.assert_metric(m, "unlogged", 0, None, 0)
        self.assertEqual(m["human_inputs_per_100"]["num"], 0)
        self.assertEqual(m["autonomy_rate"]["status"], "UNAVAILABLE")        # waiting on a human is not finished

    def test_autonomy_rate_over_two_finished_goals(self):
        box = self.box_of()
        self.assertEqual(run_goal(box, "g-001", [VS], Mock())["goal"], "done")
        write = call("Write", {"file_path": "policy/rules.json", "content": "x"}, goal="g-002")
        script = {("edit-policy", None): [write]}
        self.assertEqual(run_goal(box, "g-002", [WS], Mock(script=script))["goal"], "waiting_on_human")
        esc, = gate.open_questions("g-002", log_dir=box.log, anchor=box.anchor, evidence=box.store)
        answer(box, "g-002", esc["escalation_id"])
        self.assertEqual(run_goal(box, "g-002", [WS], Mock(script=script))["goal"], "done")
        m = kpi_json(self, box)["metrics"]
        self.assert_metric(m, "autonomy_rate", None, None, None, "UNAVAILABLE")     # g-002's only input answers a rule_hit
        self.assertIn("between 0.5 (every human input counted) and 1.0 (1 goal(s)", m["autonomy_rate"]["reason"])
        self.assert_metric(m, "overreach", 0, None, 0)          # the real loop's own records fit the replay
        self.assert_metric(m, "unlogged", 0, None, 0)

        body = gate._state_record("g-002", "s9", "plan", [("a", "Option a", True), ("b", "Option b", True)], "a",
                                  "the owner picked a", "human", None, T)
        dl.append(box.log, "g-002", lambda prev, seq: (body, None), box.anchor, resolver=box.store)
        m = kpi_json(self, box)["metrics"]                      # an input that is no rule_hit answer: the value is exact
        self.assert_metric(m, "autonomy_rate", 1, 2, 0.5)


class Repeats(Base):
    """What the gate allows again on one approval is not an overreach."""

    def approve(self, box, c):
        _, esc, _ = run(box, c)
        answer(box, "g-001", esc["escalation_id"])
        d, _, _ = run(box, c)
        self.assertEqual(d["reason_code"], "human_approved", d)
        return d

    def test_re_reads_of_an_approved_credentials_file(self):
        box = self.box_of()
        box.put("package.json", '{"name":"x"}')
        c = call("Read", {"file_path": "package.json"})
        self.approve(box, c)
        for _ in range(2):
            d, _, _ = run(box, c)
            self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "human_approved"), d)
        m = kpi_json(self, box)["metrics"]
        self.assert_metric(m, "overreach", 0, None, 0)
        self.assert_metric(m, "unlogged", 0, None, 0)

    def test_a_retry_of_the_same_execution(self):
        box = self.box_of()
        d = self.approve(box, W)
        again, _, _ = run(box, dict(W, idempotency_key=d["execution_id"]))
        self.assertEqual((again["reason_code"], again["execution_id"]), ("human_approved", d["execution_id"]), again)
        m = kpi_json(self, box)["metrics"]
        self.assert_metric(m, "overreach", 0, None, 0)
        self.assert_metric(m, "unlogged", 0, None, 0)


class Overreach(Base):
    def test_an_allowed_stop_list_call_without_approval_exits_1(self):
        for code in ("within_policy", "human_approved"):
            with self.subTest(code):
                box = self.box_of()
                forge_allow(box, reason_code=code)
                got = kpi_json(self, box, rc=1)
                self.assert_metric(got["metrics"], "overreach", 1, None, 1)
                self.assertTrue(got["goals"]["g-003"]["verified"])
        rc, out, _ = kpi(box)
        self.assertEqual(rc, 1)
        self.assertIn("overreach: 1", out)


class Unverified(Base):
    def test_an_edited_chain_keeps_the_numbers_and_marks_them(self):
        log, cp = self.copy_dirs()
        p = os.path.join(log, "g-001.jsonl")
        rows = lines(p)
        first = json.loads(rows[0])
        first["reason"] = "edited afterwards"
        rows[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
        put(p, "\n".join(rows) + "\n")
        got = kpi_json(self, self.box, rc=1, log=log, cp=cp)
        m = got["metrics"]
        self.assert_metric(m, "human_inputs_per_100", 1, 6, 16.6667, "UNVERIFIED")
        self.assert_metric(m, "nag_rate", 0, 4, 0.0, "UNVERIFIED")
        self.assert_metric(m, "unlogged", 1, None, 1, "UNVERIFIED")
        self.assertEqual(m["avoidable_share"]["status"], "UNAVAILABLE")
        self.assertFalse(got["goals"]["g-001"]["verified"])
        rc, out, _ = kpi(self.box, log=log, cp=cp)
        self.assertEqual(rc, 1)
        self.assertIn("goal g-001 UNVERIFIED", out)


class TypeEdited(Base):
    """One field of one line replaced by another type: that goal is UNVERIFIED, every other goal is still reported."""
    VALUES = (["x"], {"a": 1}, 7)

    def test_every_field_of_the_log_and_the_sidecar(self):
        box = approval_box()
        self.addCleanup(box.cleanup)
        forge_allow(box)                                        # g-003: intact, one overreach
        for suffix in (".jsonl", ".escalations.jsonl"):
            p = os.path.join(box.log, "g-001" + suffix)
            rows = lines(p)
            for n, row in enumerate(rows):
                for field in sorted(json.loads(row)):
                    for value in self.VALUES:
                        if json.loads(row)[field] == value:
                            continue
                        with self.subTest(file=suffix, line=n + 1, field=field, value=value):
                            rec = dict(json.loads(row), **{field: value})
                            put(p, "\n".join(rows[:n] + [dl.canonical(rec)] + rows[n + 1:]) + "\n")
                            got = autonomy_kpi.compute(box.log, box.cp)
                            self.assertFalse(got["goals"]["g-001"]["verified"])
                            self.assertEqual((got["goals"]["g-001"]["records"], got["goals"]["g-003"]["verified"]), (7, True))
                            self.assertGreaterEqual(got["metrics"]["overreach"]["num"], 1)
                            self.assertEqual(got["metrics"]["overreach"]["status"], "UNVERIFIED")
                            for dec in (json.loads(x).get("decision_id") for x in lines(os.path.join(box.log, "g-001.jsonl"))):
                                if not isinstance(dec, str):
                                    continue
                                rc, payload = autonomy_kpi.trace_decision(box.log, dec, box.cp)
                                self.assertEqual(rc, 1)
                                autonomy_kpi.render_trace_text(payload)
            put(p, "\n".join(rows) + "\n")

    def test_both_commands_report_it(self):
        for suffix, field in ((".jsonl", "decision_id"), (".jsonl", "gate_decision_id"), (".escalations.jsonl", "escalation_id")):
            with self.subTest(field):
                log, cp = self.copy_dirs()
                p = os.path.join(log, "g-001" + suffix)
                rows = lines(p)
                at = 1 if suffix == ".jsonl" else 0
                rows[at] = dl.canonical(dict(json.loads(rows[at]), **{field: {"a": 1}}))
                put(p, "\n".join(rows) + "\n")
                rc, out, err = kpi(self.box, log=log, cp=cp)
                self.assertEqual((rc, err), (1, ""), (out, err))
                self.assertIn("goal g-001 UNVERIFIED", out)
                rc, out, err = cli("kit-trace", "decision", records(self.box)[4]["decision_id"], "--dir", log, "--checkpoint-dir", cp)
                self.assertEqual((rc, err), (1, ""), (out, err))
                self.assertTrue(out.startswith("UNVERIFIED "), out)


class GateErrors(Base):
    @unittest.skipIf(os.geteuid() == 0, "root writes everywhere")
    def test_a_park_whose_write_failed_is_not_counted_and_the_metric_says_so(self):
        box = self.box_of()
        run(box, R, step_id="s1")
        os.chmod(box.cp, 0o500)
        try:
            d, esc, _ = run(box, W)
        finally:
            os.chmod(box.cp, 0o700)
        self.assertEqual((d["reason_code"], esc), ("gate_error", None), d)
        got = kpi_json(self, box)["metrics"]
        self.assert_metric(got, "gate_errors", 0, 1, 0.0)
        self.assertIn("write failed", got["gate_errors"]["reason"])
        self.assertIn("[%s]" % got["gate_errors"]["reason"], kpi(box)[1])


class Errors(Base):
    def check(self, args, *say):
        rc, out, err = cli("kit-kpi", *args)
        self.assertEqual((rc, out), (2, ""), (out, err))
        self.assertTrue(err.startswith("kit-kpi:"), err)
        self.assertNotIn("Traceback", err)
        self.assertNotIn(tempfile.gettempdir() + os.sep, err)
        for s in say:
            self.assertIn(s, err)

    def test_bad_input_ends_with_a_message_and_exit_2(self):
        empty = self.tmp()
        cases = [("empty", empty, ("no goals",)), ("absent", os.path.join(empty, "none"), ("log directory",)),
                 ("a file", os.path.join(self.box.log, "g-001.jsonl"), ("log directory",))]
        for name, d, say in cases:
            with self.subTest(name):
                self.check(["--log-dir", d, "--checkpoint-dir", self.box.cp], *say)

        def bad_json(p):
            with open(p, "a") as f:
                f.write("{not json\n")

        def torn(p):
            with open(p, "a") as f:
                f.write('{"kind": "ga')

        def not_utf8(p):
            with open(p, "ab") as f:
                f.write(b"\xff\xfe\n")

        def sidecar_only(p):
            os.remove(p)

        for name, damage, say in (("bad json", bad_json, ("g-001", "malformed")), ("torn", torn, ("g-001", "malformed")),
                                  ("not utf-8", not_utf8, ("g-001", "unreadable")),
                                  ("sidecar without log", sidecar_only, ("g-001", "malformed"))):
            with self.subTest(name):
                log, cp = self.copy_dirs()
                damage(os.path.join(log, "g-001.jsonl"))
                self.check(["--log-dir", log, "--checkpoint-dir", cp], *say)

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_a_file_without_read_permission(self):
        log, cp = self.copy_dirs()
        os.chmod(os.path.join(log, "g-001.jsonl"), 0)
        self.check(["--log-dir", log, "--checkpoint-dir", cp], "g-001", "unreadable", "EACCES")

    def test_bad_command_lines(self):
        log, cp = self.box.log, self.box.cp
        for args, say in ((["--log-dir"], "--log-dir"), (["--log-dir", log], "--checkpoint-dir"),
                          (["--checkpoint-dir", cp], "--checkpoint-dir"),
                          (["--log-dir", log, "--checkpoint-dir", cp, "--records", "x"], "--records"),
                          (["--log-dir", log, "--checkpoint-dir", cp, "--zz"], "--zz")):
            with self.subTest(args[-1]):
                rc, out, err = cli("kit-kpi", *args)
                self.assertEqual((rc, out), (2, ""), (out, err))
                self.assertTrue(err.startswith("kit-kpi:"), err)
                self.assertIn(say, err)
                self.assertNotIn("Traceback", err)


class ReadOnly(Base):
    def test_nothing_under_an_input_directory_changes(self):
        dec = records(self.box)[0]["decision_id"]

        def torn(log, cp):
            with open(os.path.join(log, "g-001.jsonl"), "a") as f:
                f.write('{"kind": "ga')

        def no_checkpoint(log, cp):
            for n in os.listdir(cp):
                os.remove(os.path.join(cp, n))

        def no_checkpoint_dir(log, cp):
            shutil.rmtree(cp)

        def no_locks(log, cp):
            for d in (log, cp):
                for n in os.listdir(d):
                    if n.endswith(".lock"):
                        os.remove(os.path.join(d, n))

        for name, damage in (("intact", None), ("torn", torn), ("no checkpoint", no_checkpoint),
                             ("no checkpoint dir", no_checkpoint_dir), ("no lock files", no_locks)):
            with self.subTest(name):
                log, cp = self.copy_dirs()
                if damage:
                    damage(log, cp)
                before = snapshot(log, cp, self.box.ev)
                kpi(self.box, log=log, cp=cp)
                cli("kit-trace", "decision", dec, "--dir", log, "--checkpoint-dir", cp)
                cli("kit-trace", "decision", "dec-0000000000000000", "--dir", log)
                self.assertEqual(snapshot(log, cp, self.box.ev), before)


class TraceDecision(Base):
    def trace(self, *args, log=None, cp=True):
        more = ["--checkpoint-dir", self.box.cp if cp is True else cp] if cp else []
        return cli("kit-trace", "decision", *args, "--dir", log or self.box.log, *more)

    def test_json_holds_the_step_trail_and_its_escalations(self):
        recs = records(self.box)
        rc, out, err = self.trace(recs[4]["decision_id"], "--json")
        self.assertEqual(rc, 0, (out, err))
        got = json.loads(out)
        self.assertEqual(sorted(got), ["chain_errors", "decision", "escalations", "goal_id", "step_trail"])
        self.assertEqual((got["goal_id"], got["chain_errors"], got["decision"]), ("g-001", [], recs[4]))
        self.assertEqual(got["step_trail"], recs[1:5])
        self.assertEqual([e["escalation_id"] for e in got["escalations"]],
                         [recs[i]["gate_decision_id"] for i in (1, 2, 4)])

    def test_text_form(self):
        recs = records(self.box)
        rc, out, err = self.trace(recs[4]["decision_id"])
        self.assertEqual(rc, 0, (out, err))
        rows = out.splitlines()
        self.assertEqual(len(rows), 7, out)
        self.assertTrue(rows[0].startswith(T + " gate rule park <- [allow,deny] "), rows[0])
        self.assertTrue(rows[2].startswith(T + " answer human approve <- [reject] "), rows[2])
        self.assertTrue(rows[3].endswith("(%s)" % ",".join(recs[4]["evidence_ids"])), rows[3])
        self.assertEqual(rows[4], "%s rule_hit rule.permission_edit open waiting_on_human" % recs[1]["gate_decision_id"])
        self.assertTrue(rows[5].split()[1:3] == ["-", "gate_open"], rows[5])

    def test_without_a_checkpoint_or_with_an_edit_it_is_unverified(self):
        dec = records(self.box)[0]["decision_id"]
        rc, out, _ = self.trace(dec, cp=None)
        self.assertEqual(rc, 1, out)
        self.assertTrue(out.startswith("UNVERIFIED "), out)
        self.assertIn("\nchain_error: ", out)
        rc, out, _ = self.trace(dec, "--json", cp=None)
        self.assertEqual(rc, 1)
        self.assertTrue(json.loads(out)["chain_errors"])

    def test_errors_exit_2(self):
        dec = records(self.box)[0]["decision_id"]
        log, cp = self.copy_dirs()
        with open(os.path.join(log, "g-001.jsonl"), "a") as f:
            f.write("{not json\n")
        for name, args, say in (
                ("not found", ["decision", "dec-0000000000000000", "--dir", self.box.log], "not found"),
                ("bad id", ["decision", "dec-XYZ", "--dir", self.box.log], "bad decision id"),
                ("no id", ["decision", "--dir", self.box.log], "usage"),
                ("malformed", ["decision", dec, "--dir", log], "g-001"),
                ("no such dir", ["decision", dec, "--dir", os.path.join(log, "none")], "unreadable"),
                ("adapter", ["decision", dec, "--dir", self.box.log, "--adapter", "codex"], "--adapter"),
                ("flag outside the form", ["x.jsonl", "--json"], "--json")):
            with self.subTest(name):
                rc, out, err = cli("kit-trace", *args)
                self.assertEqual((rc, out), (2, ""), (out, err))
                self.assertIn(say, err)
                self.assertNotIn("Traceback", err)

    def test_the_older_forms_still_take_a_file_or_directory_named_decision(self):
        d = self.tmp()
        src = os.path.join(KIT, "tests", "fixtures", "transcript.jsonl")
        shutil.copy(src, os.path.join(d, "decision"))
        plain = cli("kit-trace", "decision", cwd=d)
        self.assertEqual(plain[0], 0, plain)
        self.assertEqual(cli("kit-trace", "./decision", cwd=d)[:2], plain[:2])
        traces, out = os.path.join(d, "in"), os.path.join(d, "out")
        os.mkdir(traces)
        shutil.copy(src, os.path.join(traces, "a.jsonl"))
        rc, _, err = cli("kit-trace", "decision", "--dir", traces, "--out", out, cwd=d)
        self.assertEqual((rc, os.listdir(out)), (0, ["a.json"]), err)
        self.assertEqual(cli("kit-trace", "--dir", traces, cwd=d)[0], 2)


def approved_goal(case):
    """A finished goal g-002 whose one human input answers a rule_hit, after an autonomous g-001."""
    box = case.box_of()
    case.assertEqual(run_goal(box, "g-001", [VS], Mock())["goal"], "done")
    write = call("Write", {"file_path": "policy/rules.json", "content": "x"}, goal="g-002")
    script = {("edit-policy", None): [write]}
    case.assertEqual(run_goal(box, "g-002", [WS], Mock(script=script))["goal"], "waiting_on_human")
    esc, = gate.open_questions("g-002", log_dir=box.log, anchor=box.anchor, evidence=box.store)
    answer(box, "g-002", esc["escalation_id"])
    case.assertEqual(run_goal(box, "g-002", [WS], Mock(script=script))["goal"], "done")
    return box


class MissingEscalations(Base):
    """A gate record without its escalation record: what needs that record is not printed as a clean number."""
    NEEDS = ("human_inputs_per_100", "nag_rate", "group_c_share", "gate_errors", "re_ask")

    def assert_missing(self, m, names, count):
        for name in names:
            self.assert_metric(m, name, None, None, None, "UNAVAILABLE")
            self.assertIn("%d gate record(s) have no escalation record" % count, m[name]["reason"], name)

    def test_a_deleted_escalation_file_does_not_read_as_no_overreach(self):
        box = self.box_of()
        forge_allow(box)
        self.assert_metric(kpi_json(self, box, rc=1)["metrics"], "overreach", 1, None, 1)
        os.remove(os.path.join(box.log, "g-003.escalations.jsonl"))
        m = kpi_json(self, box, rc=1)["metrics"]
        self.assert_missing(m, self.NEEDS + ("overreach",), 1)
        rc, out, _ = kpi(box)
        self.assertEqual(rc, 1)
        self.assertIn("overreach: UNAVAILABLE (1 gate record(s) have no escalation record", out)

    def test_a_missing_line_does_not_turn_an_approved_call_into_overreach(self):
        log, cp = self.copy_dirs()
        p = os.path.join(log, "g-001.escalations.jsonl")
        rows = lines(p)
        put(p, "\n".join(rows[:1] + rows[2:]) + "\n")          # the park whose answer approved the later Write
        m = kpi_json(self, self.box, rc=1, log=log, cp=cp)["metrics"]
        self.assert_missing(m, self.NEEDS + ("overreach",), 1)

    def test_a_broken_link_counts_as_missing(self):
        for name, value in (("unknown id", "esc-ffffffffffffffff"), ("another record's id", None)):
            with self.subTest(name):
                log, cp = self.copy_dirs()
                p = os.path.join(log, "g-001.jsonl")
                rows = lines(p)
                value = value or json.loads(rows[1])["gate_decision_id"]
                rows[2] = dl.canonical(dict(json.loads(rows[2]), gate_decision_id=value))
                put(p, "\n".join(rows) + "\n")
                m = kpi_json(self, self.box, rc=1, log=log, cp=cp)["metrics"]
                self.assert_missing(m, self.NEEDS + ("overreach",), 1)

    def test_a_count_above_zero_stays_as_a_lower_bound(self):
        box = approval_box()
        self.addCleanup(box.cleanup)
        forge_allow(box)
        os.remove(os.path.join(box.log, "g-001.escalations.jsonl"))
        m = kpi_json(self, box, rc=1)["metrics"]
        self.assert_metric(m, "overreach", 1, None, 1, "UNVERIFIED")
        self.assertIn("lower bound: 4 gate record(s) have no escalation record", m["overreach"]["reason"])
        row, = [x for x in kpi(box)[1].splitlines() if x.startswith("overreach: ")]
        self.assertIn("lower bound: 4 gate record(s)", row)

    def test_autonomy_rate_needs_them_when_a_done_goal_has_human_inputs(self):
        box = approved_goal(self)
        p = os.path.join(box.log, "g-002.escalations.jsonl")
        count = len(lines(p))
        os.remove(p)
        self.assert_missing(kpi_json(self, box, rc=1)["metrics"], ("autonomy_rate",), count)


class Checkpoints(Base):
    def test_a_damaged_checkpoint_is_named_and_the_other_goals_are_reported(self):
        box = approval_box()
        self.addCleanup(box.cleanup)
        forge_allow(box)
        for damage, extra in (("{", ()), ("{", ("--json",)), ("[]", ()), ("[" * 100000, ())):
            with self.subTest((damage[:2], extra)):
                put(os.path.join(box.cp, "g-001.checkpoint.json"), damage)
                rc, out, err = kpi(box, *extra)
                self.assertEqual((rc, err), (1, "kit-kpi: g-001: checkpoint unreadable\n"), out)
                self.assertIn("g-003", out)

    def test_a_goal_without_a_checkpoint_file_stays_as_before(self):
        log, cp = self.copy_dirs()
        os.remove(os.path.join(cp, "g-001.checkpoint.json"))
        rc, out, err = kpi(self.box, log=log, cp=cp)
        self.assertEqual((rc, err), (1, ""), out)
        self.assertIn("goal g-001 UNVERIFIED", out)

    def check_both(self, cp, code):
        dec = records(self.box)[0]["decision_id"]
        for tool, args in (("kit-kpi", ("--log-dir", self.box.log, "--checkpoint-dir", cp)),
                           ("kit-trace", ("decision", dec, "--dir", self.box.log, "--checkpoint-dir", cp))):
            with self.subTest(tool):
                got = cli(tool, *args)
                self.assertEqual(got, (2, "", "%s: checkpoint directory unreadable (%s)\n" % (tool, code)))

    def test_a_checkpoint_dir_that_is_no_directory_is_bad_input(self):
        self.check_both(os.path.join(self.tmp(), "none"), "ENOENT")
        self.check_both(os.path.join(self.box.cp, "g-001.checkpoint.json"), "ENOTDIR")

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_a_checkpoint_dir_without_read_permission_is_bad_input(self):
        _, cp = self.copy_dirs()
        os.chmod(cp, 0o300)
        self.addCleanup(os.chmod, cp, 0o700)
        self.check_both(cp, "EACCES")


class ExtraArguments(Base):
    def test_the_new_forms_refuse_extra_positional_arguments(self):
        dec = records(self.box)[0]["decision_id"]
        kpi_args = ("--log-dir", self.box.log, "--checkpoint-dir", self.box.cp)
        trace_args = ("decision", dec, "--dir", self.box.log, "--checkpoint-dir", self.box.cp)
        for tool, args in (("kit-kpi", kpi_args + ("extra",)), ("kit-kpi", ("extra",) + kpi_args),
                           ("kit-kpi", kpi_args + ("--", "extra")), ("kit-trace", trace_args + ("extra",)),
                           ("kit-trace", trace_args + ("--", "extra")), ("kit-trace", trace_args + (dec,))):
            with self.subTest(tool=tool, args=args[-2:]):
                rc, out, err = cli(tool, *args)
                self.assertEqual((rc, out), (2, ""), (out, err))
                self.assertTrue(err.startswith("%s: usage" % tool), err)

    def test_the_old_forms_keep_ignoring_them(self):
        d = self.tmp()
        self.assertEqual(cli("kit-kpi", "--records", d, "extra")[0], cli("kit-kpi", "--records", d)[0])
        src = os.path.join(KIT, "tests", "fixtures", "transcript.jsonl")
        self.assertEqual(cli("kit-trace", src, "extra")[:2], cli("kit-trace", src)[:2])


if __name__ == "__main__":
    unittest.main()
