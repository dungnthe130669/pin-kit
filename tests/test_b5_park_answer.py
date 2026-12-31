"""B5 (AUT-03, AUT-09): park + answer lifecycle. With `state=gate.PERSISTED` the gate keeps no state of its own: it is the replay of the
verified decision log (gate, answer and receipt records), read and appended under the per-goal lock. Mock/synthetic only; the only child
processes are the ones these tests start."""
import json, os, shutil, subprocess, sys, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401
from test_b0b_review import Box, call, REG, ALL  # noqa: E402
from core import autonomy_gate as gate, decision_log as dl  # noqa: E402

T = "2026-01-01T00:00:00Z"
CHILD = os.path.join(KIT, "tests", "_b5_child.py")
W = call("Write", {"file_path": "policy/rules.json", "content": "x"})          # stop-list: rule.permission_edit
W2 = call("Write", {"file_path": "policy/other.json", "content": "x"})
R = call("Read", {"file_path": "notes.md"})
VAGUE = ["keep going", "yes", "ok", "Approve", "APPROVE", "approve ", " approve", "approved", "", None, True, 1, ["approve"]]


class Base(unittest.TestCase):
    def setUp(self):
        self.box = self.new_box()

    def new_box(self):
        b = Box()
        self.addCleanup(b.cleanup)
        b.put("notes.md", "hello")
        return b

    def g(self, c, step="s1", box=None, **kw):
        box = box or self.box
        a = dict(step_id=step, grants=ALL, registry=REG, state=gate.PERSISTED, log_dir=box.log, anchor=box.anchor, ctx=box.ctx(), now=T,
                 evidence=box.store)
        a.update(kw)
        return gate.gate(c, **a)

    def common(self, box=None):
        box = box or self.box
        return dict(log_dir=box.log, anchor=box.anchor, evidence=box.store)

    def ans(self, esc_id, text, box=None):
        box = box or self.box
        return gate.answer("g-001", esc_id, text, agent=box.ctx()["agent"], now=T, **self.common(box))

    def receipt(self, execution_id, text):
        return gate.record_receipt_persisted("g-001", execution_id, text, agent=self.box.ctx()["agent"], now=T, **self.common())

    def open_ids(self, box=None):
        box = box or self.box
        return [e["escalation_id"] for e in gate.open_questions("g-001", **self.common(box))]

    def lines(self, box=None):
        box = box or self.box
        with open(os.path.join(box.log, "g-001.jsonl")) as f:
            return f.read().splitlines()

    def escs(self):
        return dl.read_escalations(self.box.log, "g-001")

    def park(self, c=W, box=None):
        """Park `c` and return the escalation id."""
        d, e, _ = self.g(c, box=box)
        self.assertEqual(d["reason_code"], "rule.permission_edit", d)
        return e["escalation_id"]

    def approve(self, c=W, box=None):
        esc = self.park(c, box=box)
        self.ans(esc, "approve", box=box)
        return esc

    def child_arg(self, c=W, go=None):
        return json.dumps({"call": c, "log": self.box.log, "cp": self.box.cp, "ev": self.box.ev, "ctx": self.box.ctx(), "step": "s1", "go": go})

    def child(self, c=W):
        p = subprocess.run([sys.executable, CHILD, self.child_arg(c)], timeout=120, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)


class Park(Base):
    def test_rule_hit_parks_waiting_on_human(self):
        d, e, rec = self.g(W)
        self.assertEqual((d["outcome"], d["condition"], d["wait_kind"]), ("park", "rule_hit", "human_gate"), d)
        self.assertEqual((e["item_state"], e["status"], e["capabilities"]), ("waiting_on_human", "open", d["capabilities"]))
        self.assertEqual(self.open_ids(), [e["escalation_id"]])
        self.assertEqual(self.box.verify(), [])

    def test_park_survives_a_process_restart(self):
        self.assertEqual(self.child()["reason_code"], "rule.permission_edit")
        self.assertEqual(self.child()["reason_code"], "gate_open")
        asked = [e for e in self.escs() if e["escalate"]]
        self.assertEqual(len(asked), 1)
        self.ans(asked[0]["escalation_id"], "approve")
        got = self.child()
        self.assertEqual((got["reason_code"], got["outcome"]), ("human_approved", "allow"))
        self.assertIsNotNone(got["execution_id"])

    def test_independent_step_runs_while_another_is_parked(self):
        self.park()
        d, _, _ = self.g(R, step="s2")
        self.assertEqual((d["outcome"], d["reason_code"], d["wait_kind"]), ("allow", "within_policy", None), d)
        d, e, _ = self.g(W)
        self.assertEqual((d["reason_code"], d["wait_kind"]), ("gate_open", "human_gate"), d)
        self.assertEqual((e["item_state"], e["question"]), ("waiting_on_human", None), e)
        self.assertEqual(self.escs()[-1]["item_state"], "waiting_on_human")      # what a reader sees after a restart
        self.assertEqual(self.box.verify(), [])

    def test_second_hit_asks_nothing_new(self):
        codes = [self.g(W)[0]["reason_code"] for _ in range(3)]
        self.assertEqual(codes, ["rule.permission_edit", "gate_open", "gate_open"])
        self.assertEqual(len([e for e in self.escs() if e["question"] is not None]), 1)


class Answer(Base):
    def test_vague_instruction_clears_nothing(self):
        esc = self.park()
        n = len(self.lines())
        for text in VAGUE:
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.ans(esc, text)
        self.assertEqual(len(self.lines()), n)
        self.assertEqual(self.g(W)[0]["reason_code"], "gate_open")

    def test_exact_approve_is_used_once(self):
        esc = self.park()
        rec = self.ans(esc, "approve")
        self.assertEqual((rec["kind"], rec["decided_by"], rec["gate_decision_id"], rec["chosen"]), ("answer", "human", esc, "approve"))
        self.assertEqual(self.open_ids(), [])
        d, e, _ = self.g(W)
        self.assertEqual((d["reason_code"], d["outcome"]), ("human_approved", "allow"), d)
        self.assertEqual(d["execution_id"], e["escalation_id"])
        d2, e2, _ = self.g(W)
        self.assertEqual(d2["reason_code"], "rule.permission_edit", d2)
        self.assertNotEqual(e2["escalation_id"], esc)
        self.assertEqual(self.box.verify(), [])

    def test_reject_stands(self):
        self.ans(self.park(), "reject")
        self.assertEqual([self.g(W)[0]["reason_code"] for _ in range(2)], ["human_rejected"] * 2)

    def test_only_the_open_question_can_be_answered(self):
        with self.assertRaises(ValueError):
            self.ans("esc-0000000000000000", "approve")
        old = self.approve()
        with self.assertRaises(ValueError):                    # already answered
            self.ans(old, "reject")
        self.assertEqual(self.g(W)[0]["reason_code"], "human_approved")
        with self.assertRaises(ValueError):                    # consumed
            self.ans(old, "approve")
        new = self.park()
        with self.assertRaises(ValueError):                    # superseded by the new question
            self.ans(old, "approve")
        self.ans(new, "approve")
        self.assertEqual(self.g(W)[0]["reason_code"], "human_approved")

    def test_answer_is_bound_to_the_fingerprint(self):
        a, _ = self.park(W), self.park(W2)
        self.ans(a, "approve")
        self.assertEqual(self.g(W2)[0]["reason_code"], "gate_open")
        self.assertEqual(self.g(W)[0]["reason_code"], "human_approved")


class Concurrent(Base):
    def test_n_concurrent_calls_yield_one_approval(self):
        """AUT-03."""
        self.approve()
        go = os.path.join(self.box.root, "go")
        procs = [subprocess.Popen([sys.executable, CHILD, self.child_arg(W, go)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for _ in range(8)]
        try:
            with open(go, "w"):
                pass
            out = [p.communicate(timeout=120) for p in procs]
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()                                    # only a child this test started
                    p.communicate()
        self.assertEqual([p.returncode for p in procs], [0] * 8, [e for _, e in out])
        got = sorted(json.loads(o)["reason_code"] for o, _ in out)
        self.assertEqual(got, ["gate_open"] * 6 + ["human_approved", "rule.permission_edit"])
        self.assertEqual(self.box.verify(), [])


def _edit(path, fn):
    with open(path) as f:
        text = f.read()
    with open(path, "w") as f:
        f.write(fn(text))


def _cp_edit(box, fn):
    _edit(os.path.join(box.cp, "g-001.checkpoint.json"), lambda t: json.dumps(fn(json.loads(t))))


def _forge_answer(box, lines):
    """A schema-valid `approve` for the second, still open question, chained correctly but never committed to the checkpoint."""
    esc = [e for e in dl.read_escalations(box.log, "g-001") if e["escalate"]][-1]["escalation_id"]
    rec = json.loads(lines[-1])
    rec.update(kind="answer", decided_by="human", gate_decision_id=esc, gate_record_sha256=None, chosen="approve",
               decision_id="dec-forged", prev_sha256=dl.sha256(lines[-1]),
               options=[{"option_id": o, "summary": o, "reversible": o == "reject", "est_cost": None, "evidence_ids": []}
                        for o in ("approve", "reject")])
    with open(os.path.join(box.log, "g-001.jsonl"), "a") as f:
        f.write(dl.canonical(rec) + "\n")


class FailClosed(Base):
    def assert_closed(self, box, c=W):
        d, e, rec = self.g(c, box=box)
        self.assertEqual((d["reason_code"], d["outcome"], e, rec), ("gate_error", "park", None, None), d)

    def test_corrupt_or_tampered_state_never_approves(self):
        log = lambda b: os.path.join(b.log, "g-001.jsonl")
        cp = lambda b: os.path.join(b.cp, "g-001.checkpoint.json")
        cases = {
            "junk line": lambda b, ls: _edit(log(b), lambda t: t + "{}\n"),
            "edited last line": lambda b, ls: _edit(log(b), lambda t: t.replace("human answer to", "Human answer to")),
            "checkpoint deleted": lambda b, ls: os.remove(cp(b)),
            "last line dropped": lambda b, ls: _edit(log(b), lambda t: "".join(x + "\n" for x in ls[:-1])),
            "checkpoint count": lambda b, ls: _cp_edit(b, lambda c: dict(c, sequence_count=c["sequence_count"] + 1)),
            "checkpoint garbage": lambda b, ls: _edit(cp(b), lambda t: "not json"),
            "forged answer": lambda b, ls: _forge_answer(b, ls),
        }
        for name, tamper in cases.items():
            with self.subTest(case=name):
                box = self.new_box()
                first, other = self.park(W, box=box), self.park(W2, box=box)
                self.ans(first, "approve", box=box)
                before = self.lines(box)
                tamper(box, before)
                self.assert_closed(box, W)
                self.assert_closed(box, W2)
                for read in (gate.open_questions, gate.load_state):
                    with self.assertRaises(ValueError):
                        read("g-001", **self.common(box))
                with self.assertRaises(ValueError):
                    self.ans(other, "approve", box=box)

    @unittest.skipIf(os.geteuid() == 0, "root ignores file modes")
    def test_unwritable_or_unreadable_state_never_approves(self):
        self.approve()
        log = os.path.join(self.box.log, "g-001.jsonl")
        for path, mode, back in ((log, 0o000, 0o600), (log, 0o400, 0o600), (self.box.cp, 0o500, 0o700)):
            with self.subTest(path=os.path.basename(path), mode=oct(mode)):
                os.chmod(path, mode)
                try:
                    self.assert_closed(self.box)
                finally:
                    os.chmod(path, back)
        self.assertEqual(self.g(W)[0]["reason_code"], "human_approved")     # the failures consumed nothing

    def test_agent_writable_or_linked_state_is_refused(self):
        for attr in ("log", "cp"):
            with self.subTest(dir=attr):
                box = self.new_box()
                esc = self.park(box=box)
                os.chmod(getattr(box, attr), 0o777)
                self.assert_closed(box)
                with self.assertRaises(ValueError):
                    self.ans(esc, "approve", box=box)
        with self.subTest(dir="symlinked log"):
            box = self.new_box()
            self.approve(box=box)
            real = box.log + "-real"
            os.rename(box.log, real)
            os.symlink(real, box.log)
            self.assert_closed(box)

    def test_gate_tools_cannot_reach_the_answer_path(self):
        os.makedirs(self.box.log)
        os.makedirs(self.box.cp)
        for p in (os.path.join(self.box.log, "g-001.jsonl"), os.path.join(self.box.cp, "g-001.checkpoint.json")):
            d = self.box.decide(call("Write", {"file_path": p, "content": "x"}), ALL)
            self.assertIn("permission_edit", d["capabilities"], d)
            self.assertNotEqual(d["outcome"], "allow", d)
        d = self.box.decide(call("Bash", {"command": "python3 -c 'import core.autonomy_gate'"}), ALL)
        self.assertEqual((d["reason_code"], d["outcome"] != "allow"), ("unbindable_action", True), d)


class Receipt(Base):
    def test_receipt_persists_and_closes_the_retry(self):
        self.approve()
        x = self.g(W)[0]["execution_id"]
        retry = dict(W, idempotency_key=x)
        d = self.g(retry)[0]
        self.assertEqual((d["reason_code"], d["execution_id"]), ("human_approved", x), d)
        for eid, text in (("esc-0000000000000000", "done"), (x, ""), (x, "r" * 401), (x, None)):
            with self.subTest(text=str(text)[:8]), self.assertRaises(ValueError):
                self.receipt(eid, text)
        rec = self.receipt(x, "done-1")
        self.assertEqual((rec["kind"], rec["gate_decision_id"]), ("receipt", x))
        with self.assertRaises(ValueError):
            self.receipt(x, "done-2")
        self.assertEqual(self.g(retry)[0]["reason_code"], "rule.permission_edit")
        self.assertEqual(self.box.verify(), [])


class Interrupted(Base):
    def test_a_write_interrupted_before_the_checkpoint_commit_is_recovered(self):
        """The log line is on disk, the checkpoint still says `pending` (a crash there): the question is readable and answerable."""
        def crash(*a):
            raise OSError("simulated crash before commit")
        self.box.anchor.commit = crash
        d, _, _ = self.g(W)
        self.assertEqual(d["reason_code"], "gate_error", d)
        del self.box.anchor.commit
        ids = self.open_ids()
        self.assertEqual(len(ids), 1)
        self.ans(ids[0], "approve")
        self.assertEqual(self.g(W)[0]["reason_code"], "human_approved")
        self.assertEqual(self.box.verify(), [])


class NoFinalNewline(Base):
    """A record is a whole line. A non-empty log or escalations file whose last byte is not a newline fails verification: nothing is
    approved and nothing is appended (the next line would be glued onto the last one). A torn tail of a PENDING append is removed by
    recovery first (AUT-88, tests/test_torn_recovery.py)."""
    FILES = ("g-001.jsonl", "g-001.escalations.jsonl")

    def files(self, box):
        out = []
        for n in self.FILES:
            with open(os.path.join(box.log, n), "rb") as f:
                out.append(f.read())
        return out

    def cut(self, box, name, n=1):
        with open(os.path.join(box.log, name), "r+b") as f:
            f.truncate(os.fstat(f.fileno()).st_size - n)

    def assert_refused(self, box):
        before = self.files(box)
        self.assertNotEqual(box.verify(), [])
        d, e, rec = self.g(W, box=box)
        self.assertEqual((d["reason_code"], d["outcome"], e, rec), ("gate_error", "park", None, None), d)
        self.assertEqual(self.files(box), before)

    def test_missing_final_newline_gives_no_approval_and_no_append(self):
        for name in self.FILES:
            with self.subTest(name=name):
                box = self.new_box()
                self.approve(box=box)
                self.cut(box, name)
                self.assert_refused(box)

    def test_an_answer_is_not_appended_either(self):
        for name in self.FILES:
            with self.subTest(name=name):
                box = self.new_box()
                esc = self.park(box=box)
                self.cut(box, name)
                before = self.files(box)
                with self.assertRaises(ValueError):
                    self.ans(esc, "approve", box=box)
                self.assertEqual(self.files(box), before)

    def test_a_torn_pending_append_is_recovered(self):
        """Interrupted append whose last written line lost its end: it fails verification until the next call recovers it."""
        real = dl._append_line
        for name, cut in ((self.FILES[0], 1), (self.FILES[1], 1), (self.FILES[1], 20)):
            with self.subTest(name=name, cut=cut):
                box = self.new_box()
                self.park(W2, box=box)                                        # both files exist
                def crash(p, line, name=name, cut=cut, box=box):
                    real(p, line)
                    if p.endswith(os.sep + name):
                        self.cut(box, name, cut)
                        raise OSError("simulated crash")
                dl._append_line = crash
                try:
                    self.assertEqual(self.g(W, box=box)[0]["reason_code"], "gate_error")
                finally:
                    dl._append_line = real
                self.assertNotEqual(box.verify(), [])
                self.assertNotEqual(self.g(W, box=box)[0]["reason_code"], "gate_error")
                self.assertEqual(box.verify(), [])
                self.assertIsNone(box.anchor.read("g-001")["pending"])


class ReusableRead(Base):
    """B0G #1 a) on persisted state: one `approve` of a content-bound `credentials` read covers re-reads of identical bytes within the
    goal, across processes. The person answering is told so, in the question and in the answer record."""
    C = call("Read", {"file_path": "config.json"})
    SAYS = "re-reads of identical bytes"

    def setUp(self):
        super().setUp()
        self.box.put("config.json", '{"setting": "demo"}')

    def test_the_question_and_the_answer_record_say_that_re_reads_are_approved(self):
        d, e, _ = self.g(self.C)
        self.assertEqual(d["reason_code"], "rule.credentials", d)
        self.assertIn(self.SAYS, e["question"])
        rec = self.ans(e["escalation_id"], "approve")
        summary = next(o["summary"] for o in rec["options"] if o["option_id"] == "approve")
        self.assertIn(self.SAYS, summary)
        _, w, _ = self.g(W)                                                        # a single-use action is not described that way
        self.assertNotIn(self.SAYS, w["question"])

    def test_one_approval_is_honoured_by_later_processes_until_the_bytes_change(self):
        _, e, _ = self.g(self.C)
        self.ans(e["escalation_id"], "approve")
        got = [self.child(self.C) for _ in range(3)]
        self.assertEqual([x["reason_code"] for x in got], ["human_approved"] * 3, got)
        self.assertEqual(len({x["execution_id"] for x in got}), 3, got)
        self.assertEqual(self.box.verify(), [])
        self.box.put("config.json", '{"setting": "other"}')
        self.assertEqual(self.child(self.C)["reason_code"], "rule.credentials")


class DictState(Base):
    def test_mapping_state_is_unchanged(self):
        state = {}
        d, e, _ = self.g(W, state=state)
        self.assertEqual(d["reason_code"], "rule.permission_edit")
        self.assertEqual(list(state.values()), [{"status": "open", "escalation_id": e["escalation_id"], "capabilities": d["capabilities"]}])


if __name__ == "__main__":
    unittest.main()
