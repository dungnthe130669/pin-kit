"""AUT-88: a torn (half-written) last line of an interrupted append is recovered by the next reader or writer; every other damage is
refused with no file changed. Torn states are made by cutting REAL appends inside the real writers. Mock/synthetic only."""
import hashlib, json, os, sys, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401
from test_b5_park_answer import Base, W, W2  # noqa: E402
from test_b8_kpi_trace import cli, snapshot  # noqa: E402
from core import autonomy_gate as gate, decision_log as dl  # noqa: E402

LOG, ESC = "g-001.jsonl", "g-001.escalations.jsonl"
# bytes to lose from a line that is n characters + its newline: only the newline, two, half, all but one byte
CUTS = (lambda n: 1, lambda n: 2, lambda n: (n + 1) // 2, lambda n: n)
HALF = CUTS[2]


class Torn(Base):
    def torn(self, writer, target, cut=HALF):
        """Run writer() with the append to `target` cut short and followed by a crash. -> (the full line, the torn bytes left)."""
        real, got = dl._append_line, {}

        def crash(p, line):
            real(p, line)
            if os.path.basename(p) == target and not got:
                k = cut(len(line))
                with open(p, "r+b") as f:
                    f.truncate(os.fstat(f.fileno()).st_size - k)
                got["line"], got["torn"] = line, (line + "\n").encode()[:len(line) + 1 - k]
                raise OSError("simulated crash")
        with mock.patch.object(dl, "_append_line", crash):
            try:
                writer()
            except OSError:
                pass                      # answer() raises; gate() swallows it and returns gate_error
        return got["line"], got["torn"]

    def torn_answer(self, box, cut=HALF):
        esc = self.park(W, box=box)
        self.torn(lambda: self.ans(esc, "approve", box=box), LOG, cut)
        return esc

    def torn_escalation(self, box, cut=lambda n: 5):
        self.park(W2, box=box)
        return self.torn(lambda: self.g(W, box=box), ESC, cut)

    def raw(self, box, name):
        with open(os.path.join(box.log, name), "rb") as f:
            return f.read()

    def write(self, box, name, data):
        with open(os.path.join(box.log, name), "wb") as f:
            f.write(data)

    def edit_line(self, box, name, i):
        """Change one character inside the reason / item id of complete line i (same length, newline kept)."""
        rows = self.raw(box, name).split(b"\n")
        key = b'"reason":"' if name == LOG else b'"item_id":"'
        at = rows[i].index(key) + len(key)
        rows[i] = rows[i][:at] + (b"X" if rows[i][at:at + 1] != b"X" else b"Y") + rows[i][at + 1:]
        self.write(box, name, b"\n".join(rows))

    def kept(self, box):
        return sorted(n for n in os.listdir(box.log) if ".torn-" in n)

    def assert_kept(self, box, name, torn):
        k = name + ".torn-" + hashlib.sha256(torn).hexdigest()
        self.assertIn(k, self.kept(box))
        self.assertEqual(self.raw(box, k), torn)

    def state(self, box):
        return gate.load_state("g-001", **self.common(box))

    def pending(self, box):
        return box.anchor.read("g-001")["pending"]


class TornLogRolledBack(Torn):
    def test_torn_answer_is_rolled_back_and_adds_no_approval(self):
        for i, cut in enumerate(CUTS):
            with self.subTest(cut=i):
                box = self.new_box()
                esc = self.park(W, box=box)
                before, log_before = self.state(box), self.raw(box, LOG)
                _, t = self.torn(lambda: self.ans(esc, "approve", box=box), LOG, cut)
                self.assertIsNotNone(self.pending(box))
                self.assertNotEqual(box.verify(), [])
                self.assertEqual(self.open_ids(box), [esc])
                self.assertEqual(self.state(box), before)
                self.assertEqual(self.raw(box, LOG), log_before)
                self.assertEqual(box.verify(), [])
                self.assertEqual((self.pending(box), box.anchor.read("g-001")["sequence_count"]), (None, 1))
                self.assertEqual(len(self.kept(box)), 1)
                self.assert_kept(box, LOG, t)
                self.assertEqual(self.g(W, box=box)[0]["reason_code"], "gate_open")   # still asked: no approval appeared
                self.ans(esc, "approve", box=box)
                self.assertEqual(self.g(W, box=box)[0]["reason_code"], "human_approved")

    def test_torn_gate_record_is_rolled_back(self):
        for i, cut in enumerate(CUTS):
            with self.subTest(cut=i):
                box = self.new_box()
                self.park(W2, box=box)
                self.torn(lambda: self.g(W, box=box), LOG, cut)
                self.assertEqual(self.g(W, box=box)[0]["reason_code"], "rule.permission_edit")
                self.assertEqual(box.verify(), [])
                self.assertEqual(len(dl.read_escalations(box.log, "g-001")), 2)
                self.assertEqual(len(self.kept(box)), 1)

    def test_torn_first_record_of_a_goal_is_rolled_back(self):
        _, t = self.torn(lambda: self.g(W), LOG)
        self.assertEqual(self.g(W)[0]["reason_code"], "rule.permission_edit")
        self.assertEqual(self.box.verify(), [])
        self.assert_kept(self.box, LOG, t)

    def test_torn_consume_spends_nothing(self):
        self.approve(W)
        before = self.state(self.box)
        self.torn(lambda: self.g(W), LOG)
        self.assertEqual(self.state(self.box), before)
        self.assertEqual([self.g(W)[0]["reason_code"] for _ in range(2)], ["human_approved", "rule.permission_edit"])


class TornEscalationRolledForward(Torn):
    def test_torn_escalation_line_is_completed_from_the_checkpoint(self):
        for i, cut in enumerate(CUTS):
            with self.subTest(cut=i):
                box = self.new_box()
                self.park(W2, box=box)
                esc_before, log_before = self.raw(box, ESC), self.raw(box, LOG)
                line, t = self.torn(lambda: self.g(W, box=box), ESC, cut)
                self.assertEqual(len(self.open_ids(box)), 2)
                self.assertEqual(box.verify(), [])
                self.assertEqual((self.pending(box), box.anchor.read("g-001")["sequence_count"]), (None, 2))
                self.assertEqual(self.raw(box, ESC), esc_before + line.encode() + b"\n")
                self.assertTrue(self.raw(box, LOG).startswith(log_before))
                self.assertEqual(len(self.lines(box)), 2)
                self.assert_kept(box, ESC, t)
                self.assertEqual(self.g(W, box=box)[0]["reason_code"], "gate_open")


class Refused(Torn):
    def assert_refused(self, box):
        snap = snapshot(box.log, box.cp)
        d, e, rec = self.g(W, box=box)
        self.assertEqual((d["reason_code"], e, rec), ("gate_error", None, None), d)
        with self.assertRaises((ValueError, OSError)):
            self.state(box)
        self.assertEqual(snapshot(box.log, box.cp), snap)
        self.assertEqual(self.kept(box), [])

    def test_torn_line_without_a_pending_append(self):
        box = self.new_box()
        self.approve(box=box)
        self.write(box, LOG, self.raw(box, LOG) + b'{"kind": "ga')
        self.assert_refused(box)
        box = self.new_box()
        self.torn_answer(box)
        box.anchor.abort("g-001")
        self.assert_refused(box)

    def test_torn_bytes_that_are_not_a_prefix_of_the_pending_line(self):
        for name, make in ((LOG, self.torn_answer), (ESC, self.torn_escalation)):
            with self.subTest(name=name):
                box = self.new_box()
                make(box)
                head, nl, tail = self.raw(box, name).rpartition(b"\n")
                self.write(box, name, head + nl + b"[" + tail[1:])
                self.assert_refused(box)

    def test_a_complete_line_that_differs_from_the_pending_one(self):
        box = self.new_box()
        self.torn_escalation(box)
        self.edit_line(box, LOG, 1)
        self.assert_refused(box)
        box = self.new_box()
        self.torn(lambda: self.g(W, box=box), LOG, lambda n: 0)
        self.edit_line(box, LOG, 0)
        self.assert_refused(box)

    def test_damaged_or_missing_checkpoint(self):
        def pending_without_a_line(cp):
            del cp["pending"]["decision_line"]

        def other_head(cp):
            cp["head_hash"] = "0" * 64

        for name, damage in (("not json", None), ("missing", None), ("pending", pending_without_a_line), ("head", other_head)):
            with self.subTest(damage=name):
                box = self.new_box()
                self.torn_answer(box)
                p = os.path.join(box.cp, "g-001.checkpoint.json")
                if name == "missing":
                    os.unlink(p)
                elif damage is None:
                    with open(p, "w") as f:
                        f.write("{")
                else:
                    with open(p) as f:
                        cp = json.load(f)
                    damage(cp)
                    with open(p, "w") as f:
                        json.dump(cp, f)
                self.assert_refused(box)

    def test_chain_that_does_not_verify_before_the_torn_line(self):
        box = self.new_box()
        self.park(W2, box=box)
        self.torn_answer(box)
        self.edit_line(box, LOG, 0)
        self.assert_refused(box)
        box = self.new_box()
        self.torn_escalation(box)
        self.edit_line(box, ESC, 0)
        self.assert_refused(box)

    def test_committed_escalation_lines_missing_or_added_before_a_torn_log_line(self):
        for name, change in (("missing", lambda raw: b""), ("added", lambda raw: raw + raw)):
            with self.subTest(escalations=name):
                box = self.new_box()
                self.torn_answer(box)
                self.write(box, ESC, change(self.raw(box, ESC)))
                self.assert_refused(box)

    def test_both_files_torn(self):
        box = self.new_box()
        self.torn_escalation(box)
        self.write(box, LOG, self.raw(box, LOG) + b'{"x')
        self.assert_refused(box)


class CrashDuringRecovery(Torn):
    def test_a_second_run_recovers_after_a_crash_at_every_step(self):
        real = dl._append_line

        def partial(p, line):
            with open(p, "a") as f:
                f.write(line[:7])
            raise OSError("simulated crash")

        cases = (("before keeping", self.torn_answer, lambda box: mock.patch.object(dl.safety, "write_atomic", side_effect=OSError), 1),
                 ("kept, not cut", self.torn_answer, lambda box: mock.patch("os.truncate", side_effect=OSError), 1),
                 ("cut, not rolled back", self.torn_answer, lambda box: mock.patch.object(box.anchor, "abort", side_effect=OSError), 1),
                 ("appended, not committed", self.torn_escalation,
                  lambda box: mock.patch.object(box.anchor, "commit", side_effect=OSError), 1),
                 ("torn again while rolling forward", self.torn_escalation,
                  lambda box: mock.patch.object(dl, "_append_line", partial), 2))
        self.assertIs(dl._append_line, real)
        for name, make, crash, kept in cases:
            with self.subTest(at=name):
                box = self.new_box()
                make(box)
                head, nl, tail = self.raw(box, LOG).rpartition(b"\n")
                with crash(box), self.assertRaises(OSError):
                    self.open_ids(box)
                self.open_ids(box)
                self.assertEqual(box.verify(), [])
                self.assertIsNone(self.pending(box))
                self.assertEqual(self.raw(box, LOG), head + nl)
                self.assertEqual(len(self.kept(box)), kept)


class ReadOnlyCommands(Torn):
    def test_kpi_and_trace_repair_nothing(self):
        for name, make in ((LOG, self.torn_answer), (ESC, self.torn_escalation)):
            with self.subTest(torn=name):
                box = self.new_box()
                make(box)
                snap = snapshot(box.log, box.cp, box.ev)
                cli("kit-kpi", "--log-dir", box.log, "--checkpoint-dir", box.cp)
                first = json.loads(self.raw(box, LOG).split(b"\n")[0])["decision_id"]
                cli("kit-trace", "decision", first, "--dir", box.log, "--checkpoint-dir", box.cp)
                self.assertEqual(snapshot(box.log, box.cp, box.ev), snap)
                self.assertIsNotNone(self.pending(box))
                self.assertEqual(self.kept(box), [])


if __name__ == "__main__":
    unittest.main()
