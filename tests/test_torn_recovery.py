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


def nothing(n):
    return n + 1          # as a cut: not one byte of the line reached the disk


class Preflight(Torn):
    """Recovery changes a file or the checkpoint only when the pending entry is well formed and the state it would leave verifies."""

    def torn_nothing(self, box):
        return self.torn_answer(box, nothing)

    def uncommitted(self, box):
        """Every line of a gate append is durable; the crash is just before the commit."""
        self.park(W2, box=box)
        with mock.patch.object(box.anchor, "commit", side_effect=OSError):
            self.g(W, box=box)

    def no_sidecar(self, box):
        """The decision line of a gate append is durable; nothing of its escalation line is."""
        self.park(W2, box=box)
        self.torn(lambda: self.g(W, box=box), ESC, nothing)

    PATHS = ("torn_answer", "torn_escalation", "torn_nothing", "uncommitted", "no_sidecar")

    def made(self, name):
        box = self.new_box()
        getattr(self, name)(box)
        self.assertIsNotNone(self.pending(box))
        return box

    def set_pending(self, box, change):
        p = os.path.join(box.cp, "g-001.checkpoint.json")
        with open(p) as f:
            cp = json.load(f)
        cp["pending"] = change(cp["pending"])
        with open(p, "w") as f:
            json.dump(cp, f)

    def assert_unchanged(self, box):
        """Through the reader only: a gate() call could put a removed evidence blob back."""
        snap = snapshot(box.log, box.cp, box.ev)
        with self.assertRaises((ValueError, OSError)):
            self.state(box)
        self.assertEqual(snapshot(box.log, box.cp, box.ev), snap)

    def test_every_path_recovers_when_nothing_is_damaged(self):
        for path in self.PATHS:
            with self.subTest(path=path):
                box = self.made(path)
                self.state(box)
                self.assertEqual(box.verify(), [])
                self.assertIsNone(self.pending(box))

    def test_a_damaged_pending_entry_is_refused(self):
        def without(k):
            return lambda p: {a: b for a, b in p.items() if a != k}

        def with_(k, v):
            return lambda p: dict(p, **{k: v})

        keys = ("sequence_count", "head_hash", "decision_line", "escalation_line")
        damages = [("missing " + k, without(k)) for k in keys] + [("extra key", with_("note", None))]
        damages += [("%s=%r" % (k, v), with_(k, v)) for k, v in (
            ("sequence_count", "2"), ("sequence_count", True), ("sequence_count", 2.0), ("sequence_count", 9),
            ("head_hash", None), ("head_hash", "0" * 64), ("decision_line", None), ("decision_line", ["x"]),
            ("escalation_line", 5), ("escalation_line", ["x"]), ("escalation_line", ""), ("escalation_line", "{}"))]
        damages += [("pending=%r" % (v,), lambda p, v=v: v) for v in ({}, [], False, 0, "", "x", [1])]
        for path in self.PATHS:
            for name, damage in damages:
                with self.subTest(path=path, damage=name):
                    box = self.made(path)
                    self.set_pending(box, damage)
                    self.assert_refused(box)

    def assert_refused(self, box):
        snap = snapshot(box.log, box.cp)
        self.assert_unchanged(box)
        self.assertEqual(self.g(W, box=box)[0]["reason_code"], "gate_error")
        self.assertEqual(snapshot(box.log, box.cp), snap)
        self.assertEqual(self.kept(box), [])

    def test_a_gate_record_pending_with_a_null_escalation_line(self):
        for path in ("torn_escalation", "uncommitted", "no_sidecar"):
            with self.subTest(path=path):
                box = self.made(path)
                self.set_pending(box, lambda p: dict(p, escalation_line=None))
                self.assert_refused(box)

    def test_evidence_cited_by_the_committed_history_is_gone(self):
        for path in self.PATHS:
            with self.subTest(path=path):
                box = self.made(path)
                first = json.loads(self.raw(box, LOG).split(b"\n")[0])
                os.unlink(os.path.join(box.ev, "objects", first["evidence_binding"]["content_sha256"][0]))
                self.assert_unchanged(box)
                self.assertEqual(self.kept(box), [])

    def test_a_complete_but_altered_escalation_line(self):
        for path in ("torn_escalation", "uncommitted"):
            with self.subTest(path=path):
                box = self.made(path)
                want = self.pending(box)["escalation_line"]
                head = self.raw(box, ESC).rpartition(b"\n")[0].split(b"\n")
                head = head[:1]                       # the committed line; what follows is replaced
                self.write(box, ESC, b"\n".join(head + [want.encode(), b""]))
                self.edit_line(box, ESC, 1)
                self.assert_refused(box)

    def test_an_extra_complete_escalation_line(self):
        for path in ("torn_answer", "torn_nothing", "uncommitted", "no_sidecar"):
            for name, extra in (("copy of a committed one", lambda box: self.raw(box, ESC).split(b"\n")[0] + b"\n"),
                                ("not json", lambda box: b"x\n")):
                with self.subTest(path=path, extra=name):
                    box = self.made(path)
                    self.write(box, ESC, self.raw(box, ESC) + extra(box))
                    self.assert_refused(box)

    def test_the_pending_escalation_line_without_its_decision_line(self):
        box = self.new_box()
        self.park(W2, box=box)
        self.torn(lambda: self.g(W, box=box), LOG, nothing)
        self.write(box, ESC, self.raw(box, ESC) + self.pending(box)["escalation_line"].encode() + b"\n")
        self.assert_refused(box)

    def test_an_extra_complete_log_line(self):
        for path in self.PATHS:
            with self.subTest(path=path):
                box = self.made(path)
                rows = self.raw(box, LOG).split(b"\n")[:-1]        # complete lines; a torn tail is dropped
                extra = self.pending(box)["decision_line"].encode() if path in ("torn_answer", "torn_nothing") else b"x"
                self.write(box, LOG, b"\n".join(rows + [extra, b"x", b""]))
                self.assert_refused(box)

    def test_an_edited_committed_line(self):
        for name in (LOG, ESC):
            for path in self.PATHS:
                with self.subTest(file=name, path=path):
                    box = self.made(path)
                    self.edit_line(box, name, 0)
                    self.assert_refused(box)

    def test_a_missing_committed_escalation_line(self):
        for path in self.PATHS:
            with self.subTest(path=path):
                box = self.made(path)
                self.write(box, ESC, b"".join(x + b"\n" for x in self.raw(box, ESC).split(b"\n")[1:-1]))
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
