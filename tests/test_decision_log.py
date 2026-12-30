"""Autonomy layer B3: decision log (schemas/autonomy/decision-log.schema.json), per-goal hash-chained JSONL, written by the gate.
Exit tests: editing an earlier line breaks verification; every gate decision has a decision-log record with >= 1 option and a chosen value;
with the external checkpoint (FileAnchor) a joint deletion, a full rewrite, a rollback and an interrupted append are handled (B0B D5/D6)."""
import atexit, json, os, shutil, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts, no sys.path facts)
from core import autonomy_gate as gate, autonomy_policy as pol, decision_log as dl, evidence_store as es, schema_check  # noqa: E402

REG = pol.load_registry()
ALL = {c["id"] for c in REG["capabilities"]}
T = "2026-01-01T00:00:00Z"
CTX = {"executor": "mock", "workdir": "/", "roots": {"log": "/nonexistent", "checkpoint": "/nonexistent", "agent_config": [], "evidence": "/nonexistent"},
       "agent": {"uid": 65534, "gids": [65534]}}               # synthetic agent identity (B0F F1); every gate call overrides workdir


SCHEMA_ID = "ev-0123456789abcdef"      # schema-only stand-in; H1b #9: the record schema uses the store's id pattern (was "ev-1")


def rec(**kw):
    r = {"decision_id": "dec-1", "goal_id": "g-001", "step_id": "s1", "kind": "plan",
         "options": [{"option_id": "repo_search", "summary": "search the repo", "reversible": True, "est_cost": None, "evidence_ids": []},
                     {"option_id": "docs_fetch", "summary": "fetch the docs", "reversible": True, "est_cost": 0.01, "evidence_ids": [SCHEMA_ID]}],
         "chosen": "repo_search", "reason": "cheapest first", "evidence_ids": [], "decided_by": "model", "gate_decision_id": None,
         "gate_record_sha256": None,
         "model_tier": "low", "created_at": T, "prev_sha256": None}
    r.update(kw)
    return r


# H1: append() resolves every cited id against a REAL evidence store (resolver required); one real item stands in for SCHEMA_ID
_EVROOT = tempfile.mkdtemp()
atexit.register(shutil.rmtree, _EVROOT, True)
with open(os.path.join(_EVROOT, "doc.md"), "w") as _f:
    _f.write("docs page fetched by the docs_fetch option\n")
STORE = es.Store(os.path.join(_EVROOT, "ev"))
EV = STORE.put(es.capture_file(os.path.join(_EVROOT, "doc.md"), "design_doc", internal_roots=[_EVROOT]))["evidence_id"]


def append(d, goal_id, build, anchor):
    return dl.append(d, goal_id, build, anchor, resolver=STORE)


def gstore(root):
    os.makedirs(os.path.join(root, "ev"), exist_ok=True)
    return es.Store(os.path.join(root, "ev"))


def body(**kw):
    r = rec(**kw)
    for k in ("decision_id", "prev_sha256", "gate_record_sha256"):
        r.pop(k)
    for o in r["options"]:
        o["evidence_ids"] = [EV if i == SCHEMA_ID else i for i in o["evidence_ids"]]
    return r


class Schema(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(dl.record_errors(rec()), [])
        self.assertEqual(schema_check.validate(rec(), schema_check.load_autonomy("decision-log.schema.json")), [])

    def test_rejects(self):
        for bad in (rec(options=[]), rec(chosen="nope"), rec(reason="x" * 501), rec(kind="whim"), rec(decided_by="model", model_tier=None),
                    rec(decided_by="rule", model_tier="low"), rec(kind="gate", gate_decision_id=None), rec(kind="plan", gate_decision_id="esc-1"),
                    rec(kind="gate", gate_decision_id="esc-1"), rec(gate_record_sha256="a" * 64),
                    rec(extra=1), rec(prev_sha256="zz"), rec(goal_id="../x"), rec(created_at="2026-01-01"), rec(reason=""),
                    rec(options=[{"option_id": "a", "summary": "s", "reversible": True, "est_cost": None}]),
                    rec(options=rec()["options"] + [dict(rec()["options"][0])])):     # duplicate option id
            self.assertNotEqual(dl.record_errors(bad), [], bad)

    def test_answer_and_receipt_kind_cross_field(self):
        opt = lambda o: {"option_id": o, "summary": o, "reversible": True, "est_cost": None, "evidence_ids": []}
        ans = dict(kind="answer", gate_decision_id="esc-1", options=[opt("approve"), opt("reject")], chosen="approve", decided_by="human",
                   model_tier=None)
        rct = dict(kind="receipt", gate_decision_id="esc-1", options=[opt("done")], chosen="done", decided_by="rule", model_tier=None)
        self.assertEqual(dl.record_errors(rec(**ans)), [])
        self.assertEqual(dl.record_errors(rec(**rct)), [])
        for bad in (dict(ans, decided_by="rule"), dict(ans, gate_record_sha256="a" * 64), dict(ans, gate_decision_id=None),
                    dict(ans, options=[opt("approve")]), dict(rct, chosen="approve", options=[opt("approve")]), dict(rct, decided_by="human"),
                    dict(rct, gate_decision_id=None)):
            self.assertNotEqual(dl.record_errors(rec(**bad)), [], bad)

    def test_human_records_valid_before_answer_stay_valid(self):
        """A log written by an earlier version must keep verifying: only answer and receipt, new kinds, constrain decided_by."""
        for kind in ("plan", "role", "tier", "default", "verify"):
            self.assertEqual(dl.record_errors(rec(kind=kind, decided_by="human", model_tier=None)), [], kind)
        gated = rec(kind="gate", decided_by="human", model_tier=None, gate_decision_id="esc-1", gate_record_sha256="a" * 64)
        self.assertEqual(dl.record_errors(gated), [])


class Chain(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.d = os.path.join(self.root, "log")
        self.a = dl.FileAnchor(os.path.join(self.root, "cp"))
        for i in range(4):
            append(self.d, "g-001", lambda prev, seq, i=i: body(step_id="s%d" % i, reason="r%d" % i), self.a)
        self.path = os.path.join(self.d, "g-001.jsonl")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.root, ignore_errors=True)

    def verify(self):
        return dl.verify(self.d, "g-001", anchor=self.a)

    def lines(self):
        return open(self.path).read().splitlines()

    def write(self, ls):
        open(self.path, "w").write("".join(x + "\n" for x in ls))

    def test_clean_chain_verifies(self):
        self.assertEqual(self.verify(), [])
        rs = dl.read(self.d, "g-001")
        self.assertIsNone(rs[0]["prev_sha256"])
        self.assertEqual(len({r["decision_id"] for r in rs}), 4)

    def test_editing_an_earlier_line_breaks_the_chain(self):
        ls = self.lines()
        r = json.loads(ls[1])
        r["reason"] = "rewritten later"
        ls[1] = dl.canonical(r)
        self.write(ls)
        self.assertNotEqual(self.verify(), [])

    def test_deleting_or_reordering_breaks_the_chain(self):
        ls = self.lines()
        self.write(ls[:1] + ls[2:])
        self.assertNotEqual(self.verify(), [])
        self.write([ls[1], ls[0]] + ls[2:])
        self.assertNotEqual(self.verify(), [])

    def test_append_refuses_an_invalid_record_and_writes_nothing(self):
        n = len(self.lines())
        with self.assertRaises(ValueError):
            append(self.d, "g-001", lambda prev, seq: body(options=[]), self.a)
        self.assertEqual(len(self.lines()), n)

    def test_append_refuses_a_mismatched_goal_or_unsafe_goal_id(self):
        with self.assertRaises(ValueError):
            append(self.d, "g-001", lambda prev, seq: body(goal_id="g-002"), self.a)
        with self.assertRaises(ValueError):
            append(self.d, "../escape", lambda prev, seq: body(goal_id="../escape"), self.a)
        with self.assertRaises(ValueError):
            append(self.d, "g-001", lambda prev, seq: body(), None)                          # no checkpoint, no append
        with self.assertRaises(ValueError):
            append(self.d, "g-001", lambda prev, seq: body(), dl.FileAnchor(self.d))         # checkpoint beside the log
        with self.assertRaises(ValueError):
            append(self.d, "g-001", lambda prev, seq: body(), dl.FileAnchor(os.path.join(self.d, "cp")))   # ... or inside it
        self.assertEqual(self.verify(), [])

    def test_without_an_anchor_verify_says_unanchored(self):
        self.assertTrue(any(e.startswith("UNANCHORED") for e in dl.verify(self.d, "g-001")))

    def test_full_rewrite_with_recomputed_chain_is_detected(self):
        ls, prev, out = self.lines(), None, []
        for i, line in enumerate(ls):
            r = json.loads(line)
            r["reason"] = "rewritten"
            b = {k: v for k, v in r.items() if k not in ("decision_id", "prev_sha256")}
            r["prev_sha256"], r["decision_id"] = prev, "dec-" + dl.sha256("%s|%d|%s" % (prev or "", i, dl.canonical(b)))[:16]
            out.append(dl.canonical(r))
            prev = dl.sha256(out[-1])
        self.write(out)
        self.assertEqual(self.verify(), ["log head differs from the checkpoint head (history rewritten)"])
        with self.assertRaises(ValueError):                                                       # and nothing more is appended to it
            append(self.d, "g-001", lambda prev, seq: body(), self.a)

    def test_truncating_the_last_record_is_detected(self):
        self.write(self.lines()[:-1])
        self.assertNotEqual(self.verify(), [])

    def test_checkpoint_is_monotonic(self):
        cp = self.a.read("g-001")
        with self.assertRaises(ValueError):
            self.a.prepare("g-001", cp["sequence_count"] - 1, cp["head_hash"], {"sequence_count": 3, "head_hash": "0" * 64,
                                                                                  "decision_line": "x", "escalation_line": None})
        with self.assertRaises(ValueError):
            self.a.commit("g-001", cp["sequence_count"] + 1, "0" * 64)                            # nothing prepared

    def test_crash_recovery_rolls_back_or_forward(self):
        real = dl._append_line
        calls = []

        def crash_after(n):
            def f(p, line):
                if len(calls) >= n:
                    raise OSError("simulated crash")
                calls.append(p)
                real(p, line)
            return f
        dl._append_line = crash_after(0)                    # crash before any log byte: roll back
        try:
            with self.assertRaises(OSError):
                append(self.d, "g-001", lambda prev, seq: body(reason="lost"), self.a)
        finally:
            dl._append_line = real
        self.assertTrue(any("uncommitted" in e for e in self.verify()))
        append(self.d, "g-001", lambda prev, seq: body(reason="after rollback"), self.a)
        self.assertEqual((self.verify(), len(self.lines())), ([], 5))
        self.assertNotIn("lost", open(self.path).read())


class GateWritesTheLog(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()

    def anchor(self, d):
        return dl.FileAnchor(os.path.join(os.path.dirname(d), os.path.basename(d) + "-cp"))

    CALLS = [("s1", "Read", {"file_path": "src/a.py"}), ("s2", "Write", {"file_path": "docs/a.md"}), ("s3", "payment_charge", {"amount": 1}),
             ("s3", "payment_charge", {"amount": 1}), ("s4", "mcp__x__y", {}), ("s5", "Write", {"file_path": ["bad"]}), ("s6", "Bash", {"command": "ls"})]

    def run_calls(self, d):
        st = {}
        return [gate.gate({"goal_id": "g-001", "tool": t, "args": a}, step_id=s, grants={"read_workdir", "write_workdir", "real_money"},
                          registry=REG, state=st, log_dir=d, anchor=self.anchor(d), ctx=dict(CTX, workdir=self.root), now=T, evidence=gstore(self.root))
                for s, t, a in self.CALLS]

    def test_every_gate_decision_has_a_record_with_options_and_chosen(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.run_calls(d)
            logged = {r["gate_decision_id"]: r for r in dl.read(d, "g-001")}
            self.assertEqual(len(logged), len(self.CALLS))
            for dec, esc, lr in out:
                self.assertIsNotNone(lr)
                r = logged[esc["escalation_id"]]
                self.assertEqual(r, lr)
                self.assertEqual((r["kind"], r["decided_by"]), ("gate", "rule"))
                self.assertGreaterEqual(len(r["options"]), 1)
                self.assertIn(r["chosen"], {o["option_id"] for o in r["options"]})
                self.assertEqual(r["chosen"], dec["outcome"])
            self.assertEqual([x[0]["reason_code"] for x in out],
                             ["within_policy", "within_policy", "rule.real_money", "gate_open", "no_capability", "gate_error", "outside_grant"])
            self.assertEqual(dl.verify(d, "g-001", anchor=self.anchor(d)), [])
            for e in dl.read_escalations(d, "g-001"):                                         # every sidecar is bound by the chain
                self.assertEqual(logged[e["escalation_id"]]["gate_record_sha256"], dl.sha256(dl.canonical(e)))

    def test_an_unlogged_gate_decision_is_detected(self):
        with tempfile.TemporaryDirectory() as d:
            self.run_calls(d)
            p = os.path.join(d, "g-001.jsonl")
            ls = open(p).read().splitlines()
            open(p, "w").write("".join(x + "\n" for x in ls[:-1]))            # drop the last decision: its escalation record is now orphaned
            errs = dl.verify(d, "g-001", anchor=self.anchor(d))
            self.assertTrue(any("no decision" in e for e in errs), errs)

    def test_crash_between_decision_and_escalation_rolls_forward(self):
        with tempfile.TemporaryDirectory() as d:
            self.run_calls(d)
            real, n = dl._append_line, []

            def crash_on_sidecar(p, line):
                if p.endswith(".escalations.jsonl"):
                    raise OSError("simulated crash")
                real(p, line)
            dl._append_line = crash_on_sidecar
            try:
                out = gate.gate({"goal_id": "g-001", "tool": "Read", "args": {"file_path": "x"}}, step_id="s9", grants=ALL, registry=REG,
                                state={}, log_dir=d, anchor=self.anchor(d), ctx=dict(CTX, workdir=self.root), now=T, evidence=gstore(self.root))
            finally:
                dl._append_line = real
            self.assertEqual(out[0]["reason_code"], "gate_error")                               # the caller never got an allow
            self.assertTrue(any("uncommitted" in e for e in dl.verify(d, "g-001", anchor=self.anchor(d))))
            out = gate.gate({"goal_id": "g-001", "tool": "Read", "args": {"file_path": "x"}}, step_id="s10", grants=ALL, registry=REG,
                            state={}, log_dir=d, anchor=self.anchor(d), ctx=dict(CTX, workdir=self.root), now=T, evidence=gstore(self.root))
            self.assertEqual(out[0]["reason_code"], "within_policy")
            self.assertEqual(dl.verify(d, "g-001", anchor=self.anchor(d)), [])
            self.assertEqual(len(dl.read(d, "g-001")), len(self.CALLS) + 2)                     # interrupted record completed, then the new one

    def test_joint_deletion_of_a_decision_and_its_escalation_is_detected(self):
        with tempfile.TemporaryDirectory() as d:
            self.run_calls(d)
            for name in ("g-001.jsonl", "g-001.escalations.jsonl"):
                p = os.path.join(d, name)
                ls = open(p).read().splitlines()
                open(p, "w").write("".join(x + "\n" for x in ls[:-1]))
            self.assertEqual(dl.verify(d, "g-001"), ["UNANCHORED: no external checkpoint given; rewrite/rollback/joint deletion are not detectable"])
            self.assertEqual(dl.verify(d, "g-001", anchor=self.anchor(d)),
                             ["log has %d record(s), checkpoint says %d (rollback, deletion or unanchored append)" % (len(self.CALLS) - 1, len(self.CALLS))])

    def test_query_walks_outcome_back_to_its_decisions(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.run_calls(d)
            dl.append(d, "g-001", lambda prev, seq: body(step_id="s3", kind="verify", options=[
                {"option_id": "pass", "summary": "checks passed", "reversible": True, "est_cost": None, "evidence_ids": []},
                {"option_id": "fail", "summary": "checks failed", "reversible": True, "est_cost": None, "evidence_ids": []}],
                chosen="fail", reason="step parked on rule.real_money", decided_by="rule", model_tier=None), self.anchor(d),
                resolver=gstore(self.root))                                                      # the store the gate wrote to
            last = dl.read(d, "g-001")[-1]
            q = dl.query(d, last["decision_id"], anchor=self.anchor(d))
            self.assertEqual(q["chain_errors"], [])
            self.assertEqual(q["decision"], last)
            self.assertEqual([r["decision_id"] for r in q["step_trail"]], [out[2][2]["decision_id"], out[3][2]["decision_id"], last["decision_id"]])
            self.assertEqual([e["escalation_id"] for e in q["escalations"]], [out[2][1]["escalation_id"], out[3][1]["escalation_id"]])
            self.assertIsNone(dl.query(d, "dec-nope"))


if __name__ == "__main__":
    unittest.main()
