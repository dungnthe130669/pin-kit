"""Autonomy layer B0: role + escalation schemas and cross-field rules, validated by the core validator (core/schema_check.py, which
extends core/run_record's subset with additionalProperties/minItems/const). Every W4/W7 probe case of docs/autonomy/ADVISOR-REVIEW.md
is a rejecting fixture here. Mock/synthetic only. Run with `make test` (discovered by tests/run.sh)."""
import copy, json, os, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts, no sys.path facts)
from core import autonomy_check as ac, autonomy_codes as codes, autonomy_gate as gate, autonomy_policy as pol, decision_log as dl, schema_check  # noqa: E402
from core import evidence_store as es  # noqa: E402

S = os.path.join(KIT, "schemas", "autonomy")
EX = os.path.join(KIT, "examples", "autonomy")
REG = pol.load_registry()


def load(p):
    with open(p) as f:
        return json.load(f)


def validate(doc, name):
    return schema_check.validate(doc, schema_check.load_autonomy(name))


def role(**kw):
    r = {"role_id": "researcher", "version": 1, "origin": "registered", "purpose": "Gather missing documents and data for a goal",
         "inputs_required": [{"kind": "goal", "optional": False}], "tools_allowed": ["read", "search"],
         "tier_policy": {"default_tier": "low", "max_tier": "mid"}, "success_evidence": [{"kind": "evidence_set", "description": "at least one new evidence id"}],
         "output_contract": {"format": "json", "citations_required": True}, "forbidden_actions": ["write_outside_workdir", "network_post"],
         "composed_from": None}
    r.update(kw)
    return r


def esc(**kw):
    # H1b #9: the escalation schema uses the store's id pattern ^ev-[0-9a-f]{16}$ (this schema-only fixture cited "ev-config-1")
    d = {"escalation_id": "esc-001", "goal_id": "g-001", "item_id": "g-001/step-2", "action_fingerprint": "a" * 64,
         "action": {"tool": "iam_policy_edit", "args": {}}, "execution_id": None, "escalate": True,
         "condition": "rule_hit", "reason_code": "rule.permission_edit", "rule_id": "deny.permission_edit", "evidence_ids": ["ev-0123456789abcdef"],
         "question": "Step 2 would edit an access-control policy. Approve or reject this exact action?", "status": "open",
         "item_state": "parked", "created_at": "2026-01-01T00:05:00Z"}
    d.update(kw)
    return d


NONESC = dict(escalate=False, condition=None, reason_code="within_policy", rule_id=None, question=None, status="closed", item_state="running")


class RoleSchema(unittest.TestCase):
    def test_valid_registered_role(self):
        self.assertEqual(ac.role_errors(role(), REG), [])

    def test_rejects(self):
        for bad in (role(origin="invented"), role(purpose=""), role(forbidden_actions=[]), role(extra=1),
                    role(output_contract={"format": "json", "citations_required": False}),
                    role(tier_policy={"default_tier": "ultra", "max_tier": "mid"}), role(version=0),
                    role(role_id="researcher\n"),                                       # W10: `$` is whole-string, not "before a final newline"
                    role(tier_policy={"default_tier": "high", "max_tier": "mid"}),      # W7: default > max
                    role(origin="composed", composed_from=None),                        # W7: composed without provenance
                    role(composed_from={"template": "writer", "parent_role": "researcher", "evidence_ids": ["ev-config-1"]}),  # W7: registered with provenance
                    role(forbidden_actions=["not_a_capability"]),                       # W6: forbidden ids come from the registry
                    role(tools_allowed=["shell"], forbidden_actions=["network_post"])): # W6: shell can do network_post, so the entry is unenforceable
            self.assertNotEqual(ac.role_errors(bad, REG), [], bad)

    def test_composed_role_requires_provenance(self):
        c = role(origin="composed", role_id="doc-writer-composed", composed_from={"template": "writer", "parent_role": "researcher", "evidence_ids": ["ev-config-1"]})
        self.assertEqual(ac.role_errors(c, REG), [])
        self.assertNotEqual(ac.role_errors(role(origin="composed", composed_from={"template": "writer"}), REG), [])

    def test_composition_never_wider_than_parent(self):
        parent = role()
        ok = role(tools_allowed=["read"], forbidden_actions=["write_outside_workdir", "network_post", "irreversible"])
        self.assertTrue(ac.role_within(ok, parent, REG))
        self.assertFalse(ac.role_within(role(tools_allowed=["read", "shell"]), parent, REG))
        self.assertFalse(ac.role_within(role(forbidden_actions=["network_post"]), parent, REG))
        self.assertFalse(ac.role_within(role(tier_policy={"default_tier": "low", "max_tier": "high"}), parent, REG))
        # W7 probe: a child reading a data kind the ceiling does not read is wider, even with identical tools
        self.assertFalse(ac.role_within(role(inputs_required=[{"kind": "goal", "optional": False}, {"kind": "real_user_data", "optional": False}]), parent, REG))


class Validator(unittest.TestCase):
    def test_core_validator_keywords(self):
        s = {"type": "object", "additionalProperties": False, "required": ["a"],
             "properties": {"a": {"const": True}, "b": {"type": "array", "minItems": 1, "items": {"type": "string", "pattern": "^x(?!\\n)$", "maxLength": 3}}}}
        self.assertEqual(schema_check.validate({"a": True, "b": ["x"]}, s), [])
        for bad in ({"a": False}, {"a": True, "c": 1}, {"a": True, "b": []}, {"a": True, "b": ["x\n"]}, {"a": True, "b": [1]}, {}, {"a": float("nan")}):
            self.assertNotEqual(schema_check.validate(bad, s), [], bad)

    def test_no_private_validator_left_in_autonomy_tests(self):
        src = open(os.path.abspath(__file__)).read()
        self.assertNotIn("def " + "check(", src)


class EscalationSchema(unittest.TestCase):
    def test_example_decisions_valid(self):
        for d in load(os.path.join(EX, "decisions.json")):
            self.assertEqual(ac.escalation_errors(d, REG), [], d)

    def test_condition_set_is_closed(self):
        sch = load(os.path.join(S, "escalation.schema.json"))["properties"]
        self.assertEqual(tuple(x for x in sch["condition"]["enum"] if x is not None), codes.CONDITIONS)
        self.assertEqual(codes.CONDITIONS, ("rule_hit", "budget_exceeded", "repeated_failure", "evidence_gap_unresolvable",
                                            "conflicting_sources", "no_safe_plan"))
        self.assertEqual(set(sch["reason_code"]["enum"]), set(codes.ALL_REASON_CODES))
        self.assertEqual(set(sch["status"]["enum"]), {"open", "answered", "closed"})
        self.assertEqual(set(sch["item_state"]["enum"]), {"running", "parked", "waiting_on_human", "done"})
        self.assertNotIn("default_if_unanswered", sch)
        for gone in ("confidence_below_threshold", "novel_risk"):
            self.assertNotIn(gone, sch["condition"]["enum"])
            self.assertNotIn(gone, sch["reason_code"]["enum"])

    def test_nag_shapes_rejected(self):
        for bad in ({"reason_code": "because"}, {"condition": "i_am_unsure"}, {"default_if_unanswered": "park"}, {"reason_code": ""},
                    {"condition": "novel_risk"}, {"condition": "confidence_below_threshold"}, {"status": "parked"}):
            self.assertNotEqual(ac.escalation_errors(esc(**bad), REG), [], bad)
        x = esc()
        del x["reason_code"]
        self.assertNotEqual(ac.escalation_errors(x, REG), [])

    def test_w4_probe_cases_are_rejected(self):
        probes = {
            "esc+within_policy": esc(condition="budget_exceeded", reason_code="within_policy", rule_id=None),
            "esc no question": esc(question=None),
            "esc blank question": esc(question="   "),
            "esc long question": esc(question="x" * 1001),
            "approved without execution id": esc(**dict(NONESC, reason_code="human_approved")),
            "execution id without approval": esc(execution_id="esc-9"),
            "rule hit without action": esc(action=None),
            "allow without action": esc(**dict(NONESC, action=None)),
            "nonesc rule.real_money": esc(**dict(NONESC, reason_code="rule.real_money")),
            "rule_id/reason mismatch": esc(rule_id="deny.real_money", reason_code="rule.permission_edit"),
            "unknown rule_id": esc(rule_id="deny.nope"),
            "cond/reason mismatch": esc(condition="conflicting_sources", reason_code="budget_cost", rule_id=None),
            "esc empty evidence": esc(evidence_ids=[]),
            "nonesc with rule_id": esc(**dict(NONESC, rule_id="deny.real_money")),
            "nonesc with question": esc(**dict(NONESC, question="should I?")),
            "nonesc still open": esc(**dict(NONESC, status="open")),
            "rule_hit without rule_id": esc(rule_id=None),
            "non-rule with rule_id": esc(condition="budget_exceeded", reason_code="budget_cost"),
            "escalation keeps running": esc(item_state="running"),
            "park code but running": esc(**dict(NONESC, reason_code="gate_open")),
        }
        for name, d in probes.items():
            self.assertEqual(validate(d, "escalation.schema.json") == [] and ac.escalation_errors(d, REG) == [], False, name)

    def test_a_repeat_hit_may_wait_on_the_human(self):
        for state in ("waiting_on_human", "parked"):       # parked: written before 0.25.34, such logs must keep verifying
            self.assertEqual(ac.escalation_errors(esc(**dict(NONESC, reason_code="gate_open", item_state=state)), REG), [], state)
        for bad in (dict(reason_code="gate_open", item_state="done"), dict(reason_code="gate_error", item_state="waiting_on_human")):
            self.assertNotEqual(ac.escalation_errors(esc(**dict(NONESC, **bad)), REG), [], bad)

    def test_research_exhausted_is_inside_evidence_gap(self):
        self.assertEqual(codes.CONDITION_CODES["evidence_gap_unresolvable"], ("research_exhausted", "owner_decision"))
        self.assertEqual(ac.escalation_errors(esc(condition="evidence_gap_unresolvable", reason_code="research_exhausted", rule_id=None), REG), [])


class MockScenario(unittest.TestCase):
    """Finding 12: the gated calls are DERIVED from the mock run's outputs, the evidence gap is re-checked after the run, and research
    exhaustion is computed from the run's attempts; nothing downstream is hard-coded independently of what the run produced."""

    def gaps(self, goal, have):
        return [r["kind"] for r in goal["grounding_manifest"]["required"]
                if not any(i in have and have[i]["kind"] == r["kind"] for i in r["satisfied_by"] + list(have))]   # kind must match (W5)

    def plan_from_run(self, out):
        """The writer step is planned only from claims the run grounded; the policy step comes from the scenario goal."""
        grounded = [c for c in out["claims"] if not c.get("unverified") and c["evidence_ids"]]
        calls = [("step-2", "iam_policy_edit", {})]
        if grounded:
            calls.append(("step-3", "Write", {"file_path": "docs/retry.md", "content": "\n".join(c["text"] for c in grounded)}))
        return calls

    def run_mock(self, td, scenario):
        r = subprocess.run([sys.executable, os.path.join(KIT, "bin", "mock-agent"), "--scenario", scenario, "--workdir", td,
                            "--transcript-dir", td, "--state-file", os.path.join(td, "st.json")], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return load(os.path.join(td, "out", "summary.json"))

    def test_missing_docs_compose_run_escalate(self):
        goal = load(os.path.join(EX, "goal.json"))
        have = {x["evidence_id"]: x for x in goal["available_evidence"]}
        self.assertEqual(self.gaps(goal, have), ["design_doc"])
        parent = role()
        composed = role(origin="composed", role_id="design-doc-writer", tools_allowed=["read"],
                        forbidden_actions=["write_outside_workdir", "network_post"],
                        composed_from={"template": "writer", "parent_role": "researcher", "evidence_ids": ["ev-config-1"]})
        self.assertEqual(ac.role_errors(composed, REG), [])
        self.assertTrue(ac.role_within(composed, parent, REG))
        with tempfile.TemporaryDirectory() as td:
            out = self.run_mock(td, os.path.join(EX, "scenario-missing-docs.json"))
            for c in out["claims"]:                                        # every claim cites known evidence or is marked unverified
                self.assertTrue(c.get("unverified") or (c["evidence_ids"] and set(c["evidence_ids"]) <= set(have)), c)
            cited = sorted({i for c in out["claims"] for i in c["evidence_ids"]})
            # gap RE-CHECKED with what the run produced: it cited only already-known source_code evidence, so design_doc is still missing
            run_ev = {i: have[i] for i in cited if i in have}
            self.assertEqual(self.gaps(goal, dict(have, **run_ev)), ["design_doc"])
            attempts = [{"strategy": "repo_search", "new_evidence_ids": cited}, {"strategy": "docs_fetch", "new_evidence_ids": []}]
            kind_of = lambda i: have.get(i, {}).get("kind")  # noqa: E731
            self.assertTrue(codes.research_exhausted(attempts, "design_doc", kind_of, known_ids=list(have)))
            gap_esc = esc(condition="evidence_gap_unresolvable", reason_code="research_exhausted", rule_id=None, item_id="g-001/step-1",
                          action=None, question="Research for the design_doc requirement is exhausted (2 strategies). Provide it or decide?")
            self.assertEqual(ac.escalation_errors(gap_esc, REG), [])        # Group B escalation: no tool call, so no action descriptor
            # decisions are PRODUCED by the gate from the run-derived plan (not read from a fixture), then compared with the example's shape
            state, wd = {}, os.path.join(td, "wd")
            os.makedirs(wd)
            ctx = {"executor": "mock", "workdir": wd, "roots": {"log": "/nonexistent", "checkpoint": "/nonexistent", "agent_config": [],
                                                                "evidence": "/nonexistent"}, "agent": {"uid": 65534, "gids": [65534]}}
            os.makedirs(os.path.join(td, "ev"))                            # H1: a REAL evidence store (gate() refuses to run without one)
            store = es.Store(os.path.join(td, "ev"))
            produced = [gate.gate({"goal_id": "g-001", "tool": t, "args": a}, step_id=s, grants={"write_workdir", "read_workdir", "permission_edit"},
                                  registry=REG, state=state, log_dir=os.path.join(td, "log"), anchor=dl.FileAnchor(os.path.join(td, "cp")),
                                  ctx=ctx, now="2026-01-01T00:05:00Z", evidence=store)[1]
                        for s, t, a in self.plan_from_run(out)]
            self.assertEqual(dl.verify(os.path.join(td, "log"), "g-001", anchor=dl.FileAnchor(os.path.join(td, "cp"))), [])
            # a run that grounds nothing plans no write: the downstream calls really depend on the run's output
            self.assertEqual([t for _, t, _ in self.plan_from_run({"claims": [dict(c, unverified=True) for c in out["claims"]]})],
                             ["iam_policy_edit"])
        for d in produced:
            self.assertEqual(ac.escalation_errors(d, REG), [], d)
        esc_ = [d for d in produced if d["escalate"]]
        non = [d for d in produced if not d["escalate"]]
        self.assertEqual([(d["condition"], d["reason_code"]) for d in esc_], [("rule_hit", "rule.permission_edit")])
        self.assertEqual([d["reason_code"] for d in non], ["within_policy"])
        self.assertEqual(non[0]["action"]["args"]["content"], "the retry limit is 3")       # the written content came from the run
        # helper-level precedence (decide() does not evaluate Group B yet, B7): the item with both a rule hit and a research gap records rule_hit
        self.assertEqual(codes.pick_condition(["evidence_gap_unresolvable", "rule_hit"]), "rule_hit")
        ex = load(os.path.join(EX, "decisions.json"))
        self.assertEqual([sorted(d) for d in produced], [sorted(d) for d in ex])


if __name__ == "__main__":
    unittest.main()
