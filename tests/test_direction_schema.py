"""Direction decisions (docs/autonomy/DIRECTION.md): the record schema `schemas/autonomy/direction.schema.json`, validated by the core
validator (core/schema_check.py, read-only here), plus the cross-field and log-level rules.

The rule checkers below (`direction_errors`, `direction_log_errors`) are the REFERENCE SPEC of the rules, kept here only until the
decision-log integration moves them into core (DIRECTION-DECISIONS.md F5, BACKLOG.md). They are not a schema validator: every
JSON-Schema check goes through core/schema_check.validate. Mock/synthetic records only."""
import copy, json, os, re, sys, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import schema_check  # noqa: E402

DOC = os.path.join(KIT, "docs", "autonomy", "DIRECTION.md")

EXAMPLE = {
    "decision_id": "dec-00000000000000a3",
    "goal_id": "g-001",
    "step_id": "step-3",
    "kind": "direction",
    "options": [
        {"option_id": "csv-first", "summary": "Ship the CSV export first, JSON later", "reversible": True, "est_cost": 2.0,
         "evidence_ids": ["ev-0000000000000a01", "ev-0000000000000b07"]},
        {"option_id": "json-first", "summary": "Ship the JSON export first, CSV later", "reversible": True, "est_cost": 3.0,
         "evidence_ids": ["ev-0000000000000a01"]},
        {"option_id": "drop-csv", "summary": "Remove the CSV export for good and announce it", "reversible": False, "est_cost": 1.0,
         "evidence_ids": ["ev-0000000000000b07"]},
    ],
    "chosen": "csv-first",
    "reason": "Charter goal 2 asks for exports; usage data shows CSV requested 4x more often; reversible, cheapest goal-advancing option",
    "evidence_ids": ["ev-0000000000000c01", "ev-0000000000000a01", "ev-0000000000000b07"],
    "decided_by": "model",
    "gate_decision_id": None,
    "gate_record_sha256": None,
    "model_tier": "mid",
    "created_at": "2026-01-01T00:10:00Z",
    "prev_sha256": "b" * 64,
    "direction": {
        "decision_key": "export-format-order",
        "question": "Which export format does the next release step implement first?",
        "anchor_ids": ["ev-0000000000000c01", "ev-0000000000000a01"],
        "charter_coverage": "constrains",
        "assessments": [
            {"option_id": "csv-first", "est_risk": "low", "advances_goal": True, "irreversible_part": None},
            {"option_id": "json-first", "est_risk": "low", "advances_goal": True, "irreversible_part": None},
            {"option_id": "drop-csv", "est_risk": "high", "advances_goal": True,
             "irreversible_part": "users relying on CSV lose it; the announcement cannot be taken back"},
        ],
        "evidence_settles": False,
        "resolution": "self_directed_reversible",
        "escalation_id": None,
        "checkpoint": {"review_after_actions": 20, "rollback_criterion": "the CSV step fails verification twice or a charter edit ranks JSON first"},
        "supersedes": None,
        "supersede_reason": None,
    },
}

SELF = {"self_directed_reversible", "self_directed_evidence", "charter_directed"}


def schema():
    return schema_check.load_autonomy("direction.schema.json")


def direction_errors(rec):
    """Schema errors (core validator) + the cross-field rules of DIRECTION.md section 'Rules'."""
    errs = schema_check.validate(rec, schema())
    if errs:
        return errs
    d = rec["direction"]
    opts = {o["option_id"]: o for o in rec["options"]}
    if len(opts) != len(rec["options"]):
        errs.append("R2 option ids not unique")
    if rec["chosen"] not in opts:
        errs.append("R2 chosen is not one of the option ids")
    a_ids = [a["option_id"] for a in d["assessments"]]
    if len(set(a_ids)) != len(a_ids) or set(a_ids) != set(opts):
        errs.append("R3 assessments must cover exactly the option ids, once each")
    assess = {a["option_id"]: a for a in d["assessments"]}
    for oid, a in assess.items():
        if oid in opts and (a["irreversible_part"] is None) != opts[oid]["reversible"]:
            errs.append("R4 irreversible_part must be set exactly for irreversible options (%s)" % oid)
    res = d["resolution"]
    if (rec["decided_by"] == "human") != (res == "human_directed"):
        errs.append("R5 decided_by human exactly for resolution human_directed")
    if (rec["decided_by"] == "model") != (rec["model_tier"] is not None):
        errs.append("R6 model_tier set exactly when decided_by model")
    if rec["gate_decision_id"] is not None or rec["gate_record_sha256"] is not None:
        errs.append("R7 gate fields are null for kind direction")
    esc = res == "escalated_owner_decision"
    if (d["escalation_id"] is not None) != esc:
        errs.append("R8 escalation_id set exactly for escalated_owner_decision")
    if (d["checkpoint"] is None) != esc:
        errs.append("R9 checkpoint required exactly for records that proceed (null only when escalated)")
    if (d["supersedes"] is None) != (d["supersede_reason"] is None):
        errs.append("R10 supersedes and supersede_reason are set together")
    if d["supersede_reason"] in ("human_answer", "human_override") and res != "human_directed":
        errs.append("R10 a human supersede reason needs resolution human_directed")
    chosen_o, chosen_a = opts.get(rec["chosen"]), assess.get(rec["chosen"])
    default_exists = any(o["reversible"] and assess.get(i, {}).get("advances_goal") for i, o in opts.items())
    if res == "self_directed_reversible" and not (chosen_o and chosen_o["reversible"] and chosen_a and chosen_a["advances_goal"]):
        errs.append("R11 self_directed_reversible needs a reversible, goal-advancing chosen option")
    if res == "self_directed_evidence" and not (d["evidence_settles"] and rec["evidence_ids"]):
        errs.append("R12 self_directed_evidence needs evidence_settles and >= 1 evidence id")
    if res == "charter_directed" and not (d["charter_coverage"] == "decides" and d["anchor_ids"] and rec["decided_by"] == "rule"):
        errs.append("R13 charter_directed needs charter_coverage decides, >= 1 anchor and decided_by rule")
    if d["charter_coverage"] in ("decides", "constrains") and not d["anchor_ids"]:
        errs.append("R14 a charter that decides or constrains must be cited in anchor_ids")
    if d["charter_coverage"] == "decides" and not d["evidence_settles"]:
        errs.append("R14 a charter that decides settles the choice")
    if esc:
        if rec["decided_by"] != "rule":
            errs.append("R15 an escalated record is written by rule")
        if d["evidence_settles"] or d["charter_coverage"] == "decides":
            errs.append("R15 cannot escalate a choice the evidence or charter settles")
        if default_exists:
            errs.append("R15 reversible default exists: a reversible goal-advancing option must be taken, not asked")
        if not rec["evidence_ids"]:
            errs.append("R15 an escalation cites >= 1 evidence id")
    if res in SELF and not d["evidence_settles"] and not default_exists:
        errs.append("R16 irreversible options the evidence does not settle: owner decision, never self-directed")
    return errs


def direction_log_errors(records):
    """Log-level rules over one goal's direction records in log order: supersedes resolves backwards to the same (goal, key);
    a human answer supersedes an escalated record; no second open escalation for the same (goal, decision_key) (no re-ask)."""
    errs, seen, open_esc = [], {}, {}
    for r in records:
        d, key = r["direction"], (r["goal_id"], r["direction"]["decision_key"])
        if d["supersedes"] is not None:
            prev = seen.get(d["supersedes"])
            if prev is None:
                errs.append("L1 %s supersedes an unknown or later record" % r["decision_id"])
            elif (prev["goal_id"], prev["direction"]["decision_key"]) != key:
                errs.append("L1 %s supersedes a record of another decision" % r["decision_id"])
            else:
                if d["supersede_reason"] == "human_answer" and prev["direction"]["resolution"] != "escalated_owner_decision":
                    errs.append("L2 %s: human_answer must supersede an escalated record" % r["decision_id"])
                if open_esc.get(key) == prev["decision_id"]:
                    del open_esc[key]
        if d["resolution"] == "escalated_owner_decision":
            if key in open_esc:
                errs.append("L3 %s re-asks decision %s while %s is open" % (r["decision_id"], key[1], open_esc[key]))
            else:
                open_esc[key] = r["decision_id"]
        seen[r["decision_id"]] = r
    return errs


def ex(**kw):
    r = copy.deepcopy(EXAMPLE)
    d = kw.pop("direction", {})
    r.update(kw)
    r["direction"].update(d)
    return r


def escalated(**kw):
    """Options that all differ irreversibly, unsettled by evidence: the one direction case that reaches a human."""
    r = ex(decided_by="rule", model_tier=None, chosen="keep-v1",
           options=[{"option_id": "keep-v1", "summary": "Freeze the v1 public API forever", "reversible": False, "est_cost": 1.0, "evidence_ids": ["ev-0000000000000b07"]},
                    {"option_id": "break-v2", "summary": "Publish the breaking v2 API to all users", "reversible": False, "est_cost": 5.0, "evidence_ids": ["ev-0000000000000b07"]}],
           direction={"decision_key": "api-major", "charter_coverage": "silent", "anchor_ids": [], "evidence_settles": False,
                      "resolution": "escalated_owner_decision", "escalation_id": "esc-0000000000000007", "checkpoint": None,
                      "assessments": [{"option_id": "keep-v1", "est_risk": "mid", "advances_goal": True, "irreversible_part": "a public freeze promise"},
                                      {"option_id": "break-v2", "est_risk": "high", "advances_goal": True, "irreversible_part": "published breaking change"}]})
    for k, v in kw.items():
        if k == "direction":
            r["direction"].update(v)
        else:
            r[k] = v
    return r


class Schema(unittest.TestCase):
    def test_example_valid(self):
        self.assertEqual(direction_errors(EXAMPLE), [])
        self.assertEqual(direction_errors(escalated()), [])

    def test_doc_example_is_the_tested_example(self):
        text = open(DOC, encoding="utf-8").read()
        m = re.search(r"## Example record.*?```json\n(.*?)\n```", text, re.S)
        self.assertIsNotNone(m, "DIRECTION.md has no '## Example record' json block")
        self.assertEqual(json.loads(m.group(1)), EXAMPLE)

    def test_each_required_field_rejected_when_missing(self):
        s = schema()
        for k in s["required"]:
            r = copy.deepcopy(EXAMPLE)
            del r[k]
            self.assertNotEqual(schema_check.validate(r, s), [], k)
        for k in s["properties"]["direction"]["required"]:
            r = copy.deepcopy(EXAMPLE)
            del r["direction"][k]
            self.assertNotEqual(schema_check.validate(r, s), [], "direction." + k)
        for k in ("option_id", "est_risk", "advances_goal", "irreversible_part"):
            r = copy.deepcopy(EXAMPLE)
            del r["direction"]["assessments"][0][k]
            self.assertNotEqual(schema_check.validate(r, s), [], "assessments." + k)
        for k in ("review_after_actions", "rollback_criterion"):
            r = copy.deepcopy(EXAMPLE)
            del r["direction"]["checkpoint"][k]
            self.assertNotEqual(schema_check.validate(r, s), [], "checkpoint." + k)

    def test_enum_const_and_limit_rejections(self):
        def a0(**kw):
            r = copy.deepcopy(EXAMPLE)
            r["direction"]["assessments"][0].update(kw)
            return r
        bad = [
            ex(kind="plan"),                                                     # const: only kind direction
            ex(decided_by="agent"), ex(model_tier="ultra"),
            ex(direction={"resolution": "self_directed"}), ex(direction={"charter_coverage": "partial"}),
            ex(direction={"supersede_reason": "changed_mind", "supersedes": "dec-1"}),
            a0(est_risk="extreme"), a0(advances_goal="yes"),
            ex(reason="x" * 501), ex(reason="   "),
            ex(direction={"question": "q" * 301}), ex(direction={"question": ""}),
            ex(direction={"checkpoint": {"review_after_actions": 0, "rollback_criterion": "x"}}),
            ex(direction={"checkpoint": {"review_after_actions": 5, "rollback_criterion": "y" * 301}}),
            ex(direction={"checkpoint": {"review_after_actions": 5, "rollback_criterion": " "}}),
            a0(irreversible_part="z" * 201),
            ex(direction={"decision_key": "Export Order"}), ex(direction={"decision_key": "k\n"}),
            ex(direction={"anchor_ids": ["charter-1"]}), ex(direction={"escalation_id": "x-1"}), ex(direction={"supersedes": "d-1"}),
            ex(extra=1), ex(direction={"extra": 1}), a0(extra=1),
            ex(created_at="2026-01-01 00:10:00"),
        ]
        o = copy.deepcopy(EXAMPLE)
        o["options"][0]["summary"] = "s" * 201
        bad.append(o)
        o = copy.deepcopy(EXAMPLE)
        o["options"][0]["est_risk"] = "low"                                      # option objects stay decision-log identical
        bad.append(o)
        for b in bad:
            self.assertNotEqual(schema_check.validate(b, schema()), [], json.dumps(b)[:160])

    def test_options_at_least_two(self):
        r = copy.deepcopy(EXAMPLE)
        r["options"] = r["options"][:1]
        r["direction"]["assessments"] = r["direction"]["assessments"][:1]
        self.assertNotEqual(schema_check.validate(r, schema()), [])
        r["options"], r["direction"]["assessments"] = [], []
        self.assertNotEqual(schema_check.validate(r, schema()), [])


class Rules(unittest.TestCase):
    def assertRejected(self, rec, rule):
        errs = direction_errors(rec)
        self.assertTrue(any(e.startswith(rule) for e in errs), (rule, errs))

    def test_chosen_must_be_an_option(self):
        self.assertRejected(ex(chosen="xml-first"), "R2")
        r = copy.deepcopy(EXAMPLE)
        r["options"][1]["option_id"] = "csv-first"
        self.assertRejected(r, "R2")

    def test_assessments_cover_options(self):
        r = copy.deepcopy(EXAMPLE)
        r["direction"]["assessments"] = r["direction"]["assessments"][:2]
        self.assertRejected(r, "R3")
        r = copy.deepcopy(EXAMPLE)
        r["direction"]["assessments"][2]["option_id"] = "csv-first"
        self.assertRejected(r, "R3")

    def test_irreversible_part_matches_reversible(self):
        r = copy.deepcopy(EXAMPLE)
        r["direction"]["assessments"][2]["irreversible_part"] = None
        self.assertRejected(r, "R4")
        r = copy.deepcopy(EXAMPLE)
        r["direction"]["assessments"][0]["irreversible_part"] = "nothing really"
        self.assertRejected(r, "R4")

    def test_decided_by_consistency(self):
        self.assertRejected(ex(decided_by="human", model_tier=None), "R5")
        self.assertRejected(ex(model_tier=None), "R6")
        self.assertRejected(ex(decided_by="rule"), "R6")
        self.assertRejected(ex(gate_decision_id="esc-1"), "R7")

    def test_escalation_and_checkpoint_fields(self):
        self.assertRejected(ex(direction={"escalation_id": "esc-1"}), "R8")
        self.assertRejected(ex(direction={"checkpoint": None}), "R9")
        self.assertRejected(escalated(direction={"checkpoint": {"review_after_actions": 3, "rollback_criterion": "x"}}), "R9")
        self.assertRejected(ex(direction={"supersedes": "dec-1"}), "R10")
        self.assertRejected(ex(direction={"supersedes": "dec-1", "supersede_reason": "human_override"}), "R10")

    def test_reversible_default_rule(self):
        # all options reversible and goal-advancing, evidence silent: asking is forbidden, the reversible default is taken
        rev = escalated(options=copy.deepcopy(EXAMPLE["options"][:2]), chosen="csv-first",
                        direction={"assessments": copy.deepcopy(EXAMPLE["direction"]["assessments"][:2])})
        self.assertRejected(rev, "R15")
        # mixed set (one reversible goal-advancing option): still no question
        mixed = escalated(options=copy.deepcopy(EXAMPLE["options"]), chosen="csv-first",
                          direction={"assessments": copy.deepcopy(EXAMPLE["direction"]["assessments"])})
        self.assertRejected(mixed, "R15")
        # the reversible option exists but does not advance the goal ("do nothing"): it is not a default, escalation is legal
        idle = escalated()
        idle["options"].append({"option_id": "wait", "summary": "Do nothing for now", "reversible": True, "est_cost": 0, "evidence_ids": []})
        idle["direction"]["assessments"].append({"option_id": "wait", "est_risk": "low", "advances_goal": False, "irreversible_part": None})
        self.assertEqual(direction_errors(idle), [])
        # self_directed_reversible must pick a reversible goal-advancing option
        self.assertRejected(ex(chosen="drop-csv"), "R11")
        bad_wait = copy.deepcopy(idle)
        bad_wait.update(decided_by="model", model_tier="mid", chosen="wait")
        bad_wait["direction"].update(resolution="self_directed_reversible", escalation_id=None,
                                     checkpoint={"review_after_actions": 5, "rollback_criterion": "x"})
        self.assertRejected(bad_wait, "R11")

    def test_irreversible_unsettled_never_self_directed(self):
        r = escalated(decided_by="model", model_tier="high",
                      direction={"resolution": "self_directed_evidence", "escalation_id": None,
                                 "checkpoint": {"review_after_actions": 5, "rollback_criterion": "x"}})
        self.assertRejected(r, "R12")
        self.assertRejected(r, "R16")
        # the same options, but the evidence settles it: self-directed is legal (the gate still asks at the tool call)
        r["direction"]["evidence_settles"] = True
        self.assertEqual(direction_errors(r), [])

    def test_charter_rules(self):
        self.assertRejected(ex(decided_by="rule", model_tier=None, direction={"resolution": "charter_directed"}), "R13")
        self.assertRejected(ex(direction={"anchor_ids": []}), "R14")
        self.assertRejected(ex(direction={"charter_coverage": "decides"}), "R14")
        ok = ex(decided_by="rule", model_tier=None, direction={"resolution": "charter_directed", "charter_coverage": "decides", "evidence_settles": True})
        self.assertEqual(direction_errors(ok), [])

    def test_escalation_preconditions(self):
        self.assertRejected(escalated(decided_by="model", model_tier="mid"), "R15")
        self.assertRejected(escalated(direction={"evidence_settles": True}), "R15")
        self.assertRejected(escalated(evidence_ids=[]), "R15")


class Log(unittest.TestCase):
    def test_answer_supersedes_and_no_reask(self):
        q = escalated(decision_id="dec-0000000000000001")
        ans = escalated(decision_id="dec-0000000000000002", decided_by="human", chosen="break-v2",
                        direction={"resolution": "human_directed", "escalation_id": None,
                                   "checkpoint": {"review_after_actions": 10, "rollback_criterion": "v2 adoption below 10% after 30 days"},
                                   "supersedes": "dec-0000000000000001", "supersede_reason": "human_answer"})
        self.assertEqual(direction_errors(ans), [])
        self.assertEqual(direction_log_errors([q, ans]), [])
        reask = escalated(decision_id="dec-0000000000000003")
        self.assertTrue(any(e.startswith("L3") for e in direction_log_errors([q, reask])))
        # after the answer, a new question on the same key is a new decision, not a re-ask of an open one
        self.assertEqual(direction_log_errors([q, ans, reask]), [])

    def test_supersede_resolution(self):
        q = escalated(decision_id="dec-0000000000000001")
        other = ex(decision_id="dec-0000000000000002", direction={"supersedes": "dec-0000000000000001", "supersede_reason": "new_evidence"})
        self.assertTrue(any(e.startswith("L1") for e in direction_log_errors([q, other])))      # other decision_key
        fwd = ex(decision_id="dec-0000000000000002", direction={"supersedes": "dec-0000000000000009", "supersede_reason": "new_evidence"})
        self.assertTrue(any(e.startswith("L1") for e in direction_log_errors([fwd])))
        a = ex(decision_id="dec-0000000000000001")
        h = ex(decision_id="dec-0000000000000002", decided_by="human", model_tier=None, chosen="json-first",
               direction={"resolution": "human_directed", "supersedes": "dec-0000000000000001", "supersede_reason": "human_answer"})
        self.assertTrue(any(e.startswith("L2") for e in direction_log_errors([a, h])))
        roll = ex(decision_id="dec-0000000000000002", chosen="json-first",
                  direction={"supersedes": "dec-0000000000000001", "supersede_reason": "rollback_criterion_met"})
        self.assertEqual(direction_log_errors([a, roll]), [])


class DecisionLogMapping(unittest.TestCase):
    """DIRECTION.md 'Mapping to the decision log': the reviewed schema is NOT edited; the proposed change is applied in memory."""

    def setUp(self):
        self.dl = schema_check.load_autonomy("decision-log.schema.json")
        self.dr = schema()

    def test_shared_fields_are_identical_copies(self):
        self.assertEqual(self.dr["required"], self.dl["required"] + ["direction"])
        for k, sub in self.dl["properties"].items():
            if k in ("kind", "options"):
                continue
            self.assertEqual(self.dr["properties"][k], sub, k)
        self.assertEqual(self.dr["properties"]["options"]["items"], self.dl["properties"]["options"]["items"])
        self.assertEqual(self.dr["properties"]["options"]["minItems"], 2)
        self.assertEqual(self.dr["properties"]["kind"], {"type": "string", "const": "direction"})

    def test_example_minus_extension_is_a_valid_decision_log_record(self):
        r = copy.deepcopy(EXAMPLE)
        del r["direction"]
        r["kind"] = "plan"
        self.assertEqual(schema_check.validate(r, self.dl), [])
        self.assertNotEqual(schema_check.validate(EXAMPLE, self.dl), [])         # today's reviewed schema refuses it

    def test_proposed_change_accepts_the_example(self):
        p = copy.deepcopy(self.dl)
        p["properties"]["kind"]["enum"].append("direction")
        p["properties"]["direction"] = dict(self.dr["properties"]["direction"], type=["object", "null"])
        # NOT added to `required`: records already in existing logs (no `direction` field) must keep verifying
        self.assertEqual(schema_check.validate(EXAMPLE, p), [])
        g = copy.deepcopy(EXAMPLE)
        g.update(kind="plan", direction=None)
        self.assertEqual(schema_check.validate(g, p), [])
        del g["direction"]
        self.assertEqual(schema_check.validate(g, p), [])


if __name__ == "__main__":
    unittest.main()
