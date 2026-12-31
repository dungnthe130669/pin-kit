"""The goal loop, first part of B7 (AUT-11): evidence check -> gather -> execute approved steps -> escalate or done.

Every choice here is made by code and written to the goal's decision log; the agent only proposes tool calls and performs those the
gate allows. There is no state of its own: a restart is a new `run_goal` over the same log and store. docs/autonomy/B7-DECISIONS.md
says what this does and does not enforce."""
import datetime as dt
import hashlib
import json
import os
import re

from core import autonomy_codes as codes, autonomy_gate, autonomy_policy, autonomy_roles, decision_log, evidence_store as es

MAX_STEPS = 16                  # plan steps per goal
MAX_KINDS = 8                   # required evidence kinds per goal
MAX_ATTEMPTS_PER_STEP = 2       # failed tries of one step, or of one gather strategy, counted from the log
GATHER_STRATEGIES = (("search_workdir", ("Glob", "Grep", "Read")), ("fetch_url", ("WebFetch",)))     # fixed order, with their tools

_ID_RX = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_CALL_KEYS = {"goal_id", "tool", "args"}
_HTTP_KEYS = {"kind", "status", "headers", "body"}
_GOAL_STEP = "goal"             # step_id of the goal-level outcome record


class _Fault(Exception):
    """The agent raised, or returned something of the wrong shape."""


def run_goal(plan, approved, agent, *, registry, store, log_dir, anchor, ctx, now):
    """Drive `plan` once. -> {"goal": done|waiting_on_human|not_done, "steps": {step_id: the same}, "condition": None|CONDITIONS}.

    `plan` = {goal_id, goal_text, manifest: {required: [{kind, satisfied_by?, max_age_days?}]}, research: step record|None,
    steps: [step record]}; `approved` = {step_id: step_digest taken from the APPROVED plan}. `agent.propose(request)` returns calls
    {goal_id, tool, args}; `agent.perform(call)` returns None, {kind} for a Read, or {kind, status, headers, body} for a WebFetch.
    A search goes to `agent.search(call, files, partial)` instead: search these files only; `partial` = some were withheld.
    Any error ends as not_done."""
    result = {"goal": "not_done", "steps": {}, "condition": None}
    try:
        _Run(plan, approved, agent, registry, store, log_dir, anchor, ctx, now).drive(result)
    except Exception:                                   # fail closed; BaseException (an interrupt) is not swallowed
        result["goal"] = "not_done"
    return result


def _tag(kind):
    """`kind` as the suffix of an option id. An id holds 64 characters and the longest prefix is "continue_without.", so a long
    kind is hashed. A kind has no "-", so a hashed tag never equals a kind."""
    if len("continue_without." + kind) <= 64:
        return kind
    return "h-" + hashlib.sha256(kind.encode()).hexdigest()[:32]


def _typed(got):
    """True iff every field the agent returned for a call has the type capture expects."""
    if not isinstance(got["kind"], str):
        return False
    if set(got) != _HTTP_KEYS:
        return True
    headers = got["headers"]
    return (type(got["status"]) is int and isinstance(got["body"], (bytes, bytearray)) and isinstance(headers, dict)
            and all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items()))


def _append(log_dir, goal_id, anchor, store, now, step_id, kind, options, chosen, reason, evidence_ids):
    """One decision of the loop. `options` = [(option_id, summary)]. An evidence id that does not resolve is refused (ValueError)."""
    ids = list(evidence_ids)
    body = {"goal_id": goal_id, "step_id": step_id, "kind": kind, "chosen": chosen, "reason": reason, "evidence_ids": ids,
            "options": [{"option_id": o, "summary": s, "reversible": True, "est_cost": None, "evidence_ids": ids}
                        for o, s in options],
            "decided_by": "rule", "gate_decision_id": None, "model_tier": None, "created_at": now}
    decision_log.append(log_dir, goal_id, lambda prev, seq: body, anchor, resolver=store)


def _check_plan(plan):
    """Refuse a plan the loop cannot bound or record. Nothing has run when this raises."""
    steps, required, research = plan["steps"], plan["manifest"]["required"], plan["research"]
    if not (isinstance(steps, list) and isinstance(required, list) and len(steps) <= MAX_STEPS and len(required) <= MAX_KINDS):
        raise ValueError("plan outside the loop bounds")
    ids = [s["step_id"] for s in steps + ([research] if research is not None else [])]
    if not all(isinstance(i, str) and _ID_RX.fullmatch(i) and i != _GOAL_STEP for i in ids) or len(set(ids)) != len(ids):
        raise ValueError("bad or repeated step_id")
    if len({r["kind"] for r in required}) != len(required):
        raise ValueError("repeated evidence kind")


class _Run:
    def __init__(self, plan, approved, agent, registry, store, log_dir, anchor, ctx, now):
        plan = json.loads(json.dumps(plan))             # the agent runs in this process: work from a copy
        _check_plan(plan)
        self.plan, self.goal_id, self.approved, self.agent = plan, plan["goal_id"], dict(approved), agent
        self.registry, self.store, self.log_dir, self.anchor = registry, store, log_dir, anchor
        self.ctx, self.now = ctx, now
        self.when = dt.datetime.strptime(now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        self.goal_ev = None

    # ---- log and store ----
    def clock(self):
        return self.when

    def healthy(self):
        """Raise unless the log (chain, checkpoint, citations) and the store verify and the agent could not replace them."""
        uid = self.ctx["agent"]
        if self.store.verify() or autonomy_gate.store_errors(self.store, uid) \
                or autonomy_gate.state_errors(self.log_dir, self.anchor, self.goal_id, uid):
            raise ValueError("log or store not usable")
        with decision_log.lock(self.log_dir, self.goal_id):
            decision_log.recover(self.log_dir, self.goal_id, self.anchor, self.store)
            if decision_log.verify(self.log_dir, self.goal_id, anchor=self.anchor, resolver=self.store):
                raise ValueError("log does not verify")

    def records(self):
        return decision_log.read(self.log_dir, self.goal_id)

    def record(self, step_id, kind, options, chosen, reason, new_ids=()):
        ids = [self.goal_ev] + sorted(set(new_ids) - {self.goal_ev})
        _append(self.log_dir, self.goal_id, self.anchor, self.store, self.now, step_id, kind, options, chosen, reason, ids)

    def open_questions(self):
        return autonomy_gate.open_questions(self.goal_id, log_dir=self.log_dir, anchor=self.anchor, evidence=self.store)

    # ---- the agent ----
    def propose(self, record, purpose, strategy, tools=None):
        turns = record["budget"]["max_turns"]
        request = {"goal_id": self.goal_id, "step_id": record["step_id"], "role_id": record["role_id"], "purpose": purpose,
                   "strategy": strategy}
        try:
            calls = json.loads(json.dumps(self.agent.propose(request), allow_nan=False))
        except Exception:
            raise _Fault()
        if not (isinstance(calls, list) and type(turns) is int and 0 < len(calls) <= turns):
            raise _Fault()
        for one in calls:
            if not (isinstance(one, dict) and set(one) == _CALL_KEYS and one["goal_id"] == self.goal_id
                    and isinstance(one["tool"], str) and isinstance(one["args"], dict)
                    and (tools is None or one["tool"] in tools)):
                raise _Fault()
        return calls

    def perform(self, one, decision):
        """Run one allowed call. -> evidence id or None. What is captured comes from the GATED call (its file or URL), never from
        a path or URL the agent's result names."""
        try:
            call = json.loads(json.dumps(one))
            tool = self.registry["aliases"].get(one["tool"], one["tool"])
            if self.registry["tools"][tool].get("confine", {}).get("op") == "search":
                files = autonomy_policy.search_file_list(decision, self.registry, self.ctx)
                got = self.agent.search(call, files, bool(decision["partial"])) if files else None
            else:
                got = self.agent.perform(call)
            if got is None:
                return None
            if one["tool"] == "Read" and set(got) == {"kind"} and _typed(got):
                root = os.path.realpath(self.ctx["workdir"])
                path = os.path.realpath(os.path.join(root, one["args"]["file_path"]))
                if os.path.commonpath([root, path]) != root:
                    raise _Fault()
                captured = es.capture_file(path, got["kind"], clock=self.clock)
            elif one["tool"] == "WebFetch" and set(got) == _HTTP_KEYS and _typed(got):
                captured = es.capture_http(one["args"]["url"], got["status"], got["headers"], got["body"], got["kind"],
                                           clock=self.clock)
            else:
                raise _Fault()
            return self.store.put(captured)["evidence_id"]
        except Exception:
            raise _Fault()

    def act(self, record, calls, performed=None):
        """Gate, then perform, each call in order. -> (done|waiting_on_human|not_done, new evidence ids). `performed` (plan steps
        only) = {progress key: evidence ids} from the log: a call logged at this position is skipped, and each one run is logged."""
        new = []
        sid = record["step_id"]
        digest = self.approved[sid]
        for at, one in enumerate(calls):
            if performed is not None:
                key = "call %d performed, step %s, call %s" % (at, digest, hashlib.sha256(
                    autonomy_policy.canonical(one).encode()).hexdigest())
                if key in performed:
                    new += performed[key]
                    continue
            decision = autonomy_roles.gate_step(one, record, digest, registry=self.registry, state=autonomy_gate.PERSISTED,
                                                log_dir=self.log_dir, anchor=self.anchor, ctx=self.ctx, now=self.now,
                                                evidence=self.store)[0]
            if decision["outcome"] != "allow":
                return ("waiting_on_human" if decision.get("wait_kind") == "human_gate" else "not_done"), new
            got = self.perform(one, decision)
            ids = [] if got is None else [got]
            new += ids
            if decision["reason_code"] == "human_approved":
                autonomy_gate.record_receipt_persisted(
                    self.goal_id, decision["execution_id"], "performed", log_dir=self.log_dir, anchor=self.anchor,
                    evidence=self.store, agent=self.ctx["agent"], now=self.now)
            if performed is not None:
                self.record(sid, "verify", [("performed", "the call ran and its result was accepted"),
                                            ("not_performed", "the call did not run")], "performed", key, ids)
        return "done", new

    # ---- evidence ----
    def missing(self, kind=None, extra=()):
        """Required kinds not satisfied by the manifest's ids plus the ids the loop's own verify records hold."""
        gathered = [i for r in self.records() if r["kind"] == "verify" and r["chosen"].startswith("gap_")
                    for i in r["evidence_ids"]] + list(extra)
        required = [dict(r, satisfied_by=list(r.get("satisfied_by") or ()) + gathered)
                    for r in self.plan["manifest"]["required"] if kind is None or r["kind"] == kind]
        return es.gaps({"required": required}, self.store, self.goal_id, self.when)

    def history(self, kind):
        """What the log says about research for `kind`: (attempts that ran, faults per strategy, ids cited before it started,
        whether the question was already recorded)."""
        attempts, faults, known, strategy, started, asked = [], {}, set(), None, False, False
        tag = _tag(kind)
        for r in self.records():
            what, _, suffix = r["chosen"].partition(".")
            if r["kind"] == "plan" and suffix == tag and what in dict(GATHER_STRATEGIES):
                strategy, started = what, True
            elif r["kind"] == "plan" and r["chosen"] == "escalate." + tag:
                asked = True
            elif r["kind"] == "verify" and suffix == tag and what in ("gap_open", "gap_closed"):
                attempts.append({"strategy": strategy, "for_kind": kind,
                                 "new_evidence_ids": [i for i in r["evidence_ids"] if i != self.goal_ev]})
            elif r["kind"] == "verify" and r["chosen"] == "not_run." + tag:
                faults[strategy] = faults.get(strategy, 0) + 1
            if not started:
                known.update(r["evidence_ids"])
        return attempts, faults, known, asked

    def gather(self, kind, strategy, tools, untried):
        """One strategy for one missing kind, then the gap is checked again. -> done|waiting_on_human|not_done."""
        record = self.plan["research"]
        sid, tag = record["step_id"], _tag(kind)
        self.record(sid, "plan", [(s + "." + tag, "gather with " + s) for s in untried], strategy + "." + tag,
                    "gap %s: first untried gather strategy in the fixed order" % kind)
        outcome, new = "not_done", []
        if sid in self.approved:
            try:
                purpose = es.role_purpose("research_kind", self.plan["goal_text"], kind)
                outcome, new = self.act(record, self.propose(record, purpose, strategy, tools))
            except _Fault:
                pass
        self.healthy()
        options = [(v + "." + tag, text) for v, text in (("gap_closed", "the kind is now satisfied"),
                                                          ("gap_open", "the kind is still missing"),
                                                          ("parked", "a call waits on a person"),
                                                          ("not_run", "the strategy did not complete"))]
        if outcome == "waiting_on_human":               # not a failed try: the strategy stays eligible for the answer
            self.record(sid, "verify", options, "parked." + tag, "a call waits on a person")
            return outcome
        if outcome != "done":
            self.record(sid, "verify", options, "not_run." + tag, "a call was refused, or the agent failed")
            return outcome
        closed = not self.missing(kind, extra=new)
        self.record(sid, "verify", options, ("gap_closed." if closed else "gap_open.") + tag,
                    "checked the store for the kind after the strategy ran", new)
        return outcome

    def research(self, kind):
        """Try each strategy not yet run. -> set of {"parked", "failed", "spent", "exhausted"}."""
        fired = set()
        for strategy, tools in GATHER_STRATEGIES:
            if not self.missing(kind):
                return fired
            if self.plan["research"] is None:
                return {"failed"}
            attempts, faults, _, _ = self.history(kind)
            ran = {a["strategy"] for a in attempts}
            if strategy in ran or faults.get(strategy, 0) >= MAX_ATTEMPTS_PER_STEP:
                continue
            outcome = self.gather(kind, strategy, tools, [s for s, _ in GATHER_STRATEGIES if s not in ran])
            if outcome != "done":
                fired.add("parked" if outcome == "waiting_on_human" else "failed")
        if not self.missing(kind):
            return set()                                # a later strategy closed what an earlier fault left open
        attempts, faults, known, asked = self.history(kind)
        if codes.research_exhausted(attempts, kind, self.store.kind_of, known_ids=known):
            if not asked:
                question = es.escalation_question("evidence_gap", [self.goal_ev], kind)
                self.record(self.plan["research"]["step_id"], "plan",
                            [("escalate." + _tag(kind), "ask a person for a source"),
                             ("continue_without." + _tag(kind), "proceed without the required kind")],
                            "escalate." + _tag(kind), "research_exhausted: " + question)
            return fired | {"exhausted"}
        if any(n >= MAX_ATTEMPTS_PER_STEP for n in faults.values()):
            fired.add("spent")
        return fired or {"failed"}                      # open, but not shown exhausted (e.g. gathered evidence went stale)

    # ---- steps ----
    def run_step(self, record):
        """-> (done|waiting_on_human|not_done, failed too often)."""
        sid = record["step_id"]
        options = [("done", "every call was allowed and performed"), ("not_done", "a call was refused or the agent failed"),
                   ("refused", "the approved plan holds no digest matching this step")]
        digest = self.approved.get(sid)
        if digest is None or digest != autonomy_roles.step_digest(record):
            self.record(sid, "verify", options, "refused", dict(options)["refused"])
            return "not_done", False
        bound = "; approved step " + digest             # ends the reason of this step's done and not_done records
        logged = [r for r in self.records() if r["kind"] == "verify" and r["step_id"] == sid]
        mine = [r["chosen"] for r in logged if r["reason"].endswith(bound)]
        if "done" in mine:
            return "done", False
        if mine.count("not_done") >= MAX_ATTEMPTS_PER_STEP:
            return "not_done", True
        performed = {r["reason"]: r["evidence_ids"][1:] for r in logged if r["chosen"] == "performed"}
        try:
            purpose = es.role_purpose("implement_step", self.plan["goal_text"])
            outcome, new = self.act(record, self.propose(record, purpose, None), performed)
        except _Fault:
            outcome, new = "not_done", []
        self.healthy()
        if outcome == "waiting_on_human":
            return outcome, False                       # the gate's own record holds the question
        self.record(sid, "verify", options, outcome, dict(options)[outcome] + bound, new)
        return outcome, outcome == "not_done" and mine.count("not_done") + 1 >= MAX_ATTEMPTS_PER_STEP

    def drive(self, result):
        steps = self.plan["steps"]
        result["steps"] = {s["step_id"]: "not_done" for s in steps}
        self.healthy()
        self.goal_ev = self.store.put(es.capture_run_output(
            self.store, self.goal_id, "goal", self.plan["goal_text"].encode("utf-8"), "goal", clock=self.clock))["evidence_id"]
        fired, failed, waiting = set(), False, False
        for kind in sorted(r["kind"] for r in self.plan["manifest"]["required"]):
            self.healthy()
            got = self.research(kind)
            failed |= bool(got & {"failed", "spent"})
            waiting |= bool(got & {"parked", "exhausted"})
            fired |= {c for flag, c in (("parked", "rule_hit"), ("spent", "repeated_failure"),
                                        ("exhausted", "evidence_gap_unresolvable")) if flag in got}
        for record in steps:
            self.healthy()
            outcome, too_often = self.run_step(record)
            result["steps"][record["step_id"]] = outcome
            failed |= outcome == "not_done"
            waiting |= outcome == "waiting_on_human"
            if outcome == "waiting_on_human":
                fired.add("rule_hit")
            if too_often:
                fired.add("repeated_failure")
        self.healthy()
        if failed:
            goal = "not_done"
        elif waiting or self.open_questions() or self.missing():
            goal = "waiting_on_human"
        else:
            goal = "done"
        if goal == "waiting_on_human":                  # also a question no step or strategy of this run parked on
            fired |= {q["condition"] for q in self.open_questions()}
        last = [r["chosen"] for r in self.records() if r["step_id"] == _GOAL_STEP]
        if last[-1:] != ["goal_" + goal]:
            self.record(_GOAL_STEP, "verify",
                        [("goal_done", "every step done, no gap, no open question"),
                         ("goal_waiting_on_human", "nothing failed and a person has to answer"),
                         ("goal_not_done", "something failed or was refused")],
                        "goal_" + goal, "outcome of the steps, the required kinds and the open questions")
        result["goal"], result["condition"] = goal, None if goal == "done" else codes.pick_condition(fired)
