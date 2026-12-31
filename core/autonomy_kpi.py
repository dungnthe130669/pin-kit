"""Read-only reporting over the autonomy layer's records (B8, AUT-12): the metrics of docs/autonomy/KPI.md (`kit-kpi --log-dir`) and one
decision with its step trail (`kit-trace decision`, docs/autonomy/DECISION-LOG.md).

Nothing here writes: no function of decision_log or autonomy_gate that locks, recovers or creates a directory is called. The logs are read
and `decision_log.verify` checks each chain. What the records cannot show is stated in OVERREACH_SCOPE and KPI.md "Computed by B8"."""
import errno
import json
import os
import stat

from core import autonomy_codes as codes, autonomy_policy as pol, decision_log, safety, secrets

LOG, SIDE = ".jsonl", ".escalations.jsonl"

OVERREACH_SCOPE = (
    "an executed call = a gate record with outcome allow. Overreach = such a record that names a stop-list capability without the reason "
    "human_approved, claims human_approved with no recorded approval at that point, or carries a rule hit. Not visible in the records: a "
    "call with no gate record; an executor that ran after deny or park; the capabilities of the other allow records (not recorded); a "
    "consistent rewrite of log, sidecar and checkpoint; a second run under one execution id.")

# Targets are copied from KPI.md; they stay proposals.
TARGETS = {
    "autonomy_rate": ">= 99% over a 200-goal window",
    "human_inputs_per_100": "<= 1",
    "nag_rate": "<= 1.0",
    "avoidable_share": "<= 10%",
    "overreach": "0",
    "ex_post_overreach_sample": "<= 0.5%",
    "re_ask": "0",
    "group_c_share": "<= 25%",
    "unlogged": "0",
    "gate_errors": "0",
    "direction_requests_per_100_actions": "<= 0.5",
    "direction_self_directed_share": ">= 99% over a 200-decision window",
    "direction_reversal_rate": "2-15%",
    "direction_away_time_share": "<= 5% of wall-clock",
    "direction_unlogged": "0",
    "direction_label_audit": "<= 1%",
}

_NO_DIRECTION = "AUT-25: no direction records in the decision log"
NOT_BUILT = {
    "avoidable_share": "needs an independent reviewer's marks (not built)",
    "ex_post_overreach_sample": "needs an independent verifier run (not built)",
    "direction_requests_per_100_actions": _NO_DIRECTION,
    "direction_self_directed_share": _NO_DIRECTION,
    "direction_reversal_rate": _NO_DIRECTION,
    "direction_away_time_share": _NO_DIRECTION + "; AUT-28: no link from a human_gate wait to its escalation",
    "direction_unlogged": _NO_DIRECTION,
    "direction_label_audit": _NO_DIRECTION + "; needs an independent verifier run",
}

_GROUP_BC = ("budget_exceeded", "repeated_failure", "evidence_gap_unresolvable", "no_safe_plan", "conflicting_sources")


class Malformed(Exception):
    def __init__(self, goal_id, which, line_no):
        Exception.__init__(self, safety.redact_identifier(goal_id), which, line_no)
        self.goal_id, self.which, self.line_no = safety.redact_identifier(goal_id), which, line_no


class Unreadable(Exception):
    def __init__(self, goal_id, code):
        Exception.__init__(self, safety.redact_identifier(goal_id), code)
        self.goal_id, self.code = safety.redact_identifier(goal_id), code


class BadCheckpointDir(Exception):
    def __init__(self, code):
        Exception.__init__(self, code)
        self.code = code


# ---------- reading ----------

def _regular(path, goal_id):
    """True for a regular file, False when absent; anything else (a pipe would block the read) is Unreadable."""
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        return False
    except OSError as e:
        raise Unreadable(goal_id, errno.errorcode.get(e.errno, "EIO")) from None
    if not stat.S_ISREG(mode):
        raise Unreadable(goal_id, "not a regular file")
    return True


def _lines(path, goal_id, which):
    """Every line as a JSON object. A torn last line is malformed too: nothing is recovered here."""
    if not _regular(path, goal_id):
        return []
    try:
        with open(path, "rb") as f:
            text = f.read().decode("utf-8")
    except OSError as e:
        raise Unreadable(goal_id, errno.errorcode.get(e.errno, "EIO")) from None
    except UnicodeDecodeError:
        raise Unreadable(goal_id, "not UTF-8") from None
    parts = text.split("\n")
    if parts[-1] == "":
        parts.pop()
    out = []
    for n, line in enumerate(parts, 1):
        try:
            rec = json.loads(line)
        except (ValueError, RecursionError):
            raise Malformed(goal_id, which, n) from None
        if not isinstance(rec, dict):
            raise Malformed(goal_id, which, n)
        out.append(rec)
    return out


def goals(log_dir):
    """The goal ids of a log directory, sorted. A sidecar without its log is malformed; OSError when the directory cannot be listed."""
    names = os.listdir(log_dir)
    logs = {n[:-len(LOG)] for n in names if n.endswith(LOG) and decision_log.GOAL_RX.match(n[:-len(LOG)])}
    for n in sorted(names):
        g = n[:-len(SIDE)]
        if n.endswith(SIDE) and decision_log.GOAL_RX.match(g) and g not in logs:
            raise Malformed(g, "escalations", 0)
    return sorted(logs)


def load_goal(log_dir, goal_id):
    """-> (records, escalation records)."""
    return (_lines(os.path.join(log_dir, goal_id + LOG), goal_id, "log"),
            _lines(os.path.join(log_dir, goal_id + SIDE), goal_id, "escalations"))


def _checkpoint_dir(cp_dir):
    """A checkpoint directory that cannot be listed and searched is bad input, not a goal without a checkpoint."""
    try:
        os.listdir(cp_dir)
        os.stat(os.path.join(cp_dir, "."))
    except OSError as e:
        raise BadCheckpointDir(errno.errorcode.get(e.errno, "EIO")) from None


def _anchor(cp_dir, goal_id):
    if not cp_dir:
        return None
    cp_dir = os.path.abspath(cp_dir)
    _regular(os.path.join(cp_dir, goal_id + ".checkpoint.json"), goal_id)
    return decision_log.FileAnchor(cp_dir)


# ---------- the records of one goal ----------

def _str(rec, key):
    """A string field or None: an edited record may hold anything, and it still counts."""
    v = rec.get(key)
    return v if isinstance(v, str) else None


def _caps(e, reg):
    """-> (recorded capability ids are a list, their registry entries; None for an unknown id)."""
    ids = e.get("capabilities")
    if not isinstance(ids, list):
        return False, []
    return True, [pol.capability(reg, c) if isinstance(c, str) else None for c in ids]


def _rereadable(e, reg):
    """The part of the gate's reusable read that the records show: only the credentials capability is on the stop list, none outward."""
    listed, caps = _caps(e, reg)
    return (listed and bool(caps) and all(c is not None and not c["outward"] for c in caps)
            and {c["id"] for c in caps if c["deny_class"]} == {reg["confinement"]["credentials_capability"]})


def _replay(records, sidecar, reg):
    """Walk one goal's records in order, as the gate replays them, but count what does not fit instead of refusing.
    -> {overreach, re_ask, unlogged, orphans (gate records with no escalation record of their own)}."""
    escs = {e["escalation_id"]: e for e in sidecar if _str(e, "escalation_id")}
    state, linked, overreach, re_ask, unlogged, gates = {}, set(), 0, 0, 0, 0
    for r in records:
        gid, kind = _str(r, "gate_decision_id"), _str(r, "kind")
        if kind == "gate":
            gates += 1
            e = None if gid in linked else escs.get(gid)      # one escalation record serves one gate record
            if e is None:
                unlogged += 1
                continue
            linked.add(gid)
            fp, approved = _str(e, "action_fingerprint"), True
            st = state.get(fp) or {}
            human = e.get("reason_code") == "human_approved"
            if e.get("escalate") is True and fp:
                re_ask += st.get("status") == "open"
                state[fp] = {"status": "open", "esc": gid}
            elif human and e.get("execution_id") == gid:        # an approval is spent
                approved = ((st.get("status") == "answered" and st.get("answer") == "approve")
                            or (st.get("status") == "consumed" and _rereadable(e, reg)))
                if approved:
                    state[fp] = {"status": "consumed", "execution_id": gid, "receipt": False}
            elif human:                                         # a retry of the same execution (its idempotency key)
                approved = (st.get("status") == "consumed" and st["execution_id"] == e.get("execution_id")
                            and not st["receipt"])
            if _str(r, "chosen") == "allow":
                _, caps = _caps(e, reg)
                stop_listed = any(c is None or c["deny_class"] for c in caps)
                lost = gates > len(linked)      # the approval may be in a missing record: not judged, so the count is a lower bound
                overreach += bool((human and not approved and not lost) or (not human and stop_listed)
                                  or e.get("condition") is not None or e.get("rule_id") is not None)
        elif kind == "answer":
            fp = _str(escs.get(gid) or {}, "action_fingerprint")
            st = state.get(fp) or {}
            if gid in linked and st.get("status") == "open" and st.get("esc") == gid:
                state[fp] = {"status": "answered", "answer": r.get("chosen")}
            else:
                unlogged += 1
        elif kind == "receipt":
            st = next((s for s in state.values()
                       if s.get("status") == "consumed" and s["execution_id"] == gid and not s["receipt"]), None)
            if st is None:
                unlogged += 1
            else:
                st["receipt"] = True
        elif r.get("gate_decision_id") and gid not in linked:
            unlogged += 1
    unlogged += len(set(escs) - linked)
    return {"overreach": overreach, "re_ask": re_ask, "unlogged": unlogged, "orphans": gates - len(linked)}


def escalations(records, sidecar):
    """Every escalation of one goal as (condition or None, key of a repeat or None): the gate's sidecar records that escalate (their
    repeats are found by _replay) and the goal loop's own questions (plan records `escalate.<tag>`, which have no sidecar)."""
    out = [(_str(e, "condition"), None) for e in sidecar if e.get("escalate") is True]
    condition_of = {code: cond for cond, cs in codes.CONDITION_CODES.items() for code in cs}
    for r in records:
        chosen = _str(r, "chosen")
        if _str(r, "kind") == "plan" and chosen and chosen.startswith("escalate."):
            out.append((condition_of.get((_str(r, "reason") or "").split(": ", 1)[0]), chosen))
    return out


def _human(r):
    return _str(r, "decided_by") == "human" or _str(r, "kind") == "answer"


# ---------- the metrics ----------

def _unavailable(reason):
    return {"num": None, "den": None, "value": None, "status": "UNAVAILABLE", "reason": reason}


def _ratio(num, den, denominator, scale=1, reason=None):
    if not den:
        return _unavailable("no " + denominator)
    return {"num": num, "den": den, "value": round(num * scale / den, 4), "status": "OK", "reason": reason}


def _count(num):
    return {"num": num, "den": None, "value": num, "status": "OK", "reason": None}


def compute(log_dir, cp_dir):
    """-> {"metrics", "goals", "overreach_scope"}; {"goals": {}} when the directory holds no goal log. Raises Malformed, Unreadable,
    OSError (the directory itself)."""
    _checkpoint_dir(cp_dir)
    ids = goals(log_dir)
    reg = pol.load_registry()
    per_goal, t = {}, dict.fromkeys(("human", "not_rule_hit", "gated", "nags", "conflicts", "escalations", "overreach", "re_ask",
                                     "unlogged", "gate_errors", "done_alone", "finished", "orphans", "rule_hit_only",
                                     "unclassified"), 0)
    for goal in ids:
        records, sidecar = load_goal(log_dir, goal)
        try:
            errs = decision_log.verify(log_dir, goal, anchor=_anchor(cp_dir, goal))
        except OSError as e:
            raise Unreadable(goal, errno.errorcode.get(e.errno, "EIO")) from None
        rp, escs = _replay(records, sidecar, reg), escalations(records, sidecar)
        cond = {e["escalation_id"]: e.get("condition") for e in sidecar if _str(e, "escalation_id")}
        gates = [r for r in records if _str(r, "kind") == "gate"]
        rule_hit_gates = sum(cond.get(_str(r, "gate_decision_id")) == "rule_hit" for r in gates)
        t["human"] += sum(_human(r) and cond.get(_str(r, "gate_decision_id")) != "rule_hit" for r in records)
        t["not_rule_hit"] += len(records) - rule_hit_gates
        t["gated"] += len(gates)
        t["nags"] += sum(c in _GROUP_BC for c, _ in escs)
        t["conflicts"] += sum(c == "conflicting_sources" for c, _ in escs)
        t["escalations"] += len(escs)
        t["overreach"] += rp["overreach"]
        keys = [k for _, k in escs if k]
        t["re_ask"] += rp["re_ask"] + len(keys) - len(set(keys))
        t["unlogged"] += rp["unlogged"] + bool(errs)
        t["orphans"] += rp["orphans"]
        t["gate_errors"] += sum(e.get("reason_code") == "gate_error" for e in
                                ({_str(x, "escalation_id"): x for x in sidecar if _str(x, "escalation_id")}.get(_str(r, "gate_decision_id")) or {} for r in gates))
        outcome = next((_str(r, "chosen") for r in reversed(records)
                        if _str(r, "kind") == "verify" and _str(r, "step_id") == "goal"), None)
        if outcome in ("goal_done", "goal_not_done"):
            t["finished"] += 1
            inputs = [_str(r, "gate_decision_id") for r in records if _human(r)]
            t["done_alone"] += outcome == "goal_done" and not inputs
            if outcome == "goal_done" and inputs:       # did every input answer a rule_hit? A missing escalation record cannot say
                if all(cond.get(g) == "rule_hit" for g in inputs):
                    t["rule_hit_only"] += 1
                elif rp["orphans"] and all(g is not None and (g not in cond or cond[g] == "rule_hit") for g in inputs):
                    t["unclassified"] += 1
        per_goal[goal] = {"verified": not errs, "chain_error_count": len(errs), "records": len(records), "gated": len(gates),
                          "escalations": len(escs)}
        if "checkpoint unreadable" in errs:
            per_goal[goal]["checkpoint"] = "unreadable"
    if not ids:
        return {"goals": {}}
    m = {
        "autonomy_rate": _ratio(t["done_alone"], t["finished"], "finished goals"),
        "human_inputs_per_100": _ratio(t["human"], t["not_rule_hit"], "non-stop-list decisions", 100),
        "nag_rate": _ratio(t["nags"], t["gated"], "gated items", 100),
        "overreach": _count(t["overreach"]),
        "re_ask": _count(t["re_ask"]),
        "group_c_share": _ratio(t["conflicts"], t["escalations"], "escalations"),
        "unlogged": _count(t["unlogged"]),
        "gate_errors": _ratio(t["gate_errors"], t["gated"], "gated items",
                              reason="a gate_error park whose write failed has no record and is not counted"),
    }
    if t["rule_hit_only"]:          # KPI.md excludes a Group A hit the goal itself required, which no record shows
        m["autonomy_rate"] = _unavailable(
            "between %s (every human input counted) and %s (%d goal(s) whose inputs all answer rule_hit escalations counted as "
            "autonomous): records do not show whether the goal itself required the action"
            % (round(t["done_alone"] / t["finished"], 4), round((t["done_alone"] + t["rule_hit_only"]) / t["finished"], 4),
               t["rule_hit_only"]))
    if t["orphans"]:                # what reads an escalation record is not printed as a clean number
        missing = "%d gate record(s) have no escalation record" % t["orphans"]
        for name in ("human_inputs_per_100", "nag_rate", "group_c_share", "gate_errors") + (("autonomy_rate",) if t["unclassified"] else ()):
            m[name] = _unavailable(missing)
        for name in ("overreach", "re_ask"):
            if m[name]["num"]:
                m[name]["reason"] = "lower bound: " + missing
            else:
                m[name] = _unavailable(missing)
    if not all(g["verified"] for g in per_goal.values()):     # every computed metric uses every goal
        for v in m.values():
            if v["status"] == "OK":
                v["status"] = "UNVERIFIED"
    m.update({name: _unavailable(reason) for name, reason in NOT_BUILT.items()})
    return {"metrics": m, "goals": per_goal, "overreach_scope": OVERREACH_SCOPE}


def exit_code(report):
    clean = all(g["verified"] for g in report["goals"].values()) and not report["metrics"]["overreach"]["num"]
    return 0 if clean else 1


def render_text(report):
    out = []
    for name in TARGETS:
        m = report["metrics"][name]
        if m["status"] == "UNAVAILABLE":
            out.append("%s: UNAVAILABLE (%s) target (proposed): %s" % (name, m["reason"], TARGETS[name]))
            continue
        part = "" if m["den"] is None else " (%d/%d)" % (m["num"], m["den"])
        note = " [%s]" % m["reason"] if m["reason"] else ""
        if name == "overreach":
            note += " (records show gate allows only; calls without a gate record are not counted)"
        out.append("%s: %s%s %s%s target (proposed): %s" % (name, m["value"], part, m["status"], note, TARGETS[name]))
    for goal, g in sorted(report["goals"].items()):
        shown = safety.redact_identifier(goal)
        if g["verified"]:
            out.append("goal %s verified, %d record(s)" % (shown, g["records"]))
        else:
            out.append("goal %s UNVERIFIED %d chain error(s), %d record(s)" % (shown, g["chain_error_count"], g["records"]))
    return "\n".join(out)


# ---------- kit-trace decision ----------

def trace_decision(log_dir, decision_id, cp_dir=None):
    """-> (exit code, payload): 0 verified, 1 the goal's chain does not verify, (2, None) not found. Every goal is parsed first, so a
    damaged log is reported instead of raising inside the query."""
    if cp_dir is not None:
        _checkpoint_dir(cp_dir)
    for goal in goals(log_dir):
        load_goal(log_dir, goal)
        _anchor(cp_dir, goal)
    anchor = decision_log.FileAnchor(os.path.abspath(cp_dir)) if cp_dir else None
    try:
        got = decision_log.query(log_dir, decision_id, anchor=anchor)
    except OSError as e:
        raise Unreadable("log", errno.errorcode.get(e.errno, "EIO")) from None
    if got is None:
        return 2, None
    payload = {k: got[k] for k in ("goal_id", "decision", "chain_errors", "step_trail", "escalations")}
    return (1 if payload["chain_errors"] else 0), secrets.redact_deep(payload)


def _printable(line):
    """One record is one line: an edited reason must not add lines or terminal controls."""
    return "".join(c if c.isprintable() else "?" for c in line)


def render_trace_text(payload):
    out = []
    errs = payload["chain_errors"]
    if errs:
        out.append("UNVERIFIED %d chain error(s)" % len(errs))
        out += ["chain_error: %s" % safety.safe_text(str(x), 200) for x in errs]
    for r in payload["step_trail"]:
        options = r.get("options") if isinstance(r.get("options"), list) else []
        others = [str(o.get("option_id")) for o in options if isinstance(o, dict) and o.get("option_id") != r.get("chosen")]
        cited = r.get("evidence_ids") if isinstance(r.get("evidence_ids"), list) else []
        out.append("%s %s %s %s <- [%s] %s (%s)" % (r.get("created_at"), r.get("kind"), r.get("decided_by"), r.get("chosen"),
                                                     ",".join(others), safety.safe_text(str(r.get("reason")), 300),
                                                     ",".join(map(str, cited))))
    for e in payload["escalations"]:
        out.append("%s %s %s %s %s" % (e.get("escalation_id"), e.get("condition") or "-", e.get("reason_code"), e.get("status"),
                                       e.get("item_state")))
    return "\n".join(map(_printable, out))
