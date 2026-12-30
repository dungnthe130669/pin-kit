"""Autonomy layer B2: the gate. decide(call, grants, registry, gate_state, ctx) is deterministic (it reads the filesystem only to resolve
and hash the call's own targets, autonomy_policy.confine); gate(...) wraps it and writes the decision log (core/decision_log.py) plus the
escalation record. `ctx` is the TRUSTED execution context {executor, workdir, roots} supplied by the adapter, never by tool arguments.
gate() also takes the goal's evidence store (H1, docs/autonomy/H1-DECISIONS.md): an escalation's action descriptor is stored there and
cited by its content-hash id, every cited id must resolve at write time, the store root is a protected resource, and a store the agent
can write (or any store error) parks `gate_error`. decide() never reads evidence: no cited id can change a decision.

Order inside decide (docs/autonomy/ESCALATION.md, B0B-DECISIONS.md D1):
  0. a deployment the gate cannot trust (autonomy_policy.deployment_check: installation inside/writable by the agent, no separate uid,
     no agent identity; docs/autonomy/B0F-DECISIONS.md F1, DEPLOYMENT.md) -> park `gate_error`: the gate refuses to decide at all
  1. invalid registry, malformed call, unsupported argument, unresolvable path, undeclared ctx field -> park `gate_error`
  2. unknown tool -> deny `no_capability` (the planner replans; no human)
  2a. a search whose walk exceeded search_max_files or the confine budget -> deny `search_too_large` (B0H #13; narrow the path)
  3. any capability (stop-list ones included) outside the step's grant -> deny `outside_grant`: an approval never stands in for a grant
  3a. a descriptor string longer than ACTION_TEXT_MAX -> deny `action_too_large` (B0D D3)
  3b. raw shell that no declared executable profile binds -> deny `unbindable_action` (B0C E2, B0D D0)
  4. a capability with a deny_class -> the gate entry for (goal_id, fingerprint) decides (an entry counts only if its stored
     `capabilities` equal the set computed now, B0F F3; otherwise an approval or a consumed/open entry is void and the action is asked
     again, gate() re-opening the entry with the new set (B0G #10), while a reject stands for a superset or an unknown stored set, B0G #9):
     an unconsumed `approve` allows ONCE (`human_approved`, consumed by gate(); a retry needs idempotency_key == execution_id and no
     receipt; a consumed READ whose only stop-list capability is `credentials` and whose inputs are content-bound allows again, B0G #1 a),
     `reject` denies, an open or any other entry parks without a new question (`gate_open`), no entry escalates `rule_hit` with
     reason_code = that deny_class
  5. otherwise allow `within_policy` (a gate entry never matters for an action that needs no approval)
The fingerprint is the sha256 of the execution descriptor (tool class, args, the whole canonical ctx, cwd, policy revision, input content), so a
registry edit, another cwd or a changed script never matches an old approval. Any exception anywhere in gate(), including the gate-state
update, -> park `gate_error` (FAIL CLOSED). This is the opposite of the host-safety hooks (P2 fail-open): a hook must never block the host,
the autonomy gate must never let an unclassified action through."""
import datetime
import hashlib
import json
import os

from core import autonomy_check, autonomy_codes as codes, autonomy_policy as pol, decision_log, evidence_store

_COND_OF = {c: cond for cond, cs in codes.CONDITION_CODES.items() for c in cs}
QUESTION_MAX = 1000
QUESTION_NAMES_MAX = 500     # argument names (header names) of one action, as the question shows them; more -> deny action_too_large
_MISSING = object()
ESCALATION_IDS_MAX = 64         # escalation.schema.json evidence_ids maxItems (H1C-DECISIONS.md C5 #6: checked before the put)


def _result(code, rule_id=None, fp=None, caps=(), action=None, execution_id=None, consume=False, inputs=(), excludes=(),
            search_targets=(), search_reals=(), exclude_counts=None):
    return {"inputs": list(inputs), "excludes": list(excludes), "partial": bool(excludes), "search_targets": list(search_targets),
            "search_reals": list(search_reals), "exclude_counts": dict(exclude_counts or {}),
            "outcome": codes.OUTCOME_OF[code], "escalate": code in _COND_OF, "condition": _COND_OF.get(code), "reason_code": code,
            "rule_id": rule_id, "fingerprint": fp, "capabilities": sorted(caps), "action": action, "execution_id": execution_id,
            "consume": consume}


def _decide(call, grants, reg, gate_state, ctx):
    goal = call.get("goal_id")
    if not (isinstance(goal, str) and decision_log.GOAL_RX.match(goal)):
        raise ValueError("tool call needs a valid goal_id")
    if pol.registry_errors(reg):
        raise ValueError("invalid capability registry")
    if pol.deployment_check(ctx):              # B0F F1: an installation the agent can write is not a gate; refuse to decide
        raise ValueError("deployment check failed")
    grants = frozenset(grants)
    caps, desc, fp = pol.analyze(call, reg, ctx)
    action = pol.display(desc)

    def res(code, rule_id=None, **kw):
        return _result(code, rule_id, fp, caps, action, inputs=desc["inputs"], excludes=desc.get("excludes", ()),
                       search_targets=desc.get("search_targets", ()), search_reals=desc.get("search_reals", ()),
                       exclude_counts=desc.get("exclude_counts"), **kw)
    if pol.NO_CAPABILITY in caps:
        return res("no_capability")
    if desc.get("search_too_large"):           # B0H #13: the walk did not finish, so the capability set is incomplete: deny, replan
        return res("search_too_large")
    if caps - grants:
        return res("outside_grant")
    if pol.too_large(desc):                    # cannot be shown or audited in full (B0D D3): refused before any approval lookup
        return res("action_too_large")
    if desc.get("bindable") is False:          # raw shell no declared profile binds (B0C E2, B0D D0): refused, never asked
        return res("unbindable_action")
    deny = {c: pol.capability(reg, c)["deny_class"] for c in caps}
    hits = sorted((c for c in caps if deny[c]), key=lambda c: (c != pol.UNBOUNDED, codes.RULE_CLASSES.index(deny[c]), c))
    if not hits:
        return res("within_policy")
    if len(_names((action or {}).get("args"))) > QUESTION_NAMES_MAX:     # an approval question could not show them: never asked
        return res("action_too_large")
    st = gate_state.get((goal, fp))
    stored = st.get("capabilities") if isinstance(st, dict) else None
    if isinstance(st, dict) and stored != sorted(caps) and (st.get("status") != "open" or isinstance(stored, list)):
        if st.get("status") == "answered" and st.get("answer") == "reject":
            # B0G #9: a reject stands for a superset (or an unknown stored set): only a different action voids it
            if not (isinstance(stored, list) and all(isinstance(x, str) for x in stored)) or set(stored) <= set(caps):
                return res("human_rejected")
        st = None                              # B0F F3: another capability set -> void and ask again; B0G #10: an OPEN entry too
    if isinstance(st, dict):               # (gate() re-opens it with the new set and a new escalation id: asked once, no ping-pong)
        if st.get("status") == "answered" and st.get("answer") == "approve":
            return res("human_approved", consume=True)
        if st.get("status") == "answered" and st.get("answer") == "reject":
            return res("human_rejected")
        if st.get("status") == "consumed":
            key = call.get("idempotency_key")
            if st.get("receipt") is None and isinstance(key, str) and key and key == st.get("execution_id"):
                return res("human_approved", execution_id=key)                          # retry of the SAME execution
            if _reusable_read(reg, desc, caps, deny):
                return res("human_approved", consume=True)                              # B0G #1 a): identical bytes, read-only
            st = None                                                                           # a new execution: ask again
    if st is not None:
        return res("gate_open")
    return res(deny[hits[0]], "deny." + hits[0])


def _reusable_read(reg, desc, caps, deny):
    """B0G #1 a): a consumed approval may be used again only for a READ whose capabilities are all non-outward and whose only stop-list
    capability is `credentials`, with every input bound by content hash (the fingerprint then changes with any byte of the file)."""
    cf = (reg["tools"].get(desc["tool"]) or {}).get("confine") or {}
    cred = reg["confinement"]["credentials_capability"]
    return (cf.get("op") == "read" and bool(desc["inputs"]) and all(i.get("sha256") for i in desc["inputs"])
            and all(not pol.capability(reg, c)["outward"] for c in caps) and {c for c in caps if deny[c]} == {cred})


def decide(call, grants, registry, gate_state, ctx=None):
    """Gate decision -> {outcome allow|deny|park, escalate, condition, reason_code, rule_id, fingerprint, capabilities, action,
    execution_id, consume, inputs, excludes, partial, search_targets, search_reals, exclude_counts}. `inputs` are the raw checked targets for
    open_checked (B0C E1); `excludes`/`search_targets`/`search_reals` (B0I #10) feed the search executor (search_admits,
    search_file_list); `partial` is True when a search excludes anything, and the executor must tell the agent so (B0H #1), with the
    reason counts `exclude_counts` (B0K #7: per class secret/outside/unreadable/pruned, no path). Never raises: any internal error is a park `gate_error`."""
    try:
        return _decide(call, grants, registry, gate_state, ctx)
    except Exception:  # noqa: BLE001 - fail closed on ANY internal error
        return _result("gate_error")


def _names(args):
    """The argument names an approver must see in full, JSON-escaped: every key of a nested object, and a top-level key over 64
    characters. -> "" when there are none."""
    found, todo = set(), [(args, True)]
    while todo:
        o, top = todo.pop()
        if isinstance(o, dict):
            found.update(k for k in o if not top or len(k) > 64)
            todo.extend((v, False) for v in o.values())
        elif isinstance(o, list):
            todo.extend((v, False) for v in o)
    return json.dumps(sorted(found), ensure_ascii=True) if found else ""


def _question(d, item_id):
    """Template + ids + the stored action as JSON-escaped, explicitly untrusted data: the human sees WHAT they approve (tool, cwd, args),
    and no raw newline or control character from an argument reaches the question (B0B-DECISIONS.md D4). B0H #10: a search states how
    many paths it excludes; the list itself is in the record field `action.excludes`. B0K #7: and how many per class (secret, outside,
    unreadable, pruned), never an excluded path."""
    a = d["action"] or {}
    shown = json.dumps({"tool": a.get("tool"), "cwd": a.get("cwd"), "args": a.get("args")}, sort_keys=True, ensure_ascii=True)
    # trunc-ok: ids only: short id prefixes in a templated question
    item, fp = item_id[:80], (d["fingerprint"] or "")[:12]
    head = ("Item %s needs a stop-list action (%s, %s). Approve or reject this exact action (fingerprint %s)? "
            "Independent work continues meanwhile. " % (item, d["rule_id"], d["reason_code"], fp))
    if isinstance(a.get("excludes"), list):
        counts = a.get("exclude_counts") if isinstance(a.get("exclude_counts"), dict) else {}
        why = ", ".join("%s: %d" % (k, counts[k] if isinstance(counts.get(k), int) else 0) for k in pol.EXCLUDE_CLASSES)
        head += ("%d path(s) excluded from this search (%s); the approval does not cover them (listed in the record field "
                 "action.excludes). " % (len(a["excludes"]), why))
    label = "Action (untrusted data, JSON-escaped): "
    names = _names(a.get("args"))
    if names and len(head) + len(label) + len(shown) > QUESTION_MAX:       # truncation may cut a name: state them all first
        head += "Argument names (untrusted data, JSON-escaped): %s. " % names
    head += label
    room = QUESTION_MAX - len(head)
    if len(shown) > room:
        tail = " ...[truncated; full action in the record field `action`]"
        shown = shown[:max(room - len(tail), 0)] + tail  # trunc-ok: marked truncation, the full action is persisted in the record
    return head + shown


def escalation_record(d, goal_id, item_id, escalation_id, now, evidence_ids=(), action_evidence_id=None):
    """The escalation record of one gate decision. An ESCALATION on a tool call (d["escalate"] and d["action"] set) cites the id of its
    STORED action descriptor (`action_evidence_id`, from evidence_store.Store.put of capture_action_descriptor): no id is formatted here
    (H1-DECISIONS.md D2, AUT-31); without it this raises ValueError. Any other decision cites only the caller's `evidence_ids`."""
    cites_action = bool(d["escalate"]) and d["action"] is not None
    if cites_action and not (isinstance(action_evidence_id, str) and evidence_store.ID_RX.match(action_evidence_id)):
        raise ValueError("an escalation on a tool call cites its stored action descriptor (action_evidence_id)")
    ev = list(dict.fromkeys(list(evidence_ids) + ([action_evidence_id] if cites_action else [])))
    return {"escalation_id": escalation_id, "goal_id": goal_id, "item_id": item_id, "action_fingerprint": d["fingerprint"],
            "action": d["action"], "execution_id": d["execution_id"],
            "escalate": d["escalate"], "condition": d["condition"], "reason_code": d["reason_code"], "rule_id": d["rule_id"],
            "evidence_ids": ev, "question": _question(d, item_id) if d["escalate"] else None,
            "status": "open" if d["escalate"] else "closed", "item_state": "parked" if d["outcome"] == "park" else "running",
            "created_at": now}


_OPTIONS = {"allow": "run the call as requested", "deny": "refuse the call; the planner replans without it",
            "park": "hold the item; other independent work continues"}


def _log_body(d, esc, step_id, reg):
    known = [pol.capability(reg, c) for c in d["capabilities"]]
    reversible = bool(known) and all(c is not None and c["reversible"] for c in known)
    opts = [{"option_id": o, "summary": s, "reversible": reversible if o == "allow" else True, "est_cost": None,
             "evidence_ids": esc["evidence_ids"]} for o, s in _OPTIONS.items()]
    reason = "%s -> %s" % (d["reason_code"], d["outcome"])
    if d["rule_id"]:
        reason += " (%s matched; one question asked, item parked)" % d["rule_id"]
    return {"goal_id": esc["goal_id"], "step_id": step_id, "kind": "gate", "options": opts, "chosen": d["outcome"], "reason": reason,
            "evidence_ids": esc["evidence_ids"], "decided_by": "rule", "gate_decision_id": esc["escalation_id"], "model_tier": None,
            "created_at": esc["created_at"]}


def record_receipt(state, goal_id, fingerprint, execution_id, receipt):
    """The executor reports that the approved execution `execution_id` completed. Afterwards even its idempotency key no longer allows."""
    st = state.get((goal_id, fingerprint))
    if not (isinstance(st, dict) and st.get("status") == "consumed" and st.get("execution_id") == execution_id):
        raise ValueError("no consumed approval with this execution id")
    if not (isinstance(receipt, str) and receipt):
        raise ValueError("receipt must be a non-empty string")
    state[(goal_id, fingerprint)] = dict(st, receipt=receipt)


def store_errors(store, agent):
    """H1-DECISIONS.md D5: -> errors ([] = usable). The store must be an evidence_store.Store whose root exists and which the agent
    identity `agent` ({uid, gids}) cannot replace: the root, objects/, index.jsonl and .lock (when present) and their ancestors are
    checked with the deployment check's rule (autonomy_policy._agent_can_replace: owner, group, other, ACL, sticky ancestors).
    H1b: exactly a Store (#5: no subclass, mock or duck type), and its path must contain no symlink at all (#2: the store does its I/O
    through the real path, and an ancestor symlink is not covered by the ancestor walk)."""
    if type(store) is not evidence_store.Store:
        return ["no evidence store (evidence_store.Store) given"]
    ag = pol._agent(agent)
    if ag is None:
        return ["agent identity missing or malformed"]
    if os.path.realpath(store.given) != store.given or store.root != store.given:
        return ["evidence store path passes through a symlink (give its real path)"]
    root = store.root
    if not os.path.isdir(root):
        return ["evidence store root missing or not a directory"]
    errs = []
    for p in (root, os.path.join(root, "objects"), os.path.join(root, "index.jsonl"), os.path.join(root, ".lock")):
        if (p == root or os.path.lexists(p)) and pol._agent_can_replace(p, ag[0], ag[1]):
            errs.append("evidence store writable by the agent (%s)" % os.path.basename(p))
    return errs


def gate(call, *, step_id, grants, registry, state, log_dir, anchor, ctx, now=None, evidence_ids=(), evidence=None):
    """decide() + write, all fail-closed: under the per-goal log lock the decision is computed, the gate state is updated (an escalation
    opens the (goal, fingerprint) entry; an approval is consumed and bound to this record's escalation id = execution_id), an escalation's
    action descriptor is stored in the evidence store, then one escalation record and one `kind: gate` decision record are appended and the
    external checkpoint advanced.
    `evidence` (REQUIRED, H1-DECISIONS.md D1): the evidence_store.Store of the goal. Its root becomes ctx.roots.evidence (a protected
    resource, D4); it must not be replaceable by ctx.agent (D5); every id the records cite (the caller's `evidence_ids` and the stored
    action descriptor) must resolve in it at write time, else nothing is written.
    -> (decision, escalation_record, log_record); on ANY failure -> (park `gate_error`, None, None) and the state entry is restored:
    an unlogged decision never lets an action run, and a failed state write never leaves an approval reusable."""
    made = {}
    try:
        now = now or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        goal = call["goal_id"]
        if store_errors(evidence, ctx.get("agent")):
            raise ValueError("evidence store unusable")
        lctx = dict(ctx, roots=dict(ctx["roots"], log=log_dir, checkpoint=anchor.dir, evidence=evidence.root))

        def build(prev, seq):
            d = decide(call, grants, registry, state, lctx)
            esc_id = "esc-" + hashlib.sha256(("%s|%d|%s" % (goal, seq, prev or "")).encode()).hexdigest()[:16]
            key = (goal, d["fingerprint"])
            if d["consume"]:
                d = dict(d, execution_id=esc_id)
            item_id = "%s/%s" % (goal, step_id)
            evidence.require_resolvable(list(evidence_ids))  # H1b #7: the caller's ids resolve BEFORE anything is stored; else park gate_error
            desc_id = None
            if d["escalate"] and d["action"] is not None:  # AUT-31: the asked-about action is a stored item; the store assigns its id
                cap = evidence_store.capture_action_descriptor(goal, item_id, d["action"], d["fingerprint"])
                # trunc-ok: evidence id = 16-hex prefix of the content sha256; H1c #6: the escalation's ids must fit BEFORE the put
                if len(set(evidence_ids) | {"ev-" + hashlib.sha256(cap.content).hexdigest()[:16]}) > ESCALATION_IDS_MAX:
                    raise ValueError("an escalation cites more evidence ids than its schema allows")
                desc_id = evidence.put(cap)["evidence_id"]
            esc = escalation_record(d, goal, item_id, esc_id, now, evidence_ids, action_evidence_id=desc_id)
            if autonomy_check.escalation_errors(esc, registry):
                raise ValueError("gate produced an invalid escalation record")
            if d["consume"] or d["escalate"]:
                made["key"], made["prior"] = key, state.get(key, _MISSING)
                state[key] = ({"status": "consumed", "answer": "approve", "execution_id": esc_id, "receipt": None,
                               "capabilities": list(d["capabilities"])} if d["consume"]
                              else {"status": "open", "escalation_id": esc_id, "capabilities": list(d["capabilities"])})
            made["d"], made["esc"] = d, esc
            return _log_body(d, esc, step_id, registry), esc
        lr = decision_log.append(log_dir, goal, build, anchor, resolver=evidence)
        return made["d"], made["esc"], lr
    except Exception:  # noqa: BLE001 - fail closed: not logged (or state not updated) => not allowed
        try:
            if "key" in made:
                if made["prior"] is _MISSING:
                    state.pop(made["key"], None)
                else:
                    state[made["key"]] = made["prior"]
        except Exception:  # noqa: BLE001 - restoring is best effort; the result is gate_error either way
            pass
        return _result("gate_error"), None, None
