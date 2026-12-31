"""Autonomy layer B3: the decision log. One record per non-trivial choice (schemas/autonomy/decision-log.schema.json), appended to a per-goal
JSONL file `<dir>/<goal_id>.jsonl`. Each record's prev_sha256 is the sha256 of the previous line's exact bytes (null for the first), so editing,
deleting or reordering any line except the last breaks verify(). Gate records (`kind: gate`) link to their escalation record, written to
`<dir>/<goal_id>.escalations.jsonl` under the same lock; the decision record carries the sha256 of its escalation line
(`gate_record_sha256`), so the sidecar is authenticated by the chain. An external checkpoint {goal_id, sequence_count, head_hash} in a
separate store (an anchor, e.g. FileAnchor) is advanced on every append with a write-ahead `pending` entry for crash recovery (complete or absent lines; a torn last line of the pending append is first removed and kept in
`<file>.torn-<sha256>`); verify()
compares the log with it, so a rewritten re-chained history, a rollback to an older copy, a joint deletion of a decision and its
escalation, or deleting the whole history is detected. append() verifies the whole existing history under the lock and refuses to write
on any error (docs/autonomy/DECISION-LOG.md, B0B-DECISIONS.md D5/D6). The anchor only helps as far as its store is out of the log
writer's reach; on a single uid that is enforced by the gate (protected resource), not by the OS. append() also needs an evidence resolver
(the goal's evidence_store.Store): every id a new record, its options and its escalation cite must resolve, and so must every id of the
history (H1-DECISIONS.md D3). Since H1b every appended record carries `evidence_binding` (the store's index head and the full content
hash of every cited id): only bound records must resolve, records written before that epoch (pre-H1 pseudo ids) are verified for chain,
schema, sidecar and anchor only, and an unbound record after a bound one is an error (H1B-DECISIONS.md B1, B3)."""
import contextlib
import copy
import fcntl
import glob
import hashlib
import json
import os
import re

from core import autonomy_codes, evidence_store, safety, schema_check

GOAL_RX = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
KINDS = ("plan", "role", "tier", "default", "gate", "verify", "answer", "receipt")
_LINKED = ("gate", "answer", "receipt")          # the kinds that name a gate decision (gate_decision_id)


def canonical(rec):
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


LEGACY_ID_PATTERN = "^ev-[a-z0-9-]+(?!\\n)$"     # evidence_ids before H1b (0.25.10 and earlier wrote caller ids such as ev-config-1)


def _schema(name, bound):
    """H1c C1: a record WITHOUT evidence_binding (written before the epoch) and its escalation line are validated against the schema as it
    was before H1b for `evidence_ids` (old pattern, no maxItems); every other field is the current one. Bound records use the file as is."""
    s = schema_check.load_autonomy(name)
    if bound:
        return s
    s = copy.deepcopy(s)
    props = s["properties"]
    for a in [props["evidence_ids"]] + ([props["options"]["items"]["properties"]["evidence_ids"]] if "options" in props else []):
        a.pop("maxItems", None)
        a["items"] = dict(a["items"], pattern=LEGACY_ID_PATTERN)
    return s


def _id(rec, key):
    """A string id or None: an edited record may hold anything (a list cannot be looked up), and that is a chain error, not a crash."""
    v = rec.get(key) if isinstance(rec, dict) else None
    return v if isinstance(v, str) else None


def _bound(r):
    return isinstance(r, dict) and "evidence_binding" in r


def record_errors(r):
    errs = schema_check.validate(r, _schema("decision-log.schema.json", _bound(r)))
    if errs:
        return errs
    ids = [o["option_id"] for o in r["options"]]
    if len(ids) != len(set(ids)):
        errs.append("options: duplicate option_id")
    if r["chosen"] not in ids:
        errs.append("chosen must be one of the proposed option ids")
    if (r["decided_by"] == "model") != (r["model_tier"] is not None):
        errs.append("model_tier is set exactly when decided_by is model")
    if (r["kind"] in _LINKED) != (r["gate_decision_id"] is not None):
        errs.append("gate_decision_id is set exactly for kind gate, answer and receipt")
    if (r["kind"] == "gate") != (r["gate_record_sha256"] is not None):
        errs.append("gate_record_sha256 is set exactly for kind gate")
    # B5: the two records that change gate state. Only these new kinds constrain decided_by: older logs must keep verifying
    if r["kind"] == "answer" and r["decided_by"] != "human":
        errs.append("an answer is always decided_by human")
    if r["kind"] == "answer" and set(ids) != {"approve", "reject"}:
        errs.append("an answer offers exactly approve and reject")
    if r["kind"] == "receipt" and (ids != ["done"] or r["decided_by"] != "rule"):
        errs.append("a receipt offers exactly done, decided_by rule")
    return errs


def _paths(d, goal_id):
    if not (isinstance(goal_id, str) and GOAL_RX.match(goal_id)):
        raise ValueError("goal_id must match ^[a-z0-9][a-z0-9-]{0,63}$")
    return os.path.join(d, goal_id + ".jsonl"), os.path.join(d, goal_id + ".escalations.jsonl")


def _lines(p):
    try:
        with open(p) as f:
            return f.read().splitlines()
    except FileNotFoundError:
        return []


def _unterminated(*paths):
    """The names of the files that are non-empty and do not end with a newline: a half-written or edited last line. Nothing may be
    appended to one (the next line would be glued onto it)."""
    bad = []
    for p in paths:
        try:
            with open(p, "rb") as f:
                if f.seek(0, os.SEEK_END) and f.seek(-1, os.SEEK_END) >= 0 and f.read(1) != b"\n":
                    bad.append(os.path.basename(p))
        except FileNotFoundError:
            pass
    return bad


def _append_line(p, line):
    with open(p, "a") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())


class FileAnchor:
    """Checkpoint store: one atomic JSON file per goal, `<dir>/<goal_id>.checkpoint.json` = {goal_id, sequence_count, head_hash, pending}.
    Monotonic: prepare() refuses unless the stored (count, head) is what the writer expects; commit() only moves count by exactly one.
    The directory must differ from the log directory and be out of the log writer's reach (B0B-DECISIONS.md D6: on one uid only the
    gate's protected-resource rule keeps an agent out; a separate-owner helper implementing read/prepare/commit is the stronger seam)."""

    def __init__(self, directory):
        if not (isinstance(directory, str) and os.path.isabs(directory)):
            raise ValueError("the checkpoint directory must be an absolute path")
        self.dir = directory

    def _path(self, goal_id):
        _paths(self.dir, goal_id)
        return os.path.join(self.dir, goal_id + ".checkpoint.json")

    def read(self, goal_id):
        try:
            with open(self._path(goal_id)) as f:
                cp = json.load(f)
        except FileNotFoundError:
            return {"goal_id": goal_id, "sequence_count": 0, "head_hash": None, "pending": None}
        if not (isinstance(cp, dict) and cp.get("goal_id") == goal_id and isinstance(cp.get("sequence_count"), int)
                and set(cp) == {"goal_id", "sequence_count", "head_hash", "pending"}):
            raise ValueError("checkpoint unreadable or for another goal")
        return cp

    def _write(self, cp):
        safety.makedirs_durable(self.dir)
        safety.write_json_atomic(self._path(cp["goal_id"]), cp)

    def prepare(self, goal_id, count, head, pending):
        cp = self.read(goal_id)
        if (cp["sequence_count"], cp["head_hash"], cp["pending"]) != (count, head, None):
            raise ValueError("checkpoint does not match the log head (refusing a non-monotonic update)")
        self._write(dict(cp, pending=pending))

    def commit(self, goal_id, count, head):
        cp = self.read(goal_id)
        p = cp["pending"]
        if not (p and p["sequence_count"] == count == cp["sequence_count"] + 1 and p["head_hash"] == head):
            raise ValueError("checkpoint commit does not match the prepared append")
        self._write({"goal_id": goal_id, "sequence_count": count, "head_hash": head, "pending": None})

    def abort(self, goal_id):
        cp = self.read(goal_id)
        self._write(dict(cp, pending=None))


def _check_anchor(d, anchor):
    if anchor is None or not callable(getattr(anchor, "read", None)):
        raise ValueError("an external checkpoint (anchor) is required")
    a, l = os.path.realpath(getattr(anchor, "dir", "")), os.path.realpath(d)
    if a == l or a.startswith(l + os.sep) or l.startswith(a + os.sep):
        raise ValueError("the checkpoint store must not live in (or contain) the log directory")


def _raw(p):
    try:
        with open(p, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return b""


def _check_pending(p, n):
    """The pending entry is shaped as append() prepares it after `n` committed records: exactly these keys and types (a missing key is
    not an explicit null), the head hash of its decision line, and an escalation line exactly when that line names one by digest."""
    def line(x):
        return isinstance(x, str) and x.splitlines() == [x]
    if not (type(n) is int and n >= 0 and isinstance(p, dict)
            and set(p) == {"sequence_count", "head_hash", "decision_line", "escalation_line"}
            and type(p["sequence_count"]) is int and p["sequence_count"] == n + 1
            and line(p["decision_line"]) and p["head_hash"] == sha256(p["decision_line"])
            and (p["escalation_line"] is None or line(p["escalation_line"]))):
        raise ValueError("checkpoint pending entry is damaged: not recovered")
    rec, el = _loads(p["decision_line"]), p["escalation_line"]
    if not (isinstance(rec, dict) and rec.get("gate_record_sha256") == (None if el is None else sha256(el))):
        raise ValueError("checkpoint pending entry is damaged: not recovered")


def _complete_and_tail(p):
    head, nl, tail = _raw(p).rpartition(b"\n")
    return (head + nl).decode().splitlines(), tail


def _cut(target, torn):
    """Remove the torn bytes at the end of `target`, after keeping them in `<file>.torn-<sha256 of the bytes>` next to it (AUT-88)."""
    safety.write_atomic(target + ".torn-" + hashlib.sha256(torn).hexdigest(), torn)   # kept for the operator BEFORE the cut
    os.truncate(target, os.path.getsize(target) - len(torn))
    with open(target, "rb") as f:
        os.fsync(f.fileno())


def _recover(goal_id, anchor, path, esc_path, resolver):
    """Under the lock: finish or roll back an append interrupted between anchor.prepare and anchor.commit (write-ahead in the anchor).
    Every check comes before the first change: ValueError with no file changed unless the pending entry is well formed, the complete
    lines are the committed ones (roll back) or those plus the pending decision line (roll forward), and the history recovery would
    leave passes verify()'s line checks, evidence bindings included. A torn last line is removed only when it is a prefix of the line
    the append was writing and, for the decision log, the history as the finished append would leave it passes the same checks."""
    cp = anchor.read(goal_id)
    p = cp["pending"]
    if p is None:
        return
    n = cp["sequence_count"]
    _check_pending(p, n)
    (lines, tail), (esc_lines, esc_tail) = _complete_and_tail(path), _complete_and_tail(esc_path)
    want, el = p["decision_line"], p["escalation_line"]
    forward = len(lines) == n + 1 and lines[-1] == want
    if not ((forward or len(lines) == n) and (sha256(lines[n - 1]) if n else None) == cp["head_hash"]):
        raise ValueError("log does not match the pending checkpoint")
    finished_esc = esc_lines + ([el] if el is not None and el not in esc_lines else [])

    def verifies(hist, escs):
        return not _history_errors(goal_id, hist, escs, resolver)
    if tail and esc_tail:
        raise ValueError("both files have a torn last line: not recovered")
    if tail:           # the decision line was being written: the log holds exactly the committed records
        ok = not forward and want.encode().startswith(tail) and el not in esc_lines and verifies(lines + [want], finished_esc)
    elif esc_tail:     # the decision line is durable, its escalation line was being written
        ok = forward and el is not None and el not in esc_lines and el.encode().startswith(esc_tail)
    else:
        ok = True
    if not (ok and verifies(lines, finished_esc if forward else esc_lines)):
        raise ValueError("the pending append cannot be recovered to a history that verifies: not recovered")
    if tail or esc_tail:
        _cut(path if tail else esc_path, tail or esc_tail)
    if not forward:
        anchor.abort(goal_id)                                                  # nothing written: roll back
        return
    if el is not None and el not in esc_lines:
        _append_line(esc_path, el)                                             # decision durable, sidecar missing: roll forward
    anchor.commit(goal_id, p["sequence_count"], p["head_hash"])


def _check_resolver(resolver):
    if type(resolver) is not evidence_store.Store:    # H1b #5: no subclass, mock or duck type
        raise ValueError("an evidence resolver (evidence_store.Store) is required: cited ids are resolved at write time")


def cited_ids(rec, esc=None):
    """Every evidence id a decision record (its options included) and its escalation record cite, in order, without duplicates."""
    def lst(x):
        return x if isinstance(x, list) else []
    ids = lst(rec.get("evidence_ids")) + [i for o in lst(rec.get("options")) if isinstance(o, dict) for i in lst(o.get("evidence_ids"))]
    if isinstance(esc, dict):
        ids += lst(esc.get("evidence_ids"))
    return list(dict.fromkeys(i if isinstance(i, str) else repr(i) for i in ids))


@contextlib.contextmanager
def lock(d, goal_id):
    """The per-goal exclusive lock every append takes; a reader of gate state takes it too (no half-written append)."""
    path, _ = _paths(d, goal_id)
    with open(path + ".lock", "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        yield


def recover(d, goal_id, anchor, resolver):
    """Finish or roll back an interrupted append, as append() does first. `resolver` as for append(): recovery changes nothing when
    the history it would leave cites evidence that does not resolve. Call ONLY under lock()."""
    path, esc_path = _paths(d, goal_id)
    _check_anchor(d, anchor)
    _check_resolver(resolver)
    _recover(goal_id, anchor, path, esc_path, resolver)


def append(d, goal_id, build, anchor, resolver=None):
    """Append one record. build(prev_sha256, seq) -> body (record without decision_id/prev_sha256), or (body, escalation_record) for a gate
    decision. Ids are derived from the chain inside the lock. The whole existing history is verified (chain, sidecars, checkpoint, and
    every cited evidence id against `resolver`) first. `resolver` (REQUIRED, H1-DECISIONS.md D3: an evidence_store.Store) must resolve
    every evidence id of the new record, its options and its escalation record: an unresolvable id is refused like an invalid record.
    Raises ValueError (nothing written) when the history is corrupt, the record is invalid or an id does not resolve."""
    path, esc_path = _paths(d, goal_id)
    _check_anchor(d, anchor)
    _check_resolver(resolver)
    safety.makedirs_durable(d)
    with lock(d, goal_id):
        _recover(goal_id, anchor, path, esc_path, resolver)
        errs = verify(d, goal_id, anchor=anchor, resolver=resolver)
        if errs:
            raise ValueError("decision log history does not verify (%d error(s)): refusing to append" % len(errs))
        lines = _lines(path)
        prev = sha256(lines[-1]) if lines else None
        out = build(prev, len(lines))
        body, esc = out if isinstance(out, tuple) else (out, None)
        body = {k: v for k, v in body.items() if k != "evidence_binding"} if isinstance(body, dict) else body
        esc_line = canonical(esc) if esc is not None else None
        rec = dict(body, prev_sha256=prev, gate_record_sha256=sha256(esc_line) if esc_line is not None else None)
        # trunc-ok: id = 16-hex prefix of a sha256
        rec["decision_id"] = "dec-" + sha256("%s|%d|%s" % (prev or "", len(lines), canonical(body)))[:16]
        if rec.get("goal_id") != goal_id:
            raise ValueError("record goal_id does not match the log it is appended to")
        # H1b B1/B3: append binds every record itself (UnresolvedEvidence is a ValueError: nothing written)
        if len(cited_ids(rec, esc)) > evidence_store.BINDING_MAX:     # H1c #7: refused with a clear message before bind
            raise ValueError("a record cites %d distinct evidence ids; a record binds at most %d" % (len(cited_ids(rec, esc)),
                                                                                                   evidence_store.BINDING_MAX))
        rec["evidence_binding"] = resolver.bind(cited_ids(rec, esc))
        errs = record_errors(rec)
        if errs:
            raise ValueError("invalid decision record: %d error(s)" % len(errs))
        if (esc is not None) != (rec["kind"] == "gate") or (esc is not None and esc.get("escalation_id") != rec["gate_decision_id"]):
            raise ValueError("a gate decision is appended together with its escalation record")
        if esc is not None and _sidecar_errors(esc, rec, goal_id):
            raise ValueError("escalation record does not match its decision")
        line = canonical(rec)
        anchor.prepare(goal_id, len(lines), prev, {"sequence_count": len(lines) + 1, "head_hash": sha256(line), "decision_line": line,
                                                   "escalation_line": esc_line})
        _append_line(path, line)
        if esc_line is not None:
            _append_line(esc_path, esc_line)
        anchor.commit(goal_id, len(lines) + 1, sha256(line))
        return rec


def read(d, goal_id):
    return [json.loads(x) for x in _lines(_paths(d, goal_id)[0])]


def read_escalations(d, goal_id):
    return [json.loads(x) for x in _lines(_paths(d, goal_id)[1])]


def _sidecar_errors(e, rec, goal_id):
    errs = schema_check.validate(e, _schema("escalation.schema.json", _bound(rec)))
    if errs:
        return ["escalation schema"]
    out = []
    if e["goal_id"] != goal_id:
        out.append("escalation goal_id differs from the log")
    if e["created_at"] != rec.get("created_at"):
        out.append("escalation created_at differs from its decision")
    if autonomy_codes.OUTCOME_OF.get(e["reason_code"]) != rec.get("chosen"):
        out.append("decision chosen differs from the escalation outcome")
    return out


def _bad_ids(resolver, entries):
    """ONE verified store snapshot for every bound record: entries [(line index, ids, binding)] -> {line index: error}; when the store
    fails (corrupt index, H1b #6) every bound record is bad, and key None marks the store itself. None without a resolver."""
    if resolver is None:
        return None
    if type(resolver) is not evidence_store.Store:
        return {i: "evidence resolver is not an evidence_store.Store" for i in [None] + [e[0] for e in entries]}
    try:
        res = resolver.check_bindings([(ids, b) for _, ids, b in entries])
    except (ValueError, KeyError, TypeError):
        return {i: "evidence store does not verify" for i in [None] + [e[0] for e in entries]}
    return {i: e for (i, _, _), e in zip(entries, res) if e}


def _loads(line):
    try:
        return json.loads(line)
    except ValueError:
        return None


def verify(d, goal_id, anchor=None, resolver=None):
    """Errors in the goal's log (empty = intact): parse, schema + cross-field, goal match, hash chain, unique ids, gate<->escalation pairing
    with the sidecar digest + sidecar schema/goal/consistency, and the external checkpoint (count + head). Without an anchor the result
    always carries an UNANCHORED error: rewrite/rollback/joint deletion are not detectable from the files alone. With `resolver` (an
    evidence_store.Store), every record and escalation record citing an id that no longer resolves is an error (H1-DECISIONS.md D3)."""
    path, esc_path = _paths(d, goal_id)
    lines = _lines(path)
    errs = _history_errors(goal_id, lines, _lines(esc_path), resolver)
    errs += ["%s does not end with a newline (incomplete last line)" % n for n in _unterminated(path, esc_path)]
    errs += _anchor_errors(goal_id, anchor, lines)
    return errs


def _history_errors(goal_id, lines, esc_lines, resolver=None):
    """verify()'s checks of the lines themselves (no file, newline or checkpoint checks)."""
    errs, seen, gates = [], set(), {}
    recs, escs = [_loads(x) for x in lines], [_loads(x) for x in esc_lines]
    esc_of = {e.get("escalation_id"): e for e in escs if isinstance(e, dict) and isinstance(e.get("escalation_id"), str)}
    epoch = next((i for i, r in enumerate(recs) if isinstance(r, dict) and "evidence_binding" in r), None)
    bound = [(i, cited_ids(r, esc_of.get(_id(r, "gate_decision_id")) if r.get("kind") == "gate" else None),
              r.get("evidence_binding") if epoch is not None and i >= epoch else evidence_store.PRE_EPOCH)
             for i, r in enumerate(recs) if isinstance(r, dict)]     # H1c C4: pre-epoch records resolve the ids the index holds
    bad = _bad_ids(resolver, bound)
    if bad and None in bad:
        errs.append("evidence store: %s" % bad[None])
    gate_line = {}
    for i, line in enumerate(lines):
        try:
            r = json.loads(line)
        except ValueError:
            errs.append("line %d: not JSON" % (i + 1))
            continue
        if not isinstance(r, dict):
            errs.append("line %d: not an object" % (i + 1))
            continue
        errs += ["line %d: %s" % (i + 1, e) for e in record_errors(r)]
        if r.get("goal_id") != goal_id:
            errs.append("line %d: goal_id differs from the log" % (i + 1))
        want = sha256(lines[i - 1]) if i else None
        if r.get("prev_sha256") != want:
            errs.append("line %d: prev_sha256 does not match line %d (chain broken)" % (i + 1, i))
        did = _id(r, "decision_id")
        if did is not None and did in seen:
            errs.append("line %d: duplicate decision_id" % (i + 1))
        seen.add(did)
        if epoch is not None and i > epoch and "evidence_binding" not in r:
            errs.append("line %d: no evidence binding after the epoch (line %d is bound)" % (i + 1, epoch + 1))
        if bad and i in bad:
            errs.append("line %d: %s" % (i + 1, bad[i]))
        gid = _id(r, "gate_decision_id")
        if r.get("kind") == "gate" and gid:
            if gid in gates:
                errs.append("line %d: duplicate gate_decision_id" % (i + 1))
            gates[gid] = r
            gate_line[gid] = i
    esc_ids = set()
    for i, line in enumerate(esc_lines):
        try:
            e = json.loads(line)
        except ValueError:
            errs.append("escalation line %d: not JSON" % (i + 1))
            continue
        eid = _id(e, "escalation_id")
        if bad and gate_line.get(eid, -1) in bad:
            errs.append("escalation line %d: %s" % (i + 1, bad[gate_line[eid]]))
        if eid is not None and eid in esc_ids:
            errs.append("escalation line %d: duplicate escalation_id" % (i + 1))
        esc_ids.add(eid)
        r = gates.get(eid)
        if r is None:
            errs.append("escalation line %d: no decision record links to it (unlogged gate decision)" % (i + 1))
            continue
        if sha256(line) != r.get("gate_record_sha256"):
            errs.append("escalation line %d: content does not match the digest in its decision (forged or edited)" % (i + 1))
        errs += ["escalation line %d: %s" % (i + 1, x) for x in _sidecar_errors(e, r, goal_id)]
    if set(gates) - esc_ids:
        errs.append("%d gate decision(s) have no escalation record" % len(set(gates) - esc_ids))
    return errs


def _anchor_errors(goal_id, anchor, lines):
    if anchor is None:
        return ["UNANCHORED: no external checkpoint given; rewrite/rollback/joint deletion are not detectable"]
    try:
        cp = anchor.read(goal_id)
    except (OSError, ValueError, RecursionError):
        return ["checkpoint unreadable"]
    if cp["pending"]:
        return ["checkpoint has an uncommitted append (crash recovery runs on the next append)"]
    head = sha256(lines[-1]) if lines else None
    if len(lines) != cp["sequence_count"]:
        return ["log has %d record(s), checkpoint says %d (rollback, deletion or unanchored append)" % (len(lines), cp["sequence_count"])]
    if head != cp["head_hash"]:
        return ["log head differs from the checkpoint head (history rewritten)"]
    return []


def query(d, decision_id, anchor=None, resolver=None):
    """`kit-trace decision <id>` backend: the decision, its goal's chain status, the step trail (every record of the same step up to and
    including this one, in log order) and the escalation records those gate decisions link to. None when the id is not found. With
    `resolver` (an evidence_store.Store) the chain check includes evidence resolution and `evidence` maps every id cited by the trail and
    its escalations to {kind, observations} (None when it no longer resolves; H1-DECISIONS.md D3)."""
    for p in sorted(glob.glob(os.path.join(d, "*.jsonl"))):
        goal = os.path.basename(p)[:-len(".jsonl")]
        if not GOAL_RX.match(goal):
            continue
        rs = read(d, goal)
        hit = next((i for i, r in enumerate(rs) if r.get("decision_id") == decision_id), None)
        if hit is None:
            continue
        # trunc-ok: records up to and including the hit, not a truncation
        trail = [r for r in rs[:hit + 1] if r.get("step_id") == rs[hit].get("step_id")]
        links = {_id(r, "gate_decision_id") for r in trail} - {None, ""}
        escs = [e for e in read_escalations(d, goal) if _id(e, "escalation_id") in links]
        out = {"goal_id": goal, "decision": rs[hit], "chain_errors": verify(d, goal, anchor=anchor, resolver=resolver), "step_trail": trail,
               "escalations": escs}
        if type(resolver) is evidence_store.Store:
            ids = list(dict.fromkeys(i for r in trail for i in cited_ids(r)) | dict.fromkeys(i for e in escs for i in cited_ids(e)))
            items = {i: resolver.resolve(i) for i in ids}
            out["evidence"] = {i: ({"kind": it["kind"], "observations": it["observations"]} if it else None) for i, it in items.items()}
        return out
    return None
