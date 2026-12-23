#!/usr/bin/env python3
"""Generate a legacy decision-log fixture by running an OLD kit's own code (docs/autonomy/H1C-DECISIONS.md C1, C4).

--kit is a `git archive` export of an old commit (this script imports that tree, never the checkout it lives in):
  --variant caller-id  run with <private-sha> (0.25.10, before the evidence store was wired in): a gate allow and a gate escalation citing the
                       caller id `ev-config-1`, and a plan record citing `ev-config-1` and an option citing 65 old-pattern ids.
  --variant store-id   run with <private-sha> (0.25.12): a stored design note, a gate allow and a gate escalation citing it (the escalation
                       also cites its stored action descriptor). The store is written to <out>/store.
Writes <out>/log and <out>/checkpoint (and <out>/store), prints the old kit's own verify() result, and exits 1 unless it is [].
Synthetic only: a temp dir, made-up values, nothing outside --out is written.

Usage: scripts/make_legacy_log_fixture.py --kit DIR --out DIR --variant caller-id|store-id"""
import argparse, os, shutil, sys

T = "2026-01-01T00:00:00Z"


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--kit", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--variant", required=True, choices=("caller-id", "store-id"))
    a = ap.parse_args(argv)
    kit = os.path.realpath(a.kit)
    sys.path[:0] = [kit, os.path.join(kit, "tests")]
    import _deploy  # noqa: F401  (the old kit's deployment check facts)
    from core import autonomy_gate as gate, decision_log as dl
    from test_b0b_review import ALL, REG, Box, call
    with open(os.path.join(kit, "VERSION")) as f:
        print("kit", f.read().strip(), "at", kit)
    b = Box()
    b.put("a.md", "hello\n")
    read, pay = call("Read", {"file_path": "a.md"}), call("payment_charge", {"amount": 5})
    kw = dict(registry=REG, log_dir=b.log, anchor=b.anchor, ctx=b.ctx(), now=T)
    if a.variant == "caller-id":
        d1 = gate.gate(read, step_id="s1", grants={"read_workdir"}, state={}, evidence_ids=["ev-config-1"], **kw)
        d2 = gate.gate(pay, step_id="s2", grants=ALL, state={}, evidence_ids=["ev-config-1"], **kw)
        old_ids = ["ev-old-%02d" % i for i in range(65)]
        body = {"goal_id": "g-001", "step_id": "p1", "kind": "plan", "chosen": "a", "reason": "plan step chosen by the old kit",
                "evidence_ids": ["ev-config-1"], "decided_by": "rule", "gate_decision_id": None, "model_tier": None, "created_at": T,
                "options": [{"option_id": "a", "summary": "do a", "reversible": True, "est_cost": None, "evidence_ids": ["ev-config-1"]},
                            {"option_id": "b", "summary": "do b", "reversible": True, "est_cost": None, "evidence_ids": old_ids}]}
        dl.append(b.log, "g-001", lambda prev, seq: dict(body), b.anchor)
        results = [d1[0], d2[0]]
    else:
        from core import evidence_store as es
        p = os.path.join(b.root, "design.md")
        with open(p, "wb") as f:
            f.write(b"design note captured by the 0.25.12 kit: retries are capped at three per step.\n")
        doc = b.store.put(es.capture_file(p, "design_doc", internal_roots=[b.root]))["evidence_id"]
        kw["evidence"] = b.store
        d1 = gate.gate(read, step_id="s1", grants={"read_workdir"}, state={}, evidence_ids=[doc], **kw)
        d2 = gate.gate(pay, step_id="s2", grants=ALL, state={}, evidence_ids=[doc], **kw)
        results = [d1[0], d2[0]]
    print("gate:", [(d["outcome"], d["reason_code"]) for d in results])
    errs = b.verify()
    print("old kit verify:", errs)
    os.makedirs(a.out, exist_ok=True)
    for src, name in ((b.log, "log"), (b.cp, "checkpoint")) + (((b.ev, "store"),) if a.variant == "store-id" else ()):
        dst = os.path.join(a.out, name)
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("*.lock", ".lock"))
    shutil.rmtree(b.root, ignore_errors=True)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
