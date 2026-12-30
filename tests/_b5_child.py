"""B5 test helper: one gate call in a separate process. argv[1] is JSON {call, log, cp, ev, ctx, step, go}; prints
{"reason_code", "execution_id", "outcome"} of the decision. With `go`, waits (bounded) for that file before the call."""
import json, os, sys, time
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401
from core import autonomy_gate as gate, autonomy_policy as pol, decision_log as dl, evidence_store as es  # noqa: E402


def main():
    a = json.loads(sys.argv[1])
    reg = pol.load_registry()
    if a.get("go"):
        end = time.time() + 30
        while not os.path.exists(a["go"]):
            if time.time() > end:
                sys.exit(3)
            time.sleep(0.01)
    d, _, _ = gate.gate(a["call"], step_id=a["step"], grants={c["id"] for c in reg["capabilities"]}, registry=reg, state=gate.PERSISTED,
                        log_dir=a["log"], anchor=dl.FileAnchor(a["cp"]), ctx=a["ctx"], now="2026-01-01T00:00:00Z",
                        evidence=es.Store(a["ev"]))
    print(json.dumps({k: d[k] for k in ("reason_code", "execution_id", "outcome")}))


if __name__ == "__main__":
    main()
