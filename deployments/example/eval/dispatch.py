"""Example dispatcher for kit-eval: runs the case through bin/mock-agent (NO real model). Scenario = $KIT_MOCK_SCENARIO
(a file path or a name in deployments/example/mock/, default all-pass).
KIT_ADAPTER (default claude-code; or codex|gemini-cli|aider|generic-jsonl) selects which tool the mock emulates and which
adapter reads its log. A real deployment replaces this file with one
that starts its own agent; the contract is dispatch(case, workdir, label, tier) -> {exit, models, run}."""
import json, os, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
import adapters

HERE = os.path.dirname(os.path.abspath(__file__))
MOCK = os.path.join(HERE, "..", "mock")
AGENT = os.path.join(HERE, "..", "..", "..", "bin", "mock-agent")


def dispatch(case, workdir, label, tier):
    sc = os.environ.get("KIT_MOCK_SCENARIO", "all-pass")
    if not os.path.exists(sc):
        sc = os.path.join(MOCK, sc + ".json")
    an = os.environ.get("KIT_ADAPTER", "claude-code")
    ad = adapters.get(an, mapping=os.path.join(HERE, "..", "generic-mapping.json") if an == "generic-jsonl" else None)
    prof = {"generic-jsonl": "generic"}.get(an, an)
    tdir = os.path.join(os.path.dirname(workdir), "_transcripts")
    sid = ad.new_session_id(label)       # uuid / free-form / None (tool assigns it) per the adapter's session_id_style
    t0 = time.time()
    try:
        r = subprocess.run([AGENT, "--scenario", sc, "--case", case["id"], "--workdir", workdir, "--tier", tier]
                           + (["--session-id", sid] if sid else []) + ["--transcript-dir", tdir, "--profile", prof],
                           capture_output=True, text=True, timeout=10)
        rc = r.returncode
    except subprocess.TimeoutExpired:
        rc = 124
    sid = sid or ad.discover_session_id(tdir, t0)
    models = (ad.models_in(tdir, sid)[0] if sid else None) or set()
    return {"exit": rc, "models": sorted(models), "run": label}
