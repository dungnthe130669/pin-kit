#!/usr/bin/env python3
"""kit-run lifecycle matrix: every adapter x every scenario, end to end on bin/mock-agent (no real agent, no network).
Run: python3 tests/e2e_run_matrix.py [--adapter A]...   -> prints the matrix, exit 1 if any cell fails.
tests/test_run_e2e.py wraps run_matrix() for `make test`."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import traceback
import time
from concurrent.futures import ThreadPoolExecutor

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import run_lifecycle as rl  # noqa: E402
from core import run_record  # noqa: E402

ADAPTERS = ["claude-code", "codex", "gemini-cli", "aider", "opencode", "generic-jsonl"]
CELLS = ["start-wait", "resume", "after-queue", "timeout", "cancel", "crash", "orphan-recover", "policy-deny",
         "nested-guard", "blocked", "report-policy", "drift"]
LAYERS = os.path.join(KIT, "deployments", "example", "run", "layers")
# default tier in the example layers is haiku (project layer); model per adapter from org.adapter_models / org.models
HAIKU = {"codex": "gpt-6.2-sol", "gemini-cli": "gemini-4-neon"}


def haiku_model(adapter):
    return HAIKU.get(adapter, "claude-haiku-5-5")


class Env:
    """One state dir + config layers shared by the whole matrix."""
    def __init__(self, root):
        self.root = root
        self.state = os.path.join(root, "state")
        self.work = os.path.join(root, "work")
        os.makedirs(self.work)
        self.task = os.path.join(root, "task.txt")
        open(self.task, "w").write("do the task\n")
        self.layers = ["--org", os.path.join(LAYERS, "org.json"), "--team", os.path.join(LAYERS, "team.json"),
                       "--project", os.path.join(LAYERS, "project.json")]
        org = json.load(open(os.path.join(LAYERS, "org.json")))
        org["policy"]["allow_nested_runs"] = True
        self.org_nested = os.path.join(root, "org-nested.json")
        json.dump(org, open(self.org_nested, "w"))
        self.layers_nested = ["--org", self.org_nested, "--team", os.path.join(LAYERS, "team.json"),
                              "--project", os.path.join(LAYERS, "project.json")]

    def kr(self, *args, layers=None, env=None):
        e = {k: v for k, v in os.environ.items() if not k.startswith("KIT_RUN_")}
        e.update(env or {})
        r = subprocess.run([os.path.join(KIT, "bin", "kit-run"), "--state-dir", self.state] + (layers or self.layers) + list(args),
                           capture_output=True, text=True, env=e, timeout=120)
        return r.returncode, r.stdout, r.stderr

    def start(self, name, adapter, scenario="ok", *extra, wait=True, layers=None, env=None):
        cwd = os.path.join(self.work, name)
        os.makedirs(cwd, exist_ok=True)
        a = ["start", name, "--adapter", adapter, "--cwd", cwd, "--task-file", self.task, "--var", "scenario=" + scenario] + list(extra)
        if wait:
            a.append("--wait")
        return self.kr(*a, layers=layers, env=env)

    def st(self, name):
        return json.load(open(os.path.join(self.state, "runs", name, "state.json")))

    def violations(self, name):
        p = os.path.join(self.state, "violations.jsonl")
        if not os.path.exists(p):
            return []
        return [v for v in (json.loads(l) for l in open(p) if l.strip()) if v["run"] == name]

    def check_terminal(self, name, state, outcome):
        """Common contract for every finished run: schema-valid state, schema-valid record, matching outcome."""
        s = self.st(name)
        errs = run_record.validate(s, run_record.load_schema(rl.SCHEMA_PATH))
        assert not errs, "state schema: %s" % errs
        assert s["state"] == state, "state %s != %s (%s)" % (s["state"], state, s.get("reason"))
        rec_path = os.path.join(self.state, "records", name + ".json")
        rec = json.load(open(rec_path))
        errs = run_record.validate(rec)
        assert not errs, "record schema: %s" % errs
        assert rec["outcome"] == outcome, "record outcome %s != %s" % (rec["outcome"], outcome)
        assert rec["name"] == name and rec["adapter"] == s["adapter"]
        assert s["ended_at"] and s["outcome"] == outcome
        # invariant: when the command that returned has returned, the world matches the state file
        assert not rl.is_alive(s.get("supervisor")) and (not s.get("agent") or gone(s["agent"])), "terminal state but supervisor/agent still alive"
        return s, rec

    def wait_state(self, name, want, limit=10.0):
        end = time.time() + limit
        while time.time() < end:
            try:
                if self.st(name)["state"] == want:
                    return self.st(name)
            except (OSError, ValueError):
                pass
            time.sleep(0.05)
        raise AssertionError("%s never reached %s (now %s)" % (name, want, self.st(name)["state"]))


def gone(i):
    """the recorded process incarnation AND its process group no longer exist."""
    return not rl.is_alive(i) and not rl.group_exists(i["pid"])


# -------------------------------------------------------------------------------------------------------- cells
def cell_start_wait(E, a):
    n = a + "-sw"
    rc, out, err = E.start(n, a)                                   # no --tier: project layer default (haiku) must resolve
    assert rc == 0, (rc, out, err)
    s, rec = E.check_terminal(n, "succeeded", "done")
    want = haiku_model(a)
    assert s["tier"] == "haiku" and s["model"] == want, (s["tier"], s["model"])
    assert s["models_seen"] == [want] and not s["model_mismatch"]
    assert s["tokens"]["input"] == 600 and s["tokens"]["output"] == 160, s["tokens"]
    assert s["report"]["valid"] is True and rec["outcome_source"] == "report_json" and rec["verified"] == {"by": "check", "ok": True}
    assert s["cost"]["usd_high"] is not None and rec["cost"]["price_verified"] is True and rec["cost"]["usd"] is not None
    t = json.load(open(os.path.join(E.state, "runs", n, "trace.json")))
    assert t["schema_version"] == 3 and t["summary"]["n_turns"] == 2 and rec["trace"]["tool_calls"] == t["summary"]["n_tool_calls"]
    assert s["session_id"] and rec["session_id"] == s["session_id"] and s["supervisor"] and s["agent"]
    assert "did the work" in open(os.path.join(E.state, "runs", n, "stdout.1.log")).read()
    assert not E.violations(n)
    assert E.kr("status", n)[0] == 0 and n in E.kr("list")[1]
    assert E.kr("start", n, "--adapter", a, "--cwd", E.work, "--task-file", E.task)[0] == 6      # name conflict


def cell_resume(E, a):
    n = a + "-rs"
    assert E.start(n, a)[0] == 0
    sid = E.st(n)["session_id"]
    rc, out, err = E.kr("send", n, "now do the follow-up", "--wait")
    assert rc == 0, (rc, out, err)
    s, rec = E.check_terminal(n, "succeeded", "done")
    assert s["rounds"] == 2 and s["session_id"] == sid and rec["session_id"] == sid
    ag = json.load(open(os.path.join(E.state, "runs", n, "agent-state.json")))
    assert ag["resume"] is True and ag["session_id"] == sid, ag            # the tool was told to RESUME the same session
    assert os.path.isfile(os.path.join(E.state, "runs", n, "stdout.2.log"))
    assert os.path.isfile(os.path.join(E.state, "runs", n, "report.round1.json")) and s["report"]["valid"] is True
    t = json.load(open(os.path.join(E.state, "runs", n, "trace.json")))
    assert t["summary"]["n_turns"] >= 2
    assert E.kr("send", "no-such-run", "x")[0] == 6


def cell_after_queue(E, a):
    first, second, third, bad = a + "-aq1", a + "-aq2", a + "-aq3", a + "-aqbad"
    assert E.start(first, a, "slow", wait=False)[0] == 0
    rc, out, err = E.start(second, a, "ok", "--after", first, wait=False)
    assert rc == 0, (rc, out, err)
    assert E.st(second)["state"] in ("queued", "running") and E.st(second)["after"] == [first]
    assert E.kr("wait", second)[0] == 0
    s1, _ = E.check_terminal(first, "succeeded", "done")
    s2, _ = E.check_terminal(second, "succeeded", "done")
    assert s2["started_epoch"] >= s1["ended_epoch"], (s2["started_epoch"], s1["ended_epoch"])
    assert E.start(bad, a, "crash")[0] == 1
    rc, out, err = E.start(third, a, "ok", "--after", bad)
    assert rc == 5, (rc, out, err)
    s3, _ = E.check_terminal(third, "skipped", "aborted")
    assert "dependency" in s3["reason"] and s3["agent"] is None
    assert E.start(a + "-aq4", a, "ok", "--after", "nope")[0] == 6


def cell_timeout(E, a):
    n = a + "-to"
    rc, out, err = E.start(n, a, "hang", "--timeout", "1")
    assert rc == 1, (rc, out, err)
    s, _ = E.check_terminal(n, "timeout", "aborted")
    assert s["adapter_outcome"] == "timeout" and gone(s["agent"]), s["agent"]


def cell_cancel(E, a):
    n = a + "-cx"
    assert E.start(n, a, "hang", "--timeout", "60", wait=False)[0] == 0
    s = E.wait_state(n, "running")
    assert E.kr("send", n, "too early")[0] == 6                      # cannot resume a live run
    rc, out, err = E.kr("cancel", n)
    assert rc == 0, (rc, out, err)
    s, _ = E.check_terminal(n, "cancelled", "aborted")
    assert gone(s["agent"]) and not rl.is_alive(s["supervisor"])
    assert E.kr("wait", n)[0] == 1 and E.kr("cancel", n)[0] == 0     # idempotent
    # cancel while still queued behind a dependency: never launches
    # The dependency must stay live until q is cancelled, however slow the host is: a fixed-length "slow" dep (1.5 s) raced the
    # three kit-run process starts + the cancel under CI load (dep finished first -> q launched -> "succeeded != cancelled").
    dep, q = a + "-cxdep", a + "-cxq"
    assert E.start(dep, a, "hang", "--timeout", "60", wait=False)[0] == 0
    E.wait_state(dep, "running")
    assert E.start(q, a, "ok", "--after", dep, wait=False)[0] == 0
    assert E.kr("cancel", q)[0] == 0
    sq, _ = E.check_terminal(q, "cancelled", "aborted")
    assert sq["agent"] is None
    assert E.st(dep)["state"] == "running"                           # q was cancelled while its dependency was still live
    assert E.kr("cancel", dep)[0] == 0
    E.check_terminal(dep, "cancelled", "aborted")


def cell_crash(E, a):
    n = a + "-cr"
    rc, out, err = E.start(n, a, "crash")
    assert rc == 1, (rc, out, err)
    s, rec = E.check_terminal(n, "crashed", "failed")
    assert s["exit_code"] == 137 and s["adapter_outcome"] == "crash" and rec["exit_code"] == 137
    assert rec["trace"] is not None and s["tokens"] is not None      # the partial transcript is still evidence
    n2 = a + "-cr2"
    rc, out, err = E.start(n2, a, "failexit")
    assert rc == 1
    s2, _ = E.check_terminal(n2, "failed", "failed")
    assert s2["exit_code"] == 1


def cell_orphan_recover(E0, a):
    import copy
    E = copy.copy(E0)                    # `recover` is global to a state dir: isolate it from the other adapters' live runs
    E.state = os.path.join(E0.root, "state-orphan-" + a)
    n = a + "-orph"
    assert E.start(n, a, "hang", "--timeout", "60", wait=False)[0] == 0
    s = E.wait_state(n, "running")
    sup, ag = s["supervisor"], s["agent"]
    assert rl.is_alive(sup) and rl.is_alive(ag)
    os.kill(sup["pid"], signal.SIGKILL)                              # simulate a host-level loss of the supervisor
    end = time.time() + 5
    while rl.is_alive(sup) and time.time() < end:
        time.sleep(0.05)
    assert not rl.is_alive(sup) and rl.is_alive(ag)                  # the agent is now an orphan
    assert E.st(n)["state"] == "running"                             # nothing reconciled it yet: that is the bug recover fixes
    ob = a + "-orphbrief"
    os.makedirs(os.path.join(E.state, "runs", ob))
    open(os.path.join(E.state, "runs", ob, "brief.txt"), "w").write("half-created run\n")
    old = time.time() - 600                                           # past the start grace window (a fresh brief is a start in progress)
    os.utime(os.path.join(E.state, "runs", ob, "brief.txt"), (old, old))
    rc, out, err = E.kr("recover")
    assert rc == 0 and n in out and ob in out, (rc, out, err)
    s, rec = E.check_terminal(n, "lost", "unknown")
    assert gone(ag), "recover must stop the verified orphan agent group"
    s2, rec2 = E.check_terminal(ob, "lost", "unknown")
    assert "orphan brief" in s2["reason"] and rec2["adapter"] == "unknown"
    assert E.kr("recover")[1].strip().endswith("recovered 0 run(s)")     # idempotent
    rc, out, err = E.kr("wait", n)
    assert rc == 1
    # `wait` itself settles an orphan it is waiting on (no explicit recover needed)
    w = a + "-orphwait"
    assert E.start(w, a, "hang", "--timeout", "60", wait=False)[0] == 0
    sw = E.wait_state(w, "running")
    os.kill(sw["supervisor"]["pid"], signal.SIGKILL)
    rc, out, err = E.kr("wait", w, "--timeout", "20")
    assert rc == 1, (rc, out, err)
    sw2, _ = E.check_terminal(w, "lost", "unknown")
    assert gone(sw["agent"])


def cell_policy_deny(E, a):
    cases = [("opus", ["--tier", "opus"], "model-not-allowed"),
             ("sbx", ["--tier", "sonnet", "--sandbox", "full-access"], "sandbox-required"),
             ("cost", ["--est-tokens", '{"input":900000000,"cache_creation":0,"cache_read":0,"output":0}'], "cost-exceeds-ceiling"),
             ("mdl", ["--model", "some-unlisted-model"], "model-not-allowed")]
    for tag, extra, code in cases:
        n = "%s-deny-%s" % (a, tag)
        rc, out, err = E.start(n, a, "ok", *extra)
        assert rc == 3, (tag, rc, out, err)
        assert "DENIED" in err and code in " ".join(v["code"] for v in E.violations(n)), (tag, E.violations(n))
        s, rec = E.check_terminal(n, "denied", "aborted")
        assert s["agent"] is None and s["supervisor"] is None and not os.path.exists(os.path.join(E.state, "runs", n, "stdout.1.log"))
        assert any(v["stage"] == "pre" and v["code"] == code for v in s["violations"]), s["violations"]
    # allowed_adapters is enforced too (config variant that removes the adapter)
    org = json.load(open(os.path.join(LAYERS, "org.json")))
    org["agents"]["allowed_adapters"] = ["some-other-tool"]
    p = os.path.join(E.root, "org-noadapter-%s.json" % a)
    json.dump(org, open(p, "w"))
    n = a + "-deny-adapter"
    rc, out, err = E.start(n, a, "ok", layers=["--org", p, "--team", os.path.join(LAYERS, "team.json")])
    assert rc == 3 and any(v["code"] == "adapter-not-allowed" for v in E.violations(n))
    # fail closed: a model that cannot be priced under max_cost_per_run is refused, not waved through
    org = json.load(open(os.path.join(LAYERS, "org.json")))
    org["policy"]["allowed_models"].append("gpt-6.1-terra")
    p = os.path.join(E.root, "org-unpriced-%s.json" % a)
    json.dump(org, open(p, "w"))
    n = a + "-deny-unpriced"
    rc, out, err = E.start(n, a, "ok", "--model", "gpt-6.1-terra", layers=["--org", p])
    assert rc == 3 and any(v["code"] == "cost-unpriced" for v in E.violations(n)), E.violations(n)


def cell_nested_guard(E, a):
    n = a + "-nest"
    rc, out, err = E.start(n, a, "ok", env={"KIT_RUN_PARENT": "some-outer-run"})
    assert rc == 4, (rc, out, err)
    assert not os.path.exists(os.path.join(E.state, "runs", n)), "a refused nested start must not create a run"
    assert any(v["code"] == "nested-dispatch" and v["stage"] == "guard" for v in E.violations(n))
    assert E.kr("cancel", a + "-cx", env={"KIT_RUN_PARENT": "x"})[0] in (4, 6)
    assert E.kr("send", a + "-rs", "x", env={"KIT_RUN_PARENT": "x"})[0] == 4
    assert E.kr("list", env={"KIT_RUN_PARENT": "x"})[0] == 0         # read-only commands stay available inside a run
    n2 = a + "-nest-ok"
    rc, out, err = E.start(n2, a, "ok", layers=E.layers_nested, env={"KIT_RUN_PARENT": "some-outer-run", "KIT_RUN_DEPTH": "1"})
    assert rc == 0, (rc, out, err)
    s, rec = E.check_terminal(n2, "succeeded", "done")
    assert s["parent"] == "some-outer-run" and rec["parent"] == "some-outer-run" and s["depth"] == 1
    # the guard is armed inside the child: the agent process sees KIT_RUN_PARENT = its own run name
    assert "KIT_RUN_PARENT=" + n2 in open(os.path.join(E.state, "runs", n2, "stdout.1.log")).read()


def cell_blocked(E, a):
    n = a + "-blk"
    rc, out, err = E.start(n, a, "blocked")
    assert rc == 1, (rc, out, err)
    s, _ = E.check_terminal(n, "blocked", "blocked")
    assert s["adapter_outcome"] == "blocked"


def cell_report_policy(E, a):
    rc, *_ = E.start(a + "-rp-none", a, "noreport")
    assert rc == 1
    s, _ = E.check_terminal(a + "-rp-none", "failed", "failed")
    assert any(v["code"] == "report-missing" for v in s["violations"])
    assert E.start(a + "-rp-bad", a, "badreport")[0] == 1
    s, _ = E.check_terminal(a + "-rp-bad", "failed", "failed")
    assert any(v["code"] == "report-invalid" for v in s["violations"]) and s["report"]["valid"] is False and s["report"]["errors"]
    assert E.start(a + "-rp-part", a, "partial")[0] == 1
    s, rec = E.check_terminal(a + "-rp-part", "partial", "partial")
    assert rec["outcome_source"] == "report_json"
    # without require_report a missing report is fine
    org = json.load(open(os.path.join(LAYERS, "org.json")))
    org["policy"] = {}
    p = os.path.join(E.root, "org-nopolicy-%s.json" % a)
    json.dump(org, open(p, "w"))
    n = a + "-rp-free"
    rc, out, err = E.start(n, a, "noreport", layers=["--org", p])
    assert rc == 0, (rc, out, err)
    s, rec = E.check_terminal(n, "succeeded", "done")
    assert rec["outcome_source"] == "none" and s["report"]["valid"] is None


def cell_drift(E, a):
    n = a + "-drift"
    rc, out, err = E.start(n, a, "drift")
    assert rc == 1, (rc, out, err)
    s, _ = E.check_terminal(n, "failed", "failed")
    assert s["model_mismatch"] == ["unlisted-model-x"] and "post-run policy" in s["reason"]
    codes = [v["code"] for v in E.violations(n)]
    assert "model-mismatch" in codes and "model-not-allowed" in codes, codes


FUNCS = {"start-wait": cell_start_wait, "resume": cell_resume, "after-queue": cell_after_queue, "timeout": cell_timeout,
         "cancel": cell_cancel, "crash": cell_crash, "orphan-recover": cell_orphan_recover, "policy-deny": cell_policy_deny,
         "nested-guard": cell_nested_guard, "blocked": cell_blocked, "report-policy": cell_report_policy, "drift": cell_drift}
# nested-guard re-uses runs created by earlier cells of the same adapter, so cells run in this order
ORDER = ["start-wait", "resume", "after-queue", "timeout", "cancel", "crash", "orphan-recover", "policy-deny", "blocked",
         "report-policy", "drift", "nested-guard"]


def run_adapter(E, a):
    res = {}
    for c in ORDER:
        try:
            FUNCS[c](E, a)
            res[c] = None
        except Exception as ex:                                      # noqa: BLE001 - report every failing cell
            tb = traceback.extract_tb(sys.exc_info()[2])[-1]
            res[c] = "%s: %s (line %d: %s)" % (type(ex).__name__, ex, tb.lineno, (tb.line or "").strip()[:110])
    return res


def run_matrix(adapters=None, keep=False):
    adapters = adapters or ADAPTERS
    root = tempfile.mkdtemp(prefix="kit-run-e2e-")
    E = Env(root)
    with ThreadPoolExecutor(max_workers=len(adapters)) as ex:
        futs = {a: ex.submit(run_adapter, E, a) for a in adapters}
        out = {a: f.result() for a, f in futs.items()}
    return out, root


def render(out):
    w = max(len(c) for c in CELLS) + 2
    lines = ["%-14s" % "adapter" + "".join("%-*s" % (w, c) for c in CELLS)]
    for a, r in out.items():
        lines.append("%-14s" % a + "".join("%-*s" % (w, "PASS" if r[c] is None else "FAIL") for c in CELLS))
    n = sum(len(r) for r in out.values())
    bad = sum(1 for r in out.values() for v in r.values() if v)
    lines.append("")
    lines.append("cells: %d  pass: %d  fail: %d" % (n, n - bad, bad))
    for a, r in out.items():
        for c, v in r.items():
            if v:
                lines.append("FAIL %s / %s: %s" % (a, c, v))
    return "\n".join(lines), bad


if __name__ == "__main__":
    sel = [sys.argv[i + 1] for i, x in enumerate(sys.argv) if x == "--adapter" and i + 1 < len(sys.argv)]
    t0 = time.time()
    out, root = run_matrix(sel or None)
    text, bad = render(out)
    print(text)
    print("elapsed %.0fs, state under %s" % (time.time() - t0, root))
    sys.exit(1 if bad else 0)
