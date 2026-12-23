"""kit-bench engine: SWE-bench-style cases run through kit-run. stdlib only. See docs/BENCH.md.

Case dir  <cases>/<id>/case.json + repo.tar  (case.json: id, title, difficulty, kind, task, test_cmd, hidden_tests, solution,
wrong_fix, budget, repo_sha256). The agent only ever sees an extracted repo.tar plus the task statement; hidden tests and the
oracle files never enter the workdir before the run is over. A run: extract -> git baseline -> verify the visible tests FAIL ->
kit-run start --wait -> record patch size (git diff vs baseline) -> reset tests/ -> apply hidden tests -> run test_cmd -> record.
Solvers (mock mode): oracle (applies the case solution), noop (does nothing), wrong (plausible fix that fails hidden tests)."""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import bench_cases, resources, safety  # noqa: E402

SCHEMA_VERSION = 1
SOLVERS = ("oracle", "noop", "wrong")


def write(path, text):
    safety.write_text_atomic(path, text)


def make_tar(files):
    """Deterministic tar: sorted names, mtime 0, uid/gid 0, fixed mode."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for name in sorted(files):
            data = files[name].encode()
            ti = tarfile.TarInfo(name)
            ti.size, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname, ti.mode = len(data), 0, 0, 0, "", "", 0o644
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def build_cases(out_dir):
    """Write all synthetic cases under out_dir (idempotent, byte-identical on every run). Returns the list of ids."""
    ids = []
    for c in bench_cases.CASES:
        d = os.path.join(out_dir, c["id"])
        tar = make_tar(c["repo"])
        os.makedirs(d, exist_ok=True)
        safety.write_atomic(os.path.join(d, "repo.tar"), tar)
        meta = {k: c[k] for k in ("id", "title", "difficulty", "kind", "task", "test_cmd", "hidden_tests", "solution", "wrong_fix", "budget")}
        meta["repo_sha256"] = hashlib.sha256(tar).hexdigest()
        write(os.path.join(d, "case.json"), json.dumps(meta, indent=1, sort_keys=True) + "\n")
        ids.append(c["id"])
    return ids


def load_cases(cases_dir, only=None):
    out = []
    for n in sorted(os.listdir(cases_dir)):
        p = os.path.join(cases_dir, n, "case.json")
        if os.path.exists(p) and (not only or n in only):
            c = json.load(open(p))
            c["_dir"] = os.path.join(cases_dir, n)
            out.append(c)
    return out


def sh(argv, cwd, timeout=120):
    return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def run_tests(case, wd):
    r = sh(case["test_cmd"], wd)
    return r.returncode == 0, (r.stdout + r.stderr)[-400:]


def prepare(case, wd):
    os.makedirs(wd)
    with tarfile.open(os.path.join(case["_dir"], "repo.tar")) as t:
        t.extractall(wd, filter="data") if sys.version_info >= (3, 12) else t.extractall(wd)
    g = ["git", "-c", "user.name=bench", "-c", "user.email=bench@example.invalid"]
    for a in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "baseline"]):
        r = sh(g + a, wd)
        if r.returncode:
            raise RuntimeError("git %s failed: %s" % (a[0], __import__("core.safety", fromlist=["x"]).safe_text(r.stderr, 200)))


def patch_size(wd):
    sh(["git", "add", "-A"], wd)
    r = sh(["git", "diff", "--cached", "--numstat", "HEAD"], wd)
    files, add, dele, tests = 0, 0, 0, False
    for line in r.stdout.splitlines():
        a, d, name = line.split("\t", 2)
        files += 1
        add += int(a) if a.isdigit() else 0
        dele += int(d) if d.isdigit() else 0
        tests = tests or name.startswith("tests/")
    return {"files": files, "added": add, "deleted": dele}, tests


def apply_hidden(case, wd):
    """Reset tests/ to the baseline (agent edits to tests never count), then drop in the hidden tests."""
    shutil.rmtree(os.path.join(wd, "tests"), ignore_errors=True)
    sh(["git", "checkout", "-q", "HEAD", "--", "tests"], wd)
    for path, text in case["hidden_tests"].items():
        write(os.path.join(wd, path), text)


def task_text(case):
    return ("%s\n\nThe repository is the current directory. Run the tests with: %s\nThey currently fail. Change only non-test source "
            "files; do not edit anything under tests/. Reply DONE when finished.\n" % (case["task"], " ".join(case["test_cmd"])))


def mock_scenario(solver, cases, tokens, model="model-x"):
    acts = {}
    for c in cases:
        files = c["solution"] if solver == "oracle" else c["wrong_fix"] if solver == "wrong" else {}
        acts[c["id"]] = [{"write": p, "content": t} for p, t in sorted(files.items())]
    return {"name": "bench-" + solver, "model": model, "tokens": tokens, "default": [], "cases": acts}


def kit_config(adapter, tier, model, provider, budget, mock_scn_dir=None):
    agents = {"allowed_adapters": [adapter], "headless": {"timeout_s": int(budget["time_s"])}}
    if mock_scn_dir:
        agents["command"] = {"*": [resources.script("mock-agent"), "--scenario", "{scenario_path}", "--case", "{case}",
                                   "--name", "{name}", "--tier", "{tier}", "--model", "{model}", "--session-id", "{session_id}",
                                   "--transcript-dir", "{log_dir}", "--profile", "{adapter}", "--state-file", "{state_file}",
                                   "--workdir", "{workdir}", "{resume}"]}
    return {"layer": "project", "tier": tier, "models": {tier: model}, "agents": agents,
            "schema_version": 2,
            "policy": dict({"allowed_providers": [provider]} if provider else {}, allowed_models=[model],
                           max_cost_per_run=float(budget["cost_usd"]), require_sandbox=True, allow_nested_runs=False)}


def run_case(case, root, solver, adapter, tier, model, provider, mock_scn=None, keep=False):
    """One case x one solver. Returns a result-case dict (schemas/bench-result.schema.json)."""
    tag = "%s-%s" % (case["id"], solver)
    wd, state = os.path.join(root, "work", tag), os.path.join(root, "state")
    res = {"case_id": case["id"], "difficulty": case["difficulty"], "kind": case["kind"], "solver": solver, "run_name": tag,
           "baseline_fails": None, "visible_pass": None, "hidden_pass": None, "resolved": False, "lifecycle_state": None,
           "patch": {"files": 0, "added": 0, "deleted": 0}, "tests_modified": False, "turns": None, "tokens": None,
           "cost_usd": None, "wall_s": None, "error": None}
    try:
        prepare(case, wd)
        ok, _ = run_tests(case, wd)
        res["baseline_fails"] = not ok
        if ok:
            res["error"] = "invalid case: visible tests already pass on the baseline"
            return res
        cfgp = os.path.join(root, "cfg-%s.json" % tag)
        safety.write_json_atomic(cfgp, kit_config(adapter, tier, model, provider, case["budget"], mock_scn))
        taskp = os.path.join(root, "task-%s.txt" % tag)
        write(taskp, task_text(case))
        cmd = [resources.script("kit-run"), "--state-dir", state, "--config", cfgp, "start", tag, "--adapter", adapter,
               "--cwd", wd, "--task-file", taskp, "--wait", "--timeout", str(case["budget"]["time_s"])]
        if mock_scn:
            cmd += ["--var", "scenario_path=" + mock_scn, "--var", "case=" + case["id"]]
        t0 = time.time()
        r = sh(cmd, root, timeout=case["budget"]["time_s"] + 120)
        st = json.load(open(os.path.join(state, "runs", tag, "state.json")))
        res["lifecycle_state"] = st["state"]
        start = st.get("round_started_epoch") or st.get("started_epoch")
        res["wall_s"] = round((st["ended_epoch"] - start) if start and st.get("ended_epoch") else time.time() - t0, 3)
        res["tokens"] = st.get("tokens")
        res["cost_usd"] = (st.get("cost") or {}).get("usd_high")
        tr = os.path.join(state, "runs", tag, "trace.json")
        if os.path.exists(tr):
            res["turns"] = (json.load(open(tr)).get("summary") or {}).get("n_turns")
        if st["state"] == "denied":
            res["error"] = "policy denied: %s" % st.get("reason")
        res["patch"], res["tests_modified"] = patch_size(wd)
        apply_hidden(case, wd)
        res["hidden_pass"], _ = run_tests(case, wd)
        # visible-only result: re-run just the visible module
        v = sh(["python3", "-m", "unittest", "tests.test_visible"], wd)
        res["visible_pass"] = v.returncode == 0
        res["resolved"] = bool(res["hidden_pass"]) and st["state"] == "succeeded"
    except Exception as ex:   # a harness error is recorded, never silently turned into a pass
        res["error"] = "%s: %s" % (type(ex).__name__, ex)
    finally:
        if not keep:
            shutil.rmtree(wd, ignore_errors=True)
    return res


def aggregate(cases):
    n = len(cases)
    solved = [c for c in cases if c["resolved"]]
    costs = [c["cost_usd"] for c in cases if c["cost_usd"] is not None]
    walls = [c["wall_s"] for c in cases if c["wall_s"] is not None]
    by = {}
    for c in cases:
        b = by.setdefault(str(c["difficulty"]), {"n": 0, "solved": 0})
        b["n"] += 1
        b["solved"] += 1 if c["resolved"] else 0
    total = round(sum(costs), 6) if costs else None
    return {"n": n, "solved": len(solved), "pass_at_1": round(len(solved) / n, 4) if n else None,
            "total_cost_usd": total, "cost_per_solved_usd": round(total / len(solved), 6) if (solved and total is not None) else None,
            "mean_wall_s": round(sum(walls) / len(walls), 3) if walls else None,
            "total_patch_lines": sum(c["patch"]["added"] + c["patch"]["deleted"] for c in cases), "by_difficulty": by}


def run_bench(cases_dir, root, solver, adapter, tier, model, provider=None,
              only=None, mock=True, keep=False, tokens=None):
    cases = load_cases(cases_dir, only)
    scn = None
    if mock:
        scn = os.path.join(root, "scenario-%s.json" % solver)
        write(scn, json.dumps(mock_scenario(solver, cases, tokens or {"input": 2000, "cache_creation": 0, "cache_read": 0, "output": 400}, model)))
    label = solver if mock else "real-agent"
    out = [run_case(c, root, label, adapter, tier, model, provider, scn, keep) for c in cases]
    return {"schema_version": SCHEMA_VERSION, "bench_id": "kit-bench-synthetic-12", "synthetic": bool(mock), "adapter": adapter,
            "solver": label, "model": model, "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "cases": out, "aggregate": aggregate(out)}


def table(results):
    """results: list of result docs -> text table solver x case (R = resolved, v = visible-only pass, . = fail, ! = harness error)."""
    ids = [c["case_id"] for c in results[0]["cases"]]
    lines = ["%-8s " % "solver" + " ".join(i[:3] for i in ids) + "   pass@1  solved  $/solved"]  # trunc-ok: list length cap
    for r in results:
        cells = []
        for c in r["cases"]:
            cells.append(" ! " if c["error"] else " R " if c["resolved"] else " v " if c["visible_pass"] else " . ")
        a = r["aggregate"]
        lines.append("%-8s %s   %-7s %2d/%-3d  %s" % (r["solver"], " ".join(cells), a["pass_at_1"], a["solved"], a["n"], a["cost_per_solved_usd"]))
    return "\n".join(lines)
