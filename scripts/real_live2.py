#!/usr/bin/env python3
"""Opt-in REAL-agent live checks beyond real_smoke (claude-code, haiku). KIT_REAL=1 required. 3 real runs:
 (o) orphan: SIGKILL only the kit supervisor (pid from state.json, never by name) -> `recover` settles `lost`, stops agent group
 (s) send after a failed first round: round 1 is killed by --timeout 3, then `send` must resume the SAME real session."""
import json, os, signal, subprocess, sys, tempfile, time
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
import adapters  # noqa
from core import run_lifecycle as rl, run_record  # noqa

M = "claude-haiku-5-5"


def main():
    if os.environ.get("KIT_REAL") != "1":
        print("real-live2: SKIP (KIT_REAL=1)"); return 0
    base = os.environ.get("KIT_REAL_BASE", "/tmp/kitreal5")
    os.makedirs(base, exist_ok=True)
    root = tempfile.mkdtemp(prefix="live2-", dir=base)
    state = os.path.join(root, "state"); cfg = os.path.join(root, "cfg.json")
    json.dump({"schema_version": 2, "layer": "project", "tier": "haiku", "models": {"haiku": M},
               "agents": {"allowed_adapters": ["claude-code"], "headless": {"timeout_s": 240}},
               "policy": {"allowed_providers": ["anthropic"], "allowed_models": [M], "max_cost_per_run": 2.0,
                          "require_sandbox": True, "allow_nested_runs": False}}, open(cfg, "w"))
    def kr(*a):
        r = subprocess.run([os.path.join(KIT, "bin", "kit-run"), "--state-dir", state, "--config", cfg, *a], capture_output=True, text=True, timeout=400)
        return r.returncode, r.stdout, r.stderr
    def st(n): return json.load(open(os.path.join(state, "runs", n, "state.json")))
    def task(n, t):
        p = os.path.join(root, n + ".txt"); open(p, "w").write(t + "\n")
        c = os.path.join(root, "cwd-" + n); os.makedirs(c); return p, c
    def procs(marker):
        out = []
        for d in os.listdir("/proc"):
            if d.isdigit():
                try:
                    if marker in open("/proc/%s/cmdline" % d, "rb").read().decode(errors="replace").replace("\0", " "): out.append(d)
                except OSError: pass
        return out
    res = []
    # ---- (o) orphan
    try:
        marker = "sleep %d" % (400 + os.getpid() % 50)
        t, c = task("ro", "Run exactly this shell command and wait for it to finish: `%s`. Then reply OK." % marker)
        rc, _, e = kr("start", "ro", "--adapter", "claude-code", "--cwd", c, "--task-file", t, "--timeout", "300")
        assert rc == 0, (rc, e[-200:])
        end = time.time() + 90
        while time.time() < end and not [p for p in procs(marker) if int(p) != os.getpid()]: time.sleep(0.5)
        assert procs(marker), "agent never started marker"
        s = st("ro"); sup = (s.get("supervisor") or {}).get("pid"); ag = (s.get("agent") or {}).get("pid")
        assert sup and ag and rl.group_exists(ag), (sup, ag)
        os.kill(int(sup), signal.SIGKILL)               # only the supervisor, by pid from the state file
        time.sleep(1.0)
        assert rl.group_exists(ag), "agent group died with supervisor (expected orphan)"
        s_mid = st("ro")["state"]
        rc, out, e = kr("recover")
        s = st("ro")
        assert s["state"] == "lost", (rc, s["state"], s.get("reason"))
        time.sleep(1.0)
        assert not rl.group_exists(ag), "agent group still alive after recover"
        assert not procs(marker), "leftover marker process"
        rc2, _, _ = kr("wait", "ro")
        rec = json.load(open(os.path.join(state, "records", "ro.json")))
        assert not run_record.validate(rec), run_record.validate(rec)
        res.append(("orphan recover", "PASS", "supervisor pid %s SIGKILLed; state before recover=%s (agent pgid %s alive); recover rc=%d -> state=lost outcome=%s; agent group gone, no leftover; wait rc=%d; record valid outcome=%s" % (sup, s_mid, ag, rc, s["outcome"], rc2, rec["outcome"])))
    except Exception as ex:
        res.append(("orphan recover", "FAIL", repr(ex)))
    # ---- (s) send after failed round
    try:
        word = "kw-" + os.urandom(3).hex()
        t, c = task("rs", "Run the shell command `sleep 60`, then create memo.txt containing the word %s, then reply OK." % word)
        rc, _, e = kr("start", "rs", "--adapter", "claude-code", "--cwd", c, "--task-file", t, "--wait", "--timeout", "3")
        s1 = st("rs"); assert s1["state"] == "timeout", (rc, s1["state"], s1.get("reason"))
        sid = s1["session_id"]
        rc, _, e = kr("send", "rs", "Create a file named after.txt containing the word resumed, then reply DONE.", "--wait", "--timeout", "200")
        s2 = st("rs")
        assert rc == 0 and s2["state"] == "succeeded", (rc, s2["state"], s2.get("reason"), e[-200:])
        assert s2["rounds"] == 2 and s2["session_id"] == sid, (s2["rounds"], s2["session_id"], sid)
        assert open(os.path.join(c, "after.txt")).read().strip().lower() == "resumed"
        rec = json.load(open(os.path.join(state, "records", "rs.json")))
        assert not run_record.validate(rec)
        res.append(("send after failed round", "PASS", "round1 state=timeout (3 s); send -> state=succeeded rounds=2 same session=%s; after.txt correct; record valid" % sid))
    except Exception as ex:
        res.append(("send after failed round", "FAIL", repr(ex)))
    print("\nreal-live2 root=%s real_runs=2 (orphan 1, send-after-fail 2 rounds = 2 invocations)" % root)
    for r in res: print("%-26s %-5s %s" % r)
    return 0 if all(r[1] == "PASS" for r in res) else 1
sys.exit(main())
