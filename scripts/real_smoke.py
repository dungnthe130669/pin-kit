#!/usr/bin/env python3
"""Opt-in REAL-agent smoke for one adapter, driven entirely through kit-run (no mocks). Costs real tokens (cheapest tier,
trivial tasks, 7 real runs). Requires KIT_REAL=1 (otherwise prints SKIP and exits 0).

  KIT_REAL=1 python3 scripts/real_smoke.py [--adapter claude-code] [--root DIR] [--only abcdefgh]

Cases: (a) start --wait   (b) send/resume in the same session   (c) --timeout kill proof
       (d) policy deny before launch (no process spawned)        (e) tier-smoke core through the real adapter
       (f) cancel a running real agent  (g) invalid model id -> failed  (h) --after ordering of two real runs
Provider access comes from the caller's environment; this script never reads or prints it. Exit 0 all PASS, 1 any FAIL,
2 environment problem (BLOCKED)."""
import json, os, subprocess, sys, tempfile, time, uuid

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
import adapters  # noqa: E402
from core import run_lifecycle as rl, run_record, tier_smoke  # noqa: E402

# Per-adapter profile. To add an adapter: add an entry, make sure the CLI is installed and authenticated for the operator,
# and fill the three task prompts' expectations if the tool's tool names differ (see docs/REAL-VALIDATION.md).
PROFILES = {
    "claude-code": {"cheap_tier": "haiku", "cheap_model": "claude-haiku-5-5", "denied_model": "claude-sonnet-5-5",
                    "provider": "anthropic", "tools": {"shell": "Bash", "write": "Write"}},
}
# --tier selects which model the whole smoke pins (default: the profile's cheap tier). Real-run cost grows with the tier.
TIER_MODELS = {"claude-code": {"haiku": "claude-haiku-5-5", "sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5"}}


def apply_tier(name, tier):
    P = dict(PROFILES[name])
    if tier:
        m = TIER_MODELS[name][tier]
        other = [v for k, v in TIER_MODELS[name].items() if k != tier][0]
        P.update(cheap_tier=tier, cheap_model=m, denied_model=other)
    return P


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)


class Smoke:
    def __init__(self, adapter, root, tier=None):
        self.a, self.P, self.root = adapter, apply_tier(adapter, tier), root
        self.ad = adapters.get(adapter)
        self.state = os.path.join(root, "state")
        os.makedirs(root, exist_ok=True)
        self.cfg_path = os.path.join(root, "cfg.json")
        json.dump({"schema_version": 2, "layer": "project", "tier": self.P["cheap_tier"],
                   "models": {self.P["cheap_tier"]: self.P["cheap_model"]},
                   "agents": {"allowed_adapters": [adapter], "headless": {"timeout_s": 240}},
                   "policy": {"allowed_providers": [self.P["provider"]], "allowed_models": [self.P["cheap_model"]],
                              "max_cost_per_run": 2.0, "require_sandbox": True, "allow_nested_runs": False}},
                  open(self.cfg_path, "w"))
        self.rows, self.real_runs, self.only = [], 0, ''

    def kr(self, *args, timeout=400):
        r = sh(os.path.join(KIT, "bin", "kit-run"), "--state-dir", self.state, "--config", self.cfg_path, *args, timeout=timeout)
        return r.returncode, r.stdout, r.stderr

    def task(self, name, text):
        p = os.path.join(self.root, name + ".task.txt")
        open(p, "w").write(text + "\n")
        cwd = os.path.join(self.root, "cwd-" + name)
        os.makedirs(cwd, exist_ok=True)
        return p, cwd

    def st(self, name):
        return json.load(open(os.path.join(self.state, "runs", name, "state.json")))

    def row(self, case, ok, evidence):
        self.rows.append((case, ok if ok == "SKIP" else ("PASS" if ok else "FAIL"), evidence))

    def guard(self, case, fn):
        try:
            self.row(case, *fn())
        except AssertionError as ex:
            self.row(case, False, "assert: %s" % ex)
        except Exception as ex:
            self.row(case, False, "error: %r" % (ex,))

    # ------------------------------------------------------------------------------------------- cases
    def case_a(self):
        word = "kitword-" + uuid.uuid4().hex[:6]
        self.word = word
        t, cwd = self.task("ra", "Run the shell command `echo hello-kit`. Then create a file named memo.txt in the current "
                                 "directory containing exactly the single word %s . Then reply OK." % word)
        self.cwd_a = cwd
        rc, out, err = self.kr("start", "ra", "--adapter", self.a, "--cwd", cwd, "--task-file", t, "--wait", "--timeout", "200")
        self.real_runs += 1
        s = self.st("ra")
        assert rc == 0 and s["state"] == "succeeded", (rc, s["state"], s.get("reason"), err[-200:])
        rec = json.load(open(os.path.join(self.state, "records", "ra.json")))
        assert not run_record.validate(rec), run_record.validate(rec)
        assert self.P["cheap_model"] in s["models_seen"] and not s["model_mismatch"], s["models_seen"]
        tok = s["tokens"]
        assert tok and sum(tok.values()) > 0, tok
        tr = json.load(open(os.path.join(self.state, "runs", "ra", "trace.json")))
        tools = tr["summary"]["tool_histogram"]
        assert tools.get(self.P["tools"]["shell"], 0) >= 1 and tr["summary"]["n_turns"] >= 1, tools
        assert open(os.path.join(cwd, "memo.txt")).read().strip() == word
        # independent cross-check: the tool's own stdout result line must agree with the transcript-derived token totals
        res = [json.loads(l) for l in open(os.path.join(self.state, "runs", "ra", "stdout.1.log")) if l.startswith("{")]
        res = [d for d in res if d.get("type") == "result"]
        if res and isinstance(res[-1].get("usage"), dict):
            u = res[-1]["usage"]
            want = {"input": u.get("input_tokens"), "cache_creation": u.get("cache_creation_input_tokens"),
                    "cache_read": u.get("cache_read_input_tokens"), "output": u.get("output_tokens")}
            assert want == tok, "trace tokens %s != stdout result usage %s" % (tok, want)
        self.sid_a, self.turns_a = s["session_id"], tr["summary"]["n_turns"]
        return True, "session=%s models=%s tokens=%s tools=%s record_valid tokens==stdout.result.usage cost=$%s" % (
            s["session_id"], s["models_seen"], tok, tools, (s["cost"] or {}).get("usd_high"))

    def case_b(self):
        rc, out, err = self.kr("send", "ra", "Read memo.txt. Write the word it contains (nothing else) to a new file named "
                                             "followup.txt, then reply DONE.", "--wait", "--timeout", "200")
        self.real_runs += 1
        s = self.st("ra")
        assert rc == 0 and s["state"] == "succeeded", (rc, s["state"], s.get("reason"), err[-200:])
        assert s["rounds"] == 2 and s["session_id"] == self.sid_a, (s["rounds"], s["session_id"])
        assert open(os.path.join(self.cwd_a, "followup.txt")).read().strip() == self.word
        tr = json.load(open(os.path.join(self.state, "runs", "ra", "trace.json")))
        assert tr["summary"]["n_turns"] > self.turns_a, "trace did not grow across rounds"
        assert self.P["cheap_model"] in s["models_seen"] and not s["model_mismatch"]
        rec = json.load(open(os.path.join(self.state, "records", "ra.json")))
        assert not run_record.validate(rec)
        return True, "same session=%s rounds=2 turns %d->%d followup.txt==memo word" % (s["session_id"], self.turns_a, tr["summary"]["n_turns"])

    C_TIMEOUT = 3          # seconds; must stay < 0.5 x the shortest real run (precheck below), so the agent cannot finish first

    def min_real_duration(self):
        """Shortest observed duration (s) of a successful real round: every run state under the known real-run dirs
        (state.json round_started_epoch -> ended_epoch). None if nothing measured."""
        durs = []
        for d in {self.root, "/tmp/kitreal2", "/tmp/kitreal3", "/tmp/kitreal5"}:
            for dp, _, fs in os.walk(d) if os.path.isdir(d) else []:
                if "state.json" in fs and os.sep + "runs" + os.sep in dp + os.sep:
                    try:
                        s = json.load(open(os.path.join(dp, "state.json")))
                        if s.get("state") == "succeeded" and s.get("round_started_epoch") and s.get("ended_epoch"):
                            durs.append(s["ended_epoch"] - s["round_started_epoch"])
                    except (OSError, ValueError, TypeError):
                        pass
        return min(durs) if durs else None

    def case_c(self):
        m = self.min_real_duration()
        if m is None or m < 2 * self.C_TIMEOUT:
            return "SKIP", "invalid: min measured real-run duration %s s < 2 x timeout %d s (cannot guarantee the agent is still running)" % (
                None if m is None else "%.1f" % m, self.C_TIMEOUT)
        marker = "sleep %d" % (200 + os.getpid() % 50)       # unusual duration = unique /proc marker
        t, cwd = self.task("rc", "Run exactly this shell command and wait for it to finish: `%s`. Then reply OK." % marker)
        rc, out, err = self.kr("start", "rc", "--adapter", self.a, "--cwd", cwd, "--task-file", t, "--wait", "--timeout", str(self.C_TIMEOUT))
        self.real_runs += 1
        s = self.st("rc")
        assert s["state"] == "timeout", (rc, s["state"], s.get("reason"))
        pid = (s.get("agent") or {}).get("pid")
        assert pid, "no agent pid recorded"
        time.sleep(1.0)
        assert not rl.group_exists(pid), "process group %s still exists" % pid
        self.no_leftover(marker)
        return True, "timeout=%ds (min real run %.1fs) state=timeout outcome=%s pgid=%s gone, no leftover '%s' process" % (
            self.C_TIMEOUT, m, s["outcome"], pid, marker)

    @staticmethod
    def proc_with(marker):
        found = []
        for d in os.listdir("/proc"):
            if d.isdigit() and int(d) != os.getpid():
                try:
                    if marker in open("/proc/%s/cmdline" % d, "rb").read().decode(errors="replace").replace("\0", " "):
                        found.append(d)
                except OSError:
                    pass
        return found

    def no_leftover(self, marker):
        left = self.proc_with(marker)
        assert not left, "leftover processes carrying the task marker: %s" % left

    def case_f(self):
        marker = "sleep %d" % (300 + os.getpid() % 50)
        t, cwd = self.task("rf", "Run exactly this shell command and wait for it to finish: `%s`. Then reply OK." % marker)
        rc, out, err = self.kr("start", "rf", "--adapter", self.a, "--cwd", cwd, "--task-file", t, "--timeout", "200")
        self.real_runs += 1
        assert rc == 0, (rc, err[-200:])
        end = time.time() + 90                      # wait until the agent really runs the marker command (cancel a working run)
        while time.time() < end and not self.proc_with(marker):
            time.sleep(0.5)
        assert self.proc_with(marker), "agent never started the marker command within 90 s"
        pid = (self.st("rf").get("agent") or {}).get("pid")
        assert pid and rl.group_exists(pid), "agent group not running before cancel"
        rc, out, err = self.kr("cancel", "rf")
        s = self.st("rf")
        assert s["state"] == "cancelled", (rc, s["state"], s.get("reason"))
        time.sleep(1.0)
        assert not rl.group_exists(pid), "process group %s still exists after cancel" % pid
        self.no_leftover(marker)
        rec = json.load(open(os.path.join(self.state, "records", "rf.json")))
        assert not run_record.validate(rec) and rec["outcome"] == "aborted", rec["outcome"]
        return True, "cancelled while '%s' was running; cancel rc=%d state=cancelled pgid=%s gone, no leftover, record outcome=aborted" % (marker, rc, pid)

    def case_g(self):
        bad = "claude-no-such-model-9"
        cfg = json.load(open(self.cfg_path))
        cfg["models"] = {self.P["cheap_tier"]: bad}
        cfg["policy"] = {"allowed_providers": [self.P["provider"]], "allowed_models": [bad], "require_sandbox": True,
                         "allow_nested_runs": False}
        cp = os.path.join(self.root, "cfg-g.json")
        json.dump(cfg, open(cp, "w"))
        t, cwd = self.task("rg", "Reply OK.")
        r = sh(os.path.join(KIT, "bin", "kit-run"), "--state-dir", self.state, "--config", cp, "start", "rg", "--adapter", self.a,
               "--cwd", cwd, "--task-file", t, "--model", bad, "--provider", self.P["provider"], "--wait", "--timeout", "120", timeout=200)
        self.real_runs += 1
        s = self.st("rg")
        rec = json.load(open(os.path.join(self.state, "records", "rg.json")))
        assert r.returncode != 0 and s["state"] in ("failed", "crashed"), (r.returncode, s["state"], s.get("reason"))
        assert not run_record.validate(rec) and rec["outcome"] == "failed" and rec["exit_code"] not in (None, 0), (rec["outcome"], rec["exit_code"])
        return True, "invalid model id -> kit exit=%d state=%s tool exit_code=%s reason=%r record outcome=failed" % (
            r.returncode, s["state"], rec["exit_code"], (s.get("reason") or "")[:80])

    def case_h(self):
        t1, c1 = self.task("rh1", "Create a file named h1.txt in the current directory containing the word one, then reply OK.")
        t2, c2 = self.task("rh2", "Create a file named h2.txt in the current directory containing the word two, then reply OK.")
        rc, _, err = self.kr("start", "rh1", "--adapter", self.a, "--cwd", c1, "--task-file", t1, "--timeout", "200")
        self.real_runs += 1
        assert rc == 0, (rc, err[-200:])
        rc, _, err = self.kr("start", "rh2", "--adapter", self.a, "--cwd", c2, "--task-file", t2, "--after", "rh1", "--wait", "--timeout", "200")
        self.real_runs += 1
        s1, s2 = self.st("rh1"), self.st("rh2")
        assert rc == 0 and s1["state"] == "succeeded" and s2["state"] == "succeeded", (rc, s1["state"], s2["state"], s2.get("reason"))
        assert s2["started_epoch"] >= s1["ended_epoch"], "rh2 started %.2f before rh1 ended %.2f" % (s2["started_epoch"], s1["ended_epoch"])
        assert open(os.path.join(c1, "h1.txt")).read().strip().lower() == "one" and open(os.path.join(c2, "h2.txt")).read().strip().lower() == "two"
        return True, "rh2 --after rh1: rh1 ended %.1fs before rh2 started; both succeeded, files correct" % (s2["started_epoch"] - s1["ended_epoch"])

    def case_d(self):
        t, cwd = self.task("rd", "Reply OK.")
        before = set(os.listdir(os.path.dirname(self.ad.default_log_dir(cwd)))) if os.path.isdir(os.path.dirname(self.ad.default_log_dir(cwd))) else set()
        rc, out, err = self.kr("start", "rd", "--adapter", self.a, "--cwd", cwd, "--task-file", t, "--model", self.P["denied_model"], "--wait")
        s = self.st("rd")
        assert rc == 3 and s["state"] == "denied", (rc, s["state"])
        assert not s.get("agent") and not s.get("supervisor"), "a process was spawned: %s %s" % (s.get("agent"), s.get("supervisor"))
        d = os.path.join(self.state, "runs", "rd")
        assert not any(f.startswith("stdout") for f in os.listdir(d)), "stdout log exists -> process was launched"
        assert not os.path.isdir(self.ad.default_log_dir(cwd)), "tool session dir exists -> tool ran"
        return True, "exit=3 state=denied reason=%r no agent/supervisor/stdout/session-dir" % s["reason"][:70]

    def case_e(self):
        cwd = os.path.join(self.root, "cwd-tier")
        os.makedirs(cwd, exist_ok=True)
        logdir = self.ad.default_log_dir(cwd)
        cfg = {"expect": {self.P["cheap_tier"]: self.P["cheap_model"]}, "tool": "claude", "tool_source": None,
               "dispatch_cmd": ["claude", "-p", "{brief}", "--model", self.P["cheap_model"], "--session-id", "{uuid}",
                                "--output-format", "json"],
               "tier_env": "KIT_TIER", "executor_env": "", "state_dir": os.path.join(self.root, "smoke"),
               "projects_dir": logdir, "cwd": cwd, "brief": "Reply with the single word OK.", "name_prefix": "realsmoke",
               "dispatch_in_cwd": True}
        out, err = [], []
        rc = tier_smoke.run(cfg, lambda sid: self.ad.models_in(logdir, sid), env=dict(os.environ), out=out.append, err=err.append)
        self.real_runs += 1
        assert rc == 0, "tier_smoke rc=%s %s" % (rc, " ".join(err)[-300:])
        return True, "tier-smoke core: %s" % " | ".join(l.strip() for l in out[1:2])

    def run(self):
        for case, fn in (("a start --wait", self.case_a), ("b send/resume", self.case_b), ("c --timeout kill", self.case_c),
                         ("d policy deny", self.case_d), ("e tier-smoke core", self.case_e), ("f cancel running", self.case_f),
                         ("g bad model id", self.case_g), ("h --after order", self.case_h)):
            if self.only and case[0] not in self.only:
                continue
            if case.startswith("b") and self.rows and self.rows[0][1] != "PASS":
                self.row(case, False, "skipped: (a) failed")
                continue
            self.guard(case, fn)
        print("\nreal-smoke  adapter=%s  real_runs=%d  root=%s" % (self.a, self.real_runs, self.root))
        print("%-20s %-5s %s" % ("case", "res", "evidence"))
        for c, r, e in self.rows:
            print("%-20s %-5s %s" % (c, r, e))
        return 0 if all(r in ("PASS", "SKIP") for _, r, _ in self.rows) else 1


def main(a):
    if os.environ.get("KIT_REAL") != "1":
        print("real-smoke: SKIP (set KIT_REAL=1 to run real agent calls; they cost real tokens)")
        return 0
    name = a[a.index("--adapter") + 1] if "--adapter" in a else "claude-code"
    if name not in PROFILES:
        print("real-smoke: no profile for adapter %r (have %s); see docs/REAL-VALIDATION.md to add one" % (name, sorted(PROFILES)))
        return 2
    exe = adapters.get(name).executable
    if not any(os.access(os.path.join(p, exe), os.X_OK) for p in os.environ.get("PATH", "").split(os.pathsep)):
        print("real-smoke: BLOCKED: %s not installed / not on PATH" % exe)
        return 2
    root = a[a.index("--root") + 1] if "--root" in a else tempfile.mkdtemp(prefix="run-", dir=os.environ.get("KIT_REAL_BASE", "/tmp/kitreal5")) \
        if os.path.isdir(os.environ.get("KIT_REAL_BASE", "/tmp/kitreal5")) else tempfile.mkdtemp(prefix="kit-real-")
    sm = Smoke(name, root, a[a.index("--tier") + 1] if "--tier" in a else None)
    sm.only = a[a.index("--only") + 1] if "--only" in a else ""   # e.g. --only cd : rerun just those cases
    return sm.run()


sys.exit(main(sys.argv[1:]))
