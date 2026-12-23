"""Vendor-neutral tier smoke: assert that a requested tier really reaches the expected model, and that the
runnable tool is the repo copy (no drift). All environment specifics come from a config dict:

  expect        {tier: model_id}
  tool          path of the installed tool used to dispatch
  tool_source   path it must resolve to (drift check); null = skip
  dispatch_cmd  argv template, placeholders {tool} {name} {cwd} {brief}
  tier_env      env var name carrying the tier (e.g. a deployment's tier variable)
  executor_env  env var that, when set, means "inside an executor" -> refuse (exit 2)
  state_dir     where dispatch writes <name>.json with session_id
  cwd, brief, name_prefix
  dispatch_in_cwd  true = run the dispatch command with cwd = `cwd` (tools that key their logs by cwd)
  {uuid}        placeholder: fresh UUID4 per dispatch (for tools that require a UUID session id; used as the session id
                if no state json is written)
  vars          optional extra placeholders for dispatch_cmd (e.g. a scenario path)
Transcript reading is injected (adapter): models_reader(session_id) -> (set|None, in_tok, out_tok).
Exit codes: 0 all OK, 1 mismatch/failure, 2 environment problem."""
import json
import os
import subprocess
import time
import uuid


def check_drift(cfg):
    src = cfg.get("tool_source")
    if not src:
        return []
    if os.path.realpath(cfg["tool"]) != os.path.realpath(src):
        return ["DRIFT: %s -> %s, expected %s" % (cfg["tool"], os.path.realpath(cfg["tool"]), src)]
    return []


def judge(tier, want, seen):
    """Pure verdict for one tier: returns (result, failure_message|None)."""
    if not seen:
        return "FAIL", "%s: no model entries in transcript" % tier
    if seen != {want}:
        return "FAIL", "%s: expected only %s, saw %s" % (tier, want, sorted(seen))
    return "PASS", None


def plan(cfg, stamp):
    """Dispatch plan without running anything (dry-run)."""
    out = []
    for tier, want in cfg["expect"].items():
        name = "%s-%s-%s" % (cfg.get("name_prefix", "tiersmoke"), tier, stamp)
        fmt = dict(cfg.get("vars") or {}, tool=cfg["tool"], name=name, cwd=cfg["cwd"], brief=cfg["brief"], tier=tier,
                   state_dir=cfg.get("state_dir", ""), projects_dir=cfg.get("projects_dir", ""), uuid=str(uuid.uuid4()))
        argv = [a.format(**fmt) for a in cfg["dispatch_cmd"]]
        out.append({"tier": tier, "expect": want, "name": name, "argv": argv, "uuid": fmt["uuid"]})
    return out


def run(cfg, models_reader, dispatcher=None, stamp=None, env=None, out=print, err=None):
    """Run the smoke. dispatcher(argv, env) -> (rc, stderr_text); default = subprocess. Returns exit code."""
    env = os.environ if env is None else env
    errw = err or (lambda s: print(s, file=__import__("sys").stderr))
    if env.get(cfg.get("executor_env", "")) and cfg.get("executor_env"):
        errw("tier-smoke: %s set - run from a normal shell, not inside an executor" % cfg["executor_env"])
        return 2
    fails = check_drift(cfg)
    stamp = stamp or time.strftime("%Y%m%d-%H%M%S")
    if dispatcher is None:
        def dispatcher(argv, e):
            r = subprocess.run(argv, env=e, capture_output=True, text=True, cwd=cfg["cwd"] if cfg.get("dispatch_in_cwd") else None)
            return r.returncode, r.stderr
    os.makedirs(cfg["cwd"], exist_ok=True)
    rows = []
    for p in plan(cfg, stamp):
        tier, want, name = p["tier"], p["expect"], p["name"]
        e = dict(env)
        e[cfg["tier_env"]] = tier
        rc, serr = dispatcher(p["argv"], e)
        if rc != 0:
            fails.append("%s: dispatch exit %d: %s" % (tier, rc, serr[-300:]))
            rows.append((tier, want, "-", "FAIL", 0, 0))
            continue
        try:
            with open(os.path.join(cfg["state_dir"], name + ".json")) as f:
                sid = json.load(f)["session_id"]
        except Exception as ex:
            if any("{uuid}" in a for a in cfg["dispatch_cmd"]):
                sid = p["uuid"]          # the tool pins the id we generated ({uuid}) and writes no state file of its own
            else:
                fails.append("%s: no state json (%s)" % (tier, ex))
                rows.append((tier, want, "-", "FAIL", 0, 0))
                continue
        seen, ti, to = models_reader(sid)
        res, msg = judge(tier, want, seen)
        if msg:
            fails.append(msg + ("" if seen else " for session %s" % sid))
        rows.append((tier, want, ",".join(sorted(seen)) if seen else "-", res, ti, to))
    out("%-7s %-20s %-20s %-5s %8s %6s" % ("tier", "expected", "seen", "res", "in_tok", "out"))
    for r in rows:
        out("%-7s %-20s %-20s %-5s %8d %6d" % r)
    if fails:
        errw("\nFAIL:\n  " + "\n  ".join(fails))
        return 1
    out("\nALL OK (tool -> source, %d tiers match)" % len(rows))
    return 0


def should_alert(rc, now, last_alert, gap=86400):
    """Alert-dedupe rule of the weekly watcher: alert only on non-zero rc, at most once per gap seconds.
    Returns (alert: bool, new_last_alert)."""
    if rc == 0:
        return False, last_alert
    if now - last_alert >= gap:
        return True, now
    return False, last_alert
