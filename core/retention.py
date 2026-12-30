"""State-dir retention / garbage collection for `kit-run gc` (0.12.0). stdlib only.

What is removable: a run directory `<state>/runs/<name>/` (state, brief, round logs, trace, report, resolved config, and a
log dir that lives inside it) whose lifecycle state is TERMINAL. What is never removed:
  - a run that is queued/running, whose supervisor or agent is alive, whose per-run lock is held right now, or that a
    non-terminal run still names in `after` / `parent` (it would break that run's dependency/nesting check);
  - a run directory without a readable state file (that is `kit-run recover`'s job, not GC's);
  - the audit log (its own retention is `kit-audit compact`, which preserves the chain), `violations.jsonl`;
  - `records/<name>.json` (KPI inputs) unless `prune_records=True`; a `log_dir` outside the run directory (not kit-owned).
Limits (monotonic): `retention.days` / `retention.max_bytes` from the resolved config are CEILINGS. A flag may only tighten:
the effective age is min(config, flag), the effective budget min(config, flag). `keep_last` protects the newest N finished
runs from FLAG-driven removal only; a config ceiling still wins (otherwise a lower layer could extend retention with a flag).
Race safety: each removal takes the run's `lock` flock (non-blocking), re-reads the state under it, then renames the directory
into `<state>/.gc-trash/` (atomic on one filesystem) before deleting; a concurrent `kit-run send` waits on the same lock and then
finds no such run."""
import fcntl
import json
import os
import shutil
import time

from core import audit as kit_audit
from core import run_lifecycle as rl
from core import safety

TRASH = ".gc-trash"


def tree_bytes(path):
    total = 0
    for dp, dns, fns in os.walk(path):
        for f in fns:
            try:
                total += os.lstat(os.path.join(dp, f)).st_size
            except OSError:
                pass
    return total


def _limits(cfg, older_than, max_bytes):
    ret = (cfg or {}).get("retention") or {}
    return (ret.get("days"), rl.effective_days(None, older_than), ret.get("max_bytes"), _flag_num(max_bytes))


def _flag_num(v):
    if v is None:
        return None
    return safety.parse_number(v if isinstance(v, str) else repr(v), "--max-bytes", positive=True)


def _blocked(root, name, st, states):
    """Reason a finished-looking run must not be touched, or None."""
    if st["state"] not in rl.TERMINAL:
        return "not finished (%s)" % st["state"]
    if not rl.settled(st):                      # the ONE settled decision: live supervisor, live agent OR a live process group
        return "supervisor/agent process or process group still alive"
    for o in states:
        if o["state"] not in rl.TERMINAL and o["name"] != name and (name in (o.get("after") or []) or o.get("parent") == name):
            return "referenced by running/queued run %s" % o["name"]
    return None


def plan(root, cfg=None, older_than=None, keep_last=None, max_bytes=None, now=None):
    """-> {"remove": [{name, bytes, age_days, reason}], "kept_protected": [{name, reason}], "total_bytes", "over_budget": bool}.
    Raises ValueError when nothing at all limits retention (GC never deletes 'everything' by default)."""
    pol_days, flag_days, pol_bytes, flag_bytes = _limits(cfg, older_than, max_bytes)
    if keep_last is not None:
        keep_last = safety.parse_int(keep_last if isinstance(keep_last, str) else repr(keep_last), "--keep-last")
    if pol_days is None and flag_days is None and pol_bytes is None and flag_bytes is None and keep_last is None:
        raise ValueError("no retention configured: set retention.days / retention.max_bytes in the config or pass --older-than / --keep-last / --max-bytes")
    t = time.time() if now is None else now
    runs_dir = os.path.join(root, "runs")
    states, sizes = [], {}
    for name in sorted(os.listdir(runs_dir)) if os.path.isdir(runs_dir) else []:
        if not rl.NAME_RE.match(name):
            continue
        st = rl.read_json(rl.Paths(root, name).state)
        if st:
            states.append(st)
            sizes[name] = tree_bytes(os.path.join(runs_dir, name))
    protected, cand = [], []
    for st in states:
        why = _blocked(root, st["name"], st, states)
        if why:
            protected.append({"name": st["name"], "reason": why})
        else:
            cand.append(st)
    cand.sort(key=lambda s: (s.get("ended_epoch") or s["created_epoch"], s["name"]))       # oldest first
    newest = {s["name"] for s in (cand[::-1][:keep_last] if keep_last else [])}  # trunc-ok: list of runs
    total = sum(sizes.values())
    remove, gone = [], set()

    def take(s, reason):
        remove.append({"name": s["name"], "generation": s.get("generation"), "rounds": s.get("rounds"), "ended_epoch": s.get("ended_epoch"), "bytes": sizes[s["name"]], "age_days": round((t - (s.get("ended_epoch") or s["created_epoch"])) / 86400, 3),
                       "reason": reason})
        gone.add(s["name"])

    for s in cand:
        age = (t - (s.get("ended_epoch") or s["created_epoch"])) / 86400
        if pol_days is not None and age > pol_days:
            take(s, "retention.days (config ceiling)")
        elif (flag_days is not None or keep_last is not None) and s["name"] not in newest and (flag_days is None or age > flag_days):
            take(s, "age/keep-last")
    remaining = total - sum(r["bytes"] for r in remove)
    for limit, why, prot in ((pol_bytes, "retention.max_bytes (config ceiling)", False), (flag_bytes, "size budget", True)):
        if limit is None:
            continue
        for s in cand:
            if remaining <= limit:
                break
            if s["name"] in gone or (prot and s["name"] in newest):
                continue
            take(s, why)
            remaining -= sizes[s["name"]]
    over = any(x is not None and remaining > x for x in (pol_bytes, flag_bytes))
    return {"remove": remove, "kept_protected": protected, "total_bytes": total, "remaining_bytes": remaining, "over_budget": over}


def _prune_record(p, generation):
    """Remove records/<name>.json ONLY if it belongs to the run generation being removed. Called under the run lock BEFORE the run
    directory is renamed away: while that directory exists no new incarnation of the name can be created (start() mkdirs it and gets
    EEXIST), so the record cannot change owner between this read and the unlink. No staging, nothing shared with a concurrent GC."""
    try:
        with open(p.record) as fh:
            rec_gen = (json.load(fh) or {}).get("generation")
    except FileNotFoundError:
        return
    except (OSError, ValueError, AttributeError):
        rec_gen = generation                                  # unreadable record: nothing to protect, same name -> remove
    if rec_gen == generation:
        try:
            os.unlink(p.record)
        except OSError:
            pass


_ANY = object()


def _remove_one(root, name, prune_records, generation=_ANY, stamp=None):
    """Remove one run under its lock, keyed by run generation. Returns (True, None) or (False, reason). The record is pruned while
    the run lock is still held and only if its generation matches; a recreated run of the same name is never touched."""
    p = rl.Paths(root, name)
    if not os.path.isdir(p.dir):
        return False, "already gone"
    with rl.gc_lock(root):                      # B06: dependency re-check + removal serialized with `start --after` registration
        try:
            lk = rl.lock_run(p, blocking=False)  # B05: identity-validated lock (never a stale inode)
        except rl.RunGone:
            return False, "already gone"
        except OSError:
            return False, "run lock held (in use)"
        try:
            clk = rl.lock_run(p, path=p.cancel_lock)        # a cancel() publishing its marker must not recreate a removed run
        except OSError:
            lk.close()
            return False, "cancel lock unavailable"
        with lk, clk:
            st = rl.read_json(p.state)
            if not st:
                return False, "no state"
            if generation is not _ANY and st.get("generation") != generation:
                return False, "run was recreated (generation changed since the plan)"
            if stamp is not None and (st.get("rounds"), st.get("ended_epoch")) != (stamp.get("rounds"), stamp.get("ended_epoch")):
                return False, "run was resumed/re-completed since the plan (round or end time changed); no longer eligible"   # R03
            states = [x for x in rl.list_runs(root)]
            why = _blocked(root, name, st, states)
            if why:
                return False, why
            trash = os.path.join(root, TRASH)
            os.makedirs(trash, exist_ok=True)
            dst = os.path.join(trash, "%s.%d.%d" % (name, os.getpid(), int(time.time() * 1000)))
            if prune_records:
                _prune_record(p, st.get("generation"))
            os.rename(p.dir, dst)
    shutil.rmtree(dst, ignore_errors=True)
    return True, None


def gc(root, cfg=None, older_than=None, keep_last=None, max_bytes=None, dry_run=False, prune_records=False, now=None):
    pl = plan(root, cfg, older_than, keep_last, max_bytes, now)
    res = dict(pl, removed=[], skipped=[], dry_run=dry_run)
    if dry_run:
        return res
    for r in pl["remove"]:
        ok, why = _remove_one(root, r["name"], prune_records, r.get("generation"), stamp=r)
        (res["removed"] if ok else res["skipped"]).append(r["name"] if ok else {"name": r["name"], "reason": why})
    shutil.rmtree(os.path.join(root, TRASH), ignore_errors=True)
    res["freed_bytes"] = sum(r["bytes"] for r in pl["remove"] if r["name"] in res["removed"])
    kit_audit.safe_append(root, "gc", None, {"count": len(res["removed"])})
    return res
