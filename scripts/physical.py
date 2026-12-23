#!/usr/bin/env python3
"""Physical (real-process, real-filesystem) validation, local only, mock-agent only, no network. Subcommands:
  audit   [--procs 8] [--appends 200] [--rotators 2]   N writer processes + rotator processes hammer ONE audit dir with a tiny rotation size;
                                                        strict verify must be OK and the event count must equal procs*appends (zero lost)
  races   [--n 200] [--workers 12] [--no-load]          N iterations of a real hanging mock-agent run hit by REAL concurrent cancel/send/recover/gc
                                                        processes under CPU load; invariants checked after each iteration
  pidforge                                              identity re-check against a forged recorded start-time using real /proc
Exit 0 only when every invariant holds. Output is the evidence pasted into docs/REAL-VALIDATION.md."""
import argparse
import json
import multiprocessing
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from core import audit, run_lifecycle as rl, run_record  # noqa: E402


def _writer(root, wid, n):
    for i in range(n):
        audit.append(root, "start", "run-%d" % wid, {"adapter": "claude-code", "round": i + 1}, max_bytes=4096)


def _rotator(root, stop):
    while not os.path.exists(stop):
        try:
            audit.rotate(root)
        except Exception:                                    # noqa: BLE001 - an empty current segment is a legal refusal
            pass
        time.sleep(0.005)


def cmd_audit(a):
    root = tempfile.mkdtemp(prefix="kit-phys-audit-")
    stop = os.path.join(root, "STOP")
    ctx = multiprocessing.get_context("fork")
    ws = [ctx.Process(target=_writer, args=(root, i, a.appends)) for i in range(a.procs)]
    rs = [ctx.Process(target=_rotator, args=(root, stop)) for _ in range(a.rotators)]
    t0 = time.time()
    for p in rs + ws:
        p.start()
    for p in ws:
        p.join()
    open(stop, "w").close()
    for p in rs:
        p.join()
    bad_exit = [p.exitcode for p in ws + rs if p.exitcode != 0]
    v = audit.verify(root, strict=True)
    segs = len([f for f in os.listdir(audit.audit_dir(root)) if f.startswith("audit.") and f.endswith(".jsonl")])
    want = a.procs * a.appends
    seqs = []
    d = audit.audit_dir(root)
    for f in sorted(os.listdir(d)):
        if f.startswith("audit.") and f.endswith(".jsonl"):
            seqs += [json.loads(l)["seq"] for l in open(os.path.join(d, f)) if l.strip()]
    ok = (not bad_exit) and v["ok"] and v["lines"] == want and sorted(seqs) == list(range(1, want + 1))
    print("audit-contention: writers=%d x %d appends, rotators=%d, segments=%d, lines=%d (want %d), seq 1..%d contiguous=%s, strict verify ok=%s, "
          "nonzero exits=%s, %.1fs -> %s" % (a.procs, a.appends, a.rotators, segs, v["lines"], want, want, sorted(seqs) == list(range(1, want + 1)),
                                            v["ok"], bad_exit, time.time() - t0, "PASS" if ok else "FAIL " + json.dumps(v)[:300]))
    shutil.rmtree(root, ignore_errors=True)
    return 0 if ok else 1


# ------------------------------------------------------------------------------------------------ races
def _burn():
    while True:
        pass


def _race_one(i):
    import e2e_run_matrix as M
    root = tempfile.mkdtemp(prefix="kit-phys-race-")
    E = M.Env(root)
    a = M.ADAPTERS[i % len(M.ADAPTERS)]
    n = "r%d" % i
    try:
        rc, out, err = E.start(n, a, "hang", "--timeout", "60", wait=False)
        assert rc == 0, (rc, out, err)
        E.wait_state(n, "running")
        procs = []
        kr = os.path.join(KIT, "bin", "kit-run")
        base = [kr, "--state-dir", E.state] + E.layers
        e = {k: v for k, v in os.environ.items() if not k.startswith("KIT_RUN_")}
        cmds = [["cancel", n], ["cancel", n], ["send", n, "follow-up"], ["recover"], ["gc", "--older-than", "0.00001", "--dry-run"], ["gc", "--yes", "--older-than", "0.00001"],
                ["status", n, "--json"], ["recover", "--restart"]]
        for c in cmds:
            procs.append(subprocess.Popen(base + c, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=e, start_new_session=True))
        outs = []
        for p in procs:
            try:
                p.communicate(timeout=90)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                raise AssertionError("a concurrent kit-run command hung (deadlock?)")
            outs.append(p.returncode)
        assert all(r in (0, 1, 3, 5, 6, 7, 8) for r in outs), "unexpected exit codes %s" % outs     # never a traceback (1 is a failed run; 2/4 = usage/nested)
        # converge: a final cancel settles whatever interleaving happened (idempotent when the run is gone/terminal)
        E.kr("cancel", n)
        sp = os.path.join(E.state, "runs", n, "state.json")
        if os.path.exists(sp):                               # gc may legitimately have removed a FINISHED run; if it still exists the invariants hold
            s = E.st(n)
            errs = run_record.validate(s, run_record.load_schema(rl.SCHEMA_PATH))
            assert not errs, "state schema: %s" % errs
            assert s["state"] in rl.TERMINAL or s["state"] in ("queued", "running"), s["state"]
            if s["state"] in rl.TERMINAL:
                assert not rl.is_alive(s.get("supervisor")), "terminal state but supervisor alive"
                assert not s.get("agent") or M.gone(s["agent"]), "terminal state but agent group alive"
            else:
                assert False, "state still %s after a final cancel" % s["state"]
        v = audit.verify(E.state, strict=True) if os.path.isdir(audit.audit_dir(E.state)) else {"ok": True}
        assert v["ok"], "audit chain broken: %s" % json.dumps(v)[:200]
        return None
    except Exception as ex:                                  # noqa: BLE001
        tb = traceback.extract_tb(sys.exc_info()[2])[-1]
        return "iter %d (%s): %s: %s (line %d)" % (i, a, type(ex).__name__, ex, tb.lineno)
    finally:
        try:
            for f in os.listdir(os.path.join(E.state, "runs")):
                pass
        except OSError:
            pass
        shutil.rmtree(root, ignore_errors=True)


def cmd_races(a):
    burners = []
    if not a.no_load:
        burners = [multiprocessing.Process(target=_burn, daemon=True) for _ in range(os.cpu_count() or 2)]
        for b in burners:
            b.start()
    t0 = time.time()
    try:
        with ThreadPoolExecutor(max_workers=a.workers) as ex:
            res = list(ex.map(_race_one, range(a.n)))
    finally:
        for b in burners:
            b.terminate()
    bad = [r for r in res if r]
    print("races: iterations=%d workers=%d cpu_burners=%d concurrent-commands/iter=8 (cancel x2, send, recover, recover --restart, gc, gc --dry-run, status) "
          "failures=%d %.0fs -> %s" % (a.n, a.workers, len(burners), len(bad), time.time() - t0, "PASS" if not bad else "FAIL"))
    for r in bad[:10]:
        print("  " + r)
    return 1 if bad else 0


# ------------------------------------------------------------------------------------------------ pid forge
def cmd_pidforge(a):
    ok = True
    pr = subprocess.Popen(["sleep", "60"], start_new_session=True)
    time.sleep(0.2)
    real = rl.ident(pr.pid)
    forged = {"pid": pr.pid, "ticks": real["ticks"] + 7}                       # a recorded start-time that is NOT this incarnation
    rl.kill_group(pr.pid, grace=0.5, expect=forged)
    alive_after_forged = pr.poll() is None and rl.is_alive(real)
    print("pidforge: real=%s forged=%s -> kill_group(expect=forged) left the process %s" % (real, forged, "ALIVE (correct)" if alive_after_forged else "KILLED (WRONG)"))
    ok &= alive_after_forged
    print("pidforge: _still_ours(forged)=%s _still_ours(real)=%s" % (rl._still_ours(pr.pid, forged), rl._still_ours(pr.pid, real)))
    ok &= (not rl._still_ours(pr.pid, forged)) and rl._still_ours(pr.pid, real)
    rl.kill_group(pr.pid, grace=0.5, expect=real)
    try:
        pr.wait(timeout=5)
        killed = True
    except subprocess.TimeoutExpired:
        killed = False
    print("pidforge: kill_group(expect=real) -> process %s" % ("terminated (correct)" if killed else "SURVIVED (WRONG)"))
    ok &= killed
    # a recorded identity whose pid does not exist at all must never signal anything
    gone = rl.ident(pr.pid)
    ok &= (not rl._still_ours(pr.pid, {"pid": pr.pid, "ticks": 1}))
    print("pidforge residual: the identity check and killpg() are two syscalls; a pgid freed AND reused inside that window cannot be excluded "
          "(documented, not testable without a real pid wrap) -> UNVERIFIED")
    print("pidforge -> %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    x = sp.add_parser("audit"); x.add_argument("--procs", type=int, default=8); x.add_argument("--appends", type=int, default=200); x.add_argument("--rotators", type=int, default=2)
    x = sp.add_parser("races"); x.add_argument("--n", type=int, default=200); x.add_argument("--workers", type=int, default=12); x.add_argument("--no-load", action="store_true")
    sp.add_parser("pidforge")
    a = ap.parse_args()
    return {"audit": cmd_audit, "races": cmd_races, "pidforge": cmd_pidforge}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
