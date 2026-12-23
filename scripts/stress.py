#!/usr/bin/env python3
"""Stress the lifecycle cells that must satisfy "when the command returns, the world matches the state file".
Runs cancel/timeout/orphan-recover/resume cells N times (default 100 each) in parallel under CPU load (one busy loop per
core) on mock-agent only. Exit 1 on any failure. Usage: scripts/stress.py [--n N] [--workers W] [--cells a,b] [--no-load]"""
import argparse
import itertools
import multiprocessing
import os
import shutil
import sys
import tempfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(KIT, "tests"))
import e2e_run_matrix as M  # noqa: E402

CELL_FUNCS = {"cancel": M.cell_cancel, "timeout": M.cell_timeout, "orphan-recover": M.cell_orphan_recover, "resume": M.cell_resume}


def _burn():
    while True:
        pass


def one(cell, i):
    root = tempfile.mkdtemp(prefix="kit-stress-")
    a = M.ADAPTERS[i % len(M.ADAPTERS)]
    try:
        CELL_FUNCS[cell](M.Env(root), a)
        return None
    except Exception as ex:  # noqa: BLE001
        tb = traceback.extract_tb(sys.exc_info()[2])[-1]
        return "%s/%s #%d: %s: %s (line %d: %s)" % (cell, a, i, type(ex).__name__, ex, tb.lineno, (tb.line or "").strip()[:100])
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--workers", type=int, default=24)
    ap.add_argument("--cells", default=",".join(CELL_FUNCS))
    ap.add_argument("--no-load", action="store_true")
    a = ap.parse_args()
    cells = a.cells.split(",")
    burners = []
    if not a.no_load:
        burners = [multiprocessing.Process(target=_burn, daemon=True) for _ in range(os.cpu_count() or 2)]
        for b in burners:
            b.start()
    t0 = time.time()
    jobs = list(itertools.chain.from_iterable(((c, i) for i in range(a.n)) for c in cells))
    try:
        with ThreadPoolExecutor(max_workers=a.workers) as ex:
            res = list(ex.map(lambda j: (j[0], one(*j)), jobs))
    finally:
        for b in burners:
            b.terminate()
    for c in cells:
        bad = [r for k, r in res if k == c and r]
        print("stress %-15s runs=%d failures=%d" % (c, a.n, len(bad)))
        for r in bad[:5]:
            print("  " + r)
    total = sum(1 for _, r in res if r)
    print("stress: %d runs, %d failures, %.0fs" % (len(res), total, time.time() - t0))
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
