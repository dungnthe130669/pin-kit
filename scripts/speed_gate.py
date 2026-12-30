#!/usr/bin/env python3
"""Speed gate: is this tree's shadow replay slower than a base run on the SAME host?  `make speed BASE=<ref>`.

    python3 scripts/speed_gate.py --base <git ref | directory> [--rounds N] [--max-slowdown F]

A fixed calls/s floor measures the host as much as the code, so this compares two trees. The workload is the one of
tests/test_shadow_dates.py test_23 (12 repetitions of the synthetic fixtures, replay with fsync=False). This tree's generator
builds the corpus for both sides; each side imports its own code in a fresh isolated process. Base and new alternate, and the
medians are compared. An existing directory wins over a git ref of the same name.
Exit: 0 new >= (1 - max slowdown) * base; 1 slower; 2 no trustworthy comparison."""
import argparse, importlib.util, json, math, os, statistics, subprocess, sys, tarfile, tempfile

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPS = 12
CHILD_TIMEOUT_S = 600
CHILD = """
import json, os, sys, time
tree = os.path.realpath(sys.argv[1])
sys.path.insert(0, tree)
from core import shadow_replay as sr
t = time.monotonic()
doc = sr.replay([sys.argv[2]], fsync=False)
dt = time.monotonic() - t
for name, mod in list(sys.modules.items()):
    if name.split(".")[0] in ("core", "adapters", "providers", "schemas") and getattr(mod, "__file__", None):
        if not os.path.realpath(mod.__file__).startswith(tree + os.sep):
            sys.exit("module %s was not loaded from the measured tree" % name)
if doc["complete"] is not True:
    sys.exit("replay stopped before the end of the corpus")
print(json.dumps({"tool_calls": doc["corpus"]["tool_calls"], "profiles": len(doc["profiles"]), "seconds": dt}))
"""


class Refused(Exception):
    """No trustworthy comparison: exit 2."""


def parse_child(text):
    """-> (tool_calls, profiles, seconds) from a child's stdout, or Refused."""
    try:
        d = json.loads(text)
        n, p, s = d["tool_calls"], d["profiles"], d["seconds"]
        if type(n) is not int or type(p) is not int or type(s) not in (int, float) or n <= 0 or p <= 0:
            raise ValueError
        if not (s > 0 and math.isfinite(s) and math.isfinite(n / s)):
            raise ValueError
    except (ValueError, TypeError, KeyError, OverflowError):
        raise Refused("a run returned unusable output")
    return n, p, float(s)


def measure(tree, corpus, scratch):
    """One replay by `tree`'s code in a fresh process. -> (tool_calls, profiles, seconds)."""
    # -I -S: no PYTHON* variables, no site-packages. -B and an empty pycache prefix: neither side starts with compiled files.
    cmd = [sys.executable, "-I", "-S", "-B", "-X", "pycache_prefix=" + os.path.join(scratch, "pyc"), "-c", CHILD, tree, corpus]
    try:
        p = subprocess.run(cmd, cwd=scratch, capture_output=True, text=True, timeout=CHILD_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        raise Refused("a run timed out after %ss (%s)" % (CHILD_TIMEOUT_S, tree))
    if p.returncode != 0:
        last = (p.stderr.strip().splitlines() or ["no message"])[-1]
        raise Refused("a run failed with exit %d (%s): %s" % (p.returncode, tree, last))
    return parse_child(p.stdout)


def export(ref, scratch):
    """`git archive` of `ref` (a commit of this repository) into a directory under `scratch`."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    git = ["git", "-C", KIT]
    r = subprocess.run(git + ["rev-parse", "--verify", "--quiet", "--end-of-options", ref + "^{commit}"],
                       capture_output=True, text=True, env=env, timeout=60)
    if r.returncode != 0:
        raise Refused("--base is neither a directory nor a commit of this repository: %r" % ref)
    tar, tree = os.path.join(scratch, "base.tar"), os.path.join(scratch, "base")
    subprocess.run(git + ["archive", "--format=tar", "-o", tar, r.stdout.strip()], check=True, env=env, timeout=300)
    with tarfile.open(tar) as t:
        t.extractall(tree, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
    return tree


def build_corpus(dest):
    spec = importlib.util.spec_from_file_location("speed_gate_bench", os.path.join(KIT, "tests", "shadow_bench.py"))
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    os.mkdir(dest)
    return bench.scaled_corpus(dest, REPS)


def verdict(base, new, max_slowdown):
    """-> 0 or 1. The 1e-9 keeps "exactly the allowed slowdown" passing despite float rounding (0.8 * 30 > 24)."""
    return 0 if new >= (1.0 - max_slowdown) * base * (1.0 - 1e-9) else 1


def compare(base, rounds, max_slowdown):
    with tempfile.TemporaryDirectory(prefix="speed-gate-") as scratch:
        if os.path.isdir(base):
            base_tree = os.path.abspath(base)
        else:
            base_tree = export(base, scratch)
        corpus = build_corpus(os.path.join(scratch, "corpus"))
        rates, work = {"base": [], "new": []}, set()
        for _ in range(rounds):
            for side, tree in (("base", base_tree), ("new", KIT)):
                n, profiles, seconds = measure(tree, corpus, scratch)
                work.add((n, profiles))
                rates[side].append(n / seconds)
    if len(work) != 1:
        raise Refused("the runs did different work, (tool_calls, profiles): %s" % sorted(work))
    old, new = statistics.median(rates["base"]), statistics.median(rates["new"])
    rc = verdict(old, new, max_slowdown)
    print("speed-gate: base %.1f calls/s, new %.1f calls/s, ratio %.3f (medians of %d, allowed >= %.3f): %s"
          % (old, new, new / old, rounds, 1.0 - max_slowdown, "SLOWER" if rc else "ok"))
    return rc


def main(argv=None):
    ap = argparse.ArgumentParser(prog="speed_gate.py", allow_abbrev=False, description="Compare replay speed with a base tree.")
    ap.add_argument("--base", required=True, help="git ref of this repository, or a kit directory")
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--max-slowdown", type=float, default=0.20)
    a = ap.parse_args(argv)  # usage errors exit 2
    try:
        if not a.base:
            raise Refused("--base is empty")
        if a.rounds < 1:
            raise Refused("--rounds must be at least 1")
        if not 0 <= a.max_slowdown < 1:
            raise Refused("--max-slowdown must be >= 0 and < 1")
        return compare(a.base, a.rounds, a.max_slowdown)
    except Refused as ex:
        print("speed-gate: %s" % ex, file=sys.stderr)
    except BaseException as ex:  # an unexpected error must not leave with 1, which means "slower"
        print("speed-gate: %s: %s" % (type(ex).__name__, ex), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
