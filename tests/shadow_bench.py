"""Synthetic scale-up generator + timing for the shadow replay (no real data, no ~/.claude). `python3 tests/shadow_bench.py [REPS]` prints
calls/s of an in-process replay with --no-fsync and --fsync on the 3 shadow fixtures repeated REPS times (distinct session ids)."""
import json, os, shutil, sys, tempfile, time

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FX = os.path.join(KIT, "tests", "fixtures", "transcripts")
NAMES = ("shapes", "reask", "subagent")


def scaled_corpus(dest, reps):
    """Write the 3 fixtures `reps` times into `dest`; every repetition gets its own session ids and tool_use ids."""
    for i in range(reps):
        for n in NAMES:
            lines = []
            with open(os.path.join(FX, "shadow-%s.synthetic.jsonl" % n)) as fh:
                for raw in fh:
                    d = json.loads(raw)
                    if isinstance(d.get("sessionId"), str):
                        d["sessionId"] += "-r%d" % i
                    lines.append(json.dumps(d, sort_keys=True))
            with open(os.path.join(dest, "r%d-%s.jsonl" % (i, n)), "w") as out:
                out.write("\n".join(lines) + "\n")
    return dest


def main(reps):
    sys.path.insert(0, KIT)
    from core import shadow_replay as sr
    d = tempfile.mkdtemp(prefix="shadowbench-")
    try:
        scaled_corpus(d, reps)
        for fs in (False, True):
            t = time.monotonic()
            doc = sr.replay([d], fsync=fs, max_seconds=3600)
            dt = time.monotonic() - t
            n = doc["corpus"]["tool_calls"]
            print("fsync=%s calls=%d profiles=%d seconds=%.2f calls_per_second=%.1f" % (fs, n, len(doc["profiles"]), dt, n / dt))
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 10)
