#!/usr/bin/env python3
"""R01 real-spawn probe: how often does the launch-token scan rule out a LIVE agent?

Usage: scripts/r01_exec_window_probe.py [--spawns N] [--window S] [--retries K] [--focus] [--load L]
Spawns bin/mock-agent (shebang `#!/usr/bin/env python3`, so the kernel execs env, which execs python3: two execve calls)
N times with a fresh KIT_LAUNCH_TOKEN, and scans /proc in a tight loop for the first S seconds of each life while the
agent is verifiably alive (Popen.poll() is None before AND after the scan; the hang scenario never exits on its own).
Per scan it counts:
  missed-found-only : the scan reported no pid carrying the token (what a found-only token_pids() caller saw)
  missed-tri-state  : no pid found AND none indeterminate (what a tri-state caller would rule "gone"; must be 0)
--retries overrides EXEC_WINDOW_RETRIES (0 = the pre-<private-sha> single read). Works against both the found-only API
(token_pids) and the tri-state API (scan_token), so the same script measures before and after.
--focus reads ONLY the agent's own /proc/<pid>/environ in a tight loop (microseconds per read instead of a whole-/proc scan
of milliseconds), so the short execve window is actually sampled: it counts raw empty reads of a live agent and, with the
tri-state API, reads that the per-pid classifier would rule "absent". --load L runs L busy-loop processes meanwhile."""
import os, subprocess, sys, tempfile, time, uuid

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import run_lifecycle as rl  # noqa: E402


def main(argv):
    n, window, retries, focus, load = 300, 0.3, None, False, 0
    it = iter(argv)
    for a in it:
        if a == "--spawns":
            n = int(next(it))
        elif a == "--window":
            window = float(next(it))
        elif a == "--focus":
            focus = True
        elif a == "--load":
            load = int(next(it))
        elif a == "--retries":
            retries = int(next(it))
        else:
            raise SystemExit(__doc__)
    if retries is not None:
        rl.EXEC_WINDOW_RETRIES = retries
    tri = hasattr(rl, "scan_token")
    agent = os.path.join(KIT, "bin", "mock-agent")
    scn = os.path.join(KIT, "deployments", "example", "run", "scenarios", "hang.json")
    work = tempfile.mkdtemp(prefix="r01probe-")
    scans = miss_found = miss_tri = spawns_missed_found = spawns_missed_tri = 0
    empty_reads = spawns_empty = 0
    windows = []                                            # duration of each contiguous empty-read streak (focus mode)
    hogs = [subprocess.Popen([sys.executable, "-c", "while True: pass"]) for _ in range(load)]
    t_start = time.time()
    for _ in range(n):
        tok = uuid.uuid4().hex
        since = time.time()                                 # the launch epoch, as the supervisor records it before the spawn
        pr = subprocess.Popen([agent, "--scenario", scn, "--workdir", work], env=dict(os.environ, KIT_LAUNCH_TOKEN=tok),
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        sf = st = se = False
        streak = None
        end = time.time() + window
        try:
            while time.time() < end:
                if pr.poll() is not None:
                    break
                if focus:
                    try:
                        raw = rl._read_environ(pr.pid)
                    except OSError:
                        raw = None
                    verdict = rl._classify(pr.pid, b"\0" + rl.LAUNCH_ENV.encode() + b"=" + tok.encode() + b"\0", since) if tri else None
                    if pr.poll() is not None:
                        break
                    scans += 1
                    if raw == b"":
                        empty_reads += 1
                        se = True
                        streak = streak or time.monotonic()
                    elif streak is not None:
                        windows.append(time.monotonic() - streak)
                        streak = None
                    if raw is not None and b"KIT_LAUNCH_TOKEN=" + tok.encode() not in raw:
                        miss_found += 1                     # what a found-only reader saw: no token on a live agent
                        sf = True
                    if tri and verdict == rl.ABSENT:        # whatever the raw read above saw: "absent" for a live agent is the miss
                        miss_tri += 1
                        st = True
                    continue
                if tri:
                    sc = rl.scan_token(tok, since)
                    found, indet = [e["pid"] for e in sc.found], sc.indeterminate
                else:
                    found, indet = rl.token_pids(tok), []
                if pr.poll() is not None:
                    break                                   # died during the scan: not a live-agent sample
                scans += 1
                if pr.pid not in found:
                    miss_found += 1
                    sf = True
                    if not any(e["pid"] == pr.pid for e in indet):
                        miss_tri += 1
                        st = True
        finally:
            pr.kill()
            pr.wait()
        spawns_missed_found += sf
        spawns_empty += se
        spawns_missed_tri += st
    for h in hogs:
        h.kill()
        h.wait()
    print("api=%s mode=%s load=%d retries=%s spawns=%d window=%.2fs samples=%d elapsed=%.1fs" % (
        "tri-state" if tri else "found-only", "focus" if focus else "full-scan", load, rl.EXEC_WINDOW_RETRIES, n, window, scans,
        time.time() - t_start))
    if focus:
        windows.sort()
        print("empty-environ reads of a live agent: reads=%d spawns=%d" % (empty_reads, spawns_empty))
        if windows:
            print("empty window (first empty read .. first non-empty read): n=%d median=%.3fms p99=%.3fms max=%.3fms" % (
                len(windows), 1e3 * windows[len(windows) // 2], 1e3 * windows[min(len(windows) - 1, int(len(windows) * .99))],
                1e3 * windows[-1]))
    print("missed-found-only: scans=%d spawns=%d" % (miss_found, spawns_missed_found))
    if tri:
        print("missed-tri-state:  scans=%d spawns=%d" % (miss_tri, spawns_missed_tri))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
