#!/usr/bin/env python3
"""Fail-closed wrapper around an operator's PreToolUse hook program (AUT-82). It is started as
`python -I hook_failclosed.py --timeout N -- PROGRAM [ARG...]` by the gated-run launcher. Its only kit import is
`core.safety.parse_number` (the repository's one numeric parser), found through the kit root next to this file and put on
sys.path explicitly (under -I neither the script directory nor PYTHONPATH is there). The kit installation is the same one
the launcher already requires outside the workdir; core.safety imports only the standard library. If the import fails, the
call is blocked like any other wrapper error.

Contract: the wrapped program reads the hook event on stdin. Exit 0 with empty stdout, or with one JSON object whose
shape is checked below, lets the harness go on (the JSON is passed through). EVERYTHING else becomes exit 2 (the harness
blocks the call): exit 2, any other exit code, death by a signal, a program that cannot be started, a timeout (the
program's process group is killed), stdout that is not one well-formed JSON object, stdout or stderr over the cap, and
any error inside this wrapper itself. The program runs with cwd `/`, so no relative path it uses resolves into the run's
workdir (the run's cwd is still in the event JSON on stdin). What this wrapper cannot turn into exit 2 (it is killed, or the harness's own hook
timeout fires first) is covered only by the harness setting `onFailure: "block"` that the launcher writes next to it.
"""
import json
import os
import signal
import subprocess
import sys

CAP = 1 << 20
TOP_KEYS = {"continue", "suppressOutput", "stopReason", "systemMessage", "hookSpecificOutput"}
HSO_KEYS = {"hookEventName", "permissionDecision", "permissionDecisionReason", "updatedInput", "additionalContext"}
DECISIONS = {"allow", "deny", "ask", "defer"}


def _block(reason):
    try:
        sys.stderr.write("gated hook blocked the call: %s\n" % reason[:500])  # trunc-ok: bounded reason shown to the model
        sys.stderr.flush()
    finally:
        os._exit(2)


def _no_constant(name):
    raise ValueError("NaN/Infinity is not JSON")


TOP_TYPES = {"continue": bool, "suppressOutput": bool, "stopReason": str, "systemMessage": str, "hookSpecificOutput": dict}
HSO_TYPES = {"hookEventName": str, "permissionDecision": str, "permissionDecisionReason": str, "updatedInput": dict,
             "additionalContext": str}


def output_problem(out):
    """None when stdout (bytes) is acceptable on exit 0, else a short reason. Keys AND value types are checked; NaN and
    Infinity anywhere are refused."""
    if not out.strip():
        return None
    try:
        doc = json.loads(out.decode("utf-8"), parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError):
        return "stdout is not one JSON object"
    if not isinstance(doc, dict):
        return "stdout is not one JSON object"
    extra = set(doc) - TOP_KEYS
    if extra:
        return "unknown output keys %s" % sorted(extra)
    for k, t in TOP_TYPES.items():
        if k in doc and not isinstance(doc[k], t):
            return "%s has the wrong type" % k
    if "hookSpecificOutput" in doc:
        hso = doc["hookSpecificOutput"]
        if set(hso) - HSO_KEYS or hso.get("hookEventName") != "PreToolUse":
            return "malformed hookSpecificOutput"
        for k, t in HSO_TYPES.items():
            if k in hso and not isinstance(hso[k], t):
                return "hookSpecificOutput.%s has the wrong type" % k
        if "permissionDecision" in hso and hso["permissionDecision"] not in DECISIONS:
            return "unknown permissionDecision"
    return None


def parse(argv):
    if len(argv) < 4 or argv[0] != "--timeout" or argv[2] != "--":
        raise ValueError("usage: hook_failclosed.py --timeout SECONDS -- PROGRAM [ARG...]")
    kit = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    if kit not in sys.path:
        sys.path.insert(0, kit)
    from core.safety import parse_number
    t = parse_number(argv[1], "timeout", positive=True, maximum=3600)
    return t, argv[3:]


def run(argv, stdin_bytes):
    """Return (exit_code, stdout_bytes, stderr_bytes) of the wrapper's verdict; never raises."""
    try:
        timeout, prog = parse(argv)
        p = subprocess.Popen(prog, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True, close_fds=True, cwd="/")
        try:
            out, err = p.communicate(stdin_bytes, timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            p.communicate()
            return 2, b"", b"hook timed out after %ss" % str(timeout).encode()
        if len(out) > CAP or len(err) > CAP:
            return 2, b"", b"hook output over the cap"
        if p.returncode == 2:
            return 2, b"", err or b"hook exit 2"
        if p.returncode != 0:
            return 2, b"", b"hook failed (exit %d): " % p.returncode + err[-400:]
        problem = output_problem(out)
        if problem:
            return 2, b"", problem.encode()
        return 0, out, b""
    except BaseException as ex:  # noqa: B036  every failure, our own included, blocks the call
        return 2, b"", ("wrapper error: %s" % type(ex).__name__).encode()


def main():
    try:
        data = sys.stdin.buffer.read(CAP + 1)
        if len(data) > CAP:
            _block("hook input over the cap")
        code, out, err = run(sys.argv[1:], data)
        if code != 0:
            _block(err.decode("utf-8", "replace"))
        sys.stdout.buffer.write(out)
        sys.stdout.flush()
        os._exit(0)
    except BaseException as ex:  # noqa: B036
        _block("wrapper error: %s" % type(ex).__name__)


if __name__ == "__main__":
    main()
