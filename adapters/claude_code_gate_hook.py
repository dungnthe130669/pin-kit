#!/usr/bin/env python3
"""PreToolUse hook that puts the autonomy gate in front of the tool calls of ONE headless Claude Code run working on ONE approved plan
step (AUT-11, docs/autonomy/B7-DECISIONS.md part 2). It reads one hook event on stdin and calls `autonomy_roles.gate_step` with the
persisted gate state. It decides nothing itself.

READ THIS FIRST. The gate only works when it runs under a uid that is NOT the agent's (docs/autonomy/DEPLOYMENT.md D2). A hook started by the
client runs under the client's uid, and `kit-gated-run` starts the client under the operator's own. With a true `--agent-uid` the gate
then blocks every call (`gate_error`). The adapter is usable only if something runs it under another uid than the client; the kit
neither provides such a switch nor has tested one. Stating a false `--agent-uid` gives NO protection: the agent can then rewrite the log,
the approvals and the kit.

Command line, every option from the operator (none is taken from the hook input):
  --goal-id ID --step FILE --digest HEX --log-dir DIR --checkpoint-dir DIR --evidence DIR --workdir DIR
  --agent-uid N --agent-gids N[,N...] [--agent-config DIR]...
`--step`, `--log-dir`, `--checkpoint-dir`, `--evidence` and `--agent-config` are refused when they are the work directory or lie in it.

Result: exit 0 with no output when the gate allows the whole call (no permission is granted, the client's own rules still apply); any
other result is exit 2 with one line on stderr holding only codes and, for a waiting call, the question id. Run it with `python -I` under
`hook_failclosed.py`, which turns a crash or a timeout into a block; the hook has no timer of its own."""
import contextlib
import fcntl
import json
import os
import re
import sys

KIT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
if KIT not in sys.path:
    sys.path.insert(0, KIT)

from adapters.claude_code_launch import inside  # noqa: E402
from core import autonomy_gate as gate, autonomy_policy, autonomy_roles, decision_log, evidence_store, hook_contract  # noqa: E402
from core.safety import parse_int  # noqa: E402

OUTSIDE = ("--step", "--log-dir", "--checkpoint-dir", "--evidence")     # plus every --agent-config: never in the work directory
REQUIRED = ("--goal-id", "--digest", "--workdir", "--agent-uid", "--agent-gids") + OUTSIDE
STEP_CAP = 1 << 16
RECEIPT = "allowed by PreToolUse hook (execution not observed)"


class Refused(Exception):
    """A block before the gate is reached; the only text is a fixed code."""


def parse_args(argv):
    """-> {option: value, "--agent-config": [dir, ...]}. Exact option names, each once (--agent-config may repeat)."""
    opts = {"--agent-config": []}
    if len(argv) % 2:
        raise Refused("bad_args")
    for name, value in zip(argv[::2], argv[1::2]):
        if name == "--agent-config":
            opts[name].append(value)
        elif name in REQUIRED and name not in opts:
            opts[name] = value
        else:
            raise Refused("bad_args")
    if any(n not in opts for n in REQUIRED):
        raise Refused("bad_args")
    if not all(os.path.isabs(p) for p in [opts[n] for n in OUTSIDE + ("--workdir",)] + opts["--agent-config"]):
        raise Refused("bad_args")
    if not re.fullmatch("[0-9a-f]{64}", opts["--digest"]) or not os.path.isdir(opts["--workdir"]):
        raise Refused("bad_args")
    try:
        opts["--agent-uid"] = parse_int(opts["--agent-uid"], "--agent-uid")
        opts["--agent-gids"] = [parse_int(g, "--agent-gids") for g in opts["--agent-gids"].split(",")]
    except ValueError:
        raise Refused("bad_args")
    return opts


def read_step(path):
    try:
        with open(path, "rb") as f:
            raw = f.read(STEP_CAP + 1)
        step = json.loads(raw.decode("utf-8")) if len(raw) <= STEP_CAP else None
    except (OSError, ValueError, RecursionError):
        step = None
    if not isinstance(step, dict):
        raise Refused("step_unreadable")
    return step


def not_json(constant):
    raise Refused("bad_input")


def read_event(raw):
    ev, problem = hook_contract.parse_event_bytes(raw)
    if not problem:     # Python reads NaN, Infinity and -Infinity; they are not JSON. Only this adapter refuses them.
        json.loads(raw.decode("utf-8"), parse_constant=not_json)
    if (problem or not isinstance(ev, dict) or ev.get("hook_event_name") != "PreToolUse"
            or not isinstance(ev.get("tool_name"), str) or not ev["tool_name"]
            or not isinstance(ev.get("tool_input"), dict) or not isinstance(ev.get("cwd"), str)):
        raise Refused("bad_input")
    return ev


@contextlib.contextmanager
def one_hook_at_a_time(directory):
    """Without this a second identical call, arriving between the consumption of an approval and its receipt, opens a new question,
    the receipt is refused and the approved call is lost. The lock is on the directory itself (nothing is created) and ends with
    the process."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def question_id(goal_id, decision, where):
    """The id of the RECORDED open question for this exact call (for an already open one the gate's second return is a new, unrecorded
    id, so the store is read instead)."""
    if decision["wait_kind"] != "human_gate":
        return None
    for q in gate.open_questions(goal_id, **where):
        if q["action_fingerprint"] == decision["fingerprint"]:
            return q["escalation_id"]
    return None


def check(argv, stdin_bytes):
    """-> None when the call is not blocked, else the text after `blocked`."""
    opts = parse_args(argv)
    ev = read_event(stdin_bytes)
    workdir = os.path.realpath(opts["--workdir"])
    if any(inside(p, workdir) for p in [opts[n] for n in OUTSIDE] + opts["--agent-config"]):
        raise Refused("path_in_workdir")
    if not os.path.isabs(ev["cwd"]) or not inside(ev["cwd"], workdir):
        raise Refused("cwd_outside_workdir")
    step = read_step(opts["--step"])
    goal_id, log_dir = opts["--goal-id"], opts["--log-dir"]
    agent = {"uid": opts["--agent-uid"], "gids": opts["--agent-gids"]}
    ctx = {"executor": "claude-code", "workdir": workdir, "agent": agent,
           "roots": {"log": log_dir, "checkpoint": opts["--checkpoint-dir"], "agent_config": opts["--agent-config"],
                     "evidence": opts["--evidence"]}}
    anchor = decision_log.FileAnchor(opts["--checkpoint-dir"])
    store = evidence_store.Store(opts["--evidence"])
    where = {"log_dir": log_dir, "anchor": anchor, "evidence": store}
    call = {"goal_id": goal_id, "tool": ev["tool_name"], "args": ev["tool_input"], "cwd": ev["cwd"]}
    with one_hook_at_a_time(opts["--evidence"]):
        # The gate checks the items its records cite and who may write the store (`store_errors`); a damaged item that nothing
        # cites is found only by this full check.
        if store.verify():
            raise Refused("store_unverified")
        decision, _, _ = autonomy_roles.gate_step(
            call, step, opts["--digest"], registry=autonomy_policy.load_registry(), state=gate.PERSISTED, ctx=ctx, **where)
        # A hook cannot narrow what the tool reads, so a partial allow is a block.
        partial = bool(decision.get("partial") or decision.get("excludes"))
        if decision["outcome"] == "allow" and not partial:
            if decision["reason_code"] == "human_approved":
                gate.record_receipt_persisted(goal_id, decision["execution_id"], RECEIPT, agent=agent, now=None, **where)
            return None
        words = [decision["outcome"], decision["reason_code"]]
        if partial:
            words.append("partial")
        qid = question_id(goal_id, decision, where)
        if qid:
            words += ["question", qid]
        return " ".join(words)


def run(argv, stdin_bytes):
    """-> (exit_code, stderr_line); never raises. No event data, path or exception text reaches the line."""
    try:
        why = check(argv, stdin_bytes)
    except Refused as ex:
        why = "refused %s" % ex.args[0]
    except BaseException:  # noqa: B036  every failure blocks the call
        why = "refused error"
    return (0, "") if why is None else (2, "kit-gate-hook: blocked %s" % why)


def main():
    try:
        code, line = run(sys.argv[1:], sys.stdin.buffer.read(hook_contract.MAX_EVENT_BYTES + 1))
    except BaseException:  # noqa: B036
        code, line = 2, "kit-gate-hook: blocked refused error"
    if line:
        sys.stderr.write(line + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
