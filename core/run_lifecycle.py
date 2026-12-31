"""Neutral run lifecycle: start / send (resume) / status / list / wait / cancel / recover for headless agent runs.
stdlib only. See docs/LIFECYCLE.md for the state machine, exit codes and file layout.

Everything environment specific comes in as arguments or config: state dir, resolved layered config, adapter registry,
launch command template. A run is owned by a detached supervisor process (own session); processes are tracked ONLY by
pid + process group + /proc start time (never by name or command-line pattern), so nothing here can hit an unrelated
process. All state files are written atomically (tempfile + fsync + os.replace)."""
import collections
import contextlib
import fcntl
import glob
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import uuid

import providers
from core import adapter_port
from core import audit as kit_audit
from core import config as kit_config
from core import gate as kit_gate
from core import report as kit_report
from core import run_record
from core import safety
from core import secrets as kit_secrets

KIT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE_VERSION = 1
# Run-name grammar: 1-128 chars of [A-Za-z0-9._-], first char not "." (rejects ".", "..", hidden names), no separators, and
# \Z (not $) so a trailing newline does not pass. Same pattern is in schemas/*.json (core.run_record.validate uses re.search).
NAME_RE = re.compile(r"\A(?!\.)[A-Za-z0-9._-]{1,128}\Z")
STATES = ("queued", "running", "succeeded", "partial", "failed", "blocked", "timeout", "crashed", "cancelled",
          "denied", "skipped", "lost", "policy_violation")
TERMINAL = frozenset(STATES) - {"queued", "running"}
# lifecycle state -> run-record outcome (schemas/run-record.schema.json)
RECORD_OUTCOME = {"succeeded": "done", "partial": "partial", "failed": "failed", "crashed": "failed", "blocked": "blocked",
                  "timeout": "aborted", "cancelled": "aborted", "denied": "aborted", "skipped": "aborted", "lost": "unknown",
                  "policy_violation": "policy_violation"}
# adapter outcome -> lifecycle state
ADAPTER_STATE = {"ok": "succeeded", "blocked": "blocked", "timeout": "timeout", "crash": "crashed", "turn-limit": "partial"}

EXIT_OK, EXIT_RUN_FAILED, EXIT_USAGE, EXIT_DENIED, EXIT_NESTED, EXIT_DEP, EXIT_CONFLICT, EXIT_WAIT_TIMEOUT = 0, 1, 2, 3, 4, 5, 6, 7
EXIT_UNSETTLED = 8             # state is (or was requested to become) terminal but the supervisor/agent group is not confirmed gone in time
DEFAULT_SETTLE_S = 10.0
LEGACY_MAP = {EXIT_OK: 0, EXIT_USAGE: 2}                # every other kit-run code -> 1


def legacy_exit_code(code):
    """Optional 0/1/2-only mapping for wrappers (`kit-run --legacy-exit`): 0 ok, 2 usage, anything else 1."""
    return LEGACY_MAP.get(code, 1)


STATE_EXIT = {"succeeded": EXIT_OK, "denied": EXIT_DENIED, "skipped": EXIT_DEP}   # every other terminal state -> 1

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schemas", "run-state.schema.json")
DEFAULT_TIMEOUT_S = 900
DEFAULT_ESTIMATE = {"input": 20000, "cache_creation": 0, "cache_read": 0, "output": 4000}
KILL_GRACE_S = 2.0
ORPHAN_GRACE_S = 15.0          # a queued run whose supervisor never registered is an orphan only after this long


class LifecycleError(Exception):
    """Refusal with a specific exit code (usage, conflict, ...)."""
    def __init__(self, msg, code=EXIT_USAGE):
        Exception.__init__(self, msg)
        self.code = code


# ---------------------------------------------------------------------------------------------- small helpers
def effective_days(cfg_value, flag_value):
    """Monotonic retention: a CLI flag may only shorten what the resolved config allows. None = unset; raises ValueError on <= 0."""
    vals = []
    for v in (cfg_value, flag_value):
        if v is not None:
            vals.append(safety.parse_number(v if isinstance(v, str) else repr(v), "retention days", positive=True))
    return min(vals) if vals else None


def now():
    return time.time()


def default_state_dir():
    return os.environ.get("KIT_RUN_STATE") or os.path.join(os.path.expanduser("~"), ".pin-kit", "run")


def write_json_atomic(path, obj):
    """Durable atomic JSON write (core.safety.write_json_atomic): tempfile + fsync(file) + os.replace + fsync(dir); NaN/Infinity refused.
    Power loss leaves the old or the new file, never a torn one (docs/SECURITY-MODEL.md "Durability")."""
    safety.write_json_atomic(path, obj)


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def proc_ticks(pid):
    """Start time of pid in clock ticks since boot (/proc/<pid>/stat field 22), None if the process does not exist.
    Together with the pid it identifies one process incarnation, so a reused pid is never mistaken for the original."""
    try:
        with open("/proc/%d/stat" % int(pid)) as f:
            data = f.read()
        return int(data[data.rindex(")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def ident(pid):
    return {"pid": int(pid), "ticks": proc_ticks(pid)}


def is_alive(i):
    """i = {"pid", "ticks"} -> that exact process incarnation is running (a zombie counts as dead)."""
    if not i or i.get("pid") is None or i.get("ticks") is None:
        return False
    if proc_ticks(i["pid"]) != i["ticks"]:
        return False
    try:
        with open("/proc/%d/stat" % i["pid"]) as f:
            data = f.read()
        return data[data.rindex(")") + 2:].split()[0] != "Z"
    except (OSError, ValueError):
        return False


def group_exists(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _still_ours(pgid, expect):
    """Re-check, immediately before signalling, that pgid is still the group we mean. A process group id cannot be reallocated
    while any member is alive, so a live non-zombie member proves it is the same group; with no live member the pgid is free to
    be reused, so signal only if the leader pid is still the exact recorded incarnation. `expect` = {"pid","ticks"} or None."""
    if expect is not None:
        t = proc_ticks(pgid)
        if t is not None and t != expect.get("ticks"):
            return False                                      # the pid now belongs to a different process
    if _group_has_live_member(pgid):
        return True
    return expect is not None and is_alive(expect)


def kill_group(pgid, grace=KILL_GRACE_S, expect=None):
    """SIGTERM the group, wait up to `grace`, then SIGKILL. The caller has verified the group is ours; with `expect` (the
    recorded {"pid","ticks"} of the leader) the identity is re-checked from /proc right before EACH signal. Residual race: the
    check and killpg() are two syscalls, so a group that dies and whose pgid is reused inside that window (microseconds) can
    still be hit; /proc offers no atomic check-and-signal (pidfd would, but is not portable to the supported baseline)."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if expect is not None and not _still_ours(pgid, expect):
            return
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            return
        end = now() + (grace if sig == signal.SIGTERM else 2.0)
        while now() < end:
            if not _group_has_live_member(pgid):
                return
            time.sleep(0.05)


def _group_has_live_member(pgid):
    """True while any non-zombie process is in group pgid (zombies cannot be signalled to death; init reaps them)."""
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % entry) as f:
                data = f.read()
            rest = data[data.rindex(")") + 2:].split()
            if int(rest[2]) == pgid and rest[0] != "Z":
                return True
        except (OSError, ValueError, IndexError):
            continue
    return False


LAUNCH_ENV = "KIT_LAUNCH_TOKEN"


def _read_environ(pid):
    """Raw /proc/<pid>/environ bytes (OSError if unreadable). Module-level so tests can inject the mid-exec view."""
    with open("/proc/%s/environ" % pid, "rb") as f:
        return f.read()


def _real_uid(pid):
    """Real uid of pid from /proc/<pid>/status (OSError/ValueError if gone). Module-level so tests can inject another uid."""
    fd = os.open("/proc/%s/status" % pid, os.O_RDONLY)          # raw read: called for every unreadable /proc entry of a scan
    try:
        data = os.read(fd, 8192)
    finally:
        os.close(fd)
    return int(data[data.index(b"\nUid:") + 5:].split(None, 1)[0])


def _boot_epoch():
    """Boot time in CURRENT wall-clock epoch seconds: wall clock minus CLOCK_BOOTTIME, computed at every call. /proc/<pid>/stat start
    ticks count from boot on that clock, while the wall-clock time of boot moves whenever the wall clock is stepped (NTP), so a cached
    value goes stale and would date a fresh process before its launch."""
    return time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)


_boot_epoch.cache_clear = lambda: None                        # nothing is cached; kept for callers that cleared the former cache


EXEC_WINDOW_RETRIES, EXEC_WINDOW_SLEEP_S = 6, 0.005          # fast path only: correctness does not depend on these (R01-INDETERMINATE.md)
ENV_CONFIRM_READS = 2                                         # fast path only: bracketed re-reads per classification
START_SLACK_S = 2.0                                           # clock slew and tick rounding: never exclude a real descendant
FOUND, ABSENT, INDETERMINATE = "found", "absent", "indeterminate"
TokenScan = collections.namedtuple("TokenScan", "found indeterminate")


def _classify(pid, needle, since):
    """-> (FOUND, ticks) | ABSENT | (INDETERMINATE, why, ticks) for one /proc entry; the table is in docs/R01-INDETERMINATE.md.
    FOUND needs a token read bracketed by two stat() reads with equal start ticks. ABSENT only on proof (gone, zombie, kernel
    thread, started before the launch, a readable environ without the token, another real uid); an EMPTY environ of a live own-uid
    process (execve in flight, exiting, cleared) or an own-uid PermissionError is INDETERMINATE, never absent, and once the token
    was read neither empty or failing re-reads nor the launch/session/uid filters make it absent. Permission errors are never
    conflated with an empty environ."""
    def stat():
        with open("/proc/%s/stat" % pid) as f:
            data = f.read()
        rest = data[data.rindex(")") + 2:].split()
        return rest[0], int(rest[6]), int(rest[19]), int(rest[3])   # state, flags, start ticks, session id

    def before_launch(t):
        return t is not None and _boot_epoch() + t / os.sysconf("SC_CLK_TCK") < since - START_SLACK_S
    try:
        try:
            env, why = _read_environ(pid), None
        except (FileNotFoundError, ProcessLookupError):
            return ABSENT
        except PermissionError:
            if _real_uid(pid) != os.getuid():
                return ABSENT                                   # another real uid: not spawned by this kit, and not signalable by it
            env, why = None, "unreadable"
        except OSError:
            env, why = None, "error"
        if env and needle not in b"\0" + env + b"\0":
            return ABSENT                                       # the common case: readable proof of another environment, one read
        state, flags, ticks, sid = stat()
        if state == "Z" or flags & 0x200000:                    # zombie, kernel thread (PF_KTHREAD)
            return ABSENT
        saw = bool(env)                                         # this read carried the token (not yet bracketed by two stat())
        if not saw and since is not None:
            if before_launch(ticks):
                return ABSENT                                   # forked before the token existed: neither the agent nor a descendant
            if sid > 0 and sid != int(pid) and before_launch(proc_ticks(sid)):
                return ABSENT                                   # in a session created before the launch; the agent got a NEW session at spawn
        if env is not None:                                     # readable: re-read between two stat() of the same incarnation
            for _ in range(ENV_CONFIRM_READS):
                try:
                    env2 = _read_environ(pid)
                except (FileNotFoundError, ProcessLookupError):
                    return ABSENT
                except PermissionError:
                    why = "unreadable"
                    break
                except OSError:
                    why = "error"
                    break
                state2, _, ticks2, _ = stat()
                if state2 == "Z" or ticks2 != ticks:
                    return ABSENT                               # that incarnation is gone (pid reuse)
                if needle in b"\0" + env2 + b"\0":
                    return FOUND, ticks
                if env2:
                    return ABSENT                               # readable proof of another environment
        if not saw and why in (None, "unreadable") and _real_uid(pid) != os.getuid():
            return ABSENT                                       # empty or unreadable environ of another real uid: same rule
        return (INDETERMINATE, why or "empty", ticks)
    except (OSError, ValueError, IndexError):
        return ABSENT                                           # /proc entry vanished (or unparsable) between reads: gone


def scan_token(token, since=None):
    """R01 tri-state launch-token scan -> TokenScan(found=[{"pid","ticks"}], indeterminate=[{"pid","ticks","why"}]).
    found: live non-zombie processes (ticks: those that bracketed the environment read) whose environment carries EXACTLY this launch token (128 random bits recorded in state.json BEFORE the
    agent is spawned: no name/cmdline pattern, no way to hit an unrelated process). indeterminate: live own-uid processes whose
    environment cannot be read as proof either way (empty while an execve is in flight, or unreadable); callers must NOT treat them
    as gone (settled/_reconcile/kill_token keep the run unsettled up to indeterminate_bound()). `since` = launch epoch: processes
    started before it are excluded. Empty reads are re-read a few times first (fast path; correctness does not depend on it)."""
    if not (isinstance(token, str) and re.fullmatch(r"[0-9a-f]{32}", token)):
        return TokenScan([], [])
    needle = b"\0" + LAUNCH_ENV.encode() + b"=" + token.encode() + b"\0"
    found, pending = [], {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        r = _classify(entry, needle, since)
        if r[0] == FOUND:
            found.append({"pid": int(entry), "ticks": r[1]})
        elif r != ABSENT:
            pending[entry] = r
    for _ in range(EXEC_WINDOW_RETRIES):
        if not pending:
            break
        time.sleep(EXEC_WINDOW_SLEEP_S)
        for entry in sorted(pending):
            r = _classify(entry, needle, since)
            if r[0] == FOUND:
                found.append({"pid": int(entry), "ticks": r[1]})
            if r == ABSENT or r[0] == FOUND:
                del pending[entry]
            else:
                pending[entry] = r
    return TokenScan(sorted(found, key=lambda e: e["pid"]), [{"pid": int(e), "ticks": r[2], "why": r[1]} for e, r in sorted(pending.items(), key=lambda kv: int(kv[0]))])


def token_pids(token, since=None):
    """Only the FOUND part of scan_token() (pids proven to carry the token). Never use it alone for a "gone"/settled decision:
    an empty result does not mean no agent runs (see scan_token().indeterminate)."""
    return [e["pid"] for e in scan_token(token, since).found]


def kill_token(token, grace=KILL_GRACE_S, since=None, expect=(), deadline=None):
    """SIGTERM then SIGKILL every process carrying the launch token; a pid is signalled only if the token is re-verified from /proc
    right before the signal, or if it is a proven identity (same pid AND start ticks): a recorded one in `expect` ({"pid","ticks"})
    or one already verified here. Waits (up to the phase's grace) while anything is found OR indeterminate, signalling pids that
    resolve to found meanwhile. `found` of the result also keeps every process that was proven here (by any scan, or recorded in
    `expect`) and is still running: a later check that cannot confirm it, or rules it out, does not make it gone. `deadline` (a
    now() value: the caller's own timeout) only cuts short the waiting when no proven identity to signal is left; it never
    shortens the kill of a proven one.
    -> the final TokenScan (callers keep the run unfinalized while it still has found or indeterminate entries)."""
    needle = b"\0" + LAUNCH_ENV.encode() + b"=" + token.encode() + b"\0" if isinstance(token, str) else b""
    ids = {(e.get("pid"), e.get("ticks")) for e in expect or () if e}     # signallable: recorded or verified right before a signal
    proven = set(ids)                                                     # held: those plus whatever any scan reported as found

    def alive(identities):
        return {(pid, ticks) for pid, ticks in identities if is_alive({"pid": pid, "ticks": ticks})}

    def look():
        sc = scan_token(token, since)
        seen = {(e["pid"], e["ticks"]) for e in sc.found}
        proven.update(seen)
        found = [{"pid": pid, "ticks": ticks} for pid, ticks in sorted(seen | alive(proven))]
        pids = {e["pid"] for e in found}
        return TokenScan(found, [e for e in sc.indeterminate if e["pid"] not in pids])

    sc = look()
    for sig, wait_s in ((signal.SIGTERM, grace), (signal.SIGKILL, 2.0)):
        if not sc.found and not sc.indeterminate:
            return sc
        hit, end = set(), now() + wait_s
        while True:
            found_pids = [e["pid"] for e in sc.found]
            for pid in found_pids + [e["pid"] for e in sc.indeterminate]:
                if pid in hit:
                    continue
                ticks = proc_ticks(pid)                       # only to match an identity already proven
                if not ((pid, ticks) in ids and is_alive({"pid": pid, "ticks": ticks})):
                    if pid not in found_pids:
                        continue
                    r = _classify(str(pid), needle, since)
                    if r[0] != FOUND:
                        continue
                    ids.add((pid, r[1]))                      # proven once: stays signallable if it reads empty later
                    proven.add((pid, r[1]))
                hit.add(pid)
                try:
                    os.kill(pid, sig)
                except OSError:
                    pass
            if deadline is not None and now() >= deadline and not alive(ids):
                return sc
            if now() >= end:
                break
            time.sleep(0.05)
            sc = look()
            if not sc.found and not sc.indeterminate:
                return sc
    return look()


def bad_name_msg(name):
    """Error text for a bad run name: the name is UNTRUSTED, so it is rendered through the one redact_identifier (never echoed raw)."""
    return "bad run name %s (1-128 of A-Z a-z 0-9 . _ -, not starting with '.')" % safety.redact_identifier(name)


class RunGone(OSError):
    """The run directory vanished (GC/removal) while a lock on it was being acquired."""


def lock_run(p, blocking=True, retries=64, path=None):
    """Acquire the per-run lock (or, with `path`, another lock file of the run: p.cancel_lock) and PROVE the locked inode is the one
    currently at that path (protocol, docs/LIFECYCLE.md): after flock succeeds, os.fstat(fd) must equal os.stat(path) (dev, ino); otherwise GC/name-reuse replaced the file between open and flock,
    so close and retry against the new incarnation. -> open file holding the lock (caller closes). Raises RunGone if the directory
    is gone, BlockingIOError (non-blocking) if held, OSError after `retries` mismatches (never proceeds on a stale inode)."""
    path = path or p.lock
    for _ in range(retries):
        try:
            lk = open(path, "a")
        except FileNotFoundError:
            raise RunGone(p.name)
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            a = os.fstat(lk.fileno())
            try:
                b = os.stat(path)
            except FileNotFoundError:
                lk.close()
                continue
            if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino):
                return lk
        except BaseException:
            lk.close()
            raise
        lk.close()
    raise OSError("run lock identity kept changing; refusing to proceed on a stale lock")


class gc_lock:
    """Global `<root>/gc.lock`: serializes GC removal with creation of a run that names a dependency (`after`). Both sides hold it
    across their check-then-act, so a child can neither register against a target mid-removal nor be missed by GC's re-check."""
    def __init__(self, root):
        self.path = os.path.join(root, "gc.lock")

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.fh = open(self.path, "a")
        fcntl.flock(self.fh, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        self.fh.close()


class Paths:
    def __init__(self, root, name):
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise LifecycleError(bad_name_msg(name))
        self.root, self.name = root, name
        self.dir = os.path.join(root, "runs", name)
        self.state = os.path.join(self.dir, "state.json")
        self.brief = os.path.join(self.dir, "brief.txt")
        self.cancel = os.path.join(self.dir, "cancel")
        self.cancel_lock = os.path.join(self.dir, "cancel.lock")
        self.trace = os.path.join(self.dir, "trace.json")
        self.report = os.path.join(self.dir, "report.json")
        self.config = os.path.join(self.dir, "config.resolved.json")
        self.lock = os.path.join(self.dir, "lock")
        self.oper = os.path.join(self.dir, "operational.json")
        self.record = os.path.join(root, "records", name + ".json")
        self.violations = os.path.join(root, "violations.jsonl")

    def out(self, rnd, which):
        return os.path.join(self.dir, "%s.%d.log" % (which, rnd))

    def default_logs(self):
        return os.path.join(self.dir, "logs")


def custom_rules(root, run, cfg=None):
    """Custom secret rules in force for a run (F02): from `cfg` when given, else the run's own persisted config."""
    if cfg is None:
        cfg = read_json(Paths(root, run).config, {}) if isinstance(run, str) and NAME_RE.match(run) else {}
    return kit_secrets.custom_rules_for(cfg)


def operational(p, st):
    """The REAL operational values of a run (F12): cwd, log_dir, vars exactly as given at start, kept in `operational.json` (0600). The
    copies in state.json are redacted DISPLAY labels (identical when nothing is secret-shaped); redaction never touches what a launch
    uses. Falls back to the state's own fields for runs written before 0.22.0."""
    o = read_json(p.oper, {})
    o = o if isinstance(o, dict) else {}
    return {"cwd": o.get("cwd", st.get("cwd")), "log_dir": o.get("log_dir", st.get("log_dir")),
            "vars": o.get("vars", st.get("vars") or {})}


def violation(root, run, stage, code, reason, extra=None, cfg=None):
    """Append one denial/violation to the global log (single O_APPEND write) and return the entry."""
    e = {"ts": run_record.rfc3339(int(now())), "run": run, "stage": stage, "code": code, "reason": reason}
    if extra:
        e.update(extra)
    e = kit_secrets.redact_deep(e, custom_rules(root, run, cfg))     # R04/F02 choke point (built-in + custom rules): violation log + the entry stored in state.violations
    os.makedirs(root, exist_ok=True)
    fd = os.open(os.path.join(root, "violations.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        os.write(fd, (safety.dumps_strict(e, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    kit_audit.safe_append(root, "violation", run, {"code": code, "stage": stage, "rule": (extra or {}).get("rule"),
                                                   "file": (extra or {}).get("file")})
    return e


# ---------------------------------------------------------------------------------------------- state io
def save_state(p, st, cfg=None):
    red = kit_secrets.redact_deep(st, kit_secrets.custom_rules_for(cfg if cfg is not None else read_json(p.config, {})))                      # R04 choke point: every string persisted to state passes the redactor (in place, so callers keep the clean copy)
    st.clear()
    st.update(red)
    errs = run_record.validate(st, run_record.load_schema(SCHEMA_PATH))
    if errs:
        raise RuntimeError("internal: invalid run state: " + "; ".join(errs))
    write_json_atomic(p.state, st)


def load_state(root, name):
    st = read_json(Paths(root, name).state)
    if st is None:
        raise LifecycleError("no such run: %s" % safety.redact_identifier(name), EXIT_CONFLICT)
    return st


def update_state(p, **kw):
    st = read_json(p.state)
    st.update(kw)
    save_state(p, st)
    return st


# ---------------------------------------------------------------------------------------------- config / policy
def load_config(path=None, layers=None):
    """-> (resolved_config_dict, layer_violations). path = a resolved config (optionally {"config": ...}); layers = [(name, file)]."""
    if layers:
        try:
            R = kit_config.resolve([(n, json.load(open(f))) for n, f in layers])
            kit_config.validate_resolved(R["config"], "resolved config")   # strict, whole config: unknown keys / bad enums refused
        except kit_config.ConfigError as ex:
            raise LifecycleError(str(ex))
        return R["config"], R["violations"]
    if path:
        c = json.load(open(path))
        try:
            kit_config.check_version(c, "resolved config %s" % path)     # same strict contract as a layer: missing/legacy/future/bool refused
            c = c.get("config", c)
            if not isinstance(c, dict):
                raise kit_config.ConfigError("resolved config %s: `config` must be a JSON object" % safety.redact_identifier(path))
            kit_config.validate_resolved(c, "resolved config %s" % path)  # strict: unknown keys / bad enums / non-finite numbers are errors
        except kit_config.ConfigError as ex:
            raise LifecycleError(str(ex))
        return c, []
    return {}, []


def agents_cfg(cfg):
    return (cfg or {}).get("agents") or {}


def get_adapter(cfg, name):
    try:
        gm = agents_cfg(cfg).get("generic_mapping")
        return adapter_port.get(name, mapping=gm.replace("{kit_root}", KIT_ROOT) if gm and name == "generic-jsonl" else None)
    except KeyError as ex:
        raise LifecycleError(ex.args[0])
    except adapter_port.NoRegistryError as ex:
        raise LifecycleError(str(ex))
    except (OSError, ValueError, TypeError) as ex:
        raise LifecycleError("adapter %s unusable: %s" % (safety.redact_identifier(name), safety.safe_text(str(ex), 200)))


def other_session_ids(root, name, adapter):
    """Session ids already attributed to OTHER runs of the same adapter in this state dir (excluded from discovery)."""
    ids = set()
    for f in glob.glob(os.path.join(root, "runs", "*", "state.json")):
        st = read_json(f)
        if isinstance(st, dict) and st.get("name") != name and st.get("adapter") == adapter and st.get("session_id"):
            ids.add(st["session_id"])
    return ids


def resolve_model(cfg, adapter, tier, explicit=None):
    """tier -> model id. Order: --model, adapter_models[adapter][tier], models[tier]. None = no pin / unresolved."""
    if explicit:
        return explicit
    return (((cfg.get("adapter_models") or {}).get(adapter) or {}).get(tier)) or (cfg.get("models") or {}).get(tier)


def estimate_cost(cfg, model, provider_hint, est_tokens, on=None, turns=None):
    """-> dict(provider, usd_low, usd_high, priced, assumption). Unpriced/unknown model => usd None (never guessed)."""
    out = {"provider": provider_hint, "usd_low": None, "usd_high": None, "priced": False, "assumption": est_tokens}
    if not model:
        return out
    try:
        cat = providers.load(agents_cfg(cfg).get("catalog"))
    except (OSError, ValueError):                    # an unreadable/malformed catalog prices nothing (fail-safe: usd stays null)
        return out
    try:
        pn, p, entry = providers.find_model(cat, model, provider_hint)
    except KeyError:
        try:
            pn, p, entry = providers.find_model(cat, model, None)
        except KeyError:
            return out
    out["provider"] = pn
    c = providers.cost(est_tokens, entry, on or time.strftime("%Y-%m-%d"), turns)
    if c and p.get("price_verified") and entry.get("price_verified", True):
        out.update(usd_low=c["usd_low"], usd_high=c["usd_high"], priced=True)
    return out


MAX_RECORD_TURNS = 5000


def _collect(trace, model=None):
    """-> ({model: summed buckets}, {model: [per-turn buckets]}) over usage-bearing turns, or (None, None) when any such turn
    names no model or none has usage. `model` = explicit operator override applied to every turn."""
    by, tb = {}, {}
    for e in trace.get("events") or []:
        if not (isinstance(e, dict) and e.get("kind") == "turn"):
            continue
        u = safety.valid_usage(e.get("usage"))
        if not u:
            continue
        m = model or e.get("model")
        if not (isinstance(m, str) and m):
            return None, None
        tot = by.setdefault(m, {k: 0 for k in safety.TOKEN_KEYS})
        tb.setdefault(m, []).append(u)
        for k in safety.TOKEN_KEYS:
            tot[k] += u[k]
    return (by, tb) if by else (None, None)


def unattributed_tokens(trace, model=None):
    """F03/F04: summed buckets of usage-bearing turns that name no model (and no operator override) -> dict, or None when every
    counted turn is attributable. Such tokens can never be priced."""
    tot, any_ = {k: 0 for k in safety.TOKEN_KEYS}, False
    for e in trace.get("events") or []:
        if not (isinstance(e, dict) and e.get("kind") == "turn"):
            continue
        u = safety.valid_usage(e.get("usage"))
        if u and not (model or (isinstance(e.get("model"), str) and e.get("model"))):
            any_ = True
            for k in safety.TOKEN_KEYS:
                tot[k] += u[k]
    return tot if any_ else None


def usage_by_model(trace, model=None):
    """{model: summed token buckets} of a trace, or None (see _collect)."""
    return _collect(trace, model)[0]


def price_usage_by_model(cfg, by, provider_hint=None, on=None, turns_by=None):
    """THE pricing function (trace, record and lifecycle all call it): each model's OWN token total priced with that model's entry,
    summed. -> (usd_low, usd_high) or (None, None) when `by` is empty/invalid or any model is unpriced/unknown."""
    if not isinstance(by, dict) or not by:
        return None, None
    lo = hi = 0.0
    for m, tok in sorted(by.items()):
        if not (isinstance(m, str) and m and isinstance(tok, dict) and safety.valid_usage(tok)):
            return None, None
        est = estimate_cost(cfg, m, provider_hint, safety.valid_usage(tok), on=on, turns=(turns_by or {}).get(m))
        if est["usd_low"] is None or est["usd_high"] is None:
            return None, None
        lo, hi = lo + est["usd_low"], hi + est["usd_high"]
    return round(lo, 6), round(hi, 6)


def price_by_model(cfg, trace, provider_hint=None, on=None, model=None):
    """Trace form of price_usage_by_model (never "the first model's price for everything")."""
    by, tb = _collect(trace, model)
    return price_usage_by_model(cfg, by, provider_hint, on, tb)


def classify(msg):
    for pre, code in (("provider ", "provider-not-allowed"), ("model ", "model-not-allowed"), ("cost ", "cost-exceeds-ceiling"),
                      ("require_sandbox", "sandbox-required"), ("require_report", "report-missing"), ("eval ", "eval-gate")):
        if msg.startswith(pre):
            return code
    return "policy"


def pre_launch_policy(cfg, adapter, model, provider, sandbox, est, tier=None, root=None):
    """Policy gate BEFORE any launch. -> list of (code, reason); empty = allowed. With `root` the eval gate is enforced
    (policy.eval_gate: a fresh passing result file for this tier/model must exist, see core/gate.py)."""
    pol, den = (cfg or {}).get("policy") or {}, []
    allowed = agents_cfg(cfg).get("allowed_adapters")
    if allowed is not None and adapter not in allowed:
        den.append(("adapter-not-allowed", "adapter %s not in agents.allowed_adapters" % adapter))
    if "allowed_models" in pol and not model:
        den.append(("model-unresolved", "allowed_models is set but no model is resolved for this run (cannot verify)"))
    if "allowed_providers" in pol and not provider:
        den.append(("provider-unresolved", "allowed_providers is set but the provider of model %s is unknown" % model))
    run = {"provider": provider, "model": model, "sandbox": sandbox, "cost_usd": est["usd_high"]}
    for msg in kit_config.check_run(cfg, run):
        den.append((classify(msg), msg))
    if "max_cost_per_run" in pol and est["usd_high"] is None:
        den.append(("cost-unpriced", "max_cost_per_run is set but cost of %s cannot be estimated (unpriced/unknown model); fail closed" % model))
    if root is not None and (pol.get("eval_gate") or {}).get("min_pass_rate") is not None:
        den += kit_gate.evaluate(cfg, tier, model, root)
    return den


# ---------------------------------------------------------------------------------------------- launching
def render_command(template, fmt):
    out = []
    for i, tok in enumerate(template):
        try:
            r = tok.format(**fmt)
        except (KeyError, IndexError, ValueError, AttributeError, TypeError) as ex:      # G02: an operator-authored template with a bad field is a typed refusal
            raise LifecycleError("agents.command template is invalid: %s" % safety.safe_text(type(ex).__name__, 40))
        if r == "" and re.fullmatch(r"\{[a-z_]+\}", tok):
            # a bare placeholder that renders empty (e.g. {resume}) disappears, together with the literal --flag before it
            if i and re.fullmatch(r"--[a-z][a-z-]*", template[i - 1]) and out and out[-1] == template[i - 1]:
                out.pop()
            continue
        out.append(r)
    return out


def launch_argv(cfg, ad, st, task, resume, paths):
    sess = st["session_id"]
    op = operational(paths, st)                       # F12: launch uses the REAL cwd/log_dir/vars, never the redacted display copies
    tmpl = (agents_cfg(cfg).get("command") or {})
    tmpl = tmpl.get(st["adapter"]) or tmpl.get("*")
    if tmpl:
        fmt = dict(agents_cfg(cfg).get("vars") or {}, **(op["vars"] or {}))
        fmt.update(task=task, task_file=paths.brief, model=st.get("model") or "", tier=st["tier"] or "", workdir=op["cwd"],
                   cwd=op["cwd"], session_id=sess or "", sandbox=st["sandbox"], name=st["name"], adapter=st["adapter"],
                   log_dir=op["log_dir"], report=paths.report, state_file=os.path.join(paths.dir, "agent-state.json"),
                   resume="--resume" if resume else "", kit_root=KIT_ROOT)
        return render_command(tmpl, fmt)
    if resume:
        return ad.build_resume_argv(task, sess, model=st.get("model"), workdir=op["cwd"], sandbox=st["sandbox"])
    return ad.build_argv(task, model=st.get("model"), workdir=op["cwd"], sandbox=st["sandbox"], session_id=sess)


def child_env(st, paths, token=None):
    env = dict(os.environ)
    if token:
        env[LAUNCH_ENV] = token
    env.update(KIT_RUN_PARENT=st["name"], KIT_RUN_NAME=st["name"], KIT_RUN_DEPTH=str((st.get("depth") or 0) + 1),
               KIT_REPORT_PATH=paths.report)
    return env


# ---------------------------------------------------------------------------------------------- finalize
def _tail(path, limit=1 << 20):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            n = f.tell()
            f.seek(max(0, n - limit))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


_KIT_ARTIFACT = re.compile(r"\A(?:(?:stdout|stderr)\.\d{1,6}\.log|report(?:\.round\d{1,6})?\.json|trace\.json)\Z")


def _artifact_label(rel, rules=None):
    """Value-free identifier of an artifact path. Strict allowlist: ONLY the kit's own fixed artifact names stay readable; every other
    component (agent-controlled file/dir names) is the opaque art-<sha8>, whatever secret rules (built-in or custom) are configured -
    so no rule set can be out of step with what reaches status/violations/audit."""
    return "/".join(c if _KIT_ARTIFACT.match(c) else "art-" + hashlib.sha256(c.encode("utf-8", "replace")).hexdigest()[:8]
                    for c in rel.split(os.sep))


def secret_scan(root, name, cfg, st, p):
    """policy.secrets_policy: scan + redact the kit-owned artifacts of this run. -> (mode, n_findings, n_skipped).
    Violations carry rule + relative file only, never a value. Transcripts the agent tool keeps outside the run dir
    are NOT touched (docs/SECURITY-MODEL.md)."""
    raw_mode = ((cfg or {}).get("policy") or {}).get("secrets_policy") or "off"
    mode = kit_secrets.normalize_mode(raw_mode)
    if mode is None:                       # unknown spelling: NEVER coerce to off. Fail closed = strictest mode + a misconfiguration violation
        st["violations"] = st.get("violations", []) + [violation(root, name, "post", "secret-scan-misconfigured",
                                                                 "policy.secrets_policy is not a valid mode; treated as deny-on-detect")]
        mode = "deny-on-detect"
    if mode == "off":
        return mode, 0, 0
    try:
        rules = kit_secrets.compile_rules(((cfg or {}).get("secrets") or {}).get("rules"))
    except ValueError as ex:
        st["violations"] = st.get("violations", []) + [violation(root, name, "post", "secret-scan-misconfigured", safety.safe_text(str(ex), 200))]
        return mode, 0, 1                          # fail closed: an unusable rule set counts as a skipped scan
    files, enum_failed = [], []
    for pat in ("stdout.*.log", "stderr.*.log", "report.json", "report.round*.json", "trace.json"):
        files += glob.glob(os.path.join(p.dir, pat))
    ld = operational(p, st)["log_dir"] or ""
    if ld and os.path.realpath(ld).startswith(os.path.realpath(p.dir) + os.sep):      # kit-owned log dir only
        walk_errs = []
        for dp, _, fs in os.walk(ld, onerror=walk_errs.append):
            files += [os.path.join(dp, f) for f in fs]
        for ex in walk_errs:                        # an unreadable directory is an unscanned area, never "nothing found"
            dn = getattr(ex, "filename", None) or ld
            enum_failed.append(dn)
    res = kit_secrets.scan_files(sorted(set(files)), rules, redact=True)
    def lab(path):
        return _artifact_label(os.path.relpath(path, p.dir), rules)
    seen = {}
    for f in res["findings"]:
        k = (lab(f["file"]), f["rule"])
        seen[k] = seen.get(k, 0) + 1
    for (rel, rule), n in sorted(seen.items()):
        st["violations"] = st.get("violations", []) + [violation(
            root, name, "post", "secret-detected", "%d secret finding(s) of rule %s in %s (redacted in place)" % (n, rule, rel),
            {"rule": rule, "file": rel, "count": n})]
    for u in res["unscanned"]:
        st["violations"] = st.get("violations", []) + [violation(
            root, name, "post", "secret-scan-skipped", "%s was not scanned (%s)" % (lab(u["file"]), u["reason"]),
            {"file": lab(u["file"])})]
    for dn in enum_failed:
        st["violations"] = st.get("violations", []) + [violation(
            root, name, "post", "secret-scan-skipped", "%s was not scanned (unreadable-directory)" % lab(dn),
            {"file": lab(dn)})]
    return mode, len(res["findings"]), len(res["skipped"]) + len(enum_failed)


def finalize(root, name, cfg, forced=None, reason=None, exit_code=None, timed_out=False, stdout=""):
    """Compute the terminal state, write trace + record + state (state LAST: its terminal value is the commit point).
    forced = a lifecycle state decided by the caller (denied/skipped/cancelled/lost); otherwise derived from the adapter."""
    p = Paths(root, name)
    st = read_json(p.state)
    ad = None
    try:
        ad = get_adapter(cfg, st["adapter"]) if st["adapter"] != "unknown" else None
    except LifecycleError:
        ad = None
    oper = operational(p, st)                          # F12: real log_dir for discovery/trace; st["log_dir"]/["cwd"] are display labels
    custom = kit_secrets.custom_rules_for(cfg)         # F02: the same custom rules at every choke point
    st["ended_epoch"] = now()
    st["ended_at"] = run_record.rfc3339(int(st["ended_epoch"]))
    st["exit_code"] = exit_code
    state, why = forced, reason
    adapter_outcome = None
    if state is None:
        adapter_outcome = ad.outcome(exit_code, stdout, timed_out)
        state = ADAPTER_STATE.get(adapter_outcome, "failed")
        why = why or ("adapter outcome %s (exit %s)" % (adapter_outcome, exit_code))
    st["adapter_outcome"] = adapter_outcome
    if ad is not None and not st.get("session_id") and getattr(ad, "session_id_style", None) == "tool_assigned" \
            and forced not in ("denied", "skipped"):
        # session discovery ABI (docs/ADAPTERS.md): once per round, after the agent group is gone, window [round start, round end],
        # excluding ids already attributed to another run. Exactly one candidate is assigned; zero/several are recorded, never guessed.
        try:
            cands = list(ad.discover_sessions(oper["log_dir"], st.get("round_started_epoch") or st.get("started_epoch") or 0,
                                              st["ended_epoch"], other_session_ids(root, name, st["adapter"])))
        except Exception as ex:
            cands = []
            why = (why or "") + " [session discovery error: %s]" % safety.safe_text(str(ex), 120)
        if len(cands) == 1 and not claim_session(root, name, st["adapter"], cands[0], st.get("generation")):
            cands = []                                  # lost the atomic cross-run claim: another run owns this session id
            st["violations"] = st.get("violations", []) + [violation(
                root, name, "post", "session-claimed", "tool_assigned session: the only candidate is already claimed by another run; none assigned")]
        elif len(cands) == 1:
            st["session_id"] = cands[0]
        elif not cands and not any(v["code"] == "session-claimed" for v in st.get("violations", [])):
            st["violations"] = st.get("violations", []) + [violation(
                root, name, "post", "session-not-found", "tool_assigned session: no candidate session log in the round window; usage unknown")]
        elif cands:
            st["violations"] = st.get("violations", []) + [violation(
                root, name, "post", "session-ambiguous",
                "tool_assigned session: %d candidate session logs in the round window; none assigned (never guessed), usage unknown" % len(cands),
                {"candidates": len(cands)})]
    # trace / tokens / models (also for lost/cancelled/timeout runs: partial logs are still evidence)
    trace = None
    if ad is not None and st.get("session_id") and forced not in ("denied", "skipped"):
        try:
            trace = ad.trace_for(oper["log_dir"], st["session_id"])
        except Exception as ex:                      # a hostile/garbage log must never break finalization
            why = (why or "") + " [trace error: %s]" % safety.safe_text(str(ex), 120)
        if isinstance(trace, dict) and trace.get("error"):          # typed error result from the adapter (unreadable log): usage unknown, no trace record
            why = (why or "") + " [trace error: %s]" % safety.redact_identifier(trace["error"])
            trace = None
    tok, usd_low, usd_high, record_trace = None, None, None, None
    if trace is not None:
        write_json_atomic(p.trace, kit_secrets.redact_deep(trace, custom))   # R04: the kit-written trace is derived data too
        tok = ad.usage(trace)
        st["models_seen"] = list(trace["summary"]["models"])
        st["model_mismatch"] = ad.model_mismatch(trace, st["model"]) if st.get("model") else []
        record_trace = {"path": os.path.relpath(p.trace, root), "bytes": os.path.getsize(p.trace),
                        "tool_calls": trace["summary"]["n_tool_calls"]}
        if st["model_mismatch"]:
            violation(root, name, "post", "model-mismatch", "requested %s, saw %s" % (st["model"], st["models_seen"]))
        if st["models_seen"] and tok is not None:
            usd_low, usd_high = price_by_model(cfg, trace, st.get("provider"))
    st["tokens"], st["cost"] = tok, {"usd_low": usd_low, "usd_high": usd_high}
    st["usage_known"] = tok is not None            # None/false = no usage data (never zeros); cost stays null
    ucomplete = bool(tok is not None and ad is not None and trace is not None and ad.usage_complete(trace))
    st["usage_complete"] = ucomplete               # known-but-not-complete = PARTIAL (lower bound): cost below is flagged, not a total
    if st["cost"] and tok is not None and not ucomplete:
        st["cost"] = dict(st["cost"], usage_complete=False, partial=True)
    if tok is not None and not ucomplete and forced not in ("denied", "skipped") and ((cfg or {}).get("policy") or {}).get("max_cost_per_run") is not None:
        st["violations"] = st.get("violations", []) + [violation(
            root, name, "post", "usage-partial", "max_cost_per_run is set but only some turns reported usage: the cost ceiling could not be fully checked")]
    if tok is None and forced not in ("denied", "skipped") and ((cfg or {}).get("policy") or {}).get("max_cost_per_run") is not None:
        st["violations"] = st.get("violations", []) + [violation(
            root, name, "post", "usage-unknown", "max_cost_per_run is set but the run's usage is unknown: the cost ceiling could not be checked")]
    secrets_mode, n_secret, n_skipped = ("off", 0, 0) if forced in ("denied", "skipped") else secret_scan(root, name, cfg, st, p)
    if record_trace and os.path.isfile(p.trace):
        record_trace["bytes"] = os.path.getsize(p.trace)             # the scan may have redacted it
    # report contract (only meaningful for a run that finished on its own)
    rep = {"path": None, "valid": None, "status": None, "errors": []}
    pol = (cfg or {}).get("policy") or {}
    if state in ("succeeded", "partial"):
        body = read_json(p.report)
        if os.path.isfile(p.report):
            rep["path"] = os.path.relpath(p.report, root)
            errs = kit_report.validate(body, expected_name=name) if body is not None else ["report is not valid JSON"]
            rep.update(valid=not errs, errors=errs[:5], status=(body or {}).get("status") if isinstance(body, dict) else None)  # trunc-ok: error-code list, already value-free
            st["needs_human"] = (body or {}).get("needs_human", []) if isinstance(body, dict) and not errs else []
        if pol.get("require_report") and not rep["valid"]:
            code = "report-invalid" if rep["path"] else "report-missing"
            msg = "require_report is set but the run produced %s report" % ("an invalid" if rep["path"] else "no")
            st["violations"] = st.get("violations", []) + [violation(root, name, "post", code, msg)]
            state, why = "failed", msg
        elif rep["valid"]:
            state = {"done": "succeeded", "partial": "partial", "failed": "failed"}[rep["status"]] if state == "succeeded" else state
            why = "report status %s" % rep["status"]
        # post-run policy on what actually happened (models seen, real cost)
        if state in ("succeeded", "partial"):
            bad = []
            for m in st.get("models_seen") or []:
                bad += kit_config.check_run(cfg, {"model": m})
            if usd_high is not None:
                bad += kit_config.check_run(cfg, {"cost_usd": usd_high})
            for msg in bad:
                st["violations"] = st.get("violations", []) + [violation(root, name, "post", classify(msg), msg)]
            if bad:
                state, why = "failed", "post-run policy violation: " + "; ".join(bad)
    if secrets_mode == "deny-on-detect" and (n_secret or n_skipped):
        state = "policy_violation"
        why = "secrets_policy deny-on-detect: %d finding(s), %d unscanned file(s); values redacted, never logged" % (n_secret, n_skipped)
    st["report"] = rep
    st["state"], st["reason"] = state, why
    st["outcome"] = RECORD_OUTCOME[state]
    # run record (one per run name, overwritten per round: the trace covers the whole session)
    rec = run_record.new_record(
        name, st["adapter"], st["cwd"], st["started_at"] or st["created_at"], tier=st.get("tier"),
        model_requested=st.get("model"), models_seen=st.get("models_seen") or [], session_id=st.get("session_id"),
        ended_at=st["ended_at"], exit_code=exit_code, outcome=st["outcome"],
        outcome_source="report_json" if rep["valid"] else "none",
        verified={"by": "check" if rep["valid"] is not None else "none", "ok": rep["valid"]},
        tokens=tok, usage_known=tok is not None, usage_complete=ucomplete, trace=record_trace, report=rep["path"], parent=st.get("parent"),
        generation=st.get("generation"), queued_at=st.get("created_at"))   # queued_at: when the state was created (first round queued); waits stay null (not measured here)
    priced = usd_low is not None and usd_low == usd_high and ucomplete and tok is not None   # partial/unknown usage is NEVER priced as a total
    ubm, tbm = _collect(trace) if (trace is not None and tok is not None) else (None, None)
    if trace is not None and tok is not None:
        rec["unattributed_tokens"] = unattributed_tokens(trace)     # F03: say so in the record; kit-cost --record refuses to price it
    if ubm:
        rec["usage_by_model"] = ubm                    # per-model breakdown: the only safe basis for re-pricing a multi-model record
        if sum(len(v) for v in tbm.values()) <= MAX_RECORD_TURNS:
            rec["turns_by_model"] = tbm                # per-turn buckets (long-context pricing is per turn); omitted for huge sessions -> a price RANGE
    rec["cost"] = {"usd": usd_low if priced else None, "currency": "USD",
                   "price_table": "providers/catalog.json" if priced else None, "price_verified": bool(priced)}
    try:
        run_record.write_record(os.path.dirname(p.record), rec, custom)
    except ValueError as ex:                           # F05: a record that fails validation must NEVER keep the run non-terminal
        st["record_error"] = safety.safe_text(str(ex), 300)
        st["violations"] = st.get("violations", []) + [violation(root, name, "post", "record-invalid",
                                                                 "the run record failed validation and was not written (state.record_error)", cfg=cfg)]
    kit_audit.safe_append(root, "finish", name, {"state": st["state"], "outcome": st["outcome"], "adapter": st["adapter"],
                                                 "round": st.get("rounds"), "exit_code": exit_code})
    save_state(p, st)                                  # state LAST: the terminal value is the commit point
    return st


# ---------------------------------------------------------------------------------------------- supervisor
def spawn_supervisor(root, name):
    token = (read_json(Paths(root, name).state, {}) or {}).get("round_token") or ""
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # Keep only non-empty ABSOLUTE PYTHONPATH entries: an empty entry (e.g. the trailing ":" when PYTHONPATH was unset) means the
    # current directory, which `site` searches for sitecustomize.py at interpreter start, before any statement below runs.
    extra = [x for x in os.environ.get("PYTHONPATH", "").split(os.pathsep) if x and os.path.isabs(x)]
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([pkg_root] + extra))
    # `python -c` puts the CURRENT directory at sys.path[0], ahead of PYTHONPATH: a foreign checkout with `adapters/` or `core/` in
    # the operator's cwd would be imported (and run as the operator). The FIRST statement replaces that entry with the trusted
    # package root (passed as argv[1]) before any other import. No -I/-P: PYTHONPATH (plugins) must keep working.
    code = ("import sys; sys.path[0] = sys.argv[1]; import adapters; from core.run_lifecycle import supervise; "
            "sys.exit(supervise(sys.argv[2], sys.argv[3], sys.argv[4] or None))")
    return subprocess.Popen([sys.executable, "-c", code, pkg_root, root, name, token], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True, env=env, close_fds=True)


def _cancelled(p):
    return os.path.exists(p.cancel)


def supervise(root, name, round_token=None):
    """Owns one round of one run. Sole writer of state.json while the run is queued/running.

    F01 launch fence: registration happens UNDER the per-run lock (the same lock recover/send hold) and only if the state is still
    exactly what the spawner queued: `queued`, no supervisor yet, and (when a `round_token` was passed) the same `round_token` the
    spawner recorded for THIS round. A delayed supervisor that wakes after recover committed `lost`/after a newer round was queued
    exits without touching state, spawning anything or finalizing."""
    p = Paths(root, name)
    try:
        lk = lock_run(p)
    except (RunGone, OSError):
        return 0
    with lk:
        cur0 = read_json(p.state)
        if not isinstance(cur0, dict) or cur0.get("state") != "queued" or cur0.get("supervisor") \
                or (round_token is not None and cur0.get("round_token") != round_token):
            return 0
        cfg = read_json(p.config, {})
        st = update_state(p, supervisor=ident(os.getpid()))
    cur = {"pgid": None}
    stop = {"sig": False}

    def on_term(signum, frame):
        stop["sig"] = True
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    try:
        for dep in st.get("after") or []:                      # queue: wait for every dependency to end
            while True:
                if _cancelled(p) or stop["sig"]:
                    finalize(root, name, cfg, forced="cancelled", reason="cancelled while queued")
                    return 0
                d = read_json(Paths(root, dep).state)
                if d is None:
                    finalize(root, name, cfg, forced="skipped", reason="dependency %s vanished" % dep)
                    return 0
                if d["state"] in TERMINAL:
                    break
                if d["state"] == "queued" or d["state"] == "running":
                    sup = d.get("supervisor")
                    if sup and not is_alive(sup):
                        reconcile_orphan(root, dep, cfg_for(root, dep), expect=round_ident(d))     # dependency's supervisor died: settle it
                time.sleep(0.1)
            if d["state"] != "succeeded":
                finalize(root, name, cfg, forced="skipped", reason="dependency %s ended %s" % (dep, d["state"]))
                return 0
        if _cancelled(p) or stop["sig"]:
            finalize(root, name, cfg, forced="cancelled", reason="cancelled while queued")
            return 0
        resume = bool(st.get("resume"))
        rnd = st["rounds"]
        ad = get_adapter(cfg, st["adapter"])
        task = read_json(os.path.join(p.dir, "task.json"), {}).get("task") or _tail(p.brief)
        argv = launch_argv(cfg, ad, st, task, resume, p)
        if os.path.isfile(p.report):
            os.replace(p.report, os.path.join(p.dir, "report.round%d.json" % (rnd - 1)))   # stale report must not satisfy this round
        oper = operational(p, st)
        os.makedirs(oper["log_dir"], exist_ok=True)
        out, err = open(p.out(rnd, "stdout"), "wb"), open(p.out(rnd, "stderr"), "wb")   # stream-ok: child process stdout/stderr sinks, not state
        t0 = now()
        token = uuid.uuid4().hex
        update_state(p, launch={"token": token, "epoch": t0})     # R01: the intended identity is durable BEFORE the agent exists
        try:
            proc = subprocess.Popen(argv, cwd=oper["cwd"], env=child_env(st, p, token), stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                    start_new_session=True)
        except OSError as ex:
            finalize(root, name, cfg, forced="failed", reason="cannot launch: %s" % ex, exit_code=127)
            return 0
        finally:
            out.close()
            err.close()
        cur["pgid"] = proc.pid
        update_state(p, state="running", started_epoch=st.get("started_epoch") or t0,
                     started_at=st.get("started_at") or run_record.rfc3339(int(t0)),
                     agent=ident(proc.pid), round_started_epoch=t0)
        timeout = st.get("timeout_s") or DEFAULT_TIMEOUT_S
        timed_out = cancelled = False
        while proc.poll() is None:
            if _cancelled(p) or stop["sig"]:
                cancelled = True
                kill_group(proc.pid)
                break
            if now() - t0 > timeout:
                timed_out = True
                kill_group(proc.pid)
                break
            time.sleep(0.05)
        rc = proc.wait()
        if group_exists(proc.pid):                              # leftover grandchildren of this run's own group
            kill_group(proc.pid, grace=0.5)
        so = _tail(p.out(rnd, "stdout"))
        if cancelled:
            finalize(root, name, cfg, forced="cancelled", reason="cancelled by request", exit_code=rc, stdout=so)
        else:
            finalize(root, name, cfg, exit_code=rc, timed_out=timed_out, stdout=so,
                     reason="timed out after %ss" % timeout if timed_out else None)
        return 0
    except BaseException as ex:                                 # never leave a run in a non-terminal state behind us
        if cur["pgid"] and group_exists(cur["pgid"]):
            kill_group(cur["pgid"], grace=0.5)
        try:
            finalize(root, name, cfg, forced="failed", reason="supervisor error: %s" % safety.safe_text(repr(ex), 200))
        except BaseException:
            pass
        return 1


def cfg_for(root, name):
    return read_json(Paths(root, name).config, {})


# ---------------------------------------------------------------------------------------------- public operations
def _new_state(name, adapter, tier, model, provider, cwd, sandbox, timeout_s, after, parent, depth, est, vars_, log_dir,
               session_id=None):
    t = now()
    return {"schema_version": STATE_VERSION, "generation": uuid.uuid4().hex, "name": name, "adapter": adapter, "tier": tier, "model": model,
            "provider": provider, "cwd": cwd, "sandbox": sandbox, "state": "queued", "outcome": None, "reason": None,
            "created_epoch": t, "created_at": run_record.rfc3339(int(t)), "started_epoch": None, "started_at": None,
            "ended_epoch": None, "ended_at": None, "exit_code": None, "adapter_outcome": None, "rounds": 1, "resume": False,
            "session_id": session_id, "supervisor": None, "agent": None, "launch": None, "after": list(after),
            "parent": parent, "depth": depth, "timeout_s": timeout_s, "cost_estimate": est, "cost": None, "tokens": None, "usage_known": False, "usage_complete": False,
            "models_seen": [], "model_mismatch": [], "report": None, "needs_human": [], "violations": [], "vars": vars_ or {},
            "log_dir": log_dir, "round_token": uuid.uuid4().hex}


def nested_guard(cfg, root, name, op):
    """A process started by kit-run carries KIT_RUN_PARENT. It may mutate runs only if policy.allow_nested_runs is true."""
    parent = os.environ.get("KIT_RUN_PARENT")
    if parent and not ((cfg or {}).get("policy") or {}).get("allow_nested_runs"):
        reason = "%s refused: invoked from inside run %s and policy.allow_nested_runs is not true" % (op, parent)
        violation(root, name, "guard", "nested-dispatch", reason, {"parent": parent})
        raise LifecycleError(reason, EXIT_NESTED)
    return parent


def start(root, name, adapter, cwd, task_file, cfg, tier=None, model=None, provider=None, sandbox="workspace-write",
          timeout_s=None, after=(), est_tokens=None, vars_=None, log_dir=None):
    """Create + launch (detached) one run. Returns (exit_code, state). Raises LifecycleError for refusals that create no run."""
    if not (isinstance(name, str) and NAME_RE.match(name)):
        raise LifecycleError(bad_name_msg(name))
    if model is not None and (not isinstance(model, str) or safety.token_shaped(model)):
        raise LifecycleError("bad --model: it matches a secret-token shape (models are persisted; use the plain model id)")
    if safety.token_shaped(name):                  # opacity rule: a run name is written to state/audit/records, so it must not be token-shaped
        raise LifecycleError("bad run name: it matches a secret-token shape (names are persisted; use an opaque label)")
    custom = kit_secrets.custom_rules_for(cfg)
    if custom:                                     # F02: the operator's own rules also gate what may be persisted as an identifier
        if isinstance(model, str) and kit_secrets.redact_deep(model, custom) != model:
            raise LifecycleError("bad --model: it matches a configured secret rule (identifiers are persisted; use the plain model id)")
        if kit_secrets.redact_deep(name, custom) != name:
            raise LifecycleError("bad run name: it matches a configured secret rule (names are persisted; use an opaque label)")
    if est_tokens is not None:
        try:
            est_tokens = safety.parse_est_tokens(est_tokens)     # F06: validated BEFORE anything is created
        except safety.NumberError as ex:
            raise LifecycleError(str(ex))
    parent = nested_guard(cfg, root, name, "start")
    if not os.path.isfile(task_file):
        raise LifecycleError("task file not found: %s" % safety.redact_identifier(task_file))
    cwd = os.path.abspath(cwd)
    if not os.path.isdir(cwd):
        raise LifecycleError("cwd is not a directory: %s" % safety.redact_identifier(cwd))
    ad = get_adapter(cfg, adapter)
    try:
        ad.check_sandbox(sandbox)
    except ValueError as ex:
        raise LifecycleError(str(ex))
    tier = tier or cfg.get("tier")
    try:
        kit_config.check_tier(cfg, tier)          # open identifier, validated against the resolved config's tier map
    except kit_config.ConfigError as ex:
        raise LifecycleError("%s (set --tier or config.tier)" % safety.safe_text(str(ex), 300))
    with (gc_lock(root) if after else contextlib.nullcontext()):    # B06: dependency check + registration atomic w.r.t. GC removal
        for dep in after:
            if not os.path.isfile(Paths(root, dep).state):
                raise LifecycleError("--after: no such run %s" % safety.redact_identifier(dep), EXIT_CONFLICT)
        return _start_registered(root, name, adapter, cwd, task_file, cfg, tier, model, provider, sandbox, timeout_s, after, est_tokens,
                                 vars_, log_dir, parent, ad)


def _start_registered(root, name, adapter, cwd, task_file, cfg, tier, model, provider, sandbox, timeout_s, after, est_tokens,
                      vars_, log_dir, parent, ad):
    p = Paths(root, name)
    os.makedirs(os.path.join(root, "runs"), exist_ok=True)
    try:
        os.mkdir(p.dir)                                          # atomic uniqueness: first creator wins
    except FileExistsError:
        raise LifecycleError("run %s already exists" % safety.redact_identifier(name), EXIT_CONFLICT)
    start_lock = open(p.lock, "a")                               # held until the first state is written: recover() never races a live start
    fcntl.flock(start_lock, fcntl.LOCK_EX)
    try:
        return _start_locked(root, name, adapter, cwd, task_file, cfg, tier, model, provider, sandbox, timeout_s, after, est_tokens,
                             vars_, log_dir, parent, ad, p, start_lock)
    finally:
        start_lock.close()


def _start_locked(root, name, adapter, cwd, task_file, cfg, tier, model, provider, sandbox, timeout_s, after, est_tokens,
                  vars_, log_dir, parent, ad, p, start_lock):
    with open(task_file, "rb") as src:
        safety.write_atomic(p.brief, src.read())                 # brief first: an orphan brief is what `recover` looks for
    resolved = resolve_model(cfg, adapter, tier, model)
    hint = provider or (cfg.get("adapter_providers") or {}).get(adapter) or cfg.get("default_provider")
    est = estimate_cost(cfg, resolved, provider if provider else None, est_tokens or agents_cfg(cfg).get("estimate_tokens") or DEFAULT_ESTIMATE)
    prov = est["provider"] or hint
    timeout_s = timeout_s or (agents_cfg(cfg).get("headless") or {}).get("timeout_s") or DEFAULT_TIMEOUT_S
    try:
        depth = safety.parse_int(os.environ.get("KIT_RUN_DEPTH") or "0", "KIT_RUN_DEPTH", maximum=1000) if parent else 0
    except ValueError:
        depth = 0
    ad = get_adapter(cfg, adapter)
    tmpl = agents_cfg(cfg).get("command") or {}
    real_launch = not (tmpl.get(adapter) or tmpl.get("*"))     # a command template = mock/custom launcher: kit-owned log dir
    st = _new_state(name, adapter, tier, resolved, prov, cwd, sandbox, timeout_s, after, parent, depth, est, vars_,
                    log_dir or agents_cfg(cfg).get("log_dir") or (real_launch and ad.default_log_dir(cwd)) or p.default_logs(),
                    session_id=ad.new_session_id(name))
    write_json_atomic(p.config, cfg)
    safety.write_atomic(p.oper, (safety.dumps_strict({"cwd": st["cwd"], "log_dir": st["log_dir"], "vars": st["vars"]}, sort_keys=True) + "\n").encode("utf-8"), 0o600)
    den = pre_launch_policy(cfg, adapter, resolved, prov, sandbox, est, tier=tier, root=root)
    if den:
        st["violations"] = [violation(root, name, "pre", c, r) for c, r in den]
        kit_audit.safe_append(root, "denial", name, {"codes": [c for c, _ in den], "adapter": adapter, "tier": tier, "model": resolved,
                                                     "round": 1})
        save_state(p, st)
        fcntl.flock(start_lock, fcntl.LOCK_UN)
        return EXIT_DENIED, finalize(root, name, cfg, forced="denied", reason="; ".join(r for _, r in den))
    save_state(p, st)
    fcntl.flock(start_lock, fcntl.LOCK_UN)
    kit_audit.safe_append(root, "start", name, {"adapter": adapter, "tier": tier, "model": resolved, "provider": prov,
                                                "sandbox": sandbox, "parent": parent, "round": 1})
    spawn_supervisor(root, name)
    _await_registration(p)
    return EXIT_OK, read_json(p.state)


def _await_registration(p, limit=5.0):
    end = now() + limit
    while now() < end:
        st = read_json(p.state)
        if st and (st.get("supervisor") or st["state"] in TERMINAL):
            return
        time.sleep(0.02)


def send(root, name, followup, cfg, timeout_s=None, est_tokens=None, automatic=False):
    """Follow-up round in the SAME session (adapter resume). Same cwd is required and reused. Returns (exit_code, state).
    An explicit send clears an earlier cancel marker; an `automatic` one (recover --restart) is refused while there is one. The
    check or removal and the transition to `queued` happen under the run's cancel lock, which cancel() holds to publish its marker."""
    nested_guard(cfg, root, name, "send")
    p = Paths(root, name)
    if not os.path.isdir(p.dir):
        raise LifecycleError("no such run: %s" % safety.redact_identifier(name), EXIT_CONFLICT)
    try:
        lk = lock_run(p)
    except RunGone:
        raise LifecycleError("no such run: %s" % safety.redact_identifier(name), EXIT_CONFLICT)
    with lk:
        st = load_state(root, name)
        if st["state"] not in TERMINAL:
            raise LifecycleError("run %s is %s; send needs a finished run" % (safety.redact_identifier(name), safety.redact_identifier(st["state"])), EXIT_CONFLICT)
        if st["state"] in ("denied", "skipped") or not st.get("session_id"):
            raise LifecycleError("run %s never started (%s); nothing to resume" % (safety.redact_identifier(name), safety.redact_identifier(st["state"])), EXIT_CONFLICT)
        if not await_settled(st, now() + settle_timeout_default()):      # never overwrite the identity of a still-live supervisor/agent
            raise LifecycleError(_unsettled_msg(name, st) + "; send refused", EXIT_UNSETTLED)
        real_cwd = operational(p, st)["cwd"]
        if not (isinstance(real_cwd, str) and os.path.isdir(real_cwd)):
            raise LifecycleError("cwd of run %s vanished: %s" % (safety.redact_identifier(name), safety.redact_identifier(real_cwd)), EXIT_CONFLICT)
        est = estimate_cost(cfg, st["model"], st.get("provider"), est_tokens or agents_cfg(cfg).get("estimate_tokens") or DEFAULT_ESTIMATE)
        den = pre_launch_policy(cfg, st["adapter"], st["model"], est["provider"] or st.get("provider"), st["sandbox"], est,
                                tier=st.get("tier"), root=root)
        if den:
            for c, r in den:
                violation(root, name, "pre", c, r, {"round": st["rounds"] + 1})
            kit_audit.safe_append(root, "denial", name, {"codes": [c for c, _ in den], "adapter": st["adapter"], "tier": st.get("tier"),
                                                         "model": st["model"], "round": st["rounds"] + 1})
            raise LifecycleError("send denied by policy: " + "; ".join(r for _, r in den), EXIT_DENIED)
        with lock_run(p, path=p.cancel_lock):          # order: run lock -> cancel lock
            if os.path.exists(p.cancel):
                if automatic:
                    raise LifecycleError("cancel pending", EXIT_CONFLICT)
                os.unlink(p.cancel)
            write_json_atomic(os.path.join(p.dir, "task.json"), {"task": followup})
            st.update(state="queued", resume=True, rounds=st["rounds"] + 1, outcome=None, reason=None, ended_at=None,
                      ended_epoch=None, exit_code=None, supervisor=None, agent=None, launch=None, after=[], cost_estimate=est,
                      round_token=uuid.uuid4().hex,                       # F01: fences the supervisor spawned for THIS round
                      timeout_s=timeout_s or st.get("timeout_s"))
            write_json_atomic(p.config, cfg)
            save_state(p, st)
        kit_audit.safe_append(root, "send", name, {"adapter": st["adapter"], "tier": st.get("tier"), "model": st["model"],
                                                   "round": st["rounds"]})
        spawn_supervisor(root, name)
    _await_registration(p)                            # outside the run lock: the new supervisor registers under it (F01)
    return EXIT_OK, read_json(p.state)


def wait(root, name, timeout=None, poll=0.1, settle=True):
    """Block until the run is terminal AND settled (supervisor exited, agent group gone; bounded by $KIT_RUN_SETTLE_TIMEOUT,
    default 10 s; otherwise EXIT_UNSETTLED). Returns (exit_code, state). An orphaned run (supervisor dead) is reconciled."""
    p = Paths(root, name)
    end = None if timeout is None else now() + timeout
    tried = False
    while True:
        st = read_json(p.state)
        if st is None:
            raise LifecycleError("no such run: %s" % safety.redact_identifier(name), EXIT_CONFLICT)
        if st["state"] in TERMINAL:
            if not settle:
                return STATE_EXIT.get(st["state"], EXIT_RUN_FAILED), st
            st2, ok = settled_current(p, now() + settle_timeout_default())     # rereads the CURRENT round after every wait
            if ok:
                return STATE_EXIT.get(st2["state"], EXIT_RUN_FAILED), st2
            if st2 is not None and st2["state"] not in TERMINAL:
                continue                                       # a newer round started while settling: wait for THAT round
            return EXIT_UNSETTLED, st2 or st
        if is_orphan(st):
            if tried and end is not None and now() >= end:    # at least one reconcile attempt, even with timeout=0
                return EXIT_WAIT_TIMEOUT, st
            time.sleep(1.0 if end is None else max(0.0, min(1.0, end - now())))  # let a just-finishing supervisor commit its terminal state
            st = read_json(p.state)
            if st is not None and st["state"] not in TERMINAL and is_orphan(st):
                st = reconcile_orphan(root, name, cfg_for(root, name), expect=round_ident(st), deadline=end)
                tried = True
            continue
        if end is not None and now() > end:
            return EXIT_WAIT_TIMEOUT, st
        time.sleep(poll)


def settle_timeout_default():
    try:
        return safety.parse_number(os.environ.get("KIT_RUN_SETTLE_TIMEOUT") or repr(DEFAULT_SETTLE_S), "KIT_RUN_SETTLE_TIMEOUT")
    except ValueError:
        return DEFAULT_SETTLE_S


def agent_group_present(ag):
    """The recorded agent's process group still exists AS THE RECORDED INCARNATION (F10). A pid cannot be reallocated while its group has
    a live member, so when /proc shows a process at that pid with DIFFERENT start ticks the original group is gone and whatever group
    exists at that number belongs to someone else: not ours, never blocks settled()/GC."""
    pid = ag["pid"]
    if is_alive(ag):
        return True
    t = proc_ticks(pid)
    if t is not None and ag.get("ticks") is not None and t != ag["ticks"]:
        return False
    return group_exists(pid)


def settled(st):
    """The world matches a terminal state file: the recorded supervisor incarnation has exited and the agent's process group is gone."""
    sup, ag = st.get("supervisor"), st.get("agent")
    if sup and is_alive(sup):
        return False
    if ag and ag.get("pid") is not None and agent_group_present(ag):
        return False
    if proven_alive(st):
        return False
    lt = (st.get("launch") or {}).get("token")
    if lt and not (ag and ag.get("pid") is not None):
        sc = scan_token(lt, launch_epoch(st))
        if sc.found:
            return False                                   # R01: spawned-but-never-registered agent (supervisor died in the window) still runs
        if sc.indeterminate and now() <= indeterminate_bound(st):
            return False                                   # R01: a live process that may be that agent mid-exec: unknown is not gone
    return True


def proven_alive(st):
    """A process an earlier reconcile proved to carry the launch token (state.launch.proven) is still running."""
    return any(is_alive(e) for e in (st.get("launch") or {}).get("proven") or ())


def launch_epoch(st):
    """Epoch at which this round's launch token was minted (the agent and its descendants started after it), None if unknown."""
    return (st.get("launch") or {}).get("epoch")


def indeterminate_bound(st):
    """Until when an INDETERMINATE token-scan candidate keeps the run unsettled (docs/R01-INDETERMINATE.md): launch + the run's own
    timeout (the supervisor would have killed the agent by then) + the settle grace. A process still indeterminate later cannot
    hold the run forever; a FOUND process still blocks without a bound."""
    base = launch_epoch(st) or st.get("round_started_epoch") or st.get("created_epoch") or 0
    return base + (st.get("timeout_s") or DEFAULT_TIMEOUT_S) + settle_timeout_default()


def settled_current(p, deadline, poll=0.02):
    """THE single "run settled" decision used by wait/cancel/send/gc: the CURRENT state file is terminal AND settled() AND a re-read
    still shows the same round. -> (state, True) when so; (state, False) at the deadline or when the current round is not
    terminal (a newer round started: the caller must judge THAT round). The state is re-read after every wait, never reused."""
    while True:
        st = read_json(p.state)
        if st is None:
            return None, False
        if st["state"] not in TERMINAL:
            return st, False
        if settled(st):
            st2 = read_json(p.state)
            if st2 is not None and st2["state"] in TERMINAL and round_ident(st2) == round_ident(st):
                return st2, True
            if now() > deadline:
                return st2 or st, False
            continue
        if now() > deadline:
            return st, False
        time.sleep(poll)


def await_settled(st, deadline, poll=0.02):
    while not settled(st):
        if now() > deadline:
            return False
        time.sleep(poll)
    return True


def _unsettled_msg(name, st):
    return "run %s is %s but its supervisor/agent group is not confirmed gone (unsettled; not reporting success)" % (name, st["state"])


def claim_session(root, name, adapter, session_id, generation=None):
    """Atomic cross-run ownership of a discovered session id: O_EXCL claim file under <root>/claims/<adapter>/. True if this run
    owns it (newly or already), False if another run does. Claims are never released (a session id belongs to one run)."""
    owner = "%s@%s" % (name, generation or "legacy")   # a reused run NAME is a different owner: claims bind to the run generation
    d = os.path.join(root, "claims", re.sub(r"[^A-Za-z0-9._-]", "_", adapter))
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, hashlib.sha256(session_id.encode("utf-8", "replace")).hexdigest())
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        try:
            with open(path, errors="replace") as fh:         # G03: a claim file with non-UTF-8 bytes is "owned by someone else", never UnicodeDecodeError
                return fh.read().strip() == owner
        except (OSError, ValueError):
            return False
    try:
        os.write(fd, owner.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    return True


def cancel(root, name, cfg, timeout=None, _depth=0):
    """Return only when the run is terminal AND the supervisor has exited AND the agent group is gone (bounded by `timeout`,
    default $KIT_RUN_SETTLE_TIMEOUT or 10 s). If that cannot be confirmed: LifecycleError(EXIT_UNSETTLED), never a silent success."""
    nested_guard(cfg, root, name, "cancel")
    timeout = settle_timeout_default() if timeout is None else timeout
    deadline = now() + timeout
    p = Paths(root, name)
    st = read_json(p.state)
    if st is None:
        raise LifecycleError("no such run: %s" % safety.redact_identifier(name), EXIT_CONFLICT)
    try:
        lk = lock_run(p, path=p.cancel_lock)           # ordered against send(): see there. Never the run lock (held during kills)
    except RunGone:
        raise LifecycleError("no such run: %s" % safety.redact_identifier(name), EXIT_CONFLICT)
    with lk:
        safety.write_atomic(p.cancel, b"")             # also on a finished run: recover may be about to restart it
    was_terminal = st["state"] in TERMINAL             # a round queued since that read is caught by settled_current below
    if not was_terminal:
        kit_audit.safe_append(root, "cancel", name, {"state": st["state"], "adapter": st.get("adapter")})
        if is_orphan(st):
            st, did = _reconcile(root, name, cfg_for(root, name), "cancelled", "cancelled (supervisor was gone)", round_ident(st), deadline=deadline)
            if did == INDETERMINATE:
                raise LifecycleError("run %s is %s: its supervisor is gone and a process that is or may be its agent is still running (not "
                                     "stopped, or indeterminate: empty or unreadable environment); not reporting success, retry" % (safety.redact_identifier(name),
                                                                                                safety.redact_identifier(st["state"])), EXIT_UNSETTLED)
        else:
            code, st = wait(root, name, timeout=timeout, settle=False)
            if st["state"] not in TERMINAL:
                raise LifecycleError("run %s still %s after %.0fs (unsettled; not reporting success)" % (safety.redact_identifier(name), safety.redact_identifier(st["state"]), timeout), EXIT_UNSETTLED)
    st2, ok = settled_current(p, deadline)            # the one settled decision, on the CURRENT round
    if st2 is None:
        raise LifecycleError("no such run: %s" % safety.redact_identifier(name), EXIT_CONFLICT)
    if not ok:
        if st2["state"] not in TERMINAL:                # round-stable: a concurrent send queued a newer round while this one settled
            left = deadline - now()
            if _depth >= 5 or left <= 0:
                raise LifecycleError("run %s is %s (a newer round started while cancelling; not reporting success)" % (safety.redact_identifier(name), safety.redact_identifier(st2["state"])),
                                     EXIT_UNSETTLED)
            return cancel(root, name, cfg, timeout=left, _depth=_depth + 1)
        raise LifecycleError(_unsettled_msg(name, st2), EXIT_UNSETTLED)
    st = st2
    if was_terminal or st["state"] == "cancelled":
        return EXIT_OK, st
    return STATE_EXIT.get(st["state"], EXIT_RUN_FAILED), st      # the run finished on its own before the cancel took effect


def is_orphan(st):
    """Non-terminal run whose supervisor is gone (or never registered within the grace period)."""
    if st["state"] in TERMINAL:
        return False
    sup = st.get("supervisor")
    if sup:
        return not is_alive(sup)
    return now() - st["created_epoch"] > ORPHAN_GRACE_S


def round_ident(st):
    """Identity of the round a caller judged orphaned: reconcile applies only while the state still has exactly this identity."""
    return {"rounds": st.get("rounds"), "supervisor": st.get("supervisor"), "agent": st.get("agent"),
            "round_started_epoch": st.get("round_started_epoch"), "created_epoch": st.get("created_epoch")}


def reconcile_orphan(root, name, cfg, forced="lost", reason="supervisor process disappeared before the run reached a terminal state",
                     expect=None, deadline=None):
    return _reconcile(root, name, cfg, forced, reason, expect, deadline)[0]


def _reconcile(root, name, cfg, forced, reason, expect, deadline=None):
    """Finalize an orphaned run. Serialized with send() on the per-run lock; under it the state is re-read and the orphan check
    plus the round identity (`expect`, from round_ident() at the time the caller decided) are re-validated. A newer round, a
    live supervisor or a terminal state => nothing is touched and the CURRENT state is returned. A `deadline` (the caller's own
    timeout) that passes while a process is still indeterminate leaves the run unfinalized, bound or no bound: the wait that
    would justify "lost" was cut short."""
    p = Paths(root, name)
    try:
        lk = lock_run(p)
    except RunGone:
        return None, False
    with lk:
        st = read_json(p.state)
        if st is None or st["state"] in TERMINAL or not is_orphan(st):
            return st, False
        if expect is not None and round_ident(st) != expect:
            return st, False
        ag = st.get("agent")
        if ag and ag.get("pid") is not None and (is_alive(ag) or _group_has_live_member(ag["pid"])):
            kill_group(ag["pid"], expect=ag)                  # leader alive OR dead with live descendants; identity re-checked per signal
        lt, left_alone = (st.get("launch") or {}).get("token"), ""
        if lt:                                                # R01: the agent was spawned but never registered: found ONLY by the recorded launch token
            rest = kill_token(lt, since=launch_epoch(st), expect=[ag] if ag and ag.get("pid") is not None else (), deadline=deadline)
            if rest.found:                                    # proven to be the agent and still running: recorded, so that a later
                seen = [e for e in st["launch"].get("proven") or () if is_alive(e)]      # call that reads it differently keeps it
                seen += [e for e in rest.found if e not in seen]
                st["launch"] = dict(st["launch"], proven=seen)
                save_state(p, st)
            if rest.found or proven_alive(st):
                return st, INDETERMINATE                      # no bound applies
            if rest.indeterminate:
                if now() <= indeterminate_bound(st) or (deadline is not None and now() >= deadline):
                    return st, INDETERMINATE                  # may still be the agent mid-exec: leave the run as it is, retry next tick
                left_alone = "; %d process(es) with an indeterminate environment (pid %s) were still present at the R01 bound and were " \
                             "not signalled (not provably this run's agent)" % (len(rest.indeterminate),
                                                                               ",".join(str(e["pid"]) for e in rest.indeterminate))
        if forced == "lost" and _cancelled(p):                # read AFTER the kills: a cancel may have arrived while they ran
            forced, reason = "cancelled", "cancelled (supervisor was gone)"
        return finalize(root, name, cfg, forced=forced, reason=reason + left_alone), True


def recover(root, cfg=None, restart=False, wait=True):
    """Serialized on `<root>/.recover.lock` (R15): `wait=True` (the one-shot CLI) blocks until the other recover finishes and then
    sees the reconciled runs; `wait=False` (the --loop iteration) returns None immediately when another recover holds it."""
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, ".recover.lock"), "a") as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except OSError:
            return None
        return _recover_locked(root, cfg, restart)


def _recover_locked(root, cfg, restart):
    """Reconcile every run that never reached a terminal state, plus orphan briefs (a run directory with a brief but no
    state file). Returns a list of {"name", "action", "state"}. restart=True resumes each reconciled run (new round)."""
    out = []
    runs = os.path.join(root, "runs")
    for name in sorted(os.listdir(runs)) if os.path.isdir(runs) else []:
        if not NAME_RE.match(name):
            continue                                    # not a kit run directory (and never path-joined)
        p = Paths(root, name)
        if not os.path.isdir(p.dir):
            continue
        if not os.path.isfile(p.state):
            if not os.path.isfile(p.brief):
                continue
            try:
                if now() - os.path.getmtime(p.brief) <= ORPHAN_GRACE_S:
                    out.append({"name": name, "action": "skipped-live", "state": None})     # start may still be between brief and state
                    continue
                lk = open(p.lock, "a")
            except OSError:
                continue
            with lk:
                try:
                    fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:                                  # a live start() holds the run lock until its first state is written
                    out.append({"name": name, "action": "skipped-live", "state": None})
                    continue
                if os.path.isfile(p.state):
                    continue
                t = now()
                st = _new_state(name, "unknown", None, None, None, "", "workspace-write", None, [], None, 0,
                                {"provider": None, "usd_low": None, "usd_high": None, "priced": False, "assumption": None}, {}, "")
                st["session_id"] = None
                save_state(p, st)
                fin = finalize(root, name, cfg or {}, forced="lost", reason="orphan brief: run directory had no state file")
                out.append({"name": name, "action": "orphan-brief", "state": fin["state"]})
            continue
        st = read_json(p.state)
        if is_orphan(st):
            rcfg = cfg_for(root, name)
            fin, did = _reconcile(root, name, rcfg, "lost", "supervisor process disappeared before the run reached a terminal state", round_ident(st))
            if did == INDETERMINATE:
                out.append({"name": name, "action": "skipped-indeterminate", "state": fin["state"]})   # R01: retried on the next tick
                continue
            if fin is None or fin["state"] not in TERMINAL:
                out.append({"name": name, "action": "skipped-live", "state": (fin or {}).get("state")})   # a newer round took over
                continue
            row = {"name": name, "action": "reconciled", "state": fin["state"]}
            if restart and did and fin.get("session_id") and os.path.isdir(operational(Paths(root, name), fin)["cwd"] or ""):
                if fin["state"] == "cancelled" or _cancelled(p):     # early refusal; send(automatic=True) decides under the cancel lock
                    row["restart_refused"] = "cancel pending"
                    out.append(row)
                    continue
                try:
                    code, st2 = send(root, name, "Continue: the previous round was interrupted. Resume the task.", cfg or rcfg, automatic=True)
                    row.update(action="restarted", state=st2["state"])
                except LifecycleError as ex:
                    row["restart_refused"] = str(ex)
            out.append(row)
    return out


def list_runs(root):
    runs = os.path.join(root, "runs")
    rows = []
    for name in sorted(os.listdir(runs)) if os.path.isdir(runs) else []:
        if not NAME_RE.match(name):
            continue
        st = read_json(Paths(root, name).state)
        if st:
            rows.append(st)
    rows.sort(key=lambda s: (s["created_epoch"], s["name"]))
    return rows


def audit_config(root, cfg, layer_names, layer_violations):
    """Audit the config resolution behind a mutating command: hash of the resolved config, layer names, and which policy keys
    a lower layer tried to relax (key names only)."""
    h = hashlib.sha256(json.dumps(cfg or {}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    kit_audit.safe_append(root, "config-resolution", None, {
        "config_sha256": h, "layers": list(layer_names), "relaxation_attempts": len(layer_violations),
        "keys": sorted({v["key"] for v in layer_violations})},
        max_bytes=((cfg or {}).get("audit") or {}).get("max_bytes"))
    return h
