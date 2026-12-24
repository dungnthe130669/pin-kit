"""B13 S2a: the tier-L runner of the bounded shell (`mcp__kit__bsh`), profiles `read_only` and `write_worktree` only.

NOT ENABLED FOR AGENTS. `run()` refuses every call (`reason: disabled`, `enabled: false`). S2b (0.25.22) installs the seccomp filter of
design section 5.5 through `SECCOMP_INSTALL` (`install_seccomp`, program built by core/bsh_seccomp.py; docs/autonomy/B13-S2B-DECISIONS.md),
but `ENABLED` stays False: enabling needs an independent review first (BACKLOG AUT-73). No MCP tool, loop or executor imports this
module (tests/test_no_runner.py pins that). `build_test` is ALWAYS refused (`confinement_insufficient`).

What one call does (docs/autonomy/B13-S2A-DECISIONS.md; the maintainers' private B13 design note (not in this repo), v4 sections 2 (b), 3.2, 3.3, 5.4a):
  1. the gate's decision must be `allow within_policy`; the runner then runs the SAME gate (`autonomy_gate.decide`, which runs
     `autonomy_policy.analyze`: the one matcher `bsh_match`, `confine`, the S1b write-operand checks with `gitdir.control_reason` and
     `gitdir.dir_mutation_reason`) itself, under the per-worktree lock for `write_worktree`, and refuses with a typed reason when its own
     fingerprint differs (`fingerprint_mismatch`) or its own outcome is not `allow within_policy` (`permission_edit`, `precheck:<code>`);
  2. the executable is resolved through FIXED search dirs (never PATH), basename == the rule's argv[0], root-owned, pinned
     {path, sha256, dev, ino}, opened with `open_checked` and run with fexecve (`os.execve(fd, ...)`); no shell anywhere;
  3. a fixed environment (FIXED_ENV/GIT_ENV, nothing inherited); git gets GIT_PREFIX + explicit --git-dir/--work-tree and must pass the
     local-config closed-world allowlist (GIT_LOCAL_KEYS; include/includeIf/config.worktree refused) and the linked-worktree check;
  4. the child: new session, stdin /dev/null, only fds 0/1/2 (close_range), Landlock (ABI >= 4, every FS right of the ABI and TCP
     bind/connect handled, grant sets of 5.4a only), PR_SET_NO_NEW_PRIVS, capabilities dropped, rlimits with hard = soft (CPU, AS,
     FSIZE, NOFILE, NPROC, CORE = 0), the seccomp filter (S2b), fexecve. A supervisor process (PR_SET_CHILD_SUBREAPER) enforces the wall clock
     (SIGTERM, grace, SIGKILL to the group), kills every remaining descendant (orphans included), caps output AFTER redaction;
  5. a private scratch root per call (0700, runner-owned, NOT granted) for HOME/TMPDIR, removed afterwards.

Linux x86_64 only (syscall numbers); anything else is refused. Behaviour verified only on the host kernel named in the decisions doc."""
import base64, ctypes, errno, fcntl, hashlib, json, math, os, platform, pwd, re, resource, select, shutil, signal, stat, sys, tempfile, time
from contextlib import contextmanager

from core import autonomy_codes as codes, autonomy_gate as gate, autonomy_policy as pol, bsh_seccomp, gitdir, safety

ENABLED = False                 # never enabled for agents in S2a/S2b; flipping it needs an independent review (AUT-73)
PROFILES = ("read_only", "write_worktree")
SEARCH_DIRS = ("/usr/bin", "/bin")
TRUSTED_EXE_OWNERS = frozenset({0})
_EXE_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
_KEY_SHOWN = re.compile(r"[a-z][a-z0-9-]{0,40}\.[a-z][a-z0-9-]{0,40}\Z")

# ------------------------------------------------------------------ Landlock (linux/landlock.h, 6.8; IOCTL_DEV is ABI 5)
(EXECUTE, WRITE_FILE, READ_FILE, READ_DIR, REMOVE_DIR, REMOVE_FILE, MAKE_CHAR, MAKE_DIR, MAKE_REG, MAKE_SOCK, MAKE_FIFO, MAKE_BLOCK,
 MAKE_SYM, REFER, TRUNCATE, IOCTL_DEV) = (1 << i for i in range(16))
NET_BIND_TCP, NET_CONNECT_TCP = 1, 2
FILE_RIGHTS = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV       # the only rights a rule on a non-directory may carry
R_DIR = READ_FILE | READ_DIR
RX_DIR = EXECUTE | READ_FILE | READ_DIR
W_TREE = R_DIR | MAKE_DIR | MAKE_REG | REMOVE_DIR | REMOVE_FILE | REFER     # 5.4a write_worktree: read + make dir/reg + remove + refer
DEV_NULL = READ_FILE | WRITE_FILE | TRUNCATE
TOOLCHAIN = ("/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache")          # read + exec; nothing else of the host is granted
_SYS = {"landlock_create_ruleset": 444, "landlock_add_rule": 445, "landlock_restrict_self": 446, "close_range": 436, "capset": 126,
        "execveat": 322, "seccomp": 317}
AT_SYMLINK_NOFOLLOW = 0x100
PR_SET_CHILD_SUBREAPER, PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL = 36, 38, 39, 47, 4
SECCOMP_SET_MODE_FILTER = 1
LANDLOCK_CREATE_RULESET_VERSION, LANDLOCK_RULE_PATH_BENEATH = 1, 1

LIMITS = {"wall_s": 30.0, "grace_s": 2.0, "cpu_s": 20, "as_bytes": 2 << 30, "fsize_bytes": 64 << 20, "nofile": 64, "nproc_headroom": 64,
          "out_bytes": 65536, "raw_bytes": 192 << 10, "lock_timeout_s": 30.0}
_LIMIT_INT = ("cpu_s", "as_bytes", "fsize_bytes", "nofile", "nproc_headroom", "out_bytes", "raw_bytes")
_LIMIT_NUM = ("wall_s", "grace_s", "lock_timeout_s")

FIXED_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TERM": "dumb"}     # + HOME, TMPDIR in the private scratch
GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
           "GIT_NO_LAZY_FETCH": "1", "GIT_ATTR_NOSYSTEM": "1", "GIT_PAGER": "cat", "PAGER": "cat", "GIT_EDITOR": ":", "GIT_SEQUENCE_EDITOR": ":",
           "GIT_PROTOCOL_FROM_USER": "0"}
GIT_PREFIX = ("--no-pager", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "core.editor=:",
              "-c", "sequence.editor=:", "-c", "core.excludesFile=/dev/null", "-c", "core.attributesFile=/dev/null", "-c", "protocol.allow=never",
              "-c", "color.ui=false", "-c", "core.untrackedCache=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
              "-c", "submodule.recurse=false")
# the local (repository) config keys a runner git call accepts: CLOSED WORLD; anything else is refused (subsection "*" = any, None = none)
GIT_LOCAL_KEYS = {
    ("core", None): frozenset(("repositoryformatversion", "filemode", "bare", "logallrefupdates", "ignorecase", "precomposeunicode", "symlinks",
                               "autocrlf", "safecrlf", "eol", "checkstat", "trustctime", "quotepath")),
    ("remote", "*"): frozenset(("url", "fetch", "pushurl", "tagopt", "prune")),
    ("branch", "*"): frozenset(("remote", "merge", "rebase", "pushremote")),
    ("user", None): frozenset(("name", "email")),
    ("init", None): frozenset(("defaultbranch",)),
    ("extensions", None): frozenset(("objectformat",)),
    ("pull", None): frozenset(("rebase", "ff")),
    ("fetch", None): frozenset(("prune",)),
    ("gc", None): frozenset(("auto",)),
}
_SETUP_CONFINE = ("landlock_open", "landlock_ruleset", "landlock_rule", "nnp", "landlock_restrict", "caps", "rlimit", "seccomp")

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long


class Refused(Exception):
    """A typed refusal: nothing was executed."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class _PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]      # struct sock_fprog (the pointer is 8-aligned)


# ------------------------------------------------------------------ S2b: the 5.5 seccomp filter (docs/autonomy/B13-S2B-DECISIONS.md E3/E4)
_FILTER = bsh_seccomp.program()                 # compiled once at import, in the parent; the child only passes a pointer
FILTER_REV = bsh_seccomp.seccomp_rev()          # sha256 of the pinned table (design: seccomp_rev)
FILTER_PROGRAM = bsh_seccomp.program_sha256()   # sha256 of the program bytes (a class-table change shows here)


def install_seccomp(prog=None):
    """In the CHILD, after Landlock (which set no_new_privs), right before exec: seccomp(SECCOMP_SET_MODE_FILTER, 0, prog). Raises
    _Stage("seccomp", errno) on a non-x86_64 host, without no_new_privs, or on any kernel refusal; the caller then never execs."""
    if not arch_ok():
        raise _Stage("seccomp", errno.EINVAL)
    if _libc.prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1:
        raise _Stage("seccomp", errno.EPERM)
    data = _FILTER if prog is None else prog
    if not data or len(data) % 8:
        raise _Stage("seccomp", errno.EINVAL)
    buf = ctypes.create_string_buffer(data, len(data))
    fp = _SockFprog(len(data) // 8, ctypes.addressof(buf))
    if _libc.syscall(ctypes.c_long(_SYS["seccomp"]), ctypes.c_uint(SECCOMP_SET_MODE_FILTER), ctypes.c_uint(0), ctypes.byref(fp)) != 0:
        raise _Stage("seccomp", ctypes.get_errno() or errno.EINVAL)


SECCOMP_INSTALL = install_seccomp   # the S2a hook, now wired: run in the child AFTER Landlock and rlimits, right BEFORE fexecve


def _enabled():
    return ENABLED is True and SECCOMP_INSTALL is not None


def arch_ok():
    return sys.platform.startswith("linux") and platform.machine() == "x86_64"


def landlock_abi():
    """The kernel's Landlock ABI version (0: unavailable or not x86_64 Linux)."""
    if not arch_ok():
        return 0
    v = _libc.syscall(ctypes.c_long(_SYS["landlock_create_ruleset"]), None, ctypes.c_size_t(0), ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION))
    return v if v > 0 else 0


def ruleset_attr(abi):
    """Every FS right the ABI knows is HANDLED (15 at ABI 4, 16 from ABI 5) and both TCP rights: what is not granted is denied."""
    return {"handled_access_fs": (1 << (16 if abi >= 5 else 15)) - 1, "handled_access_net": NET_BIND_TCP | NET_CONNECT_TCP}


def tier():
    abi = landlock_abi()
    ok = arch_ok() and abi >= 4
    return {"tier": "L" if ok else "none", "landlock_abi": abi, "arch": platform.machine(), "kernel": platform.release(), "enabled": _enabled(),
            "seccomp": "absent" if SECCOMP_INSTALL is None else "installed", "seccomp_rev": FILTER_REV, "seccomp_program": FILTER_PROGRAM,
            "reason": None if ok else ("not x86_64 Linux" if not arch_ok() else "Landlock ABI %d < 4" % abi), "executables": executables()}


def executables():
    """How each BSH_EXECUTABLES name resolves on THIS host: {name: {real, nlink, refused}} (refused = the typed reason or None). Host
    facts only (paths under the fixed search dirs), for the tier record and the CI log."""
    out = {}
    for name in sorted({n for v in pol.BSH_EXECUTABLES.values() for n in v}):
        first = next((os.path.join(d, name) for d in SEARCH_DIRS if os.path.lexists(os.path.join(d, name))), None)
        real = os.path.realpath(first) if first else None
        try:
            resolve_exe(name)
            why = None
        except Refused as e:
            why = e.reason
        try:
            nl = os.stat(real).st_nlink if real else None
        except OSError:
            nl = None
        out[name] = {"real": real, "nlink": nl, "refused": why}
    return out


def _result(**kw):
    r = {"enabled": _enabled(), "status": "refused", "reason": None, "exit_code": None, "signal": None, "stdout": "", "stderr": "",
         "truncated": {"stdout": False, "stderr": False}, "bytes": {"stdout": 0, "stderr": 0}, "killed_by_limit": False, "killed_by_policy": False,
         "orphans_killed": 0,
         "duration_s": None, "argv": None, "env": None, "grants": None, "backend": None, "scratch": None, "rule": None, "fingerprint": None}
    r.update(kw)
    return r


def _within(p, root):
    return p == root or p.startswith(root.rstrip("/") + "/")


# ------------------------------------------------------------------ public entry: refused until S2b
def run(request):
    """The runner's only public entry. S2a: refuses EVERY call (`enabled: false`) until S2b installs the seccomp filter."""
    if not _enabled():
        return _result(reason="disabled")
    return _run(request)


# ------------------------------------------------------------------ executable: fixed dirs, pinned, opened checked
def pin_exe(path):
    """-> {path (realpath), sha256, dev, ino} of a trusted executable: regular, executable, owned by TRUSTED_EXE_OWNERS, not writable by
    group/other, in a directory with the same properties. Else Refused("exe_untrusted")."""
    real = os.path.realpath(path)
    try:
        st, dst = os.stat(real), os.stat(os.path.dirname(real))
    except OSError:
        raise Refused("exe_untrusted") from None
    for s in (st, dst):
        if s.st_uid not in TRUSTED_EXE_OWNERS or s.st_mode & 0o022:
            raise Refused("exe_untrusted")
    if not (stat.S_ISREG(st.st_mode) and st.st_mode & 0o111):
        raise Refused("exe_untrusted")
    h = hashlib.sha256()
    try:
        fd = pol._walk_open(real, os.O_RDONLY)
    except OSError:
        raise Refused("exe_untrusted") from None
    try:
        if (os.fstat(fd).st_dev, os.fstat(fd).st_ino) != (st.st_dev, st.st_ino):
            raise Refused("exe_changed")
        for chunk in iter(lambda: os.read(fd, 1 << 20), b""):
            h.update(chunk)
    finally:
        os.close(fd)
    return {"path": real, "sha256": h.hexdigest(), "dev": st.st_dev, "ino": st.st_ino}


def resolve_exe(name):
    """argv[0] (a rule name of BSH_EXECUTABLES) through SEARCH_DIRS, never PATH: the first existing entry; its realpath basename must be
    `name` (a symlink to another program is refused). -> pinned target."""
    names = {n for v in pol.BSH_EXECUTABLES.values() for n in v}
    if not (isinstance(name, str) and _EXE_NAME.match(name) and name in names):
        raise Refused("exe_not_allowed")
    for d in SEARCH_DIRS:
        cand = os.path.join(d, name)
        if os.path.lexists(cand):
            if os.path.basename(os.path.realpath(cand)) != name:
                raise Refused("exe_untrusted")
            return pin_exe(cand)
    raise Refused("exe_missing")


def open_exe(target):
    """open_checked(target): the fd of the inode that was pinned (dev/ino/sha256 re-checked; a swapped path is refused)."""
    try:
        return pol.open_checked(target, os.O_RDONLY)
    except (pol.TargetChanged, OSError):
        raise Refused("exe_changed") from None


# ------------------------------------------------------------------ environment, grants, repository
def fixed_env(scratch, git):
    """The complete child environment (nothing inherited): FIXED_ENV + HOME/TMPDIR inside the private scratch (+ GIT_ENV for git)."""
    e = dict(FIXED_ENV, HOME=os.path.join(scratch, "home"), TMPDIR=os.path.join(scratch, "tmp"))
    if git:
        e.update(GIT_ENV)
    return e


def profile_grants(profile, worktree, gitdirs):
    """Design 5.4a grant set -> [(path, access)]: toolchain read+exec, /dev/null, and the worktree (+ resolved gitdir/commondir read)."""
    if profile not in PROFILES:
        raise Refused("bad_profile")
    out = {}
    for p in TOOLCHAIN:
        if os.path.exists(p):
            out[p] = RX_DIR if os.path.isdir(p) else READ_FILE
    out["/dev/null"] = DEV_NULL
    out[worktree] = R_DIR if profile == "read_only" else W_TREE
    for g in gitdirs:
        out[g] = out.get(g, 0) | R_DIR
    return list(out.items())


def grant_refusal(grants, protected, inside_ok=False):
    """-> "grant_contains_protected_root" when a grant equals or contains a protected root (or, unless inside_ok, lies inside one)."""
    for p, _ in grants:
        for r in protected:
            if _within(r, p) or (not inside_ok and _within(p, r)):
                return "grant_contains_protected_root"
    return None


def repo_for(cwd, workdir):
    """The repository that governs `cwd` (git discovery: the first `.git` walking up) -> {top, gitdir, commondir} as realpaths. The top
    must be inside the workdir; a `.git` FILE must point either inside the workdir or to a linked-worktree dir whose `gitdir` back-pointer
    names this `.git` (by realpath) and whose `commondir` is read from it. Else Refused (no_repository, repo_outside_workdir,
    repo_mismatch, repo_unreadable)."""
    d = cwd
    while not os.path.lexists(os.path.join(d, ".git")):
        if os.path.dirname(d) == d:                     # AUT-78: the dirname fixed point ("/" or "//")
            raise Refused("no_repository")
        d = os.path.dirname(d)
    top, dot = d, os.path.join(d, ".git")
    if not _within(top, workdir):
        raise Refused("repo_outside_workdir")
    try:
        if os.path.isdir(dot):
            gd = os.path.realpath(dot)
            if not _within(gd, workdir):
                raise Refused("repo_mismatch")
        else:
            gd = os.path.realpath(os.path.join(top, gitdir.read_pointer(dot)))
        cf = os.path.join(gd, "commondir")
        if os.path.lexists(cf):
            common = os.path.realpath(os.path.join(gd, gitdir.read_pointer(cf, "")))
            back = gitdir.read_pointer(os.path.join(gd, "gitdir"), "")
            if os.path.realpath(back) != os.path.realpath(dot):
                raise Refused("repo_mismatch")
        else:
            common = gd
            if not _within(gd, workdir):
                raise Refused("repo_mismatch")
    except gitdir.GitdirError:
        raise Refused("repo_unreadable") from None
    if not (os.path.isdir(gd) and os.path.isdir(common)):
        raise Refused("repo_unreadable")
    return {"top": top, "gitdir": gd, "commondir": common}


def git_config_refusal(info):
    """-> a reason when the repository config is not inside the closed-world allowlist GIT_LOCAL_KEYS, else None."""
    for g in dict.fromkeys((info["gitdir"], info["commondir"])):
        if os.path.lexists(os.path.join(g, "config.worktree")):
            return "git_config_worktree"
    cfg = os.path.join(info["commondir"], "config")
    if not os.path.lexists(cfg):
        return None
    try:
        entries = gitdir.parse_config(gitdir._read_small(cfg, gitdir.MAX_CONFIG_BYTES))
    except gitdir.GitdirError:
        return "git_config_unreadable"
    for section, sub, key, _value in entries:
        if section in ("include", "includeif"):
            return "git_config_include"
        allowed = GIT_LOCAL_KEYS.get((section, None if sub is None else "*"))
        if not allowed or key not in allowed:
            name = "%s.%s" % (section, key)
            return "git_config_key:" + (name if _KEY_SHOWN.match(name) else "unlisted")    # names from an agent-writable file: shown only when plain
    return None


# ------------------------------------------------------------------ runner state: per-uid dir, per-worktree lock, scratch
def _state_dir():
    """<tmp>/kit-bsh-<euid>: a directory owned by this uid, mode 0700, not a symlink (else Refused("state_dir_unsafe"))."""
    d = os.path.join(tempfile.gettempdir(), "kit-bsh-%d" % os.geteuid())
    try:
        os.mkdir(d, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise Refused("state_dir_unsafe")
    return d


@contextmanager
def worktree_lock(worktree, timeout_s=None):
    """Exclusive flock per worktree realpath (lock file in the runner state dir, never in the worktree). Refused("lock_timeout")."""
    timeout_s = LIMITS["lock_timeout_s"] if timeout_s is None else timeout_s
    locks = os.path.join(_state_dir(), "locks")
    try:
        os.mkdir(locks, 0o700)
    except FileExistsError:
        pass
    p = os.path.join(locks, hashlib.sha256(worktree.encode("utf-8", "surrogateescape")).hexdigest() + ".lock")
    fd = os.open(p, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)      # flock only; never written
    try:
        end = time.monotonic() + timeout_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise Refused("lock_timeout") from None
                time.sleep(0.01)
        yield
    finally:
        os.close(fd)


def _uid_tasks():
    """Tasks (threads) of this uid: RLIMIT_NPROC counts them all, so the child's limit is this number + headroom (coarse, per uid).
    Reads only directory metadata under /proc (owner, task list), never a process's memory or environment."""
    me, n = os.geteuid(), 0
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                if os.stat("/proc/" + name).st_uid == me:
                    n += len(os.listdir("/proc/%s/task" % name))
            except OSError:
                pass
    return n


# ------------------------------------------------------------------ the call: pre-exec re-run, then execute
def _run(req):
    """Unguarded runner (tests and, from S2b on, run()). -> result dict; never raises."""
    try:
        return _run_checked(req)
    except Refused as e:
        return _result(reason=e.reason)
    except Exception:  # noqa: BLE001 - fail closed on any internal error
        return _result(reason="runner_error")


def _run_checked(req):
    if not isinstance(req, dict) or not isinstance(req.get("call"), dict):
        raise Refused("bad_request")
    reg = req.get("registry") or pol.load_registry()
    call, ctx, grants, dec = req["call"], req.get("ctx"), req.get("grants"), req.get("decision")
    if reg["aliases"].get(call.get("tool"), call.get("tool")) != "bounded_shell":
        raise Refused("not_bounded_shell")
    args = call.get("args") if isinstance(call.get("args"), dict) else {}
    if args.get("profile") == "build_test":
        raise Refused("confinement_insufficient")                 # S2a: always (tier L on a shared host is not enough, design 5.0)
    if args.get("profile") not in PROFILES:
        raise Refused("bad_profile")
    if not arch_ok():
        raise Refused("arch_unsupported")
    abi = landlock_abi()
    if abi < 4:
        raise Refused("confinement_unavailable")
    if not (isinstance(dec, dict) and dec.get("outcome") == "allow" and dec.get("reason_code") == "within_policy"
            and isinstance(dec.get("fingerprint"), str)):
        raise Refused("gate_not_allow")
    if not (isinstance(grants, (list, tuple, set, frozenset)) and isinstance(ctx, dict) and isinstance(ctx.get("workdir"), str)):
        raise Refused("bad_request")
    workdir = os.path.realpath(ctx["workdir"])
    lim = _limits(req.get("limits"))
    lock = worktree_lock(workdir, req.get("lock_timeout_s", lim["lock_timeout_s"])) if args["profile"] == "write_worktree" else _nolock()
    with lock:
        return _precheck_and_execute(call, args, reg, ctx, grants, dec, workdir, abi, req.get("limits"))


@contextmanager
def _nolock():
    yield


def _precheck_and_execute(call, args, reg, ctx, grants, dec, workdir, abi, limits):
    redo = gate.decide(call, frozenset(grants), reg, {}, ctx)       # the SAME gate, run by the runner (design 3.2)
    if redo.get("fingerprint") is not None and redo["fingerprint"] != dec["fingerprint"]:
        raise Refused("fingerprint_mismatch")
    if (redo.get("outcome"), redo.get("reason_code")) != ("allow", "within_policy"):
        if reg["confinement"]["protected_capability"] in (redo.get("capabilities") or ()):
            raise Refused("permission_edit")
        code = redo.get("reason_code")
        raise Refused("precheck:" + (code if code in codes.OUTCOME_OF else "unknown"))      # a closed set of gate codes, never free text
    cwd = os.path.realpath(os.path.join(workdir, args.get("cwd", ".")))
    if not _within(cwd, workdir):
        raise Refused("cwd_outside_workdir")
    argv = list(args["argv"])
    if argv[0] not in pol.BSH_EXECUTABLES[args["profile"]]:
        raise Refused("exe_not_allowed")
    target = resolve_exe(argv[0])
    git, gitdirs = argv[0] == "git", []
    if git:
        info = repo_for(cwd, workdir)
        why = git_config_refusal(info)
        if why:
            raise Refused(why)
        gitdirs = list(dict.fromkeys((info["gitdir"], info["commondir"])))
        argv = ["git"] + list(GIT_PREFIX) + ["--git-dir=" + info["gitdir"], "--work-tree=" + info["top"]] + argv[1:]
    state = _state_dir()
    scratch = tempfile.mkdtemp(prefix="run-", dir=state)
    try:
        for sub in ("home", "tmp"):
            os.mkdir(os.path.join(scratch, sub), 0o700)
        mode_before = stat.S_IMODE(os.lstat(scratch).st_mode)
        if mode_before != 0o700:
            raise Refused("scratch_not_private")
        gr = profile_grants(args["profile"], workdir, gitdirs)
        own = [(p, a) for p, a in gr if p == workdir or p in gitdirs]
        why = (grant_refusal(own, [scratch, state]) or grant_refusal(own, [pwd.getpwuid(os.geteuid()).pw_dir, pol.KIT_ROOT], inside_ok=True)
               or grant_refusal(gr, [scratch, state]))
        if why:
            raise Refused(why)
        env = fixed_env(scratch, git)
        try:
            cfd = pol._walk_open(cwd, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            raise Refused("cwd_changed") from None
        try:
            efd = open_exe(target)
            try:
                if os.fstat(efd).st_nlink == 1:
                    mode, res = "fexecve", execute(efd, argv, env, cfd, gr, limits)
                else:                                                   # a hard-linked multi-call binary (D2)
                    dfd = pol._walk_open(os.path.dirname(target["path"]), os.O_PATH | os.O_DIRECTORY)
                    try:
                        mode, res = "execveat_name", execute(dfd, argv, env, cfd, gr, limits, exe_name=os.path.basename(target["path"]),
                                                             exe_ident=(target["dev"], target["ino"]))
                    finally:
                        os.close(dfd)
            finally:
                os.close(efd)
        finally:
            os.close(cfd)
        st = os.lstat(scratch)
        res.update(argv=argv, env=env, grants=[[p, a] for p, a in gr], rule=((redo.get("action") or {}).get("bsh") or {}).get("rule"), fingerprint=redo["fingerprint"],
                   backend={"tier": "L", "landlock_abi": abi, "filter_rev": FILTER_REV if SECCOMP_INSTALL is not None else None,
                            "filter_program": FILTER_PROGRAM if SECCOMP_INSTALL is not None else None, "exe": target, "exec_mode": mode},
                   scratch={"root": scratch, "mode_before": mode_before, "mode_after": stat.S_IMODE(st.st_mode), "owned": st.st_uid == os.geteuid()})
        return res
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# ------------------------------------------------------------------ execute: supervisor (subreaper) + confined child
def execute(exe_fd, argv, env, cwd_fd, grants, limits=None, exe_name=None, exe_ident=None):
    """Run the open executable `exe_fd` (fexecve) with exactly `argv` and `env`, cwd = `cwd_fd`, confined by Landlock `grants`
    [(path, access)], rlimits (hard = soft), no_new_privs, no capabilities, only fds 0/1/2, under a subreaper supervisor with a wall
    clock and capped, redacted output. With `exe_name`, `exe_fd` is the checked DIRECTORY fd of a hard-linked multi-call binary: the
    child re-checks that `exe_name` in it is still (dev, ino) == `exe_ident` (no symlink) and runs it with execveat(fd, exe_name,
    AT_SYMLINK_NOFOLLOW), so the binary sees its own name (fexecve would show it /dev/fd/N). -> result dict (status "ran", or
    "refused" when the child could not be confined/started)."""
    try:
        lim = _limits(limits)
    except Refused as e:
        return _result(reason=e.reason)
    if not arch_ok():
        return _result(reason="arch_unsupported")
    abi = landlock_abi()
    if abi < 4:
        return _result(reason="confinement_unavailable")
    nproc = _uid_tasks() + lim["nproc_headroom"]
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:                                                   # ---- supervisor
        code = 0
        try:
            os.close(rfd)
            data = json.dumps(_supervise(exe_fd, argv, env, cwd_fd, grants, lim, abi, nproc, exe_name, exe_ident)).encode()
        except BaseException as e:  # noqa: BLE001
            data, code = json.dumps({"status": "refused", "reason": "supervisor_error", "stage": type(e).__name__}).encode(), 1
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(wfd, view):]
        finally:
            os._exit(code)
    os.close(wfd)
    chunks, end = [], time.monotonic() + lim["wall_s"] + lim["grace_s"] + 20.0
    try:
        while True:
            left = end - time.monotonic()
            if left <= 0:
                os.kill(pid, signal.SIGKILL)                       # our own supervisor, never another pid
                break
            r, _, _ = select.select([rfd], [], [], min(left, 1.0))
            if r:
                b = os.read(rfd, 1 << 16)
                if not b:
                    break
                chunks.append(b)
    finally:
        os.close(rfd)
        os.waitpid(pid, 0)
    try:
        raw = json.loads(b"".join(chunks).decode())
    except ValueError:
        return _result(reason="supervisor_error")
    if raw.get("status") != "ran":
        return _result(reason=raw.get("reason") or "spawn_failed", stage=raw.get("stage"))
    out = _result(status="ran", exit_code=raw["exit_code"], signal=raw["signal"], killed_by_limit=raw["killed_by_limit"],
                  killed_by_policy=raw["signal"] == signal.SIGSYS,
                  orphans_killed=raw["orphans_killed"], duration_s=raw["duration_s"], bytes=raw["bytes"])
    for s in ("stdout", "stderr"):
        out[s], out["truncated"][s] = _stream(base64.b64decode(raw["raw"][s]), raw["bytes"][s], lim)
    return out


def _limits(extra):
    """LIMITS updated by `extra` (a dict with known keys only): integers for sizes/counts/CPU, finite positive numbers for seconds; else
    Refused("bad_limits"). Values are used as given, never parsed from text."""
    lim = dict(LIMITS)
    if extra is not None:
        if not isinstance(extra, dict) or set(extra) - set(LIMITS):
            raise Refused("bad_limits")
        lim.update(extra)
    for k in _LIMIT_INT:
        if not (type(lim[k]) is int and lim[k] >= 0):
            raise Refused("bad_limits")
    for k in _LIMIT_NUM:
        if not (type(lim[k]) in (int, float) and math.isfinite(lim[k]) and lim[k] > 0):
            raise Refused("bad_limits")
    return lim


def _stream(raw, total, lim):
    """Decode, REDACT the whole captured text, THEN cap at out_bytes (characters). When the capture itself was cut at raw_bytes, the last
    8 KiB of the redacted capture are dropped too: a secret split by that cut cannot surface as a value-bearing prefix."""
    red = safety.redact_text(raw.decode("utf-8", "replace"))
    keep = len(red) if total <= len(raw) else max(0, len(red) - 8192)
    cap = lim["out_bytes"]
    return red[:min(cap, keep)], (total > len(raw)) or len(red) > cap   # trunc-ok: already redacted


def _children():
    kids = set()
    for tid in os.listdir("/proc/self/task"):
        try:
            with open("/proc/self/task/%s/children" % tid) as f:
                kids |= {int(x) for x in f.read().split()}
        except OSError:
            pass
    return kids


def _kill_tree(child):
    """Subreaper cleanup: SIGKILL every child of this process (each is unreaped, so its pid cannot have been reused) and reap, until none
    is left. Orphans reparented here are among them. -> the set of killed pids other than `child`."""
    killed = set()
    for _ in range(2000):
        kids = _children()
        for k in kids:
            if k != child:
                killed.add(k)
            try:
                os.kill(k, signal.SIGKILL)
            except ProcessLookupError:
                pass
        while True:
            try:
                p, _st = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return killed
            if p == 0:
                break
        time.sleep(0.002)
    return killed


def _killpg(pg, sig):
    try:
        os.killpg(pg, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _supervise(exe_fd, argv, env, cwd_fd, grants, lim, abi, nproc, exe_name=None, exe_ident=None):
    if _libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        return {"status": "refused", "reason": "confinement_failed", "stage": "subreaper"}
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    ep_r, ep_w = os.pipe()
    t0 = time.monotonic()
    child = os.fork()
    if child == 0:
        _child(exe_fd, argv, env, cwd_fd, grants, lim, abi, nproc, out_w, err_w, ep_w, exe_name, exe_ident)      # never returns
    for fd in (out_w, err_w, ep_w):
        os.close(fd)
    bufs = {out_r: bytearray(), err_r: bytearray(), ep_r: bytearray()}
    total = {out_r: 0, err_r: 0, ep_r: 0}
    live, raw_cap = {out_r, err_r, ep_r}, lim["raw_bytes"]
    deadline, term_at, killed, status = t0 + lim["wall_s"], None, False, None

    def pump(timeout):
        r, _, _ = select.select(sorted(live), [], [], timeout) if live else ([], [], time.sleep(timeout))
        for fd in r:
            b = os.read(fd, 1 << 16)
            if not b:
                live.discard(fd)
                continue
            total[fd] += len(b)
            room = raw_cap - len(bufs[fd])
            if room > 0:
                bufs[fd] += b[:room]                                # trunc-ok: raw capture; redacted then capped in _stream
    while status is None:
        status = os.waitid(os.P_PID, child, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if status is not None:
            break
        now = time.monotonic()
        if term_at is None and now >= deadline:
            killed, term_at = True, now
            _killpg(child, signal.SIGTERM)
        elif term_at is not None and now >= term_at + lim["grace_s"]:
            _killpg(child, signal.SIGKILL)
        pump(0.02)
    _killpg(child, signal.SIGKILL)               # the unreaped child pins its process group id: nothing else can own it
    orphans = _kill_tree(child)                  # every remaining descendant (reparented to this subreaper), then reap
    end = time.monotonic() + 2.0
    while live and time.monotonic() < end:
        pump(0.05)
    for fd in bufs:
        os.close(fd)
    if bufs[ep_r]:
        stage = bytes(bufs[ep_r]).decode("ascii", "replace").split(":")[0]
        reason = ("confinement_failed" if stage in _SETUP_CONFINE else "exe_changed" if stage == "exe_changed"
                  else "exec_failed" if stage == "exec" else "spawn_failed")
        return {"status": "refused", "reason": reason, "stage": stage}
    sig = status.si_status if status.si_code in (os.CLD_KILLED, os.CLD_DUMPED) else None
    return {"status": "ran", "exit_code": status.si_status if status.si_code == os.CLD_EXITED else None, "signal": sig,
            "killed_by_limit": killed or sig in (signal.SIGXCPU, signal.SIGXFSZ), "orphans_killed": len(orphans),
            "duration_s": round(time.monotonic() - t0, 3),
            "bytes": {"stdout": total[out_r], "stderr": total[err_r]},
            "raw": {"stdout": base64.b64encode(bytes(bufs[out_r])).decode(), "stderr": base64.b64encode(bytes(bufs[err_r])).decode()}}


def _sys(name, *args):
    r = _libc.syscall(ctypes.c_long(_SYS[name]), *args)
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


def _landlock(grants, abi):
    """Build the ruleset (every FS right of the ABI + TCP bind/connect handled), add the grants, set no_new_privs, restrict self."""
    rs = ruleset_attr(abi)
    handled = rs["handled_access_fs"]
    attr = (ctypes.c_uint64 * 2)(handled, rs["handled_access_net"])
    stage = "landlock_open"
    fds = []
    try:
        for p, _a in grants:
            fds.append(os.open(p, os.O_PATH | os.O_CLOEXEC))
        stage = "landlock_ruleset"
        rfd = _sys("landlock_create_ruleset", ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint32(0))
        try:
            stage = "landlock_rule"
            for (p, a), fd in zip(grants, fds):
                acc = a & handled
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    acc &= FILE_RIGHTS
                pb = _PathBeneath(acc, fd)
                _sys("landlock_add_rule", ctypes.c_int(rfd), ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH), ctypes.byref(pb), ctypes.c_uint32(0))
            stage = "nnp"
            if _libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                raise OSError(ctypes.get_errno(), "no_new_privs")
            stage = "landlock_restrict"
            _sys("landlock_restrict_self", ctypes.c_int(rfd), ctypes.c_uint32(0))
        finally:
            os.close(rfd)
    except OSError as e:
        raise _Stage(stage, e.errno or 0) from None
    finally:
        for fd in fds:
            os.close(fd)


class _Stage(Exception):
    def __init__(self, stage, err=0):
        super().__init__(stage)
        self.stage, self.err = stage, err


def _drop_caps():
    if _libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 and ctypes.get_errno() != errno.EINVAL:
        raise _Stage("caps", ctypes.get_errno())
    hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)                      # _LINUX_CAPABILITY_VERSION_3, this process
    data = (ctypes.c_uint32 * 6)()                                  # effective/permitted/inheritable = 0 (both words)
    if _libc.syscall(ctypes.c_long(_SYS["capset"]), hdr, data) != 0:
        raise _Stage("caps", ctypes.get_errno())


def _rlimits(lim, nproc):
    for res, v in ((resource.RLIMIT_CPU, lim["cpu_s"]), (resource.RLIMIT_AS, lim["as_bytes"]), (resource.RLIMIT_FSIZE, lim["fsize_bytes"]),
                   (resource.RLIMIT_NOFILE, lim["nofile"]), (resource.RLIMIT_NPROC, nproc), (resource.RLIMIT_CORE, 0)):
        _s, h = resource.getrlimit(res)
        v = v if h == resource.RLIM_INFINITY else min(v, h)
        resource.setrlimit(res, (v, v))                             # hard = soft: the child cannot raise it (T60)


def _execveat(dfd, name, argv, env):
    """execveat(dfd, name, argv, env, AT_SYMLINK_NOFOLLOW) through ctypes (Python has no binding). Returns only on failure."""
    def arr(items):
        a = (ctypes.c_char_p * (len(items) + 1))()
        for i, x in enumerate(items):
            a[i] = os.fsencode(x)
        return a
    av, ev = arr(argv), arr(["%s=%s" % kv for kv in env.items()])
    _sys("execveat", ctypes.c_int(dfd), ctypes.c_char_p(os.fsencode(name)), av, ev, ctypes.c_int(AT_SYMLINK_NOFOLLOW))


def _child(exe_fd, argv, env, cwd_fd, grants, lim, abi, nproc, out_w, err_w, ep_w, exe_name=None, exe_ident=None):
    """In the forked child. Never returns: fexecve or _exit(127) after writing `<stage>:<errno>` to the error pipe (fd 4)."""
    stage, epipe = "setsid", ep_w
    try:
        os.setsid()
        for s in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGXCPU):
            signal.signal(s, signal.SIG_DFL)
        stage = "chdir"
        os.fchdir(cwd_fd)
        stage = "fds"
        null = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
        hi_exe = fcntl.fcntl(exe_fd, fcntl.F_DUPFD_CLOEXEC, 100)
        hi_ep = fcntl.fcntl(ep_w, fcntl.F_DUPFD_CLOEXEC, 100)
        os.dup2(null, 0)
        os.dup2(out_w, 1)
        os.dup2(err_w, 2)
        os.dup2(hi_exe, 3, inheritable=False)
        os.dup2(hi_ep, 4, inheritable=False)
        epipe = 4
        try:
            _sys("close_range", ctypes.c_uint(5), ctypes.c_uint(0xFFFFFFFF), ctypes.c_uint(0))   # only 0/1/2 (+3, 4: close-on-exec)
        except OSError:
            os.closerange(5, resource.getrlimit(resource.RLIMIT_NOFILE)[0])
        _landlock(grants, abi)
        stage = "caps"
        _drop_caps()
        stage = "rlimit"
        _rlimits(lim, nproc)
        stage = "seccomp"
        if SECCOMP_INSTALL is not None:          # ---- S2b HOOK POINT: the 5.5 filter is installed here (after Landlock, before exec)
            SECCOMP_INSTALL()
        if exe_name is not None:                 # multi-call binary: the checked dir fd at 3, the pinned inode re-checked by name
            stage = "exe_changed"
            st = os.stat(exe_name, dir_fd=3, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != tuple(exe_ident):
                raise _Stage("exe_changed")
            stage = "exec"
            _execveat(3, exe_name, argv, env)
        stage = "exec"
        os.execve(3, argv, env)                  # fexecve of the pinned, checked fd
    except _Stage as e:
        msg = "%s:%d" % (e.stage, e.err)
    except BaseException as e:  # noqa: BLE001
        msg = "%s:%d" % (stage, getattr(e, "errno", 0) or 0)
    try:
        os.write(epipe, msg.encode("ascii"))
    finally:
        os._exit(127)
