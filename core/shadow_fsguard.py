"""AUT-77: the shadow replay's content guard (docs/autonomy/SHADOW-MEASURE.md 6.6 "Content guard").

While the replay decides a recorded call, production code (`autonomy_gate`, `autonomy_policy`, `gitdir`, the decision log, the evidence
store and the rest of `core.*`) sees a filesystem holding ONLY what the replay may read; every other path looks absent, whatever its form
(absolute, `~`, `..`, attached option value, symlink, cd prefix, any tool). The allowlist is enumerated (fail closed):

- RW: the replay's temp root (throwaway logs, anchors, evidence stores), except the empty root `fs` under it;
- READ: the system/global git config files git would read (`gitdir.scope_files`, a documented host input), the exec profiles' executables
  in the FIXED search dirs (and their realpaths), the kit's `schemas/` and `core/data/`;
- TRAVERSE: every parent directory of those: stat and an O_DIRECTORY open are real, a listing is empty, a file open is refused.

One rule: a path is made absolute and normalised LEXICALLY (`..` applied to the text, a leading `//` collapsed), classified, and then
either handed to the real call in that normalised form (so the kernel never walks a component the transcript named outside the list) or
answered "absent" (ENOENT / False / an empty listing). `realpath` resolves only the longest allowed prefix for real and appends the rest
as text. Two layers, active only inside `Guard.phase()`:
1. a stand-in for `os` and the builtin `open` in every loaded `core.*` module except the replay's reader (`shadow_replay`, which opens
   only the transcripts it was given) and this module; an `os` / `os.path` attribute off the fixed lists raises AttributeError and is
   counted in `unknown` (a new production call site fails the tests instead of slipping through);
2. a process audit hook (installed once, a no-op outside a phase) that refuses any open, listing, mutation, chdir or exec event outside
   the allowlist, so a read site that bypasses the stand-in (io.open, pathlib, a module bound at import time, a lazy import) parks that
   call `gate_error` and is counted in `blocked` instead of reading.
The autonomy core is not changed and has no switch: the replay installs this for one replay and always restores it, as
`shadow_replay._skip_deployment_check` and `_no_durability` already do."""
import builtins
import contextlib
import errno
import grp  # noqa: F401 - imported lazily by production (see the note above the refused events); loaded here, not inside a phase
import os
import posixpath
import pwd  # noqa: F401
import sys

from core import gitdir
from core import secrets  # noqa: F401

RW, READ, TRAVERSE = "rw", "read", "traverse"
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
READ_PREFIXES = (os.path.join(KIT, "schemas"), os.path.join(KIT, "core", "data"))
# os attributes passed through unchanged: operations on descriptors the guarded open already checked, identity, constants
OS_PASS = frozenset(("fstat", "read", "pread", "write", "fsync", "ftruncate", "fdopen", "getcwd", "geteuid", "getuid", "getgid",
                     "getegid", "getgrouplist", "environ", "devnull", "sep", "strerror", "fspath", "fsencode", "fsdecode"))
# the real calls behind the guarded names (looked up when called): metadata, one-path writes, two-path writes
_META = {"stat": lambda: os.stat, "lstat": lambda: os.lstat, "access": lambda: os.access, "listxattr": lambda: os.listxattr,
         "readlink": lambda: os.readlink}
_WRITE1 = {"makedirs": lambda: os.makedirs, "mkdir": lambda: os.mkdir, "chmod": lambda: os.chmod, "unlink": lambda: os.unlink,
           "remove": lambda: os.remove, "rmdir": lambda: os.rmdir}
_WRITE2 = {"rename": lambda: os.rename, "replace": lambda: os.replace, "link": lambda: os.link}
PATH_PURE = frozenset(("abspath", "basename", "dirname", "isabs", "join", "normpath", "relpath", "split", "splitext", "commonpath",
                       "sep"))
_PATH_META = {"exists": os.path.exists, "lexists": os.path.lexists, "isdir": os.path.isdir, "isfile": os.path.isfile,
              "islink": os.path.islink}
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
# audit events that mutate paths: event -> (number of path arguments, indexes of their dir_fd arguments)
_MUTATE = {"os.mkdir": (1, (2,)), "os.chmod": (1, (2,)), "os.remove": (1, (1,)), "os.rmdir": (1, (1,)), "os.truncate": (1, ()),
           "os.utime": (1, (3,)), "os.chown": (1, (3,)), "os.chflags": (1, ()), "os.setxattr": (1, ()), "os.removexattr": (1, ()),
           "os.mkfifo": (1, (2,)), "os.mknod": (1, (3,)), "os.rename": (2, (2, 3)), "os.link": (2, (2, 3))}
_REFUSE = ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty", "os.startfile",
           "os.chdir", "os.fchdir", "os.symlink")
# Lazy imports: modules production imports inside a function (safety.redact_text -> core.secrets; autonomy_policy.host_gids -> pwd, grp),
# imported at the top of this module. An import inside a phase opens files and is blocked: a NEW lazy import fails
# tests/test_shadow_fsguard.py (blocked must stay 0); add it to the imports above after review
_ACTIVE = []            # the installed Guard (at most one), read by the audit hook
_HOOKED = []


def _absent():
    return FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT))


def _refused():
    return PermissionError(errno.EACCES, "shadow replay: path outside the replay's allowlist")


def norm(p):
    """-> absolute, lexically normalised str (single leading slash), or None for anything that is not a usable path."""
    if isinstance(p, os.PathLike):
        p = os.fspath(p)
    if isinstance(p, bytes):
        p = os.fsdecode(p)
    if not isinstance(p, str) or not p or "\0" in p:
        return None
    os.fsencode(p)                    # a path the real call cannot encode raises here as it would there (UnicodeEncodeError)
    p = posixpath.normpath(p if p.startswith("/") else posixpath.join(os.getcwd(), p))
    return "/" + p.lstrip("/")


class Guard:
    def __init__(self, tmp, fs, reg, environ=None):
        env = os.environ if environ is None else environ
        both = lambda p: (norm(p), norm(os.path.realpath(p)))          # noqa: E731
        self.fs = frozenset(both(fs)) | {norm(os.path.join(os.path.realpath(tmp), os.path.basename(fs)))}
        self.rw = frozenset(both(tmp))
        exact = [x for _s, p in gitdir.scope_files(env) if norm(p) for x in both(p)]
        ep = reg.get("exec_profiles") or {}
        exact += [x for name in sorted(ep.get("profiles") or {}) for d in ep.get("search_dirs") or () for x in both(os.path.join(d, name))]
        self.read_exact = frozenset(exact)
        self.read_prefix = frozenset(x for p in READ_PREFIXES for x in both(p))
        anc = set()
        for p in self.read_exact | self.read_prefix | self.rw:
            while posixpath.dirname(p) != p:              # stops at the dirname fixed point, whatever the prefix
                p = posixpath.dirname(p)
                anc.add(p)
        self.ancestors = frozenset(anc)
        # components of the deepest allowlist entry: below it only a subtree (RW, READ prefix) allows, and that test covers the whole path
        self.depth = max(p.count("/") for p in self.fs | self.rw | self.read_exact | self.read_prefix | self.ancestors)
        self.active = False
        self.refused = self.blocked = self.unknown = 0     # answered "absent" / refused by the hook / attribute off the lists
        self._fds = {}                                    # fd opened by the stand-in -> its normalised path (for dir_fd)
        self._saved = []
        self.pathview = _PathView(self)

    # ---------------------------------------------------------------- classification
    def kind(self, n):
        """Normalised absolute path -> RW / READ / TRAVERSE / None (absent)."""
        def under(areas):
            return any(n == a or n.startswith(a + "/") for a in areas)
        if under(self.fs):
            return None
        if under(self.rw):
            return RW
        if n in self.read_exact or under(self.read_prefix):
            return READ
        return TRAVERSE if n in self.ancestors else None

    def need(self, p, what, dir_fd=None):
        """-> the normalised path when `what` (meta / list / read / dir / write) is allowed on it, else None (counted in `refused`)."""
        if dir_fd is not None:
            base = self._fds.get(dir_fd)
            p = posixpath.join(base, os.fsdecode(p) if isinstance(p, bytes) else p) if base and isinstance(p, (str, bytes)) else None
        n = norm(p)
        k = None if n is None else self.kind(n)
        ok = k == RW or (k == READ and what != "write") or (k == TRAVERSE and what in ("meta", "list", "dir"))
        if not ok:
            self.refused += 1
            return None
        return n

    def realpath(self, p):
        """os.path.realpath where only the longest allowed prefix is resolved for real; the rest is appended as text (never looked at)."""
        n = norm(p if p != "" else ".")
        if n is None:
            raise ValueError("shadow replay: realpath of a non-path")
        if self.kind(n) is not None:
            return os.path.realpath(n)
        parts = n[1:].split("/")                                             # trunc-ok: drops the leading slash
        for k in range(min(self.depth, len(parts) - 1), -1, -1):             # a bounded number of prefixes, longest first
            head = "/" + "/".join(parts[:k])                                 # trunc-ok: a path prefix, not a shortened value
            if self.kind(head) is not None:
                break
        rest = "/".join(parts[k:])                                           # trunc-ok: the remainder of the same path
        return posixpath.join(os.path.realpath(head), rest) if rest else os.path.realpath(head)

    def p_realpath(self, p, *, strict=False):
        if strict:
            raise _refused()
        return self.realpath(p)

    # ---------------------------------------------------------------- the stand-in calls
    def _meta_fn(self, name):
        def f(p, *a, dir_fd=None, **kw):
            n = self.need(p, "meta", dir_fd)
            if n is None:
                raise _absent()
            return _META[name]()(n, *a, **kw)
        return f

    def _write_fn(self, real, npaths):
        def f(*a, **kw):
            if any(kw.pop(k, None) is not None for k in ("dir_fd", "src_dir_fd", "dst_dir_fd")):
                raise _absent()
            ns = [self.need(p, "write") for p in a[:npaths]]          # trunc-ok: the call's path arguments, not a value
            if None in ns:
                raise _absent()
            return real()(*ns, *a[npaths:], **kw)
        return f

    def os_open(self, p, flags, mode=0o777, *, dir_fd=None):
        what = "write" if flags & _WRITE_FLAGS else "dir" if flags & os.O_DIRECTORY else "read"
        n = self.need(p, what, dir_fd)
        if n is None:
            raise _absent()
        fd = os.open(n, flags, mode)
        self._fds[fd] = n
        return fd

    def os_close(self, fd):
        self._fds.pop(fd, None)
        return os.close(fd)

    def os_listdir(self, p="."):
        n = self.need(p, "list")
        if n is None:
            raise _absent()
        return os.listdir(n) if self.kind(n) != TRAVERSE else []

    def os_scandir(self, p="."):
        n = self.need(p, "list")
        if n is None:
            raise _absent()
        if self.kind(n) == TRAVERSE:
            return _Scan(None, p)
        return _Scan(os.scandir(n), p)

    def os_symlink(self, *a, **kw):
        raise _refused()

    def open(self, file, mode="r", *a, **kw):
        if isinstance(file, int):
            return builtins.open(file, mode, *a, **kw)
        n = self.need(file, "write" if any(c in mode for c in "wax+") else "read")
        if n is None:
            raise _absent()
        return builtins.open(n, mode, *a, **kw)

    def path_fn(self, name):
        if name in _PATH_META:
            real = _PATH_META[name]

            return lambda p: (lambda n: n is not None and real(n))(self.need(p, "meta"))
        if name == "getsize":
            return lambda p: self.os_fn("stat")(p).st_size
        if name == "realpath":
            return self.p_realpath
        if name in PATH_PURE:
            return getattr(posixpath, name)
        self.unknown += 1
        raise AttributeError("shadow replay: an os.path attribute that is not on the guard's list")

    def os_fn(self, name):
        if name in _META:
            return self._meta_fn(name)
        if name in _WRITE1:
            return self._write_fn(_WRITE1[name], 1)
        if name in _WRITE2:
            return self._write_fn(_WRITE2[name], 2)
        if name in ("open", "close", "listdir", "scandir", "symlink"):
            return getattr(self, "os_" + name)
        return None

    # ---------------------------------------------------------------- the audit hook (backstop)
    def event(self, name, args):
        if name == "open":
            path, mode, flags = (tuple(args) + (None, None, None))[:3]     # trunc-ok: the event's fixed argument tuple
            if isinstance(path, int):
                return                                    # an fd: opened by an open this hook already checked
            if mode is None and isinstance(path, (str, bytes)) and not os.fsdecode(path).startswith("/"):
                self._block()                             # os.open with a relative name: its dir_fd is not in the event
            write = (isinstance(mode, str) and any(c in mode for c in "wax+")) or bool((flags or 0) & _WRITE_FLAGS)
            self._allow(path, "write" if write else "dir" if (flags or 0) & os.O_DIRECTORY else "read")
        elif name in ("os.listdir", "os.scandir"):
            self._allow(args[0] if args else None, "list")
        elif name == "os.listxattr":
            if not isinstance(args[0] if args else None, int):
                self._allow(args[0] if args else None, "meta")
        elif name in _MUTATE:
            npaths, fds = _MUTATE[name]
            if any(i < len(args) and isinstance(args[i], int) and args[i] >= 0 for i in fds):
                self._block()                             # a dir_fd (the events pass -1 for none): the relative name cannot be classified
            for p in args[:npaths]:                       # trunc-ok: the event's path arguments
                if not isinstance(p, int):                # an fd (fchmod, ftruncate, ...): opened by an open this hook checked
                    self._allow(p, "write")
        elif name in _REFUSE:
            self._block()

    def _allow(self, path, what):
        try:
            n = norm(path)
        except UnicodeError:
            n = None
        k = None if n is None else self.kind(n)
        if not (k == RW or (k == READ and what != "write") or (k == TRAVERSE and what in ("meta", "dir"))):
            self._block()

    def _block(self):
        self.blocked += 1
        raise _refused()

    # ---------------------------------------------------------------- install / phase
    def install(self, modules=None, suspend=()):
        """Swap `os` and `open` in every given module (default: every loaded `core.*` module except the replay's reader and this one) and
        wrap each (module, function name) of `suspend` so the guard is off while it runs. Restored by uninstall()."""
        if _ACTIVE:
            raise RuntimeError("a shadow replay guard is already installed")
        if modules is None:
            modules = [m for n, m in sorted(sys.modules.items()) if n.startswith("core.") and m is not None
                       and n not in ("core.shadow_replay", "core.shadow_fsguard")]
        for m in modules:
            d = vars(m)
            if "os" in d:
                self._saved.append((m, "os", d["os"]))
                m.os = _OsView(self, d["os"])
            self._saved.append((m, "open", d.get("open", _MISSING)))
            m.open = self.open
        for m, fn in suspend:
            orig = getattr(m, fn)
            self._saved.append((m, fn, orig))
            setattr(m, fn, self._suspending(orig))
        _ACTIVE.append(self)
        if not _HOOKED:
            sys.addaudithook(_audit)
            _HOOKED.append(True)

    def _suspending(self, fn):
        def run(*a, **kw):
            was, self.active = self.active, False
            try:
                return fn(*a, **kw)
            finally:
                self.active = was
        return run

    def uninstall(self):
        self.active = False
        while self._saved:
            m, name, v = self._saved.pop()
            if v is _MISSING:
                vars(m).pop(name, None)
            else:
                setattr(m, name, v)
        if self in _ACTIVE:
            _ACTIVE.remove(self)

    @contextlib.contextmanager
    def phase(self):
        """Inside: production sees only the allowlist."""
        was, self.active = self.active, True
        try:
            yield self
        finally:
            self.active = was

    def stats(self):
        return {"refused": self.refused, "blocked": self.blocked, "unknown": self.unknown}


_MISSING = object()
_IN_HOOK = []


def _audit(name, args):
    if not _ACTIVE or not _ACTIVE[0].active or _IN_HOOK:
        return
    _IN_HOOK.append(True)                     # the hook's own calls (getcwd, ...) are not checked again
    try:
        _ACTIVE[0].event(name, args)
    finally:
        _IN_HOOK.pop()


class _OsView:
    """The `os` a production module sees during a replay: the module it had (the real one or the replay's no-fsync stand-in) outside a
    phase; inside, guarded path calls, the pass list and int constants only; anything else raises AttributeError."""
    def __init__(self, guard, inner):
        self._g, self._inner = guard, inner

    def __getattr__(self, name):
        g, inner = self._g, self._inner
        if not g.active:
            return getattr(inner, name)
        if name == "path":
            return g.pathview
        f = g.os_fn(name)
        if f is not None:
            return f
        if name in OS_PASS:
            return getattr(inner, name)
        v = getattr(inner, name, None)
        if name.isupper() and isinstance(v, int):           # a flag or mode constant
            return v
        g.unknown += 1
        raise AttributeError("shadow replay: an os attribute that is not on the guard's list")


class _PathView:
    def __init__(self, guard):
        self._g = guard

    def __getattr__(self, name):
        return self._g.path_fn(name)


class _Entry:
    """A DirEntry whose `path` is in the caller's spelling (the real scan ran on the normalised path)."""
    def __init__(self, e, given):
        self._e, self.name = e, e.name
        self.path = posixpath.join(os.fsdecode(given) if isinstance(given, bytes) else given, e.name)

    def __getattr__(self, name):
        return getattr(self._e, name)


class _Scan:
    """os.scandir result; empty for a TRAVERSE directory."""
    def __init__(self, it, given):
        self._it, self._given = it, given

    def __iter__(self):
        return iter(()) if self._it is None else (_Entry(e, self._given) for e in self._it)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self._it is not None:
            self._it.close()
