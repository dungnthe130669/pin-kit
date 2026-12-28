"""Git control-path resolver (docs/autonomy/GITDIR-DECISIONS.md): is an absolute path a git control path? Shared by the typed-write
gate (`autonomy_policy.confine`, op `write`) and, later, the B13 runner (S1b). It answers "a human must apply this write"
(`permission_edit`), never "allow".

Pure and read-only: it stats and reads a few small files (`.git` pointer files, `commondir`, the repository `config`, the system and
global git config files, and the program scripts a config names) and parses git config with its own parser. It runs no git, no hook, no
child process. A malformed pointer file or config, an unreadable ancestor or an exceeded size/depth budget raises GitdirError (the gate
parks). Config it does not fully understand (`include`, `includeIf`, `extensions.worktreeConfig`, a `~` hooksPath) makes every path of that
repository's worktree protected.

A path is protected when (first reason wins):
- `pointer_name`: its basename is `commondir` or `gitdir` (any case), the files that redirect git to another gitdir.
- `hook_dir_name`: a component above it is `.githooks` or `.husky` (any case), well-known hook-manager directories.
- `dotgit`: a component is `.git` (any case).
- `gitdir`: the path or one of its ancestors is a git directory by CONTENT, at any name: a `HEAD` file plus a `config` or
  `commondir` file or an `objects` or `refs` directory. The component the write would create counts (a write that completes the
  layout is protected).
- for every repository enclosing the path (an ancestor `A` holding `.git`, a directory or a `gitdir:` pointer file):
  `repo_gitdir` / `repo_commondir` (inside its resolved gitdir or common dir), `fail_closed:<what>` (config not understood, a code-bearing
  key in the repository's own config, or a system/global value that cannot be resolved: S1c2 G4), `hooks_path` (inside the effective
  hooks directory: the last `core.hooksPath` of system, global and local config, relative to the worktree top, else
  `<commondir>/hooks`), `config_program` (a program file a system/global value resolves to inside the worktree, or a script it sources).
- link targets, present or not: a symlink entry of an enclosing repository's gitdir (`repo_gitdir`), common dir, their `info` dirs
  or a nested gitdir (`worktrees/<id>`, `modules/<name>`: `repo_commondir`), of its hooks directory (`hooks_path`), and an ancestor's
  `.git` that is a symlink (`dotgit`): git reads the file through the link. For every path: a symlink entry of an absolute
  system/global hooks directory (`hooks_path`) and a symlink under an absolute system/global program directory (`config_program`).
- `config_program` also for an absolute program path of a system/global value (and the scripts it sources), in or outside a repository.
S1c3: a code-bearing config entry whose complete value EXACTLY equals an entry of the registry's `git_config_allowlist` (passed in as
`allowlist=`, see compile_allowlist) does not flag, in any scope; without `allowlist` the strict S1c2 behaviour applies.
Every comparison is made exactly AND NFKC+casefolded (a folded alias only adds protection). `dir_mutation_reason` (S1c2 G5) answers the
same question for a directory mutation (rename / mkdir operand): inside a root, equal to one, or CONTAINING one."""
import errno
import os
import re
import shlex
import stat
import unicodedata

MAX_DEPTH = 256                     # path components
PATH_LIMIT = 4096                   # bytes with the NUL (Linux PATH_MAX): a longer absolute name fails ENAMETOOLONG
NAME_LIMIT = 255                    # bytes per component (Linux NAME_MAX)
MAX_LINK_HOPS = 40                  # links followed in one resolution (Linux MAXSYMLINKS): more reads as a loop
MAX_POINTER_BYTES = 4096            # `.git` pointer file, `commondir`
MAX_CONFIG_BYTES = 1 << 20          # one config file
POINTER_NAMES = frozenset({"commondir", "gitdir"})
HOOK_DIR_NAMES = frozenset({".githooks", ".husky"})
# gitdir layout markers: name -> must be a directory
_MARKERS = {"HEAD": False, "config": False, "commondir": False, "objects": True, "refs": True}
_FOLDED_MARKERS = {unicodedata.normalize("NFKC", k).casefold(): k for k in _MARKERS}
SYSTEM_CONFIG = "/etc/gitconfig"     # git's ETC_GITCONFIG for a distribution build (prefix /usr); GIT_CONFIG_SYSTEM overrides it
MAX_SCRIPT_BYTES = 1 << 16          # one program script scanned for the scripts it sources
MAX_SCRIPTS = 32                    # scripts scanned per resolver call
SOURCE_DEPTH = 2                    # the configured program and the scripts it names are scanned; their references are protected only
DIR_WALK_MAX = 10000                # entries of a directory-mutation operand's descendant walk
# ---- S1c2 G4: code-bearing config keys (derived from git 2.43.0 documentation, NOT an audit of git's source; GITDIR-DECISIONS.md).
# kinds: "prog" (the value is a command), "fsmonitor"/"pager" (a boolean, else a command), "alias"/"bang" (code when the value starts
# with `!`), "ext" (code when the value starts with `ext::`), None (known, not code). A key of a code-bearing section that is not
# listed is "unknown" (flagged). Keys ending in command/cmd/program/hook are "prog" in every section (a catch-all).
_P = "prog"
_SENDEMAIL = dict({k: None for k in ("aliasesfile", "aliasfiletype", "annotate", "bcc", "cc", "chainreplyto", "confirm", "envelopesender",
                                     "from", "identity", "multiedit", "signedoffbycc", "signedoffcc", "smtppass", "suppresscc",
                                     "suppressfrom", "to", "smtpdomain", "smtpserverport", "smtpserveroption", "smtpuser", "thread",
                                     "transferencoding", "validate", "xmailer", "smtpencryption", "smtpsslcertpath", "smtpauth",
                                     "smtpbatchsize", "smtpRelogindelay".lower(), "forbidsendmailvariables", "composeencoding",
                                     "assume8bitencoding", "tocover", "cccover", "format", "translatealiases")},
                  smtpserver=_P, sendmailcmd=_P, tocmd=_P, cccmd=_P, headercmd=_P)
_CRED = {"helper": _P, "usehttppath": None, "username": None, "protectprotocol": None, "sanitizeprompt": None}
CODE_KEYS_SUB = {          # section WITH a subsection -> {key: kind}; None as the map: every other key of the section is not code
    "filter": {"clean": _P, "smudge": _P, "process": _P, "required": None},
    "diff": {"command": _P, "textconv": _P, "xfuncname": None, "funcname": None, "binary": None, "wordregex": None, "cachetextconv": None},
    "merge": {"driver": _P, "name": None, "recursive": None},
    "mergetool": {"cmd": _P, "path": _P, "trustexitcode": None, "hideresolved": None, "layout": None, "hasoutput": None,
                  "useautomerge": None},
    "difftool": {"cmd": _P, "path": _P, "trustexitcode": None},
    "credential": _CRED,
    "gpg": {"program": _P, "allowedsignersfile": None, "revocationfile": None, "defaultkeycommand": _P},
    "browser": {"cmd": _P, "path": _P},
    "man": {"cmd": _P, "path": _P},
    "submodule": {"update": "bang", "path": None, "url": None, "branch": None, "fetchrecursesubmodules": None, "ignore": None,
                  "active": None, "shallow": None},
    "sendemail": _SENDEMAIL,
}
CODE_KEYS = {              # section WITHOUT a subsection -> {key: kind}
    "core": {"fsmonitor": "fsmonitor", "sshcommand": _P, "askpass": _P, "editor": _P, "pager": _P, "gitproxy": _P,
             "alternaterefscommand": _P},
    "sequence": {"editor": _P},
    "diff": {"external": _P, "tool": _P, "guitool": _P},
    "merge": {"tool": _P, "guitool": _P},
    "mergetool": {"keepbackup": None, "keeptemporaries": None, "writetotemp": None, "prompt": None, "hideresolved": None,
                  "guidefault": None},
    "difftool": {"prompt": None, "trustexitcode": None, "guidefault": None},
    "credential": _CRED,
    "gpg": {"program": _P, "format": None, "mintrustlevel": None},
    "sendemail": _SENDEMAIL,
    "man": {"viewer": _P},
    "web": {"browser": _P},
    "submodule": {"recurse": None, "propagatebranches": None, "fetchjobs": None, "alternatelocation": None, "alternateerrorstrategy": None,
                  "active": None},
    "interactive": {"difffilter": _P},
    "uploadpack": {"packobjectshook": _P},
    "init": {"templatedir": _P},
    # R1 F5 (git 2.43.0 git-config(1) re-read): keys naming a program, a command or a directory of loaded code
    "imap": {"tunnel": _P},
    "instaweb": {"httpd": _P, "browser": _P, "modulepath": _P},
    "help": {"browser": _P},
}
OPEN_SUB = {"remote": {"uploadpack": _P, "receivepack": _P, "vcs": _P, "url": "ext", "pushurl": "ext"},       # other keys: not code
            "url": {"insteadof": "ext", "pushinsteadof": "ext"}}
CODE_SECTIONS = frozenset({"filter", "mergetool", "difftool", "credential", "gpg", "pager", "alias", "sendemail", "browser", "man",
                           "submodule"})                # an unknown key here (with or without a subsection) is flagged
CODE_SECTIONS_SUB = frozenset({"diff", "merge"})        # code-bearing only with a subsection (diff.<driver>, merge.<driver>)
_CATCH_ALL = ("command", "cmd", "program", "hook")
# keys git runs from the worktree top (a relative program path resolves there); every other program key runs in the caller's cwd
TOP_RUN = frozenset({("core", "fsmonitor"), ("filter", "clean"), ("filter", "smudge"), ("filter", "process"), ("diff", "command"),
                     ("diff", "textconv"), ("diff", "external"), ("merge", "driver"), ("mergetool", "cmd"), ("mergetool", "path"),
                     ("difftool", "cmd"), ("difftool", "path")})
_META = frozenset("|&;<>()$`\\*?[]{}!#\n\r")    # shell syntax: a value holding one is not a simple command (fail closed)
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "csh", "tcsh", "busybox", "ash"})
_INTERPRETERS = _SHELLS | frozenset({"python", "perl", "ruby", "node", "nodejs", "deno", "bun", "php", "lua", "tclsh", "rscript", "pwsh",
                                     "awk", "gawk", "mawk", "osascript"})
_WRAPPERS = frozenset({"env", "nohup", "exec", "command", "nice", "time", "stdbuf"})
_SAFE_INTERP_OPTS = frozenset({"-u", "-B", "-O", "-OO", "-s", "-S", "-w", "-W", "-x", "-I"})
_CMD_SEP = frozenset({"then", "do", "else", "elif", "if", "while", "until", "!", "time"})
_TRUE = frozenset({"true", "yes", "on", "1"})
_FALSE = frozenset({"false", "no", "off", "0"})


class GitdirError(ValueError):
    """The resolver cannot decide (malformed pointer/config, unreadable path, budget): the caller fails closed (park)."""


def _fold(p):
    return unicodedata.normalize("NFKC", p).casefold()


def _within(p, root):
    return p == root or p.startswith(root.rstrip("/") + "/")


def _within_any(p, root):
    return _within(p, root) or _within(_fold(p), _fold(root))


def _absent(p, e):
    """An lstat/stat error on `p` that means "no such file": ENOENT, ENOTDIR, or ENAMETOOLONG for a name that cannot exist (shorter than
    the path limit, so a component was too long, or holding a component longer than any directory entry). A name past the path limit
    whose components all fit can still exist (reached by a relative path): that error is not absence."""
    if e.errno in (errno.ENOENT, errno.ENOTDIR):
        return True
    b = os.fsencode(p)
    return e.errno == errno.ENAMETOOLONG and (len(b) < PATH_LIMIT or any(len(c) > NAME_LIMIT for c in b.split(b"/")))


def _lstat(p):
    try:
        return os.lstat(p)
    except OSError as e:
        if _absent(p, e):
            return None
        raise GitdirError("cannot stat a path the resolver needs (errno %d)" % e.errno) from None


def _stat(p):
    try:
        return os.stat(p)
    except OSError as e:
        if _absent(p, e) or e.errno == errno.ELOOP:    # a link loop: git cannot open it either
            return None
        raise GitdirError("cannot stat a path the resolver needs (errno %d)" % e.errno) from None


def _realpath(p):
    """os.path.realpath (non-strict), after a walk that raises GitdirError on any lstat or readlink error which realpath would take for
    "not a link". The walk goes component by component: an absent component (as _lstat) is kept as text and it goes on; more than
    MAX_LINK_HOPS links is a loop, where it stops. It only looks for errors: the name returned is realpath's, on every Python version."""
    out, todo, hops = "/", (p if p.startswith("/") else os.getcwd() + "/" + p).split("/")[::-1], 0
    while todo:
        c = todo.pop()
        if c in ("", "."):
            continue
        if c == "..":
            out = os.path.dirname(out)
            continue
        nxt = os.path.join(out, c)
        st = _lstat(nxt)
        if st is None or not stat.S_ISLNK(st.st_mode):
            out = nxt
            continue
        hops += 1
        if hops > MAX_LINK_HOPS:
            break
        try:
            target = os.readlink(nxt)
        except OSError as e:
            raise GitdirError("cannot read a link the resolver needs (errno %d)" % e.errno) from None
        if target.startswith("/"):
            out = "/"
        todo.extend(target.split("/")[::-1])
    return os.path.realpath(p)


def _link_targets(d, limit=DIR_WALK_MAX):
    """Realpath of every symlink entry of directory `d` (not recursive): git reads such an entry through its link, so its target is a
    control file wherever it lies, present or not. A missing `d` has none; a listing error or more than `limit` entries raises."""
    return [t for _, t in link_entries(d, limit)]


def link_entries(d, limit=DIR_WALK_MAX):
    """[(entry path, realpath)] for every symlink entry of directory `d` (not recursive; `d` itself is followed). A missing `d`, or one
    that is not a directory, has none; a listing error, an lstat/readlink error, or more than `limit` entries raises GitdirError."""
    try:
        names = os.listdir(d)
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ENOTDIR):
            return []
        raise GitdirError("cannot list a directory the resolver needs (errno %d)" % e.errno) from None
    if len(names) > limit:
        raise GitdirError("directory listing over %d entries" % limit)
    out = []
    for name in names:
        st = _lstat(os.path.join(d, name))
        if st is not None and stat.S_ISLNK(st.st_mode):
            out.append((os.path.join(d, name), _realpath(os.path.join(d, name))))
    return out


def _tree_link_targets(top, limit=DIR_WALK_MAX):
    """Realpath of every symlink under directory `top` (followed itself, links inside not followed), e.g. a global `init.templateDir`
    whose hook links git copies into each new repository. Not a directory: none. A listing error or over `limit` entries raises."""
    st = _stat(top)
    if st is None or not stat.S_ISDIR(st.st_mode):
        return []
    out, stack, n = [], [top], 0
    while stack:
        d = stack.pop()
        try:
            names = os.listdir(d)
        except OSError as e:
            raise GitdirError("cannot list a directory the resolver needs (errno %d)" % e.errno) from None
        n += len(names)
        if n > limit:
            raise GitdirError("directory listing over %d entries" % limit)
        for name in names:
            est = _lstat(os.path.join(d, name))
            if est is not None and stat.S_ISLNK(est.st_mode):
                out.append(_realpath(os.path.join(d, name)))
            elif est is not None and stat.S_ISDIR(est.st_mode):
                stack.append(os.path.join(d, name))
    return out


def _gitdir_links(gitdir, common, limit=DIR_WALK_MAX):
    """[(reason, target)] for the link entries git reads through in a repository's metadata: the top of the gitdir (`repo_gitdir`) and of
    the common dir, their `info` directories, and every nested gitdir under them (`worktrees/<id>`, `modules/<name>` at any depth, each
    with its own `info`, `worktrees`, `modules`): `repo_commondir`. Each directory is scanned once (by realpath); the walk under `modules`
    does not follow links and stops at a directory holding `HEAD`. A listing over `limit` entries, or more than `limit` entries in the walks
    under `worktrees` and `modules` together, raises GitdirError."""
    out, seen, queue, n = [], set(), [("repo_gitdir", gitdir), ("repo_commondir", common)], 0
    while queue:
        kind, d = queue.pop(0)
        rd = _realpath(d)
        if rd in seen:
            continue
        seen.add(rd)
        for x in (d, os.path.join(d, "info")):
            out.extend((kind, y) for y in _link_targets(x, limit))
        for sub in ("worktrees", "modules"):
            stack = [os.path.join(d, sub)]
            while stack:
                x = stack.pop()
                st = _lstat(x)
                if st is None or not stat.S_ISDIR(st.st_mode):
                    continue
                if sub == "modules" and x != os.path.join(d, sub) and _lstat(os.path.join(x, "HEAD")) is not None:
                    queue.append(("repo_commondir", x))
                    continue
                try:
                    names = os.listdir(x)
                except OSError as e:
                    raise GitdirError("cannot list a directory the resolver needs (errno %d)" % e.errno) from None
                n += len(names)
                if n > limit:
                    raise GitdirError("directory listing over %d entries" % limit)
                for name in names:
                    if sub == "worktrees":
                        queue.append(("repo_commondir", os.path.join(x, name)))
                    else:
                        stack.append(os.path.join(x, name))
    return out


def _dotgit_link(a):
    """-> realpath of the target of `a/.git` when that entry is a symlink (git follows it, to a directory or a pointer file), else None."""
    st = _lstat(os.path.join(a, ".git"))
    return _realpath(os.path.join(a, ".git")) if st is not None and stat.S_ISLNK(st.st_mode) else None


def _read_small(p, limit):
    """Bytes of a regular file (followed), at most `limit`; anything else raises GitdirError."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        raise GitdirError("cannot open a file the resolver needs (errno %d)" % e.errno) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise GitdirError("a pointer or config file is not a regular file")
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise GitdirError("a pointer or config file is larger than %d bytes" % limit)
    return data


def _text(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise GitdirError("a pointer or config file is not UTF-8") from None


def read_pointer(p, prefix="gitdir: "):
    """`.git` pointer file (`gitdir: <path>`) or, with prefix "", a `commondir` file -> the path text. Malformed raises."""
    s = _text(_read_small(p, MAX_POINTER_BYTES))
    if not s.startswith(prefix):
        raise GitdirError("a .git pointer file does not start with `gitdir: `" if prefix else "a commondir file is malformed")
    v = s[len(prefix):].rstrip("\r\n\t ")
    if not v or "\0" in v or "\n" in v or "\r" in v:
        raise GitdirError("a pointer file is empty or has more than one line")
    return v


# ------------------------------------------------------------------ git config parser (no git, fail closed)
def parse_config(data):
    """git config file bytes -> [(section, subsection or None, key, value or None)], section and key lowercased. Accepts the documented
    syntax (sections, `[s "sub"]`, deprecated `[s.sub]`, comments, quotes, escapes \\\\ \\" \\n \\t \\b, line continuation); anything
    else raises GitdirError."""
    s = _text(data)
    if s.startswith("﻿"):
        s = s[1:]
    i, n, out, section, sub = 0, len(s), [], None, None

    def bad(_why):                                     # `_why` documents the call site; the message carries no file content
        line = s.count("\n", 0, i) + 1
        raise GitdirError("config line %d is not understood" % line)
    while i < n:
        c = s[i]
        if c in " \t\r\n":
            i += 1
        elif c in "#;":
            while i < n and s[i] != "\n":
                i += 1
        elif c == "[":
            i += 1
            j = i
            while i < n and (s[i].isascii() and (s[i].isalnum() or s[i] in "-.")):
                i += 1
            name = s[j:i]
            if not name:
                bad("empty section name")
            if i < n and s[i] == "]":
                i += 1
                if "." in name:
                    section, sub = name.split(".", 1)
                    section, sub = section.lower(), sub.lower()
                    if not section or not sub:
                        bad("bad deprecated subsection")
                else:
                    section, sub = name.lower(), None
                continue
            if "." in name:
                bad("section with both dot and quoted subsection")
            while i < n and s[i] in " \t":
                i += 1
            if i >= n or s[i] != '"':
                bad("bad section header")
            i += 1
            buf = []
            while True:
                if i >= n or s[i] == "\n":
                    bad("unterminated subsection")
                if s[i] == '"':
                    i += 1
                    break
                if s[i] == "\\":
                    i += 1
                    if i >= n or s[i] == "\n":
                        bad("bad escape in subsection")
                buf.append(s[i])
                i += 1
            if i >= n or s[i] != "]":
                bad("bad section header end")
            i += 1
            section, sub = name.lower(), "".join(buf)
        elif c.isascii() and c.isalpha():
            if section is None:
                bad("key before any section")
            j = i
            while i < n and s[i].isascii() and (s[i].isalnum() or s[i] == "-"):
                i += 1
            key = s[j:i].lower()
            while i < n and s[i] in " \t":
                i += 1
            if i >= n or s[i] in "\r\n#;":
                out.append((section, sub, key, None))
                continue
            if s[i] != "=":
                bad("expected = after key")
            i += 1
            buf, quote, space = [], False, 0
            while i < n:
                ch = s[i]
                if ch == "\n" and not quote:
                    break
                if ch == "\n":
                    bad("newline inside quotes")
                i += 1
                if ch in " \t\r" and not quote:
                    if buf:
                        space += 1
                    continue
                if ch in "#;" and not quote:
                    while i < n and s[i] != "\n":
                        i += 1
                    break
                if space:
                    buf.append(" " * space)
                    space = 0
                if ch == "\\":
                    if i >= n:
                        bad("backslash at end of file")
                    e = s[i]
                    i += 1
                    if e == "\n":
                        continue
                    if e == "\r" and i < n and s[i] == "\n":
                        i += 1
                        continue
                    if e not in 'ntb\\"':
                        bad("bad escape")
                    buf.append({"n": "\n", "t": "\t", "b": "\b"}.get(e, e))
                elif ch == '"':
                    quote = not quote
                else:
                    buf.append(ch)
            if quote:
                bad("unterminated quote")
            out.append((section, sub, key, "".join(buf)))
        else:
            bad("unexpected character")
    return out


def _bool(v):
    """git maybe-bool (git_parse_maybe_bool, git 2.43.0): True / False / None (not a boolean: git treats the value as a string, e.g. a
    command for core.fsmonitor and pager.<cmd>). A key with no `=` is True, an empty value False; the text forms are compared exactly
    (ASCII case-insensitive, NO whitespace stripping, as git's strcasecmp). Integers: only "1" and "0" are accepted; any other form git
    reads as an integer (" 1", "2", "0x1", "1k") is None here, i.e. a command (R1 F6: fail closed; over-protection, never under)."""
    if v is None:
        return True
    if v == "":
        return False
    lv = v.lower()                                     # no non-ASCII character lowercases to an ASCII letter of these words (checked)
    if lv in _TRUE:
        return True
    if lv in _FALSE:
        return False
    return None


# ------------------------------------------------------------------ S1c3: exact-value allowlist (registry data, GITDIR-DECISIONS.md "S1c3")
ALLOW_MAX_ENTRIES = 16              # (section, subsection, key) entries
ALLOW_MAX_VALUES = 8                # values per entry
ALLOW_MAX_VALUE_CHARS = 128
_ALLOW_FIELDS = frozenset({"section", "subsection", "key", "values"})
_ALLOW_NAME = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
_ALLOW_WORD = re.compile(r"[A-Za-z0-9%-][A-Za-z0-9%._+:,@=-]{0,63}\Z")    # one word of an allowlisted value (no path, no shell syntax)
_ALLOW_REFUSED_SECTIONS = frozenset({"include", "includeif", "extensions", "alias", "pager"})


def _allow_value_ok(section, sub, key, v):
    """True when `v` is an acceptable EXACT allowlist value for this key: a short, canonical simple command (single spaces, no
    leading/trailing whitespace) whose program is a bare name (no `/`, no `~`, no `VAR=` prefix, not an interpreter or a wrapper),
    whose words hold no path and no shell/glob/regex syntax, and which the resolver itself reads as naming no file. A leading `!` is
    accepted for a credential helper only (git's shell-snippet marker there)."""
    if not (isinstance(v, str) and 0 < len(v) <= ALLOW_MAX_VALUE_CHARS and v == v.strip() and "  " not in v):
        return False
    k = kind_of(section, sub, key, v)
    if k is None:
        return v in ("true", "false")                 # a known non-code key of a code-bearing section (filter.<d>.required)
    if k != _P:
        return False
    body = v[1:] if (v.startswith("!") and section == "credential" and key == "helper") else v
    words = body.split(" ")
    if not all(_ALLOW_WORD.match(w) for w in words):
        return False
    prog = words[0]
    if "=" in prog or prog.startswith(("-", "%")) or _interp(prog)[0] or prog.lower() in _WRAPPERS:
        return False
    return resolve_command(v, None, credential=section == "credential") == []


def allowlist_errors(entries):
    """Errors of a `git_config_allowlist` registry value (a list of {section, subsection, key, values}); [] when valid. The messages
    name the entry index and the rule, never a value."""
    if not isinstance(entries, list):
        return ["git_config_allowlist: must be a list"]
    if len(entries) > ALLOW_MAX_ENTRIES:
        return ["git_config_allowlist: more than %d entries" % ALLOW_MAX_ENTRIES]
    errs, seen = [], set()
    for i, e in enumerate(entries):
        if not (isinstance(e, dict) and set(e) == _ALLOW_FIELDS):
            errs.append("git_config_allowlist[%d]: needs exactly section, subsection, key, values" % i)
            continue
        sec, sub, key, vals = e["section"], e["subsection"], e["key"], e["values"]
        if not (isinstance(sec, str) and _ALLOW_NAME.match(sec) and isinstance(key, str) and _ALLOW_NAME.match(key)):
            errs.append("git_config_allowlist[%d]: section and key must be lowercase git names" % i)
            continue
        if sub is not None and not (isinstance(sub, str) and 0 < len(sub) <= 64 and all(c.isprintable() for c in sub)
                                    and '"' not in sub and "\\" not in sub):
            errs.append("git_config_allowlist[%d]: subsection must be null or a short printable string" % i)
            continue
        if sec in _ALLOW_REFUSED_SECTIONS or (sec, key) in (("core", "hookspath"), ("core", "worktree")):
            errs.append("git_config_allowlist[%d]: this key is never allowlisted" % i)
            continue
        if (sec, sub, key) in seen:
            errs.append("git_config_allowlist[%d]: duplicate entry" % i)
            continue
        seen.add((sec, sub, key))
        if not (isinstance(vals, list) and 0 < len(vals) <= ALLOW_MAX_VALUES and all(isinstance(v, str) for v in vals)
                and len(set(vals)) == len(vals)):
            errs.append("git_config_allowlist[%d]: values must be 1-%d distinct strings" % (i, ALLOW_MAX_VALUES))
            continue
        if kind_of(sec, sub, key, "x") not in (_P, None) or (kind_of(sec, sub, key, "x") is None and sec not in CODE_SECTIONS):
            errs.append("git_config_allowlist[%d]: not a program key of a code-bearing section" % i)
            continue
        for j, v in enumerate(vals):
            if not _allow_value_ok(sec, sub, key, v):
                errs.append("git_config_allowlist[%d].values[%d]: not an exact bare-program value (rule: no empty value, no "
                            "whitespace edges or runs, no path, no shell/glob/regex syntax, no env prefix, no interpreter)" % (i, j))
    return errs


def compile_allowlist(entries):
    """A validated `git_config_allowlist` -> frozenset of (section, subsection, key, value) tuples; GitdirError when invalid."""
    if allowlist_errors(entries):
        raise GitdirError("invalid git_config_allowlist")
    return frozenset((e["section"], e["subsection"], e["key"], v) for e in entries for v in e["values"])


def allowlisted(allow, section, sub, key, value):
    """True when this ONE config entry (section and key lowercased by the parser, subsection as git keeps it, value after git's own
    unquoting) equals an allowlist tuple exactly. No glob, no prefix, no trimming; a value-less key (`[credential] helper`) never
    matches. Each entry of a multi-valued or overridden key is judged on its own, so EVERY value must be allowlisted."""
    return bool(allow) and value is not None and (section, sub, key, value) in allow


# ------------------------------------------------------------------ S1c2 G4: code-bearing keys and their values
def kind_of(section, sub, key, value):
    """-> None (not code), "prog" (the value is a command to resolve), "shell" (code that cannot be resolved: `!` alias, `!` submodule
    update, an `ext::` URL) or "unknown" (a key of a code-bearing section that the list does not know). `core.hooksPath` is handled
    by the caller (its directory is a named root)."""
    table = (CODE_KEYS_SUB.get(section) if sub is not None else CODE_KEYS.get(section))
    if table is None and sub is not None and section in OPEN_SUB:
        table = OPEN_SUB[section]
    k = table.get(key, "unknown") if table is not None else "unknown"
    if section == "pager":
        k = "pager"
    elif section == "alias":
        k = "alias"
    if k == "unknown":
        coded = section in CODE_SECTIONS or (sub is not None and section in CODE_SECTIONS_SUB)
        if key.endswith(_CATCH_ALL) and key != "hookspath":
            k = _P
        elif not coded:
            return None
    if k in ("fsmonitor", "pager"):
        return None if _bool(value) is not None else _P
    if k in ("alias", "bang"):
        return "shell" if value is not None and value.startswith("!") else None
    if k == "ext":                                     # url.<base>.insteadOf: the rewrite TARGET is the subsection
        ext = (value is not None and value.lower().startswith("ext::")) or (section == "url" and sub.lower().startswith("ext::"))
        return "shell" if ext else None
    return k


def _interp(word):
    base = word.rsplit("/", 1)[-1].lower()
    return re.sub(r"[0-9.]+$", "", base) in _INTERPRETERS, base


def _pathword(w, home):
    """A word that names a file -> ("abs", path) or ("rel", path); None when it cannot be resolved (`~user`, `~` without HOME)."""
    if w.startswith("~"):
        if not (w == "~" or w.startswith("~/")) or home is None:
            return None
        w = home + w[1:]
    if w.startswith("/"):
        return ("abs", os.path.normpath(w))
    return ("rel", w)


_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")


def _piece_paths(w):
    """One piece of an argument (no option prefix) -> [path text] it names, or None (fail closed). A `file://` URL names its absolute
    path (a host, a relative form or a `%` escape fails closed); another `scheme://` URL names no local file; `://` anywhere else fails
    closed. Otherwise a piece holding `/` or starting with `~` is a path, and so is every `=`/`,`/`:`-separated part of it that starts
    with `/` or `~` (`key=/p`, `a:/p`): over-protection is the cheap side."""
    m = _SCHEME.match(w)
    if m:
        if m.group(0).lower() != "file://":
            return []
        rest = w[m.end():]
        if not rest.startswith("/") or "%" in rest:
            return None
        return [rest]
    if "://" in w:
        return None
    if not ("/" in w or w.startswith("~")):
        return []
    out = [w]
    for part in re.split(r"[=,:]", w):
        if part != w and part.startswith(("/", "~")):
            out.append(part)
    return out


def _arg_paths(w):
    """An argument word -> [path text] it names, or None when it cannot be resolved (fail closed). R1 F4: an option's attached value is
    resolved too: `--opt=V` and `-oV` (V after the `=`), `-XV` when V starts with `/`, `~`, `./` or `../`; any other option word holding
    `/` or `~` is ambiguous (`-Fx/y`: an attached relative path or a flag cluster?) and fails closed."""
    if w.startswith("-"):
        if "=" in w:
            w = w.split("=", 1)[1]
        elif "/" in w or "~" in w:
            v = w[2:]
            if w.startswith("--") or not v.startswith(("/", "~", "./", "../")):
                return None
            w = v
        else:
            return []
        if w.startswith("-") and ("/" in w or "~" in w):
            return None                                # `--a=-b/c`: an option inside an option value
    return _piece_paths(w)


def _interp_opts_ok(base, opts):
    if base in _SHELLS:
        return all(o == "--" or (o.startswith("-") and not o.startswith("--") and "c" not in o) for o in opts)
    return all(o == "--" or o in _SAFE_INTERP_OPTS for o in opts)


def _command_words(words, home, depth=0):
    """Words of a simple command -> [("abs"|"rel", path)] for every word that names a file (the program when it has a `/`, an
    interpreter's script, any argument with a `/`); None when the command cannot be resolved (fail closed)."""
    if not words or "=" in words[0] or depth > 4:
        return None
    out, prog, rest = [], words[0], words[1:]
    if "/" in prog or prog.startswith("~"):
        pw = _pathword(prog, home)
        if pw is None:
            return None
        out.append(pw)
    is_interp, base = _interp(prog)
    if base in _WRAPPERS:
        while rest and (rest[0].startswith("-") or "=" in rest[0]):
            rest = rest[1:]
        if not rest:
            return out
        sub = _command_words(rest, home, depth + 1)
        return None if sub is None else out + sub
    if is_interp:
        i = 0
        while i < len(rest) and rest[i].startswith("-"):
            i += 1
        if not _interp_opts_ok(base, rest[:i]):     # trunc-ok: the interpreter's options, not a truncation of data
            return None
        if i < len(rest):
            pw = _pathword(rest[i], home)
            if pw is None:
                return None
            out.append(pw)
            rest = rest[i + 1:]
        else:
            rest = []
    for w in rest:
        cands = _arg_paths(w)
        if cands is None:
            return None
        for c in cands:
            pw = _pathword(c, home)
            if pw is None:
                return None
            out.append(pw)
    return out


def resolve_command(value, home, credential=False):
    """A program-valued config value -> [("abs"|"rel", path)] of the files it names, or None (a shell string or anything else that is
    not a simple command: fail closed). A credential helper's leading `!` marks a shell snippet; it is resolved like any other value."""
    v = value
    if credential and v.startswith("!"):
        v = v[1:]
    if any(c in _META for c in v):
        return None
    try:
        words = shlex.split(v)
    except ValueError:
        return None
    return _command_words(words, home)


def _script_refs(text):
    """Words of a shell-like script that name another file it may run: the argument of `.`/`source`/an interpreter at command
    position, and every word holding a `/` (over-protection is the cheap side). None when a reference is dynamic or the script does
    not tokenise (fail closed)."""
    refs = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        lx = shlex.shlex(s, posix=True, punctuation_chars=True)
        lx.whitespace_split = True
        try:
            toks = list(lx)
        except ValueError:
            return None
        cmdpos, want = True, None
        for t in toks:
            punct = all(c in "();<>|&" for c in t)
            dyn = "$" in t or "`" in t
            if punct:
                cmdpos, want = True, None
                continue
            if want is not None:
                if t.startswith("-"):
                    if want in _SHELLS and "c" in t and not t.startswith("--") or want not in _SHELLS and t not in _SAFE_INTERP_OPTS:
                        return None
                    continue
                if dyn or any(c in t for c in "*?["):
                    return None
                refs.append(t)
                want = None
                cmdpos = False
                continue
            if cmdpos:
                if t in _CMD_SEP:
                    continue
                is_interp, base = _interp(t)
                if t in (".", "source"):
                    want = "sh"
                elif is_interp:
                    want = re.sub(r"[0-9.]+$", "", base)
                elif base in _WRAPPERS:
                    continue
                elif dyn and "/" in t:
                    return None
                cmdpos = False
            if "/" in t and not dyn and not any(c in t for c in "*?["):
                cands = _arg_paths(t)                  # R1 F4: attached option values and file:// URLs too
                if cands is None:
                    return None
                refs.extend(cands)
    return refs


def _forms(p):
    return [os.path.normpath(p), _realpath(p)]


def _scan(seeds, tops, g, out, check):
    """Protect the scripts the program files `seeds` (absolute) source or run, bounded (SOURCE_DEPTH levels, MAX_SCRIPTS files of at
    most MAX_SCRIPT_BYTES). Only files inside a worktree top or a writable root are scanned. Adds paths to `out`; -> a fail reason or
    None."""
    queue, seen = [(_realpath(x), 0) for x in seeds], set()
    while queue:
        p, d = queue.pop(0)
        if p in seen or d >= SOURCE_DEPTH:
            continue
        seen.add(p)
        if not any(_within_any(p, r) for r in list(tops) + g["writable"]):
            continue
        st = _stat(p)
        if st is None or not stat.S_ISREG(st.st_mode):
            continue
        check()
        g["scanned"] += 1
        if g["scanned"] > MAX_SCRIPTS or st.st_size > MAX_SCRIPT_BYTES:
            return "fail_closed:script_budget"
        data = _read_small(p, MAX_SCRIPT_BYTES)
        if b"\0" in data:
            continue                                   # a binary program: nothing it sources can be named
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        refs = _script_refs(text)
        if refs is None:
            return "fail_closed:script_unresolved"
        for w in refs:
            pw = _pathword(w, g["home"])
            if pw is None:
                return "fail_closed:script_unresolved"
            cands = [pw[1]] if pw[0] == "abs" else [os.path.join(t, pw[1]) for t in tops] + [os.path.join(os.path.dirname(p), pw[1])]
            for c in cands:
                out.extend(_forms(c))
                queue.append((_realpath(c), d + 1))
    return None


# ------------------------------------------------------------------ S1c2 G4: system and global config
def scope_files(environ=None):
    """-> [(scope, path)] of the system and global config files git would read, in git's order (git 2.43.0 semantics, documented in
    GITDIR-DECISIONS.md): system = $GIT_CONFIG_SYSTEM or /etc/gitconfig unless $GIT_CONFIG_NOSYSTEM is true; global = $GIT_CONFIG_GLOBAL
    alone when set, else $XDG_CONFIG_HOME/git/config (or $HOME/.config/git/config when XDG_CONFIG_HOME is unset or empty) then
    $HOME/.gitconfig. Only environment variables are read; nothing is searched."""
    env = os.environ if environ is None else environ
    out = []
    nos = env.get("GIT_CONFIG_NOSYSTEM")
    if nos is None or _bool(nos) is not True:          # a value git cannot parse: git refuses to run; reading more only adds protection
        sysp = env.get("GIT_CONFIG_SYSTEM")
        out.append(("system", SYSTEM_CONFIG if sysp is None else sysp))
    glob = env.get("GIT_CONFIG_GLOBAL")
    if glob is not None:
        out.append(("global", glob))
        return out
    home, xdg = env.get("HOME"), env.get("XDG_CONFIG_HOME")
    if xdg:
        out.append(("global", xdg + "/git/config"))
    elif home is not None:
        out.append(("global", home + "/.config/git/config"))
    if home is not None:
        out.append(("global", home + "/.gitconfig"))
    return out


def _read_scope(p):
    """Entries of one system/global config file; a missing file (or an empty name, or the null device) has none."""
    if not p:
        return []
    st = _stat(p)
    if st is None or stat.S_ISCHR(st.st_mode):
        return []
    return parse_config(_read_small(p, MAX_CONFIG_BYTES))


def _config_file_forms(p):
    """R1 F3: the names under which a write reaches the system/global config file `p` as git opens it: its lexical form and its realpath
    (the final symlink target). An intermediate symlink hop needs no entry of its own: every write or rename of it is also judged on its
    realpath form, which is that target. A missing file is protected too (creating it is a write); an empty name (git reads nothing) has
    none."""
    if not p or "\0" in p:
        return []
    return list(dict.fromkeys((os.path.normpath(os.path.abspath(p)), _realpath(p))))


def global_state(environ=None, writable=None, check=None, allowlist=None):
    """System + global config -> {fail, hooks, home, writable, rel, abs_res, scanned}: `fail` a reason that flags EVERY repository
    (S1c2 G4 (b)-(d)), `rel` program paths relative to a worktree top, `abs_res` absolute program files and the scripts they source.
    `allowlist`: compile_allowlist() of the registry's git_config_allowlist (S1c3), kept as `allow` for repo_resources; None = empty
    (the strict S1c2 behaviour)."""
    env = os.environ if environ is None else environ
    check = check or (lambda: None)
    g = {"fail": None, "hooks": None, "home": env.get("HOME"), "writable": [os.path.normpath(w) for w in (writable or ())],
         "rel": [], "abs_res": [], "scanned": 0, "allow": frozenset(allowlist or ()), "abs_hooks": [], "abs_hook_links": [], "config_files": []}
    absolute = []
    for _scope, p in scope_files(env):
        check()
        g["config_files"].extend(_config_file_forms(p))
        for section, sub, key, value in _read_scope(p):
            if section in ("include", "includeif"):
                g["fail"] = g["fail"] or "fail_closed:include"
                continue
            if (section, key) == ("core", "hookspath"):
                g["hooks"] = "" if value is None else value
                continue
            k = kind_of(section, sub, key, value)
            if k is None:
                continue
            if k != _P:
                g["fail"] = g["fail"] or ("fail_closed:global_unknown_key" if k == "unknown" else "fail_closed:global_shell_value")
                continue
            if allowlisted(g["allow"], section, sub, key, value):
                continue                               # S1c3: an exact allowlisted value (a bare program; names no file)
            if value is not None and not value.strip():
                continue                               # an empty value runs nothing (a credential.helper reset)
            words = None if value is None else resolve_command(value, g["home"], credential=section == "credential")
            if words is None:
                g["fail"] = g["fail"] or "fail_closed:global_unresolved_value"
                continue
            for form, path in words:
                if form == "abs":
                    absolute.append(path)
                elif (section, key) in TOP_RUN:
                    g["rel"].append(path)
                else:
                    g["fail"] = g["fail"] or "fail_closed:global_cwd_relative"
    for path in absolute:
        g["abs_res"].extend(_forms(path) + _tree_link_targets(path))
    h = g["hooks"]                                     # R1 F2: an absolute (or `~/`) system/global hooks dir is a root for EVERY path
    if h and h.startswith("~") and g["home"] is not None and (h == "~" or h.startswith("~/")):
        h = g["home"] + h[1:]
    if h and h.startswith("/"):
        g["abs_hooks"] = list(dict.fromkeys(_forms(h)))
        g["abs_hook_links"] = list(dict.fromkeys(t for x in g["abs_hooks"] for t in _link_targets(x)))
    r = _scan(absolute, [], g, g["abs_res"], check)
    if r:
        g["fail"] = g["fail"] or r
    return g


# ------------------------------------------------------------------ one repository
def repo_resources(top, gitdir, g=None, lex_top=None):
    """Resources of the repository whose worktree top is `top` (realpath) and whose gitdir is `gitdir` (realpath) ->
    {gitdir, commondir, hooks, hooks_cfg, programs, fail} with `fail` a reason string when the repository is flagged (config not
    understood, a code-bearing key in its own config, or a system/global flag; else None). `g`: global_state() (default: this process's
    environment, no writable root). `lex_top`: the top in the caller's lexical form, for the configured form of the hooks dir.
    Raises GitdirError on a malformed commondir or config."""
    g = global_state() if g is None else g
    res = {"gitdir": gitdir, "commondir": gitdir, "hooks": None, "hooks_cfg": [], "programs": [], "fail": None}
    cf = os.path.join(gitdir, "commondir")
    if _lstat(cf) is not None:
        res["commondir"] = _realpath(os.path.join(gitdir, read_pointer(cf, "")))
    common = res["commondir"]
    res["hooks"] = os.path.join(common, "hooks")
    entries = []
    cfg = os.path.join(common, "config")
    st = _stat(cfg)
    if st is not None:
        entries = parse_config(_read_small(cfg, MAX_CONFIG_BYTES))
    tops, hooks = [top], None
    for section, sub, key, value in entries:
        if section in ("include", "includeif"):
            res["fail"] = "fail_closed:include"
        elif (section, key) == ("extensions", "worktreeconfig") and _bool(value) is not False:
            res["fail"] = "fail_closed:worktree_config"
        elif (section, key) == ("core", "worktree"):
            if not value:
                res["fail"] = "fail_closed:core_worktree"
            else:
                tops.append(_realpath(os.path.join(gitdir, value)))
        elif (section, key) == ("core", "hookspath"):
            hooks = "" if value is None else value
        else:
            k = kind_of(section, sub, key, value)
            if k == _P and allowlisted(g.get("allow"), section, sub, key, value):
                continue                               # S1c3: this ONE entry is an exact allowlisted value (every entry is judged)
            if k is not None and (k != _P or value is None or value.strip()):
                res["fail"] = res["fail"] or "fail_closed:local_code_key"     # G4 (e): the agent-writable scope
    if hooks is not None:
        if not hooks or hooks.startswith("~"):
            res["fail"] = res["fail"] or "fail_closed:hooks_path"
            hooks = None
    elif g["hooks"] is not None:
        hooks = g["hooks"]
        if hooks.startswith("~"):
            hooks = g["home"] + hooks[1:] if (hooks == "~" or hooks.startswith("~/")) and g["home"] is not None else ""
        if not hooks:
            res["fail"] = res["fail"] or "fail_closed:global_hooks_path"
            hooks = None
    if hooks is not None:
        res["hooks"] = [_realpath(os.path.join(t, hooks)) for t in tops]
        res["hooks_cfg"] = [os.path.normpath(os.path.join(t, hooks)) for t in tops + ([lex_top] if lex_top else [])]
    if not isinstance(res["hooks"], list):
        res["hooks"] = [res["hooks"]]
    res["fail"] = res["fail"] or g["fail"]
    seeds = []
    for rel in g["rel"]:
        for t in tops:
            seeds.append(os.path.join(t, rel))
            res["programs"].extend(_forms(os.path.join(t, rel)))
    for p in g["abs_res"]:
        if any(_within_any(p, t) for t in tops):
            seeds.append(p)
    r = _scan(seeds, tops, g, res["programs"], lambda: None)
    if r:
        res["fail"] = res["fail"] or r
    res["linked"] = _gitdir_links(gitdir, common) + [("hooks_path", t) for h in dict.fromkeys(res["hooks"]) for t in _link_targets(h)]
    return res


def _looks_gitdir(a, extras):
    """`a` is a git directory by content, counting the entries `extras` [(name, is_dir)] the call would create (is_dir None: either
    type, e.g. a moved symlink)."""
    present = set()
    for name, isdir in _MARKERS.items():
        st = _lstat(os.path.join(a, name))
        if st is not None and stat.S_ISDIR(st.st_mode) == isdir:
            present.add(name)
    for child, child_is_dir in extras:
        canon = _FOLDED_MARKERS.get(_fold(child))
        if canon is not None and (child_is_dir is None or _MARKERS[canon] == child_is_dir):
            present.add(canon)
    return "HEAD" in present and len(present) >= 2


def _created_index(created):
    """R1 F1: validate `created` [(absolute path, is_dir True/False/None)] -> {folded parent: [(name, kind)]}. The same path given with
    two kinds becomes None (either)."""
    kinds, by_parent = {}, {}
    for e in created or ():
        if not (isinstance(e, tuple) and len(e) == 2 and isinstance(e[0], str) and os.path.isabs(e[0]) and "\0" not in e[0]
                and e[1] in (True, False, None)):
            raise GitdirError("created entries must be (absolute path, True/False/None)")
        p = os.path.normpath(e[0])
        k = _fold(p)
        kinds[k] = e[1] if kinds.get(k, e[1]) == e[1] else None
    for k, kind in kinds.items():
        parent, name = k.rsplit("/", 1) if k.count("/") else ("", k)
        by_parent.setdefault(parent or "/", []).append((name, kind))
    return by_parent


def _enclosing_gitdir(a):
    """-> realpath of the gitdir `a/.git` names (directory, symlink, or `gitdir:` pointer file), or None when `a` has no `.git`."""
    dotgit = os.path.join(a, ".git")
    if _lstat(dotgit) is None:
        return None
    st = _stat(dotgit)
    if st is None:
        return None                                    # dangling symlink: git sees no repository here
    if stat.S_ISDIR(st.st_mode):
        return _realpath(dotgit)
    if stat.S_ISREG(st.st_mode):
        return _realpath(os.path.join(a, read_pointer(dotgit)))
    raise GitdirError("a .git entry is neither a directory nor a pointer file")


def _reason(path, check, g, created=None):
    """`created`: _created_index() of what the whole call creates (R1 F1); None = nothing beyond `path` itself (its leaf a file)."""
    by_parent = created or {}
    if not (isinstance(path, str) and os.path.isabs(path) and "\0" not in path):
        raise GitdirError("the resolver needs an absolute path")
    path = os.path.normpath(path)
    parts = [x for x in path.split("/") if x]
    if len(parts) > MAX_DEPTH:
        raise GitdirError("path deeper than %d components" % MAX_DEPTH)
    if parts and _fold(parts[-1]) in POINTER_NAMES:
        return "pointer_name"
    folded = [_fold(x) for x in parts]
    if any(x in HOOK_DIR_NAMES for x in folded[:-1]):
        return "hook_dir_name"
    if ".git" in folded:
        return "dotgit"
    for i in range(len(parts), -1, -1):
        check()
        a = "/" + "/".join(parts[:i])           # trunc-ok: the ancestor at depth i, not a truncation of data
        child = parts[i] if i < len(parts) else None
        extras = list(by_parent.get(_fold(a), ()))
        if child is not None:                          # the path's own leaf counts as a file; `created` adds its real kind
            extras.append((child, i < len(parts) - 1))
        if _looks_gitdir(a, extras):
            return "gitdir"
        if child is None:
            continue
        gd = _enclosing_gitdir(a)
        if gd is not None and _within_any(path, gd):
            return "repo_gitdir"
        lt = _dotgit_link(a)
        if lt is not None and _within_any(path, lt):
            return "dotgit"
        if gd is None:
            continue
        gst = _stat(gd)
        if gst is None or not stat.S_ISDIR(gst.st_mode):
            continue                                   # pointer to nothing: git refuses this repository
        r = repo_resources(_realpath(a), gd, g)
        if _within_any(path, r["commondir"]):
            return "repo_commondir"
        if r["fail"]:
            return r["fail"]
        if any(_within_any(path, h) for h in r["hooks"]):
            return "hooks_path"
        if any(_within_any(path, p) for p in r["programs"]):
            return "config_program"
        for kind, t in r["linked"]:
            if _within_any(path, t):
                return kind
    if any(_within_any(path, h) for h in g["abs_hooks"] + g["abs_hook_links"]):
        return "hooks_path"                            # R1 F2: the system/global absolute hooks dir, in or outside a repository
    if any(_within_any(path, f) for f in g["config_files"]):
        return "config_file"                           # R1 F3: the system/global config files themselves
    if any(_within_any(path, p) for p in g["abs_res"]):
        return "config_program"
    return None


def control_reason(paths, check=None, writable=None, environ=None, allowlist=None, created=()):
    """-> the reason string when any of `paths` (absolute; e.g. the lexical and the real form of one target) is a git control path,
    else None. `check`: a no-argument callable run once per ancestor (the caller's time budget). `writable`: the caller's writable roots
    (program scripts inside them are scanned). `environ`: the environment whose git config variables name the system/global files
    (default os.environ). `allowlist`: compile_allowlist() of the registry's git_config_allowlist (S1c3; None = empty, strict).
    `created` (R1 F1): every (absolute path, is_dir) the WHOLE call creates (is_dir None: either type); each path is judged against the
    union (a `mkdir` operand's leaf is a directory, sibling operands see each other). Default: nothing (a typed write's leaf is a file).
    Raises GitdirError when it cannot decide."""
    check = check or (lambda: None)
    idx = _created_index(created)
    g = global_state(environ, writable, check, allowlist)
    for p in paths:
        r = _reason(p, check, g, idx)
        if r:
            return r
    return None


# ------------------------------------------------------------------ S1c2 G5: directory mutations (pure; first caller: S1b bsh operands)
def _roots_for(f, check, g):
    """Protected roots an operand `f` may contain: every repository whose top is `f` or an ancestor of it (its `.git`, gitdir, common
    dir, hooks dir in configured AND real form, program files), plus the absolute system/global program files and hooks dir."""
    roots = [("config_program", p) for p in g["abs_res"]]
    roots.extend(("hooks_path", x) for x in g["abs_hooks"] + g["abs_hook_links"])          # the same list _reason uses (R1 F2: one source, they agree)
    roots.extend(("config_file", x) for x in g["config_files"])      # R1 F3
    parts = [x for x in f.split("/") if x]
    if len(parts) > MAX_DEPTH:
        raise GitdirError("path deeper than %d components" % MAX_DEPTH)
    for i in range(len(parts), -1, -1):
        check()
        a = "/" + "/".join(parts[:i])           # trunc-ok: the ancestor at depth i, not a truncation of data
        gd = _enclosing_gitdir(a)
        lt = _dotgit_link(a)
        if lt is not None:
            roots.append(("dotgit", lt))
        if gd is None:
            continue
        roots.append(("dotgit", os.path.join(a, ".git")))
        roots.append(("repo_gitdir", gd))
        gst = _stat(gd)
        if gst is None or not stat.S_ISDIR(gst.st_mode):
            continue
        r = repo_resources(_realpath(a), gd, g, lex_top=a)
        roots.append(("repo_commondir", r["commondir"]))
        roots.extend(("hooks_path", x) for x in r["hooks"] + r["hooks_cfg"])
        roots.extend(("config_program", x) for x in r["programs"])
        roots.extend(r["linked"])
    return roots


def _walk(f, check, limit):
    """Bounded descendant walk of a directory operand (symlinks are not followed) -> what it contains that git treats as control
    (`dotgit`, `pointer_name`, `hook_dir_name`, `gitdir` by content), or None. Over `limit` entries raises GitdirError (park)."""
    st = _lstat(f)
    if st is None or not stat.S_ISDIR(st.st_mode):
        return None
    stack, n = [f], 0
    while stack:
        d = stack.pop()
        check()
        try:
            names = sorted(os.listdir(d))
        except OSError as e:
            raise GitdirError("cannot list a directory the resolver needs (errno %d)" % e.errno) from None
        if _looks_gitdir(d, ()):
            return "gitdir"
        for name in names:
            n += 1
            if n > limit:
                raise GitdirError("directory walk over %d entries" % limit)
            fn = _fold(name)
            if fn == ".git":
                return "dotgit"
            if fn in POINTER_NAMES:
                return "pointer_name"
            est = _lstat(os.path.join(d, name))
            if est is not None and stat.S_ISDIR(est.st_mode):
                if fn in HOOK_DIR_NAMES:
                    return "hook_dir_name"
                stack.append(os.path.join(d, name))
    return None


def dir_mutation_reason(operands, check=None, writable=None, environ=None, walk_max=DIR_WALK_MAX, allowlist=None, created=()):
    """S1c2 G5. Every operand of a directory mutation (a rename's source and destination, every mkdir operand; absolute paths) ->
    the reason string when one is inside a protected root, equal to one, or CONTAINS one (two-way intersection), checked on its lexical
    form, its parent's realpath joined with its basename, and its full realpath when it exists; roots in configured form even when
    absent. A directory operand also gets a bounded descendant walk. None: no intersection. Raises GitdirError when it cannot decide.
    Pure; called by the bounded shell's write operands (S1b). `allowlist`, `created`: as control_reason (S1c3, R1 F1)."""
    check = check or (lambda: None)
    idx = _created_index(created)
    g = global_state(environ, writable, check, allowlist)
    for op in operands:
        if not (isinstance(op, str) and os.path.isabs(op) and "\0" not in op):
            raise GitdirError("the resolver needs an absolute path")
        lex = os.path.normpath(op)
        forms = [lex, os.path.join(_realpath(os.path.dirname(lex)), os.path.basename(lex))]
        if os.path.lexists(lex):
            forms.append(_realpath(lex))
        forms = [os.path.normpath(x) for x in dict.fromkeys(forms)]
        for f in forms:
            r = _reason(f, check, g, idx)
            if r:
                return r
        for f in forms:
            for kind, root in _roots_for(f, check, g):
                if _within_any(root, f):
                    return "dir_contains:" + kind
        for f in forms:
            r = _walk(f, check, walk_max)
            if r:
                return "dir_descendant:" + r
    return None
