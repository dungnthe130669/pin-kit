"""B6: a registered role -> a claude-code subagent definition (markdown with frontmatter).

The file is a description for the provider, NOT a permission boundary: only the autonomy gate decides a call, and nothing runs it
as a hook yet (docs/autonomy/B6-DECISIONS.md D7)."""
import json, os, re, unicodedata

from core import autonomy_check as ac, autonomy_policy as pol, autonomy_roles as ar

ROLE_TIER_ALIASES = {"low": "haiku", "mid": "sonnet", "high": "opus"}
TOOL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
SPAWN_TOOLS = ("Agent", "Task")                                    # a subagent never gets to start subagents


def _plain(text):
    """One printable line: no control, surrogate or line/paragraph separator characters."""
    return not any(unicodedata.category(c) in ("Cc", "Cs", "Zl", "Zp") for c in text)


def _tools(role, reg):
    names = []
    for cls in role["tools_allowed"]:
        mine = [n for n, c in reg["aliases"].items() if c == cls]
        if reg["tools"][cls].get("unbounded") or not mine:       # an empty tools line would mean "every tool"
            raise ValueError("role: a tool class cannot be listed as claude-code tools")
        names += mine
    if not names:                                                # likewise for a role without tool classes
        raise ValueError("role: no tools to list in a subagent definition")
    if any(n in SPAWN_TOOLS or not TOOL_NAME.fullmatch(n) for n in names):
        raise ValueError("role: a tool name is not allowed in a subagent definition")
    return sorted(set(names))


def _render(role, max_turns, reg):
    head = ["---", "name: %s" % role["role_id"], "description: %s" % json.dumps(role["purpose"], ensure_ascii=True),
            "tools: %s" % ", ".join(_tools(role, reg)), "model: %s" % ROLE_TIER_ALIASES[role["tier_policy"]["default_tier"]],
            "maxTurns: %d" % max_turns, "---", ""]
    body = ["You are the %s role." % role["role_id"], "", "Purpose: %s" % role["purpose"], "", "Inputs:"]
    body += ["- %s (%s)" % (i["kind"], "optional" if i["optional"] else "required") for i in role["inputs_required"]]
    body += ["", "Success evidence:"] + ["- %s: %s" % (e["kind"], e["description"]) for e in role["success_evidence"]]
    body += ["", "Output format: %s. Every claim cites evidence ids or is marked unverified." % role["output_contract"]["format"],
             "You have no Agent tool and cannot start subagents.",
             "This definition is not a permission boundary; the autonomy gate decides every call.", ""]
    return "\n".join(head + body).encode("utf-8")


def _check_dir(out_dir, allow_config_dir, config_dirs):
    if not (isinstance(out_dir, str) and os.path.isabs(out_dir)):
        raise ValueError("out_dir must be an absolute path")
    if os.pardir in out_dir.split(os.sep):                       # normpath would drop it before the symlink check sees it
        raise ValueError("out_dir has a '..' component")
    path = os.path.normpath(out_dir)
    if os.path.realpath(path) != path:
        raise ValueError("out_dir goes through a symlink")
    if not os.path.isdir(path):
        raise ValueError("out_dir is not an existing directory")
    if allow_config_dir is not True:
        dirs = [os.path.expanduser("~/.claude"), os.environ.get("CLAUDE_CONFIG_DIR", ""), *config_dirs]
        if (any(p.casefold() == ".claude" for p in path.split(os.sep))
                or any(os.path.commonpath([path, os.path.realpath(d)]) == os.path.realpath(d) for d in dirs if d)):
            raise ValueError("out_dir is inside a claude configuration directory (pass allow_config_dir=True to mean it)")
    return path


def _open_dir(path):
    """Open every component without following links, so a parent swapped after _check_dir cannot redirect the write."""
    fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    for part in filter(None, path.split(os.sep)):
        try:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        finally:
            os.close(fd)
        fd = child
    return fd


def materialize(role, *, max_turns, out_dir, registry, roles_path=None, allow_config_dir=False, config_dirs=()):
    """Write <out_dir>/<role_id>.md and return its path. `role` must be a registered role, at most with its slots filled.
    Never overwrites, never creates a directory; ValueError or OSError means nothing was written. `config_dirs` adds to the
    configuration directories refused by default."""
    try:
        role = json.loads(pol.canonical(role))                 # a private copy: every check and every byte written uses it
    except (TypeError, ValueError, RecursionError):
        raise ValueError("role: invalid record") from None
    if ac.role_errors(role, registry):
        raise ValueError("role: invalid record")
    registered = ar.load_roles(registry, ar.ROLES_PATH if roles_path is None else roles_path).get(role["role_id"])
    if registered is None or ar.fill(registered, {k: role[k] for k in ar.SLOTS}, registry) != role:
        raise ValueError("role: not a registered role with only its slots filled")
    if not (type(max_turns) is int and 1 <= max_turns <= ar.MAX_TURNS):
        raise ValueError("max_turns must be 1..%d" % ar.MAX_TURNS)
    texts = [role["purpose"]] + [e["description"] for e in role["success_evidence"]] + [i["kind"] for i in role["inputs_required"]]
    if not all(map(_plain, texts)):
        raise ValueError("role: text must be single printable lines")
    data = _render(role, max_turns, registry)
    path = _check_dir(out_dir, allow_config_dir, config_dirs)
    name = role["role_id"] + ".md"
    if os.path.basename(name) != name:
        raise ValueError("role: the file name must be a plain basename")
    dfd = _open_dir(path)
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dfd)
        try:
            while data:
                data = data[os.write(fd, data):]
        except BaseException:
            os.unlink(name, dir_fd=dfd)
            raise
        finally:
            os.close(fd)
    finally:
        os.close(dfd)
    return os.path.join(path, name)
