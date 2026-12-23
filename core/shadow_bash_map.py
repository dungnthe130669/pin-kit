"""B13 S7 part 1: the offline Bash mapper of the shadow replay (docs/autonomy/SHADOW-MEASURE.md 6.6, SHADOW-DECISIONS.md S14).

Lexes a recorded `Bash` command conservatively, turns each simple command into a candidate bounded-shell call or typed Read/Grep/Glob call
and asks PRODUCTION `autonomy_gate.decide()` about each one (read-only: empty gate state, nothing logged). It holds no argv rule, operand
pattern, protected pattern or credential pattern. Nothing is executed. Only members of closed sets leave this module: no field of a result
is built from the input text, and anything that cannot be lexed or mapped with certainty is class E."""
import collections
import posixpath
import re
import unicodedata

from core import autonomy_gate, autonomy_policy as pol, safety, shadow_replay as sr

CLASSES = ("A", "B", "C", "D", "E")
E_REASONS = ("malformed", "syntax_unsupported", "redirect", "pipeline", "conditional_or_background", "cd_form", "too_many_segments",
             "env_prefix", "gate_error", "absolute_or_home_operand", "not_within_policy", "rule_no_match", "unknown_executable")
BSH_PROFILES_MAPPED = pol.BSH_PROFILES[:2]            # trunc-ok: closed tuple; build_test is never a candidate
MAX_COMMAND_BYTES = 16384
MAX_SEGMENTS = 8
DEFINITION = ("estimate only; denied outside_grant Bash calls mapped to bounded-shell, Read, Grep and Glob calls, classes A-E as in "
              "SHADOW-MEASURE.md 6.6; path-only (targets re-rooted under an empty root, runner refusals not modelled); D is a lexical "
              "shape, not a production decision; counts only")

Result = collections.namedtuple("Result", "cls reason bsh_profile blocked stripped pipe_filter")

# ------------------------------------------------------------------ lexer
_OPERATORS = ("<<<", "<<", "&&", "||", ";;", "|&", ">>", ">&", "&>", ">|", "&", "|", ";", "<", ">")   # longest first
_REFUSED_OUT = frozenset("$`\\(){}*?[]~!#")
_REFUSED_DQ = frozenset("$`\\!\n\r")
_FD = re.compile(r"[0-9]+\Z")


class _Refused(Exception):
    pass


def lex(cmd):
    """-> [(kind, text)], kind `w` (a word, quotes removed), `op` (an operator, `\\n` included) or `fd` (unquoted digits glued to `>`).
    Raises _Refused for anything with an expansion, escape, group, comment, heredoc or unterminated quote."""
    out, word, quoted, state, i = [], None, False, None, 0

    def flush():
        if word is not None:
            out.append(("w", word))
    while i < len(cmd):
        c = cmd[i]
        control = c != "\t" and unicodedata.category(c) == "Cc"
        if c == "\0":
            raise _Refused()
        if state:
            if c == state:
                state = None
            elif (state == "'" and control) or (state == '"' and c in _REFUSED_DQ):
                raise _Refused()
            else:
                word += c
        elif c in "'\"":
            state, quoted, word = c, True, word or ""
        elif c in " \t\n":
            flush()
            word, quoted = None, False
            if c == "\n":
                out.append(("op", c))
        elif c in _REFUSED_OUT or control:
            raise _Refused()
        elif c in "&|;<>":
            op = next(o for o in _OPERATORS if cmd.startswith(o, i))
            if op in ("<<", "<<<"):
                raise _Refused()
            if op[0] == ">" and word is not None and not quoted and _FD.match(word):
                out.append(("fd", word))
            else:
                flush()
            word, quoted = None, False
            out.append(("op", op))
            i += len(op)
            continue
        else:
            word = (word or "") + c
        i += 1
    if state:
        raise _Refused()
    flush()
    return out


# ------------------------------------------------------------------ translators (B): translation grammars, never capability rules
_CONTEXT = {"-A": "int", "-B": "int", "-C": "int"}
_GREP = dict({f: None for f in ("-n", "-i", "-r", "-l", "-c", "-E")}, **_CONTEXT)
_RG = dict({f: None for f in ("-n", "-i", "-l", "-c")}, **_CONTEXT)


def _parse(words, flags):
    """`words` (after the executable) through the PRODUCTION parser -> ({flag: value or True}, operands) or None."""
    m = pol.match_argv(words, {"flags": flags, "forbidden": {}, "operands": "paths"}, lambda *a: True, False)
    if m is None:
        return None
    ops = m["operands"]
    head = words[:words.index("--")] if m["split"] is not None else words[:len(words) - len(ops)]  # trunc-ok: argv split into flags and operands, nothing dropped from output
    seen, it = {}, iter(head)                   # read back the values of flags the production parser has already accepted
    for w in it:
        for j in range(1, len(w)):
            f = "-" + w[j]
            if flags[f] is None:
                seen[f] = True
                continue
            seen[f] = w[j + 1:] or next(it)
            break
    return seen, ops


def _is_path(w):
    return not w.startswith("-")


def _cat(words):
    p = _parse(words, {})
    if p and p[1] and all(map(_is_path, p[1])):
        return [("Read", {"file_path": w}) for w in p[1]]
    return None


def _head_tail(words):
    p = _parse(words, {"-n": "int"})
    if p and len(p[1]) == 1 and _is_path(p[1][0]):
        return [("Read", {"file_path": p[1][0]})]
    return None


def _search(words, flags, needs_r):
    p = _parse(words, flags)
    if not p or not p[1]:
        return None
    seen, (pattern, paths) = p[0], (p[1][0], p[1][1:])
    if ("-l" in seen and "-c" in seen) or (not paths and needs_r and "-r" not in seen) or not all(map(_is_path, paths)):
        return None
    args = {"pattern": pattern, "output_mode": "files_with_matches" if "-l" in seen else "count" if "-c" in seen else "content"}
    args.update({f: True for f in ("-i", "-n") if f in seen})
    args.update({f: safety.parse_int(seen[f], "a grep context flag") for f in _CONTEXT if f in seen})
    return [("Grep", dict(args, path=x)) for x in paths] or [("Grep", args)]


def _find(words):
    if len(words) == 3 and words[1] == "-name":
        name = words[2]
    elif len(words) == 5 and words[1:4] == ["-type", "f", "-name"]:
        name = words[4]
    elif len(words) == 5 and words[1] == "-name" and words[3:] == ["-type", "f"]:
        name = words[2]
    else:
        return None
    return [("Glob", {"path": words[0], "pattern": "**/" + name})] if _is_path(words[0]) else None


TRANSLATORS = {"cat": _cat, "head": _head_tail, "tail": _head_tail, "grep": lambda w: _search(w, _GREP, True),
               "rg": lambda w: _search(w, _RG, False), "find": _find}

# ------------------------------------------------------------------ build/test runner shapes (D), lexical only
_RUNNERS = (("pytest",), ("python", "-m", "pytest"), ("python3", "-m", "pytest"), ("python3", "-m", "unittest"), ("npm", "test"),
            ("npx", "jest"), ("npx", "vitest"), ("npx", "tsc"), ("yarn", "test"), ("yarn", "run"), ("pnpm", "test"), ("pnpm", "run"),
            ("cargo", "test"), ("cargo", "build"), ("cargo", "check"), ("go", "test"), ("go", "build"), ("go", "vet"))


def _is_runner(words):
    if words[0] == "make":
        return len(words) <= 4 and all(pol._BSH_TARGET.match(w) for w in words[1:])
    if words[:2] == ["npm", "run"]:  # trunc-ok: fixed-prefix comparison of argv
        return len(words) > 2
    return any(tuple(words[:len(r)]) == r for r in _RUNNERS)  # trunc-ok: fixed-prefix comparison of argv


# ------------------------------------------------------------------ one simple command
_Segment = collections.namedtuple("_Segment", "units reason bsh_profile blocked")   # units: tuple of "A"/"B"/"D"; reason set -> E


def _failed(reason, blocked=frozenset()):
    return _Segment((), reason, None, blocked)


def _decide(env, call, grants, seen):
    ctx = env["ctx"]
    d = autonomy_gate.decide(call, grants, env["reg"], {}, ctx)
    seen.append((d, grants))
    return d["outcome"] == "allow" and d["reason_code"] == "within_policy"


def _segment(words, env, cd):
    cwd, fs, reg = env["cwd"], env["fs"], env["reg"]
    name, seen = words[0], []
    known = isinstance(cwd, str) and cwd.startswith("/")
    grants = sr.grants_of(env["profile"], reg)
    for prof in BSH_PROFILES_MAPPED:                       # A: the executable sets are disjoint, so at most one profile is tried
        if name not in pol.BSH_EXECUTABLES[prof]:
            continue
        args = {"profile": prof, "argv": [sr.one_root(w) for w in words]}     # AUT-77: a leading `//` loops production
        if cd is not None:
            if not cd.startswith("/"):
                args["cwd"] = cd
            elif known:
                args["cwd"] = posixpath.relpath(posixpath.normpath(cd), posixpath.normpath(cwd))
            else:
                return _failed("cd_form")
        bsh = grants | {"shell_read_only"} | ({"shell_write_worktree"} if "write_workdir" in grants else set())
        if _decide(env, {"goal_id": env["goal"], "tool": "mcp__kit__bsh", "args": args}, bsh, seen):
            return _Segment(("A",), None, prof, frozenset())
    calls = TRANSLATORS[name](words[1:]) if name in TRANSLATORS else None
    if calls:
        if cd is None:
            base = sr.rebase(cwd, fs) if isinstance(cwd, str) and cwd else fs
        elif known or cd.startswith("/"):
            base = sr.rebase(posixpath.normpath(posixpath.join(cwd if known else "/", cd)), fs)
        else:
            base = posixpath.normpath(posixpath.join(fs, cd))
        ok = [_decide(env, {"goal_id": env["goal"], "tool": tool, "cwd": base,
                            "args": {k: sr.rebase(v, fs) if k in sr.PATH_KEYS else v for k, v in args.items()}}, grants, seen)
              for tool, args in calls]
        if all(ok):
            return _Segment(("B",) * len(ok), None, None, frozenset())
    if _is_runner(words):
        return _Segment(("D",), None, None, frozenset())
    denied = [(d, g) for d, g in seen if d["reason_code"] != "within_policy"]
    if any(d["reason_code"] == "gate_error" for d, _g in denied):
        return _failed("gate_error")
    policy = [(d, g) for d, g in denied if d["reason_code"] != "no_capability"]
    if denied:
        d, g = (policy or denied)[0]
        blocked = frozenset(d["capabilities"]) - g
        if any(w.startswith(("/", "~")) for w in words[1:]):
            return _failed("absolute_or_home_operand", blocked)
        if policy:
            return _failed("not_within_policy", blocked)
    if name in TRANSLATORS or any(name in pol.BSH_EXECUTABLES[p] for p in BSH_PROFILES_MAPPED):
        return _failed("rule_no_match")
    return _failed("unknown_executable")


# ------------------------------------------------------------------ one command
def _check_result(r):
    assert r.cls in CLASSES, "bash map: class"
    assert (r.reason in E_REASONS) if r.cls == "E" else (r.reason is None), "bash map: reason"
    assert (r.bsh_profile in BSH_PROFILES_MAPPED) if r.cls == "A" else (r.bsh_profile is None), "bash map: profile"
    assert isinstance(r.blocked, frozenset) and all(isinstance(c, str) for c in r.blocked), "bash map: blocked"
    assert isinstance(r.stripped, bool) and isinstance(r.pipe_filter, bool), "bash map: flags"
    return r


def _e(reason, blocked=frozenset(), stripped=False, pipe_filter=False):
    return Result("E", reason, None, blocked, stripped, pipe_filter)


def _combine(segments, stripped):
    """Any E -> E with the first E segment's reason; else any D -> D; else one unit -> its class; else C."""
    bad = next((s for s in segments if s.reason), None)
    if bad:
        return _e(bad.reason, bad.blocked, stripped)
    units = [u for s in segments for u in s.units]
    cls = "D" if "D" in units else units[0] if len(units) == 1 else "C"
    return Result(cls, None, segments[0].bsh_profile if cls == "A" else None, frozenset(), stripped, False)


def classify_words(words, *, profile, reg, goal, cwd, fs, ctx, cd=None):
    """One simple command already split into words (a non-empty list) -> Result."""
    env = {"profile": profile, "reg": reg, "goal": goal, "cwd": cwd, "fs": fs, "ctx": ctx}
    return _check_result(_combine([_segment(words, env, cd)], False))


def _output_filter(words):
    """True when a later pipeline stage is a pure output filter of the closed list (diagnostic only)."""
    name = words[0]
    flags = {"head": {"-n": "int"}, "tail": {"-n": "int"}, "wc": {"-l": None}, "sort": dict.fromkeys(("-u", "-n", "-r")),
             "uniq": {"-c": None}, "grep": dict.fromkeys(("-v", "-i", "-E", "-c", "-n"))}.get(name)
    p = None if flags is None else _parse(words[1:], flags)
    if p is None or len(p[1]) != (1 if name == "grep" else 0):
        return False
    return name not in ("head", "tail", "wc") or bool(p[0])


def _split(tokens, ops):
    out = [[]]
    for t in tokens:
        if t[0] == "op" and t[1] in ops:
            out.append([])
        else:
            out[-1].append(t)
    return out


def _pipe_filter(tokens, env):
    if any(k == "fd" or (k == "op" and t != "|") for k, t in tokens):
        return False
    stages = [[t for _k, t in s] for s in _split(tokens, ("|",))]
    if not all(stages) or stages[0][0] == "cd":
        return False
    first = _segment(stages[0], env, None)
    return first.units in (("A",), ("B",)) and all(map(_output_filter, stages[1:]))


def _strip_redirects(seg):
    """Drop trailing `2>/dev/null` and `2>&1` groups -> (segment, whether one was dropped)."""
    stripped = False
    while seg[-3:] in ([("fd", "2"), ("op", ">"), ("w", "/dev/null")], [("fd", "2"), ("op", ">&"), ("w", "1")]):
        seg, stripped = seg[:-3], True
    return seg, stripped


def _classify(cmd, env):
    if not isinstance(cmd, str) or not cmd.strip():
        return _e("malformed")
    try:
        if len(cmd.encode("utf-8")) > MAX_COMMAND_BYTES:
            return _e("malformed")
    except UnicodeError:
        return _e("malformed")
    try:
        tokens = lex(cmd)
    except _Refused:
        return _e("syntax_unsupported")
    if tokens and tokens[-1] in (("op", ";"), ("op", "\n")):
        tokens = tokens[:-1]
    for k, t in tokens:
        if k == "op" and t == "|":
            return _e("pipeline", pipe_filter=_pipe_filter(tokens, env))
        if k == "op" and t in ("||", "&", "|&", ";;"):
            return _e("conditional_or_background")
    segments = _split(tokens, ("&&", ";", "\n"))
    if not all(segments):
        return _e("syntax_unsupported")
    cd = None
    first = segments[0]
    if len(first) == 2 and first[0] == ("w", "cd") and first[1][0] == "w" and first[1][1] and not first[1][1].startswith("-"):
        cd, segments = first[1][1], segments[1:]
    if any(s[0] == ("w", "cd") for s in segments):
        return _e("cd_form")
    if len(segments) > MAX_SEGMENTS:
        return _e("too_many_segments")
    if not segments:
        return _e("cd_form")
    out, stripped = [], False
    for seg in segments:
        seg, dropped = _strip_redirects(seg)
        stripped = stripped or dropped
        if any(k != "w" for k, _t in seg):
            out.append(_failed("redirect"))
        elif not seg:
            out.append(_failed("syntax_unsupported"))
        elif re.match(r"[A-Za-z_][A-Za-z0-9_]*=", seg[0][1]):
            out.append(_failed("env_prefix"))
        else:
            out.append(_segment([t for _k, t in seg], env, cd))
    return _combine(out, stripped)


def classify_bash(cmd, *, profile, reg, goal, cwd, fs, ctx):
    """One recorded command under replay grant profile `profile` -> Result (closed values only). `cwd` = the recorded working directory,
    `fs`/`ctx` = the replay's empty root and trusted context for that call. Never raises for any command; the text is never re-emitted."""
    env = {"profile": profile, "reg": reg, "goal": goal, "cwd": cwd, "fs": fs, "ctx": ctx}
    try:
        r = _classify(cmd, env)
    except Exception:  # noqa: BLE001 - fail closed, and the exception text (which may quote input) is dropped
        r = _e("gate_error")
    return _check_result(r)
