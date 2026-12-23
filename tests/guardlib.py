"""AST lints behind tests/test_guards.py (engineering guards (b), (c), (d), docs/ENGINEERING-GUARDS.md). Pure functions of (source, rel path).

Allowlists are keyed (file, enclosing function) -> reason: never a whole file. A lint hit is identified as "<file>:<line> <what> in <function>"
and exempt only when (file, function) is allowlisted for THAT lint; tests also fail on an allowlist entry that exempts nothing (stale)."""
import ast
import glob
import os

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCOPE_DIRS = ("core", "adapters", "bin", "providers")


def py_files(*dirs):
    """Recursive: every *.py under each dir (subpackages included) plus every extension-less script under bin/."""
    out = set()
    for d in dirs:
        root = os.path.join(KIT, d)
        for dp, _dn, fn in os.walk(root):
            if "__pycache__" in dp:
                continue
            for f in fn:
                p = os.path.join(dp, f)
                if f.endswith(".py") or (d == "bin" and "." not in f):
                    out.add(p)
    return sorted(out)


def rel(p):
    return os.path.relpath(p, KIT)


def _walk(tree):
    """Yield (node, enclosing function name or '<module>')."""
    stack = []

    def visit(node):
        pushed = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        if pushed:
            stack.append(node.name)
        yield node, (stack[-1] if stack else "<module>")
        for c in ast.iter_child_nodes(node):
            yield from visit(c)
        if pushed:
            stack.pop()
    yield from visit(tree)


def _names(expr):
    """Every identifier / attribute name inside an expression (for os.open flag analysis)."""
    out = set()
    for n in ast.walk(expr):
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Attribute):
            out.add(n.attr)
    return out


def _mode_arg(call, pos):
    for kw in call.keywords:
        if kw.arg == "mode":
            return kw.value
    return call.args[pos] if len(call.args) > pos else None


def _bad_mode(m):
    """-> description or None. A mode is acceptable iff it is a literal str with no w/x/+ (r, rb, a, ab ...); anything dynamic is not."""
    if m is None:
        return None
    if isinstance(m, ast.Constant) and isinstance(m.value, str):
        return "mode %r" % m.value if any(c in m.value for c in "wx+") else None
    return "non-literal mode"


def write_hits(src, relp):
    """Non-atomic / truncating writes: builtin open / io.open / codecs.open / Path.open / os.fdopen with a w, x or + mode (or a dynamic mode,
    positional or keyword); os.open with O_TRUNC, or a writable flag set without O_APPEND/O_EXCL (or non-literal flags); .write_text/.write_bytes.
    A line carrying `stream-ok:` is a child-process output sink and is skipped."""
    lines = src.splitlines()
    out = []
    for n, fn in _walk(ast.parse(src)):
        if not isinstance(n, ast.Call):
            continue
        f, what = n.func, None
        if "stream-ok:" in lines[n.lineno - 1]:
            continue
        if isinstance(f, ast.Name) and f.id == "open":
            what = _bad_mode(_mode_arg(n, 1))
            what = "open() " + what if what else None
        elif isinstance(f, ast.Attribute) and f.attr == "open":
            recv = f.value.id if isinstance(f.value, ast.Name) else None
            if recv == "os":
                flags = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "flags"), None)
                names = _names(flags) if flags is not None else set()
                if flags is None or not any(x.startswith("O_") for x in names):
                    what = "os.open() with non-literal flags"
                elif "O_TRUNC" in names:
                    what = "os.open() O_TRUNC"
                elif names & {"O_WRONLY", "O_RDWR"} and not names & {"O_APPEND", "O_EXCL"}:
                    what = "os.open() writable without O_APPEND/O_EXCL"
            else:
                pos = 1 if recv in ("io", "codecs", "gzip", "bz2", "lzma", "tarfile", "zipfile") else 0     # Path(...).open(mode) vs io.open(path, mode)
                m = _bad_mode(_mode_arg(n, pos))
                what = ".open() " + m if m else None
        elif isinstance(f, ast.Attribute) and f.attr == "fdopen":
            m = _bad_mode(_mode_arg(n, 1))
            what = "fdopen() " + m if m else None
        elif isinstance(f, ast.Attribute) and f.attr in ("write_text", "write_bytes"):
            what = ".%s()" % f.attr
        if what:
            out.append((fn, "%s:%d %s in %s" % (relp, n.lineno, what, fn)))
    return out


def parse_hits(src, relp):
    """float()/int() of a non-constant (CLI/env/operator text must go through core.safety.parse_number/parse_int)."""
    out = []
    for n, fn in _walk(ast.parse(src)):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("float", "int"):
            a = n.args[0] if n.args else None
            if not isinstance(a, ast.Constant):
                out.append((fn, "%s:%d %s() in %s" % (relp, n.lineno, n.func.id, fn)))
    return out


def slice_hits(src, relp):
    """A truncating slice `[:N]` or `[0:N]` (no step, upper not a negative-style unary) not marked `# trunc-ok: <why>` on its line or the line above."""
    lines = src.splitlines()
    out = []
    for n, fn in _walk(ast.parse(src)):
        if not (isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice)):
            continue
        s = n.slice
        lower_zero = s.lower is None or (isinstance(s.lower, ast.Constant) and s.lower.value == 0 and not isinstance(s.lower.value, bool))
        if not (lower_zero and s.upper is not None and s.step is None):
            continue
        if isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute) and n.value.func.attr == "hexdigest":
            continue                                           # hash prefix, not a value truncation
        if isinstance(s.upper, ast.UnaryOp):
            continue                                           # [:-k] strips a suffix
        line = lines[n.lineno - 1]
        if "trunc-ok" in line or "trunc-ok" in lines[max(0, n.lineno - 2)]:
            continue
        out.append((fn, "%s:%d %s in %s" % (relp, n.lineno, ast.unparse(n)[:60], fn)))
    return out


def apply_allow(hits, relp, allow):
    """-> (violations, used allowlist keys). A hit is exempt iff (relp, function) is in `allow`."""
    bad, used = [], set()
    for fn, msg in hits:
        if (relp, fn) in allow:
            used.add((relp, fn))
        else:
            bad.append(msg)
    return bad, used
