#!/usr/bin/env python3
"""Stdlib-only lint: py_compile every Python source (incl. extension-less bin/ scripts) + simple style rules.
Rules: no tabs, no trailing whitespace, file ends with exactly one newline, no bare `except:`, no `print(` left in
core/ modules (core returns data; CLIs print), no merge-conflict markers, every bin/ script has a python shebang (`#!/usr/bin/env python3`,
or `#!/usr/bin/env -S python3 -I` for a tool that must run isolated) and is executable. Exit 1 on any finding. Usage: python3 scripts/lint.py"""
import os, py_compile, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sources():
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-co", "--exclude-standard"], capture_output=True, text=True).stdout.split()
    for rel in out:
        p = os.path.join(ROOT, rel)
        if not os.path.isfile(p):
            continue
        if rel.endswith(".py"):
            yield rel, p
        elif rel.startswith("bin/"):
            yield rel, p


def main():
    bad = []
    tmp = tempfile.mkdtemp()
    for rel, p in sources():
        data = open(p, encoding="utf-8", errors="replace").read()
        try:
            py_compile.compile(p, cfile=os.path.join(tmp, "x.pyc"), doraise=True)
        except py_compile.PyCompileError as ex:
            bad.append("%s: does not compile: %s" % (rel, str(ex).strip().splitlines()[-1]))
            continue
        if rel.startswith("bin/"):
            if not (data.startswith("#!/usr/bin/env python3") or data.startswith("#!/usr/bin/env -S python3 -I\n")):
                bad.append("%s: missing python3 shebang" % rel)
            if not os.access(p, os.X_OK):
                bad.append("%s: not executable" % rel)
        if data and (not data.endswith("\n") or data.endswith("\n\n")):
            bad.append("%s: must end with exactly one newline" % rel)
        for i, line in enumerate(data.split("\n"), 1):
            if "\t" in line:
                bad.append("%s:%d: tab character" % (rel, i))
            if line != line.rstrip():
                bad.append("%s:%d: trailing whitespace" % (rel, i))
            if re.match(r"\s*except\s*:", line):
                bad.append("%s:%d: bare except" % (rel, i))
            if re.match(r"(<{7}|={7}|>{7})( |$)", line):
                bad.append("%s:%d: merge-conflict marker" % (rel, i))
            if rel.startswith("core/") and re.match(r"\s*print\(", line) and "file=" not in line and "_default" not in rel:
                bad.append("%s:%d: print( in core module" % (rel, i))
    for b in bad:
        print(b)
    print("lint: %d finding(s)" % len(bad))
    return 1 if bad else 0


sys.exit(main())
