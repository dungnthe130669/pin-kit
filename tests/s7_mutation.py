#!/usr/bin/env python3
"""Mutation run for B13 S7 part 1, the offline Bash mapper (core/shadow_bash_map.py and its block in core/shadow_replay.py), and for the
replay's content guard (AUT-77: core/shadow_fsguard.py and its use in the replay and the mapper). Mutant ids M1-M22 are the rows of the
design's mutant table; G1-G17 are the guard's. Each mutant is a list of textual changes (each old text must occur exactly once, else
BADPATCH) applied to a fresh copy of the kit under a temp dir; tests/test_shadow_bash_map.py (M) or tests/test_shadow_fsguard.py (G, or the
module named with the mutant) runs on the copy, under a 4 GiB address-space limit and a timeout. KILLED when it fails or times out,
SURVIVED when it passes. Synthetic only: nothing outside the temp dir is written.

    python3 tests/s7_mutation.py [M1 ...]"""
import os
import resource
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B, R, G = "core/shadow_bash_map.py", "core/shadow_replay.py", "core/shadow_fsguard.py"
FSG = "tests.test_shadow_fsguard"

M = {
    "M1": [(B, "        elif c in \"'\\\"\":\n            state, quoted, word = c, True, word or \"\"\n", "")],
    "M2": [(B, '_REFUSED_OUT = frozenset("$`', '_REFUSED_OUT = frozenset("`'), (B, '_REFUSED_DQ = frozenset("$`', '_REFUSED_DQ = frozenset("`')],
    "M3": [(B, 'if k == "op" and t in ("||", "&", "|&", ";;"):', 'if k == "op" and t in ("&", "|&", ";;"):'),
           (B, '_split(tokens, ("&&", ";", "\\n"))', '_split(tokens, ("&&", ";", "\\n", "||"))')],
    "M4": [(B, 'if k == "op" and t == "|":', 'if False:'), (B, '_split(tokens, ("&&", ";", "\\n"))', '_split(tokens, ("&&", ";", "\\n", "|"))')],
    "M5": [(B, '    while seg[-3:] in ([("fd", "2"), ("op", ">"), ("w", "/dev/null")], [("fd", "2"), ("op", ">&"), ("w", "1")]):',
            '    while len(seg) >= 3 and seg[-3][0] == "fd":')],
    "M6": [(B, '            out.append(_failed("env_prefix"))',
            '            out.append(_segment([t for _k, t in seg[1:]], env, cd))')],
    "M7": [(B, '    if any(s[0] == ("w", "cd") for s in segments):\n        return _e("cd_form")\n',
            '    segments = [s for s in segments if s[0] != ("w", "cd")]\n')],
    "M8": [(B, "        if _decide(env, {\"goal_id\": env[\"goal\"], \"tool\": \"mcp__kit__bsh\", \"args\": args}, bsh, seen):",
            "        if pol.bsh_match(words, prof, reg):")],
    "M9": [(B, "        if all(ok):", "        if True:")],
    "M10": [(B, "    for prof in BSH_PROFILES_MAPPED:                       #", "    for prof in (() if name == \"ls\" else BSH_PROFILES_MAPPED):     #"),
            (B, 'TRANSLATORS = {"cat": _cat,', 'TRANSLATORS = {"ls": lambda w: [("Glob", {"path": ".", "pattern": "*"})], "cat": _cat,')],
    "M11": [(B, "    bad = next((s for s in segments if s.reason), None)\n    if bad:",
             "    bad = next((s for s in segments if s.reason), None)\n    if bad and not any(s.units for s in segments):")],
    "M12": [(B, '            return _Segment(("B",) * len(ok), None, None, frozenset())', '            return _Segment(("B",), None, None, frozenset())')],
    "M13": [(B, "    bad = next((s for s in segments if s.reason), None)\n    if bad:",
             "    bad = next((s for s in segments if s.reason), None)\n    if bad and not any(\"D\" in s.units for s in segments):")],
    "M14": [(B, '    return _failed("unknown_executable")', '    return _failed(name)')],
    "M15": [(R, "        first = first_word(cmd)\n", "        first = cmd.split()[0] if isinstance(cmd, str) and cmd.split() else \"other\"\n")],
    "M16": [(R, '    if dec["reason_code"] != "outside_grant":\n        st["not_in_population"] += 1\n        return\n    from', '    from')],
    "M17": [(B, '            return _e("pipeline", pipe_filter=_pipe_filter(tokens, env))',
             '            if _pipe_filter(tokens, env):\n                return Result("C", None, None, frozenset(), False, False)\n'
             '            return _e("pipeline")')],
    "M18": [(B, '    name, seen = words[0], []\n',
             '    words = [posixpath.relpath(w, cwd) if cwd and w.startswith(cwd + "/") else w for w in words]\n    name, seen = words[0], []\n')],
    "M19": [(B, "        if _decide(env, {\"goal_id\": env[\"goal\"], \"tool\": \"mcp__kit__bsh\", \"args\": args}, bsh, seen):",
             "        if words[:2] in ([\"git\", \"status\"], [\"git\", \"diff\"]) or words[0] in (\"ls\", \"wc\") or "
             "_decide(env, {\"goal_id\": env[\"goal\"], \"tool\": \"mcp__kit__bsh\", \"args\": args}, bsh, seen):")],
    "M20": [(R, '        assert set(raw) <= set(keys), "bash_coverage has an unknown key"\n', ""),
            (R, '        assert set(st["by_first_word"]) <= set(words), "bash_coverage has an unknown first word"\n', ""),
            (R, '        assert sum(cls.values()) == st["population"], "bash_coverage classes != population"\n', ""),
            (R, '        assert sum(why.values()) == cls["E"], "bash_coverage reasons != E"\n', ""),
            (R, '        assert sum(a.values()) == cls["A"], "bash_coverage bsh profiles != A"\n', ""),
            (R, '        assert all(sum(r[c] for r in rows.values()) == cls[c] for c in bm.CLASSES), "bash_coverage first words != classes"\n', "")],
    "M21": [(B, '    while seg[-3:] in ([("fd", "2"), ("op", ">"), ("w", "/dev/null")], [("fd", "2"), ("op", ">&"), ("w", "1")]):\n'
                '        seg, stripped = seg[:-3], True\n',
             '    for i in range(len(seg) - 3, -1, -1):\n'
             '        if seg[i:i + 3] in ([("fd", "2"), ("op", ">"), ("w", "/dev/null")], [("fd", "2"), ("op", ">&"), ("w", "1")]):\n'
             '            seg, stripped = seg[:i] + seg[i + 3:], True\n')],
    "M22": [(B, "def _find(words):\n", "def _find(words):\n    if words[1:3] == [\"-maxdepth\", \"1\"]:\n        words = words[:1] + words[3:]\n")],
    # AUT-77 content guard
    "G1": [(G, '    p = posixpath.normpath(p if p.startswith("/") else posixpath.join(os.getcwd(), p))\n',
            '    p = p if p.startswith("/") else posixpath.join(os.getcwd(), p)\n')],
    "G2": [(G, '    return "/" + p.lstrip("/")\n', '    return p\n')],
    "G3": [(G, '        return TRAVERSE if n in self.ancestors else None', '        return READ if n in self.ancestors else None')],
    "G4": [(G, '        return posixpath.join(os.path.realpath(head), *rest) if rest else os.path.realpath(head)', '        return os.path.realpath(n)')],
    "G5": [(G, '        g.unknown += 1\n        raise AttributeError("shadow replay: an os attribute', '        return getattr(inner, name)\n        raise AttributeError("shadow replay: an os attribute')],
    "G6": [(G, '            if isinstance(path, int):\n                return                                    # an fd',
            '            if True:\n                return                                    # an fd')],
    "G7": [(G, '_REFUSE = ("subprocess.Popen", ', '_REFUSE = ("not-an-event", ')],
    "G8": [(G, '            m.open = self.open\n', '')],
    "G9": [(R, '    return "/" + v.lstrip("/") if isinstance(v, str) and v.startswith("//") else v', '    return v')],
    "G10": [(B, '"argv": [sr.one_root(w) for w in words]}', '"argv": words}')],
    "G11": [(R, '                    with phase():                  # AUT-77', '                    with contextlib.nullcontext():  # AUT-77')],
    "G12": [(G, '        if dir_fd is not None:\n            base = self._fds.get(dir_fd)', '        if False:\n            base = self._fds.get(dir_fd)')],
    "G13": [(R, '    g.install(suspend=() if classification_only else ((pol, "deployment_check"),))', '    g.install()')],
    "G14": [(G, '        while self._saved:', '        while False:')],
    "G15": [(G, '(k == TRAVERSE and what in ("meta", "dir"))):', '(k == TRAVERSE)):')],
    "G16": ([(G, '    os.fsencode(p)                    # a path', '    pass                              # a path')],
            ["tests.test_shadow_replay.GateCauseBreakdown"]),
    "G17": [(G, '        ok = k == RW or (k == READ and what != "write") or (k == TRAVERSE and what in ("meta", "list", "dir"))',
             '        ok = k is not None')],
}


def _copy(dst):
    files = subprocess.run(["git", "-C", KIT, "ls-files", "-co", "--exclude-standard", "-z"], capture_output=True, check=True).stdout
    for rel in filter(None, files.decode().split("\0")):
        s = os.path.join(KIT, rel)
        if os.path.isfile(s) and not os.path.islink(s):
            os.makedirs(os.path.dirname(os.path.join(dst, rel)), exist_ok=True)
            shutil.copy2(s, os.path.join(dst, rel))


def one(mid, base):
    dst = os.path.join(base, mid)
    _copy(dst)
    changes, modules = M[mid] if isinstance(M[mid], tuple) else (M[mid], [FSG if mid.startswith("G") else "tests.test_shadow_bash_map"])
    for f, old, new in changes:
        path = os.path.join(dst, f)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        if text.count(old) != 1:
            return "%s BADPATCH count=%d (%s)" % (mid, text.count(old), f)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old, new))
    try:
        p = subprocess.run([sys.executable, "-m", "unittest"] + modules, cwd=dst, capture_output=True, text=True, timeout=900,
                           preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30)))
    except subprocess.TimeoutExpired:
        return "%s KILLED (timeout)" % mid
    failed = sorted({ln.split("(")[0].split(None, 1)[1].strip() for ln in p.stderr.splitlines() if ln.startswith(("FAIL: ", "ERROR: "))})
    if p.returncode == 0:
        return "%s SURVIVED" % mid
    return "%s KILLED (%s)" % (mid, ", ".join(failed))


def main(argv):
    unknown = [x for x in argv if x not in M]
    if unknown:
        print("unknown mutant(s): %s" % " ".join(unknown))
        return 2
    base = tempfile.mkdtemp(prefix="s7-mut-")
    try:
        with ThreadPoolExecutor(2) as ex:
            res = list(ex.map(lambda m: one(m, base), argv or list(M)))
    finally:
        shutil.rmtree(base, ignore_errors=True)
    for line in res:
        print(line, flush=True)
    alive = [x.split()[0] for x in res if " KILLED " not in x]
    print("\n%d mutant(s), %d KILLED, not killed: %s" % (len(res), len(res) - len(alive), ", ".join(alive) or "none"))
    return 1 if alive else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
