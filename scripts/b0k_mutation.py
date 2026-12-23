#!/usr/bin/env python3
"""Mutation run for review pass 9 of the autonomy gate (docs/autonomy/B0K-DECISIONS.md "Mutation results").

Each mutant is ONE textual change (the old text must occur exactly once, else BADPATCH), applied alone to a fresh copy of the kit at
--src (default: this checkout; tracked + untracked files, no .git) under a temp dir. The 11 gate modules below run on the copy. A
mutant is KILLED when a non-documentation test fails, SURVIVED when everything passes. Synthetic only: no network, nothing outside
the temp dir is written.

Usage: scripts/b0k_mutation.py [--src DIR] [--jobs N] [ID ...]      (no ID: every mutant)"""
import os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

P, G = "core/autonomy_policy.py", "core/autonomy_gate.py"
M = {
    # review pass 9 survivors (R9 numbering) and the R9 fix itself (M18: removing it must now be killed)
    "M11_eperm_dropped": (P, "        if e.errno in (errno.EACCES, errno.EPERM):", "        if e.errno in (errno.EACCES,):"),
    "M16_list_always_outward_prunes": (P, "            pr = pr if _outward(t, allowed) else _pruner_outward(pr, allowed)",
                                       "            pr = _pruner_outward(pr, allowed)"),
    "M17_inside_from_lexical_target_only": (P, "    inside = all(any(_within(x, r) for r in allowed) for x in names)",
                                            "    inside = all(any(_within(x, r) for r in allowed) for x in tops[:1])"),
    "M18_nlink_check_removed_from_short_circuit": (P, "and real in reals and not _multiply_linked(real):", "and real in reals:"),
    "M13_openers_max_1": (P, "_OPENERS_MAX = 4", "_OPENERS_MAX = 1"),
    # B0K #1
    "k1b_search_reals_records_directories": (P, "                if os.path.isfile(real):\n                    reals.add(real)",
                                             "                if True:\n                    reals.add(real)"),
    # B0K #2
    "k2a_empty_remainder_not_closed": (P, "    if opened and (not v or v.startswith(_COMMENT_START)):",
                                       "    if opened and v.startswith(_COMMENT_START):"),
    "k2b_comment_remainder_not_closed": (P, "    if opened and (not v or v.startswith(_COMMENT_START)):", "    if opened and not v:"),
    "k2c_too_many_openers_open": (P, "            return True                                # B0K #2: more openers",
                                  "            return False                               # B0K #2: more openers"),
    "k2d_brace_not_an_opener": (P, '        if g or v.startswith("{"):', "        if g:"),
    "k2e_go_composite_not_an_opener": (P, '        if g or v.startswith("{"):', '        if v.startswith("{"):'),
    "k2f_implicit_concatenation_ignored": (P, '        if _LIT_START.match(v[lit[1]:].lstrip(" \\t")):', "        if False:"),
    "k2g_escaped_triple_close_accepted": (P, '            if j < 0 or v[j - 1] == "\\\\":', "            if j < 0:"),
    "k2h_empty_braces_count_long": (P, '            return not v[g.end() if g else 1:].lstrip(" \\t").startswith("}")',
                                    "            return True"),
    # B0K #7
    "k7a_unreadable_counted_as_secret": (P, '            return "unreadable"', '            return "secret"'),
    "k7b_outside_counted_as_secret": (P, '                klass.setdefault(p, "outside")', '                klass.setdefault(p, "secret")'),
    "k7c_question_without_classes": (G, '(len(a["excludes"]), why))', '(len(a["excludes"]), ""))'),
}
MODS = ["tests.test_b0b_review", "tests.test_b0c_review", "tests.test_b0d_review", "tests.test_b0e_review", "tests.test_b0f_review",
        "tests.test_b0g_review", "tests.test_b0h_review", "tests.test_b0i_review", "tests.test_b0k_review", "tests.test_autonomy_gate",
        "tests.test_autonomy_schemas"]


def _copy(src, dst):
    files = subprocess.run(["git", "-C", src, "ls-files", "-co", "--exclude-standard", "-z"], capture_output=True, check=True).stdout
    for rel in filter(None, files.decode().split("\0")):
        s = os.path.join(src, rel)
        if os.path.isfile(s) and not os.path.islink(s):
            os.makedirs(os.path.dirname(os.path.join(dst, rel)), exist_ok=True)
            shutil.copy2(s, os.path.join(dst, rel))


def one(mid, src, base):
    f, old, new = M[mid]
    dst = os.path.join(base, mid)
    _copy(src, dst)
    try:
        path = os.path.join(dst, f)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        if text.count(old) != 1:
            return "%s BADPATCH count=%d" % (mid, text.count(old))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "unittest"] + MODS, cwd=dst, capture_output=True, text=True, timeout=1800)
        tail = r.stderr.strip().splitlines()
        fails = sorted({ln.split(" (")[0].split(": ", 1)[1] + " " + ln.split("(")[1].split(")")[0].rsplit(".", 2)[-2]
                        for ln in tail if ln.startswith(("FAIL:", "ERROR:"))})
        nondoc = [x for x in fails if "Docs" not in x]
        verdict = "KILLED" if nondoc else ("SURVIVED" if r.returncode == 0 else "DOC-ONLY")
        return "%s %s %s\n%s" % (mid, verdict, tail[-1] if tail else "", "\n".join("    " + x for x in fails[:6]))
    finally:
        shutil.rmtree(dst, ignore_errors=True)


def main(argv):
    src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    jobs, ids, i = 6, [], 0
    while i < len(argv):
        if argv[i] in ("--src", "--jobs"):
            src, jobs = (os.path.realpath(argv[i + 1]), jobs) if argv[i] == "--src" else (src, int(argv[i + 1]))
            i += 2
            continue
        ids.append(argv[i])
        i += 1
    unknown = [x for x in ids if x not in M]
    if unknown:
        print("unknown mutant(s): %s" % " ".join(unknown))
        return 2
    base = tempfile.mkdtemp(prefix="b0k-mut-")
    try:
        with ThreadPoolExecutor(jobs) as ex:
            res = list(ex.map(lambda m: one(m, src, base), ids or list(M)))
    finally:
        shutil.rmtree(base, ignore_errors=True)
    for line in res:
        print(line, flush=True)
    surv = [x.split()[0] for x in res if " KILLED " not in x]
    print("\n%d mutant(s), %d KILLED, not killed: %s" % (len(res), len(res) - len(surv), " ".join(surv) or "none"))
    return 1 if surv else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
