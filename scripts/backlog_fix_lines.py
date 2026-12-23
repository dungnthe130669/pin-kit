#!/usr/bin/env python3
"""Propose updated line numbers for docs/BACKLOG.md `source` cells whose anchor has moved.

Usage: scripts/backlog_fix_lines.py [--write]
Without --write it prints a diff-style proposal and exits 1 if any cell would change; with --write it edits the file.
A reference whose anchor is not found anywhere is reported and left alone (edit the anchor by hand)."""
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tests.test_backlog import BACKLOG, COLUMNS, fix_cell, rows, source_problems  # noqa: E402


def main(argv):
    write = "--write" in argv
    lines = open(BACKLOG, encoding="utf-8").read().split("\n")
    changed = unresolved = 0
    for n, cells in rows("\n".join(lines)):
        old = cells[COLUMNS.index("source")]
        new = fix_cell(old)
        if new != old:
            changed += 1
            print("%s (line %d)\n  - %s\n  + %s" % (cells[0], n, old, new))
            lines[n - 1] = lines[n - 1].replace("| %s |" % old, "| %s |" % new, 1)
        for p in source_problems(new):
            unresolved += 1
            print("%s: UNRESOLVED %s" % (cells[0], p))
    if write and changed:
        open(BACKLOG, "w", encoding="utf-8").write("\n".join(lines))
    print("%d cell(s) %s, %d unresolved" % (changed, "rewritten" if write else "would change", unresolved))
    return 1 if (unresolved or (changed and not write)) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
