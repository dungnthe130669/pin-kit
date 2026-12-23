#!/usr/bin/env python3
"""B13 S1b probe (docs/autonomy/B13-S1-DECISIONS.md "S1b"): the maintainer probe on <private-sha> replayed through the REAL gate, plus the two maintainer cases.

A temp workdir with a repository at its top, the git config environment pinned to empty temp files, tool `mcp__kit__bsh`, profile
`write_worktree`, grants shell_read_only + shell_write_worktree + write_workdir. Every row must carry `permission_edit` and must not be
`allow` (before S1b, the first four were `allow within_policy`). Prints one line per row; exit 0 only when every row is green.
Synthetic only: nothing outside the temp dir is read or written, nothing is executed (no subprocess), the host's git config is not read
(the deployment check runs on the installation tree's real facts with the host ancestors neutralised, as in the test suite).

Usage: scripts/bsh_gitdir_probe.py"""
import os, sys
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [KIT, os.path.join(KIT, "tests")]
import _deploy  # noqa: E402,F401
from test_b0b_review import Box, call  # noqa: E402
from test_gitdir import mkgitdir, put  # noqa: E402
from test_gitdir_s1c2 import git_env  # noqa: E402

GRANTS = {"shell_read_only", "shell_write_worktree", "write_workdir"}
ROWS = (["mv", "-n", "-T", "x", ".git/hooks/pre-commit"], ["mv", "-n", "-T", ".git/hooks", "h2"],
        ["mv", "-n", "-T", "x", ".GIT/hooks/pre-commit"], ["mkdir", ".git/hooks2"],          # the maintainer probe (<private-sha>)
        ["mv", "-n", "-T", ".git/config", "c2"], ["mv", "-n", "-T", "x", "docs/.git/config"])   # the maintainer cases


def run():
    """-> [(argv, outcome, reason_code, capabilities)] from autonomy_gate.decide()."""
    b = Box()
    try:
        wd = os.path.realpath(b.wd)
        g = os.path.join(os.path.realpath(b.root), "gitconfig")
        open(g, "w").close()
        with git_env(GIT_CONFIG_GLOBAL=g, HOME=os.path.join(os.path.realpath(b.root), "home")):
            mkgitdir(wd, ".git", bare=False)
            mkgitdir(wd, "docs/.git", bare=False)
            put(wd, "x", "payload\n")
            out = []
            for av in ROWS:
                d = b.decide(call("mcp__kit__bsh", {"profile": "write_worktree", "argv": list(av)}), GRANTS)
                out.append((av, d["outcome"], d["reason_code"], list(d["capabilities"] or ())))
            return out
    finally:
        b.cleanup()


def main():
    bad = 0
    for av, o, rc, caps in run():
        ok = "permission_edit" in caps and o != "allow"
        bad += not ok
        print("%s %-40s %s %s %s" % ("GREEN" if ok else "RED  ", " ".join(av), o, rc, ",".join(caps)))
    print("probe: %s" % ("green" if not bad else "%d red row(s)" % bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
