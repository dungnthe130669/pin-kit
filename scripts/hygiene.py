#!/usr/bin/env python3
"""Hygiene gate: NO tracked file may contain a deny-listed term or a secret-like string.
Deny-list: hygiene-deny.txt (one case-insensitive regex per line; `#` comments) holds only GENERIC rules. A deployment
adds its own private names (people, hosts, internal projects) in an optional extra list kept OUTSIDE the repo:
$PINKIT_HYGIENE_DENY (path; must exist if set), else ~/.config/pin-kit/hygiene-deny.local.txt if present. Same format.
Exceptions live in either file as `allow <path> <regex>` lines: that regex is removed from that one file before
scanning (documented compat only).
Scans ALL files tracked by git (falls back to a directory walk). Prints file:line + rule only, never the matched text.
Exit 1 on any hit."""
import os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRETS = [("secret-sk", re.compile(r"\bsk-[A-Za-z0-9_-]{12,}")),
           ("secret-aws", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
           ("secret-gh", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
           ("secret-pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
           ("secret-assign", re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[=:]\s*['\"][A-Za-z0-9+/_-]{16,}['\"]"))]


def extra_deny_path(env=None):
    env = os.environ if env is None else env
    p = env.get("PINKIT_HYGIENE_DENY")
    if p:
        return os.path.expanduser(p)
    home = env.get("HOME") or os.path.expanduser("~")
    p = os.path.join(home, ".config", "pin-kit", "hygiene-deny.local.txt")
    return p if os.path.isfile(p) else None


def load_deny(root, env=None):
    deny, allow = [], {}
    paths = [os.path.join(root, "hygiene-deny.txt")]
    extra = extra_deny_path(env)
    if extra:
        paths.append(extra)  # explicitly named via env and missing -> FileNotFoundError (never a silent pass)
    lines = []
    for p in paths:
        lines += open(p).read().splitlines()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("allow "):
            _, path, rx = line.split(None, 2)
            allow.setdefault(path, []).append(re.compile(rx))
        else:
            deny.append(line)
    return re.compile("|".join(deny), re.I), allow


def tracked(root):
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-co", "--exclude-standard"], capture_output=True, text=True, check=True).stdout
        return [f for f in out.splitlines() if os.path.exists(os.path.join(root, f))]
    except Exception:
        return [os.path.relpath(os.path.join(dp, f), root) for dp, _, fs in os.walk(root) if ".git" not in dp for f in fs]


def scan(root=ROOT, files=None, env=None):
    rx, allow = load_deny(root, env)
    hits = []
    for rel in (files if files is not None else tracked(root)):
        try:
            data = open(os.path.join(root, rel), "rb").read()
        except OSError:
            continue
        if b"\0" in data:
            continue
        for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            for a in allow.get(rel, ()):
                line = a.sub("", line)
            if rx.search(line):
                hits.append((rel, i, "deny-list"))
            for rule, srx in SECRETS:
                if srx.search(line):
                    hits.append((rel, i, rule))
    # path names are scanned too
    for rel in (files if files is not None else tracked(root)):
        if rx.search(rel):
            hits.append((rel, 0, "deny-list-path"))
    return hits


if __name__ == "__main__":
    extra = extra_deny_path()
    print("hygiene: extra deny-list %s" % ("loaded (path not shown)" if extra else "none"))
    h = scan()
    for f, i, r in h:
        print("%s:%d: %s" % (f, i, r))
    print("hygiene: %d hit(s)" % len(h))
    sys.exit(1 if h else 0)
