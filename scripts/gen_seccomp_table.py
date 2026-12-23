#!/usr/bin/env python3
"""Generate the pinned x86_64 syscall table of the B13 seccomp filter (docs/autonomy/B13-S2B-DECISIONS.md E1).

Usage: scripts/gen_seccomp_table.py HEADER [--source TEXT] (--out FILE | --check FILE)

HEADER is an x86_64 `asm/unistd_64.h` (Linux UAPI). Only `#define __NR_<name> <decimal>` lines are read; any other `#define __NR_` line
(an expression, extra spacing in the directive, a missing value), a duplicate name or number, a negative or non-decimal value, or no
entry at all is refused (exit 2), never skipped. The output is byte-deterministic: one `[nr, "name"]` per line,
sorted by number. `--check FILE` exits 1 when FILE differs from what HEADER would generate. The table is reviewed as code; its sha256
is the filter's `seccomp_rev`. Reads only the header; writes only --out."""
import json, re, sys

_DEF = re.compile(r"#define\s+__NR_([A-Za-z0-9_]+)\s+(\S+)\s*$")
_ANY_DEF = re.compile(r"#\s*define\s+__NR_")          # every such line must have the strict form above, else refused
_NAME = re.compile(r"[a-z_][a-z0-9_]{0,63}\Z")


class TableError(ValueError):
    pass


def parse_header(text):
    """-> [(nr, name)] sorted by number. Raises TableError on anything but a clean, unique, decimal table."""
    by_name, by_nr = {}, {}
    for line in text.splitlines():
        m = _DEF.match(line.strip())
        if not m:
            if _ANY_DEF.match(line.strip()):
                raise TableError("unsupported definition line: %s" % line.strip()[:80])
            continue
        name, val = m.group(1), m.group(2)
        if not _NAME.match(name) or not re.fullmatch(r"[0-9]{1,4}", val):
            raise TableError("unsupported definition: __NR_%s %s" % (name, val))
        nr = int(val)
        if name in by_name or nr in by_nr:
            raise TableError("duplicate name or number: __NR_%s %d" % (name, nr))
        by_name[name], by_nr[nr] = nr, name
    if not by_nr:
        raise TableError("no __NR_ definitions found")
    return sorted(by_nr.items())


def render(entries, source):
    """The table file's exact bytes (str)."""
    head = {"arch": "x86_64", "source": source, "max": entries[-1][0]}
    lines = ['{"arch": %s, "source": %s, "max": %d, "syscalls": [' % (json.dumps(head["arch"]), json.dumps(source), head["max"])]
    lines += ["  [%d, %s]%s" % (nr, json.dumps(name), "," if i < len(entries) - 1 else "") for i, (nr, name) in enumerate(entries)]
    lines.append("]}")
    return "\n".join(lines) + "\n"


def main(argv):
    if not argv or argv[0].startswith("-"):
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    header, source, out, check, i = argv[0], "asm/unistd_64.h, Linux UAPI 6.8 series", None, None, 1
    while i < len(argv):
        if argv[i] in ("--source", "--out", "--check") and i + 1 < len(argv):
            if argv[i] == "--source":
                source = argv[i + 1]
            elif argv[i] == "--out":
                out = argv[i + 1]
            else:
                check = argv[i + 1]
            i += 2
            continue
        print("unknown argument: %s" % argv[i], file=sys.stderr)
        return 2
    if (out is None) == (check is None):
        print("exactly one of --out / --check", file=sys.stderr)
        return 2
    try:
        with open(header, encoding="ascii") as f:
            text = render(parse_header(f.read()), source)
    except (OSError, UnicodeDecodeError, TableError) as e:
        print("refused: %s" % e, file=sys.stderr)
        return 2
    if check is not None:
        with open(check, encoding="ascii") as f:
            same = f.read() == text
        print("table %s" % ("matches" if same else "DIFFERS"))
        return 0 if same else 1
    with open(out, "w", encoding="ascii") as f:
        f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
