"""docs/BACKLOG.md is the single outstanding-items table: every row must carry a source reference that resolves to a real,
non-empty line of a real file whose text contains the row's anchor (+-3 lines); ids are unique; severity/status come from closed sets; the two older lists point to it."""
import os, re, shutil, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKLOG = os.path.join(ROOT, "docs", "BACKLOG.md")
COLUMNS = ["id", "area", "item", "severity", "status", "blocker owner", "source", "closing evidence needed"]
SEVERITY = {"HIGH", "MED", "LOW"}
STATUS = {"open", "blocked-on-human", "blocked-on-other", "proposed"}
OWNERS = {"kit team", "host owner", "product owner"}
REF = re.compile(r'^`?([A-Za-z0-9_./-]+):(\d+)(?:-(\d+))?`?\s+"([^"]*)"$')
WINDOW = 3


def norm(t):
    return " ".join(t.split())


def rows(text=None):
    """(line_no, cells) for every data row of the table whose header is COLUMNS."""
    lines = (text if text is not None else open(BACKLOG, encoding="utf-8").read()).split("\n")
    out, in_table = [], False
    for n, line in enumerate(lines, 1):
        if not line.startswith("|"):
            in_table = False
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if [c.lower() for c in cells] == COLUMNS:
            in_table = True
            continue
        if in_table and not set(line.replace("|", "").strip()) <= set("-: "):
            out.append((n, cells))
    return out


def parse_cell(cell):
    """[(raw, match-or-None)] for each `path:line[-line] "anchor"` reference (separated by `;`)."""
    return [(p.strip(), REF.match(p.strip())) for p in cell.split(";") if p.strip()]


def _nearest(lines, anchor, target):
    hits = [i for i, l in enumerate(lines, 1) if anchor in norm(l)]
    return min(hits, key=lambda i: (abs(i - target), i)) if hits else None


def source_problems(cell, root=ROOT):
    """Problems with a source cell: one or more `path:line[-line] "anchor"` references separated by `;`.
    The anchor (whitespace-normalized) must appear on one of the lines a-WINDOW .. b+WINDOW."""
    bad = []
    parts = parse_cell(cell)
    if not parts:
        return ["empty source"]
    for raw, m in parts:
        if not m:
            bad.append('not a path:line "anchor" reference: %r' % raw)
            continue
        path, a, b, anchor = m.group(1), int(m.group(2)), int(m.group(3) or m.group(2)), norm(m.group(4))
        full = os.path.join(root, path)
        if not os.path.isfile(full):
            bad.append("no such file: %s" % path)
            continue
        if not anchor:
            bad.append("%s:%d-%d has an empty anchor" % (path, a, b))
            continue
        src = open(full, encoding="utf-8", errors="replace").read().split("\n")
        if a < 1 or b < a or b > len(src):
            bad.append("%s:%d-%d outside the file (%d lines)" % (path, a, b, len(src)))
            continue
        lo, hi = max(1, a - WINDOW), min(len(src), b + WINDOW)
        if any(anchor in norm(l) for l in src[lo - 1:hi]):
            continue
        near = _nearest(src, anchor, a)
        bad.append("%s:%d-%d anchor %r not within +-%d lines: %s" % (
            path, a, b, anchor, WINDOW,
            "nearest line %d" % near if near else "not found anywhere in the file"))
    return bad


def fix_cell(cell, root=ROOT):
    """Source cell with line numbers moved to where each anchor now sits (a range keeps its length).
    A reference whose anchor is already within the window, or is not found, is left as written."""
    out = []
    for raw, m in parse_cell(cell):
        if m and source_problems(raw, root):
            path, a, b = m.group(1), int(m.group(2)), int(m.group(3) or m.group(2))
            full = os.path.join(root, path)
            if os.path.isfile(full):
                near = _nearest(open(full, encoding="utf-8", errors="replace").read().split("\n"), norm(m.group(4)), a)
                if near:
                    span = "%d" % near if m.group(3) is None else "%d-%d" % (near, near + b - a)
                    raw = '%s:%s "%s"' % (path, span, m.group(4))
        out.append(raw)
    return "; ".join(out)


class BacklogTable(unittest.TestCase):
    def test_rows_exist_and_are_well_formed(self):
        rs = rows()
        self.assertGreaterEqual(len(rs), 20)
        ids = set()
        for n, c in rs:
            self.assertEqual(len(c), len(COLUMNS), "line %d: %d cells" % (n, len(c)))
            d = dict(zip(COLUMNS, c))
            self.assertTrue(re.match(r"^[A-Z]+-\d+$", d["id"]), "line %d id" % n)
            self.assertNotIn(d["id"], ids, "duplicate id %s" % d["id"])
            ids.add(d["id"])
            self.assertIn(re.split(r"[: ]", d["severity"])[0], SEVERITY, "line %d severity" % n)
            self.assertTrue(re.match(r"^(HIGH|MED|LOW): \S", d["severity"]), "line %d: severity needs `X: reason`" % n)
            self.assertIn(d["status"], STATUS, "line %d status" % n)
            self.assertIn(d["blocker owner"], OWNERS, "line %d owner" % n)
            self.assertTrue(d["item"] and d["closing evidence needed"], "line %d empty cell" % n)

    def test_every_row_has_a_resolving_source(self):
        for n, c in rows():
            self.assertEqual(source_problems(c[COLUMNS.index("source")]), [], "line %d (%s)" % (n, c[0]))

    def test_required_items_present(self):
        text = open(BACKLOG, encoding="utf-8").read().lower()
        for needle in ["checkpoint", "across processes", "toctou", "grep", "b4", "b9", "b12", "b13", "build_test", "jsonschema",
                       "fsync", "re-review", "s-abi-review", "1.0"]:
            self.assertIn(needle, text, needle)

    def test_older_lists_point_here(self):
        for f in ("OPEN-FINDINGS.md", "KNOWN-LIMITATIONS.md"):
            self.assertIn("docs/BACKLOG.md", open(os.path.join(ROOT, "docs", f), encoding="utf-8").read(), f)


class LintRule(unittest.TestCase):
    """The rule itself must fail on a row without a usable, content-anchored source."""
    def test_rule_rejects_bad_sources(self):
        for cell in ["", "docs/STABILITY.md", 'docs/NOPE.md:1 "qqqzzz"', 'docs/STABILITY.md:99999 "qqqzzz"', 'docs/STABILITY.md:2 "qqqzzz"',
                     "see above", "docs/STABILITY.md:3", 'docs/STABILITY.md:3 ""']:
            self.assertTrue(source_problems(cell), repr(cell))
        a = norm(open(os.path.join(ROOT, "docs", "STABILITY.md"), encoding="utf-8").read().split("\n")[2])[:20]
        self.assertEqual(source_problems('docs/STABILITY.md:3 "%s"' % a), [])
        self.assertEqual(source_problems('docs/STABILITY.md:3 "%s"; docs/STABILITY.md:3-4 "%s"' % (a, a)), [])

    def test_header_only_text_has_no_rows_and_sourceless_row_is_found(self):
        head = "| " + " | ".join(COLUMNS) + " |\n|---|---|---|---|---|---|---|---|\n"
        row = "| X-1 | a | b | LOW r | open | kit team | | c |\n"
        rs = rows(head + row)
        self.assertEqual(len(rs), 1)
        self.assertTrue(source_problems(rs[0][1][COLUMNS.index("source")]))


class AnchorDrift(unittest.TestCase):
    """Line numbers drift; the anchor must catch it and say where the text went."""
    def _fixture(self, lines):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "f.md"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        return d

    def test_drift_is_caught_and_nearest_line_reported(self):
        base = ["one", "two", "alpha   beta gamma", "four"] + ["x"] * 20
        d = self._fixture(base)
        cell = 'f.md:3 "alpha beta gamma"'
        self.assertEqual(source_problems(cell, d), [])           # whitespace-normalized
        old = [l for l in base]                                  # old lint: line exists and is non-blank
        d2 = self._fixture(["new"] * 10 + base)                  # 10 lines inserted above
        self.assertTrue(old[2].strip())                          # the line-only lint would still pass at :3
        probs = source_problems(cell, d2)
        self.assertEqual(len(probs), 1, probs)
        self.assertIn("nearest line 13", probs[0])

    def test_within_three_lines_is_tolerated(self):
        base = ["one", "two", "three", "four", "alpha beta", "six"] + ["x"] * 10
        d = self._fixture(base)
        self.assertEqual(source_problems('f.md:2 "alpha beta"', d), [])   # 3 below
        self.assertTrue(source_problems('f.md:1 "alpha beta"', d))        # 4 below

    def test_missing_anchor_reports_no_match(self):
        d = self._fixture(["a", "b", "c"])
        probs = source_problems('f.md:2 "zzz"', d)
        self.assertEqual(len(probs), 1)
        self.assertIn("not found anywhere", probs[0])

    def test_fix_lines_proposes_new_line(self):
        base = ["one", "two", "alpha beta", "four"]
        d = self._fixture(["new"] * 5 + base)
        cell = 'f.md:3 "alpha beta"'
        self.assertEqual(fix_cell(cell, d), 'f.md:8 "alpha beta"')
        self.assertEqual(fix_cell('f.md:8 "alpha beta"', d), 'f.md:8 "alpha beta"')


if __name__ == "__main__":
    unittest.main()
