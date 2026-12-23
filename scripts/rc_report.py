#!/usr/bin/env python3
"""1.0 release-candidate report: computes every checklist item's status from files + a real test run.
  python3 scripts/rc_report.py [--write] [--results FILE.json] [--no-tests] [--json]
Reads docs/rc-items.json, docs/STABILITY.md (every readiness row and open item must be mapped), docs/REAL-VALIDATION.md
(evidence markers), and runs the test modules the items name (or reads --results written by a previous --json run).
--write regenerates the table in docs/RELEASE-CHECKLIST.md; without it the report FAILS if that file is out of sync.
Exit 0 only when no blocking item is unmet and nothing is unmapped/out of sync; 1 otherwise; 2 usage/environment."""
import io, json, os, re, sys, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
BEGIN, END = "<!-- rc-table:begin -->", "<!-- rc-table:end -->"


def read(p):
    return open(os.path.join(ROOT, p), encoding="utf-8").read()


def run_modules(mods):
    out = {}
    for m in sorted(mods):
        res = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(unittest.defaultTestLoader.loadTestsFromName(m))
        out[m] = {"ran": res.testsRun, "failed": len(res.failures) + len(res.errors)}
    return out


def stability_keys(text):
    rows = [l.split("|")[1].strip() for l in text.splitlines() if l.startswith("| ") and not l.startswith("| component") and not l.startswith("|---")]
    opens = ["Open items before 1.0 #%s" % m.group(1) for m in re.finditer(r"(?m)^(\d)\. ", text.split("## Open items before 1.0")[-1])]
    return rows + opens + ["hook policy contract v1 (0.11.0)"]


def compute(items, tests, real):
    rows = []
    for it in items:
        why = []
        if it["status"] == "auto":
            for f in it.get("evidence", []):
                if not os.path.exists(os.path.join(ROOT, f)):
                    why.append("missing evidence file %s" % f)
            for m in it.get("tests", []):
                t = (tests or {}).get(m)
                if t is None:
                    why.append("no test result for %s" % m)
                elif t["failed"] or not t["ran"]:
                    why.append("%s: %d failed / %d ran" % (m, t["failed"], t["ran"]))
            for k in it.get("real_markers", []):
                if k not in real:
                    why.append("real-validation marker missing: %s" % k)
            st = "met" if not why else "not met"
        else:
            st, why = it["status"], [it.get("reason", "")]
        rows.append({"id": it["id"], "stability": it["stability"], "status": st, "blocking": bool(it.get("blocking")),
                     "evidence": it.get("evidence", []), "tests": it.get("tests", []), "why": why})
    return rows


def table(rows):
    out = ["| id | STABILITY item | evidence | status | blocking | note |", "|---|---|---|---|---|---|"]
    for r in rows:
        ev = ", ".join("`%s`" % e for e in r["evidence"] + ["tests/%s.py" % t for t in r["tests"]]) or "-"
        out.append("| %s | %s | %s | **%s** | %s | %s |" % (r["id"], r["stability"], ev, r["status"], "yes" if r["blocking"] else "no", "; ".join(r["why"]) or ""))
    return "\n".join(out)


def main(a):
    meta = json.loads(read("docs/rc-items.json"))
    items = meta["items"]
    mods = {m for it in items for m in it.get("tests", [])}
    if "--results" in a:
        tests = json.load(open(a[a.index("--results") + 1]))
    elif "--no-tests" in a:
        tests = {}
    else:
        tests = run_modules(mods)
    rows = compute(items, tests, read("docs/REAL-VALIDATION.md"))
    mapped = {it["stability"] for it in items}
    unmapped = [k for k in stability_keys(read("docs/STABILITY.md")) if not any(k.startswith(m) or m.startswith(k.rstrip("` ")) or m in k for m in mapped)]
    counts = {s: sum(1 for r in rows if r["status"] == s) for s in ("met", "not met", "UNVERIFIED")}
    blockers = [r for r in rows if r["blocking"] and r["status"] != "met"]
    md_path = os.path.join(ROOT, "docs", "RELEASE-CHECKLIST.md")
    tbl = table(rows)
    synced = None
    if "--write" in a:
        src = open(md_path).read()
        i, j = src.index(BEGIN), src.index(END)
        open(md_path, "w").write(src[:i] + BEGIN + "\n" + tbl + "\n" + END + src[j + len(END):])
        synced = True
    else:
        src = read("docs/RELEASE-CHECKLIST.md")
        synced = BEGIN in src and (BEGIN + "\n" + tbl + "\n" + END) in src
    if "--json" in a:
        print(json.dumps({"tests": tests, "rows": rows, "counts": counts, "blockers": [b["id"] for b in blockers], "unmapped": unmapped, "synced": synced}, indent=1))
    else:
        print("kit 1.0 RC report  (version %s)  scope: %s" % (read("VERSION").strip(), meta["scope"]))
        print("tests: " + ", ".join("%s %d/%d ok" % (m, t["ran"] - t["failed"], t["ran"]) for m, t in sorted(tests.items())))
        for r in rows:
            print("  %-16s %-10s %s%s" % (r["id"], r["status"], "[BLOCKER] " if r in blockers else "", "; ".join(r["why"])[:110]))
        print("items: %d  met=%d  not met=%d  UNVERIFIED=%d" % (len(rows), counts["met"], counts["not met"], counts["UNVERIFIED"]))
        print("blocking items not met: %d (%s)" % (len(blockers), ", ".join(b["id"] for b in blockers) or "none"))
        if unmapped:
            print("UNMAPPED STABILITY entries (add to docs/rc-items.json): %s" % unmapped)
        if not synced:
            print("docs/RELEASE-CHECKLIST.md is out of sync: run `python3 scripts/rc_report.py --write`")
    return 1 if (blockers or unmapped or not synced) else 0


sys.exit(main(sys.argv[1:]))
