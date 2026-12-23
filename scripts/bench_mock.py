#!/usr/bin/env python3
"""make bench-mock: run the 12 synthetic cases against the three mock solvers and assert the harness behaves:
oracle resolves all, noop none, wrong-fix none (but passes the visible tests, so hidden tests are what catch it).
Also proves case build determinism, baseline-fails validity and the result schema. No model, no network."""
import hashlib, json, os, shutil, subprocess, sys, tempfile
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import bench, run_record  # noqa: E402


def main():
    root = tempfile.mkdtemp(prefix="kit-bench-mock-")
    try:
        c1, c2 = os.path.join(root, "c1"), os.path.join(root, "c2")
        bench.build_cases(c1); bench.build_cases(c2)
        h = lambda d: hashlib.sha256(b"".join(open(os.path.join(dp, f), "rb").read() for dp, _, fs in sorted(os.walk(d)) for f in sorted(fs))).hexdigest()
        assert h(c1) == h(c2), "case build is not deterministic"
        schema = run_record.load_schema(os.path.join(KIT, "schemas", "bench-result.schema.json"))
        docs = []
        for s in bench.SOLVERS:
            d = bench.run_bench(c1, os.path.join(root, "r-" + s), s, "claude-code", "haiku", "claude-haiku-5-5", "anthropic")
            errs = run_record.validate(d, schema)
            assert not errs, errs
            docs.append(d)
            for c in d["cases"]:
                assert not c["error"] and c["baseline_fails"] is True, (s, c["case_id"], c["error"])
        o, n, w = docs
        assert o["aggregate"]["solved"] == 12 and o["aggregate"]["cost_per_solved_usd"] is not None, o["aggregate"]
        assert n["aggregate"]["solved"] == 0 and n["aggregate"]["cost_per_solved_usd"] is None
        assert w["aggregate"]["solved"] == 0 and all(c["visible_pass"] for c in w["cases"]), "wrong-fix must pass visible but fail hidden"
        assert all(c["patch"]["files"] >= 1 for c in o["cases"]) and all(c["patch"]["files"] == 0 for c in n["cases"])
        print(bench.table(docs))
        print("bench-mock OK: 12 cases x 3 solvers, results schema-valid, build deterministic")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


sys.exit(main())
