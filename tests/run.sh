#!/usr/bin/env bash
# Run all kit tests + CLI selftests. Exit non-zero on any failure.
set -euo pipefail
K="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 -m unittest discover -s "$K/tests" -p 'test_*.py' -v 2>&1 | tail -n 40
"$K/bin/kit-tier-smoke" --selftest
"$K/bin/kit-kpi" --selftest
"$K/bin/kit-kpi" --records "$K/tests/fixtures/records" >/dev/null
"$K/bin/kit-validate-record" "$K/schemas/run-record.example.json"
if "$K/bin/kit-validate-record" "$K/tests/fixtures/invalid-record.json" >/dev/null; then echo "invalid fixture unexpectedly valid"; exit 1; fi
"$K/bin/kit-validate-report" "$K/tests/fixtures/reports/good.json" >/dev/null
"$K/scripts/demo_controls.sh" >/dev/null 2>&1
echo "ALL KIT TESTS OK"
