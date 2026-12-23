#!/usr/bin/env bash
# What CI runs, in this order; the same script runs locally (`make ci`) so a green local run predicts a green CI run.
# lint -> hygiene -> unit/CLI tests -> conformance -> e2e (lifecycle matrix on mocks) -> install-check (editable) -> dist (sdist+wheel
# + install of the wheel). No network beyond `pip install build` in the dist step, no secrets, no real agent, no publish.
set -euo pipefail
K="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$K"
step() { printf '\n==== ci: %s (python %s) ====\n' "$1" "$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"; }
step lint;          python3 scripts/lint.py
step hygiene;       python3 scripts/hygiene.py
step bsh-tier;      python3 bin/kit-bsh --tier          # which runner tier the bsh tests ran on (B13 S2a)
step test;          ./tests/run.sh
step conformance;   python3 bin/kit-conformance
step e2e;           python3 tests/e2e_run_matrix.py
step install-check; ./scripts/install-check.sh
step dist;          ./scripts/dist.sh
echo; echo "ci: ALL STEPS OK"
