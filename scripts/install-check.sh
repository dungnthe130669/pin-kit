#!/usr/bin/env bash
# Fresh venv under /tmp -> `pip install -e .` -> every kit-* console script answers --help -> installed selftests.
# Needs build tooling for pyproject: tries an isolated build first (network), falls back to --no-build-isolation with
# the system setuptools (venv --system-site-packages). Exit non-zero on the first failure.
# `install-check.sh --wheel FILE.whl` installs that built wheel (no editable, no build step, no network) instead, and proves the
# tools run from the INSTALLED copy (core/ resolves inside the venv, not the checkout): this is what `make dist` runs.
set -euo pipefail
WHEEL=""
if [ "${1:-}" = "--wheel" ]; then WHEEL="${2:?usage: install-check.sh [--wheel FILE.whl]}"; fi
PY="${PYTHON:-python3}"
K="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
V="$(mktemp -d /tmp/kit-install-check.XXXXXX)"
trap 'rm -rf "$V"' EXIT
"$PY" -m venv "$V/venv"
PIP="$V/venv/bin/pip"
if [ -n "$WHEEL" ]; then
  "$PIP" install -q --no-deps "$WHEEL" >"$V/pip.log" 2>&1 || { cat "$V/pip.log"; exit 1; }
elif ! "$PIP" install -q -e "$K" >"$V/pip.log" 2>&1; then
  echo "install-check: isolated build failed (offline?), retrying with --no-build-isolation + system setuptools"
  rm -rf "$V/venv"; "$PY" -m venv --system-site-packages "$V/venv"
  "$PIP" install -q --no-build-isolation --no-deps -e "$K" >"$V/pip.log" 2>&1 || { cat "$V/pip.log"; exit 1; }
fi
B="$V/venv/bin"
want="kit-audit kit-bench kit-bsh kit-calibrate kit-config kit-conformance kit-cost kit-eval kit-gate kit-gate-audit kit-gated-run kit-hook-deny-tools kit-hook-secret-scan kit-hook-test kit-import kit-init kit-kpi kit-run kit-shadow kit-sim kit-tier-smoke kit-trace kit-trace-summary kit-validate-record kit-validate-report mock-agent"
n=0
for t in $want; do
  [ -x "$B/$t" ] || { echo "MISSING console script: $t"; exit 1; }
  if [ "$t" = kit-gated-run ]; then
    # must run isolated; pip drops the shebang's -I, so the installed script refuses by name and runs under python -I
    set +e; "$B/$t" --help >/dev/null 2>"$V/kgr.err"; rc=$?; set -e
    [ "$rc" = 3 ] && grep -q "not_isolated" "$V/kgr.err" || { echo "FAILED: $t without -I must refuse (rc=$rc)"; exit 1; }
    (cd "$V" && "$B/python" -I "$B/$t" --help >/dev/null) || { echo "FAILED: python -I $t --help"; exit 1; }
  else
    "$B/$t" --help >/dev/null || { echo "FAILED: $t --help"; exit 1; }
  fi
  n=$((n+1))
done
# every bin/ tool in the repo must be in the install list (catches a forgotten script-files entry)
for f in "$K"/bin/*; do
  [ -x "$B/$(basename "$f")" ] || { echo "bin/$(basename "$f") not installed (add to pyproject script-files)"; exit 1; }
done
echo "install-check: $n console scripts answer --help"
# run from a neutral cwd so the repo checkout is not on sys.path by accident
cd "$V"
"$B/kit-tier-smoke" --selftest
"$B/kit-kpi" --selftest
# adapter conformance FROM THE INSTALLED COPY: mock-agent is found under the venv's bin/, the generic mapping is packaged data
"$B/kit-conformance" | tail -n 3 | grep -q "CONFORMANCE OK" || { echo "installed kit-conformance FAILED"; exit 1; }
echo "install-check: installed kit-conformance OK"
if [ -n "$WHEEL" ]; then
  "$B/python" -c "import core, os, sys; p = os.path.realpath(core.__file__); v = os.path.realpath(sys.prefix); assert p.startswith(v + os.sep), 'core is not the installed copy: ' + p; print('wheel install: core from', os.path.dirname(p))"
fi
"$B/python" -c "import core, adapters, providers, schemas, os; assert os.path.isfile(os.path.join(os.path.dirname(schemas.__file__), 'run-state.schema.json')); print('packages + schemas importable')"
"$B/kit-validate-record" "$K/schemas/run-record.example.json"
"$B/kit-cost" --list >/dev/null
"$B/kit-config" validate "$K"/deployments/example/run/layers/org.json
# one full lifecycle through the INSTALLED kit-run + mock-agent (start --wait, record + trace written)
printf 'task\n' > "$V/task.txt"; mkdir "$V/w"
cat > "$V/ok.json" <<JSON
{"name":"ok","mode":"ok","exit":0,"tokens":{"input":300,"output":80},"report":{"status":"done"},"default":[{"print":"did the work"}]}
JSON
cat > "$V/cfg.json" <<JSON
{"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "claude-sonnet-5-5"},
 "agents": {"command": {"*": ["$B/mock-agent", "--scenario", "$V/ok.json", "--name", "{name}",
   "--model", "{model}", "--session-id", "{session_id}", "--transcript-dir", "{log_dir}", "--profile", "{adapter}", "--report-path", "{report}"]}},
 "policy": {"allowed_models": ["claude-sonnet-5-5"], "max_cost_per_run": 1, "require_report": true}}
JSON
"$B/kit-run" --state-dir "$V/st" --config "$V/cfg.json" start smoke --adapter claude-code --cwd "$V/w" --task-file "$V/task.txt" --wait
"$B/kit-validate-record" "$V/st/records/smoke.json"
test -s "$V/st/runs/smoke/trace.json"
# enterprise controls through the INSTALLED tools: scaffold -> resolve -> gate denies -> audit verifies
"$B/kit-init" org --dir "$V/ent" --template strict >/dev/null
"$B/kit-config" resolve --org "$V/ent/org.json" >/dev/null
if "$B/kit-gate" check --org "$V/ent/org.json" --tier haiku --model claude-haiku-5-5 --state-dir "$V/ent-state" 2>/dev/null; then echo "gate should deny without a result"; exit 1; fi
"$B/kit-gate" record --suite smoke --tier haiku --model claude-haiku-5-5 --passed 19 --total 20 --out "$V/ent-state/eval-results/a.json" >/dev/null
"$B/kit-gate" check --org "$V/ent/org.json" --tier haiku --model claude-haiku-5-5 --state-dir "$V/ent-state" >/dev/null
"$B/kit-audit" verify --state-dir "$V/st" >/dev/null
echo "install-check OK"
