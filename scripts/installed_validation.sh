#!/usr/bin/env bash
# Installed-wheel validation (0.19.0): build nothing, install the given wheel into a fresh venv and drive EVERYTHING from that venv's
# bin/ from a neutral cwd (the checkout is NOT on sys.path / PATH): conformance, mock lifecycle (start/send/cancel/timeout/recover),
# config/gate/audit/hook CLIs, resource lookup. Prints each command with its result (this output is the evidence in docs/REAL-VALIDATION.md).
# usage: scripts/installed_validation.sh dist/pin_kit-X.Y.Z-py3-none-any.whl
set -euo pipefail
WHL="$(realpath "${1:?usage: installed_validation.sh WHEEL}")"
V="$(mktemp -d /tmp/kit-installed.XXXXXX)"
trap 'rm -rf "$V"' EXIT
python3 -m venv "$V/venv"; "$V/venv/bin/pip" install -q --no-deps "$WHL"
B="$V/venv/bin"; cd "$V"; mkdir w; printf 'task\n' > task.txt
export PATH="$B:/usr/bin:/bin"
n=0
ok() { n=$((n+1)); printf 'PASS %2d  %s\n' "$n" "$*"; }
step() { local d="$1"; shift; "$@" >"$V/out.txt" 2>&1 && ok "$d [$*]" || { echo "FAIL $d [$*]"; cat "$V/out.txt"; exit 1; }; }
expect_rc() { local want="$1" d="$2"; shift 2; set +e; "$@" >"$V/out.txt" 2>&1; local rc=$?; set -e; [ "$rc" = "$want" ] && ok "$d (exit $rc) [$*]" || { echo "FAIL $d: exit $rc want $want [$*]"; cat "$V/out.txt"; exit 1; }; }
echo "wheel: $(basename "$WHL")  python: $("$B/python" -V)  cwd: $V"
"$B/python" -c "import core, os, sys; p=os.path.realpath(core.__file__); assert p.startswith(os.path.realpath(sys.prefix)+os.sep), p; print('core from', p)"
"$B/python" - <<'PY'
import os, sys
from core import resources
for t in ("mock-agent", "kit-run"):
    p = resources.script(t); assert p.startswith(os.path.realpath(sys.prefix) + os.sep) or p.startswith(sys.prefix), p
    print("resources.script(%s) = %s" % (t, p))
g = resources.generic_mapping_path(); assert os.path.isfile(g) and "site-packages" in g, g
print("generic_mapping_path =", g)
PY
ok "relocated resource lookup (executables under the venv prefix, mapping from site-packages)"
step "kit-conformance from the installed copy" bash -c "kit-conformance | tail -n 3 | grep -q 'CONFORMANCE OK'"
cat > ok.json <<JSON
{"name":"ok","mode":"ok","exit":0,"tokens":{"input":300,"output":80},"report":{"status":"done"},"default":[{"print":"did the work"}]}
JSON
cat > hang.json <<JSON
{"name":"hang","mode":"timeout"}
JSON
mk() { cat > "cfg-$1.json" <<JSON
{"schema_version": 2, "tier": "sonnet", "models": {"sonnet": "claude-sonnet-5-5"},
 "agents": {"command": {"*": ["$B/mock-agent", "--scenario", "$V/$1.json", "--name", "{name}",
   "--model", "{model}", "--session-id", "{session_id}", "--transcript-dir", "{log_dir}", "--profile", "{adapter}", "--report-path", "{report}"]}},
 "policy": {"allowed_models": ["claude-sonnet-5-5"], "max_cost_per_run": 1, "require_report": true}}
JSON
}
mk ok; mk hang
KR() { local c="$1"; shift; kit-run --state-dir "$V/st" --config "$V/cfg-$c.json" "$@"; }
step "start --wait (ok scenario)" KR ok start life --adapter claude-code --cwd "$V/w" --task-file "$V/task.txt" --wait
step "run record validates" kit-validate-record "$V/st/records/life.json"
step "send --wait (resume, round 2)" KR ok send life "follow up" --wait
python3 -c "import json; s=json.load(open('$V/st/runs/life/state.json')); assert s['rounds']==2 and s['state']=='succeeded', s['state']"; ok "state: rounds=2 succeeded"
step "start (hang) detached" KR hang start hung --adapter claude-code --cwd "$V/w" --task-file "$V/task.txt" --timeout 60
step "cancel the running hang" KR hang cancel hung
python3 -c "import json; s=json.load(open('$V/st/runs/hung/state.json')); assert s['state']=='cancelled', s['state']"; ok "state: cancelled"
expect_rc 1 "timeout: run killed at --timeout 2 ends unsuccessfully" KR hang start tmo --adapter claude-code --cwd "$V/w" --task-file "$V/task.txt" --timeout 2 --wait
python3 -c "import json; s=json.load(open('$V/st/runs/tmo/state.json')); assert s['state']=='timeout', s['state']"; ok "state: timeout"
step "start (hang) for orphan test" KR hang start orph --adapter claude-code --cwd "$V/w" --task-file "$V/task.txt" --timeout 120
sup=$(python3 -c "import json; print(json.load(open('$V/st/runs/orph/state.json'))['supervisor']['pid'])")
kill -9 "$sup"; sleep 1; ok "killed ONLY the supervisor pid $sup (SIGKILL) -> orphan"
step "recover settles the orphan" KR hang recover
python3 -c "import json; s=json.load(open('$V/st/runs/orph/state.json')); assert s['state']=='lost', s['state']"; ok "state: lost; agent group stopped"
step "kit-config validate" kit-config validate "$V/cfg-ok.json"
kit-init org --dir "$V/ent" --template strict >/dev/null; ok "kit-init org"
step "kit-config resolve" kit-config resolve --org "$V/ent/org.json"
expect_rc 3 "kit-gate denies with no result" kit-gate check --org "$V/ent/org.json" --tier haiku --model claude-haiku-5-5 --state-dir "$V/gs"
expect_rc 3 "kit-gate denies an unresolved model (A1)" kit-gate check --org "$V/ent/org.json" --tier haiku --state-dir "$V/gs"
step "kit-gate record" kit-gate record --suite smoke --tier haiku --model claude-haiku-5-5 --passed 19 --total 20 --out "$V/gs/eval-results/a.json"
step "kit-gate allows with a fresh pass" kit-gate check --org "$V/ent/org.json" --tier haiku --model claude-haiku-5-5 --state-dir "$V/gs"
step "kit-audit verify --strict" kit-audit verify --strict --state-dir "$V/st"
echo '{"allow": []}' > deny.json
ev='{"tool_name":"Bash","tool_input":{"command":"ls"},"phase":"pre","run":null}'
set +e; echo "$ev" | kit-hook-deny-tools --config deny.json --exit-style exit2-blocks >/dev/null 2>&1; rc=$?; set -e; [ "$rc" = 2 ] && ok "kit-hook-deny-tools: {allow:[]} denies Bash (exit 2)" || { echo "FAIL hook rc=$rc"; exit 1; }
echo '{"allow": ["Bash"]}' > allow.json
echo "$ev" | kit-hook-deny-tools --config allow.json --exit-style exit2-blocks >/dev/null; ok "kit-hook-deny-tools: allow Bash (exit 0)"
set +e; echo '{"tool_name":"Bash","tool_input":{"command":"echo sk-'"$(printf 'A%.0s' {1..24})"'"},"phase":"pre","run":null}' | kit-hook-secret-scan --exit-style exit2-blocks >/dev/null 2>&1; rc=$?; set -e
[ "$rc" = 2 ] && ok "kit-hook-secret-scan: synthetic secret shape denied (exit 2)" || { echo "FAIL secret hook rc=$rc"; exit 1; }
step "kit-cost --list" kit-cost --list
echo "installed-validation: $n checks PASS"
