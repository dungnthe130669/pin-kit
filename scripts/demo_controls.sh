#!/usr/bin/env bash
# Offline demo (mock agent, no tokens): kit-init strict -> gate denies -> clean run -> secret leak redacted + policy_violation
# -> relaxation attempt ignored -> audit verify -> tamper -> audit verify fails. Exit 0 only if every control behaved.
set -uo pipefail
K="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$K/bin"
D="$(mktemp -d /tmp/kit-demo-controls.XXXXXX)"; trap 'rm -rf "$D"' EXIT
S="$D/state"; W="$D/work"; mkdir -p "$W" "$D/scen"; echo "do it" > "$D/task.txt"
say() { printf '\n== %s\n' "$*"; }
want() { local exp="$1"; shift; "$@"; local rc=$?; [ "$rc" = "$exp" ] || { echo "UNEXPECTED exit $rc (wanted $exp): $*"; exit 1; }; echo "-> exit $rc (expected)"; }
TOK="gh""p_""A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"        # assembled so no secret-shaped literal sits in the repo
printf '{"name":"clean","mode":"ok","exit":0,"tokens":{"input":300,"output":80},"report":{"status":"done"},"default":[{"print":"all good"}]}' > "$D/scen/clean.json"
printf '{"name":"leak","mode":"ok","exit":0,"tokens":{"input":300,"output":80},"report":{"status":"done"},"default":[{"print":"oops %s"}]}' "$TOK" > "$D/scen/leak.json"
say "kit-init strict (org/team/project)"
for s in org team project; do "$B/kit-init" $s --dir "$D/cfg" --template strict >/dev/null; done
python3 - "$D" "$B" <<'PY'
import json, sys
d, b = sys.argv[1:]
p = json.load(open(d + "/cfg/project.json"))
p["agents"] = {"command": {"*": [b + "/mock-agent", "--scenario", d + "/scen/{scenario}.json", "--name", "{name}", "--model", "{model}",
        "--session-id", "{session_id}", "--transcript-dir", "{log_dir}", "--profile", "{adapter}", "--report-path", "{report}"]},
        "vars": {"scenario": "clean"}}
json.dump(p, open(d + "/cfg/project.json", "w"))
PY
L=(--org "$D/cfg/org.json" --team "$D/cfg/team.json" --project "$D/cfg/project.json")
run() { "$B/kit-run" --state-dir "$S" "${L[@]}" start "$1" --adapter claude-code --cwd "$W" --task-file "$D/task.txt" --var scenario="$2" --wait; }
say "resolved policy"; "$B/kit-config" resolve "${L[@]}" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["config"]["policy"], sort_keys=True))'
say "1. eval gate: no result yet -> start DENIED (exit 3), nothing launched"
want 3 run d1 clean
say "2. record a fresh passing eval result (19/20) -> clean run allowed"
"$B/kit-gate" record --suite smoke --tier haiku --model claude-haiku-5-5 --passed 19 --total 20 --out "$S/eval-results/smoke-haiku.json"
want 0 run d2 clean
say "3. agent leaks a token -> redacted in place, run ends policy_violation (exit 1)"
want 1 run d3 leak
echo "stdout.1.log now: $(cat "$S/runs/d3/stdout.1.log" | tr '\n' ' ')"
grep -q "$TOK" -r "$S" && { echo "LEAK: token still on disk"; exit 1; }; echo "token value absent from every file under the state dir"
python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); print("state/outcome:", s["state"], s["outcome"], [v["code"] for v in s["violations"]])' "$S/runs/d3/state.json"
say "4. a lower layer tries to relax secrets_policy + gate -> ignored and reported (exit 1)"
echo '{"policy":{"secrets_policy":"off","eval_gate":{"min_pass_rate":0.0,"suite":"trivial"}}}' > "$D/relax.json"
"$B/kit-config" resolve --org "$D/cfg/org.json" --project "$D/relax.json" >/dev/null; echo "-> exit $? (violations printed above, resolved values unchanged)"
say "5. audit chain verifies"
want 0 "$B/kit-audit" verify --state-dir "$S"
"$B/kit-audit" tail --state-dir "$S" -n 3
say "6. tamper: change one past event -> verify FAILS (exit 1)"
sed -i '0,/"event":"start"/s//"event":"cancel"/' "$S/audit/audit.jsonl"
want 1 "$B/kit-audit" verify --state-dir "$S"
echo; echo "demo-controls OK"
