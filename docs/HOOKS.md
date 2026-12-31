# Hook policy contract v1 (`core/hook_contract.py`)

Status: **contract v1, CANDIDATE** (same status as in `docs/STABILITY.md`): `CONTRACT_VERSION = 1` is pinned by `tests/test_hooks.py::Frozen` so it cannot change by accident, but it is NOT part of any compatibility freeze while live use inside a real agent session is UNVERIFIED (`P-hooks-live`). 0.13.0 already changed one detail (redaction `path` components are opaque for non-identifier keys). Goal: a vendor-neutral way
to express "may this tool call proceed?" so a team's existing hooks can be tested against one spec and adapters map to it.
Python stdlib only. No hook protocol of any agent other than Claude Code's documented convention is claimed here.

## Event (stdin, one JSON object)
| field | type | meaning |
|---|---|---|
| `tool_name` | string, non-empty | the tool about to run / that ran (adapter-native name) |
| `tool_input` | object | the tool's arguments |
| `phase` | `"pre"` \| `"post"` | before or after execution |
| `run` | string \| null | kit-run name if known |
Unknown extra fields are ignored by hooks (readers ignore unknown fields, as everywhere in the kit).

## Decision (stdout, one JSON object)
`{"decision": "allow"|"deny"|"ask", "reason": "<text>", "redactions": [{"rule","sha8","path"?}]}`.
`redactions` lists what was found/masked (rule name + 8-hex hash; **never the value**). `path` is built from object keys only when a key is a short plain identifier (`[A-Za-z_][A-Za-z0-9_]{0,31}`) with no secret-shaped content; any other key appears as an opaque `<key#index:sha8>`, so a secret embedded in a key never reaches the decision. `reason` must not contain secrets.
`ask` = needs human confirmation; where the host cannot ask (headless) it is treated as `deny`.

## Exit codes per style (`EXIT_STYLES`; which adapter uses which is adapter data, `Adapter.hook_exit_style`)
| style | allow | deny | ask | other non-zero |
|---|---|---|---|---|
| `neutral` (default) | exit 0 + JSON | exit 0 + JSON `deny` | exit 0 + JSON `ask` | contract violation (hook failure) |
| `exit2-blocks` | exit 0 | exit **2**, reason on stderr (JSON on stdout optional) | exit 2 | non-blocking error: the tool call proceeds |
The `exit2-blocks` row documents the convention one tool publishes (the claude-code adapter declares `hook_exit_style = "exit2-blocks"`; the pre-0.15 name `claude-code` is a deprecated alias registered by that adapter) (exit 2 blocks, any other non-zero is non-blocking). It was
**not re-verified live in this repo** (no hook was run inside a real agent session). Every other adapter: **UNVERIFIED** (use
`neutral` and a wrapper). Consequence of the non-blocking rule: a crashing hook under `exit2-blocks` style does NOT block by
itself, so security hooks must be written so that an internal error still exits 2 (the reference hooks do: invalid event or
missing config -> deny).

## Failure handling (`hooks.fail_mode`, default `closed`)
A hook failure = timeout, spawn error, unexpected exit code, non-JSON/invalid decision, exit-2/JSON-allow contradiction, a
non-allow JSON under `exit2-blocks` style without exit 2, or a malformed event. `run_hook` resolves it by policy:
`closed` -> `deny`, `open` -> `allow`. `resolve_fail_mode(cfg)` reads `hooks.fail_mode` from a resolved config (invalid -> closed).
Recommendation: `closed` for secret/permission hooks, `open` only for advisory ones.

## Audit
Each `run_hook` call with a state dir appends exactly one `hook-decision` entry to the hash-chained audit log
(`docs/SECURITY-MODEL.md`): `{hook (basename), tool, phase, decision, count, rules[], failure?, fail_mode?}`; `audit_data()` is a pure
function of (hook, event, decision, failure). No `tool_input`, no reason text, no values.

## Reference hooks
* `kit-hook-secret-scan [--mode deny|report]` - scans all strings (keys and values, nested) of `tool_input` with the kit's secret
  rules; `deny` blocks on any hit, `report` allows and lists redactions.
* `kit-hook-deny-tools --config LISTS.json` - `{"deny","ask","allow": [glob], "default"}` on `tool_name`; deny > ask > allow;
  unmatched -> `default` (deny if the `allow` key is PRESENT - `{"allow": []}` allows nothing, 0.19.0 - else allow); unreadable config -> deny. The config is validated strictly (0.18.0): unknown keys, non-list/non-string lists and a `default` outside allow/ask/deny deny every tool. **Default-deny semantics (0.19.0):** a present `allow` key, even empty, makes unmatched tools `deny`; an explicit `null` for `deny`/`ask`/`allow`/`default` is a configuration error (every tool denied), never "absent". Every reference hook runs under `hook_contract.guarded_main`: any exception (MemoryError included) is a deny decision, exit 2.
Both take `--exit-style neutral|exit2-blocks` (or `KIT_HOOK_EXIT_STYLE`).

Not one of these: `adapters/claude_code_gate_hook.py`, the autonomy gate hook (docs/autonomy/B7-DECISIONS.md part 2). It takes no
`--exit-style`: exit 2 blocks, exit 0 prints nothing, and it needs a uid other than the client's.

## Testing your own hooks: `kit-hook-test`
```
kit-hook-test "./my-hook --flag" fixtures.jsonl [--exit-style exit2-blocks] [--fail-mode closed] [--state-dir D] [--json]
```
Fixture line: `{"name": "...", "event": {...}, "expect": {"decision": "deny", "min_redactions": 1, "rules_include": ["github-token"]}}`.
A contract violation fails the fixture even when the fail mode would mask it. Example fixtures: `tests/fixtures/hooks/*.jsonl`.
Exit 0 all pass, 1 any fail, 2 usage. This is the intended on-ramp for an organisation: run every existing hook through it, fix the
violations, then wire it up.

## Compatibility rule
Within v1 a new *optional* event or decision field is allowed; a new required field, a changed enum value or exit mapping
needs `CONTRACT_VERSION = 2` and a new doc section while v1 stays supported for two minor releases (docs/STABILITY.md).
