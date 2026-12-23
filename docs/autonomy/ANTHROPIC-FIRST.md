# Anthropic-first v1, provider seam for v2

v1 runs on Claude Code (no new non-Anthropic adapter). v2 is provider-independent: everything vendor-specific is behind the seam
listed at the end, and core stays vendor-neutral (enforced by `tests/test_abi15.py`). Facts below were fetched from the Claude Code
docs on 2026-12-08 (pages named per row); anything not fetched is marked **UNVERIFIED**.

## What v1 uses, mapped to the B-steps

| Claude Code feature (source page) | Fetched fact | Used for |
|-----------------------------------|--------------|----------|
| Headless mode (`/docs/en/headless`) | `claude -p`; `--output-format json` returns `result`, `session_id`, `total_cost_usd` (a client-side estimate); `--json-schema` puts schema-valid output in `structured_output`; `--allowedTools`, `--permission-mode` (`dontAsk` denies anything that would prompt), `--permission-prompts none` for unattended runs, `--resume <session_id>`, `--bare` skips hooks/skills/subagents/CLAUDE.md discovery | B7 goal loop executes steps headless; B9 shadow mode. **Never `--bare` for gated runs: bare mode does not run hooks**, so the gate would not run |
| Hooks (`/docs/en/hooks`) | `PreToolUse` input has `tool_name`, `tool_input`, `tool_use_id`; deny by exit 2 (stderr shown as the reason) or JSON `hookSpecificOutput.permissionDecision: "deny"` with `permissionDecisionReason`; values `allow | deny | ask | defer`; exit 2 blocks even if the JSON says allow; MCP tools are named `mcp__<server>__<tool>` | B2 gate placement: a PreToolUse hook maps `{tool_name, tool_input}` to the kit's `{tool, args}` and calls `autonomy_gate.gate()`; `park`/`deny` -> exit 2. Unknown `mcp__*` names have no alias, so `no_capability` (deny) until a human adds one to `core/data/capabilities.json` |
| Tool names (`/docs/en/tools-reference`) | Built-ins include `Read`, `Write`, `Edit`, `NotebookEdit`, `Bash`, `PowerShell`, `Glob`, `Grep`, `WebFetch`, `WebSearch`, `Agent`, `Skill`; **on macOS/Linux/WSL `Glob` and `Grep` are absent by default and searches run as `Bash` calls** | B1 `aliases` in `core/data/capabilities.json`. Consequence: on Linux every search is a `Bash` call, i.e. `unbounded`, i.e. a stop-list hit. v1 must either enable the dedicated search tools or route shell through a bounded runner; B9 measures the cost |
| `tool_input` field names for Read/Write/Edit/NotebookEdit (`file_path`, `notebook_path`, `path`) | only the Bash example (`command`) was in the fetched excerpt | **UNVERIFIED**: the arg rules use these names; B7 must confirm them from the PreToolUse input reference before relying on the arg rules |
| Subagents (`/docs/en/sub-agents`) | Markdown + YAML frontmatter in the project or user agents directory or `--agents <json>`; fields `name`, `description`, `tools`, `disallowedTools`, `model` (`sonnet|opus|haiku|fable`, full id, or `inherit`), `permissionMode`, `maxTurns`, `hooks`, `memory`, `effort`, `isolation: worktree`; subagents can spawn subagents up to 3 layers by default, needing the `Agent` tool; `CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH` changes the limit (`1` turns nesting off) | B6 registered roles = generated subagent definitions (`tools` from the role's tool classes, `model` from the tier map, `maxTurns` from the budget). Composition is cut from v1, so roles omit `Agent` (no nesting) |
| Skills (`/docs/en/skills`) | `skills/<name>/SKILL.md` under the project or user config directory; `description` drives model invocation; `disable-model-invocation: true`, `user-invocable: false`; `context: fork` runs it in a subagent; `allowed-tools` pre-approves tools while the skill runs | Optional packaging of role procedures (B6). `allowed-tools` is a pre-approval, **not** a ceiling: the gate still decides every call |
| Memory (`/docs/en/memory`) | `CLAUDE.md` (project/user/org) plus auto memory (`MEMORY.md`, first 200 lines / 25KB loaded); `@path` imports; disable auto memory with `autoMemoryEnabled: false` or `CLAUDE_CODE_DISABLE_AUTO_MEMORY=1` | v1 disables auto memory in gated runs: agent-written memory would be unlogged, untainted "evidence". Cross-run learning goes through the decision log + KPI review, not model memory |
| Model tiers (`/docs/en/sub-agents`, `model` field) | aliases `haiku`, `sonnet`, `opus`, `fable`; full ids allowed | The kit's neutral tiers `low | mid | high` map to aliases in the claude-code adapter (`adapters/`, already holding `tier_models`), never in core. B3 records the tier in `model_tier` |
| Cost reporting | `total_cost_usd` and per-model breakdown are client-side estimates | B8 cost/budget inputs keep P10: `cost.usd` stays null unless the price is verified |

Not fetched, so **UNVERIFIED**: Agent SDK hook callbacks (`canUseTool`) as an alternative gate placement; the exact `ask`/`defer`
semantics of `permissionDecision`; whether a `PreToolUse` hook also sees subagent tool calls at every nesting depth (needed for I3);
how `--permission-mode auto`'s classifier interacts with a deny from the hook.

## Provider seam for v2 (minimal)

Everything below is the only place a second provider plugs in; the gate, codes, registry semantics, decision log and KPIs are shared.

1. **Tool-name aliases**: per-provider `aliases` block in `core/data/capabilities.json` (tool name -> tool class). Classes and
   capabilities are provider-neutral.
2. **Tool-call boundary adapter**: maps the provider's pre-tool hook input to `{goal_id, tool, args}` and the gate's outcome to the
   provider's deny/allow signal (claude-code: exit 2 / `permissionDecision`).
3. **Tier map**: `low | mid | high` -> provider model ids (exists today as adapter `tier_models`).
4. **Role materializer**: role record -> the provider's agent definition (claude-code: subagent markdown).
5. **Headless runner + usage/cost parser**: run a step, read its result, session id and token usage into the run record (exists
   as `kit-run` adapters).
6. **Verifier vendor** (B11): the verifier runs on a different vendor than the executor where one is available.
