# Reference: open-source agent harnesses (design study)

Fetch date for everything below: **2026-12-07**. Stars/licence/language are the GitHub REST API values for that day
(`https://api.github.com/repos/<owner>/<repo>`). Facts are read from the repos' own docs/source; **UNVERIFIED** = not
confirmed from a source. Nothing was installed or run: only source files and docs were read (these tools run arbitrary
shell, so the kit studies them statically and through mocks).

| project | repo | stars | licence | language | role |
|---|---|---|---|---|---|
| OpenCode | anomalyco/opencode (old `sst/opencode` redirects) | 231,506 | MIT | TypeScript | terminal/desktop agent, client/server |
| Cline | cline/cline | 72,104 | Apache-2.0 | TypeScript | VS Code agent + CLI + SDK |
| Continue | continuedev/continue | 36,631 | Apache-2.0 | TypeScript | IDE extension + CLI (`extensions/cli`) |
| OpenHands | OpenHands/OpenHands | 95,044 | MIT | TypeScript (GitHub-reported) | agent canvas / server, any ACP agent |
| Goose | aaif-goose/goose (old `block/goose` redirects) | 57,383 | Apache-2.0 | Rust | desktop + CLI agent, `oi-kit` runtime |
| Crush | charmbracelet/crush | 29,289 | NOASSERTION (GitHub could not classify the licence file) | Go | terminal agent |
| Kilo Code | Kilo-Org/kilocode | 28,228 | MIT | TypeScript | VS Code/JetBrains/CLI; its CLI package is an OpenCode fork (`packages/opencode`) |
| Roo Code | RooCodeInc/Roo-Code | 24,226 | Apache-2.0 | TypeScript | VS Code agent + `apps/cli` |
| Zed agent | zed-industries/zed | 96,488 | NOASSERTION (mixed GPL/AGPL/Apache crates) | Rust | editor with built-in agent (`crates/agent`) |

## 1. OpenCode (studied in depth; adapter `opencode`)
Sources (all read 2026-12-07): `https://raw.githubusercontent.com/anomalyco/opencode/dev/` + `services/site/src/docs/v1/content/{cli,config,permissions,plugins,agents}.mdx`,
`packages/cli/src/run/noninteractive.ts`, `packages/cli/src/commands/handlers/{run.ts,session/export.ts}`,
`packages/schema/src/{session-message,session-transfer,token-usage,model}.ts`, `packages/core/src/session/{usage,sql}.ts`,
`packages/core/src/plugin/provider/*` (file list), repo tree via `git/trees/dev?recursive=1`.
- **Architecture**: client/server. `opencode run` starts (or `--attach URL` joins) a server; the CLI is a client of an
  Effect-based service (`OpenCode.make({baseUrl})`, `client.session.*`). `opencode serve` exposes it over HTTP with
  basic-auth (`OPENCODE_SERVER_PASSWORD`). The TUI, desktop app and Rust CLI (`packages/cli-rs`) are clients.
- **Agent loop**: `packages/core/src/session/runner/*` (step, retry, max-steps, model request); events
  `session.step.started/ended`, `session.text.*`, `session.tool.*`. Each model call is a *step* with its own usage.
- **Sub-agents**: primary agents (Build, Plan) and sub-agents (General, Explore); `subagent` tool, configurable
  sub-agent depth (config.mdx "Subagent depth"), background jobs, compaction sub-agents.
- **Extensibility**: plugins (JS/TS, hooks incl. `tool.execute.before`, events), custom agents/commands/tools/themes in
  `.opencode/` dirs, skills, MCP servers (`mcp` config key), LSP servers, formatters.
- **Permissions**: `permission` config, actions `allow|ask|deny`, wildcard patterns, **last matching rule wins**;
  `--auto` approves everything not explicitly denied (deny still enforced); `OPENCODE_PERMISSION` env for inline.
  No OS sandbox found in the docs read (UNVERIFIED that none exists in source).
- **Session storage**: SQLite (`core/session/sql.ts`), not flat files. Portable form = `opencode export [id] [--sanitize]`
  -> `{info, messages[]}` JSON; `opencode import FILE`. Assistant message carries `model{id,providerID,variant}`,
  `tokens{input,output,reasoning,cache{read,write}}` (input = non-cached), `cost`, tool parts with `state.status`.
- **Provider abstraction**: models.dev catalog + per-provider plugins (anthropic/openai/google-vertex/amazon-bedrock/azure/
  openrouter/ollama/lmstudio/vllm/github-copilot/gitlab/... file names under `plugin/provider/`), `provider/model` ids,
  `enabled_providers`/`disabled_providers`, OpenAI-compatible custom providers via config (UNVERIFIED detail: not read).
  Cost: endpoint-reported cost beats catalog price (`usage.ts`: "a reported zero is authoritative").
- **Config layering** (config.mdx, verbatim order, later wins): remote `.well-known/opencode` -> global
  `~/.config/opencode/opencode.json` -> `OPENCODE_CONFIG` -> project `opencode.json` -> `.opencode/` dirs ->
  `OPENCODE_CONFIG_CONTENT` -> managed files (`/etc/opencode/` on Linux) -> macOS MDM profile (highest, not user-overridable).
  Merge: objects deep-merged, conflicting keys overridden. `experimental.policies` (effect/action/resource) is OpenCode-2-only.
- **Headless/CI**: `opencode run --format json [--model p/m] [--dir D] [--agent A] [--auto] [--session ID|--continue] [--fork] "prompt"`;
  exit code 1 on error (`process.exitCode = 1`), JSON `error` event. `--session` continues an existing session; a new id cannot be chosen.
- **Borrow**: (a) `export` as the stable portable log, with a `--sanitize` flag; (b) endpoint-reported cost beats catalog;
  (c) one deny-capable permission language with last-match-wins plus a one-flag auto mode that still honours deny;
  (d) managed/admin layer above the user (matches the kit's org layer but enforced by file location).
  **Avoid**: auto-approve by default in CI without a cost cap; an event stream with no model id (the kit needs it for tier checks).

## 2. Other projects (capability rows; parser only if the log is readable from source)
| project | headless / CI | MCP | hooks / plugins | sub-agents | permissions | sessions | providers | evidence read |
|---|---|---|---|---|---|---|---|---|
| Cline | "Interactive chat or fully headless" CLI (`apps/cli`) | yes (`apps/cli/src/commands/mcp.ts`) | hooks (`apps/cli/src/connectors/hooks.ts`), plugins (`sdk/.../plugin`) | UNVERIFIED | ACP permission handler (`apps/cli/src/acp/permissions.ts`) | history + export code exists (`session/history-export.ts`), format NOT read | README: "not locked to a single provider" (OpenAI, Anthropic, ... table); other styles UNVERIFIED | README + repo tree |
| Continue | CLI in `extensions/cli`; headless flag UNVERIFIED | yes (`core/context/mcp/*`) | `extensions/cli/src/hooks/HookService.ts` | UNVERIFIED | first-match-wins policy list; Edit/Write `ask`, reads `allow`; **Bash and MCP are `ask` in TUI, auto in headless** (`permissions/defaultPolicies.ts`) | `extensions/cli/src/session.ts`, format NOT read | UNVERIFIED (docs not read) | `defaultPolicies.ts`, repo tree |
| OpenHands | UNVERIFIED (repo now an "agent canvas": runs OpenHands, Claude Code, Codex, Gemini, Pi, OpenCode or any ACP agent) | yes (UI `mcp-service`) | hooks service in UI code | UNVERIFIED | UNVERIFIED | conversations/events (UI query code), format NOT read | UNVERIFIED | README + tree |
| Goose | CLI; flags UNVERIFIED | yes (`crates/goose-cli/src/bin/mcp_conformance_driver.rs`, extensions) | `crates/goose/src/hooks`, `agents/session_hooks.rs`, tool hooks | ACP agents (`acp/server/agent_*`) | `crates/goose/src/permission/*` (inspector) | `crates/goose/src/session/*`, format NOT read | README: "over 85 providers", local in-process models without Ollama | README + tree |
| Crush | UNVERIFIED | yes: `http`, `stdio`, `sse`; MCP servers can push events into a session | `internal/config/hooks.go`, `agent/turn_hooks.go` | background agents (`agent_background.go`) | `internal/permission/permission.go` | SQLite sessions (`internal/db/migrations`) | README: OpenAI-/Anthropic-compatible custom providers, Bedrock, OpenRouter, switch model mid-session | README + `config/load.go` |
| Kilo Code | CLI (OpenCode fork): same `run --format json` shape is likely but UNVERIFIED | yes (`core/config/mcp.ts`) | marketplace of agents/skills/MCP/plugins | UNVERIFIED | `core/permission.ts` (+ `saved.ts`, same layout as OpenCode) | SQL migrations like OpenCode | OpenCode-derived | README + tree |
| Roo Code | `apps/cli` exists; flags UNVERIFIED (`create-with-session-id-resume` integration case suggests a pinnable session id) | yes (`packages/types/src/mcp.ts`, auto-approval/mcp) | UNVERIFIED | UNVERIFIED | auto-approval module (`src/core/auto-approval/*`) | `apps/cli/src/lib/storage/history.ts`, format NOT read | UNVERIFIED | README + tree |
| Zed agent | `crates/eval_cli` headless; agent flags UNVERIFIED | settings page for MCP servers | UNVERIFIED | `acp_thread/src/subagents.rs` | `agent/src/tool_permissions.rs` | UNVERIFIED | UNVERIFIED | tree only |

Decision (brief rule): none of these has a log format read from source in this study, so each is a **capability-matrix row**
(docs/PROVIDERS.md), not an adapter. `generic_jsonl` covers any of them whose log is JSONL; Kilo Code is the most likely
next parser because it shares OpenCode's schema (verify before reuse).

## 3. Multi-provider handling (what the kit should expect in traces)
| style | seen in |
|---|---|
| Anthropic Messages | OpenCode/Crush/Kilo (native providers), Cline, Goose |
| OpenAI Responses/Chat + any "OpenAI-compatible" base URL | all of them; the standard escape hatch for DeepSeek/Qwen/Moonshot/local servers |
| Gemini / cloud-hosted variants (Vertex AI, Bedrock, Azure) | OpenCode plugin files `google-vertex`, `amazon-bedrock`, `azure`; Crush README names Bedrock |
| Local (Ollama, LM Studio, vLLM, in-process) | OpenCode (`ollama`, `lmstudio`, `vllm`), Goose (in-process), Crush |
Consequences for the kit: the model id in a log is `provider/model` or bare depending on the tool (OpenCode splits it into
`providerID` + `id`); prices depend on the *hosting* provider (see the Vertex/Bedrock/Azure catalog rows), so a trace should
keep provider and model separate when the tool provides both. Vertex/Bedrock/Azure serve the same model family at different prices.

## 4. Borrow / avoid summary for pin-kit
Borrow: portable export + sanitize; endpoint-reported cost over catalog; deny-capable last-match permission rules;
an admin layer above the user layer; `--format json` events with a `step_finish` carrying usage. Avoid: running any of
these in the kit's own tests; trusting a project-level file to loosen policy (Claude Code ignores `auto`/`bypassPermissions`
default modes from project/local settings: `settings.md`, fetched 2026-12-07); hidden auto-approval in headless mode
(Continue: Bash/MCP become auto when headless).
