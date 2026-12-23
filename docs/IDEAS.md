# Ideas / gaps (issue list, no code unless trivial)
Source of the comparison: OpenCode `config.mdx`, Claude Code `settings.md`, Crush `internal/config/load.go`,
Continue `permissions/defaultPolicies.ts` (all fetched 2026-12-07). The kit's own layering is `docs/CONFIG.md`.

## Config-layering comparison
| aspect | pin-kit (org -> team -> project) | OpenCode | Claude Code | Crush / Continue |
|---|---|---|---|---|
| layers (low -> high) | org, team, project | remote `.well-known`, global, `OPENCODE_CONFIG`, project, `.opencode/`, inline env, managed file, MDM | user, project, local (untracked), `--settings`/flags, managed (file/MDM/server) | Crush: global + data dir, then files found walking up from cwd to the git root (stops there); Continue: UNVERIFIED |
| who can tighten/loosen | lower layer may only tighten `policy.*`; looser value ignored + reported (exit 1) | **highest tier wins for every key** (managed overrides everything); a project file can freely loosen a global/remote default | managed wins; some keys cannot be set from project/local (`defaultMode` auto/bypass); some "deny from any scope" keys are honoured even against managed | not monotonic (UNVERIFIED for Continue) |
| lists | append + dedupe | deep merge of objects, list rule UNVERIFIED | lists merge (e.g. `permissions.allow`), model lists follow special rules | UNVERIFIED |
| violation handling | reported, exit code 1 | silent override | silent / `/status` shows sources | none |
| provenance | `--explain` per key | none found | `/status` "Setting sources" line | none found |

## Gaps in the kit
1. **No managed/enforced layer above project.** Org is the lowest-precedence layer but monotonic policy gives the same
   safety for `policy.*`. For non-policy keys an org cannot *force* a value (OpenCode/Claude managed tier can). Idea: a
   `force` map in the org layer that wins over everything and is reported if a lower layer sets it.
2. **No remote org layer.** OpenCode fetches `.well-known/opencode`. Idea: `kit-config resolve --org-url` with a pinned
   hash, read-only, cached with a dated stamp (outward-facing, so needs an explicit owner decision).
3. **No local/untracked layer** (Claude Code `settings.local.json`). Idea: a fourth, optional `local` layer that is
   monotonic like the others and is refused if it is committed.
4. **No cwd walk-up discovery** (Crush stops at the git root). Idea: `kit-config discover --from DIR` that finds
   layer files and prints the order; stop at the repo root.
5. **No permission-rule language.** OpenCode: `allow|ask|deny` with wildcard patterns, last match wins; Continue: first
   match wins. The kit only has run-level checks (`allowed_models`, `require_sandbox`). Idea: `policy.tool_rules` list with
   an explicit, documented match order and "deny from any layer survives".
6. **Cost source precedence.** OpenCode prefers the endpoint's reported cost to the catalog. `kit-cost` only uses the
   catalog. Idea: accept `reported_usd` in a record and show both, flag disagreement above a threshold.
7. **Trace keeps no provider id.** OpenCode logs `providerID` separately; hosted variants (Vertex/Bedrock/Azure) price the
   same model differently. Idea: neutral turn event `provider` (optional) so `kit-cost` can pick the hosting provider.
8. **Headless auto-approve is silent in some tools** (Continue, OpenCode `--auto`). Idea: `require_sandbox`-style
   `forbid_auto_approve` policy that makes adapters refuse `--auto`-class flags.
9. **Session-id pinning is inconsistent** (Codex, Gemini CLI, OpenCode cannot pin; Claude Code `--session-id` can). Idea:
   adapter capability `session_pin: yes|no` so launchers know to discover the id after the run.
10. **Kilo Code parser** (shares OpenCode schema): verify and reuse `adapters/opencode.py` behind a flag.
