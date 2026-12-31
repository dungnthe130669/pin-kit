# Gated-run launcher (`kit-gated-run`, AUT-82 launch contract, 0.25.29)

`bin/kit-gated-run` starts ONE headless Claude Code run with an operator-given PreToolUse hook. It refuses to start (exit 3,
`REFUSE [code]: reason` on stderr, no prompt sent to the model) when that hook could be overridden by a plugin or mod, or
would not run. Code: `adapters/claude_code_launch.py` (vendor-specific, so outside `core/`), `adapters/hook_failclosed.py`
(the hook wrapper), tests `tests/test_gated_launch.py` (a fake CLI, no model call).

**What it does not do.** The launcher does not make the gate's decisions: the operator's hook does. The kit's own gate hook is
`adapters/claude_code_gate_hook.py` (B7-DECISIONS.md part 2; the launcher does not select it, see "The gate hook" below). It does not protect a run from an agent that runs as the same uid: such an agent can rewrite
the hook, the kit, the CLI or its config outside the workdir, kill the hook, or read the run's credentials. There is no
sandbox and no separate gate uid. It checks one start-up, for one CLI version (2.1.358).

`<cc>` stands for Claude Code's `.claude` configuration directory, as in ANTHROPIC-FIRST.md.

## The one supported invocation

`python3 -I /path/to/kit-gated-run ...`. The tool must run in Python's isolated mode: no `PYTHONPATH`, no user site, no
script directory or cwd on `sys.path`. Before anything else it checks `sys.flags.isolated` and, if that is 0, refuses with
`REFUSE [not_isolated]` (exit 3) before importing anything that could come from `sys.path`. Tests show that with -I, modules
planted through `PYTHONPATH` and the cwd (`shlex`, `sitecustomize`, `usercustomize`, `json`, `core`) do not run.
- From a checkout the shebang is `#!/usr/bin/env -S python3 -I`, so `bin/kit-gated-run ...` or a symlink to it works too.
- A pip-installed copy (wheel or editable) does NOT keep the flag. pip rewrites `#!python...` to the bare interpreter path.
  Started by name it refuses; run it as `<venv>/bin/python -I <venv>/bin/kit-gated-run`, which imports the kit from
  site-packages. `scripts/install-check.sh` checks both.
- `python3 bin/kit-gated-run` (no -I) refuses. **The refusal comes after `site` has run**: a `sitecustomize` planted through
  `PYTHONPATH` or the user site has already executed by then. That is why -I is the only supported start.
- Under -I, `site` still processes `.pth` files and `sitecustomize` in site-packages. An agent-writable site-packages is
  deployment requirement D1 (and AUT-47), not something the launcher checks.

## The gate hook
`adapters/claude_code_gate_hook.py` can be given as the hook program. It does **not** work in a plain `kit-gated-run`: the gate
needs a uid other than the agent's, the client and its hook run under the operator's uid, and with a true `--agent-uid` every call
is blocked (`gate_error`). It is usable only if something runs the hook under another uid than the client; the kit neither provides
nor has tested that. Never pass a false uid: it removes the protection. The program and its arguments (placeholders in capitals):

    PYTHON -I KIT/adapters/claude_code_gate_hook.py --goal-id ID --step STEP.json --digest HEX --log-dir DIR
      --checkpoint-dir DIR --evidence DIR --workdir WORKDIR --agent-uid AGENT_UID --agent-gids AGENT_GID[,...] [--agent-config DIR]

All paths are absolute. The launcher refuses an absolute hook argument inside the work directory (`program_in_workdir`) with one
exception: the argument right after an exact `--workdir` that resolves to the launch workdir itself, which this command line needs.
So the launcher accepts it (tested with the fake client). That does not change the uid condition above, `kit-run` does not use it
(AUT-11), and no run with a live client has been made.

## How it starts a run

1. **Before any process starts**, it refuses when: `CLAUDE_CODE_SIMPLE` (what `--bare` sets) or `CLAUDE_CODE_SAFE_MODE` (what
   `--safe-mode` sets) is set in its own environment; `CLAUDE_CODE_PLUGIN_DIRS` is set; the workdir holds (by real path)
   the CLI executable, the Python interpreter, the kit installation, the hook program, an absolute path among the hook's
   arguments (except the workdir itself right after `--workdir`), the launcher's settings directory, or a `--plugin-dir`; a relative hook argument names an existing path
   relative to the workdir (both checks also apply to what follows the first `=` of a hook argument that starts with `-`, so
   `--config=WORKDIR/x` is refused like `--config WORKDIR/x`; the `--workdir` exception is the separate-argument form only);
   the CLI's config directory (`CLAUDE_CONFIG_DIR`, else `HOME`) lies inside the workdir or is
   not set; a `--model` or `--tools` value is empty, starts with `-` or holds a space or comma (the CLI reports these as
   usage errors, exit 2); a managed settings file under `/etc/claude-code/`
   (`managed-settings.json`, `managed-settings.d/*.json`, `managed-mcp.json`) cannot be listed, read or parsed, or
   sets `disableAllHooks`, `allowManagedHooksOnly`, one of the variables above in `env`, or a directory marketplace
   inside the workdir.
2. **It owns the command line.** There are no pass-through flags (an unknown option is a usage error):
   `claude -p --input-format stream-json --output-format stream-json --verbose --model M --setting-sources ""
   --settings <its own file> --strict-mcp-config --no-session-persistence --disable-slash-commands --permission-mode dontAsk
   --max-turns N --tools T --allowedTools T [--plugin-dir <reviewed dir>]...`. No `--bare`, `--safe-mode`, `--add-dir`,
   `--resume` or `--dangerously-skip-permissions` can be added.
3. **The child environment is an allowlist** (`ENV_PASS`: `PATH`, `HOME`, locale, `CLAUDE_CONFIG_DIR`, and the auth, model and
   proxy variables by name). The launcher never prints, logs or compares their values. Everything else is dropped,
   including `NODE_OPTIONS`. **`PATH` is filtered:** empty, relative and workdir entries (an activated in-project
   virtualenv, `node_modules/.bin`) are dropped, with a `NOTE:` line on stderr giving the count. The CLI and the hook program
   are resolved against the filtered `PATH`, so a program found only in the workdir is `cli_missing`/`hook_missing`.
   Dropping rather than refusing: an activated in-project environment is common, and once its entries are dropped nothing
   resolves through them, so refusing would cost availability and gain nothing.
4. **The hook is wrapped.** The settings file (created with `O_EXCL`, mode 0600, in the launcher's private directory) has one PreToolUse hook (`matcher "*"`, exec form):
   `<python> -I adapters/hook_failclosed.py --timeout S -- <hook program, real path> <args>`, with `onFailure: "block"` and
   a harness timeout 15 s longer than the wrapper's. Exit 2 from the wrapper blocks the call. **The wrapper starts the hook
   with cwd `/`**, not the run's workdir, so no relative path the hook uses (a script name, `-m module`, a config file it
   opens, `sh -c` text) resolves into the workdir.
5. **The check, before the prompt.** It sends three control requests over stdin: `initialize`, `reload_plugins` and
   `get_settings`. It writes no user message until all three answers have been checked. It refuses when:
   - the CLI version is not in `PROBED_CLI_VERSIONS`;
   - a plugin is neither built-in (`path == "builtin"` and source `...@builtin`) nor one of the operator's `--plugin-dir`
     directories (a non-built-in plugin not on the reviewed allowlist);
   - a plugin path lies inside the workdir;
   - the answers do not have the exact shapes probed with 2.1.358: each body an object, `claude_code_version` a probed string,
     `plugins` a list, `error_count` an integer (not a boolean) equal to 0, `mcpServers` present and `[]`
     (`control_unexpected`, `plugin_error`, `mcp_server`);
   - a settings source other than the launcher's own `flagSettings` is loaded, or that source differs from the file it wrote;
   - the effective settings set `disableAllHooks`, `allowManagedHooksOnly`, `enabledPlugins`, a hooks-off or plugin
     variable in `env`, a directory marketplace inside the workdir, or hooks that differ from the launcher's hook;
   - any answer is missing (60 s), refused or malformed, or a `system/init` or turn output arrives before the prompt.
6. Only then does it send the prompt. It checks the `system/init` event that follows (version, permission mode,
   plugin list equal to the checked list, `mcp_servers` present and `[]`) and kills the run on a mismatch. **This second check is racy**:
   by then the model may already be working, so it is a tripwire, not the guarantee. The guarantee is step 5.
7. Stream-json lines go to stdout. Stdin is closed after the `result` event. On `--timeout` the process group is killed and
   the exit code is 124. If the CLI ends or goes silent after the prompt without a `system/init`, that is `init_missing`
   (exit 3), never the child's own code. An OSError while starting or talking to the CLI (a broken pipe, an executable
   that cannot be run) is `REFUSE [cli_io]`.

**What a hook author must assume.** The hook runs with cwd `/` and the allowlisted environment (filtered `PATH`). Name every
file it needs by absolute path, outside the workdir. The run's working directory is the `cwd` field of the event on stdin,
and Claude Code also exports `CLAUDE_PROJECT_DIR`. A hook that reads or runs anything under those paths is reading what the
agent can write. Exit 2 blocks the call; any other failure also blocks (wrapper); exit 0 lets it go on.

**Why step 5 has no race (probe P1-P3).** In `--input-format stream-json` mode the CLI printed no `system/init` and started no
turn while no user message had arrived (P1: 15 s, no output). It answered `initialize` and `reload_plugins` at once without a
message (P2, P3). With no user message there is no model turn, so no tool call can run before the verdict.

**What step 5 cannot prevent.** A mod's own code runs when the mod loads, before any message: in P3 a mod's `session.start`
hook wrote a file through `$.fs.write` before the launcher had sent anything. So a mod that loads can act once (without a
tool call) even though the launcher then refuses. That is why the launcher keeps mods out by construction (`--setting-sources ""`, no
`--plugin-dir` except reviewed ones, `CLAUDE_CODE_PLUGIN_DIRS` refused, no resume, so no `dev-mods`) and uses the check to
detect what got through anyway.

## Hook failure modes

| case | without the wrapper (vendor docs, hooks.md) | with the launcher |
|---|---|---|
| exit 2 | blocks | blocks (probe B) |
| any other exit code, crash, signal | "Non-blocking error ... The action proceeds unless ... `onFailure` ... `"block"`" | wrapper -> exit 2 (tests; probe D: an uncaught Python exception blocked a Write) |
| exit 0 with stdout that is not valid JSON | non-blocking error, call proceeds | wrapper -> exit 2 (tests; probe D: plain text on Edit blocked) |
| exit 0 with a JSON object of unknown shape | schema failure, call proceeds | wrapper refuses unknown top-level keys and wrong value types (`continue`/`suppressOutput` bool; `stopReason`/`systemMessage` string; `hookSpecificOutput` an object with `hookEventName == "PreToolUse"`; `permissionDecision` one of `allow`/`deny`/`ask`/`defer`; `permissionDecisionReason`/`additionalContext` string; `updatedInput` object), and NaN/Infinity anywhere -> exit 2 (one test per shape) |
| program missing | "failing to start" = non-blocking | wrapper -> exit 2 (tests); `onFailure: "block"` also blocked a missing program (probe C) |
| hook timeout | "a timed-out ... hook doesn't block the tool call, except for hooks whose failure blocks the action" | wrapper kills the process group and exits 2 at its own timeout (tests); the harness timeout with `onFailure: "block"` also blocked (probe C) |
| output over 1 MiB | - | exit 2 (tests) |

**Not caught by the wrapper:** the wrapper killed from outside (for example by OOM or a same-uid agent), the interpreter missing,
or the harness timing out before the wrapper does. For these the launcher relies only on `onFailure: "block"`. Probe C showed
it blocking a timeout, a missing program and exit 1 with 2.1.358 (one run). A JSON `permissionDecision` the operator hook
prints with exit 0 (`allow`, `ask`, `defer`) is passed through as the hook's own decision. In a `-p` run `defer` ends the
run with exit 0 (ANTHROPIC-FIRST.md).

## Probe table (Claude Code 2.1.358, `claude -p --model haiku`, fresh `mktemp -d`, scratch `CLAUDE_CONFIG_DIR`, 2026-12-29)

13 CLI starts in total, 6 of them with a prompt (B, P9, C, D, F1, F2). Every one had `timeout` and explicit `--tools` or `--allowedTools`,
and none had `--dangerously-skip-permissions`. Nothing was written under the real user config directory or `/etc`.

| # | what | result | kind |
|---|---|---|---|
| P1 | stream-json input, no message, 15 s | no output at all (no init), process alive | **shown** |
| P2 | `initialize` control request, no message | answered at once: `claude_code_version`, account/auth source kind, `commands`, ...; no plugin list | **shown** |
| P3 | `--plugin-dir <mod>` + `reload_plugins`, no message | plugin listed with `path` and `source` `...@inline`, built-ins as `path: "builtin"`; the mod's `session.start` `$.fs.write` marker **was written before any message** | **shown** |
| P4 | scratch user settings with a directory marketplace in the workdir + `enabledPlugins`, a `<cc>/skills/<p>/` plugin under the config dir; `--setting-sources ""` vs `user` | `""`: no non-built-in plugin, `get_settings` sources `[]`, no marker; `user`: both plugins loaded (`...@m`, `...@skills-dir`) and the marker written | **shown** |
| P5 | `get_settings` with `--settings` file (hooks + `disableAllHooks: true`) and a project `<cc>/settings.json` with `disableAllHooks: true` | sources = `flagSettings` only (the project file not loaded); effective shows `disableAllHooks: true`; installed plugins from P4 did not load | **shown** |
| A1 | launcher; a CLI shim adds `--plugin-dir <tool.check allow mod>` (standing in for a source the launcher cannot exclude) | `REFUSE [plugin_not_allowed]`, exit 3, no output, hook never called, no file written | **shown** (acceptance) |
| A2 | launcher `--plugin-dir` pointing into the workdir | `REFUSE [plugin_in_workdir]` before any process started | **shown** |
| P9 | positive control without the launcher: same mod + hook exit 2 on Write, `--setting-sources ""` | hook fired, the Write ran anyway (file on disk): the override still exists in this setup | **shown** |
| B | launcher, no mod; hook exit 2 on Write, exit 0 otherwise | Read ran (negative control: the allowed call works); Write blocked (`PreToolUse:Write hook error`), no file | **shown** (acceptance) |
| C | raw CLI, `onFailure: "block"` on `sleep` past `timeout`, on a missing program, on `exit 1`; `exit 1` without it | the first three blocked (`blocking because onFailure is "block"`); the last ran (Grep result returned) | **shown** |
| D | launcher; hook raises on Write, prints plain text with exit 0 on Edit | both blocked by the wrapper, Read ran, files unchanged | **shown** |
| F2 | after the second review fixes: `python3 -I bin/kit-gated-run`, exact control-answer shapes, hook exit 2 on Write | the real CLI passed every shape check (run started); init `mcp_servers: []`; Read ran, Write blocked, no file. P3 had already shown `error_count: 0` (int) and `mcpServers: []` | **shown** |
| F1 | after the review fixes (2026-12-30): launcher, hook exit 2 on Write, logging its own cwd | Read ran, Write blocked, no file; the hook's cwd was `/` and the event's `cwd` was the workdir | **shown** |
| - | hooks.md exit-code table, timeouts, `onFailure`; settings.md / managed-settings.md file locations; agent-sdk typescript `reloadPlugins` answer shape | quoted above | **read only** |
| - | the guard-loaded setup (managed settings, Team/Enterprise login), `allowManagedModsOnly`, the name of a managed settings source in `get_settings`, `--plugin-url`, a trusted folder, Windows/macOS paths, server-managed settings | the launcher refuses any settings source but its own, so these setups refuse rather than run | **untested** |

## Refusal codes

`hooks_off_env`, `plugin_dirs_env`, `workdir`, `cli_missing`, `hook_missing`, `program_in_workdir`, `plugin_in_workdir`,
`plugin_not_allowed`, `plugin_error`, `mcp_server`, `settings_unreadable`, `settings_unparseable`, `hooks_off`,
`settings_source`, `cli_version`, `control_unanswered`, `control_error`, `control_unexpected`, `config_in_workdir`, `usage`,
`cli_io`, `not_isolated` (from `bin/kit-gated-run`, before anything else), then after the prompt (racy tripwire, the run is killed) `init_missing`, `init_mismatch`, and `timeout` (exit 124).

## Extending to another CLI version

`PROBED_CLI_VERSIONS` in `adapters/claude_code_launch.py` names the versions this table was run against; any other version
refuses (`cli_version`). To add one: re-run P1-P5, A1, B, C and D on the new build, record the results here, and add the
version in a reviewed change. There is deliberately no flag to accept an unprobed version at run time.

## Limits (stated)

- Same uid: see the top. The hook, kit and CLI are checked to be outside the workdir, not that the agent cannot write
  them (that needs a separate uid, AUT-11/AUT-44).
- A mod that loads runs its start-up code before the refusal (P3). Construction keeps the known sources out. Managed
  settings and server-managed settings cannot be excluded by construction; with them the launcher refuses
  (`settings_source`), but a managed mod's start-up code has already run by then.
- A reviewed `--plugin-dir` is trusted as reviewed. If it holds a mod with a `tool.check` allow, that mod overrides the hook.
  "Reviewed" is the operator's claim; the launcher only checks that the directory is outside the workdir.
- The check is one point in time. A plugin written during the run (a mod hot-reloads its module, ANTHROPIC-FIRST.md mods
  row) is covered only by the gate's `harness_extensions` registry, and only for the names it lists.
- Paths hidden inside a hook argument are not detected: a value attached without `=` (`-c/abs/x`), after `=` in an argument
  that does not start with `-` (`config=/abs/workdir/x`), or `sh -c` text that names an absolute workdir path is passed as is.
  A relative one now resolves against `/`, not the workdir. What is checked: whole arguments, and the value after the first
  `=` of an argument that starts with `-`; absolute ones by real path, relative ones against the workdir.
- PATH filtering covers lookups through `PATH` only. A hook or tool that runs a program by absolute workdir path, or a
  `#!` line naming one, is not caught.
- The hook's error text, including the wrapper's command line with absolute paths, is shown to the model in the tool result.
- Only `dontAsk` permission mode, one prompt per run, no resume.
- Numbers (`--timeout`, `--hook-timeout`, `--max-turns`) go through the repository's one parser `core.safety.parse_number`. `nan`, `inf`, `1e999`, `0x10`, `-1` and `0` are usage errors (exit 2); `launch()` refuses non-finite or out-of-range limits itself (`usage`). The hook wrapper's only kit import is the same parser, from the kit root next to it (it runs under `-I`); a failed import blocks the call.
- The test suite ran on Python 3.10, 3.12 and 3.13. Live runs used 3.12.3. The code is stdlib-only.
