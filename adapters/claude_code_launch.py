"""Gated-run launcher for Claude Code (AUT-82 launch contract). Vendor-specific, so it lives in adapters/, not core/.

It starts ONE headless `claude -p` run with an operator-given PreToolUse hook and refuses to start when that hook could be
overridden by a plugin/mod or would not run. It does not make the gate's decisions (the operator's hook does) and it does
not protect a run from an agent with the same uid (no sandbox, no separate gate uid: AUT-11). docs/autonomy/LAUNCHER.md.

Race-free order (probed with 2.1.358, LAUNCHER.md): the run starts with `--input-format stream-json`; before any user
message is written the launcher asks the process itself over the control protocol (`initialize`, `reload_plugins`,
`get_settings`) and checks the answers. With no user message there is no model turn, so no tool call can run before the
verdict. Only then is the prompt sent. The `system/init` event that follows is checked again (a mismatch there kills the
run, but that second check is racy and is not the guarantee).
"""
import json
import math
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from core.safety import redact_identifier as _ri

# Versions whose behaviour the probes in docs/autonomy/LAUNCHER.md were run against. Another version is refused. To extend:
# re-run the probe table (control answers before a message, `--setting-sources ""` exclusions, the acceptance probe) on
# the new build, record the results in LAUNCHER.md and add the version here in a reviewed change.
PROBED_CLI_VERSIONS = ("2.1.358",)

# Child environment = these names only, passed by NAME (values are never read for anything but passing on).
ENV_PASS = (
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "TERM",
    "CLAUDE_CONFIG_DIR",
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_FABLE_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "ANTHROPIC_VERTEX_PROJECT_ID", "CLOUD_ML_REGION",
    "GOOGLE_APPLICATION_CREDENTIALS", "AWS_REGION", "AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
    "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS",
)
# Present in the launcher's own environment = refused, even though they are never passed on: the operator asked for
# something the gated run will not honour, and a settings `env` block could set them too.
HOOKS_OFF_ENV = ("CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE")
PLUGIN_ENV = ("CLAUDE_CODE_PLUGIN_DIRS",)
MANAGED_DIR = "/etc/claude-code"
SETTINGS_SOURCES_OK = ("flagSettings",)   # the launcher's own --settings file; any other source (managed: untested) refuses
PERMISSION_MODE = "dontAsk"
CONTROL_WAIT = 60.0
REFUSED = 3


class Refusal(Exception):
    """code: short stable id; detail: text without secret values."""

    def __init__(self, code, detail):
        Exception.__init__(self, code)
        self.code, self.detail = code, detail


def _real(p):
    return os.path.realpath(p)


def inside(path, root):
    """True when realpath(path) is root or below it (root already a realpath)."""
    r = _real(path)
    return r == root or r.startswith(root.rstrip(os.sep) + os.sep)


def child_env(environ, workdir):
    """Allowlisted environment; PATH keeps only absolute entries outside the workdir (an empty or relative entry, an
    in-project virtualenv or `node_modules/.bin` would let `#!/usr/bin/env`, `sh -c` hooks and the CLI's own lookups run
    agent-written programs). Returns (env, number of PATH entries dropped)."""
    env = {k: environ[k] for k in ENV_PASS if k in environ}
    dropped = 0
    if "PATH" in env:
        keep = []
        for e in env["PATH"].split(os.pathsep):
            if not e or not os.path.isabs(e) or inside(e, workdir):
                dropped += 1
            else:
                keep.append(e)
        env["PATH"] = os.pathsep.join(keep)
    return env, dropped


def check_config_dir(env, workdir):
    cfg = env.get("CLAUDE_CONFIG_DIR") or env.get("HOME")
    if not cfg or not os.path.isabs(cfg):
        raise Refusal("config_in_workdir", "neither an absolute CLAUDE_CONFIG_DIR nor HOME is set")
    if inside(cfg, workdir):
        raise Refusal("config_in_workdir", "the CLI's config directory (CLAUDE_CONFIG_DIR, else HOME) lies inside the workdir")


def _finite_positive(v, cap):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and 0 < v <= cap


def check_limits(timeout, hook_timeout, max_turns):
    if not (_finite_positive(timeout, 10 ** 7) and _finite_positive(hook_timeout, 3600)
            and isinstance(max_turns, int) and not isinstance(max_turns, bool) and 0 < max_turns <= 10 ** 6):
        raise Refusal("usage", "timeout, hook timeout or max turns is not a finite positive number in range")


def check_values(model, tools):
    """No value the launcher puts on the command line may be read as a flag."""
    for v in [model] + list(tools):
        if not isinstance(v, str) or not v or v.startswith("-") or v != v.strip() or "," in v or any(c.isspace() for c in v):
            raise Refusal("usage", "a --model or --tools value is empty, starts with '-' or holds a space or comma")


def check_environment(environ):
    for k in HOOKS_OFF_ENV:
        if environ.get(k):
            raise Refusal("hooks_off_env", "%s is set: hooks would not run" % _ri(k))
    for k in PLUGIN_ENV:
        if environ.get(k):
            raise Refusal("plugin_dirs_env", "%s is set: plugins could load from it" % _ri(k))


def _settings_doc_problems(doc, where, workdir):
    if not isinstance(doc, dict):
        raise Refusal("settings_unparseable", "%s is not a JSON object" % where)
    if doc.get("disableAllHooks"):
        raise Refusal("hooks_off", "disableAllHooks in %s" % where)
    if doc.get("allowManagedHooksOnly"):
        raise Refusal("hooks_off", "allowManagedHooksOnly in %s: the launcher's hook would not run" % where)
    env = doc.get("env")
    if isinstance(env, dict):
        for k in HOOKS_OFF_ENV + PLUGIN_ENV:
            if k in env:
                raise Refusal("hooks_off_env" if k in HOOKS_OFF_ENV else "plugin_dirs_env", "%s set by %s" % (_ri(k), where))
    mk = doc.get("extraKnownMarketplaces")
    if isinstance(mk, dict):
        for name, m in mk.items():
            src = m.get("source") if isinstance(m, dict) else None
            path = src.get("path") if isinstance(src, dict) else None
            if isinstance(path, str) and inside(path, workdir):
                raise Refusal("plugin_in_workdir", "directory marketplace %s in %s lies inside the workdir" % (_ri(name), where))


def check_managed_files(managed_dir, workdir):
    """Managed settings files Claude Code would load: unreadable or unparseable = refuse; hooks off = refuse."""
    if not os.path.lexists(managed_dir):
        return
    try:
        names = os.listdir(managed_dir)
    except OSError:
        raise Refusal("settings_unreadable", "managed settings directory cannot be listed")
    files = [n for n in ("managed-settings.json", "managed-mcp.json") if n in names]
    if "managed-settings.d" in names:
        try:
            files += [os.path.join("managed-settings.d", n) for n in sorted(os.listdir(os.path.join(managed_dir, "managed-settings.d")))
                      if n.endswith(".json")]
        except OSError:
            raise Refusal("settings_unreadable", "managed-settings.d cannot be listed")
    for rel in files:
        try:
            with open(os.path.join(managed_dir, rel), encoding="utf-8") as fh:
                doc = json.load(fh)
        except OSError:
            raise Refusal("settings_unreadable", "managed file %s cannot be read" % _ri(rel))
        except ValueError:
            raise Refusal("settings_unparseable", "managed file %s is not valid JSON" % _ri(rel))
        if rel != "managed-mcp.json":
            _settings_doc_problems(doc, "managed file " + rel, workdir)


def hook_settings(python, wrapper, hook_argv, hook_timeout):
    return {"disableAllHooks": False,
            "hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{
                "type": "command", "command": python, "args": ["-I", wrapper, "--timeout", str(hook_timeout), "--"] + hook_argv,
                "timeout": math.ceil(hook_timeout) + 15, "onFailure": "block"}]}]}}


def build_argv(claude, model, settings_path, tools, max_turns, plugin_dirs):
    a = [claude, "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
         "--model", model, "--setting-sources", "", "--settings", settings_path,
         "--strict-mcp-config", "--no-session-persistence", "--disable-slash-commands",
         "--permission-mode", PERMISSION_MODE, "--max-turns", str(max_turns),
         "--tools", ",".join(tools), "--allowedTools", ",".join(tools)]
    for d in plugin_dirs:
        a += ["--plugin-dir", d]
    return a


def resolve_program(name, path_env):
    p = name if os.sep in name else shutil.which(name, path=path_env)
    if not p or not os.path.isfile(p) or not os.access(p, os.X_OK):
        return None
    return _real(p)


def check_not_in_workdir(workdir, named_paths):
    for where, p in named_paths:
        if p and inside(p, workdir):
            raise Refusal("program_in_workdir", "%s lies inside the workdir (the agent could rewrite it mid-run)" % where)


def _is_builtin(p):
    return p.get("path") == "builtin" and str(p.get("source", "")).endswith("@builtin")


def check_reload_shape(ans):
    """Exact shapes of the reload_plugins answer (probed 2.1.358: plugins list, error_count 0, mcpServers [])."""
    if not isinstance(ans.get("plugins"), list):
        raise Refusal("control_unexpected", "reload_plugins: plugins is not a list")
    ec = ans.get("error_count")
    if type(ec) is not int:
        raise Refusal("control_unexpected", "reload_plugins: error_count is not an integer")
    if "mcpServers" not in ans or not isinstance(ans["mcpServers"], list):
        raise Refusal("control_unexpected", "reload_plugins: mcpServers is not a list")


def check_plugins(plugins, error_count, allowed_dirs, workdir):
    if error_count != 0:
        raise Refusal("plugin_error", "%d plugin load error(s)" % error_count)
    for p in plugins:
        if not isinstance(p, dict) or not isinstance(p.get("path"), str):
            raise Refusal("control_unexpected", "malformed plugin entry")
        if _is_builtin(p):
            continue
        if inside(p["path"], workdir):
            raise Refusal("plugin_in_workdir", "plugin %s loads from inside the workdir" % _ri(p.get("name")))
        if _real(p["path"]) not in allowed_dirs:
            raise Refusal("plugin_not_allowed", "plugin %s (%s) is not on the reviewed allowlist" % (_ri(p.get("name")), _ri(p.get("source"))))


def check_settings_answer(ans, expected_flag, workdir):
    if not isinstance(ans, dict) or not isinstance(ans.get("sources"), list) or not isinstance(ans.get("effective"), dict):
        raise Refusal("control_unexpected", "get_settings answer has no sources/effective")
    names = []
    for s in ans["sources"]:
        name = s.get("source") if isinstance(s, dict) else None
        if name not in SETTINGS_SOURCES_OK:
            raise Refusal("settings_source", "settings source %s is loaded (not probed; refuse)" % _ri(name))
        _settings_doc_problems(s.get("settings"), "settings source " + name, workdir)
        names.append(name)
    if names != ["flagSettings"]:
        raise Refusal("hook_missing", "the launcher's settings file was not loaded")
    if ans["sources"][0].get("settings") != expected_flag:
        raise Refusal("hook_missing", "the loaded settings differ from the launcher's file")
    eff = ans["effective"]
    _settings_doc_problems(eff, "effective settings", workdir)
    if eff.get("hooks") != expected_flag["hooks"]:
        raise Refusal("hook_missing", "effective hooks differ from the launcher's hook")
    if eff.get("enabledPlugins"):
        raise Refusal("plugin_not_allowed", "enabledPlugins is set in the effective settings")


class _Proc:
    def __init__(self, argv, env, cwd):
        self.p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        self.buf = b""

    def send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode())
        self.p.stdin.flush()

    def line(self, deadline):
        """Next stdout line as bytes; None on EOF or deadline."""
        fd = self.p.stdout.fileno()
        while b"\n" not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            r, _, _ = select.select([fd], [], [], left)
            if not r:
                return None
            chunk = os.read(fd, 65536)
            if not chunk:
                return None
            self.buf += chunk
        ln, self.buf = self.buf.split(b"\n", 1)
        return ln + b"\n"

    def kill(self):
        try:
            os.killpg(self.p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        self.close()

    def close(self):
        for f in (self.p.stdin, self.p.stdout):
            try:
                f.close()
            except OSError:
                pass


def _control(proc, deadline, early):
    """Send the three control requests, return {request_id: response dict}. Lines that are not control answers before
    the user message are kept in `early` (they are checked: an init or any turn output before the message refuses)."""
    reqs = {"k1": "initialize", "k2": "reload_plugins", "k3": "get_settings"}
    for rid, sub in reqs.items():
        proc.send({"type": "control_request", "request_id": rid, "request": {"subtype": sub}})
    got = {}
    while len(got) < len(reqs):
        ln = proc.line(deadline)
        if ln is None:
            raise Refusal("control_unanswered", "no answer to the start-up control requests")
        try:
            d = json.loads(ln)
        except ValueError:
            raise Refusal("control_unexpected", "non-JSON output before the prompt")
        if d.get("type") == "control_response":
            r = d.get("response") or {}
            rid = r.get("request_id")
            if rid in reqs:
                if r.get("subtype") != "success":
                    raise Refusal("control_error", "%s was refused by the harness" % _ri(reqs[rid]))
                body = r.get("response")
                if not isinstance(body, dict):
                    raise Refusal("control_unexpected", "%s answer body is not an object" % _ri(reqs[rid]))
                got[rid] = body
            continue
        if d.get("type") == "system" and d.get("subtype") != "init":
            early.append(ln)
            continue
        raise Refusal("control_unexpected", "unexpected %s/%s event before the prompt" % (_ri(d.get("type")), _ri(d.get("subtype"))))
    return got


def check_init(d, version, plugins, tools):
    if d.get("type") != "system" or d.get("subtype") != "init":
        raise Refusal("init_missing", "the first event after the prompt is not system/init")
    if d.get("claude_code_version") != version:
        raise Refusal("init_mismatch", "init reports another CLI version")
    if d.get("permissionMode") != PERMISSION_MODE:
        raise Refusal("init_mismatch", "init reports another permission mode")
    want = sorted((p["name"], p["path"]) for p in plugins)
    have = d.get("plugins")
    if not isinstance(have, list) or sorted((p.get("name"), p.get("path")) for p in have if isinstance(p, dict)) != want:
        raise Refusal("init_mismatch", "init plugin list differs from the checked list")
    if d.get("mcp_servers") != []:
        raise Refusal("init_mismatch", "init mcp_servers is missing, not a list, or not empty")


def launch(prompt, workdir, model, hook_argv, tools=("Read",), plugin_dirs=(), max_turns=10, timeout=600.0,
           hook_timeout=60.0, claude="claude", environ=None, managed_dir=MANAGED_DIR, out=None, err=None):
    """Return the exit code: the child's, REFUSED (3) on any refusal (stderr `REFUSE [code]: detail`), 124 on timeout."""
    environ = dict(os.environ if environ is None else environ)
    out = out or sys.stdout.buffer
    err = err or sys.stderr
    proc = tmp = None
    try:
        check_limits(timeout, hook_timeout, max_turns)
        check_environment(environ)
        if not os.path.isdir(workdir):
            raise Refusal("workdir", "workdir is not a directory")
        wd = _real(workdir)
        check_values(model, tools)
        env, dropped = child_env(environ, wd)
        if dropped:
            err.write("NOTE: dropped %d PATH entr%s (empty, relative or inside the workdir)\n" % (dropped, "y" if dropped == 1 else "ies"))
        check_config_dir(env, wd)
        exe = resolve_program(claude, env.get("PATH", ""))
        if not exe:
            raise Refusal("cli_missing", "the CLI executable was not found")
        if not hook_argv:
            raise Refusal("hook_missing", "no hook command given")
        hook0 = resolve_program(hook_argv[0], env.get("PATH", ""))
        if not hook0:
            raise Refusal("hook_missing", "the hook program was not found")
        hook = [hook0] + list(hook_argv[1:])
        python = _real(sys.executable)
        kit = _real(os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir))
        wrapper = os.path.join(kit, "adapters", "hook_failclosed.py")
        allowed = set()
        for d in plugin_dirs:
            if not os.path.isdir(d):
                raise Refusal("plugin_not_allowed", "reviewed plugin directory does not exist")
            if inside(d, wd):
                raise Refusal("plugin_in_workdir", "a reviewed plugin directory lies inside the workdir")
            allowed.add(_real(d))
        tmp = tempfile.mkdtemp(prefix="kit-gated-")
        named = [("the CLI executable", exe), ("the interpreter", python), ("the kit installation", kit),
                 ("the hook program", hook0), ("the launcher's settings directory", tmp)]
        for before, a in zip(hook, hook[1:]):
            if before == "--workdir" and os.path.isabs(a) and _real(a) == wd:
                continue                                    # names the workdir itself (the gate hook's option); nothing is run from it
            attached = a.partition("=")[2] if a.startswith("-") else ""           # --config=PATH: the value is a path too
            for v in (a, attached) if attached else (a,):
                if os.path.isabs(v):
                    named.append(("a hook argument", v))
                elif os.path.lexists(os.path.join(wd, v)):
                    raise Refusal("program_in_workdir", "a relative hook argument names a path in the workdir (the hook runs with cwd /)")
        check_not_in_workdir(wd, named)
        check_managed_files(managed_dir, wd)
        flag = hook_settings(python, wrapper, hook, hook_timeout)
        sp = os.path.join(tmp, "settings.json")
        fd = os.open(sp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)       # fresh name in the private directory
        try:
            data = json.dumps(flag).encode("utf-8")
            while data:
                data = data[os.write(fd, data):]
        finally:
            os.close(fd)
        argv = build_argv(exe, model, sp, list(tools), max_turns, sorted(allowed))
        start = time.monotonic()
        proc = _Proc(argv, env, wd)
        early = []
        got = _control(proc, start + CONTROL_WAIT, early)
        version = got["k1"].get("claude_code_version")
        if version not in PROBED_CLI_VERSIONS:
            raise Refusal("cli_version", "CLI version %s was not probed (PROBED_CLI_VERSIONS)" % _ri(version))
        check_reload_shape(got["k2"])
        plugins = got["k2"]["plugins"]
        check_plugins(plugins, got["k2"]["error_count"], allowed, wd)
        if got["k2"]["mcpServers"] != []:
            raise Refusal("mcp_server", "MCP servers are connected")
        check_settings_answer(got["k3"], flag, wd)
        # --- verdict reached with no user message sent: start the turn
        proc.send({"type": "user", "message": {"role": "user", "content": prompt}, "parent_tool_use_id": None,
                   "session_id": ""})
        deadline = start + timeout
        seen_init = False
        while True:
            ln = proc.line(deadline)
            if ln is None:
                if not seen_init:
                    raise Refusal("init_missing", "the CLI ended or went silent after the prompt without system/init")
                break
            try:
                d = json.loads(ln)
            except ValueError:
                d = {}
            if d.get("type") == "control_response":
                continue
            if not seen_init:
                if d.get("type") == "system" and d.get("subtype") != "init":
                    out.write(ln)
                    continue
                check_init(d, version, plugins, tools)
                seen_init = True
            out.write(ln)
            out.flush()
            if d.get("type") == "result":
                proc.p.stdin.close()
                break
        if time.monotonic() >= deadline and proc.p.poll() is None:
            proc.kill()
            err.write("REFUSE [timeout]: run exceeded %ss and was killed\n" % timeout)
            return 124
        try:
            rc = proc.p.wait(timeout=max(1.0, deadline - time.monotonic()))
            proc.close()
            return rc
        except subprocess.TimeoutExpired:
            proc.kill()
            return 124
    except Refusal as r:
        if proc:
            proc.kill()
        err.write("REFUSE [%s]: %s\n" % (r.code, r.detail))
        return REFUSED
    except OSError as ex:
        if proc:
            proc.kill()
        err.write("REFUSE [cli_io]: %s while starting or talking to the CLI\n" % type(ex).__name__)
        return REFUSED
    finally:
        if proc and proc.p.poll() is None:
            proc.kill()
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
