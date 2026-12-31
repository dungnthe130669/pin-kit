"""AUT-82 gated-run launcher (adapters/claude_code_launch.py, adapters/hook_failclosed.py, bin/kit-gated-run).
Every test uses tests/fixtures/gated-launch/fake_claude.py as the CLI: no model, no network. The fake records argv, the
environment and every stdin message, so a refusal can be shown to happen before any user message was written."""
import io, json, os, shutil, stat, subprocess, sys, tempfile, unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from adapters import claude_code_launch as L  # noqa: E402

FAKE = os.path.join(KIT, "tests", "fixtures", "gated-launch", "fake_claude.py")
WRAPPER = os.path.join(KIT, "adapters", "hook_failclosed.py")
EV = {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": "/x/a.txt", "content": "c"}}


def script(path, body):
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\n" + body + "\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


class Base(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="gl-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.wd = os.path.join(self.root, "wd")
        self.bin = os.path.join(self.root, "bin")
        os.makedirs(self.wd)
        os.makedirs(self.bin)
        self.claude = os.path.join(self.bin, "claude")
        shutil.copy(FAKE, self.claude)
        os.chmod(self.claude, 0o755)
        self.hook = script(os.path.join(self.bin, "hook.sh"), "cat >/dev/null; exit 2")
        self.managed = os.path.join(self.root, "managed")
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.root,
                    "ANTHROPIC_API_KEY": "sentinel-value-1", "NODE_OPTIONS": "--require /nonexistent.js",
                    "SOME_OTHER": "x"}

    def scenario(self, **kw):
        with open(os.path.join(self.bin, "scenario.json"), "w") as fh:
            json.dump(kw, fh)

    def run_launch(self, **kw):
        if not os.path.exists(os.path.join(self.bin, "scenario.json")):
            self.scenario()
        out, err = io.BytesIO(), io.StringIO()
        args = dict(prompt="do it", workdir=self.wd, model="m-test", hook_argv=[self.hook], tools=["Read", "Write"],
                    claude=self.claude, environ=self.env, managed_dir=self.managed, out=out, err=err, timeout=30)
        args.update(kw)
        rc = L.launch(**args)
        return rc, out.getvalue().decode(), err.getvalue()

    def log(self):
        with open(os.path.join(self.bin, "log.json")) as fh:
            return json.load(fh)

    def user_messages(self):
        try:
            return [m for m in self.log()["stdin"] if m.get("type") == "user"]
        except FileNotFoundError:
            return []

    def assertRefused(self, code, **kw):
        rc, out, err = self.run_launch(**kw)
        self.assertEqual(rc, L.REFUSED, (out, err))
        self.assertIn("REFUSE [%s]" % code, err)
        self.assertEqual(self.user_messages(), [], "a user message was sent before the refusal")
        return err


class Starts(Base):
    def test_clean_setup_starts_and_sends_the_prompt_after_the_checks(self):
        rc, out, err = self.run_launch()
        self.assertEqual((rc, err), (0, ""))
        kinds = [m.get("type") if m.get("type") == "user" else m["request"]["subtype"] for m in self.log()["stdin"]]
        self.assertEqual(kinds, ["initialize", "reload_plugins", "get_settings", "user"])
        self.assertIn('"subtype": "init"', out)
        self.assertIn('"type": "result"', out)

    def test_argv_is_built_by_the_launcher(self):
        self.run_launch()
        a = self.log()["argv"]
        self.assertEqual(a[a.index("--setting-sources") + 1], "")
        for f in ("--strict-mcp-config", "--no-session-persistence", "--disable-slash-commands", "-p"):
            self.assertIn(f, a)
        self.assertEqual(a[a.index("--input-format") + 1], "stream-json")
        self.assertEqual(a[a.index("--permission-mode") + 1], "dontAsk")
        self.assertEqual(a[a.index("--tools") + 1], "Read,Write")
        for f in ("--bare", "--safe-mode", "--plugin-dir", "--dangerously-skip-permissions", "--add-dir", "--resume"):
            self.assertNotIn(f, a)
        self.assertEqual(self.log()["cwd"], self.wd)

    def test_child_environment_is_an_allowlist(self):
        self.run_launch()
        env = self.log()["env"]
        self.assertNotIn("NODE_OPTIONS", env)
        self.assertNotIn("SOME_OTHER", env)
        self.assertTrue(env.get("ANTHROPIC_API_KEY") == "sentinel-value-1")   # passed by name, never printed
        self.assertLessEqual(set(env) - {"PWD", "SHLVL", "_", "LC_CTYPE"}, set(L.ENV_PASS))

    def test_hook_is_wrapped_fail_closed_with_onfailure_block(self):
        self.scenario(hook_event=EV)
        rc, out, err = self.run_launch()
        h = self.log()["hook"]
        self.assertEqual(h["rc"], 2)
        sh = h["settings_hook"]
        self.assertEqual(sh["onFailure"], "block")
        self.assertEqual(sh["args"][:2], ["-I", os.path.realpath(WRAPPER)])
        self.assertEqual(sh["args"][-1], os.path.realpath(self.hook))
        self.assertGreater(sh["timeout"], 60)

    def test_reviewed_plugin_dir_outside_the_workdir_is_allowed(self):
        pdir = os.path.join(self.root, "reviewed-plugin")
        os.makedirs(pdir)
        self.scenario(plugins=[{"name": "rev", "path": pdir, "source": "rev@inline"}])
        rc, out, err = self.run_launch(plugin_dirs=[pdir])
        self.assertEqual((rc, err), (0, ""))
        a = self.log()["argv"]
        self.assertEqual(a[a.index("--plugin-dir") + 1], pdir)


class RefusesPlugins(Base):
    def test_unreviewed_non_builtin_plugin(self):
        self.scenario(plugins=[{"name": "mod", "path": os.path.join(self.root, "m"), "source": "mod@m"}])
        self.assertRefused("plugin_not_allowed")

    def test_plugin_loaded_from_inside_the_workdir(self):
        self.scenario(plugins=[{"name": "mod", "path": os.path.join(self.wd, "mod"), "source": "mod@inline"}])
        self.assertRefused("plugin_in_workdir")

    def test_builtin_name_with_a_real_path_is_not_builtin(self):
        self.scenario(plugins=[{"name": "cc-plugin-x", "path": os.path.join(self.root, "m"), "source": "cc-plugin-x@builtin"}])
        self.assertRefused("plugin_not_allowed")

    def test_plugin_dir_option_inside_the_workdir(self):
        d = os.path.join(self.wd, "p")
        os.makedirs(d)
        self.assertRefused("plugin_in_workdir", plugin_dirs=[d])

    def test_plugin_dirs_environment_variable(self):
        self.env["CLAUDE_CODE_PLUGIN_DIRS"] = self.wd
        self.assertRefused("plugin_dirs_env")

    def test_directory_marketplace_inside_the_workdir(self):
        self.scenario(extra_sources=[], effective_extra={
            "extraKnownMarketplaces": {"m": {"source": {"source": "directory", "path": os.path.join(self.wd, "mkt")}}}})
        self.assertRefused("plugin_in_workdir")

    def test_directory_marketplace_in_a_managed_file(self):
        os.makedirs(self.managed)
        with open(os.path.join(self.managed, "managed-settings.json"), "w") as fh:
            json.dump({"extraKnownMarketplaces": {"m": {"source": {"source": "directory", "path": self.wd}}}}, fh)
        self.assertRefused("plugin_in_workdir")

    def test_plugin_load_errors(self):
        self.scenario(error_count=1)
        self.assertRefused("plugin_error")

    def test_enabled_plugins_in_effective_settings(self):
        self.scenario(effective_extra={"enabledPlugins": {"x@y": True}})
        self.assertRefused("plugin_not_allowed")

    def test_mcp_server_connected(self):
        self.scenario(mcpServers=[{"name": "s", "status": "connected"}])
        self.assertRefused("mcp_server")


class RefusesHooksOff(Base):
    def test_bare_environment_equivalent(self):
        self.env["CLAUDE_CODE_SIMPLE"] = "1"
        self.assertRefused("hooks_off_env")

    def test_safe_mode_environment_equivalent(self):
        self.env["CLAUDE_CODE_SAFE_MODE"] = "1"
        self.assertRefused("hooks_off_env")

    def test_disable_all_hooks_in_effective_settings(self):
        self.scenario(effective_extra={"disableAllHooks": True})
        self.assertRefused("hooks_off")

    def test_disable_all_hooks_in_a_managed_file(self):
        os.makedirs(os.path.join(self.managed, "managed-settings.d"))
        with open(os.path.join(self.managed, "managed-settings.d", "10.json"), "w") as fh:
            json.dump({"disableAllHooks": True}, fh)
        self.assertRefused("hooks_off")

    def test_allow_managed_hooks_only(self):
        self.scenario(effective_extra={"allowManagedHooksOnly": True})
        self.assertRefused("hooks_off")

    def test_settings_env_block_turning_hooks_off(self):
        self.scenario(effective_extra={"env": {"CLAUDE_CODE_SAFE_MODE": "1"}})
        self.assertRefused("hooks_off_env")

    def test_another_settings_source_is_loaded(self):
        self.scenario(extra_sources=[{"source": "userSettings", "settings": {}}])
        self.assertRefused("settings_source")

    def test_launcher_settings_not_loaded(self):
        self.scenario(drop_flag=True)
        self.assertRefused("hook_missing")

    def test_effective_hooks_differ(self):
        self.scenario(effective_extra={"hooks": {}})
        self.assertRefused("hook_missing")

    def test_no_bare_or_safe_mode_flag_can_reach_argv(self):
        self.run_launch()
        a = self.log()["argv"]
        self.assertFalse({"--bare", "--safe-mode"} & set(a))


class RefusesUnreadable(Base):
    def test_unparseable_managed_file(self):
        os.makedirs(self.managed)
        with open(os.path.join(self.managed, "managed-settings.json"), "w") as fh:
            fh.write("{not json")
        self.assertRefused("settings_unparseable")

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_unreadable_managed_file(self):
        os.makedirs(self.managed)
        p = os.path.join(self.managed, "managed-mcp.json")
        with open(p, "w") as fh:
            fh.write("{}")
        os.chmod(p, 0)
        self.assertRefused("settings_unreadable")

    def test_unprobed_cli_version(self):
        self.scenario(version="9.9.9")
        self.assertRefused("cli_version")

    def test_control_request_refused(self):
        self.scenario(control_fail=["get_settings"])
        self.assertRefused("control_error")

    def test_control_request_unanswered(self):
        self.scenario(control_silent=["reload_plugins"])
        old = L.CONTROL_WAIT
        L.CONTROL_WAIT = 1.0
        try:
            self.assertRefused("control_unanswered")
        finally:
            L.CONTROL_WAIT = old

    def test_init_or_turn_output_before_the_prompt(self):
        self.scenario(pre_lines=[{"type": "system", "subtype": "init"}])
        self.assertRefused("control_unexpected")
        self.scenario(pre_lines=[{"type": "assistant"}])
        self.assertRefused("control_unexpected")

    def test_missing_init_after_the_prompt_kills_the_run(self):
        self.scenario(turn_before_init=True)
        rc, out, err = self.run_launch()
        self.assertEqual(rc, L.REFUSED)
        self.assertIn("REFUSE [init_missing]", err)

    def test_init_mismatch_kills_the_run(self):
        self.scenario(init_override={"plugins": [{"name": "late", "path": "/x"}]})
        rc, out, err = self.run_launch()
        self.assertIn("REFUSE [init_mismatch]", err)
        self.scenario(init_override={"permissionMode": "bypassPermissions"})
        rc, out, err = self.run_launch()
        self.assertIn("REFUSE [init_mismatch]", err)

    def test_missing_cli(self):
        rc, out, err = self.run_launch(claude=os.path.join(self.root, "nope"))
        self.assertEqual(rc, L.REFUSED)
        self.assertIn("REFUSE [cli_missing]", err)


class RefusesProgramsInWorkdir(Base):
    def test_hook_program_inside_the_workdir(self):
        h = script(os.path.join(self.wd, "hook.sh"), "exit 2")
        self.assertRefused("program_in_workdir", hook_argv=[h])

    def test_hook_script_argument_inside_the_workdir(self):
        h = script(os.path.join(self.wd, "hook.py"), "exit 2")
        self.assertRefused("program_in_workdir", hook_argv=["sh", h])

    def test_attached_option_value_inside_the_workdir(self):
        h = script(os.path.join(self.wd, "rules.json"), "{}")
        ln = os.path.join(self.root, "rules-link")
        os.symlink(h, ln)
        for arg in ("--config=" + h, "-c=" + h, "--config=" + ln, "--config=" + self.wd, "--config=rules.json",
                    "--workdir=" + self.wd, "--config=x=" + h):
            with self.subTest(arg=arg):
                if arg == "--config=x=" + h:        # the value is what follows the FIRST '=': here a relative name that is absent
                    self.assertEqual(self.run_launch(hook_argv=[self.hook, arg])[0], 0)
                else:
                    self.assertRefused("program_in_workdir", hook_argv=[self.hook, arg])

    def test_attached_option_value_outside_the_workdir_starts(self):
        for arg in ("--config=" + self.hook, "--config=absent.json", "--config=", "name=" + self.wd):
            with self.subTest(arg=arg):
                rc, out, err = self.run_launch(hook_argv=[self.hook, arg])
                self.assertEqual((rc, err), (0, ""))

    def test_hook_symlink_into_the_workdir(self):
        h = script(os.path.join(self.wd, "real.sh"), "exit 2")
        ln = os.path.join(self.root, "link.sh")
        os.symlink(h, ln)
        self.assertRefused("program_in_workdir", hook_argv=[ln])

    def test_cli_inside_the_workdir(self):
        c = os.path.join(self.wd, "claude")
        shutil.copy(FAKE, c)
        os.chmod(c, 0o755)
        self.assertRefused("program_in_workdir", claude=c)

    def test_kit_installation_inside_the_workdir(self):
        rc, out, err = self.run_launch(workdir=KIT)
        self.assertEqual(rc, L.REFUSED)
        self.assertIn("REFUSE [program_in_workdir]", err)

    def test_missing_hook_program(self):
        self.assertRefused("hook_missing", hook_argv=[os.path.join(self.root, "nope")])


class Fix1Review(Base):
    """Product-owner review 20261320, items 1-5."""

    def test_relative_hook_argument_naming_a_workdir_file_is_refused(self):
        script(os.path.join(self.wd, "hook.py"), "exit 0")
        old = os.getcwd()
        os.chdir(self.root)                     # launcher started elsewhere: hook.py does not exist relative to it
        try:
            self.assertRefused("program_in_workdir", hook_argv=["sh", "hook.py"])
        finally:
            os.chdir(old)

    def test_hook_runs_with_cwd_root_not_the_workdir(self):
        h = script(os.path.join(self.bin, "pwd.sh"), "cat >/dev/null; printf '%s' \"$(pwd)\" > " + os.path.join(self.root, "hookcwd") + "; exit 0")
        self.scenario(hook_event=EV)
        rc, out, err = self.run_launch(hook_argv=[h])
        self.assertEqual(self.log()["hook"]["rc"], 0, err)
        with open(os.path.join(self.root, "hookcwd")) as fh:
            self.assertEqual(fh.read(), "/")

    def test_path_entries_relative_empty_or_inside_the_workdir_are_dropped(self):
        wbin = os.path.join(self.wd, "venv", "bin")
        os.makedirs(wbin)
        self.env["PATH"] = os.pathsep.join([wbin, "", "rel/bin", self.bin, os.environ.get("PATH", "/usr/bin:/bin")])
        rc, out, err = self.run_launch()
        self.assertEqual(rc, 0, err)
        parts = self.log()["env"]["PATH"].split(os.pathsep)
        self.assertNotIn(wbin, parts)
        self.assertNotIn("", parts)
        self.assertNotIn("rel/bin", parts)
        self.assertIn(self.bin, parts)

    def test_cli_found_only_in_a_workdir_path_entry_is_not_used(self):
        wbin = os.path.join(self.wd, "bin")
        os.makedirs(wbin)
        shutil.copy(FAKE, os.path.join(wbin, "claude"))
        os.chmod(os.path.join(wbin, "claude"), 0o755)
        self.env["PATH"] = wbin + os.pathsep + "/usr/bin:/bin"
        self.assertRefused("cli_missing", claude="claude")

    def test_hook_found_only_in_a_workdir_path_entry_is_not_used(self):
        wbin = os.path.join(self.wd, "bin")
        os.makedirs(wbin)
        script(os.path.join(wbin, "myhook"), "exit 0")
        self.env["PATH"] = wbin + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin")
        self.assertRefused("hook_missing", hook_argv=["myhook"])

    def test_config_dir_inside_the_workdir(self):
        self.env["CLAUDE_CONFIG_DIR"] = os.path.join(self.wd, "cfg")
        self.assertRefused("config_in_workdir")

    def test_home_inside_the_workdir_when_config_dir_unset(self):
        self.env["HOME"] = self.wd
        self.assertRefused("config_in_workdir")

    def test_home_inside_the_workdir_is_fine_when_config_dir_is_outside(self):
        self.env["HOME"] = self.wd
        self.env["CLAUDE_CONFIG_DIR"] = os.path.join(self.root, "cfg")
        rc, out, err = self.run_launch()
        self.assertEqual((rc, err), (0, ""))

    def test_eof_after_the_prompt_without_init_is_a_refusal(self):
        self.scenario(exit_on_user=True)
        rc, out, err = self.run_launch()
        self.assertEqual(rc, L.REFUSED, (out, err))
        self.assertIn("REFUSE [init_missing]", err)

    def test_broken_pipe_is_a_refusal_not_a_traceback(self):
        real = L._Proc.send

        def broken(self_, obj):
            if obj.get("type") == "user":
                raise BrokenPipeError(32, "Broken pipe")
            return real(self_, obj)
        L._Proc.send = broken
        try:
            rc, out, err = self.run_launch()
        finally:
            L._Proc.send = real
        self.assertEqual(rc, L.REFUSED)
        self.assertIn("REFUSE [cli_io]", err)

    def test_cli_that_cannot_be_executed_is_a_refusal(self):
        with open(self.claude, "w") as fh:
            fh.write("\x7fELFgarbage")
        rc, out, err = self.run_launch()
        self.assertEqual(rc, L.REFUSED)
        self.assertIn("REFUSE [cli_io]", err)

    def test_model_or_tool_starting_with_a_dash_is_refused(self):
        self.assertRefused("usage", model="--dangerously-skip-permissions")
        self.assertRefused("usage", tools=["Read", "--bare"])
        self.assertRefused("usage", tools=["-x"])


class Fix2Shapes(Base):
    """Other-vendor review 20261321 item 2: control answers must have exact shapes, not truthiness."""

    def test_error_count_must_be_an_int_zero(self):
        for bad in (None, False, "0", 0.0, [], {}):
            self.scenario(error_count=bad)
            self.assertRefused("control_unexpected" if bad is not False else "control_unexpected")

    def test_error_count_missing(self):
        self.scenario(omit_reload=["error_count"])
        self.assertRefused("control_unexpected")

    def test_plugins_must_be_a_list(self):
        for bad in ({}, "x", None):
            self.scenario(plugins_raw=bad)
            self.assertRefused("control_unexpected")

    def test_mcp_servers_must_be_present_and_an_empty_list(self):
        self.scenario(omit_reload=["mcpServers"])
        self.assertRefused("control_unexpected")
        for bad in ({}, "", None, 0, False):
            self.scenario(mcpServers=bad)
            self.assertRefused("control_unexpected")

    def test_control_response_body_must_be_an_object(self):
        for sub in ("initialize", "reload_plugins", "get_settings"):
            for bad in (None, [], "x"):
                self.scenario(raw_body={sub: bad})
                self.assertRefused("control_unexpected")

    def test_version_must_be_a_string(self):
        self.scenario(version=2.1)
        self.assertRefused("cli_version")

    def test_init_mcp_servers_must_be_present_and_an_empty_list(self):
        for ov in ({"mcp_servers": None}, {"mcp_servers": {}}, {"mcp_servers": ""}):
            self.scenario(init_override=ov)
            rc, out, err = self.run_launch()
            self.assertIn("REFUSE [init_mismatch]", err, ov)
        self.scenario(init_drop=["mcp_servers"])
        rc, out, err = self.run_launch()
        self.assertIn("REFUSE [init_mismatch]", err)


class Fix2Isolation(unittest.TestCase):
    """Item 1: the entry point runs isolated and refuses when it is not; a planted module never runs the supported way."""
    BIN = os.path.join(KIT, "bin", "kit-gated-run")

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp(prefix="gli-"))
        self.addCleanup(shutil.rmtree, self.d, True)
        for mod in ("shlex", "sitecustomize", "usercustomize", "json", "core"):
            with open(os.path.join(self.d, mod + ".py"), "w") as fh:
                fh.write("open(%r, 'a').write(%r)\n" % (os.path.join(self.d, "MARKER"), mod + "\n"))
        self.env = dict(os.environ, PYTHONPATH=self.d, PYTHONSTARTUP=os.path.join(self.d, "shlex.py"))

    def run_(self, argv):
        return subprocess.run(argv, cwd=self.d, env=self.env, capture_output=True, text=True, timeout=60)

    def marker(self):
        p = os.path.join(self.d, "MARKER")
        return open(p).read() if os.path.exists(p) else ""

    def test_shebang_runs_isolated(self):
        with open(self.BIN) as fh:
            first = fh.readline().split()
        self.assertEqual(first[-1], "-I", first)

    def test_supported_invocation_runs_no_planted_module(self):
        for argv in ([self.BIN, "--help"], [self.BIN, "--zz-not-a-flag"], [sys.executable, "-I", self.BIN, "--help"]):
            r = self.run_(argv)
            self.assertNotIn("not_isolated", r.stderr, argv)
            self.assertEqual(self.marker(), "", argv)

    def test_through_a_symlink(self):
        ln = os.path.join(self.d, "kgr")
        os.symlink(self.BIN, ln)
        r = self.run_([ln, "--help"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.marker(), "")

    def test_not_isolated_is_refused_before_any_sys_path_import(self):
        r = self.run_([sys.executable, self.BIN, "--help"])
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn("REFUSE [not_isolated]", r.stderr)
        self.assertNotIn("shlex", self.marker())      # sitecustomize may already have run: that is why -I is the only way
        self.assertNotIn("core", self.marker())


class WrapperFailsClosed(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="glw-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def wrap(self, body, timeout="5", raw=None):
        prog = raw if raw is not None else [script(os.path.join(self.d, "h.sh"), body)]
        r = subprocess.run([sys.executable, "-I", WRAPPER, "--timeout", timeout, "--"] + prog, input=json.dumps(EV).encode(),
                           capture_output=True, timeout=30)
        return r.returncode, r.stdout.decode()

    def test_exit_2_stays_2(self):
        self.assertEqual(self.wrap("cat >/dev/null; exit 2")[0], 2)

    def test_other_exit_codes_become_2(self):
        for c in (1, 3, 127, 255):
            self.assertEqual(self.wrap("exit %d" % c)[0], 2, c)

    def test_crash_by_signal_becomes_2(self):
        self.assertEqual(self.wrap("kill -9 $$")[0], 2)

    def test_timeout_becomes_2(self):
        self.assertEqual(self.wrap("sleep 20", timeout="0.5")[0], 2)

    def test_missing_program_becomes_2(self):
        self.assertEqual(self.wrap("", raw=[os.path.join(self.d, "nope")])[0], 2)

    def test_garbage_stdout_on_exit_0_becomes_2(self):
        for out in ("garbage", "{not json}", "[1]", '{"a": 1}', '{"hookSpecificOutput": {"hookEventName": "PreToolUse", '
                    '"permissionDecision": "yes"}}', '{"x":1}\\n{"y":2}'):
            self.assertEqual(self.wrap("printf '%s' '" + out + "'")[0], 2, out)

    def test_malformed_value_types_become_2(self):
        bad = [
            {"continue": "yes"}, {"continue": 1}, {"suppressOutput": "true"}, {"stopReason": 5}, {"systemMessage": ["x"]},
            {"hookSpecificOutput": None}, {"hookSpecificOutput": []}, {"hookSpecificOutput": {}},
            {"hookSpecificOutput": {"hookEventName": "PostToolUse"}},
            {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": None}},
            {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": ["allow"]}},
            {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecisionReason": 3}},
            {"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": {}}},
            {"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": "x"}},
            {"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": []}},
        ]
        for doc in bad:
            path = os.path.join(self.d, "out.json")
            with open(path, "w") as fh:
                json.dump(doc, fh)
            self.assertEqual(self.wrap("cat >/dev/null; cat " + path)[0], 2, doc)

    def test_nan_and_infinity_become_2(self):
        for raw in ('{"stopReason": "x", "continue": NaN}', '{"x": Infinity}', '{"systemMessage": -Infinity}',
                    '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": {"n": NaN}}}'):
            path = os.path.join(self.d, "out.json")
            with open(path, "w") as fh:
                fh.write(raw)
            self.assertEqual(self.wrap("cat >/dev/null; cat " + path)[0], 2, raw)

    def test_well_typed_full_output_passes(self):
        doc = {"continue": True, "suppressOutput": False, "stopReason": "s", "systemMessage": "m",
               "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": "r",
                                      "additionalContext": "c", "updatedInput": {"file_path": "/x"}}}
        path = os.path.join(self.d, "out.json")
        with open(path, "w") as fh:
            json.dump(doc, fh)
        rc, out = self.wrap("cat >/dev/null; cat " + path)
        self.assertEqual((rc, json.loads(out)), (0, doc))

    def test_clean_exit_0_passes_through(self):
        self.assertEqual(self.wrap("cat >/dev/null; exit 0"), (0, ""))
        doc = '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "r"}}'
        rc, out = self.wrap("cat >/dev/null; printf '%s' '" + doc + "'")
        self.assertEqual((rc, json.loads(out)), (0, json.loads(doc)))

    def test_bad_wrapper_usage_becomes_2(self):
        r = subprocess.run([sys.executable, "-I", WRAPPER, "--nope"], input=b"{}", capture_output=True, timeout=30)
        self.assertEqual(r.returncode, 2)

    def test_huge_output_becomes_2(self):
        self.assertEqual(self.wrap("head -c 2000000 /dev/zero | tr '\\0' 'a'")[0], 2)


class Cli(unittest.TestCase):
    BIN = os.path.join(KIT, "bin", "kit-gated-run")

    def test_no_pass_through_flags(self):
        r = subprocess.run([sys.executable, "-I", self.BIN, "--workdir", "/tmp", "--model", "m", "--hook", "x", "--prompt", "p",
                            "--bare"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage error", r.stderr)

    def test_dash_values_are_usage_errors(self):
        for extra in (["--model", "-x", "--tools", "Read"], ["--model", "m", "--tools", "-bare"], ["--model", "m", "--tools", "Read,-x"]):
            r = subprocess.run([sys.executable, "-I", self.BIN, "--workdir", "/tmp", "--hook", "x", "--prompt", "p"] + extra,
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 2, (extra, r.stderr))
            self.assertIn("usage error", r.stderr)

    def test_non_finite_numbers_are_usage_errors_not_tracebacks(self):
        d = os.path.realpath(tempfile.mkdtemp(prefix="glc-"))
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "wd"))
        cli = os.path.join(d, "claude")
        shutil.copy(FAKE, cli)
        os.chmod(cli, 0o755)
        with open(os.path.join(d, "scenario.json"), "w") as fh:
            json.dump({}, fh)
        base = [sys.executable, "-I", self.BIN, "--workdir", os.path.join(d, "wd"), "--model", "m", "--hook", "true",
                "--prompt", "p", "--cli", cli]
        for flag in ("--timeout", "--hook-timeout", "--max-turns"):
            for v in ("nan", "inf", "-inf", "1e999", "0x10", "-1", "0"):
                r = subprocess.run(base + [flag, v], capture_output=True, text=True, timeout=60, cwd=d)
                self.assertEqual(r.returncode, 2, (flag, v, r.stderr[-300:]))
                self.assertNotIn("Traceback", r.stderr, (flag, v))

    def test_launch_refuses_non_finite_limits(self):
        for kw in ({"timeout": float("nan")}, {"timeout": float("inf")}, {"hook_timeout": float("nan")}, {"hook_timeout": 0},
                   {"max_turns": 0}, {"max_turns": True}):
            err = io.StringIO()
            rc = L.launch("p", "/nonexistent-wd", "m", ["true"], err=err, out=io.BytesIO(), environ={}, **kw)
            self.assertEqual(rc, L.REFUSED, kw)
            self.assertIn("REFUSE [usage]", err.getvalue(), kw)

    def test_help(self):
        r = subprocess.run([sys.executable, "-I", self.BIN, "--help"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0)
        self.assertIn("same uid", r.stdout)


if __name__ == "__main__":
    unittest.main()
