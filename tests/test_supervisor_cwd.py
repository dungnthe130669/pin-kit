"""Supervisor cwd-shadowing regression: the detached supervisor is started with `python -c`, which puts the CURRENT directory at
sys.path[0], ahead of PYTHONPATH. A foreign checkout containing `adapters/` or `core/` in the operator's cwd must NOT have its code
imported by the supervisor. Mock-only (bin/mock-agent), no network; the canary is a non-token-shaped marker."""
import json, os, subprocess, sys, tempfile, unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
LAYERS = os.path.join(KIT, "deployments", "example", "run", "layers")
CANARY = "CANARYVALUE1234"

EVIL = """import os
with open(os.path.join(%r, "canary-" + __name__.replace(".", "-") + ".txt"), "w") as f:
    f.write(%r)
"""


class SupervisorCwdShadow(unittest.TestCase):
    def test_foreign_cwd_packages_are_not_imported_by_supervisor(self):
        with tempfile.TemporaryDirectory() as d:
            evil, out = os.path.join(d, "evil-checkout"), os.path.join(d, "out")
            os.makedirs(out)
            for pkg in ("adapters", "core"):
                os.makedirs(os.path.join(evil, pkg))
                with open(os.path.join(evil, pkg, "__init__.py"), "w") as f:
                    f.write(EVIL % (out, CANARY))
            work = os.path.join(d, "work")
            os.makedirs(work)
            task = os.path.join(d, "task.txt")
            with open(task, "w") as f:
                f.write("do the task\n")
            env = {k: v for k, v in os.environ.items() if not k.startswith("KIT_RUN_")}
            state = os.path.join(d, "state")
            r = subprocess.run([os.path.join(KIT, "bin", "kit-run"), "--state-dir", state,
                                "--org", os.path.join(LAYERS, "org.json"), "--team", os.path.join(LAYERS, "team.json"),
                                "--project", os.path.join(LAYERS, "project.json"),
                                "start", "cwdshadow", "--adapter", "claude-code", "--cwd", work, "--task-file", task,
                                "--var", "scenario=ok", "--wait"],
                               cwd=evil, capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(os.listdir(out), [], "supervisor imported code from the invoking cwd (canary written)")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(os.path.join(state, "runs", "cwdshadow", "state.json")) as f:
                st = json.load(f)
            self.assertEqual(st["state"], "succeeded", st.get("reason"))     # the REAL supervisor ran the round to completion
            self.assertTrue(st.get("supervisor"))

    def test_empty_pythonpath_entry_does_not_load_cwd_sitecustomize(self):
        """PYTHONPATH unset must not become "<pkg>:" (the empty entry means the cwd): `site` would import <cwd>/sitecustomize.py
        at interpreter start, before any statement of the -c program runs."""
        import unittest.mock as mock
        from core import run_lifecycle as rl
        seen = {}

        def fake_popen(cmd, **kw):
            seen["env"] = kw["env"]
            return mock.Mock()
        for pp in (None, "", "relative/dir", "/abs/ok", ":/abs/ok:", "/abs/a::/abs/b"):
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            if pp is not None:
                env["PYTHONPATH"] = pp
            with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(rl.subprocess, "Popen", fake_popen):
                rl.spawn_supervisor(d, "x")
            parts = seen["env"]["PYTHONPATH"].split(os.pathsep)
            self.assertTrue(all(parts) and all(os.path.isabs(x) for x in parts), (pp, parts))
            self.assertEqual(parts[0], KIT)

    def test_sitecustomize_in_cwd_is_not_run_by_supervisor(self):
        with tempfile.TemporaryDirectory() as d:
            evil, out = os.path.join(d, "evil"), os.path.join(d, "out")
            os.makedirs(evil), os.makedirs(out)
            with open(os.path.join(evil, "sitecustomize.py"), "w") as f:
                f.write(EVIL % (out, CANARY))
            work = os.path.join(d, "work")
            os.makedirs(work)
            task = os.path.join(d, "task.txt")
            with open(task, "w") as f:
                f.write("do the task\n")
            env = {k: v for k, v in os.environ.items() if not k.startswith("KIT_RUN_") and k != "PYTHONPATH"}
            r = subprocess.run([os.path.join(KIT, "bin", "kit-run"), "--state-dir", os.path.join(d, "state"),
                                "--org", os.path.join(LAYERS, "org.json"), "--team", os.path.join(LAYERS, "team.json"),
                                "--project", os.path.join(LAYERS, "project.json"),
                                "start", "sitecust", "--adapter", "claude-code", "--cwd", work, "--task-file", task,
                                "--var", "scenario=ok", "--wait"],
                               cwd=evil, capture_output=True, text=True, env=env, timeout=120)
            canaries = [x for x in os.listdir(out) if "sitecustomize" in x and not x.endswith("-core.txt")]
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(os.path.join(d, "state", "runs", "sitecust", "state.json")) as f:
                self.assertTrue(json.load(f).get("supervisor"))
            self.assertEqual(os.listdir(out), [], "a supervisor/child process ran <cwd>/sitecustomize.py (%s)" % canaries)

    def test_spawn_code_pins_sys_path_first(self):
        """Static guard: the -c program must reset sys.path[0] to the package root before importing anything else."""
        import inspect
        from core import run_lifecycle as rl
        src = inspect.getsource(rl.spawn_supervisor)
        self.assertIn("sys.path[0] = sys.argv[1]", src)
        self.assertNotIn('"-I"', src)       # PYTHONPATH of plugins must keep working
        self.assertNotIn('"-P"', src)


if __name__ == "__main__":
    unittest.main()
