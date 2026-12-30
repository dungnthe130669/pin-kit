"""The built wheel must ship the autonomy data (core/data/capabilities.json, schemas/autonomy/*.json) and, since B13 S2b (0.25.22), the
pinned seccomp syscall table (core/data/seccomp_x86_64.json, loaded by core/bsh_seccomp.py) where the loaders look for them.
Builds a wheel in a temp dir, installs it into a CLEAN venv, and loads the registry + every autonomy schema through the public loaders
from a neutral cwd. Skips (loudly) only when pip/venv build tooling is unavailable."""
import glob, json, os, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# policy_revision of the registry: the namespace move (0.25.12) changed not one byte of its content (0a2a52aa... before and after). B13 S1
# (0.25.15) edited the registry on purpose (bounded shell), so the pin moved; S1c3 (0.25.19) added `git_config_allowlist` on purpose
# (policy_revision changes once: 5aecbef7... -> d9a4b762...); 0.25.24 made the `acl` protected pattern linear (same matches, new
# revision); 0.25.28 added the `harness_extensions` protected entry and the `harness_links` names (D-156, new revision); 0.25.30 added
# `network_internal`/`url_rules`, `auto_run_files`/`entry_dirs` and the `internal` class (D-161, new revision); the wheel must carry exactly this file.
REVISION = "15813b2ffb79e450d6ad90c6bad0d2174e389b88d5376d794a74b3c17e731f87"

PROBE = r'''
import json, os, sys
from core import autonomy_policy as pol, schema_check as sc
import core
root = os.path.dirname(os.path.dirname(os.path.abspath(core.__file__)))
assert os.path.abspath(pol.REGISTRY_PATH).startswith(root) and "site-packages" in root, root
assert os.path.isfile(pol.REGISTRY_PATH), pol.REGISTRY_PATH
assert os.path.abspath(pol.REGISTRY_PATH) == os.path.join(root, "core", "data", "capabilities.json"), pol.REGISTRY_PATH
import importlib.util
assert importlib.util.find_spec("policy") is None, "a top-level `policy` package is installed"
assert not os.path.exists(os.path.join(root, "policy")), "policy/ directory in site-packages"
reg = pol.load_registry()
names = sorted(os.listdir(sc.AUTONOMY_SCHEMAS))
assert names, "no autonomy schemas installed"
for n in names:
    assert isinstance(sc.load_autonomy(n), dict), n
from core import bsh_seccomp
assert os.path.abspath(bsh_seccomp.TABLE_PATH) == os.path.join(root, "core", "data", "seccomp_x86_64.json"), bsh_seccomp.TABLE_PATH
bsh_seccomp.classify()
from core import autonomy_roles as ar
assert os.path.abspath(ar.ROLES_PATH) == os.path.join(root, "core", "data", "roles.json"), ar.ROLES_PATH
assert set(ar.load_roles(reg)) == set(ar.REQUIRED_ROLES)
print(json.dumps({"revision": pol.revision(reg), "registry": pol.REGISTRY_PATH, "schemas": names, "seccomp_rev": bsh_seccomp.seccomp_rev(),
                  "seccomp_program": bsh_seccomp.program_sha256()}))
'''


class WheelData(unittest.TestCase):
    def test_installed_wheel_loads_registry_and_autonomy_schemas(self):
        with tempfile.TemporaryDirectory(prefix="kit-wheel-") as t:
            whl = os.path.join(t, "whl"); src = os.path.join(t, "src")
            import shutil
            shutil.copytree(KIT, src, ignore=shutil.ignore_patterns(".git", "build", "*.egg-info", "__pycache__", "dist"))
            r = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-q", "-w", whl, src],
                               capture_output=True, text=True)
            if r.returncode != 0:
                self.skipTest("SKIPPED (no wheel build tooling: pip/setuptools unavailable): " + r.stderr[-300:])
            wheels = glob.glob(os.path.join(whl, "*.whl"))
            self.assertEqual(len(wheels), 1, wheels)
            v = os.path.join(t, "venv")
            subprocess.run([sys.executable, "-m", "venv", v], check=True)
            r = subprocess.run([os.path.join(v, "bin", "pip"), "install", "-q", "--no-deps", wheels[0]], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr[-500:])
            neutral = os.path.join(t, "neutral"); os.mkdir(neutral)
            r = subprocess.run([os.path.join(v, "bin", "python"), "-I", "-c", PROBE], cwd=neutral, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            out = json.loads(r.stdout.strip().splitlines()[-1])
            self.assertEqual(out["revision"], REVISION, "registry content changed by the move (policy_revision differs)")
            self.assertEqual(out["schemas"], sorted(os.path.basename(p) for p in glob.glob(os.path.join(KIT, "schemas", "autonomy", "*.json"))))
            from core import bsh_seccomp
            self.assertEqual((out["seccomp_rev"], out["seccomp_program"]), (bsh_seccomp.seccomp_rev(), bsh_seccomp.program_sha256()))

    def test_source_registry_revision_unchanged_and_no_policy_dir(self):
        from core import autonomy_policy as pol
        self.assertEqual(pol.revision(pol.load_registry()), REVISION)
        self.assertEqual(pol.REGISTRY_PATH, os.path.join(KIT, "core", "data", "capabilities.json"))
        self.assertFalse(os.path.exists(os.path.join(KIT, "policy")))


if __name__ == "__main__":
    unittest.main()
