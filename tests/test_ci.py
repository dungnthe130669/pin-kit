"""0.12.0 CI/build artifacts: static guarantees of the workflow + scripts (no network, no build here: `make dist` and
`scripts/release.sh --dry-run` are exercised by scripts/ci.sh / by hand and recorded in the CHANGELOG)."""
import os, re, subprocess, sys, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(p):
    return open(os.path.join(KIT, p), encoding="utf-8").read()


class Workflow(unittest.TestCase):
    raw = read(".github/workflows/ci.yml")
    wf = "\n".join(l for l in raw.splitlines() if not l.lstrip().startswith("#")) + "\n"      # comments may say "no deploy"

    def test_read_only_no_secrets_no_publish(self):
        self.assertRegex(self.wf, r"(?m)^permissions:\n  contents: read\n")
        self.assertNotRegex(self.wf, r"(?i)secrets\.|\$\{\{ *secrets|pypi|twine|upload-artifact|gh release|deploy|docker login|id-token|contents: write")
        self.assertEqual(re.findall(r"(?m)^\s+- run: (.+)$", self.wf), ["./scripts/ci.sh"])           # the workflow only calls the script
        self.assertIn("persist-credentials: false", self.wf)

    def test_matrix_and_triggers(self):
        self.assertRegex(self.wf, r'python-version: \["3\.10", "3\.11", "3\.12", "3\.13"\]')
        self.assertIn("runs-on: ubuntu-latest", self.wf)
        self.assertNotIn("pull_request_target", self.wf)

    def test_actions_are_the_official_ones_only(self):
        self.assertEqual(sorted(set(re.findall(r"uses: ([\w./-]+)@", self.wf))), ["actions/checkout", "actions/setup-python"])


class Scripts(unittest.TestCase):
    def test_ci_runs_every_gate(self):
        ci = read("scripts/ci.sh")
        for step in ("lint", "hygiene", "test", "conformance", "e2e", "install-check", "dist"):
            self.assertRegex(ci, r"(?m)^step %s;" % step)
        self.assertIn("set -euo pipefail", ci)

    def test_requires_python_matches_matrix_floor(self):
        self.assertRegex(read("pyproject.toml"), r'requires-python = ">=3\.10"')

    @staticmethod
    def code(path):
        """script text without comments and without the printed-steps heredoc (text shown to the owner, never executed)."""
        txt = re.sub(r"(?s)cat <<STEPS.*?\nSTEPS\n", "", read(path))
        return "\n".join(l for l in txt.splitlines() if not l.lstrip().startswith("#"))

    def test_release_refuses_without_dry_run_and_never_pushes(self):
        r = subprocess.run([os.path.join(KIT, "scripts", "release.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertNotRegex(self.code("scripts/release.sh"), r"\bpush\b|gh release|twine|git remote")
        self.assertIn("git push origin $TAG", read("scripts/release.sh"))          # ...but the steps ARE printed for the owner

    def test_dist_never_uploads(self):
        self.assertNotRegex(self.code("scripts/dist.sh"), r"twine|upload|\bpush\b|\bgh\b")

    def test_version_files_agree(self):
        v = read("VERSION").strip()
        self.assertRegex(read("CHANGELOG.md"), r"(?m)^## %s\b" % re.escape(v))


if __name__ == "__main__":
    unittest.main()
