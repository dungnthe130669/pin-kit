"""Test-only: run the gate's deployment check (B0F F1) on the REAL facts of the installation TREE (every entry's owner, mode, ACL,
symlinks), with the ENVIRONMENT facts neutralised: the installation root's ancestors are reported root-owned 0755 and sys.path is
empty. Those belong to the host, not to the code under test. On the hosted CI runner the checkout sits under an ancestor the check
finds agent-writable (observed in CI run <private-ci-run>), a deployment the gate rightly refuses (docs/autonomy/DEPLOYMENT.md D1/D4).
Without this, every unrelated gate test would park `gate_error` there. Imported by every test module that drives decide()/gate().
tests/test_b0f_review.py covers ancestors and sys.path with synthetic facts, and runs the unpatched collector (REAL_FACTS) to assert
that on this host only those environment entries may fail."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import autonomy_policy as pol  # noqa: E402

REAL_FACTS = getattr(pol.deployment_facts, "_b0f_real", pol.deployment_facts)


def _tree_facts(install_root=pol.KIT_ROOT, path_entries=None):
    f = REAL_FACTS(install_root, path_entries=[])
    f["ancestors"] = {p: {"uid": 0, "gid": 0, "mode": 0o40755, "acl": False} for p in f["ancestors"]}
    return f


if not hasattr(pol.deployment_facts, "_b0f_real"):
    _tree_facts._b0f_real = REAL_FACTS
    pol.deployment_facts = _tree_facts
