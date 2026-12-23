#!/usr/bin/env bash
# make dist: build sdist + wheel in a throwaway /tmp venv, verify the metadata and contents, then install the WHEEL into a second
# clean venv and run the install-check against it. Nothing is uploaded anywhere. Artifacts: $DIST_DIR (default <repo>/dist, gitignored).
# Tooling: `pip install build` (network); offline fallback = the system setuptools PEP 517 backend called in-process.
set -euo pipefail
K="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON:-python3}"
OUT="${DIST_DIR:-$K/dist}"
V="$(mktemp -d /tmp/kit-dist.XXXXXX)"
trap 'rm -rf "$V"' EXIT
rm -rf "$OUT" "$K/build"; mkdir -p "$OUT"
VERSION="$(tr -d '[:space:]' < "$K/VERSION")"
"$PY" -m venv "$V/build-venv"
if "$V/build-venv/bin/pip" install -q build >"$V/pip.log" 2>&1; then
  (cd "$K" && "$V/build-venv/bin/python" -m build --sdist --wheel --outdir "$OUT" >"$V/build.log" 2>&1) || { cat "$V/build.log"; exit 1; }
  echo "dist: built with 'python -m build'"
else
  echo "dist: 'pip install build' failed (offline?), falling back to the setuptools PEP 517 backend (system setuptools)"
  (cd "$K" && "$PY" - "$OUT" >"$V/build.log" 2>&1 <<'PYEOF'
import sys
from setuptools import build_meta as b
print(b.build_sdist(sys.argv[1])); print(b.build_wheel(sys.argv[1]))
PYEOF
  ) || { cat "$V/build.log"; exit 1; }
fi
rm -rf "$K/build"
WHL="$(ls "$OUT"/pin_kit-"$VERSION"-*.whl)"; SDIST="$(ls "$OUT"/pin_kit-"$VERSION".tar.gz)"
[ "$(ls "$OUT" | wc -l)" = "2" ] || { echo "dist: expected exactly 2 artifacts, got: $(ls "$OUT")"; exit 1; }
# --- verify metadata + contents (stdlib only)
"$PY" - "$WHL" "$SDIST" "$K" "$VERSION" <<'PYEOF'
import os, sys, tarfile, zipfile
whl, sdist, k, version = sys.argv[1:5]
z = zipfile.ZipFile(whl)
names = z.namelist()
meta = next(n for n in names if n.endswith(".dist-info/METADATA"))
m = dict(l.split(": ", 1) for l in z.read(meta).decode().splitlines() if ": " in l and not l.startswith(" "))
assert m["Name"] == "pin-kit", m["Name"]
assert m["Version"] == version, (m["Version"], version)
assert m.get("Requires-Python", "").startswith(">="), m.get("Requires-Python")
assert "Requires-Dist" not in z.read(meta).decode(), "stdlib-only claim broken: wheel declares dependencies"
bins = sorted(os.listdir(os.path.join(k, "bin")))
scripts = {n.split("/")[-1] for n in names if ".data/scripts/" in n}
assert set(bins) <= scripts, "bin/ tools missing from the wheel: %s" % sorted(set(bins) - scripts)
for need in ("core/run_lifecycle.py", "core/retention.py", "adapters/base.py", "providers/catalog.json", "schemas/run-state.schema.json", "schemas/config.schema.json", "schemas/archive/run-record.v1.schema.json", "core/adapter_port.py", "core/upgrade.py", "core/resources.py", "adapters/generic-mapping.json"):
    assert need in names, "wheel is missing " + need
assert not any(n.startswith(("tests/", "docs/", "deployments/")) for n in names), "wheel must not carry tests/docs/deployments"
t = tarfile.open(sdist)
sn = {"/".join(n.split("/")[1:]) for n in t.getnames()}
for need in ["VERSION", "README.md", "pyproject.toml"] + ["bin/" + b for b in bins]:
    assert need in sn, "sdist is missing " + need
print("dist metadata OK: pin-kit %s, %d wheel files, %d sdist files, %d console scripts, no dependencies" % (version, len(names), len(sn), len(bins)))
PYEOF
# --- second, clean venv: install the wheel and run the install-check equivalent against it
PYTHON="$PY" "$K/scripts/install-check.sh" --wheel "$WHL"
"$K/scripts/installed_validation.sh" "$WHL" | tail -n 3
echo "dist OK:"; ls "$OUT"
