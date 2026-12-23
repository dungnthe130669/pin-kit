#!/usr/bin/env bash
# Release helper. ONLY --dry-run is implemented: it runs the checks, builds the artifacts locally, creates NO tag in your repo
# (the tag is made in a throwaway clone), pushes nothing, uploads nothing, and prints the steps the owner would run by hand.
# The actual tag / GitHub release / any publish stays the owner's decision (docs/RELEASE-CHECKLIST.md O6).
set -euo pipefail
K="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ "${1:-}" != "--dry-run" ]; then
  echo "usage: scripts/release.sh --dry-run   (a real release is deliberately not scripted: owner decision)" >&2; exit 2
fi
cd "$K"
VERSION="$(tr -d '[:space:]' < VERSION)"
TAG="v$VERSION"
[ -z "$(git status --porcelain)" ] || { echo "release: working tree is not clean; commit first" >&2; exit 1; }
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && { echo "release: tag $TAG already exists" >&2; exit 1; }
grep -q "^## $VERSION\b" CHANGELOG.md || grep -q "^## \[\?$VERSION" CHANGELOG.md || { echo "release: CHANGELOG.md has no entry for $VERSION" >&2; exit 1; }
SHA="$(git rev-parse --short HEAD)"
D="$(mktemp -d /tmp/kit-release.XXXXXX)"; trap 'rm -rf "$D"' EXIT
echo "[dry-run] 1/4 clone HEAD ($SHA) into a throwaway dir and tag $TAG THERE (your repo is untouched)"
git clone -q --no-hardlinks "$K" "$D/repo"
git -C "$D/repo" -c user.name=release-dry-run -c user.email=release-dry-run@invalid tag -a "$TAG" -m "pin-kit $VERSION (dry run)"
echo "[dry-run] 2/4 run scripts/ci.sh on the clone (lint, hygiene, tests, conformance, e2e, install-check, dist)"
(cd "$D/repo" && DIST_DIR="$D/dist" ./scripts/ci.sh >"$D/ci.log" 2>&1) || { tail -40 "$D/ci.log"; echo "release: ci failed" >&2; exit 1; }
tail -3 "$D/ci.log"
echo "[dry-run] 3/4 artifacts that would be attached:"; ls "$D/dist"
(cd "$D/dist" && sha256sum *) | sed 's/^/    /'
echo "[dry-run] 4/4 steps the OWNER would run by hand (NOT executed here):"
cat <<STEPS
    git tag -a $TAG -m "pin-kit $VERSION"
    git push origin $TAG                                   # pushes the tag only
    gh release create $TAG --draft --notes-file <(sed -n '/^## $VERSION/,/^## /p' CHANGELOG.md | sed '\$d') dist/*   # draft first; after building: make dist
    # publishing to a package index is out of scope for this repo (it stays private); nothing above does it
STEPS
echo "release --dry-run OK: no tag created in $K, nothing pushed, nothing uploaded"
