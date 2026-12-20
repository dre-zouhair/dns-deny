#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$WORKSPACE_ROOT"

RAW_VERSION="${1:-}"
if [ -z "$RAW_VERSION" ]; then
    echo "Usage: $0 <version|patch|minor|major>  (e.g. 1.0.0, v1.0.0, patch, minor, major)" >&2
    exit 1
fi

CURRENT_VERSION="$(awk -F'"' '/^version[[:space:]]*=[[:space:]]*"/ { print $2; exit }' Cargo.toml)"
if ! [[ "$CURRENT_VERSION" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "Error: could not parse current version '$CURRENT_VERSION' from Cargo.toml" >&2
    exit 1
fi

MAJOR="${BASH_REMATCH[1]}"
MINOR="${BASH_REMATCH[2]}"
PATCH="${BASH_REMATCH[3]}"

case "$RAW_VERSION" in
    patch)
        VERSION="${MAJOR}.${MINOR}.$((PATCH + 1))"
        ;;
    minor)
        VERSION="${MAJOR}.$((MINOR + 1)).0"
        ;;
    major)
        VERSION="$((MAJOR + 1)).0.0"
        ;;
    *)
        VERSION="${RAW_VERSION#v}"
        if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
            echo "Error: invalid version '$RAW_VERSION' (expected SemVer like 1.0.0, v1.0.0, or patch|minor|major)" >&2
            exit 1
        fi
        ;;
esac

echo "Current version: $CURRENT_VERSION -> Target version: $VERSION"

TAG="v$VERSION"

if git rev-parse "$TAG" >/dev/null 2>&1; then
    echo "Error: git tag '$TAG' already exists." >&2
    exit 1
fi

if ! git diff --quiet || ! git diff --cached --quiet; then
    echo "Error: working tree has uncommitted changes to tracked files. Commit or stash them first." >&2
    exit 1
fi

CARGO_FILES=(
    Cargo.toml
    api/Cargo.toml
    core/Cargo.toml
    filter/Cargo.toml
    ingest/Cargo.toml
    logger/Cargo.toml
    rule_types/Cargo.toml
    scoring/Cargo.toml
)

DOC_FILES=(
    deploy/DEBIAN_PACKAGING.md
    deploy/DEPLOYMENT.md
)

echo "=== 1. Updating Cargo.toml versions to $VERSION ==="
for file in "${CARGO_FILES[@]}"; do
    python3 - "$file" "$VERSION" <<'PY'
import re, sys
path, version = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    text = fh.read()
updated, count = re.subn(
    r'(^\[package\]\n(?:[^\[]*?\n)?version\s*=\s*")([^"]+)(")',
    lambda m: f"{m.group(1)}{version}{m.group(3)}",
    text,
    count=1,
    flags=re.MULTILINE,
)
if count != 1:
    sys.exit(f"Failed to update [package] version in {path}")
with open(path, "w", encoding="utf-8") as fh:
    fh.write(updated)
PY
done

echo "=== 2. Updating Cargo.lock ==="
cargo update --workspace --offline

echo "=== 3. Updating release documentation to $VERSION ==="
for file in "${DOC_FILES[@]}"; do
    python3 - "$file" "$VERSION" <<'PY'
import re, sys
path, version = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    text = fh.read()
semver = r'[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?'
text = re.sub(rf'(Package \(version ){semver}(\))', rf'\g<1>{version}\g<2>', text)
text = re.sub(rf'(dns-deny_){semver}([_a-z0-9-]*\.deb)', rf'\g<1>{version}\g<2>', text)
with open(path, "w", encoding="utf-8") as fh:
    fh.write(text)
PY
done

echo "=== 4. Committing and tagging $TAG ==="
FILES_TO_STAGE=("${CARGO_FILES[@]}" Cargo.lock "${DOC_FILES[@]}")
if ! git diff --quiet -- "${FILES_TO_STAGE[@]}"; then
    git add "${FILES_TO_STAGE[@]}"
    git commit -m "chore(release): $TAG"
else
    echo "All files are already at version $VERSION; skipping commit."
fi

git tag -a "$TAG" -m "Release $TAG"

BRANCH="$(git rev-parse --abbrev-ref HEAD)"
echo ""
echo "Created local tag $TAG on branch $BRANCH."
echo "When ready to publish and trigger the GitHub Release workflow, run:"
echo "  git push github-origin $BRANCH $TAG"
