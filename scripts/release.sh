#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$ ]]; then
  echo "Usage: ./scripts/release.sh <version>   (e.g. ./scripts/release.sh 0.2.0)" >&2
  exit 1
fi

TAG="v${VERSION}"
if git rev-parse "$TAG" >/dev/null 2>&1; then
  echo "Error: git tag '$TAG' already exists." >&2
  exit 1
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "Error: working tree has uncommitted changes. Commit or stash them first." >&2
  exit 1
fi

python3 - "$VERSION" <<'PY'
import json, re, sys

ver = sys.argv[1]

for path in ("package.json", "src-tauri/tauri.conf.json"):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    data["version"] = ver
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")

with open("src-tauri/Cargo.toml", "r", encoding="utf-8") as f:
    cargo = f.read()
cargo_new, count = re.subn(r'(?m)^version = "[^"]+"', f'version = "{ver}"', cargo, count=1)
if count != 1:
    raise SystemExit("Failed to update version in src-tauri/Cargo.toml")
with open("src-tauri/Cargo.toml", "w", encoding="utf-8") as f:
    f.write(cargo_new)

print(f"Updated package.json, src-tauri/tauri.conf.json, and src-tauri/Cargo.toml -> {ver}")
PY

echo "Running Rust tests & Svelte checks..."
cargo test --manifest-path src-tauri/Cargo.toml
npm run check

git add package.json src-tauri/tauri.conf.json src-tauri/Cargo.toml src-tauri/Cargo.lock
git commit -m "chore(release): bump version to ${TAG}"
git tag -a "$TAG" -m "Release ${TAG}"
git push origin main
git push origin "$TAG"

echo "Tagged and pushed ${TAG}. GitHub Actions is now building macOS, Windows, and Linux installers:"
echo "https://github.com/sinarahmany/Ephemeral-Privacy/actions"
