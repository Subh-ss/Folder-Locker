#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Re-lock any active temporary sessions before upgrading code
for cli in "$ROOT_DIR/.venv/bin/s-locker" "$ROOT_DIR/.venv/bin/folder-locker"; do
  if [ -x "$cli" ]; then
    "$cli" relock --all >/dev/null 2>&1 || true
    break
  fi
done

# Migrate legacy Folder-Locker remote URL if present
CURRENT_URL="$(git remote get-url origin 2>/dev/null || true)"
if [[ "$CURRENT_URL" == *"Folder-Locker"* ]]; then
  git remote set-url origin "https://github.com/Subh-ss/S-Locker.git"
fi

git pull --ff-only origin main

if [ ! -d "$ROOT_DIR/.venv" ]; then
  python3 -m venv --system-site-packages "$ROOT_DIR/.venv"
fi

"$ROOT_DIR/.venv/bin/pip" install --ignore-installed -e "$ROOT_DIR"
"$ROOT_DIR/scripts/install_integrations.sh"

if command -v nautilus >/dev/null 2>&1; then
  nautilus -q >/dev/null 2>&1 || true
fi

echo "S-Locker updated in place."
