#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

mkdir -p "$HOME/.local/share/nautilus-python/extensions"
mkdir -p "$HOME/.local/share/mime/packages"
mkdir -p "$HOME/.local/share/applications"
mkdir -p "$HOME/.local/bin"

for bin_name in s-locker s-locker-ui folder-locker folder-locker-ui; do
  if [ -x "$ROOT_DIR/.venv/bin/$bin_name" ]; then
    ln -sf "$ROOT_DIR/.venv/bin/$bin_name" "$HOME/.local/bin/$bin_name"
  fi
done

cp "$ROOT_DIR/integrations/nautilus/folder_locker_ext.py" \
   "$HOME/.local/share/nautilus-python/extensions/folder_locker_ext.py"
cp "$ROOT_DIR/integrations/mime/folder-locker-vault.xml" \
   "$HOME/.local/share/mime/packages/folder-locker-vault.xml"
sed "s|^Exec=s-locker-ui |Exec=$HOME/.local/bin/s-locker-ui |" \
   "$ROOT_DIR/integrations/desktop/org.folderlocker.App.desktop" \
   > "$HOME/.local/share/applications/org.folderlocker.App.desktop"

update-mime-database "$HOME/.local/share/mime"
update-desktop-database "$HOME/.local/share/applications"
xdg-mime default org.folderlocker.App.desktop application/x-folder-locker-vault

echo "Installed S-Locker Nautilus extension, MIME type, and desktop association."
echo "Ensure 'python3-nautilus' is installed, then run 'nautilus -q' to reload Files."
