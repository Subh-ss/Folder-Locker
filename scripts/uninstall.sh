#!/usr/bin/env bash
set -euo pipefail

# Safely re-lock any open temporary sessions before removing integrations
for cli in "$HOME/.local/bin/s-locker" "$HOME/.local/bin/folder-locker"; do
  if [ -x "$cli" ]; then
    "$cli" relock --all >/dev/null 2>&1 || true
    break
  fi
done

rm -f "$HOME/.local/share/nautilus-python/extensions/folder_locker_ext.py"
rm -f "$HOME/.local/share/nautilus-python/extensions/s_locker_ext.py"
rm -f "$HOME/.local/share/mime/packages/folder-locker-vault.xml"
rm -f "$HOME/.local/share/applications/org.folderlocker.App.desktop"
rm -f "$HOME/.local/bin/s-locker" \
      "$HOME/.local/bin/s-locker-ui" \
      "$HOME/.local/bin/folder-locker" \
      "$HOME/.local/bin/folder-locker-ui"

if [ -d "$HOME/.local/share/mime" ]; then
  update-mime-database "$HOME/.local/share/mime" || true
fi
if [ -d "$HOME/.local/share/applications" ]; then
  update-desktop-database "$HOME/.local/share/applications" || true
fi

if command -v nautilus >/dev/null 2>&1; then
  nautilus -q >/dev/null 2>&1 || true
fi

echo "S-Locker user integrations and launchers removed."
echo "You can now delete the cloned S-Locker directory (including .venv)."
