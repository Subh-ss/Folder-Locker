"""Nautilus (Ubuntu Files) extension for S-Locker context menu actions and lock emblem.

Install to: ~/.local/share/nautilus-python/extensions/folder_locker_ext.py
Requires package: python3-nautilus
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlparse

import gi

for _nautilus_ver in ("4.1", "4.0"):
    try:
        gi.require_version("Nautilus", _nautilus_ver)
        break
    except ValueError:
        continue

from gi.repository import GObject, Nautilus  # noqa: E402

VAULT_EXTENSION = ".locked"
UI_COMMAND = (
    os.environ.get("S_LOCKER_UI_BIN")
    or os.environ.get("FOLDER_LOCKER_UI_BIN")
    or shutil.which("s-locker-ui")
    or str(Path.home() / ".local" / "bin" / "s-locker-ui")
)


def _runtime_sessions_prefix() -> str:
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    base = Path(xdg) if xdg else Path.home() / ".local" / "state"
    return str((base / "folder-locker" / "sessions").resolve()).rstrip("/") + "/"


def _uri_to_path(uri: str | None) -> Path | None:
    if not uri or not uri.startswith("file://"):
        return None
    return Path(unquote(urlparse(uri).path))


class FolderLockerExtension(
    GObject.GObject,
    Nautilus.MenuProvider,
    Nautilus.InfoProvider,
):
    """Adds Lock/Unlock Folder to the Files context menu and bottom-right lock emblem."""

    def get_file_items(self, files):  # type: ignore[override]
        if len(files) != 1:
            return []

        file_info = files[0]
        target = _uri_to_path(file_info.get_uri())
        if target is None:
            return []

        name = file_info.get_name()

        # Locked vault file -> show "Unlock Folder" right above Properties
        if not file_info.is_directory() and name.endswith(VAULT_EXTENSION):
            item = Nautilus.MenuItem(
                name="SLocker::UnlockFolder",
                label="Unlock Folder",
                tip="Decrypt and restore this locked folder",
            )
            item.connect("activate", self._on_action, "unlock", str(target))
            return [item]

        # Normal directory (outside active temp sessions) -> show "Lock Folder"
        if file_info.is_directory() and not str(target).startswith(_runtime_sessions_prefix()):
            item = Nautilus.MenuItem(
                name="SLocker::LockFolder",
                label="Lock Folder",
                tip="Lock this folder with a password",
            )
            item.connect("activate", self._on_action, "lock", str(target))
            return [item]

        return []

    def get_background_items(self, _current_folder):  # type: ignore[override]
        return []

    def _on_action(self, _menu_item, action: str, target_path: str) -> None:
        subprocess.Popen(
            [UI_COMMAND, action, target_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    def update_file_info(self, file, *_args):  # type: ignore[override]
        # Simple, lag-free bottom-right padlock emblem on locked vaults only
        if not file.is_directory() and file.get_name().endswith(VAULT_EXTENSION):
            file.add_emblem("emblem-readonly")
        return Nautilus.OperationResult.COMPLETE
