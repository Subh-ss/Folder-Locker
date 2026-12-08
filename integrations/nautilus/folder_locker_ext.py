"""Nautilus (Ubuntu Files) extension for context menu actions, lock emblem, and exit tracking.

Install to: ~/.local/share/nautilus-python/extensions/folder_locker_ext.py
Requires package: python3-nautilus
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import uuid
from pathlib import Path
from urllib.parse import unquote, urlparse

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GObject, Gtk, Nautilus  # noqa: E402

import shutil

VAULT_EXTENSION = ".locked"
UI_COMMAND = (
    os.environ.get("FOLDER_LOCKER_UI_BIN")
    or shutil.which("folder-locker-ui")
    or str(Path.home() / ".local" / "bin" / "folder-locker-ui")
)


def _runtime_dir() -> Path:
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    base = Path(xdg) if xdg else Path.home() / ".local" / "state"
    return base / "folder-locker"


def _socket_path() -> Path:
    return _runtime_dir() / "daemon.sock"


def _sessions_prefix() -> str:
    return str((_runtime_dir() / "sessions").resolve()).rstrip("/") + "/"


def _uri_to_path(uri: str | None) -> Path | None:
    if not uri or not uri.startswith("file://"):
        return None
    parsed = urlparse(uri)
    return Path(unquote(parsed.path))


def _notify_daemon(payload: dict) -> None:
    sock_path = _socket_path()
    if not sock_path.exists():
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(0.25)
            client.connect(str(sock_path))
            client.sendall(json.dumps(payload).encode("utf-8") + b"\n")
    except OSError:
        pass


class FolderLockerExtension(
    GObject.GObject,
    Nautilus.MenuProvider,
    Nautilus.InfoProvider,
    Nautilus.LocationWidgetProvider,
):
    """Adds Lock/Unlock Folder to the Files context menu, bottom-right lock emblem, and exit watch."""

    def get_file_items(self, files):  # type: ignore[override]
        if len(files) != 1:
            return []

        file_info = files[0]
        target = _uri_to_path(file_info.get_uri())
        if target is None:
            return []

        name = file_info.get_name()

        # Locked vault file -> show "Unlock Folder" in the main right-click menu
        if not file_info.is_directory() and name.endswith(VAULT_EXTENSION):
            item = Nautilus.MenuItem(
                name="FolderLocker::UnlockFolder",
                label="Unlock Folder",
                tip="Decrypt and restore this locked folder",
            )
            item.connect("activate", self._on_action, "unlock", str(target))
            return [item]

        # Normal directory (not already inside an active temporary session) -> show "Lock Folder"
        if file_info.is_directory() and not str(target).startswith(_sessions_prefix()):
            item = Nautilus.MenuItem(
                name="FolderLocker::LockFolder",
                label="Lock Folder",
                tip="Lock this folder with a password",
            )
            item.connect("activate", self._on_action, "lock", str(target))
            return [item]

        return []

    def _on_action(self, _menu_item, action: str, target_path: str) -> None:
        # Delegate to the UI prompt binary when wired up (non-blocking for lag-free Files)
        subprocess.Popen(
            [UI_COMMAND, action, target_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    def update_file_info(self, file):  # type: ignore[override]
        # Simple, lag-free bottom-right padlock emblem on locked vaults only
        if not file.is_directory() and file.get_name().endswith(VAULT_EXTENSION):
            file.add_emblem("emblem-readonly")
        return Nautilus.OperationResult.COMPLETE

    def get_widget(self, uri, window):  # type: ignore[override]
        path = _uri_to_path(uri)
        if path is None:
            return None

        resolved = str(path.resolve())
        if not resolved.startswith(_sessions_prefix()):
            return None

        view_id = uuid.uuid4().hex
        _notify_daemon({"action": "enter_view", "path": resolved, "view_id": view_id})

        # Zero-footprint tracker widget: Nautilus destroys it immediately when exiting the folder
        tracker = Gtk.Box()
        tracker.set_visible(False)
        tracker.connect(
            "destroy",
            lambda _w: _notify_daemon({"action": "exit_view", "path": resolved, "view_id": view_id}),
        )
        return tracker
