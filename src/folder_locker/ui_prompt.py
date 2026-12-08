"""Minimal native GTK4 + Libadwaita password dialog styled like Ubuntu's auth prompt."""

from __future__ import annotations

import argparse
import sys
import threading
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from .crypto import InvalidPasswordError, VaultError
from .session_daemon import ensure_daemon_running, send_daemon_request
from .vault import inspect_vault, lock_folder, unlock_folder


def _build_dialog_copy(action: str, target: Path) -> tuple[str, str, str, bool]:
    """Return (heading, body, confirm_label, ask_confirm) for lock/unlock/open."""
    if action == "lock":
        return (
            "Lock Folder",
            f"Enter a password to lock “{target.name}”.",
            "Lock",
            True,
        )
    if action == "unlock":
        name = inspect_vault(target).folder_name
        return (
            "Authentication Required",
            f"Enter password to permanently unlock “{name}”.",
            "Authenticate",
            False,
        )
    name = inspect_vault(target).folder_name
    return (
        "Authentication Required",
        f"Enter password to open “{name}”.",
        "Authenticate",
        False,
    )


class AuthPromptWindow(Adw.ApplicationWindow):
    """Compact Ubuntu-native authentication dialog with zero extra chrome."""

    def __init__(self, app: Adw.Application, action: str, target: Path) -> None:
        super().__init__(application=app)
        self.action = action
        self.target = target.resolve()
        self.set_resizable(False)
        self.set_default_size(380, -1)
        self.set_deletable(True)

        heading, body, confirm_label, ask_confirm = _build_dialog_copy(action, self.target)
        self.set_title(heading)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        root.set_margin_top(24)
        root.set_margin_bottom(20)
        root.set_margin_start(24)
        root.set_margin_end(24)

        header_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        icon = Gtk.Image.new_from_icon_name("dialog-password-symbolic")
        icon.set_pixel_size(40)
        icon.set_valign(Gtk.Align.START)
        header_box.append(icon)

        text_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        title_lbl = Gtk.Label(label=heading, xalign=0)
        title_lbl.add_css_class("title-3")
        body_lbl = Gtk.Label(label=body, xalign=0, wrap=True, max_width_chars=36)
        body_lbl.add_css_class("dim-label")
        text_box.append(title_lbl)
        text_box.append(body_lbl)
        header_box.append(text_box)
        root.append(header_box)

        self.pw_entry = Gtk.PasswordEntry()
        self.pw_entry.set_show_peek_icon(True)
        self.pw_entry.set_property("placeholder-text", "Password")
        self.pw_entry.connect("activate", lambda _w: self._on_submit())
        root.append(self.pw_entry)

        self.confirm_entry: Gtk.PasswordEntry | None = None
        if ask_confirm:
            self.confirm_entry = Gtk.PasswordEntry()
            self.confirm_entry.set_show_peek_icon(True)
            self.confirm_entry.set_property("placeholder-text", "Confirm password")
            self.confirm_entry.connect("activate", lambda _w: self._on_submit())
            root.append(self.confirm_entry)

        self.error_lbl = Gtk.Label(xalign=0, wrap=True, max_width_chars=36)
        self.error_lbl.add_css_class("error")
        self.error_lbl.set_visible(False)
        root.append(self.error_lbl)

        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        btn_box.set_halign(Gtk.Align.END)

        self.cancel_btn = Gtk.Button(label="Cancel")
        self.cancel_btn.connect("clicked", lambda _w: self.close())

        self.confirm_btn = Gtk.Button(label=confirm_label)
        self.confirm_btn.add_css_class("suggested-action")
        self.confirm_btn.connect("clicked", lambda _w: self._on_submit())

        btn_box.append(self.cancel_btn)
        btn_box.append(self.confirm_btn)
        root.append(btn_box)

        self.set_content(root)
        self.pw_entry.grab_focus()

    def _set_busy(self, busy: bool) -> None:
        self.pw_entry.set_sensitive(not busy)
        if self.confirm_entry is not None:
            self.confirm_entry.set_sensitive(not busy)
        self.confirm_btn.set_sensitive(not busy)

    def _show_error(self, message: str) -> None:
        self.error_lbl.set_label(message)
        self.error_lbl.set_visible(True)
        self._set_busy(False)
        self.pw_entry.grab_focus()

    def _on_submit(self) -> None:
        password = self.pw_entry.get_text()
        if not password:
            self._show_error("Password is required.")
            return
        if self.confirm_entry is not None and password != self.confirm_entry.get_text():
            self._show_error("Passwords do not match.")
            return

        self.error_lbl.set_visible(False)
        self._set_busy(True)

        def _worker() -> None:
            try:
                if self.action == "lock":
                    lock_folder(self.target, password)
                elif self.action == "unlock":
                    unlock_folder(self.target, password)
                elif self.action == "open":
                    sock = ensure_daemon_running()
                    send_daemon_request(
                        {
                            "action": "open_temp",
                            "vault_path": str(self.target),
                            "password": password,
                            "launch_files": True,
                        },
                        socket_path=sock,
                    )
                GLib.idle_add(self.close)
            except InvalidPasswordError:
                GLib.idle_add(self._show_error, "Incorrect password. Try again.")
            except VaultError as exc:
                GLib.idle_add(self._show_error, str(exc))
            except Exception as exc:
                GLib.idle_add(self._show_error, f"Operation failed: {exc}")

        threading.Thread(target=_worker, daemon=True).start()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="folder-locker-ui")
    parser.add_argument("action", choices=["lock", "unlock", "open"])
    parser.add_argument("path", type=Path)
    args = parser.parse_args(argv)

    app = Adw.Application(application_id="org.folderlocker.AuthPrompt")

    def _on_activate(application: Adw.Application) -> None:
        try:
            win = AuthPromptWindow(application, args.action, args.path)
            win.present()
        except VaultError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            application.quit()

    app.connect("activate", _on_activate)
    return app.run(None)


if __name__ == "__main__":
    raise SystemExit(main())
