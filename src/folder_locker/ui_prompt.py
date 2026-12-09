"""Native Windows password prompt using Windows Security Credential UI + minimal Tkinter."""

from __future__ import annotations

import argparse
import os
import sys
import threading
from pathlib import Path

from .crypto import InvalidPasswordError, VaultError
from .session_daemon import ensure_daemon_running, send_daemon_request
from .vault import inspect_vault, lock_folder, unlock_folder


def _build_dialog_copy(action: str, target: Path) -> tuple[str, str, bool]:
    if action == "lock":
        kind = "folder" if target.is_dir() else "file"
        return (
            f"Lock {kind.title()}",
            f'Enter a password to lock "{target.name}".',
            True,
        )
    name = inspect_vault(target).folder_name
    if action == "unlock":
        return (
            "S-Locker Authentication",
            f'Enter password to permanently unlock "{name}".',
            False,
        )
    return (
        "S-Locker Authentication",
        f'Enter password to open "{name}".',
        False,
    )


def _prompt_windows_security_credential(title: str, message: str) -> str | None:
    """Invoke Windows's built-in CredUIPromptForWindowsCredentialsW dialog."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class CREDUI_INFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hwndParent", wintypes.HWND),
            ("pszMessageText", wintypes.LPCWSTR),
            ("pszCaptionText", wintypes.LPCWSTR),
            ("hbmBanner", wintypes.HANDLE),
        ]

    credui = ctypes.windll.credui
    ole32 = ctypes.windll.ole32
    CREDUIWIN_GENERIC = 0x1
    ERROR_CANCELLED = 1223

    info = CREDUI_INFO()
    info.cbSize = ctypes.sizeof(CREDUI_INFO)
    info.hwndParent = None
    info.pszMessageText = message
    info.pszCaptionText = title
    info.hbmBanner = None

    auth_pkg = wintypes.ULONG(0)
    out_buf = ctypes.c_void_p()
    out_size = wintypes.ULONG(0)
    save = wintypes.BOOL(False)

    res = credui.CredUIPromptForWindowsCredentialsW(
        ctypes.byref(info),
        0,
        ctypes.byref(auth_pkg),
        None,
        0,
        ctypes.byref(out_buf),
        ctypes.byref(out_size),
        ctypes.byref(save),
        CREDUIWIN_GENERIC,
    )
    if res == ERROR_CANCELLED:
        return None
    if res != 0:
        raise OSError(f"Windows credential dialog failed (code {res})")

    try:
        user_buf = ctypes.create_unicode_buffer(256)
        user_len = wintypes.DWORD(256)
        dom_buf = ctypes.create_unicode_buffer(256)
        dom_len = wintypes.DWORD(256)
        pw_buf = ctypes.create_unicode_buffer(512)
        pw_len = wintypes.DWORD(512)
        ok = credui.CredUnPackAuthenticationBufferW(
            0,
            out_buf,
            out_size,
            user_buf,
            ctypes.byref(user_len),
            dom_buf,
            ctypes.byref(dom_len),
            pw_buf,
            ctypes.byref(pw_len),
        )
        if not ok:
            raise OSError("Failed to unpack Windows credential buffer")
        return pw_buf.value
    finally:
        if out_buf:
            ole32.CoTaskMemFree(out_buf)


def _execute_action(action: str, target: Path, password: str) -> None:
    if action == "lock":
        lock_folder(target, password)
    elif action == "unlock":
        unlock_folder(target, password)
    elif action == "open":
        sock = ensure_daemon_running()
        send_daemon_request(
            {
                "action": "open_temp",
                "vault_path": str(target),
                "password": password,
                "launch_files": True,
            },
            socket_path=sock,
        )


def _run_tk_prompt(action: str, target: Path) -> int:
    """Compact native-themed Tkinter dialog (used for Lock password+confirm and fallback)."""
    import tkinter as tk
    from tkinter import ttk

    heading, body, ask_confirm = _build_dialog_copy(action, target)

    root = tk.Tk()
    root.title(heading)
    root.resizable(False, False)
    root.attributes("-topmost", True)

    frame = ttk.Frame(root, padding=20)
    frame.grid(sticky="nsew")

    ttk.Label(frame, text=heading, font=("Segoe UI", 12, "bold")).grid(row=0, column=0, sticky="w")
    ttk.Label(frame, text=body, wraplength=320).grid(row=1, column=0, sticky="w", pady=(4, 12))

    ttk.Label(frame, text="Password").grid(row=2, column=0, sticky="w")
    pw_var = tk.StringVar()
    pw_entry = ttk.Entry(frame, textvariable=pw_var, show="•", width=34)
    pw_entry.grid(row=3, column=0, sticky="ew", pady=(2, 8))

    confirm_var = tk.StringVar()
    confirm_entry = None
    row_cursor = 4
    if ask_confirm:
        ttk.Label(frame, text="Confirm password").grid(row=row_cursor, column=0, sticky="w")
        confirm_entry = ttk.Entry(frame, textvariable=confirm_var, show="•", width=34)
        confirm_entry.grid(row=row_cursor + 1, column=0, sticky="ew", pady=(2, 8))
        row_cursor += 2

    err_var = tk.StringVar()
    err_lbl = ttk.Label(frame, textvariable=err_var, foreground="#c42b1c", wraplength=320)
    err_lbl.grid(row=row_cursor, column=0, sticky="w", pady=(0, 8))
    row_cursor += 1

    btns = ttk.Frame(frame)
    btns.grid(row=row_cursor, column=0, sticky="e")

    exit_code = 0

    def _set_busy(busy: bool) -> None:
        state = "disabled" if busy else "normal"
        pw_entry.configure(state=state)
        if confirm_entry is not None:
            confirm_entry.configure(state=state)
        ok_btn.configure(state=state)

    def _submit(_event: object = None) -> None:
        pw = pw_var.get()
        if not pw:
            err_var.set("Password is required.")
            return
        if ask_confirm and pw != confirm_var.get():
            err_var.set("Passwords do not match.")
            return

        err_var.set("")
        _set_busy(True)

        def _worker() -> None:
            try:
                _execute_action(action, target, pw)
                root.after(0, root.destroy)
            except InvalidPasswordError:
                root.after(0, lambda: (err_var.set("Incorrect password. Try again."), _set_busy(False), pw_entry.focus_set()))
            except VaultError as exc:
                root.after(0, lambda m=str(exc): (err_var.set(m), _set_busy(False)))
            except Exception as exc:
                root.after(0, lambda m=str(exc): (err_var.set(f"Operation failed: {m}"), _set_busy(False)))

        threading.Thread(target=_worker, daemon=True).start()

    ttk.Button(btns, text="Cancel", command=root.destroy).grid(row=0, column=0, padx=(0, 8))
    ok_btn = ttk.Button(btns, text="Lock" if action == "lock" else "Authenticate", command=_submit)
    ok_btn.grid(row=0, column=1)

    pw_entry.bind("<Return>", _submit)
    if confirm_entry is not None:
        confirm_entry.bind("<Return>", _submit)
    root.bind("<Escape>", lambda _e: root.destroy())

    # Center on screen
    root.update_idletasks()
    w, h = root.winfo_width(), root.winfo_height()
    x = (root.winfo_screenwidth() - w) // 2
    y = (root.winfo_screenheight() - h) // 2
    root.geometry(f"+{x}+{y}")
    pw_entry.focus_set()
    root.mainloop()
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="s-locker-ui")
    parser.add_argument("action", choices=["lock", "unlock", "open"])
    parser.add_argument("path", type=Path)
    args = parser.parse_args(argv)

    target = args.path.resolve()
    heading, body, ask_confirm = _build_dialog_copy(args.action, target)

    # Use built-in Windows Security credential dialog for unlock/open authentication
    if os.name == "nt" and not ask_confirm:
        try:
            prompt_msg = body
            while True:
                pw = _prompt_windows_security_credential(heading, prompt_msg)
                if pw is None:
                    return 0
                try:
                    _execute_action(args.action, target, pw)
                    return 0
                except InvalidPasswordError:
                    prompt_msg = f"Incorrect password. {body}"
        except Exception:
            pass

    return _run_tk_prompt(args.action, target)


if __name__ == "__main__":
    raise SystemExit(main())
