"""Remove S-Locker per-user Windows Explorer context menus and .locked file associations."""

from __future__ import annotations

import ctypes
import subprocess
import sys
from pathlib import Path

if sys.platform != "win32":
    raise SystemExit("scripts/uninstall_windows.py must be run on Windows.")

import winreg  # noqa: E402


def _delete_tree(subkey: str) -> None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                    _delete_tree(f"{subkey}\\{child}")
                except OSError:
                    break
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, subkey)
    except FileNotFoundError:
        pass


def main() -> int:
    # Re-lock any active temporary sessions before removing associations
    subprocess.run(
        [sys.executable, "-m", "folder_locker.cli", "relock", "--all"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )

    for reg_path in (
        r"Software\Classes\Directory\shell\SLockerLock",
        r"Software\Classes\*\shell\SLockerLockFile",
        r"Software\Classes\SLocker.Vault",
        r"Software\Classes\.locked",
    ):
        _delete_tree(reg_path)

    ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
    print("S-Locker Windows Explorer integrations removed.")
    print(f"You may now delete {Path(__file__).resolve().parents[1]} (including .venv).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
