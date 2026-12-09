"""Register S-Locker per-user Windows Explorer context menus and .locked file handler (no admin needed)."""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

if sys.platform != "win32":
    raise SystemExit("scripts/install_windows.py must be run on Windows.")

import winreg  # noqa: E402


def _pythonw_executable() -> str:
    exe = Path(sys.executable)
    pythonw = exe.with_name("pythonw.exe")
    return str(pythonw if pythonw.exists() else exe)


def _set_key(root_path: str, values: dict[str, str]) -> None:
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, root_path, 0, winreg.KEY_WRITE) as key:
        for name, val in values.items():
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, val)


def main() -> int:
    pyw = _pythonw_executable()
    lock_cmd = f'"{pyw}" -m folder_locker.ui_prompt lock "%1"'
    open_cmd = f'"{pyw}" -m folder_locker.ui_prompt open "%1"'
    unlock_cmd = f'"{pyw}" -m folder_locker.ui_prompt unlock "%1"'

    # 1. Right-click on any folder -> "Lock Folder" (placed at bottom near Properties)
    _set_key(
        r"Software\Classes\Directory\shell\SLockerLock",
        {"": "Lock Folder", "Icon": "shell32.dll,-48", "Position": "Bottom"},
    )
    _set_key(
        r"Software\Classes\Directory\shell\SLockerLock\command",
        {"": lock_cmd},
    )

    # 2. Right-click on any normal file (excluding .locked vaults) -> "Lock File"
    _set_key(
        r"Software\Classes\*\shell\SLockerLockFile",
        {
            "": "Lock File",
            "Icon": "shell32.dll,-48",
            "Position": "Bottom",
            "AppliesTo": "NOT System.FileExtension:=.locked",
        },
    )
    _set_key(
        r"Software\Classes\*\shell\SLockerLockFile\command",
        {"": lock_cmd},
    )

    # 3. .locked file association: padlock icon, double-click -> Open, right-click -> Unlock
    _set_key(r"Software\Classes\.locked", {"": "SLocker.Vault"})
    _set_key(r"Software\Classes\SLocker.Vault", {"": "S-Locker Encrypted Vault"})
    _set_key(r"Software\Classes\SLocker.Vault\DefaultIcon", {"": "shell32.dll,-48"})
    _set_key(r"Software\Classes\SLocker.Vault\shell\open", {"": "Open Locked Vault"})
    _set_key(r"Software\Classes\SLocker.Vault\shell\open\command", {"": open_cmd})
    _set_key(
        r"Software\Classes\SLocker.Vault\shell\unlock",
        {"": "Unlock with S-Locker", "Icon": "shell32.dll,-48", "Position": "Bottom"},
    )
    _set_key(r"Software\Classes\SLocker.Vault\shell\unlock\command", {"": unlock_cmd})

    # Notify Windows Explorer of file association changes immediately
    ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
    print("S-Locker Windows Explorer integration installed successfully (HKCU, no admin required).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
