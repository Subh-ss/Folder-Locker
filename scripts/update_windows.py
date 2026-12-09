"""Update an existing S-Locker Windows installation in place without uninstalling."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]


def _run(cmd: list[str], *, check: bool = True) -> None:
    subprocess.run(cmd, cwd=ROOT_DIR, check=check)


def main() -> int:
    # Re-lock any open temporary sessions before upgrading
    venv_py = ROOT_DIR / ".venv" / "Scripts" / "python.exe"
    if venv_py.exists():
        _run([str(venv_py), "-m", "folder_locker.cli", "relock", "--all"], check=False)

    _run(["git", "pull", "--ff-only", "origin", "windows"])

    if not venv_py.exists():
        _run([sys.executable, "-m", "venv", str(ROOT_DIR / ".venv")])

    venv_pip = ROOT_DIR / ".venv" / "Scripts" / "pip.exe"
    _run([str(venv_pip), "install", "-e", str(ROOT_DIR)])
    _run([str(venv_py), str(ROOT_DIR / "scripts" / "install_windows.py")])
    print("S-Locker updated in place.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
