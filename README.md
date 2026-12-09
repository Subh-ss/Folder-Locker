# S-Locker for Windows (`windows` branch)

A lightweight, native-feeling Windows 10/11 folder and file locker that integrates directly into **Windows File Explorer**—adding **Lock Folder** / **Lock File** and **Unlock with S-Locker** to the right-click menu, a padlock icon on `.locked` vaults, Windows Security authentication prompts, and **automatic re-locking when you exit a temporarily opened folder or file**.

> **Cross-platform compatible:** `.locked` vaults created on Ubuntu (`main` branch) unlock seamlessly on Windows (`windows` branch), and folders locked on Windows unlock seamlessly on Ubuntu.

## Features

- **File Explorer Context Menu:** Right-click any folder (**Lock Folder**) or file (**Lock File**), or right-click a `.locked` vault (**Unlock with S-Locker**). *(On Windows 11, select **Show more options** or hold `Shift + Right-click` for classic Explorer menu items.)*
- **Native Windows Authentication:** Uses the built-in **Windows Security** credential dialog (`CredUIPromptForWindowsCredentialsW`) when opening or unlocking `.locked` vaults, and a compact Tkinter dialog for setting & confirming a new password.
- **Any File Type & Size:** Encrypts folders or individual files (`.ppt`, `.docx`, `.pdf`, `.img`, `.jpg`, `.jpeg`, `.exe`, videos) via streaming 64 KiB chunks.
- **Strong Authenticated Encryption:** Uses **Argon2id** (`PyNaCl` / `libsodium`) and **AES-256-GCM** (`cryptography`).
- **Temporary Access with Auto Re-Lock:** Double-clicking `<Name>.locked` opens it temporarily after password authentication and **automatically re-locks** when you close the Explorer folder window and any open files inside it, saving any edits back into `<Name>.locked`.
- **Zero Admin Rights & Zero Idle RAM:** Installs strictly per-user (`HKCU\Software\Classes` and `.venv`), and the background session monitor exits once all unlocked vaults are closed.

## Requirements

- Windows 10 or Windows 11
- **Python 3.11+** (standard Python from python.org, including built-in `tkinter`)

## Installation (`.venv` only, no admin required)

```powershell
# 1. Clone the windows branch
git clone -b windows https://github.com/Subh-ss/S-Locker.git
cd S-Locker

# 2. Create an isolated virtual environment and install S-Locker + crypto deps inside .venv
python -m venv .venv
.\.venv\Scripts\pip.exe install -e .

# 3. Register File Explorer context menus, .locked icon, and double-click handler (HKCU)
.\.venv\Scripts\python.exe scripts\install_windows.py
cd ..
```

## Updating an Existing Installation

To update an already-installed copy on Windows (without uninstalling or losing File Explorer integration), run in PowerShell:

```powershell
cd S-Locker; git pull origin windows; .\.venv\Scripts\pip.exe install -e .; .\.venv\Scripts\python.exe scripts\install_windows.py; cd ..
```

*(After pulling this version once, you can also run `cd S-Locker; .\.venv\Scripts\python.exe scripts\update_windows.py; cd ..` for future updates.)*

## Usage

### In Windows File Explorer
- **Lock a folder or file:** Right-click any folder (**Lock Folder**) or file (**Lock File**) -> enter and confirm password. It becomes `<Name>.locked` with a padlock icon.
- **Open temporarily (auto re-locks on exit):** Double-click `<Name>.locked` -> enter password in the Windows Security prompt. When you close the Explorer folder window (or close the opened file), S-Locker saves any edits and re-locks automatically.
- **Unlock permanently:** Right-click `<Name>.locked` -> **Unlock with S-Locker** -> enter password to restore the original folder or file.

### From PowerShell / CLI
```powershell
# Lock a folder or file
cd S-Locker; .\.venv\Scripts\s-locker.exe lock C:\Users\You\Documents\Private; cd ..

# Open temporarily (re-locks automatically when closed)
cd S-Locker; .\.venv\Scripts\s-locker.exe open C:\Users\You\Documents\Private.locked; cd ..

# Unlock permanently
cd S-Locker; .\.venv\Scripts\s-locker.exe unlock C:\Users\You\Documents\Private.locked; cd ..
```

## Running Tests

```powershell
cd S-Locker; $env:PYTHONPATH="src"; .\.venv\Scripts\python.exe -m unittest discover -s tests -v; cd ..
```

## Uninstallation

> **Important:** Permanently unlock any `.locked` vaults you still need (`Right-click -> Unlock with S-Locker` or `s-locker unlock <item>.locked`) **before** uninstalling S-Locker.

### Option 1: Uninstall Script (Recommended)
```powershell
cd S-Locker
.\.venv\Scripts\python.exe scripts\uninstall_windows.py
cd ..
Remove-Item -Recurse -Force S-Locker
```

### Option 2: Manual Removal
```powershell
reg delete "HKCU\Software\Classes\Directory\shell\SLockerLock" /f
reg delete "HKCU\Software\Classes\*\shell\SLockerLockFile" /f
reg delete "HKCU\Software\Classes\SLocker.Vault" /f
reg delete "HKCU\Software\Classes\.locked" /f
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\S-Locker" -ErrorAction SilentlyContinue
```

## License

MIT
