# S-Locker for Ubuntu

A lightweight, native-feeling Ubuntu folder locker that integrates directly into **Ubuntu Files (GNOME Nautilus)**—adding **Lock Folder** / **Unlock Folder** to the right-click menu, a clean bottom-right padlock emblem on locked folders, and **automatic re-locking when you exit a temporarily opened folder**.

## Features

- **Native Files Context Menu:** Adds **Lock Folder** (and **Unlock Folder** for locked vaults) directly above **Properties** in Ubuntu Files.
- **Minimal Padlock Emblem:** Displays only a small padlock badge (`emblem-readonly`) in the bottom-right corner of locked folders.
- **Any File Type & Size:** Encrypts folders containing `.ppt`, `.docx`, `.pdf`, `.img`, `.jpg`, `.jpeg`, `.exe`, videos, dotfiles, and nested subdirectories via streaming 64 KiB chunks.
- **Strong Authenticated Encryption:** Uses **Argon2id** (`PyNaCl` / `libsodium`) for password key derivation and **AES-256-GCM** (`cryptography`) with per-chunk nonces and authenticated headers.
- **Temporary Access with Auto Re-Lock:** Double-clicking a `.locked` folder opens it temporarily after password verification and **automatically re-locks** when you leave the folder in Files (waiting safely if a file inside—like a PDF or video—is still open in another app). Any edits made while inside are re-encrypted back into the `.locked` vault.
- **Zero Idle RAM Footprint:** No persistent background daemon—the temporary session monitor starts only when opening a locked folder and exits cleanly once all sessions re-lock.

## Architecture

- [`src/folder_locker/crypto.py`](src/folder_locker/crypto.py) — Argon2id key derivation (`derive_key`), versioned `FLCKV1` authenticated header, chunked streaming `AES-256-GCM` encryption/decryption, and in-memory key zeroing (`zero_buffer`).
- [`src/folder_locker/vault.py`](src/folder_locker/vault.py) — Safe `tar` streaming pack/unpack (`lock_folder`, `unlock_folder`), path-traversal protection, tree change fingerprinting, and temporary session lifecycle helpers.
- [`src/folder_locker/proc_watch.py`](src/folder_locker/proc_watch.py) — Pure-Python `/proc/<pid>/fd`, `/proc/<pid>/cwd`, and Nautilus `inotify` watcher to detect directory exit without prematurely locking open files.
- [`src/folder_locker/session_daemon.py`](src/folder_locker/session_daemon.py) — UNIX-socket JSON-RPC session manager with automatic exit-based re-lock and idle shutdown (`idle_exit_seconds=5.0`).
- [`src/folder_locker/ui_prompt.py`](src/folder_locker/ui_prompt.py) — Minimal GTK4 + Libadwaita authentication prompt (`s-locker-ui`) styled after Ubuntu's native credential dialog.
- [`src/folder_locker/cli.py`](src/folder_locker/cli.py) — CLI entrypoint (`s-locker lock | unlock | open | inspect | status | relock | daemon`).
- [`integrations/nautilus/folder_locker_ext.py`](integrations/nautilus/folder_locker_ext.py) — `nautilus-python` (Nautilus 4.0/4.1) extension providing the context menu and bottom-right lock emblem.

## Requirements

Tested on **Ubuntu 26.04 LTS (GNOME Nautilus 50.2 / `gir1.2-nautilus-4.1`)** with Python 3.11+:

- `python3-nautilus` (system package required so Ubuntu Files can load Python extensions; pulls in `gir1.2-nautilus-4.1`)
- `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1` (GTK4 & Libadwaita bindings)
- `cryptography>=45.0.7,<47` and `PyNaCl>=1.5` (installed directly inside `.venv`)

## Installation

To keep system changes minimal, only `python3-nautilus` is installed via `apt`; all Python dependencies (`cryptography`, `PyNaCl`, and `s-locker`) are installed directly inside `.venv` and user integrations go into `~/.local`:

```bash
# 1. Install Nautilus Python extension support
sudo apt update && sudo apt install -y python3-nautilus

# 2. Clone and install everything into an isolated virtual environment (.venv)
git clone https://github.com/Subh-ss/S-Locker.git
cd S-Locker
python3 -m venv --system-site-packages .venv
.venv/bin/pip install --ignore-installed -e .

# 3. Install context menu, MIME type, padlock badge, and desktop association (~/.local)
./scripts/install_integrations.sh
nautilus -q
```

## Updating an Existing Installation

To update an already-installed copy on your PC (without uninstalling or touching system packages), run this inside your existing `S-Locker` (or `Folder-Locker`) directory:

```bash
git pull origin main && .venv/bin/pip install --ignore-installed -e . && ./scripts/install_integrations.sh && nautilus -q
```

*(After pulling this version once, you can also run `./scripts/update.sh` for future updates.)*

## Usage

### In Ubuntu Files (GUI)
- **Lock a folder:** Right-click any folder -> **Lock Folder** -> enter and confirm password. The folder becomes `<FolderName>.locked` with a bottom-right padlock emblem.
- **Open temporarily (auto re-locks on exit):** Double-click `<FolderName>.locked` -> enter password. When you exit the folder in Files (and close any opened files from it), it automatically saves edits and re-locks.
- **Unlock permanently:** Right-click `<FolderName>.locked` -> **Unlock Folder** -> enter password to restore the normal folder.

### From the CLI
```bash
# Lock a folder
s-locker lock ~/Documents/Private

# Open temporarily (re-locks automatically when exited)
s-locker open ~/Documents/Private.locked

# Unlock permanently back to a normal folder
s-locker unlock ~/Documents/Private.locked

# Inspect public vault metadata
s-locker inspect ~/Documents/Private.locked
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Uninstallation

> **Important:** Permanently unlock any `.locked` folders you still need (`Right-click -> Unlock Folder` or `s-locker unlock <folder>.locked`) **before** removing S-Locker.

### Option 1: Uninstall Script (Recommended)
From inside your cloned `S-Locker` directory:

```bash
./scripts/uninstall.sh
cd ..
rm -rf S-Locker
```

### Option 2: Manual Removal
If you already deleted the repository or want to remove every piece manually:

```bash
# 1. Re-lock any active temporary sessions (if CLI is still present)
s-locker relock --all 2>/dev/null || true

# 2. Remove Nautilus extension, MIME type, desktop launcher, and user binaries
rm -f ~/.local/share/nautilus-python/extensions/folder_locker_ext.py
rm -f ~/.local/share/nautilus-python/extensions/s_locker_ext.py
rm -f ~/.local/share/mime/packages/folder-locker-vault.xml
rm -f ~/.local/share/applications/org.folderlocker.App.desktop
rm -f ~/.local/bin/s-locker ~/.local/bin/s-locker-ui ~/.local/bin/folder-locker ~/.local/bin/folder-locker-ui

# 3. Refresh desktop/MIME caches and reload Ubuntu Files
update-mime-database ~/.local/share/mime
update-desktop-database ~/.local/share/applications
nautilus -q

# 4. Remove the project directory and virtual environment
rm -rf ~/S-Locker ~/Folder-Locker

# 5. Optional: remove the system Nautilus Python package if nothing else uses it
sudo apt remove -y python3-nautilus && sudo apt autoremove -y
```

## License

MIT
