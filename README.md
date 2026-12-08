# Folder Locker for Ubuntu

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
- [`src/folder_locker/proc_watch.py`](src/folder_locker/proc_watch.py) — Pure-Python `/proc/<pid>/fd` and `/proc/<pid>/cwd` scanner to prevent re-locking while files from the unlocked folder are still open.
- [`src/folder_locker/session_daemon.py`](src/folder_locker/session_daemon.py) — UNIX-socket JSON-RPC session manager with automatic exit-based re-lock and idle shutdown (`idle_exit_seconds=5.0`).
- [`src/folder_locker/ui_prompt.py`](src/folder_locker/ui_prompt.py) — Minimal GTK4 + Libadwaita authentication prompt (`folder-locker-ui`) styled after Ubuntu's native credential dialog.
- [`src/folder_locker/cli.py`](src/folder_locker/cli.py) — CLI entrypoint (`folder-locker lock | unlock | open | inspect | status | relock | daemon`).
- [`integrations/nautilus/folder_locker_ext.py`](integrations/nautilus/folder_locker_ext.py) — `nautilus-python` extension providing the context menu, bottom-right lock emblem, and Nautilus view enter/exit notifications.

## Requirements

Tested on **Ubuntu 26.04 LTS (GNOME Nautilus 50.2)** with Python 3.11+:

- `python3-nautilus` (system package required so Ubuntu Files can load Python extensions)
- `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1` (GTK4 & Libadwaita)
- `cryptography>=41.0` and `PyNaCl>=1.5` (pre-installed on Ubuntu desktop via `python3-cryptography` / `python3-nacl`, or installed into `.venv`)

## Installation

To keep system changes minimal, only `python3-nautilus` is installed via `apt`; the app runs in an isolated `.venv` and installs user integrations into `~/.local`:

```bash
# 1. Install Nautilus Python extension support
sudo apt update && sudo apt install -y python3-nautilus

# 2. Clone and install into an isolated virtual environment
git clone https://github.com/Subh-ss/Folder-Locker.git
cd Folder-Locker
python3 -m venv --system-site-packages .venv
.venv/bin/pip install --no-build-isolation --no-deps -e .

# 3. Install context menu, MIME type, padlock badge, and desktop association (~/.local)
./scripts/install_integrations.sh
nautilus -q
```

If `python3-cryptography` or `python3-nacl` are not installed on your distro, install them inside `.venv`:

```bash
.venv/bin/pip install cryptography PyNaCl
```

## Usage

### In Ubuntu Files (GUI)
- **Lock a folder:** Right-click any folder -> **Lock Folder** -> enter and confirm password. The folder becomes `<FolderName>.locked` with a bottom-right padlock emblem.
- **Open temporarily (auto re-locks on exit):** Double-click `<FolderName>.locked` -> enter password. When you exit the folder in Files (and close any opened files from it), it automatically saves edits and re-locks.
- **Unlock permanently:** Right-click `<FolderName>.locked` -> **Unlock Folder** -> enter password to restore the normal folder.

### From the CLI
```bash
# Lock a folder
folder-locker lock ~/Documents/Private

# Open temporarily (re-locks automatically when exited)
folder-locker open ~/Documents/Private.locked

# Unlock permanently back to a normal folder
folder-locker unlock ~/Documents/Private.locked

# Inspect public vault metadata
folder-locker inspect ~/Documents/Private.locked
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT
