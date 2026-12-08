"""High-level folder locking, unlocking, and temporary-session vault operations."""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import stat
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import VAULT_EXTENSION
from .crypto import (
    VaultError,
    VaultFormatError,
    VaultHeader,
    create_header,
    decrypt_stream,
    derive_key,
    encrypt_stream,
    read_header,
    verify_key_on_vault,
    zero_buffer,
)


@dataclass(frozen=True)
class VaultInfo:
    """Public metadata inspected from a locked vault header."""

    vault_path: Path
    folder_name: str
    created_at: int
    cipher: str
    kdf: str
    size_bytes: int


def vault_path_for_folder(folder_path: Path) -> Path:
    """Return the canonical .locked path for a plain folder."""
    resolved = folder_path.resolve()
    return resolved.with_name(f"{resolved.name}{VAULT_EXTENSION}")


def restored_folder_path(vault_path: Path, header: VaultHeader) -> Path:
    """Return the canonical folder path when permanently unlocking a vault."""
    safe_name = Path(header.folder_name).name
    if not safe_name or safe_name in {".", ".."}:
        raise VaultFormatError("Invalid folder name stored in vault header")
    return vault_path.resolve().parent / safe_name


def inspect_vault(vault_path: Path) -> VaultInfo:
    """Read public metadata from a .locked vault without requiring the password."""
    path = vault_path.resolve()
    if not path.is_file():
        raise VaultError(f"Vault file does not exist: {path}")
    with path.open("rb") as fh:
        header, _ = read_header(fh)
    return VaultInfo(
        vault_path=path,
        folder_name=header.folder_name,
        created_at=header.created_at,
        cipher=header.cipher,
        kdf=header.kdf,
        size_bytes=path.stat().st_size,
    )


def _safe_extract_tar(tar_stream: io.BufferedIOBase, dest_dir: Path) -> None:
    """Extract tar archive safely, blocking path-traversal and device nodes."""
    dest_root = dest_dir.resolve()
    with tarfile.open(fileobj=tar_stream, mode="r|") as tf:
        for member in tf:
            # Strip leading slashes or './' and reject '..' traversal
            rel = Path(member.name)
            if rel.is_absolute() or ".." in rel.parts:
                raise VaultFormatError(f"Unsafe archive entry rejected: {member.name}")
            if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise VaultFormatError(f"Unsupported special device entry: {member.name}")
            target = (dest_root / rel).resolve()
            if target != dest_root and dest_root not in target.parents:
                raise VaultFormatError(f"Archive path escapes destination: {member.name}")
            if member.issym() or member.islnk():
                link_target = Path(member.linkname)
                if link_target.is_absolute() or ".." in link_target.parts:
                    raise VaultFormatError(f"Unsafe link target rejected: {member.linkname}")
            tf.extract(member, path=dest_root, set_attrs=True)


def _pack_directory_to_vault(
    source_dir: Path,
    vault_path: Path,
    key: bytearray,
    header: VaultHeader,
) -> None:
    """Stream source_dir as tar directly through chunked AES-256-GCM into vault_path atomically."""
    parent = vault_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{vault_path.name}.", suffix=".tmp", dir=parent)
    tmp_path = Path(tmp_name)
    os.chmod(tmp_path, 0o600)

    try:
        # Stream tar archive via an OS pipe in a background writer or SpooledTemporaryFile
        # Using SpooledTemporaryFile keeps small folders in RAM and spills large videos cleanly to disk.
        with tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024) as tar_buf:
            with tarfile.open(fileobj=tar_buf, mode="w|") as tf:
                # Add contents under '.' so extraction works cleanly into any folder name
                for entry in sorted(source_dir.iterdir(), key=lambda p: p.name):
                    tf.add(entry, arcname=entry.name, recursive=True)
            tar_buf.seek(0)

            with os.fdopen(fd, "wb") as dst:
                encrypt_stream(tar_buf, dst, key, header)
                dst.flush()
                os.fsync(dst.fileno())
        fd = -1  # closed by os.fdopen

        # Verify chunk 0 authentication before committing replacement
        with tmp_path.open("rb") as verify_fh:
            verify_key_on_vault(verify_fh, key)

        os.replace(tmp_path, vault_path)
    except Exception:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise


def _force_writable_and_remove(root: Path) -> None:
    """Remove a directory tree reliably even if files/dirs inside are read-only."""
    if not root.exists() and not root.is_symlink():
        return
    if root.is_symlink() or root.is_file():
        root.unlink(missing_ok=True)
        return

    for current, dirs, files in os.walk(root, topdown=False, followlinks=False):
        cur_path = Path(current)
        for name in files:
            p = cur_path / name
            try:
                if not p.is_symlink():
                    os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
                p.unlink()
            except FileNotFoundError:
                pass
        for name in dirs:
            d = cur_path / name
            try:
                if not d.is_symlink():
                    os.chmod(d, stat.S_IRWXU)
                    d.rmdir()
                else:
                    d.unlink()
            except FileNotFoundError:
                pass
    try:
        os.chmod(root, stat.S_IRWXU)
        root.rmdir()
    except FileNotFoundError:
        pass


def compute_tree_fingerprint(root: Path) -> str:
    """Compute a fast metadata+size fingerprint of a directory tree to detect edits."""
    h = hashlib.blake2b(digest_size=32)
    root = root.resolve()
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        dirs.sort()
        files.sort()
        cur = Path(current)
        rel_dir = "." if cur == root else cur.relative_to(root).as_posix()
        h.update(f"D:{rel_dir}\0".encode("utf-8"))
        for name in files:
            p = cur / name
            st = p.lstat()
            rel_file = (cur / name).relative_to(root).as_posix()
            h.update(
                f"F:{rel_file}:{st.st_mode}:{st.st_size}:{st.st_mtime_ns}\0".encode("utf-8")
            )
    return h.hexdigest()


def lock_folder(
    folder_path: Path,
    password: str,
    *,
    remove_source: bool = True,
) -> Path:
    """Encrypt a folder of any file types into <folder>.locked and remove the original."""
    src = folder_path.resolve()
    if not src.is_dir() or src.is_symlink():
        raise VaultError(f"Target is not a regular directory: {src}")
    if src.name.endswith(VAULT_EXTENSION):
        raise VaultError(f"Directory is already locked: {src}")

    dst_vault = vault_path_for_folder(src)
    if dst_vault.exists():
        raise VaultError(f"Locked vault already exists: {dst_vault}")

    header = create_header(src.name)
    key = derive_key(password, header.salt, header.opslimit, header.memlimit)
    try:
        _pack_directory_to_vault(src, dst_vault, key, header)
    finally:
        zero_buffer(key)

    if remove_source:
        _force_writable_and_remove(src)
    return dst_vault


def _decrypt_vault_to_dir(
    vault_path: Path,
    password: str,
    target_dir: Path,
) -> tuple[VaultHeader, bytearray]:
    """Decrypt a .locked vault into target_dir and return (header, derived_key)."""
    src = vault_path.resolve()
    if not src.is_file():
        raise VaultError(f"Locked vault does not exist: {src}")

    with src.open("rb") as fh:
        header, _ = read_header(fh)
        fh.seek(0)
        key = derive_key(password, header.salt, header.opslimit, header.memlimit)
        try:
            with tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024) as tar_buf:
                decrypt_stream(fh, tar_buf, key)
                tar_buf.seek(0)
                target_dir.mkdir(parents=True, exist_ok=True)
                _safe_extract_tar(tar_buf, target_dir)
        except Exception:
            zero_buffer(key)
            raise
    return header, key


def unlock_folder(
    vault_path: Path,
    password: str,
    *,
    remove_vault: bool = True,
) -> Path:
    """Permanently unlock a .locked vault back into a normal folder."""
    src = vault_path.resolve()
    info = inspect_vault(src)
    final_dir = src.parent / Path(info.folder_name).name
    if final_dir.exists():
        raise VaultError(f"Destination folder already exists: {final_dir}")

    staging = Path(tempfile.mkdtemp(prefix=f".unlock-{final_dir.name}-", dir=src.parent))
    os.chmod(staging, 0o700)
    key: bytearray | None = None
    try:
        header, key = _decrypt_vault_to_dir(src, password, staging)
        final_dir = restored_folder_path(src, header)
        if final_dir.exists():
            raise VaultError(f"Destination folder already exists: {final_dir}")
        os.replace(staging, final_dir)
    except Exception:
        _force_writable_and_remove(staging)
        raise
    finally:
        zero_buffer(key)

    if remove_vault:
        src.unlink()
    return final_dir


def open_temp_session_dir(
    vault_path: Path,
    password: str,
    session_parent: Path,
) -> tuple[Path, VaultHeader, bytearray, str]:
    """Decrypt a vault into a private 0700 temporary directory for transient viewing/editing."""
    info = inspect_vault(vault_path)
    safe_name = Path(info.folder_name).name
    session_parent.mkdir(parents=True, exist_ok=True)
    os.chmod(session_parent, 0o700)
    unlocked_dir = session_parent / safe_name

    key: bytearray | None = None
    try:
        header, key = _decrypt_vault_to_dir(vault_path, password, unlocked_dir)
        fingerprint = compute_tree_fingerprint(unlocked_dir)
        return unlocked_dir, header, key, fingerprint
    except Exception:
        _force_writable_and_remove(unlocked_dir)
        zero_buffer(key)
        raise


def close_temp_session_dir(
    unlocked_dir: Path,
    vault_path: Path,
    header: VaultHeader,
    key: bytearray,
    initial_fingerprint: str,
) -> bool:
    """Re-encrypt changes (if any) back to vault_path, wipe temp dir, and zero key.

    Returns True if the vault was re-encrypted due to edits, False if unchanged.
    """
    modified = False
    try:
        if unlocked_dir.exists():
            current_fp = compute_tree_fingerprint(unlocked_dir)
            if current_fp != initial_fingerprint:
                new_header = VaultHeader(
                    version=header.version,
                    kdf=header.kdf,
                    salt=header.salt,
                    opslimit=header.opslimit,
                    memlimit=header.memlimit,
                    cipher=header.cipher,
                    chunk_size=header.chunk_size,
                    nonce_prefix=os.urandom(8),
                    folder_name=header.folder_name,
                    created_at=header.created_at,
                )
                _pack_directory_to_vault(unlocked_dir, vault_path, key, new_header)
                modified = True
    finally:
        _force_writable_and_remove(unlocked_dir)
        if unlocked_dir.parent.exists():
            _force_writable_and_remove(unlocked_dir.parent)
        zero_buffer(key)
    return modified
