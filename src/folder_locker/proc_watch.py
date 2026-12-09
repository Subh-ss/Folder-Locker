"""Pure-Python /proc scanner for detecting open files, cwd, or file-manager inotify watches."""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_FM_PROCESSES = {"nautilus"}


def _path_within(candidate: str, root_str: str, root_prefix: str) -> bool:
    return candidate == root_str or candidate.startswith(root_prefix)


def _collect_dir_inodes_hex(target_dir: Path) -> set[str]:
    """Collect lowercase hex inode numbers for target_dir and all its subdirectories."""
    inodes: set[str] = set()
    try:
        inodes.add(format(target_dir.stat().st_ino, "x"))
    except OSError:
        return inodes

    for current, dirs, _files in os.walk(target_dir, followlinks=False):
        for name in dirs:
            try:
                inodes.add(format((Path(current) / name).lstat().st_ino, "x"))
            except OSError:
                continue
    return inodes


def has_active_references(target_dir: Path, *, ignore_pids: set[int] | None = None) -> bool:
    """Return True if any user-owned process has an open fd or cwd inside target_dir."""
    resolved = target_dir.resolve()
    root_str = str(resolved)
    root_prefix = root_str.rstrip("/") + "/"
    uid = os.getuid()
    ignored = {os.getpid()}
    if ignore_pids:
        ignored.update(ignore_pids)

    try:
        proc_entries = os.scandir("/proc")
    except OSError:
        return False

    with proc_entries:
        for entry in proc_entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid in ignored:
                continue
            try:
                if entry.stat().st_uid != uid:
                    continue
            except OSError:
                continue

            # Check process current working directory
            try:
                cwd_target = os.readlink(f"/proc/{pid}/cwd")
                if _path_within(cwd_target, root_str, root_prefix):
                    return True
            except OSError:
                pass

            # Check open file descriptors
            try:
                with os.scandir(f"/proc/{pid}/fd") as fds:
                    for fd_entry in fds:
                        try:
                            target = os.readlink(fd_entry.path)
                        except OSError:
                            continue
                        if _path_within(target, root_str, root_prefix):
                            return True
            except OSError:
                continue

    return False


def has_inotify_watch(
    target_dir: Path,
    *,
    process_names: set[str] | None = None,
) -> bool:
    """Return True if a matching user process holds an inotify watch on target_dir."""
    inodes = _collect_dir_inodes_hex(target_dir.resolve())
    if not inodes:
        return False

    names = DEFAULT_FM_PROCESSES if process_names is None else process_names
    uid = os.getuid()

    try:
        proc_entries = os.scandir("/proc")
    except OSError:
        return False

    with proc_entries:
        for entry in proc_entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                if entry.stat().st_uid != uid:
                    continue
                if names:
                    with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="ignore") as f:
                        comm = f.read().strip()
                    if comm not in names:
                        continue
            except OSError:
                continue

            try:
                with os.scandir(f"/proc/{pid}/fd") as fds:
                    for fd_entry in fds:
                        try:
                            if os.readlink(fd_entry.path) != "anon_inode:inotify":
                                continue
                            with open(f"/proc/{pid}/fdinfo/{fd_entry.name}", "r", encoding="utf-8", errors="ignore") as info:
                                for line in info:
                                    if not line.startswith("inotify "):
                                        continue
                                    for token in line.split():
                                        if token.startswith("ino:") and token[4:] in inodes:
                                            return True
                        except OSError:
                            continue
            except OSError:
                continue

    return False
