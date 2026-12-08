"""Pure-Python /proc scanner for detecting open files or working directories inside a folder."""

from __future__ import annotations

import os
from pathlib import Path


def _path_within(candidate: str, root_str: str, root_prefix: str) -> bool:
    return candidate == root_str or candidate.startswith(root_prefix)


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
            cwd_link = f"/proc/{pid}/cwd"
            try:
                cwd_target = os.readlink(cwd_link)
                if _path_within(cwd_target, root_str, root_prefix):
                    return True
            except OSError:
                pass

            # Check open file descriptors
            fd_dir = f"/proc/{pid}/fd"
            try:
                with os.scandir(fd_dir) as fds:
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
