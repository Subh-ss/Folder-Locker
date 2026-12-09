"""Cross-platform scanner for detecting open file handles and File Explorer windows."""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_FM_PROCESSES = {"nautilus"}


def _path_within(candidate: str, root_str: str, root_prefix: str) -> bool:
    return candidate == root_str or candidate.startswith(root_prefix)


def _has_windows_open_handles(target_path: Path) -> bool:
    """Use Win32 CreateFileW(dwShareMode=0) to detect files locked open by another Windows app."""
    import ctypes

    kernel32 = ctypes.windll.kernel32
    GENERIC_READ = 0x80000000
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    ERROR_SHARING_VIOLATION = 32

    files_to_check: list[Path] = []
    if target_path.is_file():
        files_to_check.append(target_path)
    elif target_path.is_dir():
        for current, _dirs, files in os.walk(target_path, followlinks=False):
            cur = Path(current)
            for name in files:
                files_to_check.append(cur / name)

    for file_path in files_to_check:
        handle = kernel32.CreateFileW(
            str(file_path),
            GENERIC_READ,
            0,  # exclusive probe: fails with ERROR_SHARING_VIOLATION if open elsewhere
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle == INVALID_HANDLE_VALUE:
            if ctypes.GetLastError() == ERROR_SHARING_VIOLATION:
                return True
        else:
            kernel32.CloseHandle(handle)
    return False


def _has_windows_explorer_window(target_path: Path) -> bool:
    """Return True if a Windows File Explorer (CabinetWClass) window matches target_path."""
    import ctypes
    from ctypes import wintypes

    if target_path.is_file():
        return False

    user32 = ctypes.windll.user32
    target_name = target_path.name.lower()
    found = False

    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _callback(hwnd: int, _lparam: int) -> bool:
        nonlocal found
        if not user32.IsWindowVisible(hwnd):
            return True
        cls_buf = ctypes.create_unicode_buffer(128)
        user32.GetClassNameW(hwnd, cls_buf, 128)
        if cls_buf.value not in {"CabinetWClass", "ExploreWClass"}:
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        title_buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, title_buf, length + 1)
        title = title_buf.value.lower()
        if title == target_name or title.startswith(f"{target_name} ") or f"\\{target_name}" in title:
            found = True
            return False
        return True

    user32.EnumWindows(WNDENUMPROC(_callback), 0)
    return found


def has_active_references(target_dir: Path, *, ignore_pids: set[int] | None = None) -> bool:
    """Return True if any user process has an open file handle or cwd inside target_dir."""
    if os.name == "nt":
        return _has_windows_open_handles(target_dir.resolve())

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

            try:
                cwd_target = os.readlink(f"/proc/{pid}/cwd")
                if _path_within(cwd_target, root_str, root_prefix):
                    return True
            except OSError:
                pass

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


def has_file_manager_watch(
    target_dir: Path,
    *,
    process_names: set[str] | None = None,
) -> bool:
    """Return True if the OS file manager currently has target_dir open."""
    if os.name == "nt":
        return _has_windows_explorer_window(target_dir.resolve())

    # POSIX fallback for cross-platform tests
    inodes: set[str] = set()
    try:
        inodes.add(format(target_dir.resolve().stat().st_ino, "x"))
    except OSError:
        return False
    if target_dir.is_dir():
        for current, dirs, _files in os.walk(target_dir, followlinks=False):
            for name in dirs:
                try:
                    inodes.add(format((Path(current) / name).lstat().st_ino, "x"))
                except OSError:
                    continue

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
                        if f.read().strip() not in names:
                            continue
                with os.scandir(f"/proc/{pid}/fd") as fds:
                    for fd_entry in fds:
                        try:
                            if os.readlink(fd_entry.path) != "anon_inode:inotify":
                                continue
                            with open(f"/proc/{pid}/fdinfo/{fd_entry.name}", "r", encoding="utf-8", errors="ignore") as info:
                                for line in info:
                                    if line.startswith("inotify ") and any(
                                        tok.startswith("ino:") and tok[4:] in inodes
                                        for tok in line.split()
                                    ):
                                        return True
                        except OSError:
                            continue
            except OSError:
                continue
    return False
