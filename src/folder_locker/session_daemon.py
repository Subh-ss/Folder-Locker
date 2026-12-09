"""Session daemon managing temporary unlocked folders and automatic re-locking on exit."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto import VaultError, VaultHeader, zero_buffer
from .proc_watch import DEFAULT_FM_PROCESSES, has_active_references, has_inotify_watch
from .vault import close_temp_session_dir, open_temp_session_dir


def default_runtime_dir() -> Path:
    """Return private runtime directory for sockets and temporary unlocked sessions."""
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    base = Path(xdg) if xdg else Path.home() / ".local" / "state"
    runtime = base / "folder-locker"
    runtime.mkdir(parents=True, exist_ok=True)
    os.chmod(runtime, 0o700)
    return runtime


def default_socket_path() -> Path:
    return default_runtime_dir() / "daemon.sock"


def default_sessions_root() -> Path:
    root = default_runtime_dir() / "sessions"
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    return root


@dataclass
class ActiveSession:
    """Tracks one temporarily unlocked vault directory and its exit state."""

    session_id: str
    vault_path: Path
    unlocked_dir: Path
    header: VaultHeader
    key: bytearray
    initial_fingerprint: str
    opened_at: float
    last_active_at: float
    active_views: set[str] = field(default_factory=set)
    saw_view: bool = False
    relocking: bool = False

    def matches_path(self, path: Path) -> bool:
        resolved = path.resolve()
        u_root = self.unlocked_dir.resolve()
        return resolved == u_root or u_root in resolved.parents

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "vault_path": str(self.vault_path),
            "unlocked_dir": str(self.unlocked_dir),
            "folder_name": self.header.folder_name,
            "active_views": sorted(self.active_views),
            "saw_view": self.saw_view,
            "opened_at": self.opened_at,
            "last_active_at": self.last_active_at,
        }


class SessionManager:
    """Thread-safe controller for temporary vault sessions and auto-relock rules."""

    def __init__(
        self,
        *,
        sessions_root: Path | None = None,
        exit_grace_seconds: float = 1.5,
        startup_grace_seconds: float = 10.0,
        open_file_manager: bool = True,
        watch_process_names: set[str] | None = None,
    ) -> None:
        self.sessions_root = (sessions_root or default_sessions_root()).resolve()
        self.sessions_root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.sessions_root, 0o700)
        self.exit_grace_seconds = exit_grace_seconds
        self.startup_grace_seconds = startup_grace_seconds
        self.open_file_manager = open_file_manager
        self.watch_process_names = (
            DEFAULT_FM_PROCESSES if watch_process_names is None else watch_process_names
        )
        self._lock = threading.RLock()
        self._sessions: dict[str, ActiveSession] = {}

    def open_temporary(
        self,
        vault_path: Path,
        password: str,
        *,
        launch_files: bool | None = None,
    ) -> dict[str, Any]:
        """Verify password, decrypt vault to temp session dir, and optionally open Files."""
        resolved_vault = vault_path.resolve()
        session_id = secrets.token_hex(12)
        session_parent = self.sessions_root / session_id
        unlocked_dir, header, key, fingerprint = open_temp_session_dir(
            resolved_vault,
            password,
            session_parent,
        )
        now = time.monotonic()
        session = ActiveSession(
            session_id=session_id,
            vault_path=resolved_vault,
            unlocked_dir=unlocked_dir,
            header=header,
            key=key,
            initial_fingerprint=fingerprint,
            opened_at=now,
            last_active_at=now,
        )
        with self._lock:
            self._sessions[session_id] = session

        should_launch = self.open_file_manager if launch_files is None else launch_files
        if should_launch:
            self._launch_file_manager(unlocked_dir)

        return session.to_public_dict()

    @staticmethod
    def _launch_file_manager(target_dir: Path) -> None:
        nautilus_bin = shutil.which("nautilus")
        cmd = [nautilus_bin, "--new-window", str(target_dir)] if nautilus_bin else ["xdg-open", str(target_dir)]
        subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    def enter_view(self, path: Path, view_id: str) -> list[str]:
        """Record that a file manager view has entered a temporary session directory."""
        entered_ids: list[str] = []
        now = time.monotonic()
        with self._lock:
            for sid, session in self._sessions.items():
                if session.matches_path(path):
                    session.active_views.add(view_id)
                    session.saw_view = True
                    session.last_active_at = now
                    entered_ids.append(sid)
        return entered_ids

    def exit_view(self, path: Path, view_id: str) -> list[str]:
        """Record that a file manager view left a temporary session directory."""
        exited_ids: list[str] = []
        now = time.monotonic()
        with self._lock:
            for sid, session in self._sessions.items():
                if session.matches_path(path) and view_id in session.active_views:
                    session.active_views.discard(view_id)
                    session.last_active_at = now
                    exited_ids.append(sid)
        return exited_ids

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            return [s.to_public_dict() for s in self._sessions.values()]

    def relock_session(self, session_id: str) -> dict[str, Any]:
        """Re-encrypt changes if modified, wipe temp folder, and clear key from RAM."""
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                raise VaultError(f"Unknown session: {session_id}")
            if session.relocking:
                return {"session_id": session_id, "relocked": True, "modified": False}
            session.relocking = True
            self._sessions.pop(session_id, None)

        modified = close_temp_session_dir(
            session.unlocked_dir,
            session.vault_path,
            session.header,
            session.key,
            session.initial_fingerprint,
        )
        return {
            "session_id": session_id,
            "vault_path": str(session.vault_path),
            "relocked": True,
            "modified": modified,
        }

    def relock_all(self) -> list[dict[str, Any]]:
        with self._lock:
            ids = list(self._sessions.keys())
        results: list[dict[str, Any]] = []
        for sid in ids:
            try:
                results.append(self.relock_session(sid))
            except Exception as exc:
                results.append({"session_id": sid, "relocked": False, "error": str(exc)})
        return results

    def sweep_expired(self) -> list[dict[str, Any]]:
        """Check open handles/views and automatically re-lock exited sessions."""
        now = time.monotonic()
        to_relock: list[str] = []

        with self._lock:
            snapshot = list(self._sessions.values())

        for session in snapshot:
            if session.relocking:
                continue
            has_views = bool(session.active_views)
            has_fds = has_active_references(session.unlocked_dir)
            has_watch = has_inotify_watch(
                session.unlocked_dir,
                process_names=self.watch_process_names,
            )

            with self._lock:
                if session.session_id not in self._sessions:
                    continue
                if has_fds or has_watch:
                    session.saw_view = True
                if has_views or has_fds or has_watch:
                    session.last_active_at = now
                    continue
                grace = self.exit_grace_seconds if session.saw_view else self.startup_grace_seconds
                if (now - session.last_active_at) >= grace:
                    to_relock.append(session.session_id)

        results: list[dict[str, Any]] = []
        for sid in to_relock:
            results.append(self.relock_session(sid))
        return results


class SessionDaemonServer:
    """UNIX socket JSON-RPC server running SessionManager and its auto-relock monitor."""

    def __init__(
        self,
        *,
        socket_path: Path | None = None,
        manager: SessionManager | None = None,
        poll_interval: float = 0.5,
        idle_exit_seconds: float | None = 5.0,
    ) -> None:
        self.socket_path = (socket_path or default_socket_path()).resolve()
        self.manager = manager or SessionManager()
        self.poll_interval = poll_interval
        self.idle_exit_seconds = idle_exit_seconds
        self._stop_event = threading.Event()
        self._server_sock: socket.socket | None = None
        self._had_session = False
        self._idle_since: float | None = None

    def _handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        action = req.get("action")
        try:
            if action == "ping":
                return {"ok": True, "result": {"status": "alive"}}
            if action == "open_temp":
                res = self.manager.open_temporary(
                    Path(req["vault_path"]),
                    req["password"],
                    launch_files=req.get("launch_files"),
                )
                return {"ok": True, "result": res}
            if action == "enter_view":
                ids = self.manager.enter_view(Path(req["path"]), str(req["view_id"]))
                return {"ok": True, "result": {"sessions": ids}}
            if action == "exit_view":
                ids = self.manager.exit_view(Path(req["path"]), str(req["view_id"]))
                return {"ok": True, "result": {"sessions": ids}}
            if action == "list":
                return {"ok": True, "result": {"sessions": self.manager.list_sessions()}}
            if action == "relock":
                res = self.manager.relock_session(str(req["session_id"]))
                return {"ok": True, "result": res}
            if action == "relock_all":
                return {"ok": True, "result": {"relocked": self.manager.relock_all()}}
            if action == "shutdown":
                self._stop_event.set()
                return {"ok": True, "result": {"shutting_down": True}}
            return {"ok": False, "error": f"Unknown action: {action}"}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _serve_client(self, conn: socket.socket) -> None:
        try:
            with conn:
                data = bytearray()
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                    if b"\n" in chunk:
                        break
                if not data:
                    return
                line = bytes(data).split(b"\n", 1)[0]
                zero_buffer(data)
                req = json.loads(line.decode("utf-8"))
                resp = self._handle_request(req)
                conn.sendall(json.dumps(resp).encode("utf-8") + b"\n")
        except Exception as exc:
            try:
                conn.sendall(json.dumps({"ok": False, "error": str(exc)}).encode("utf-8") + b"\n")
            except OSError:
                pass

    def _monitor_loop(self) -> None:
        while not self._stop_event.wait(self.poll_interval):
            try:
                self.manager.sweep_expired()
                active = bool(self.manager.list_sessions())
                if active:
                    self._had_session = True
                    self._idle_since = None
                elif self._had_session and self.idle_exit_seconds is not None:
                    now = time.monotonic()
                    if self._idle_since is None:
                        self._idle_since = now
                    elif (now - self._idle_since) >= self.idle_exit_seconds:
                        # Exit cleanly when all unlocked sessions are closed so 0 MB stays in RAM
                        self._stop_event.set()
            except Exception:
                pass

    def start(self) -> None:
        """Start listening on the UNIX socket and monitoring sessions until stopped."""
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.socket_path.parent, 0o700)
        if self.socket_path.exists():
            self.socket_path.unlink()

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o600)
        srv.listen(32)
        srv.settimeout(0.5)
        self._server_sock = srv

        monitor = threading.Thread(target=self._monitor_loop, daemon=True)
        monitor.start()

        try:
            while not self._stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._serve_client, args=(conn,), daemon=True).start()
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        self.manager.relock_all()
        self.socket_path.unlink(missing_ok=True)


def send_daemon_request(
    payload: dict[str, Any],
    *,
    socket_path: Path | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Send one JSON-line request to the running SessionDaemonServer."""
    sock_path = (socket_path or default_socket_path()).resolve()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(str(sock_path))
        client.sendall(json.dumps(payload).encode("utf-8") + b"\n")
        buf = bytearray()
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in chunk:
                break
    resp = json.loads(bytes(buf).split(b"\n", 1)[0].decode("utf-8"))
    if not resp.get("ok"):
        raise VaultError(resp.get("error", "Daemon request failed"))
    return resp["result"]


def ensure_daemon_running(*, socket_path: Path | None = None) -> Path:
    """Ping the session daemon, or spawn it in the background if not yet running."""
    sock_path = (socket_path or default_socket_path()).resolve()
    try:
        send_daemon_request({"action": "ping"}, socket_path=sock_path, timeout=1.0)
        return sock_path
    except OSError:
        pass

    subprocess.Popen(
        [sys.executable, "-m", "folder_locker.cli", "daemon", "--socket", str(sock_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if sock_path.exists():
            try:
                send_daemon_request({"action": "ping"}, socket_path=sock_path, timeout=1.0)
                return sock_path
            except OSError:
                pass
        time.sleep(0.05)

    raise VaultError("Timed out starting folder-locker session daemon")


def run_daemon_cli(socket_path: Path | None = None) -> None:
    """Entrypoint for running the session daemon with clean SIGTERM/SIGINT handling."""
    server = SessionDaemonServer(socket_path=socket_path)

    def _handle_sig(_signum: int, _frame: Any) -> None:
        server._stop_event.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    server.start()
