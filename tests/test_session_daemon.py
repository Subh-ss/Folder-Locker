"""Integration tests for temporary folder access and automatic re-locking on exit."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from folder_locker.crypto import InvalidPasswordError
from folder_locker.proc_watch import has_active_references, has_file_manager_watch
from folder_locker.session_daemon import (
    SessionDaemonServer,
    SessionManager,
    send_daemon_request,
)
from folder_locker.vault import lock_folder, unlock_folder


class SessionDaemonTests(unittest.TestCase):
    def test_auto_relock_on_exit_and_preserve_edits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "Work"
            folder.mkdir()
            (folder / "slides.ppt").write_bytes(b"initial-ppt")
            vault = lock_folder(folder, "MySecret!")

            sessions_root = root / "sessions"
            manager = SessionManager(
                sessions_root=sessions_root,
                exit_grace_seconds=0.1,
                startup_grace_seconds=5.0,
                open_file_manager=False,
            )

            # Wrong password must fail
            with self.assertRaises(InvalidPasswordError):
                manager.open_temporary(vault, "bad-pass")

            # Correct password unlocks into private temp directory
            session = manager.open_temporary(vault, "MySecret!")
            unlocked_dir = Path(session["unlocked_dir"])
            self.assertTrue(unlocked_dir.is_dir())
            self.assertEqual((unlocked_dir / "slides.ppt").read_bytes(), b"initial-ppt")

            # Simulate Nautilus entering the folder
            matched = manager.enter_view(unlocked_dir, "win-1")
            self.assertEqual(matched, [session["session_id"]])

            # Simulate user editing and adding a file while inside the unlocked folder
            (unlocked_dir / "notes.docx").write_bytes(b"new-docx-file")
            time.sleep(0.2)
            # Still open in view -> must NOT auto-relock yet
            self.assertEqual(manager.sweep_expired(), [])
            self.assertTrue(unlocked_dir.exists())

            # Simulate user exiting the folder in Nautilus
            manager.exit_view(unlocked_dir, "win-1")
            time.sleep(0.15)
            relocked = manager.sweep_expired()
            self.assertEqual(len(relocked), 1)
            self.assertTrue(relocked[0]["relocked"])
            self.assertTrue(relocked[0]["modified"])

            # Temp directory must be wiped and session cleared -> must provide password again
            self.assertFalse(unlocked_dir.exists())
            self.assertEqual(manager.list_sessions(), [])

            # Permanently unlock and verify edits were re-encrypted into the vault
            restored = unlock_folder(vault, "MySecret!")
            self.assertEqual((restored / "slides.ppt").read_bytes(), b"initial-ppt")
            self.assertEqual((restored / "notes.docx").read_bytes(), b"new-docx-file")

    def test_open_file_handle_blocks_relock_until_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "Media"
            folder.mkdir()
            pdf = folder / "book.pdf"
            pdf.write_bytes(b"%PDF-sample")
            vault = lock_folder(folder, "PdfPass!")

            manager = SessionManager(
                sessions_root=root / "sessions",
                exit_grace_seconds=0.05,
                startup_grace_seconds=5.0,
                open_file_manager=False,
            )
            session = manager.open_temporary(vault, "PdfPass!")
            unlocked_dir = Path(session["unlocked_dir"])
            manager.enter_view(unlocked_dir, "win-1")

            # Spawn a child process holding an open file descriptor inside the session dir
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    "import sys, time; f=open(sys.argv[1],'rb'); print('ready', flush=True); time.sleep(0.6)",
                    str(unlocked_dir / "book.pdf"),
                ],
                stdout=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None
                self.assertEqual(proc.stdout.readline().strip(), "ready")
                self.assertTrue(has_active_references(unlocked_dir))

                # User exits folder in Nautilus while PDF viewer is still open
                manager.exit_view(unlocked_dir, "win-1")
                time.sleep(0.1)
                self.assertEqual(manager.sweep_expired(), [])
                self.assertTrue(unlocked_dir.exists())

                proc.wait(timeout=5)
                self.assertFalse(has_active_references(unlocked_dir))
                time.sleep(0.1)
                relocked = manager.sweep_expired()
                self.assertEqual(len(relocked), 1)
                self.assertFalse(relocked[0]["modified"])
                self.assertFalse(unlocked_dir.exists())
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

    def test_daemon_socket_ipc_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "Private"
            folder.mkdir()
            (folder / "image.jpg").write_bytes(b"jpg-bytes")
            vault = lock_folder(folder, "SocketPass!")

            sock_path = root / "daemon.sock"
            manager = SessionManager(
                sessions_root=root / "sessions",
                exit_grace_seconds=0.05,
                startup_grace_seconds=5.0,
                open_file_manager=False,
            )
            server = SessionDaemonServer(socket_path=sock_path, manager=manager, poll_interval=0.05)
            thread = threading.Thread(target=server.start, daemon=True)
            thread.start()

            try:
                deadline = time.monotonic() + 3.0
                while not sock_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)

                res = send_daemon_request(
                    {"action": "open_temp", "vault_path": str(vault), "password": "SocketPass!"},
                    socket_path=sock_path,
                )
                unlocked_dir = Path(res["unlocked_dir"])
                self.assertTrue(unlocked_dir.is_dir())

                send_daemon_request(
                    {"action": "enter_view", "path": str(unlocked_dir), "view_id": "v1"},
                    socket_path=sock_path,
                )
                send_daemon_request(
                    {"action": "exit_view", "path": str(unlocked_dir), "view_id": "v1"},
                    socket_path=sock_path,
                )

                # Wait briefly for monitor loop to auto-relock
                end = time.monotonic() + 2.0
                while unlocked_dir.exists() and time.monotonic() < end:
                    time.sleep(0.05)
                self.assertFalse(unlocked_dir.exists())
            finally:
                send_daemon_request({"action": "shutdown"}, socket_path=sock_path)
                thread.join(timeout=3)

    @unittest.skipIf(os.name == "nt", "POSIX inotify test")
    def test_inotify_watch_tracks_open_dir_and_auto_relocks_on_cancel(self) -> None:
        from gi.repository import Gio

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "Watched"
            folder.mkdir()
            (folder / "doc.pdf").write_bytes(b"%PDF-watched")
            vault = lock_folder(folder, "WatchPass!")

            comm_name = Path("/proc/self/comm").read_text(encoding="utf-8").strip()
            manager = SessionManager(
                sessions_root=root / "sessions",
                exit_grace_seconds=0.05,
                startup_grace_seconds=5.0,
                open_file_manager=False,
                watch_process_names={comm_name},
            )
            session = manager.open_temporary(vault, "WatchPass!")
            unlocked_dir = Path(session["unlocked_dir"])

            mon = Gio.File.new_for_path(str(unlocked_dir)).monitor_directory(
                Gio.FileMonitorFlags.NONE,
                None,
            )
            try:
                self.assertTrue(has_file_manager_watch(unlocked_dir, process_names={comm_name}))
                self.assertEqual(manager.sweep_expired(), [])
                self.assertTrue(unlocked_dir.exists())
            finally:
                mon.cancel()

            self.assertFalse(has_file_manager_watch(unlocked_dir, process_names={comm_name}))
            time.sleep(0.1)
            relocked = manager.sweep_expired()
            self.assertEqual(len(relocked), 1)
            self.assertTrue(relocked[0]["relocked"])
            self.assertFalse(unlocked_dir.exists())


if __name__ == "__main__":
    unittest.main()
