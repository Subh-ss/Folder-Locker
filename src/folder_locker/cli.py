"""CLI and IPC entrypoint for Folder Locker backend operations."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from .crypto import VaultError
from .session_daemon import (
    ensure_daemon_running,
    run_daemon_cli,
    send_daemon_request,
)
from .vault import inspect_vault, lock_folder, unlock_folder


def _read_password(args: argparse.Namespace, *, confirm: bool = False) -> str:
    if getattr(args, "password_stdin", False):
        pwd = sys.stdin.readline().rstrip("\r\n")
        if not pwd:
            raise VaultError("Empty password received from stdin")
        return pwd

    pwd = getpass.getpass("Password: ")
    if confirm:
        pwd2 = getpass.getpass("Confirm password: ")
        if pwd != pwd2:
            raise VaultError("Passwords do not match")
    return pwd


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="folder-locker",
        description="Ubuntu folder-locker backend CLI",
    )
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    sub = parser.add_subparsers(dest="command", required=True)

    p_lock = sub.add_parser("lock", help="Encrypt and lock a folder")
    p_lock.add_argument("folder", type=Path)
    p_lock.add_argument("--password-stdin", action="store_true")
    p_lock.add_argument("--keep-source", action="store_true")

    p_unlock = sub.add_parser("unlock", help="Permanently decrypt and unlock a .locked vault")
    p_unlock.add_argument("vault", type=Path)
    p_unlock.add_argument("--password-stdin", action="store_true")
    p_unlock.add_argument("--keep-vault", action="store_true")

    p_open = sub.add_parser("open", help="Temporarily open a locked folder until exited")
    p_open.add_argument("vault", type=Path)
    p_open.add_argument("--password-stdin", action="store_true")
    p_open.add_argument("--no-launch", action="store_true", help="Do not launch Nautilus")
    p_open.add_argument("--socket", type=Path, default=None)

    p_inspect = sub.add_parser("inspect", help="Inspect public metadata of a .locked vault")
    p_inspect.add_argument("vault", type=Path)

    p_status = sub.add_parser("status", help="List active temporary unlocked sessions")
    p_status.add_argument("--socket", type=Path, default=None)

    p_relock = sub.add_parser("relock", help="Immediately re-lock a session or all sessions")
    p_relock.add_argument("session_id", nargs="?", default=None)
    p_relock.add_argument("--all", action="store_true")
    p_relock.add_argument("--socket", type=Path, default=None)

    p_daemon = sub.add_parser("daemon", help="Run the temporary-session auto-relock daemon")
    p_daemon.add_argument("--socket", type=Path, default=None)

    return parser


def _emit(payload: dict, as_json: bool, plain_text: str) -> None:
    if as_json:
        print(json.dumps(payload))
    else:
        print(plain_text)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "lock":
            password = _read_password(args, confirm=not args.password_stdin)
            vault_path = lock_folder(
                args.folder,
                password,
                remove_source=not args.keep_source,
            )
            _emit(
                {"ok": True, "vault_path": str(vault_path)},
                args.json,
                f"Locked: {vault_path}",
            )
            return 0

        if args.command == "unlock":
            password = _read_password(args)
            folder_path = unlock_folder(
                args.vault,
                password,
                remove_vault=not args.keep_vault,
            )
            _emit(
                {"ok": True, "folder_path": str(folder_path)},
                args.json,
                f"Unlocked: {folder_path}",
            )
            return 0

        if args.command == "open":
            password = _read_password(args)
            sock = ensure_daemon_running(socket_path=args.socket)
            session = send_daemon_request(
                {
                    "action": "open_temp",
                    "vault_path": str(args.vault.resolve()),
                    "password": password,
                    "launch_files": not args.no_launch,
                },
                socket_path=sock,
            )
            _emit(
                {"ok": True, "session": session},
                args.json,
                f"Temporary session opened: {session['unlocked_dir']}",
            )
            return 0

        if args.command == "inspect":
            info = inspect_vault(args.vault)
            payload = {
                "vault_path": str(info.vault_path),
                "folder_name": info.folder_name,
                "created_at": info.created_at,
                "cipher": info.cipher,
                "kdf": info.kdf,
                "size_bytes": info.size_bytes,
            }
            _emit(payload, args.json, f"{info.folder_name} ({info.cipher}, {info.size_bytes} bytes)")
            return 0

        if args.command == "status":
            sock = ensure_daemon_running(socket_path=args.socket)
            res = send_daemon_request({"action": "list"}, socket_path=sock)
            _emit(res, args.json, f"Active sessions: {len(res['sessions'])}")
            return 0

        if args.command == "relock":
            sock = ensure_daemon_running(socket_path=args.socket)
            if args.all or not args.session_id:
                res = send_daemon_request({"action": "relock_all"}, socket_path=sock)
                _emit(res, args.json, f"Re-locked {len(res['relocked'])} session(s)")
            else:
                res = send_daemon_request(
                    {"action": "relock", "session_id": args.session_id},
                    socket_path=sock,
                )
                _emit(res, args.json, f"Re-locked session {args.session_id}")
            return 0

        if args.command == "daemon":
            run_daemon_cli(socket_path=args.socket)
            return 0

    except VaultError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
