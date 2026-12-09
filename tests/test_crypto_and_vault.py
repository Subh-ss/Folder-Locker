"""Tests for Argon2id + streaming AES-256-GCM crypto and folder lock/unlock."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from folder_locker.crypto import (
    InvalidPasswordError,
    VaultFormatError,
    create_header,
    decrypt_stream,
    derive_key,
    encrypt_stream,
    zero_buffer,
)
from folder_locker.vault import inspect_vault, lock_folder, unlock_folder


class CryptoAndVaultTests(unittest.TestCase):
    def test_lock_and_unlock_all_file_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "My Docs & Media"
            nested = target / "nested" / "sub"
            nested.mkdir(parents=True)

            samples = {
                "deck.ppt": b"PPT-BINARY-DATA" * 400,
                "report.docx": b"PK\x03\x04DOCX-CONTENT" * 100,
                "manual.pdf": b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + os.urandom(4096),
                "disk.img": os.urandom(150_000),  # spans multiple 64 KiB chunks
                "photo.jpg": b"\xff\xd8\xff\xe0JPEG" + os.urandom(1024),
                "photo2.jpeg": b"\xff\xd8\xff\xe1JPEG2" + os.urandom(512),
                "tool.exe": b"MZ\x90\x00\x03\x00" + os.urandom(2048),
                ".hidden": b"secret-dotfile",
                "empty.bin": b"",
                "nested/sub/clip.mp4": os.urandom(70_000),
            }
            for rel, content in samples.items():
                (target / rel).write_bytes(content)

            vault_path = lock_folder(target, "CorrectHorseBatteryStaple!")
            self.assertTrue(vault_path.is_file())
            self.assertEqual(vault_path.name, "My Docs & Media.locked")
            self.assertFalse(target.exists())

            info = inspect_vault(vault_path)
            self.assertEqual(info.folder_name, "My Docs & Media")
            self.assertEqual(info.cipher, "aes-256-gcm")
            self.assertEqual(info.kdf, "argon2id")

            # Wrong password must fail without creating destination folder
            with self.assertRaises(InvalidPasswordError):
                unlock_folder(vault_path, "WrongPassword")
            self.assertFalse(target.exists())
            self.assertTrue(vault_path.is_file())

            restored = unlock_folder(vault_path, "CorrectHorseBatteryStaple!")
            self.assertEqual(restored, target)
            self.assertTrue(restored.is_dir())
            self.assertFalse(vault_path.exists())

            for rel, expected in samples.items():
                self.assertEqual((restored / rel).read_bytes(), expected)

    def test_lock_and_unlock_single_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_file = root / "contract.pdf"
            payload = b"%PDF-1.7\nSingle file payload" * 500
            secret_file.write_bytes(payload)

            vault_path = lock_folder(secret_file, "FilePass!")
            self.assertTrue(vault_path.is_file())
            self.assertEqual(vault_path.name, "contract.pdf.locked")
            self.assertFalse(secret_file.exists())

            info = inspect_vault(vault_path)
            self.assertEqual(info.entry_type, "file")
            self.assertEqual(info.folder_name, "contract.pdf")

            restored = unlock_folder(vault_path, "FilePass!")
            self.assertEqual(restored, secret_file)
            self.assertTrue(restored.is_file())
            self.assertEqual(restored.read_bytes(), payload)

    def test_tampered_ciphertext_fails_integrity_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "Sensitive"
            target.mkdir()
            (target / "notes.pdf").write_bytes(b"very secret" * 10000)

            vault_path = lock_folder(target, "Pass123!")
            raw = bytearray(vault_path.read_bytes())
            raw[-25] ^= 0xFF  # flip a byte in the final encrypted chunk
            vault_path.write_bytes(bytes(raw))

            with self.assertRaises(VaultFormatError):
                unlock_folder(vault_path, "Pass123!")

    def test_zero_buffer_wipes_derived_key(self) -> None:
        header = create_header("Demo")
        key = derive_key("Secret123", header.salt, header.opslimit, header.memlimit)
        self.assertEqual(len(key), 32)
        self.assertTrue(any(b != 0 for b in key))
        zero_buffer(key)
        self.assertTrue(all(b == 0 for b in key))

    def test_trailing_bytes_rejected(self) -> None:
        import io

        header = create_header("StreamTest", chunk_size=1024)
        key = derive_key("StreamPass", header.salt, header.opslimit, header.memlimit)
        try:
            src = io.BytesIO(b"hello world" * 200)
            enc = io.BytesIO()
            encrypt_stream(src, enc, key, header)
            enc.write(b"EXTRA")
            enc.seek(0)
            out = io.BytesIO()
            with self.assertRaises(VaultFormatError):
                decrypt_stream(enc, out, key)
        finally:
            zero_buffer(key)


if __name__ == "__main__":
    unittest.main()
