"""Streaming authenticated vault encryption using Argon2id and AES-256-GCM."""

from __future__ import annotations

import base64
import json
import os
import struct
import time
from dataclasses import dataclass
from typing import BinaryIO

import nacl.pwhash
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"FLCKV1\x00"
FORMAT_VERSION = 1
DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KiB streaming chunks
SALT_SIZE = 16
NONCE_PREFIX_SIZE = 8  # 8-byte random prefix + 4-byte uint32 chunk index = 12-byte GCM nonce

# Balanced interactive Argon2id parameters (libsodium)
DEFAULT_OPSLIMIT = nacl.pwhash.argon2id.OPSLIMIT_INTERACTIVE
DEFAULT_MEMLIMIT = nacl.pwhash.argon2id.MEMLIMIT_INTERACTIVE


class VaultError(Exception):
    """Base error for vault operations."""


class InvalidPasswordError(VaultError):
    """Raised when the provided password fails decryption authentication."""


class VaultFormatError(VaultError):
    """Raised when a vault file header or chunk framing is invalid or corrupted."""


@dataclass(frozen=True)
class VaultHeader:
    """Authenticated metadata stored at the start of a locked vault file."""

    version: int
    kdf: str
    salt: bytes
    opslimit: int
    memlimit: int
    cipher: str
    chunk_size: int
    nonce_prefix: bytes
    folder_name: str
    created_at: int
    entry_type: str = "dir"

    def to_json_bytes(self) -> bytes:
        payload: dict[str, object] = {
            "version": self.version,
            "kdf": self.kdf,
            "salt": base64.b64encode(self.salt).decode("ascii"),
            "opslimit": self.opslimit,
            "memlimit": self.memlimit,
            "cipher": self.cipher,
            "chunk_size": self.chunk_size,
            "nonce_prefix": base64.b64encode(self.nonce_prefix).decode("ascii"),
            "folder_name": self.folder_name,
            "created_at": self.created_at,
        }
        if self.entry_type != "dir":
            payload["entry_type"] = self.entry_type
        return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

    @classmethod
    def from_json_bytes(cls, raw: bytes) -> "VaultHeader":
        try:
            data = json.loads(raw.decode("utf-8"))
            entry_type = str(data.get("entry_type", "dir"))
            if entry_type not in {"dir", "file"}:
                raise ValueError("Invalid entry_type")
            header = cls(
                version=int(data["version"]),
                kdf=str(data["kdf"]),
                salt=base64.b64decode(data["salt"]),
                opslimit=int(data["opslimit"]),
                memlimit=int(data["memlimit"]),
                cipher=str(data["cipher"]),
                chunk_size=int(data["chunk_size"]),
                nonce_prefix=base64.b64decode(data["nonce_prefix"]),
                folder_name=str(data["folder_name"]),
                created_at=int(data["created_at"]),
                entry_type=entry_type,
            )
        except Exception as exc:
            raise VaultFormatError(f"Malformed vault header: {exc}") from exc

        if header.version != FORMAT_VERSION or header.kdf != "argon2id" or header.cipher != "aes-256-gcm":
            raise VaultFormatError("Unsupported vault cipher or format version")
        if len(header.salt) != SALT_SIZE or len(header.nonce_prefix) != NONCE_PREFIX_SIZE:
            raise VaultFormatError("Invalid vault salt or nonce prefix size")
        if header.chunk_size <= 0 or header.chunk_size > 16 * 1024 * 1024:
            raise VaultFormatError("Invalid vault chunk size")
        return header


def zero_buffer(buf: bytearray | None) -> None:
    """Overwrite a mutable byte buffer in place."""
    if buf is None:
        return
    for idx in range(len(buf)):
        buf[idx] = 0


def derive_key(password: str, salt: bytes, opslimit: int, memlimit: int) -> bytearray:
    """Derive a 32-byte encryption key from a password using Argon2id."""
    if not password:
        raise InvalidPasswordError("Password cannot be empty")
    raw_key = nacl.pwhash.argon2id.kdf(
        32,
        password.encode("utf-8"),
        salt,
        opslimit=opslimit,
        memlimit=memlimit,
    )
    return bytearray(raw_key)


def create_header(
    folder_name: str,
    *,
    entry_type: str = "dir",
    opslimit: int = DEFAULT_OPSLIMIT,
    memlimit: int = DEFAULT_MEMLIMIT,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> VaultHeader:
    """Generate a fresh vault header with random salt and nonce prefix."""
    return VaultHeader(
        version=FORMAT_VERSION,
        kdf="argon2id",
        salt=os.urandom(SALT_SIZE),
        opslimit=opslimit,
        memlimit=memlimit,
        cipher="aes-256-gcm",
        chunk_size=chunk_size,
        nonce_prefix=os.urandom(NONCE_PREFIX_SIZE),
        folder_name=folder_name,
        created_at=int(time.time()),
        entry_type=entry_type,
    )


def _chunk_nonce(nonce_prefix: bytes, index: int) -> bytes:
    if index >= 0xFFFFFFFF:
        raise VaultFormatError("Vault exceeds maximum chunk count")
    return nonce_prefix + struct.pack(">I", index)


def _chunk_aad(header_bytes: bytes, index: int, is_final: bool) -> bytes:
    return header_bytes + struct.pack(">QB", index, 1 if is_final else 0)


def read_header(src: BinaryIO) -> tuple[VaultHeader, bytes]:
    """Read and validate the vault preamble and raw header bytes."""
    magic = src.read(len(MAGIC))
    if magic != MAGIC:
        raise VaultFormatError("Not a valid S-Locker vault file")
    preamble = src.read(5)
    if len(preamble) != 5:
        raise VaultFormatError("Truncated vault header preamble")
    version, header_len = struct.unpack(">BI", preamble)
    if version != FORMAT_VERSION or header_len == 0 or header_len > 1024 * 1024:
        raise VaultFormatError("Unsupported or corrupt vault header length")
    header_bytes = src.read(header_len)
    if len(header_bytes) != header_len:
        raise VaultFormatError("Truncated vault header payload")
    return VaultHeader.from_json_bytes(header_bytes), header_bytes


def encrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    key: bytes | bytearray,
    header: VaultHeader,
) -> None:
    """Encrypt a plaintext stream into chunked AES-256-GCM frames."""
    header_bytes = header.to_json_bytes()
    dst.write(MAGIC)
    dst.write(struct.pack(">BI", FORMAT_VERSION, len(header_bytes)))
    dst.write(header_bytes)

    aesgcm = AESGCM(bytes(key))
    index = 0
    current = src.read(header.chunk_size)

    while True:
        nxt = src.read(header.chunk_size)
        is_final = len(nxt) == 0
        nonce = _chunk_nonce(header.nonce_prefix, index)
        aad = _chunk_aad(header_bytes, index, is_final)
        ciphertext = aesgcm.encrypt(nonce, current, aad)
        dst.write(struct.pack(">IB", len(ciphertext), 1 if is_final else 0))
        dst.write(ciphertext)
        if is_final:
            break
        current = nxt
        index += 1


def decrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    key: bytes | bytearray,
) -> VaultHeader:
    """Decrypt and authenticate all chunks of a vault file into dst."""
    header, header_bytes = read_header(src)
    aesgcm = AESGCM(bytes(key))
    index = 0

    while True:
        frame_meta = src.read(5)
        if len(frame_meta) != 5:
            raise VaultFormatError("Truncated chunk frame (vault incomplete)")
        ct_len, final_flag = struct.unpack(">IB", frame_meta)
        if ct_len < 16 or ct_len > header.chunk_size + 1024:
            raise VaultFormatError("Invalid encrypted chunk length")
        ciphertext = src.read(ct_len)
        if len(ciphertext) != ct_len:
            raise VaultFormatError("Truncated encrypted chunk payload")

        is_final = final_flag == 1
        nonce = _chunk_nonce(header.nonce_prefix, index)
        aad = _chunk_aad(header_bytes, index, is_final)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            if index == 0:
                raise InvalidPasswordError("Incorrect password or corrupted vault") from exc
            raise VaultFormatError(f"Vault integrity check failed at chunk {index}") from exc

        if plaintext:
            dst.write(plaintext)

        if is_final:
            if src.read(1):
                raise VaultFormatError("Unexpected trailing bytes after final chunk")
            break
        index += 1

    return header


def verify_key_on_vault(src: BinaryIO, key: bytes | bytearray) -> VaultHeader:
    """Authenticate chunk 0 of a vault without extracting the whole archive."""
    header, header_bytes = read_header(src)
    frame_meta = src.read(5)
    if len(frame_meta) != 5:
        raise VaultFormatError("Truncated chunk frame")
    ct_len, final_flag = struct.unpack(">IB", frame_meta)
    ciphertext = src.read(ct_len)
    if len(ciphertext) != ct_len:
        raise VaultFormatError("Truncated encrypted chunk payload")
    aesgcm = AESGCM(bytes(key))
    try:
        aesgcm.decrypt(
            _chunk_nonce(header.nonce_prefix, 0),
            ciphertext,
            _chunk_aad(header_bytes, 0, final_flag == 1),
        )
    except InvalidTag as exc:
        raise InvalidPasswordError("Incorrect password") from exc
    return header
