"""AES-256-GCM encryption vault and sensitive log redaction utilities."""

from __future__ import annotations

import logging
import os
import re
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class AesGcmVault:
    """Authenticated encryption vault binding ciphertexts to each Telegram tenant."""

    NONCE_LENGTH = 12
    BACKUP_MAGIC = b"TELEOCI_ENC_V1\x00"

    def __init__(self, master_key: bytes) -> None:
        if len(master_key) != 32:
            raise ValueError("Master key must be exactly 32 bytes (256 bits).")
        self._aesgcm = AESGCM(master_key)

    @staticmethod
    def _build_aad(telegram_user_id: int) -> bytes:
        """Bind ciphertext authenticity to the owning Telegram user ID."""
        return f"tenant:{telegram_user_id}".encode("utf-8")

    def encrypt(self, plaintext: str, telegram_user_id: int) -> Tuple[bytes, bytes]:
        """Encrypt a secret string and return (ciphertext, nonce)."""
        if not plaintext:
            raise ValueError("Plaintext secret cannot be empty.")
        nonce = os.urandom(self.NONCE_LENGTH)
        aad = self._build_aad(telegram_user_id)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)
        return ciphertext, nonce

    def decrypt(self, ciphertext: bytes, nonce: bytes, telegram_user_id: int) -> str:
        """Decrypt a secret string; raises InvalidTag if tampered or wrong tenant."""
        if len(nonce) != self.NONCE_LENGTH:
            raise ValueError("Invalid nonce length.")
        aad = self._build_aad(telegram_user_id)
        plaintext_bytes = self._aesgcm.decrypt(nonce, ciphertext, aad)
        return plaintext_bytes.decode("utf-8")


    @staticmethod
    def derive_key_from_passphrase(passphrase: str, salt: bytes) -> bytes:
        """Derive a 256-bit AES key from a user passphrase using PBKDF2-HMAC-SHA256."""
        if not passphrase:
            raise ValueError("Passphrase cannot be empty.")
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=480_000,
        )
        return kdf.derive(passphrase.encode("utf-8"))

    def encrypt_with_key(
        self, key: bytes, plaintext: str, telegram_user_id: int
    ) -> Tuple[bytes, bytes]:
        """Encrypt a secret using an explicit 32-byte key (e.g. passphrase-derived)."""
        if not plaintext:
            raise ValueError("Plaintext secret cannot be empty.")
        nonce = os.urandom(self.NONCE_LENGTH)
        aad = self._build_aad(telegram_user_id)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        return ciphertext, nonce

    def decrypt_with_key(
        self, key: bytes, ciphertext: bytes, nonce: bytes, telegram_user_id: int
    ) -> str:
        """Decrypt a secret using an explicit 32-byte key."""
        if len(nonce) != self.NONCE_LENGTH:
            raise ValueError("Invalid nonce length.")
        aad = self._build_aad(telegram_user_id)
        return AESGCM(key).decrypt(nonce, ciphertext, aad).decode("utf-8")

    def encrypt_bytes(self, raw: bytes, context_id: int = 0) -> bytes:
        """Encrypt arbitrary binary payload with magic header and AES-256-GCM."""
        nonce = os.urandom(self.NONCE_LENGTH)
        aad = self._build_aad(context_id)
        ct = self._aesgcm.encrypt(nonce, raw, aad)
        return self.BACKUP_MAGIC + nonce + ct

    def decrypt_bytes(self, blob: bytes, context_id: int = 0) -> bytes:
        """Decrypt a binary payload produced by encrypt_bytes."""
        prefix_len = len(self.BACKUP_MAGIC)
        if not blob.startswith(self.BACKUP_MAGIC) or len(blob) <= prefix_len + self.NONCE_LENGTH:
            raise ValueError("Invalid encrypted backup payload.")
        nonce = blob[prefix_len : prefix_len + self.NONCE_LENGTH]
        ct = blob[prefix_len + self.NONCE_LENGTH :]
        return self._aesgcm.decrypt(nonce, ct, self._build_aad(context_id))


class RedactingLogFilter(logging.Filter):
    """Logging filter that masks PEM private keys, OCIDs, and Telegram tokens."""

    _PEM_PATTERN = re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    )
    _OCID_PATTERN = re.compile(r"(ocid1\.[a-z0-9_]+\.[a-z0-9]+\.[a-z0-9-]*\.)([a-z0-9]{3,})")
    _TOKEN_PATTERN = re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b")

    def filter(self, record: logging.LogRecord) -> bool:
        """Redact sensitive patterns in log messages before emission."""
        message = record.getMessage()
        sanitized = self._PEM_PATTERN.sub("[REDACTED_PRIVATE_KEY]", message)
        sanitized = self._OCID_PATTERN.sub(r"\1[REDACTED]", sanitized)
        sanitized = self._TOKEN_PATTERN.sub("[REDACTED_BOT_TOKEN]", sanitized)
        record.msg = sanitized
        record.args = ()
        return True
