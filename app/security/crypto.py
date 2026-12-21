"""Isolated cryptographic operations.

Only this module holds signing-key material. Callers receive a CryptoService
and may sign or verify; they never read the key back out.
"""

from __future__ import annotations

import hashlib
import hmac
import re


_HEX_KEY = re.compile(r"^[0-9a-fA-F]+$")
_MIN_KEY_BYTES = 32


def _decode_key_material(material: str) -> bytes:
    value = material.strip()
    if not value:
        raise ValueError("signing key material is empty")
    if len(value) >= 64 and len(value) % 2 == 0 and _HEX_KEY.fullmatch(value):
        key = bytes.fromhex(value)
    else:
        key = value.encode("utf-8")
    if len(key) < _MIN_KEY_BYTES:
        raise ValueError("signing key must be at least 32 bytes")
    return key


class CryptoService:
    """HMAC-SHA256 signer. The raw key is not part of the public interface."""

    def __init__(self, key: bytes) -> None:
        if len(key) < _MIN_KEY_BYTES:
            raise ValueError("signing key must be at least 32 bytes")
        self.__key = key
        self.__fingerprint = hashlib.sha256(b"ztas-key-id:" + key).hexdigest()[:16]

    @classmethod
    def from_secret_material(cls, material: str) -> CryptoService:
        return cls(_decode_key_material(material))

    def sign(self, message: bytes) -> str:
        return hmac.new(self.__key, message, hashlib.sha256).hexdigest()

    def verify(self, message: bytes, signature: str) -> bool:
        if not signature or not isinstance(signature, str):
            return False
        expected = self.sign(message)
        if len(expected) != len(signature):
            return False
        return hmac.compare_digest(expected, signature)

    def key_fingerprint(self) -> str:
        """Stable public identifier for the loaded key. Not the key itself."""
        return self.__fingerprint

    def __repr__(self) -> str:
        return f"CryptoService(fingerprint={self.__fingerprint})"
