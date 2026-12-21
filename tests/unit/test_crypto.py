"""Cryptographic isolation boundary tests."""

from __future__ import annotations

import inspect

import pytest

from app.security import audit, auth, sanitization
from app.security.crypto import CryptoService


def test_sign_and_verify_round_trip(signing_key: str) -> None:
    crypto = CryptoService.from_secret_material(signing_key)
    signature = crypto.sign(b"audit-event")
    assert crypto.verify(b"audit-event", signature) is True
    assert crypto.verify(b"tampered", signature) is False


def test_short_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        CryptoService.from_secret_material("too-short")


def test_crypto_service_does_not_expose_key(signing_key: str) -> None:
    crypto = CryptoService.from_secret_material(signing_key)
    public = {name for name in dir(crypto) if not name.startswith("_")}
    assert "key" not in public
    assert "secret" not in public
    rendered = repr(crypto)
    assert signing_key not in rendered
    assert crypto.key_fingerprint()
    assert signing_key not in crypto.key_fingerprint()


def test_other_security_modules_do_not_import_hmac_or_read_signing_key() -> None:
    for module in (auth, audit, sanitization):
        source = inspect.getsource(module)
        assert "hmac" not in source
        assert "SERVICE_SIGNING_KEY" not in source
        assert "from_secret_material" not in source


def test_signatures_from_different_keys_do_not_verify(signing_key: str) -> None:
    first = CryptoService.from_secret_material(signing_key)
    second = CryptoService.from_secret_material("22" * 32)
    signature = first.sign(b"payload")
    assert second.verify(b"payload", signature) is False
