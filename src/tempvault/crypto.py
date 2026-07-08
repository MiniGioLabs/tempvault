"""TempVault encryption layer — Fernet symmetric encryption."""

import os
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

_KEY = None


def _get_key() -> bytes:
    global _KEY
    if _KEY is not None:
        return _KEY
    secret = os.environ.get("VAULT_SECRET", "tempvault-dev-key-change-in-production")
    salt = b"tempvault-salt-2024"
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480_000)
    _KEY = base64.urlsafe_b64encode(kdf.derive(secret.encode()))
    return _KEY


def encrypt(data: bytes) -> bytes:
    f = Fernet(_get_key())
    return f.encrypt(data)


def decrypt(data: bytes) -> bytes:
    f = Fernet(_get_key())
    return f.decrypt(data)
