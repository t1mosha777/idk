"""Authenticated encryption and keyed indexes for personal data."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import config


FIELDS = {
    "users": ("email", "username", "name"),
    "registrations": ("visitor_name", "email", "phone", "comment", "admin_note"),
    "sessions": ("ip", "user_agent"),
    "security_events": ("ip", "path", "user_agent", "details"),
    "bans": ("ip", "reason"),
    "login_attempts": ("ip", "email", "reason"),
    "audit_log": ("actor_email", "target", "details"),
}
PERSONAL_COLUMNS = frozenset(column for columns in FIELDS.values() for column in columns)


@lru_cache(maxsize=4)
def _key(value: str, directory: Path, remote: bool) -> bytes:
    if not value:
        if remote:
            raise RuntimeError("Для PostgreSQL требуется постоянный DATA_ENCRYPTION_KEY.")
        file = directory / "personal-data.key"
        try:
            fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            value = file.read_text(encoding="ascii").strip()
        else:
            value = secrets.token_hex(32)
            with os.fdopen(fd, "w", encoding="ascii") as output:
                output.write(value)
    if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
        raise RuntimeError("DATA_ENCRYPTION_KEY должен содержать 64 шестнадцатеричных символа.")
    return bytes.fromhex(value)


@lru_cache(maxsize=4)
def _ciphers(key: bytes):
    material = HKDF(
        algorithm=hashes.SHA256(), length=128, salt=None,
        info=b"vector-personal-data-v1",
    ).derive(key)
    return AESGCM(material[:32]), AESSIV(material[32:96]), material[96:]


def _crypto():
    return _ciphers(_key(config.DATA_ENCRYPTION_KEY, config.DATA_DIR, bool(config.DATABASE_URL)))


def lookup(field: str, value: str | None) -> str | None:
    if value is None:
        return None
    _, _, key = _crypto()
    if field == "email":
        value = value.lower()
    return hmac.new(key, f"{field}:{value}".encode("utf-8"), hashlib.sha256).hexdigest()


def encrypt(value: str | None) -> str | None:
    if not value:
        return value
    cipher, _, _ = _crypto()
    nonce = secrets.token_bytes(12)
    sealed = cipher.encrypt(nonce, value.encode("utf-8"), b"vector-personal-data-v1")
    return "enc:v1:" + base64.urlsafe_b64encode(nonce + sealed).decode("ascii")


def encrypt_ip(value: str) -> str:
    if not value:
        return value
    _, cipher, _ = _crypto()
    sealed = cipher.encrypt(value.encode("utf-8"), [b"vector-ip-v1"])
    return "ip:v1:" + base64.urlsafe_b64encode(sealed).decode("ascii")


def decrypt(value: str | None) -> str | None:
    if not value:
        return value
    cipher, ip_cipher, _ = _crypto()
    if value.startswith("enc:v1:"):
        raw = base64.urlsafe_b64decode(value[7:])
        return cipher.decrypt(raw[:12], raw[12:], b"vector-personal-data-v1").decode("utf-8")
    if value.startswith("ip:v1:"):
        return ip_cipher.decrypt(
            base64.urlsafe_b64decode(value[6:]), [b"vector-ip-v1"]
        ).decode("utf-8")
    raise RuntimeError("Незашифрованное значение в защищённом поле базы.")


def read_row(row):
    if row is None:
        return None
    result = dict(row)
    for column in PERSONAL_COLUMNS.intersection(result):
        result[column] = decrypt(result[column])
    return result
