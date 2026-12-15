"""Подтверждение владения адресом до создания аккаунта."""
from __future__ import annotations

import re
import hmac
import secrets
import sqlite3
import time

from flask import g

import config
import db
import mail_outbox
import security
from contextlib import closing


def begin(email: str, name: str, password: str) -> bool:
    if email in config.DEMO_EMAILS or not security.rate_limit(f"email-verify:{email}", 3, 3600):
        return True
    password_hash = security.hash_password(password)
    now = int(time.time())
    session_hash = g.session["token_hash"]
    code = f"{secrets.randbelow(100_000_000):08d}"
    try:
        with db.transaction(), closing(mail_outbox.connect()) as outbox:
            db.execute("DELETE FROM email_verifications WHERE expires_at <= ?", (now,))
            db.execute(
                """INSERT OR REPLACE INTO email_verifications
                   (session_hash, email, name, password_hash, code, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (session_hash, email, name, password_hash, code_digest(session_hash, code), now + 900),
            )
            mail_outbox.enqueue(outbox, secrets.token_hex(16), email, code, now, now + 900)
    except (OSError, sqlite3.Error):
        return False
    return True


def code_digest(session_hash: str, code: str) -> str:
    return hmac.digest(config.SECRET_KEY.encode(), f"email:{session_hash}:{code}".encode(), "sha256").hex()


def confirm(code: str) -> bool:
    if not re.fullmatch(r"[0-9]{8}", code):
        return False
    session_hash = g.session["token_hash"]
    now = int(time.time())
    with db.transaction():
        pending = db.query_one(
            "SELECT * FROM email_verifications WHERE session_hash = ? AND expires_at > ? AND attempts < 5",
            (session_hash, now),
        )
        if pending is None:
            return False
        if not secrets.compare_digest(pending["code"], code_digest(session_hash, code)):
            db.execute("UPDATE email_verifications SET attempts = attempts + 1 WHERE session_hash = ?", (session_hash,))
            return False
        db.execute("DELETE FROM email_verifications WHERE session_hash = ?", (session_hash,))
        try:
            user = db.execute(
                "INSERT INTO users (email, name, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (pending["email"], pending["name"], pending["password_hash"], now),
            )
        except sqlite3.IntegrityError:
            return False
        security.rotate_session(user.lastrowid)
        security.audit(g.user, "register", "email_verified")
        return True
