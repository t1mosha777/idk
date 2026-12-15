"""Отдельная SQLite-очередь, содержащая только данные для доставки писем."""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path


MAX_ATTEMPTS = 4


def connect() -> sqlite3.Connection:
    directory = Path(os.environ.get("MAIL_QUEUE_DIR") or Path(os.environ.get("DATA_DIR", "data")) / "mail")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    connection = sqlite3.connect(directory / "outbox.db", timeout=3, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("""
        CREATE TABLE IF NOT EXISTS outbox (
            id TEXT PRIMARY KEY, recipient TEXT NOT NULL, code TEXT NOT NULL,
            expires_at INTEGER NOT NULL, next_attempt INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0
        )
    """)
    connection.execute("CREATE INDEX IF NOT EXISTS idx_outbox_next ON outbox(next_attempt)")
    return connection


def enqueue(connection, job_id: str, recipient: str, code: str, now: int, expires_at: int) -> None:
    cursor = connection.execute(
        "INSERT INTO outbox (id, recipient, code, expires_at, next_attempt) "
        "SELECT ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM outbox WHERE expires_at > ?) < 1000",
        (job_id, recipient, code, expires_at, now, now),
    )
    if cursor.rowcount != 1:
        raise sqlite3.OperationalError("Mail queue is full")


def claim(connection, now: int):
    connection.execute(
        "DELETE FROM outbox WHERE expires_at <= ? OR (attempts >= ? AND next_attempt <= ?)",
        (now, MAX_ATTEMPTS, now),
    )
    return connection.execute(
        """UPDATE outbox SET attempts = attempts + 1, next_attempt = ?
           WHERE id = (SELECT id FROM outbox WHERE next_attempt <= ? AND expires_at > ?
                       AND attempts < ? ORDER BY next_attempt, rowid LIMIT 1)
           RETURNING id, recipient, code, expires_at, attempts""",
        (now + 120, now, now, MAX_ATTEMPTS),
    ).fetchall()


if __name__ == "__main__":
    now = int(time.time())
    with closing(connect()) as connection:
        waiting = connection.execute(
            "SELECT 1 FROM outbox WHERE expires_at > ? AND expires_at <= ? LIMIT 1",
            (now, now + 600),
        ).fetchone()
    if waiting:
        raise SystemExit("Verification email has been waiting for more than five minutes.")
