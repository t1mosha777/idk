"""Подключение и общая схема SQLite и PostgreSQL."""
from __future__ import annotations

import sqlite3
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, Iterable, Sequence

from flask import g
import psycopg
from psycopg.rows import dict_row
from cryptography.exceptions import InvalidTag

import config
import privacy


MAX_ID = 2**63 - 1
ERRORS = (sqlite3.Error, psycopg.Error)
INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg.IntegrityError)


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name            TEXT NOT NULL,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    is_active       INTEGER NOT NULL DEFAULT 1,
    failed_logins   INTEGER NOT NULL DEFAULT 0,
    locked_until    INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash      TEXT PRIMARY KEY,
    user_id         INTEGER REFERENCES users(id) ON DELETE CASCADE,
    csrf_token      TEXT NOT NULL,
    ip              TEXT NOT NULL DEFAULT '',
    user_agent      TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    last_seen       INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS admin_passkeys (
    user_id         INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    credential_id   TEXT NOT NULL UNIQUE,
    public_key      TEXT NOT NULL,
    sign_count      INTEGER NOT NULL,
    rp_id           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_passkey_challenges (
    token_hash      TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    purpose         TEXT NOT NULL CHECK (purpose IN ('setup', 'login')),
    challenge       TEXT NOT NULL,
    expires_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_passkey_sessions (
    token_hash      TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    credential_id   TEXT NOT NULL REFERENCES admin_passkeys(credential_id) ON DELETE CASCADE,
    expires_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    slug            TEXT NOT NULL UNIQUE,
    title           TEXT NOT NULL,
    category        TEXT NOT NULL,
    summary         TEXT NOT NULL,
    description     TEXT NOT NULL,
    starts_at       INTEGER NOT NULL,
    venue           TEXT NOT NULL,
    address         TEXT NOT NULL DEFAULT '',
    price           INTEGER NOT NULL DEFAULT 0,
    capacity        INTEGER NOT NULL DEFAULT 50,
    poster          TEXT NOT NULL DEFAULT 'aurora',
    is_published    INTEGER NOT NULL DEFAULT 1,
    created_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_starts ON events(starts_at);

CREATE TABLE IF NOT EXISTS registrations (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    user_id         INTEGER REFERENCES users(id) ON DELETE SET NULL,
    visitor_name    TEXT NOT NULL,
    email           TEXT NOT NULL,
    phone           TEXT NOT NULL DEFAULT '',
    seats           INTEGER NOT NULL DEFAULT 1,
    comment         TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'new'
                    CHECK (status IN ('new', 'confirmed', 'rejected', 'attended', 'cancelled')),
    admin_note      TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reg_event ON registrations(event_id);
CREATE INDEX IF NOT EXISTS idx_reg_user ON registrations(user_id);
CREATE INDEX IF NOT EXISTS idx_reg_status ON registrations(status);
CREATE INDEX IF NOT EXISTS idx_reg_pending ON registrations(updated_at) WHERE status = 'new';

CREATE VIEW IF NOT EXISTS event_inventory AS
SELECT e.*,
       COALESCE((
           SELECT SUM(r.seats) FROM registrations r
            WHERE r.event_id = e.id AND r.status IN ('new', 'confirmed')
       ), 0) AS taken
  FROM events e;

CREATE TABLE IF NOT EXISTS security_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              INTEGER NOT NULL,
    ip              TEXT NOT NULL,
    kind            TEXT NOT NULL,
    severity        TEXT NOT NULL DEFAULT 'info',
    path            TEXT NOT NULL DEFAULT '',
    method          TEXT NOT NULL DEFAULT '',
    user_agent      TEXT NOT NULL DEFAULT '',
    details         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sec_ts ON security_events(ts);
CREATE INDEX IF NOT EXISTS idx_sec_ip ON security_events(ip);
CREATE INDEX IF NOT EXISTS idx_sec_kind ON security_events(kind);
CREATE INDEX IF NOT EXISTS idx_sec_signal ON security_events(ip, kind, ts);

CREATE TABLE IF NOT EXISTS bans (
    ip              TEXT PRIMARY KEY,
    score           INTEGER NOT NULL DEFAULT 0,
    reason          TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    banned_until    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              INTEGER NOT NULL,
    ip              TEXT NOT NULL,
    email           TEXT NOT NULL,
    success         INTEGER NOT NULL,
    reason          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_login_ts ON login_attempts(ts);

CREATE TABLE IF NOT EXISTS pow_used (
    id              TEXT PRIMARY KEY,
    used_at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pow_used ON pow_used(used_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              INTEGER NOT NULL,
    actor_id        INTEGER,
    actor_email     TEXT NOT NULL DEFAULT '',
    action          TEXT NOT NULL,
    target          TEXT NOT NULL DEFAULT '',
    details         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
"""


def connect(path: str | None = None):
    if path is None and config.DATABASE_URL:
        return psycopg.connect(
            config.DATABASE_URL, autocommit=True, connect_timeout=10,
            cursor_factory=psycopg.ClientCursor, row_factory=dict_row,
        )
    connection = sqlite3.connect(
        path or config.DATABASE_PATH,
        timeout=15,
        isolation_level=None,
        check_same_thread=False,
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    return connection


def get_db():
    connection = g.get("db")
    if connection is None:
        connection = connect()
        g.db = connection
    return connection


def close_db(_exc: BaseException | None = None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def _execute(connection, sql: str, params: Sequence[Any] = ()):
    if isinstance(connection, sqlite3.Connection):
        return connection.execute(sql, params)
    return connection.execute(sql.replace("?", "%s"), params or None)


def _backup_before_encryption(connection) -> None:
    source_path = Path(connection.execute("PRAGMA database_list").fetchone()["file"])
    directory = source_path.parent / "backups"
    directory.mkdir(mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        prefix=f"{source_path.stem}-before-encryption-", suffix=".db",
        dir=directory, delete=False,
    ) as file:
        target = Path(file.name)
    try:
        with closing(sqlite3.connect(source_path)) as source, closing(sqlite3.connect(target)) as backup:
            source.backup(backup)
            if backup.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise RuntimeError("Резервная копия перед шифрованием не прошла проверку.")
    except Exception:
        target.unlink()
        raise


def _migrate_privacy(connection) -> bool:
    sqlite = isinstance(connection, sqlite3.Connection)
    def run(sql, params=()):
        return _execute(connection, sql, params)

    run("CREATE TABLE IF NOT EXISTS privacy_metadata (id INTEGER PRIMARY KEY, key_check TEXT NOT NULL, scrubbed INTEGER NOT NULL)")
    marker = run("SELECT key_check, scrubbed FROM privacy_metadata WHERE id = 1").fetchone()
    if marker:
        try:
            valid = privacy.decrypt(marker["key_check"]) == "vector-personal-data"
        except (InvalidTag, ValueError):
            valid = False
        if not valid:
            raise RuntimeError("Неверный ключ шифрования персональных данных.")
        return not marker["scrubbed"]

    check = privacy.encrypt("vector-personal-data")
    if sqlite:
        columns = {row["name"] for row in run("PRAGMA table_info(users)")}
        if "email_lookup" not in columns:
            run("ALTER TABLE users ADD COLUMN email_lookup TEXT")
        if "username_lookup" not in columns:
            run("ALTER TABLE users ADD COLUMN username_lookup TEXT")
    else:
        run("ALTER TABLE users ADD COLUMN IF NOT EXISTS email_lookup TEXT")
        run("ALTER TABLE users ADD COLUMN IF NOT EXISTS username_lookup TEXT")

    existing = any(run(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in privacy.FIELDS)
    if sqlite and existing:
        _backup_before_encryption(connection)

    for table, fields in privacy.FIELDS.items():
        identifier = {"sessions": "token_hash", "bans": "ip"}.get(table, "id")
        rows = run(f"SELECT {identifier}, {', '.join(c for c in fields if c != identifier)} FROM {table}").fetchall()
        for row in rows:
            values = [
                privacy.encrypt_ip(row[field]) if field == "ip" and table in {"security_events", "bans"}
                else privacy.encrypt(row[field]) for field in fields
            ]
            columns = list(fields)
            if table == "users":
                columns += ["email_lookup", "username_lookup"]
                values += [privacy.lookup("email", row["email"]), privacy.lookup("username", row["username"])]
            assignments = ", ".join(f"{column} = ?" for column in columns)
            run(f"UPDATE {table} SET {assignments} WHERE {identifier} = ?", (*values, row[identifier]))

    run("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lookup ON users(email_lookup)")
    run("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lookup ON users(username_lookup)")
    scrub_pending = sqlite and existing
    run("INSERT INTO privacy_metadata (id, key_check, scrubbed) VALUES (1, ?, ?)",
        (check, int(not scrub_pending)))
    return scrub_pending


def init_db(path: str | None = None) -> None:
    connection = connect(path)
    try:
        if isinstance(connection, sqlite3.Connection):
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA secure_delete = ON")
            connection.executescript(SCHEMA)
            connection.execute("BEGIN IMMEDIATE")
            columns = connection.execute("PRAGMA table_info(users)")
            if not any(row["name"] == "username" for row in columns):
                connection.execute("ALTER TABLE users ADD COLUMN username TEXT")
            connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)")
            scrub_pending = _migrate_privacy(connection)
            connection.commit()
            if scrub_pending:
                connection.execute("VACUUM")
                if connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                    raise RuntimeError("Не удалось очистить старый журнал SQLite; повторите запуск.")
                connection.execute("UPDATE privacy_metadata SET scrubbed = 1 WHERE id = 1")
        else:
            postgres_schema = (
                SCHEMA.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY")
                .replace("INTEGER", "BIGINT")
                .replace("TEXT NOT NULL UNIQUE COLLATE NOCASE", "CITEXT NOT NULL UNIQUE")
                .replace("CREATE VIEW IF NOT EXISTS", "CREATE OR REPLACE VIEW")
            )
            with connection.transaction():
                connection.execute("SELECT pg_advisory_xact_lock(529482317)")
                connection.execute("CREATE EXTENSION IF NOT EXISTS citext")
                connection.execute(postgres_schema)
                connection.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS username TEXT")
                connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)")
                _migrate_privacy(connection)
    finally:
        connection.close()


def query(sql: str, params: Sequence[Any] = ()):
    return [privacy.read_row(row) for row in execute(sql, params).fetchall()]


def query_one(sql: str, params: Sequence[Any] = ()):
    return privacy.read_row(execute(sql, params).fetchone())


def execute(sql: str, params: Sequence[Any] = ()):
    return _execute(get_db(), sql, params)


def create_user(email: str, name: str, password_hash: str, created_at: int, *,
                username: str | None = None, role: str = "user"):
    return query_one(
        """
        INSERT INTO users (email, username, name, email_lookup, username_lookup,
                           password_hash, role, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(username_lookup) DO NOTHING RETURNING id
        """,
        (privacy.encrypt(email), privacy.encrypt(username), privacy.encrypt(name),
         privacy.lookup("email", email), privacy.lookup("username", username),
         password_hash, role, created_at),
    )


def executemany(sql: str, rows: Iterable[Sequence[Any]]) -> None:
    with transaction() as connection:
        if isinstance(connection, sqlite3.Connection):
            connection.executemany(sql, rows)
        else:
            with connection.cursor() as cursor:
                cursor.executemany(sql.replace("?", "%s"), rows)


@contextmanager
def transaction():
    connection = get_db()
    if not isinstance(connection, sqlite3.Connection):
        with connection.transaction():
            # Сериализуем составные операции так же, как BEGIN IMMEDIATE в SQLite.
            connection.execute("SELECT pg_advisory_xact_lock(529482317)")
            yield connection
        return
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def as_dict(row: sqlite3.Row | dict | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def prune_sessions() -> None:
    now = int(time.time())
    execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
    execute("DELETE FROM pow_used WHERE used_at < ?", (now - 86400,))
