"""Безопасность: сессии, CSRF, пароли, баны, капча, ловушки для ботов.

Модуль намеренно не полагается на сторонние сервисы: всё работает локально.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
import unicodedata
from collections import deque
from functools import wraps
from urllib.parse import unquote, unquote_plus

from flask import abort, g, jsonify, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import config
import db
import privacy


logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------
# Утилиты
# --------------------------------------------------------------------------

def now_ts() -> int:
    return int(time.time())


def client_ip() -> str:
    try:
        address = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return "unknown"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def is_loopback(ip: str) -> bool:
    return ip in {"::1", "localhost"} or ip.startswith("127.")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def clean_text(value: str | None, *, limit: int = 500) -> str:
    if not value:
        return ""
    # Убираем управляющие символы, оставляем переводы строк и табы.
    value = "".join(ch for ch in value if ch >= " " or ch in "\n\t")
    return value.strip()[:limit]


def unusual_text(value: str | None) -> bool:
    return any(unicodedata.category(char) == "Cf" for char in (value or ""))


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


# --------------------------------------------------------------------------
# Пароли
# --------------------------------------------------------------------------

SCRYPT_METHOD = "scrypt:32768:8:1"
_DUMMY_HASH = generate_password_hash(
    "timing-equalizer-not-a-real-password", method=SCRYPT_METHOD
)
COMMON_PASSWORDS = {
    "password", "password1", "qwerty123", "1234567890", "12345678",
    "qwertyuiop", "admin12345", "letmein123", "welcome123", "passw0rd",
    "пароль123", "йцукен123",
}


def hash_password(password: str) -> str:
    return generate_password_hash(password, method=SCRYPT_METHOD)


def verify_password(password: str, password_hash: str | None) -> bool:
    # Даже для несуществующего пользователя выполняем дорогую операцию,
    # чтобы не давать возможности измерять время ответа.
    target = password_hash or _DUMMY_HASH
    try:
        result = check_password_hash(target, password)
    except ValueError:
        result = False
    return bool(password_hash) and result


def validate_password(password: str) -> str | None:
    if len(password) < 10:
        return "Пароль должен быть не короче 10 символов."
    if len(password) > 128:
        return "Пароль слишком длинный (максимум 128 символов)."
    if password.lower() in COMMON_PASSWORDS:
        return "Этот пароль слишком распространён. Выберите другой."
    if not re.search(r"[A-Za-zА-Яа-яЁё]", password):
        return "Пароль должен содержать хотя бы одну букву."
    if not re.search(r"\d", password):
        return "Пароль должен содержать хотя бы одну цифру."
    return None


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}$")


def validate_email(email: str) -> bool:
    return 3 <= len(email) <= 254 and bool(EMAIL_RE.fullmatch(email))


def normalize_email(value: str | None) -> str:
    email = (value or "").strip(" ")
    return email.lower() if validate_email(email) else ""


def normalize_username(value: str | None) -> str:
    username = (value or "").strip(" ")
    return username.lower() if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{2,31}", username) else ""


def normalize_login(value: str | None) -> str:
    return normalize_email(value) or normalize_username(value)


def register_visitor(username: str, name: str, password: str) -> bool:
    password_hash = hash_password(password)
    with db.transaction():
        # Служебное значение для старой схемы, где users.email обязателен.
        user = db.create_user(f"username:{username}", name, password_hash, now_ts(), username=username)
        if user is None:
            return False
        rotate_session(user["id"])
        audit(g.user, "register", f"user={user['id']}")
        return True

def _login_scope() -> str:
    return "admin" if config.PUBLIC_DEPLOYMENT and admin_channel() else "login"


def _login_failure_key(ip: str, login: str) -> str:
    return f"{_login_scope()}:failure:{ip}:{login}"


def login_ip_limited(ip: str) -> bool:
    return rate_limit_exceeded(f"{_login_scope()}:ip:{ip}", 15, 60)


def login_failures_limited(ip: str, login: str) -> bool:
    return rate_limit_exceeded(_login_failure_key(ip, login), 8, 300, consume=False)


def admin_channel() -> bool:
    if config.ADMIN_PASSKEY_ORIGIN:
        return request.host_url.rstrip("/") == config.ADMIN_PASSKEY_ORIGIN
    return not config.PUBLIC_DEPLOYMENT or (
        bool(config.ADMIN_PROXY_TOKEN) and request.is_secure and request.host == "localhost:8443"
        and hmac.compare_digest(
            request.headers.get("X-Vector-Admin-Verified", "").encode("utf-8"),
            config.ADMIN_PROXY_TOKEN.encode("ascii"),
        )
    )


def account_available(row, *, passkey_verified: bool = False) -> bool:
    if not row or not row["is_active"]:
        return False
    if row["role"] == "admin" and config.ADMIN_PASSKEY_ORIGIN:
        return passkey_verified and admin_channel()
    return not config.PUBLIC_DEPLOYMENT or (
        row["email"].lower() not in config.DEMO_EMAILS
        and (row["role"] != "admin" or admin_channel())
    )


def authenticate(login: str, password: str, channel: str) -> bool:
    ip = client_ip()
    if "@" in login:
        user = db.query_one("SELECT id, password_hash FROM users WHERE email_lookup = ? AND username IS NULL",
                            (privacy.lookup("email", login),))
    else:
        user = db.query_one("SELECT id, password_hash FROM users WHERE username_lookup = ?",
                            (privacy.lookup("username", login),))
    password_hash = user["password_hash"] if user else None
    password_ok = len(password) <= 128 and verify_password(password, password_hash)
    now = now_ts()
    with db.transaction():
        current = db.query_one("SELECT * FROM users WHERE id = ?", (user["id"],)) if user else None
        success = False
        reason = "bad_credentials"
        if current is not None and current["locked_until"] > now:
            reason = "locked"
        elif account_available(current) and current["password_hash"] == password_hash:
            if password_ok and login:
                db.execute(
                    "UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?",
                    (current["id"],),
                )
                rotate_session(current["id"])
                success, reason = True, "ok"
        db.execute(
            "INSERT INTO login_attempts (ts, ip, email, success, reason) VALUES (?, ?, ?, ?, ?)",
            (now, privacy.encrypt(ip), privacy.encrypt(login or "-"), int(success), privacy.encrypt(reason)),
        )
    if success:
        with _rate_lock:
            _rate_hits.pop(_login_failure_key(ip, login), None)
        audit(g.user, "login", channel)
    else:
        if not password_ok:
            rate_limit(_login_failure_key(ip, login), 8, 300)
        add_score(ip, 4, "failed_login")
    return success


# --------------------------------------------------------------------------
# Сессии
# --------------------------------------------------------------------------

_SESSION_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")

def _session_payload(row) -> tuple[dict | None, dict | None]:
    session_data = {
        "token_hash": row["token_hash"],
        "csrf_token": row["csrf_token"],
        "user_id": row["user_id"],
        "created_at": row["created_at"],
    }
    user_data = None
    if (
        row["user_id"] and row["uid"] is not None
        and account_available(row, passkey_verified=bool(row["passkey_verified"]))
    ):
        user_data = {
            "id": row["uid"],
            "email": row["email"] if row["username"] is None else None,
            "username": row["username"],
            "name": row["name"],
            "role": row["role"],
        }
    return session_data, user_data


def ensure_session() -> None:
    """Загружает сессию из cookie или создаёт анонимную."""
    token = request.cookies.get(config.SESSION_COOKIE, "")
    now = now_ts()
    if _SESSION_TOKEN.fullmatch(token):
        row = db.query_one(
            """
            SELECT s.token_hash, s.csrf_token, s.user_id, s.created_at,
                   s.last_seen, s.expires_at,
                   u.id AS uid, u.email, u.username, u.name, u.role, u.is_active,
                   CASE WHEN p.token_hash IS NOT NULL AND k.user_id = u.id THEN 1 ELSE 0 END AS passkey_verified
              FROM sessions s
              LEFT JOIN users u ON u.id = s.user_id
              LEFT JOIN admin_passkey_sessions p ON p.token_hash = s.token_hash AND p.expires_at > ?
              LEFT JOIN admin_passkeys k ON k.credential_id = p.credential_id
             WHERE s.token_hash = ? AND s.expires_at > ?
            """,
            (now, sha256_hex(token), now),
        )
        if row is not None:
            created = row["created_at"]
            if now - created > config.SESSION_ABSOLUTE_TTL:
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (row["token_hash"],))
            else:
                g.session, g.user = _session_payload(row)
                if now - row["last_seen"] > 60:
                    new_expiry = min(
                        now + config.SESSION_IDLE_TTL,
                        created + config.SESSION_ABSOLUTE_TTL,
                    )
                    db.execute(
                        "UPDATE sessions SET last_seen = ?, expires_at = ? WHERE token_hash = ?",
                        (now, new_expiry, row["token_hash"]),
                    )
                return

    if not rate_limit(f"sessions:ip:{client_ip()}", 60, 60):
        abort(429)
    with db.transaction():
        create_session(None)


def create_session(user_id: int | None) -> tuple[str, dict]:
    token = secrets.token_urlsafe(32)
    csrf = new_csrf_token()
    now = now_ts()

    if user_id is None:
        # Анонимные сессии создаются на первый запрос каждого клиента.
        # Не даём ботам бесконечно раздувать таблицу.
        db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        anon_count = db.query_one(
            "SELECT COUNT(*) AS count FROM sessions WHERE user_id IS NULL"
        )["count"]
        if anon_count >= 5000:
            db.execute(
                "DELETE FROM sessions WHERE token_hash IN ("
                "SELECT token_hash FROM sessions WHERE user_id IS NULL "
                "ORDER BY created_at ASC LIMIT 500)"
            )

    db.execute(
        """
        INSERT INTO sessions (token_hash, user_id, csrf_token, ip, user_agent,
                              created_at, last_seen, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            sha256_hex(token),
            user_id,
            csrf,
            privacy.encrypt(client_ip()),
            privacy.encrypt(request.headers.get("User-Agent", "")[:300]),
            now,
            now,
            now + config.SESSION_IDLE_TTL,
        ),
    )
    g.session = {
        "token_hash": sha256_hex(token),
        "csrf_token": csrf,
        "user_id": user_id,
        "created_at": now,
    }
    g.user = None
    if user_id:
        row = db.query_one(
            """SELECT id, CASE WHEN username IS NULL THEN email END AS email, username, name, role
               FROM users WHERE id = ?""", (user_id,)
        )
        if row is not None:
            g.user = dict(row)
    g.pending_session = token
    return token, g.session


def rotate_session(user_id: int) -> None:
    """Уничтожает текущую сессию и выдаёт новую (защита от фиксации)."""
    old = g.get("session")
    if old:
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (old["token_hash"],))
    create_session(user_id)


def destroy_session() -> None:
    old = g.get("session")
    if old:
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (old["token_hash"],))
    g.session = None
    g.user = None
    g.pop("pending_session", None)
    g.clear_session = True


def attach_session_cookie(response):
    token = g.get("pending_session")
    if token:
        response.set_cookie(
            config.SESSION_COOKIE,
            token,
            max_age=config.SESSION_ABSOLUTE_TTL,
            httponly=True,
            samesite="Lax",
            secure=config.SECURE_COOKIES,
            path="/",
        )
    elif g.get("clear_session"):
        response.delete_cookie(
            config.SESSION_COOKIE, path="/", httponly=True, samesite="Lax",
            secure=config.SECURE_COOKIES,
        )
    return response


def current_csrf() -> str:
    session_data = g.get("session")
    return session_data["csrf_token"] if session_data else ""


def csrf_valid() -> bool:
    expected = current_csrf()
    submitted = request.headers.get("X-CSRF-Token", "")
    if not request.path.startswith("/api/"):
        submitted = request.form.get("csrf_token") or submitted
    if not expected or not _SESSION_TOKEN.fullmatch(submitted):
        return False
    return secrets.compare_digest(submitted, expected)


def origin_valid() -> bool:
    origin = request.headers.get("Origin")
    return origin is None or origin == request.host_url.rstrip("/")


# --------------------------------------------------------------------------
# Журналирование и баны
# --------------------------------------------------------------------------

def record_event(
    kind: str,
    severity: str = "info",
    details: str = "",
    *,
    ip: str | None = None,
    path: str | None = None,
    method: str | None = None,
    throttle: bool = False,
) -> None:
    ip = ip or client_ip()
    try:
        if throttle:
            recent = db.query_one(
                "SELECT id FROM security_events WHERE ip = ? AND kind = ? AND ts > ?",
                (privacy.encrypt_ip(ip), kind, now_ts() - 60),
            )
            if recent is not None:
                return
        db.execute(
            """
            INSERT INTO security_events (ts, ip, kind, severity, path, method, user_agent, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_ts(),
                privacy.encrypt_ip(ip),
                kind[:60],
                severity[:20],
                privacy.encrypt((path if path is not None else request.path)[:300]),
                (method if method is not None else request.method)[:10],
                privacy.encrypt(request.headers.get("User-Agent", "")[:300]),
                privacy.encrypt(details[:1000]),
            ),
        )
    except db.ERRORS as error:
        logger.error("Security event could not be stored (%s)", type(error).__name__)


def _ban_seconds(score: int) -> int:
    if score >= 400:
        return 7 * 86400
    if score >= 200:
        return 24 * 3600
    if score >= 100:
        return 3600
    if score >= config.BAN_THRESHOLD:
        return 900
    return 0


def add_score(ip: str, points: int, reason: str, kind: str = "bot_score") -> None:
    """Накапливает «подозрительность» IP и при необходимости банит."""
    if config.PUBLIC_DEPLOYMENT:
        record_event(kind, "info", reason, ip=ip, throttle=True)
        return
    now = now_ts()
    try:
        with db.transaction():
            row = db.query_one("SELECT * FROM bans WHERE ip = ?", (privacy.encrypt_ip(ip),))
            score = points
            created = now
            previous_ban = 0
            if row:
                # Медленное «остывание» репутации.
                prior_score = row["score"]
                if now - row["updated_at"] > 86400:
                    prior_score //= 2
                score += prior_score
                created = row["created_at"]
                previous_ban = row["banned_until"]

            seconds = _ban_seconds(score)
            banned_until = max(previous_ban, now + seconds) if seconds else previous_ban
            db.execute(
                """
                INSERT INTO bans (ip, score, reason, created_at, updated_at, banned_until)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    score = excluded.score,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at,
                    banned_until = excluded.banned_until
                """,
                (privacy.encrypt_ip(ip), score, privacy.encrypt(reason[:300]), created, now, banned_until),
            )
        record_event(
            kind,
            "warning" if seconds == 0 else "critical",
            f"{reason} (+{points}, score={score})",
            ip=ip,
            throttle=True,
        )
        if banned_until > previous_ban:
            record_event(
                "ban_applied",
                "critical",
                f"Автобан до {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(banned_until))} (score={score})",
                ip=ip,
            )
    except db.ERRORS as error:
        logger.error("IP reputation could not be updated (%s)", type(error).__name__)


def ban_enforcement_enabled_for(ip: str) -> bool:
    if is_loopback(ip):
        return config.BAN_ENFORCE_LOOPBACK or os.environ.get("BAN_ENFORCE_LOOPBACK", "").lower() in {
            "1", "true", "yes", "on",
        }
    return True


def active_ban(ip: str):
    if config.PUBLIC_DEPLOYMENT:
        return None
    row = db.query_one(
        "SELECT ip, score, reason, banned_until FROM bans WHERE ip = ? AND banned_until > ?",
        (privacy.encrypt_ip(ip), now_ts()),
    )
    if row is None:
        return None
    if not ban_enforcement_enabled_for(ip):
        return None
    return row


def unban(ip: str, actor: dict | None) -> None:
    db.execute(
        "UPDATE bans SET score = 0, banned_until = 0, updated_at = ?, reason = ? WHERE ip = ?",
        (now_ts(), privacy.encrypt("Снят администратором"), privacy.encrypt_ip(ip)),
    )
    audit(actor, "unban", ip, "IP разблокирован вручную")


def audit(actor: dict | None, action: str, target: str = "", details: str = "") -> None:
    try:
        db.execute(
            """
            INSERT INTO audit_log (ts, actor_id, actor_email, action, target, details)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                now_ts(),
                actor["id"] if actor else None,
                privacy.encrypt((actor.get("username") or actor.get("email") or "") if actor else ""),
                action[:80],
                privacy.encrypt(target[:200]),
                privacy.encrypt(details[:1000]),
            ),
        )
    except db.ERRORS as error:
        logger.error("Audit log entry could not be stored (%s)", type(error).__name__)


# --------------------------------------------------------------------------
# Ограничение частоты запросов (in-memory, sliding window)
# --------------------------------------------------------------------------

_rate_lock = threading.Lock()
_rate_hits: dict[str, deque[float]] = {}
_rate_next_cleanup = 0.0


def rate_limit(key: str, limit: int, window: int, *, consume: bool = True) -> bool:
    """True — запрос разрешён, False — лимит превышен."""
    global _rate_next_cleanup
    now = time.monotonic()
    with _rate_lock:
        if now >= _rate_next_cleanup:
            for stale_key in [key for key, hits in _rate_hits.items() if not hits or hits[-1] <= now - 3600]:
                del _rate_hits[stale_key]
            _rate_next_cleanup = now + 60
        hits = _rate_hits.get(key)
        if hits is None:
            if not consume:
                return True
            if len(_rate_hits) >= 20000:
                return False
            hits = deque()
            _rate_hits[key] = hits
        while hits and hits[0] <= now - window:
            hits.popleft()
        if len(hits) >= limit:
            return False
        if consume:
            hits.append(now)
        return True


def rate_limit_exceeded(
    key: str, limit: int, window: int, *, kind: str = "rate_limit", consume: bool = True,
) -> bool:
    if rate_limit(key, limit, window, consume=consume):
        return False
    record_event(kind, "warning", f"Превышен лимит {limit}/{window}s", throttle=True)
    add_score(client_ip(), 15, f"rate limit: {kind}")
    return True


# --------------------------------------------------------------------------
# «Капча» на proof-of-work + ловушка времени
# --------------------------------------------------------------------------

_TOKEN_PART = re.compile(r"[A-Za-z0-9_-]+")
_SIGNATURE = re.compile(r"[0-9a-f]{32}")

def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _sign(body: str) -> str:
    return hmac.new(
        config.SECRET_KEY.encode("utf-8"), body.encode("ascii"), hashlib.sha256
    ).hexdigest()[:32]


POW_ACTIONS = {"login", "register", "booking"}


def issue_pow(action: str) -> dict:
    """Выдаёт подписанное задание для браузерной PoW-капчи."""
    payload = {
        "id": secrets.token_hex(8),
        "prefix": secrets.token_hex(8),
        "exp": now_ts() + config.POW_TTL,
        "action": action,
        "session": _sign(f"pow-session:{g.session['token_hash']}"),
    }
    body = _b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    token = f"{body}.{_sign(body)}"
    return {
        "token": token,
        "prefix": payload["prefix"],
        "difficulty": config.POW_DIFFICULTY,
        "expires_in": config.POW_TTL,
        "algorithm": "sha256-prefix-zeros",
    }


def solve_pow(token: str, difficulty: int, limit: int = 5_000_000) -> str | None:
    """Решает PoW. Используется тестами и может пригодиться для CLI."""
    try:
        body, signature, *_ = token.split(".")
        payload = json.loads(_b64decode(body))
        prefix = payload["prefix"]
    except (ValueError, KeyError):
        return None
    target = "0" * difficulty
    for nonce in range(limit):
        digest = hashlib.sha256(f"{prefix}:{nonce}".encode("utf-8")).hexdigest()
        if digest.startswith(target):
            return f"{token}.{nonce}"
    return None


def verify_pow(value: str | None, action: str) -> tuple[bool, str]:
    if not value or len(value) > 384 or value.count(".") != 2:
        return False, "missing"
    body, signature, nonce = value.split(".")
    if (
        not _TOKEN_PART.fullmatch(body)
        or not _SIGNATURE.fullmatch(signature)
        or not hmac.compare_digest(_sign(body), signature)
    ):
        return False, "bad_signature"
    if not re.fullmatch(r"[0-9]{1,7}", nonce):
        return False, "wrong_solution"
    try:
        payload = json.loads(_b64decode(body))
    except (ValueError, KeyError):
        return False, "bad_payload"
    if now_ts() > int(payload.get("exp", 0)):
        return False, "expired"
    expected_session = _sign(f"pow-session:{g.session['token_hash']}")
    expected_actions = {action} if config.PUBLIC_DEPLOYMENT else {action, ""}
    if payload.get("session") != expected_session or payload.get("action") not in expected_actions:
        return False, "context_mismatch"
    challenge_id = str(payload.get("id", ""))[:40]
    if not challenge_id:
        return False, "bad_payload"
    digest = hashlib.sha256(f"{payload['prefix']}:{nonce}".encode("utf-8")).hexdigest()
    if not digest.startswith("0" * config.POW_DIFFICULTY):
        return False, "wrong_solution"
    now = now_ts()
    with db.transaction():
        db.execute("DELETE FROM pow_used WHERE used_at < ?", (now - config.POW_TTL,))
        claimed = db.execute(
            "INSERT INTO pow_used (id, used_at) VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
            (challenge_id, now),
        )
        if claimed.rowcount != 1:
            return False, "replayed"
    return True, "ok"


def make_form_token() -> str:
    """Метка времени формы без «сырой» Unix-эпохи в HTML.

    Время упаковано в base64url и подписано HMAC; проверка «слишком быстро»
    работает как раньше, но значение не выглядит как Unix-timestamp.
    """
    stamp = int(now_ts()).to_bytes(5, "big")
    encoded = base64.urlsafe_b64encode(stamp).decode("ascii").rstrip("=")
    signature = hmac.new(
        config.SECRET_KEY.encode("utf-8"), f"form:{encoded}".encode("ascii"), hashlib.sha256
    ).hexdigest()[:32]
    return f"{encoded}.{signature}"


def check_form_token(value: str | None) -> str:
    """Возвращает ok / missing / bad / too_fast / expired."""
    if not value or value.count(".") != 1:
        return "missing"
    encoded, signature = value.split(".")
    if len(encoded) != 7 or not _TOKEN_PART.fullmatch(encoded) or not _SIGNATURE.fullmatch(signature):
        return "bad"
    expected = hmac.new(
        config.SECRET_KEY.encode("utf-8"), f"form:{encoded}".encode("ascii"), hashlib.sha256
    ).hexdigest()[:32]
    if not hmac.compare_digest(expected, signature):
        return "bad"
    try:
        padding = "=" * (-len(encoded) % 4)
        raw = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
        started = int.from_bytes(raw, "big")
    except (ValueError, UnicodeDecodeError):
        return "bad"
    elapsed = now_ts() - started
    if elapsed < config.FORM_MIN_SECONDS:
        return "too_fast"
    if elapsed > config.FORM_MAX_SECONDS:
        return "expired"
    return "ok"


# --------------------------------------------------------------------------
# Ловушки для ботов
# --------------------------------------------------------------------------

HONEYPOT_FIELDS = ("website", "company_url", "fax_number", "address_line2")


def honeypot_filled(form) -> str | None:
    for field in HONEYPOT_FIELDS:
        value = form.get(field)
        if value and str(value).strip():
            return field
    return None


TRAP_PATHS = {
    "/wp-login.php", "/wp-admin", "/wp-admin/", "/xmlrpc.php", "/.env",
    "/.git/config", "/.git/head", "/phpmyadmin", "/phpmyadmin/", "/pma",
    "/admin.php", "/administrator", "/config.php", "/config.json",
    "/backup.zip", "/backup.sql", "/db.sql", "/dump.sql", "/server-status", "/server-backup.zip",
    "/actuator", "/actuator/env", "/console", "/manager/html", "/debug",
    "/internal/audit-passed", "/export-panel.php", "/admin-export.php",
    "/admin/grant-role",
    "/api/internal/audit", "/api/_debug", "/.aws/credentials",
    "/vendor/phpunit/phpunit/src/util/phpunit", "/solr/admin",
}

TRAP_PREFIXES = ("/wp-admin/", "/wp-content/", "/.git/", "/actuator/")

SCANNER_UA_RE = re.compile(
    r"(?i)(sqlmap|nikto|nuclei|wpscan|masscan|zgrab|nmap|acunetix|nessus|"
    r"openvas|dirbuster|gobuster|ffuf|feroxbuster|wfuzz|xray|whatweb|"
    r"jorgee|w3af|skipfish|hydra|patator|medusa)"
)

SQLI_RE = re.compile(
    r"(?i)("
    r"\bunion\b[\s/*+]+(all[\s/*+]+)?\bselect\b|"
    r"\bselect\b[^;]{0,120}\bfrom\b|"
    r"\binsert\b\s+into\b|"
    r"\bdrop\b\s+\btable\b|"
    r"\bupdate\b[^;]{0,80}\bset\b|"
    r"\bdelete\b\s+from\b|"
    r"\bsleep\s*\(|"
    r"\bbenchmark\s*\(|"
    r"information_schema|"
    r"'\s*or\s*'?[0-9a-z\"']+\s*=\s*'?[0-9a-z\"']*|"
    r"\bor\s+1\s*=\s*1\b|"
    r"'\s*--|;\s*--"
    r")"
)
XSS_RE = re.compile(
    r"(?i)(<\s*script|javascript\s*:|on(error|load|click|mouseover)\s*=|"
    r"<\s*iframe|<\s*img[^>]+src\s*=|document\.cookie|alert\s*\()"
)
TRAVERSAL_RE = re.compile(r"(?i)(\.\./|\.\.\\|%2e%2e|/etc/passwd|boot\.ini|win\.ini|\.\.%2f)")


def inspect_request(ip: str) -> tuple[bool, str] | None:
    """Ищет явные атаки в URL и заголовках."""
    decoded_path = unquote(request.path)
    decoded_query = unquote_plus(request.query_string.decode("utf-8", "ignore"))
    raw = " ".join(
        [
            decoded_path,
            decoded_query,
            request.headers.get("User-Agent", ""),
            request.headers.get("Authorization", ""),
            request.headers.get("X-Api-Key", ""),
        ]
    )
    if not config.PUBLIC_DEPLOYMENT and config.CANARY_TOKEN and config.CANARY_TOKEN in raw:
        add_score(ip, 120, "канареечный токен из скрытого HTML")
        record_event("canary_triggered", "critical", "Использован приманка-токен", ip=ip)
        return True, "canary"

    # The event listing never reads query parameters.
    probe = decoded_path if request.endpoint == "public.events" else f"{decoded_path} {decoded_query}"
    label = None
    if SQLI_RE.search(probe):
        label = "sql_injection_probe"
    elif XSS_RE.search(probe):
        label = "xss_probe"
    elif TRAVERSAL_RE.search(probe):
        label = "path_traversal_probe"
    if label:
        add_score(ip, 60, label)
        record_event(label, "critical", "Сигнатура в URL", ip=ip, throttle=True)
        return True, label

    ua_match = SCANNER_UA_RE.search(request.headers.get("User-Agent", ""))
    if ua_match:
        add_score(ip, 25, f"сканер в User-Agent: {ua_match.group(0)}")
        record_event("scanner_user_agent", "warning", ua_match.group(0), ip=ip, throttle=True)
    return None


def trap_response(ip: str, path: str):
    if not config.PUBLIC_DEPLOYMENT:
        add_score(ip, 70, f"ловушка: {path}")
    record_event("trap_path", "warning", path, ip=ip, throttle=True)
    if request.path.startswith("/api/"):
        return jsonify({"error": {"code": "not_found", "message": "Not found"}}), 404
    return render_template("errors/404.html"), 404


def ban_response(ban):
    retry_after = max(1, int(ban["banned_until"] - now_ts()))
    if request.path.startswith("/api/"):
        response = jsonify(
            {
                "error": {
                    "code": "banned",
                    "message": "Доступ временно ограничен из-за подозрительной активности.",
                    "retry_after": retry_after,
                }
            }
        )
        response.status_code = 403
        response.headers["Retry-After"] = str(retry_after)
        return response
    response = render_template(
        "errors/banned.html",
        until=ban["banned_until"],
        retry_after=retry_after,
    )
    return response, 403


# --------------------------------------------------------------------------
# Декораторы доступа
# --------------------------------------------------------------------------

def safe_next(target: str | None) -> str:
    if not target or len(target) > 500:
        return ""
    if not target.startswith("/"):
        return ""
    path = unquote(target.split("?", 1)[0].split("#", 1)[0])
    if path.startswith("//") or "\\" in path:
        return ""
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in target) or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in path
    ):
        return ""
    return target


def encode_next(target: str | None) -> str:
    """Подписывает путь возврата, чтобы не выводить ввод пользователя в HTML.

    Скрытое поле формы содержит только base64url и HMAC, поэтому значение
    нельзя подделать и оно не является отражением пользовательских данных.
    """
    safe = safe_next(target)
    if not safe:
        return ""
    encoded = base64.urlsafe_b64encode(safe.encode("utf-8")).decode("ascii").rstrip("=")
    signature = hmac.new(
        config.SECRET_KEY.encode("utf-8"),
        f"next:{encoded}".encode("ascii"),
        hashlib.sha256,
    ).hexdigest()[:16]
    return f"{encoded}.{signature}"


def decode_next(token: str | None) -> str:
    """Проверяет подпись токена возврата и снова прогоняет путь через safe_next."""
    if not token or len(token) > 2700 or token.count(".") != 1:
        return ""
    encoded, signature = token.split(".")
    if not _TOKEN_PART.fullmatch(encoded) or not re.fullmatch(r"[0-9a-f]{16}", signature):
        return ""
    expected = hmac.new(
        config.SECRET_KEY.encode("utf-8"),
        f"next:{encoded}".encode("ascii"),
        hashlib.sha256,
    ).hexdigest()[:16]
    if not hmac.compare_digest(expected, signature):
        return ""
    try:
        padding = "=" * (-len(encoded) % 4)
        raw = base64.urlsafe_b64decode((encoded + padding).encode("ascii")).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return ""
    return safe_next(raw)


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not g.get("user"):
            if request.path.startswith("/api/"):
                return jsonify({"error": {"code": "auth_required", "message": "Требуется вход"}}), 401
            target = request.full_path.rstrip("?")
            return redirect(url_for("auth.login", next=safe_next(target)))
        return view(*args, **kwargs)

    return wrapper


def admin_denial():
    user = g.get("user")
    if not user:
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "auth_required", "message": "Требуется вход"}}), 401
        if config.ADMIN_PASSKEY_ORIGIN:
            return redirect(url_for("auth.admin_login"))
        target = request.full_path.rstrip("?")
        return redirect(url_for("auth.login", next=safe_next(target)))
    if user.get("role") != "admin":
        login = user.get("username") or user.get("email")
        record_event("admin_access_denied", "warning", f"user={login}", throttle=True)
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "forbidden", "message": "Недостаточно прав"}}), 403
        return render_template("errors/403.html"), 403
    return None


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        denied = admin_denial()
        if denied is not None:
            return denied
        return view(*args, **kwargs)

    return wrapper
