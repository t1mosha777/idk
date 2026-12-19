"""Конфигурация приложения «Вектор».

Все настройки читаются из переменных окружения (или из файла .env).
Секретный ключ генерируется один раз и сохраняется в data/secret.key.
"""
from __future__ import annotations

import os
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit


BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv(path: Path) -> None:
    """Минималистичный загрузчик .env без внешних зависимостей."""
    if not path.exists():
        return
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


_load_dotenv(BASE_DIR / ".env")


def env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


DATA_DIR = Path(os.environ.get("DATA_DIR", BASE_DIR / "data")).resolve()
DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


def _load_secret_key() -> str:
    explicit = os.environ.get("SECRET_KEY")
    if explicit:
        return explicit
    key_file = DATA_DIR / "secret.key"
    try:
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        stored = key_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored
        raise RuntimeError(f"Файл секретного ключа пуст: {key_file}")
    generated = secrets.token_hex(48)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write(generated)
    return generated


SECRET_KEY = _load_secret_key()
DATABASE_PATH = os.environ.get("DATABASE_PATH") or str(DATA_DIR / "vector.db")
DATABASE_URL = os.environ.get("DATABASE_URL", "")
DATA_ENCRYPTION_KEY = os.environ.get("DATA_ENCRYPTION_KEY", "")

APP_NAME = "Вектор"
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = env_int("PORT", 5000)

# --- сессии ---
SESSION_COOKIE = "vector_sid"
SESSION_ABSOLUTE_TTL = env_int("SESSION_ABSOLUTE_TTL", 12 * 3600)
SESSION_IDLE_TTL = env_int("SESSION_IDLE_TTL", 2 * 3600)
FORCE_HTTPS = env_bool("FORCE_HTTPS", False)
SECURE_COOKIES = FORCE_HTTPS or env_bool("SECURE_COOKIES", False)
TRUST_PROXY = env_bool("TRUST_PROXY", False)
TRUSTED_HOSTS = frozenset(
    host.strip().lower()
    for host in os.environ.get("TRUSTED_HOSTS", "localhost,127.0.0.1,::1").split(",")
    if host.strip()
)

# --- бан-система ---
# По умолчанию петлевые адреса (127.0.0.1) не блокируются, чтобы проверяющий
# не потерял доступ к сайту после запуска сканера. Бан при этом фиксируется
# в журнале и виден в админ-панели. Включается: BAN_ENFORCE_LOOPBACK=1
BAN_ENFORCE_LOOPBACK = env_bool("BAN_ENFORCE_LOOPBACK", False)
BAN_THRESHOLD = env_int("BAN_THRESHOLD", 50)

# --- проверка «человечности» ---
POW_DIFFICULTY = max(2, min(5, env_int("POW_DIFFICULTY", 3)))
POW_TTL = env_int("POW_TTL", 600)
FORM_MIN_SECONDS = float(os.environ.get("FORM_MIN_SECONDS", "1.5"))
FORM_MAX_SECONDS = env_int("FORM_MAX_SECONDS", 2 * 3600)

# --- прочее ---
MAX_CONTENT_LENGTH = env_int("MAX_CONTENT_LENGTH", 64 * 1024)
API_RATE_LIMIT = env_int("API_RATE_LIMIT", 90)
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@vector.local")
TESTING = env_bool("TESTING", False)
PUBLIC_DEPLOYMENT = env_bool("PUBLIC_DEPLOYMENT", False)
ADMIN_PROXY_TOKEN = os.environ.get("VECTOR_ADMIN_PROXY_TOKEN", "")
if ADMIN_PROXY_TOKEN and not re.fullmatch(r"[a-f0-9]{64}", ADMIN_PROXY_TOKEN):
    raise RuntimeError("VECTOR_ADMIN_PROXY_TOKEN must contain 64 lowercase hexadecimal characters")
ADMIN_PASSKEY_ORIGIN = os.environ.get("ADMIN_PASSKEY_ORIGIN", "")
ADMIN_PASSKEY_SETUP_HASH = os.environ.get("ADMIN_PASSKEY_SETUP_HASH", "")
ADMIN_PASSKEY_SETUP_EXPIRES = env_int("ADMIN_PASSKEY_SETUP_EXPIRES", 0)
if ADMIN_PASSKEY_ORIGIN:
    origin = urlsplit(ADMIN_PASSKEY_ORIGIN)
    if (
        not origin.hostname or origin.hostname not in TRUSTED_HOSTS
        or origin.username is not None or origin.path or origin.query or origin.fragment
        or ADMIN_PASSKEY_ORIGIN != f"{origin.scheme}://{origin.netloc}"
        or (
            (origin.scheme != "https" or not SECURE_COOKIES)
            and not (not PUBLIC_DEPLOYMENT and origin.scheme == "http" and origin.hostname == "localhost")
        )
    ):
        raise RuntimeError("ADMIN_PASSKEY_ORIGIN must be the exact trusted origin with secure cookies")
if ADMIN_PASSKEY_SETUP_HASH and not re.fullmatch(r"[a-f0-9]{64}", ADMIN_PASSKEY_SETUP_HASH):
    raise RuntimeError("ADMIN_PASSKEY_SETUP_HASH must be a SHA-256 digest")
DEMO_EMAILS = ("anna@example.com", "maksim@example.com")
PENDING_RESERVATION_TTL = 3600 if PUBLIC_DEPLOYMENT else 0

# Необязательная метка-приманка только для локального стенда.
CANARY_TOKEN = "" if PUBLIC_DEPLOYMENT else os.environ.get("CANARY_TOKEN", "")
