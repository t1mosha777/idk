"""Бизнес-логика: события, заявки, статистика.

Все запросы к БД параметризованы. Пользовательские строки никогда не
подставляются в SQL.
"""
from __future__ import annotations

import re
import time

import config
import db
import privacy
import security


# --------------------------------------------------------------------------
# События
# --------------------------------------------------------------------------

def _like(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def list_events(
    q: str = "",
    category: str = "",
    *,
    include_unpublished: bool = False,
    limit: int = 100,
) -> list[dict]:
    search = _like(q[:80]) if q else None
    category = category[:60] or None
    rows = db.query(
        """
        SELECT * FROM event_inventory
         WHERE (? OR is_published = 1)
           AND (? IS NULL OR LOWER(title) LIKE LOWER(?) ESCAPE '\\'
                OR LOWER(summary) LIKE LOWER(?) ESCAPE '\\' OR LOWER(venue) LIKE LOWER(?) ESCAPE '\\')
           AND (? IS NULL OR category = ?)
         ORDER BY starts_at ASC LIMIT ?
        """,
        (include_unpublished, search, search, search, search, category, category, max(1, min(limit, 200))),
    )
    return [dict(row, available=max(0, row["capacity"] - row["taken"])) for row in rows]


def get_event(slug: str, *, include_unpublished: bool = False) -> dict | None:
    row = db.query_one(
        "SELECT * FROM event_inventory WHERE slug = ? AND (? OR is_published = 1)",
        (slug, include_unpublished),
    )
    if row is None:
        return None
    data = dict(row)
    data["available"] = max(0, data["capacity"] - data["taken"])
    return data


def get_event_by_id(event_id: int, *, include_unpublished: bool = False) -> dict | None:
    row = db.query_one(
        "SELECT * FROM event_inventory WHERE id = ? AND (? OR is_published = 1)",
        (event_id, include_unpublished),
    )
    if row is None:
        return None
    data = dict(row)
    data["available"] = max(0, data["capacity"] - data["taken"])
    return data


TRANSLIT = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "h", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "sch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}


def slugify(value: str) -> str:
    lowered = value.lower().strip()
    transliterated = "".join(TRANSLIT.get(ch, ch) for ch in lowered)
    slug = re.sub(r"[^a-z0-9]+", "-", transliterated).strip("-")
    return slug[:80] or "event"


def unique_slug(title: str, *, exclude_id: int | None = None) -> str:
    base = slugify(title)
    candidate = base
    counter = 2
    while True:
        row = db.query_one(
            "SELECT id FROM events WHERE slug = ? AND (? IS NULL OR id <> ?)",
            (candidate, exclude_id or None, exclude_id or None),
        )
        if row is None:
            return candidate
        candidate = f"{base}-{counter}"[:90]
        counter += 1


def create_event(data: dict) -> int:
    slug = unique_slug(data["title"])
    row = db.query_one(
        """
        INSERT INTO events (slug, title, category, summary, description, starts_at,
                            venue, address, price, capacity, poster, is_published, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        RETURNING id
        """,
        (
            slug,
            data["title"],
            data["category"],
            data["summary"],
            data["description"],
            data["starts_at"],
            data["venue"],
            data["address"],
            data["price"],
            data["capacity"],
            data["poster"],
            1 if data.get("is_published", True) else 0,
            int(time.time()),
        ),
    )
    return int(row["id"])


# --------------------------------------------------------------------------
# Заявки
# --------------------------------------------------------------------------

ACTIVE_STATUSES = ("new", "confirmed")
STATUS_LABELS = {
    "new": "Новая",
    "confirmed": "Подтверждена",
    "rejected": "Отклонена",
    "attended": "Посетил",
    "cancelled": "Отменена",
}
STATUS_ORDER = ["new", "confirmed", "attended", "rejected", "cancelled"]

TRANSITIONS = {
    "new": {"confirmed", "rejected"},
    "confirmed": {"attended", "rejected"},
    "rejected": {"new"},
    "cancelled": {"new"},
    "attended": set(),
}


def expire_reservations() -> None:
    if not config.PENDING_RESERVATION_TTL:
        return
    now = int(time.time())
    cutoff = now - config.PENDING_RESERVATION_TTL
    if db.query_one("SELECT 1 FROM registrations WHERE status = 'new' AND updated_at <= ? LIMIT 1", (cutoff,)):
        db.execute(
            "UPDATE registrations SET status = 'cancelled', updated_at = ?, "
            "admin_note = ? WHERE status = 'new' AND updated_at <= ?",
            (now, privacy.encrypt("Срок резерва истёк."), cutoff),
        )


def create_registration(
    user: dict,
    event: dict,
    *,
    visitor_name: str,
    phone: str,
    seats: int,
    comment: str,
) -> tuple[int | None, str]:
    if not 1 <= seats <= 6:
        return None, "Количество мест должно быть от 1 до 6."
    if len(visitor_name) < 2 or len(visitor_name) > 80:
        return None, "Укажите имя (от 2 до 80 символов)."
    digits = re.sub(r"\D", "", phone)
    if not 5 <= len(digits) <= 18 or len(phone) > 30:
        return None, "Укажите корректный телефон."
    if len(comment) > 500:
        return None, "Комментарий слишком длинный."

    now = int(time.time())
    # Транзакция защищает от гонки при одновременных заявках на последние места.
    with db.transaction():
        expire_reservations()
        if config.PUBLIC_DEPLOYMENT:
            if event["starts_at"] <= now:
                return None, "Приём заявок на это событие завершён."
            pending = db.query_one(
                "SELECT COUNT(*) AS count FROM registrations WHERE user_id = ? AND status = 'new'",
                (user["id"],),
            )
            if pending["count"] >= 2:
                return None, "Дождитесь обработки одной из двух открытых заявок."
        existing = db.query_one(
            "SELECT id FROM registrations WHERE user_id = ? AND event_id = ? AND status IN ('new', 'confirmed')",
            (user["id"], event["id"]),
        )
        if existing is not None:
            return None, "У вас уже есть активная заявка на это событие."

        taken_row = db.query_one(
            "SELECT COALESCE(SUM(seats), 0) AS total FROM registrations "
            "WHERE event_id = ? AND status IN ('new', 'confirmed')",
            (event["id"],),
        )
        taken = taken_row["total"] if taken_row else 0
        if taken + seats > event["capacity"]:
            return None, "Свободных мест недостаточно. Попробуйте меньшее количество."

        registration = db.query_one(
            """
            INSERT INTO registrations (event_id, user_id, visitor_name, email, phone,
                                       seats, comment, status, admin_note, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'new', '', ?, ?)
            RETURNING id
            """,
            (
                event["id"],
                user["id"],
                privacy.encrypt(visitor_name),
                privacy.encrypt(user["email"] or ""),
                privacy.encrypt(phone),
                seats,
                privacy.encrypt(comment),
                now,
                now,
            ),
        )
        registration_id = registration["id"]
        security.audit(user, "registration_create", f"registration={registration_id}")
    return registration_id, "Заявка отправлена. Администратор рассмотрит её в ближайшее время."


def my_registrations(user_id: int) -> list[dict]:
    rows = db.query(
        """
        SELECT r.*, e.title AS event_title, e.slug AS event_slug, e.starts_at,
               e.venue, e.poster, e.category
          FROM registrations r
          JOIN events e ON e.id = r.event_id
         WHERE r.user_id = ?
         ORDER BY r.created_at DESC
        """,
        (user_id,),
    )
    return [dict(row) for row in rows]


def cancel_registration(user_id: int, registration_id: int) -> tuple[bool, str]:
    with db.transaction():
        row = db.query_one(
            "SELECT email, status FROM registrations WHERE id = ? AND user_id = ?",
            (registration_id, user_id),
        )
        if row is None:
            return False, "Заявка не найдена."
        if row["status"] not in ACTIVE_STATUSES:
            return False, "Эту заявку уже нельзя отменить."
        db.execute(
            "UPDATE registrations SET status = 'cancelled', updated_at = ? WHERE id = ?",
            (int(time.time()), registration_id),
        )
        security.audit(
            {"id": user_id, "email": row["email"]}, "registration_cancel", f"registration={registration_id}"
        )
    return True, "Заявка отменена."


def list_registrations(
    *,
    status: str = "",
    event_id: int = 0,
    q: str = "",
    limit: int = 200,
    offset: int = 0,
) -> list[dict]:
    search = _like(q[:100]) if q else None
    status = status if status in STATUS_LABELS else None
    event_id = event_id or None
    rows = db.query(
        """
        SELECT r.*, u.username, e.title AS event_title, e.slug AS event_slug, e.starts_at
          FROM registrations r
          JOIN events e ON e.id = r.event_id
          LEFT JOIN users u ON u.id = r.user_id
         WHERE (? IS NULL OR r.status = ?)
           AND (? IS NULL OR r.event_id = ?)
           AND (? IS NULL OR LOWER(r.visitor_name) LIKE LOWER(?) ESCAPE '\\'
                OR LOWER(r.email) LIKE LOWER(?) ESCAPE '\\' OR u.username LIKE LOWER(?) ESCAPE '\\'
                OR r.phone LIKE ? ESCAPE '\\'
                OR LOWER(e.title) LIKE LOWER(?) ESCAPE '\\')
         ORDER BY
           CASE r.status WHEN 'new' THEN 0 WHEN 'confirmed' THEN 1 ELSE 2 END,
           r.created_at DESC
         LIMIT ? OFFSET ?
        """,
        (status, status, event_id, event_id, search, search, search, search, search, search,
         max(1, min(limit, 500)), max(0, offset)),
    )
    return [dict(row) for row in rows]


def get_registration(registration_id: int) -> dict | None:
    row = db.query_one(
        """
        SELECT r.*, e.title AS event_title, e.capacity
          FROM registrations r
          JOIN events e ON e.id = r.event_id
         WHERE r.id = ?
        """,
        (registration_id,),
    )
    return dict(row) if row else None


def update_registration_status(
    admin: dict,
    registration_id: int,
    new_status: str,
    note: str,
) -> tuple[bool, str]:
    if new_status not in STATUS_LABELS:
        return False, "Неизвестный статус."
    with db.transaction():
        expire_reservations()
        registration = get_registration(registration_id)
        if registration is None:
            return False, "Заявка не найдена."
        old_status = registration["status"]
        if new_status != old_status and new_status not in TRANSITIONS[old_status]:
            return False, (
                f"Недопустимый переход «{STATUS_LABELS[old_status]}» → "
                f"«{STATUS_LABELS[new_status]}»."
            )
        if new_status in ACTIVE_STATUSES and new_status != old_status:
            existing = db.query_one(
                "SELECT id FROM registrations WHERE user_id = ? AND event_id = ? "
                "AND id <> ? AND status IN ('new', 'confirmed')",
                (registration["user_id"], registration["event_id"], registration_id),
            )
            if existing is not None:
                return False, "У посетителя уже есть активная заявка на это событие."
            taken = db.query_one(
                "SELECT COALESCE(SUM(seats), 0) AS total FROM registrations "
                "WHERE event_id = ? AND id <> ? AND status IN ('new', 'confirmed')",
                (registration["event_id"], registration_id),
            )
            if taken["total"] + registration["seats"] > registration["capacity"]:
                return False, "Изменение статуса превысит вместимость события."

        db.execute(
            "UPDATE registrations SET status = ?, admin_note = ?, updated_at = ? WHERE id = ?",
            (new_status, privacy.encrypt(note), int(time.time()), registration_id),
        )
        security.audit(
            admin,
            "registration_note" if new_status == old_status else "registration_status",
            f"registration={registration_id}",
            f"{old_status} -> {new_status}" if new_status != old_status else "",
        )
    if new_status == old_status:
        return True, "Комментарий сохранён."
    return True, f"Статус изменён на «{STATUS_LABELS[new_status]}»."


def unlock_user(user_id: int, admin: dict) -> bool:
    row = db.query_one("SELECT id, email FROM users WHERE id = ?", (user_id,))
    if row is None:
        return False
    db.execute(
        "UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user_id,)
    )
    security.audit(admin, "user_unlock", f"user={user_id}", row["email"])
    return True


# --------------------------------------------------------------------------
# Статистика и журналы
# --------------------------------------------------------------------------

def dashboard_stats() -> dict:
    by_status = {row["status"]: row["count"] for row in db.query(
        "SELECT status, COUNT(*) AS count FROM registrations GROUP BY status"
    )}
    total_registrations = sum(by_status.values())
    upcoming = db.query_one(
        "SELECT COUNT(*) AS count FROM events WHERE is_published = 1 AND starts_at > ?",
        (int(time.time()),),
    )
    return {
        "by_status": {key: by_status.get(key, 0) for key in STATUS_LABELS},
        "total_registrations": total_registrations,
        "upcoming_events": upcoming["count"] if upcoming else 0,
        "security_events_24h": db.query_one(
            "SELECT COUNT(*) AS count FROM security_events WHERE ts > ?",
            (int(time.time()) - 86400,),
        )["count"],
        "active_bans": db.query_one(
            "SELECT COUNT(*) AS count FROM bans WHERE banned_until > ?", (int(time.time()),)
        )["count"],
        "users": db.query_one("SELECT COUNT(*) AS count FROM users")["count"],
    }


def recent_security_events(limit: int = 100, offset: int = 0, severity: str = "") -> list[dict]:
    if severity in {"info", "warning", "critical"}:
        rows = db.query(
            "SELECT * FROM security_events WHERE severity = ? ORDER BY ts DESC LIMIT ? OFFSET ?",
            (severity, limit, offset),
        )
    else:
        rows = db.query(
            "SELECT * FROM security_events ORDER BY ts DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
    return [dict(row) for row in rows]


def bans_list() -> list[dict]:
    rows = db.query("SELECT * FROM bans ORDER BY banned_until DESC, score DESC LIMIT 200")
    now = int(time.time())
    return [
        dict(row, is_active=row["banned_until"] > now, is_loopback=security.is_loopback(row["ip"]))
        for row in rows
    ]


def locked_users() -> list[dict]:
    rows = db.query(
        "SELECT id, email, username, name, failed_logins, locked_until FROM users WHERE locked_until > ? ORDER BY locked_until DESC",
        (int(time.time()),),
    )
    return [dict(row) for row in rows]


def login_attempts(limit: int = 60) -> list[dict]:
    rows = db.query("SELECT * FROM login_attempts ORDER BY ts DESC LIMIT ?", (limit,))
    return [dict(row) for row in rows]


def audit_log(limit: int = 100) -> list[dict]:
    rows = db.query("SELECT * FROM audit_log ORDER BY ts DESC LIMIT ?", (limit,))
    return [dict(row) for row in rows]
