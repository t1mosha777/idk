"""JSON API. Все изменяющие запросы требуют CSRF-заголовок X-CSRF-Token."""
from __future__ import annotations

import time


from flask import Blueprint, abort, g, jsonify, request

import db
import config
import email_verification
import security
import services


api_bp = Blueprint("api", __name__, url_prefix="/api")


def error(code: str, message: str, status: int):
    response = jsonify({"error": {"code": code, "message": message}})
    response.status_code = status
    return response


def json_body(*text_fields: str) -> dict | None:
    if not request.is_json:
        return None
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400)
    for field in text_fields:
        if field in data:
            value = data[field]
            if not isinstance(value, str) or "\x00" in value:
                abort(400)
            try:
                value.encode("utf-8")
            except UnicodeEncodeError:
                abort(400)
    return data


def verify_pow(body: dict, action: str):
    ok, reason = security.verify_pow(body.get("pow_token"), action)
    if ok:
        return None
    if reason in {"bad_signature", "replayed", "wrong_solution", "context_mismatch"}:
        security.add_score(security.client_ip(), 20, f"pow_{reason}")
    return error("pow_failed", "Проверка PoW не пройдена. Запросите новое задание.", 400)


def user_payload(user: dict | None) -> dict | None:
    if not user:
        return None
    return {"id": user["id"], "email": user["email"], "name": user["name"], "role": user["role"]}


def serialize_event(event: dict) -> dict:
    return {
        "id": event["id"],
        "slug": event["slug"],
        "title": event["title"],
        "category": event["category"],
        "summary": event["summary"],
        "description": event["description"],
        "starts_at": event["starts_at"],
        "starts_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(event["starts_at"])),
        "venue": event["venue"],
        "address": event["address"],
        "price": event["price"],
        "capacity": event["capacity"],
        "seats_taken": event["taken"],
        "seats_available": event["available"],
        "poster": event["poster"],
        "is_published": bool(event["is_published"]),
    }


def serialize_registration(row: dict) -> dict:
    payload = {
        "id": row["id"],
        "event_id": row["event_id"],
        "visitor_name": row["visitor_name"],
        "email": row["email"],
        "phone": row["phone"],
        "seats": row["seats"],
        "comment": row["comment"],
        "status": row["status"],
        "status_label": services.STATUS_LABELS.get(row["status"], row["status"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    if "event_title" in row:
        payload["event"] = {
            "id": row["event_id"],
            "title": row["event_title"],
            "slug": row.get("event_slug"),
            "starts_at": row.get("starts_at"),
        }
    if row.get("admin_note"):
        payload["admin_note"] = row["admin_note"]
    return payload


# --------------------------------------------------------------------------
# Служебное
# --------------------------------------------------------------------------

@api_bp.get("/health")
def health():
    return jsonify({"status": "ok"})


@api_bp.get("/session")
def session_info():
    return jsonify(
        {
            "authenticated": bool(g.get("user")),
            "user": user_payload(g.get("user")),
            "csrf_token": security.current_csrf(),
        }
    )


@api_bp.get("/pow")
def pow_challenge():
    action = request.args.get("action", "")
    if action not in security.POW_ACTIONS and (action or config.PUBLIC_DEPLOYMENT):
        return error("invalid_action", "Укажите action: login, register или booking.", 400)
    return jsonify(security.issue_pow(action))


# --------------------------------------------------------------------------
# Аутентификация
# --------------------------------------------------------------------------

@api_bp.post("/auth/login")
def login():
    body = json_body("email", "password", "pow_token")
    if body is None:
        return error("invalid_content_type", "Ожидается JSON (application/json)", 415)

    ip = security.client_ip()
    email = security.normalize_email(body.get("email"))
    password = body.get("password", "")

    if security.login_rate_limited(ip, email):
        return error("rate_limited", "Слишком много попыток. Повторите позже.", 429)

    pow_error = verify_pow(body, "login")
    if pow_error is not None:
        return pow_error
    if not security.authenticate(email, password, "api"):
        return error("invalid_credentials", "Неверный e-mail или пароль.", 401)

    return jsonify(
        {"user": user_payload(g.user), "csrf_token": security.current_csrf()}
    )


@api_bp.post("/auth/register")
def register():
    body = json_body("name", "email", "password", "pow_token")
    if body is None:
        return error("invalid_content_type", "Ожидается JSON (application/json)", 415)

    ip = security.client_ip()
    name = security.clean_text(body.get("name"), limit=80)
    email = security.normalize_email(body.get("email"))
    password = body.get("password", "")

    if security.rate_limit_exceeded(f"register:ip:{ip}", 6, 3600):
        return error("rate_limited", "Слишком много регистраций. Повторите позже.", 429)
    pow_error = verify_pow(body, "register")
    if pow_error is not None:
        return pow_error

    validation_error = None
    if len(name) < 2:
        validation_error = "Укажите имя (не короче 2 символов)."
    elif not security.validate_email(email):
        validation_error = "Укажите корректный e-mail."
    else:
        validation_error = security.validate_password(password)
    if validation_error:
        return error("validation_error", validation_error, 400)
    if config.PUBLIC_DEPLOYMENT:
        if not email_verification.begin(email, name, password):
            return error("mail_unavailable", "Отправка письма временно недоступна.", 503)
        return jsonify({"status": "verification_pending"}), 202
    if db.query_one("SELECT id FROM users WHERE email = ?", (email,)):
        return error(
            "registration_failed",
            "Не удалось создать аккаунт. Попробуйте войти или использовать другой e-mail.",
            409,
        )

    now = int(time.time())
    try:
        user = db.query_one(
            """
            INSERT INTO users (email, name, password_hash, role, is_active, failed_logins,
                               locked_until, created_at)
            VALUES (?, ?, ?, 'user', 1, 0, 0, ?)
            RETURNING id
            """,
            (email, name, security.hash_password(password), now),
        )
    except db.INTEGRITY_ERRORS:
        return error(
            "registration_failed",
            "Не удалось создать аккаунт. Попробуйте войти или использовать другой e-mail.",
            409,
        )
    user_id = int(user["id"])
    security.rotate_session(user_id)
    security.audit(g.user, "register", "api", email)
    return (
        jsonify({"user": user_payload(g.user), "csrf_token": security.current_csrf()}),
        201,
    )


@api_bp.post("/auth/verify-email")
def verify_email():
    if not config.PUBLIC_DEPLOYMENT:
        return error("not_found", "Не найдено.", 404)
    body = json_body("code")
    if body is None:
        return error("invalid_content_type", "Ожидается JSON (application/json)", 415)
    if not email_verification.confirm(body.get("code", "")):
        return error("invalid_code", "Код недействителен или регистрация уже завершена.", 400)
    return jsonify({"user": user_payload(g.user), "csrf_token": security.current_csrf()}), 201


@api_bp.post("/auth/logout")
@security.login_required
def logout():
    user = g.get("user")
    if user:
        security.audit(user, "logout", "api")
    security.destroy_session()
    return jsonify({"ok": True})


# --------------------------------------------------------------------------
# Мероприятия
# --------------------------------------------------------------------------

@api_bp.get("/events")
def events():
    try:
        limit = int(request.args.get("limit", "50"))
    except ValueError:
        limit = 50
    items = services.list_events(limit=limit)
    return jsonify({"items": [serialize_event(item) for item in items], "count": len(items)})


@api_bp.get("/events/<slug>")
def event_detail(slug: str):
    event = services.get_event(slug)
    if event is None:
        return error("not_found", "Мероприятие не найдено.", 404)
    return jsonify(serialize_event(event))


# --------------------------------------------------------------------------
# Кабинет
# --------------------------------------------------------------------------

@api_bp.get("/registrations")
@security.login_required
def my_registrations():
    rows = services.my_registrations(g.user["id"])
    return jsonify({"items": [serialize_registration(row) for row in rows]})


@api_bp.post("/registrations")
@security.login_required
def create_registration():
    body = json_body("event_slug", "visitor_name", "phone", "comment", "pow_token")
    if body is None:
        return error("invalid_content_type", "Ожидается JSON (application/json)", 415)

    if security.rate_limit_exceeded(f"booking:user:{g.user['id']}", 10, 3600):
        return error("rate_limited", "Слишком много заявок. Повторите позже.", 429)
    pow_error = verify_pow(body, "booking")
    if pow_error is not None:
        return pow_error
    slug = security.clean_text(body.get("event_slug"), limit=100)
    event_id = body.get("event_id")
    if not slug and (type(event_id) is not int or not 1 <= event_id <= db.MAX_ID):
        return error("invalid_event", "Укажите корректный event_slug или event_id.", 400)
    event = services.get_event(slug) if slug else services.get_event_by_id(event_id)
    if event is None:
        return error("not_found", "Мероприятие не найдено.", 404)

    seats = body.get("seats", 1)
    if type(seats) is not int or not 1 <= seats <= 6:
        return error("validation_error", "Количество мест должно быть целым числом от 1 до 6.", 400)
    visitor_name = security.clean_text(body.get("visitor_name") or g.user["name"], limit=80)
    phone = security.clean_text(body.get("phone"), limit=30)
    comment = security.clean_text(body.get("comment"), limit=500)

    registration_id, message = services.create_registration(
        g.user, event, visitor_name=visitor_name, phone=phone, seats=seats, comment=comment
    )
    if registration_id is None:
        return error("validation_error", message, 400)

    return (
        jsonify(
            {
                "id": registration_id,
                "status": "new",
                "message": message,
            }
        ),
        201,
    )


@api_bp.post("/registrations/<dbid:registration_id>/cancel")
@security.login_required
def cancel_registration(registration_id: int):
    if security.rate_limit_exceeded(f"cancel:user:{g.user['id']}", 20, 3600):
        return error("rate_limited", "Слишком много запросов.", 429)
    ok, message = services.cancel_registration(g.user["id"], registration_id)
    if not ok:
        return error("cannot_cancel", message, 400)
    return jsonify({"ok": True, "message": message})


# --------------------------------------------------------------------------
# Администрирование
# --------------------------------------------------------------------------

@api_bp.get("/admin/registrations")
@security.admin_required
def admin_registrations():
    status = request.args.get("status", "")
    if status not in services.STATUS_LABELS:
        status = ""
    rows = services.list_registrations(status=status)
    return jsonify({"items": [serialize_registration(row) for row in rows], "count": len(rows)})


@api_bp.patch("/admin/registrations/<dbid:registration_id>")
@security.admin_required
def admin_update_registration(registration_id: int):
    body = json_body("status", "admin_note")
    if body is None:
        return error("invalid_content_type", "Ожидается JSON (application/json)", 415)
    new_status = security.clean_text(body.get("status"), limit=20)
    note = security.clean_text(body.get("admin_note"), limit=1000)
    ok, message = services.update_registration_status(g.user, registration_id, new_status, note)
    if not ok:
        return error("invalid_transition", message, 400)
    return jsonify({"ok": True, "message": message})


@api_bp.get("/admin/security")
@security.admin_required
def admin_security():
    bans = services.bans_list()
    events = services.recent_security_events(limit=50)
    return jsonify(
        {
            "bans": [
                {
                    "ip": ban["ip"],
                    "score": ban["score"],
                    "reason": ban["reason"],
                    "banned_until": ban["banned_until"],
                    "is_active": ban["is_active"],
                }
                for ban in bans
            ],
            "events": [
                {
                    "ts": event["ts"],
                    "ip": event["ip"],
                    "kind": event["kind"],
                    "severity": event["severity"],
                    "path": event["path"],
                    "details": event["details"],
                }
                for event in events
            ],
            "stats": services.dashboard_stats(),
        }
    )

