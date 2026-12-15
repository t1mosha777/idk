"""Публичные страницы и сценарий бронирования."""
from __future__ import annotations

from flask import (
    Blueprint,
    Response,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

import db
import config
import security
import services


public_bp = Blueprint("public", __name__)


@public_bp.get("/")
def index():
    return render_template("index.html", events=services.list_events(limit=3))


@public_bp.get("/events")
def events():
    return render_template("events.html", events=services.list_events())


def _active_registration(user_id: int, event_id: int) -> dict | None:
    row = db.query_one(
        """
        SELECT * FROM registrations
         WHERE user_id = ? AND event_id = ? AND status IN ('new', 'confirmed')
        """,
        (user_id, event_id),
    )
    return dict(row) if row else None


def _render_event(event: dict, *, error: str | None = None, status: int = 200):
    current = None
    if g.get("user"):
        current = _active_registration(g.user["id"], event["id"])
    return (
        render_template(
            "event_detail.html",
            event=event,
            current_registration=current,
            error=error,
        ),
        status,
    )


@public_bp.get("/events/<slug>")
def event_detail(slug: str):
    event = services.get_event(slug)
    if event is None:
        return render_template("errors/404.html"), 404
    return _render_event(event)


@public_bp.post("/events/<slug>/book")
@security.login_required
def book(slug: str):
    event = services.get_event(slug)
    if event is None:
        return render_template("errors/404.html"), 404

    form = request.form
    ip = security.client_ip()
    user = g.user

    honey = security.honeypot_filled(form)
    if honey and config.PUBLIC_DEPLOYMENT:
        security.record_event("honeypot_booking", "info", f"field={honey}", ip=ip, throttle=True)
    elif honey:
        security.add_score(ip, 50, f"honeypot booking: {honey}")
        security.record_event(
            "honeypot_booking", "critical", f"field={honey}; user={user['id']}", ip=ip
        )
        # Бот получает правдоподобный «успех», запись не создаётся.
        flash("Заявка отправлена. Администратор рассмотрит её в ближайшее время.", "success")
        return redirect(url_for("public.cabinet"))

    if security.rate_limit_exceeded(f"booking:user:{user['id']}", 10, 3600):
        return render_template("errors/429.html"), 429

    form_state = security.check_form_token(form.get("form_token"))
    if form_state != "ok":
        security.add_score(ip, 20, f"form_token_{form_state}")
        return _render_event(
            event, error="Форма устарела. Обновите страницу и попробуйте снова.", status=400
        )

    pow_ok, pow_reason = security.verify_pow(form.get("pow_token"), "booking")
    if not pow_ok:
        if pow_reason in {"bad_signature", "replayed", "wrong_solution", "context_mismatch"}:
            security.add_score(ip, 20, f"pow_{pow_reason}")
        return _render_event(
            event, error="Проверка браузера не пройдена. Обновите страницу.", status=400
        )

    visitor_name = security.clean_text(form.get("visitor_name"), limit=80) or user["name"]
    phone = security.clean_text(form.get("phone"), limit=30)
    comment = security.clean_text(form.get("comment"), limit=500)
    try:
        seats = int(form.get("seats") or 1)
    except (TypeError, ValueError):
        seats = 0

    registration_id, message = services.create_registration(
        user,
        event,
        visitor_name=visitor_name,
        phone=phone,
        seats=seats,
        comment=comment,
    )
    if registration_id is None:
        return _render_event(event, error=message, status=400)

    flash(message, "success")
    return redirect(url_for("public.cabinet"))


@public_bp.get("/cabinet")
@security.login_required
def cabinet():
    registrations = services.my_registrations(g.user["id"])
    return render_template("cabinet.html", registrations=registrations)


@public_bp.post("/cabinet/registrations/<dbid:registration_id>/cancel")
@security.login_required
def cancel(registration_id: int):
    if security.rate_limit_exceeded(f"cancel:user:{g.user['id']}", 20, 3600):
        return render_template("errors/429.html"), 429
    ok, message = services.cancel_registration(g.user["id"], registration_id)
    flash(message, "success" if ok else "error")
    return redirect(url_for("public.cabinet"))


@public_bp.get("/robots.txt")
def robots():
    body = (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /admin\n"
        "Disallow: /cabinet\n"
        "Disallow: /api/\n"
    )
    return Response(body, mimetype="text/plain; charset=utf-8")
