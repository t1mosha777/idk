"""Аутентификация: вход, регистрация и выход."""
from __future__ import annotations

import time

from flask import (
    Blueprint,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

import db
import config
import email_verification
import security
from admin_passkey import setup_open


auth_bp = Blueprint("auth", __name__)


def _login_redirect(user: dict | None) -> str:
    if user and user.get("role") == "admin":
        return url_for("admin.dashboard")
    return url_for("public.cabinet")


def _render_auth(**overrides):
    values = {
        "next_url": "",
        "login_error": None,
        "register_error": None,
        "active_panel": "login",
    }
    values.update(overrides)
    # В HTML попадает только подписанный токен, а не исходный путь из запроса.
    values["next_token"] = security.encode_next(values.get("next_url") or "")
    return render_template("login.html", **values)


@auth_bp.get("/login")
def login():
    if g.get("user"):
        return redirect(_login_redirect(g.user))
    return _render_auth(next_url=security.safe_next(request.args.get("next")))


@auth_bp.get("/admin/login")
def admin_login():
    if config.ADMIN_PASSKEY_ORIGIN:
        if g.get("user") and g.user["role"] == "admin":
            return redirect(url_for("admin.dashboard"))
        return render_template("admin/passkey.html", setup_open=setup_open())
    return redirect(url_for("auth.login", next="/admin"))


@auth_bp.post("/login")
def login_post():
    form = request.form
    ip = security.client_ip()
    email = security.normalize_email(form.get("email"))
    password = form.get("password") or ""
    next_url = security.decode_next(form.get("next"))

    # Ловушка для ботов: скрытое поле, которого не видит человек.
    honey = security.honeypot_filled(form)
    if honey and config.PUBLIC_DEPLOYMENT:
        security.record_event("honeypot_login", "info", f"field={honey}", ip=ip, throttle=True)
    elif honey:
        security.add_score(ip, 50, f"honeypot login: {honey}")
        security.record_event("honeypot_login", "critical", f"field={honey}", ip=ip)
        return _render_auth(
            next_url=next_url,
            login_error="Неверный e-mail или пароль.",
        )

    if security.login_rate_limited(ip, email):
        return render_template("errors/429.html"), 429

    form_state = security.check_form_token(form.get("form_token"))
    if form_state != "ok":
        security.add_score(ip, 25, f"form_token_{form_state}")
        return _render_auth(
            next_url=next_url,
            login_error="Форма устарела. Обновите страницу и попробуйте снова.",
        ), 400

    pow_ok, pow_reason = security.verify_pow(form.get("pow_token"), "login")
    if not pow_ok:
        if pow_reason in {"bad_signature", "replayed", "wrong_solution", "context_mismatch"}:
            security.add_score(ip, 20, f"pow_{pow_reason}")
        return _render_auth(
            next_url=next_url,
            login_error="Проверка браузера не пройдена. Обновите страницу и повторите попытку.",
        ), 400

    if not security.authenticate(email, password, "web"):
        return _render_auth(
            next_url=next_url,
            login_error="Неверный e-mail или пароль.",
        )

    target = next_url or _login_redirect(g.user)
    return redirect(target)


@auth_bp.post("/register")
def register_post():
    form = request.form
    ip = security.client_ip()
    name = security.clean_text(form.get("name"), limit=80)
    email = security.normalize_email(form.get("email"))
    password = form.get("password") or ""
    password2 = form.get("password2") or ""
    error: str | None = None

    honey = security.honeypot_filled(form)
    if honey and config.PUBLIC_DEPLOYMENT:
        security.record_event("honeypot_register", "info", f"field={honey}", ip=ip, throttle=True)
    elif honey:
        security.add_score(ip, 50, f"honeypot register: {honey}")
        security.record_event("honeypot_register", "critical", f"field={honey}", ip=ip)
        # Бот видит правдоподобный «успех», но ничего не создаётся.
        flash("Регистрация принята. Проверьте почту для подтверждения.", "success")
        return redirect(url_for("auth.login"))

    if security.rate_limit_exceeded(f"register:ip:{ip}", 6, 3600):
        return render_template("errors/429.html"), 429

    form_state = security.check_form_token(form.get("form_token"))
    if form_state != "ok":
        security.add_score(ip, 25, f"form_token_{form_state}")
        return _render_auth(
            active_panel="register",
            register_error="Форма устарела. Обновите страницу.",
        ), 400

    pow_ok, pow_reason = security.verify_pow(form.get("pow_token"), "register")
    if not pow_ok:
        if pow_reason in {"bad_signature", "replayed", "wrong_solution", "context_mismatch"}:
            security.add_score(ip, 20, f"pow_{pow_reason}")
        return _render_auth(
            active_panel="register",
            register_error="Проверка браузера не пройдена. Обновите страницу.",
        ), 400

    if len(name) < 2:
        error = "Укажите имя (не короче 2 символов)."
    elif not security.validate_email(email):
        error = "Укажите корректный e-mail."
    elif password != password2:
        error = "Пароли не совпадают."
    else:
        error = security.validate_password(password)

    if error is None and not config.PUBLIC_DEPLOYMENT and db.query_one("SELECT id FROM users WHERE email = ?", (email,)):
        error = "Не удалось создать аккаунт. Возможно, e-mail уже используется — попробуйте войти."

    if error is not None:
        return _render_auth(
            active_panel="register",
            register_error=error,
        ), 400

    if config.PUBLIC_DEPLOYMENT:
        if not email_verification.begin(email, name, password):
            return _render_auth(
                active_panel="register", register_error="Отправка письма временно недоступна.",
            ), 503
        return redirect(url_for("auth.verify_email"))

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
        return _render_auth(
            active_panel="register",
            register_error="Не удалось создать аккаунт. Попробуйте войти или использовать другой e-mail.",
        ), 409
    user_id = int(user["id"])
    security.rotate_session(user_id)
    security.audit(g.user, "register", f"user={user_id}", email)
    flash("Аккаунт создан. Добро пожаловать!", "success")
    return redirect(url_for("public.cabinet"))


@auth_bp.route("/verify-email", methods=["GET", "POST"])
def verify_email():
    if not config.PUBLIC_DEPLOYMENT:
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        if email_verification.confirm(request.form.get("code", "")):
            return redirect(url_for("public.cabinet"))
        return render_template("verify_email.html", invalid=True), 400
    return render_template("verify_email.html")


@auth_bp.post("/logout")
def logout():
    user = g.get("user")
    if user:
        security.audit(user, "logout")
    security.destroy_session()
    flash("Вы вышли из аккаунта.", "info")
    return redirect(url_for("public.index"))
