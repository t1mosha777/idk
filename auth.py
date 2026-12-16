"""Аутентификация: вход, регистрация и выход."""
from __future__ import annotations

from flask import (
    Blueprint,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

import config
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
    login = security.normalize_login(form.get("login") or form.get("email") or form.get("username"))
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
            login_error="Неверный логин или пароль.",
        )

    if security.login_ip_limited(ip):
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

    if security.login_failures_limited(ip, login):
        return render_template("errors/429.html"), 429
    if not security.authenticate(login, password, "web"):
        return _render_auth(
            next_url=next_url,
            login_error="Неверный логин или пароль.",
        )

    target = next_url or _login_redirect(g.user)
    return redirect(target)


@auth_bp.post("/register")
def register_post():
    form = request.form
    ip = security.client_ip()
    name = security.clean_text(form.get("name"), limit=80)
    username = security.normalize_username(form.get("username"))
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
        flash("Регистрация принята.", "success")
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
    elif not username:
        error = "Имя пользователя должно содержать от 3 до 32 латинских букв, цифр, дефисов или подчёркиваний и начинаться с буквы или цифры."
    elif password != password2:
        error = "Пароли не совпадают."
    else:
        error = security.validate_password(password)

    if error is not None:
        return _render_auth(active_panel="register", register_error=error), 400

    if not security.register_visitor(username, name, password):
        return _render_auth(
            active_panel="register", register_error="Это имя пользователя уже занято.",
        ), 409
    flash("Аккаунт создан. Добро пожаловать!", "success")
    return redirect(url_for("public.cabinet"))


@auth_bp.post("/logout")
def logout():
    user = g.get("user")
    if user:
        security.audit(user, "logout")
    security.destroy_session()
    flash("Вы вышли из аккаунта.", "info")
    return redirect(url_for("public.index"))
