"""Точка входа приложения «Вектор».

Запуск:  python app.py
Адрес:   http://127.0.0.1:5000
"""
from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import unquote, unquote_to_bytes, urlsplit

from flask import Flask, Response, abort, g, jsonify, redirect, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.routing import IntegerConverter, ValidationError

import config
import db
import security
import services
from api import api_bp
from admin import admin_bp
from admin_passkey import passkey_bp, PASSKEY_ENTRY_POINTS
from auth import auth_bp
from public import public_bp


def _hide_server_version() -> None:
    """Не показываем версию Werkzeug/Python в заголовке Server (CWE-497).

    app.run() использует встроенный сервер Werkzeug, поэтому переопределяем
    version_string у его обработчика. За waitress/gunicorn заголовок и так
    не содержит версии.
    """
    try:
        from werkzeug.serving import WSGIRequestHandler
    except ImportError:  # pragma: no cover
        return
    WSGIRequestHandler.version_string = lambda self: "Vector"


_hide_server_version()


class DatabaseIdConverter(IntegerConverter):
    regex = r"[0-9]{1,19}"

    def to_python(self, value):
        number = super().to_python(value)
        if not 1 <= number <= db.MAX_ID:
            raise ValidationError()
        return number


_HOST_PATTERN = re.compile(r"(?:[a-z0-9.-]+|\[[0-9a-f:]+\])(?::[0-9]{1,5})?", re.I | re.ASCII)


def create_app() -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.url_map.converters["dbid"] = DatabaseIdConverter
    app.config.update(
        DEBUG=False,
        SECRET_KEY=config.SECRET_KEY,
        MAX_CONTENT_LENGTH=config.MAX_CONTENT_LENGTH,
        MAX_FORM_PARTS=32,
        JSON_SORT_KEYS=False,
        TEMPLATES_AUTO_RELOAD=not config.TESTING,
        SEND_FILE_MAX_AGE_DEFAULT=3600,
        # Служебная cookie Flask (flash-сообщения) не должна уходить в
        # кросс-сайтовые запросы. Основная сессия vector_sid настраивается
        # отдельно в security.attach_session_cookie().
        SESSION_COOKIE_NAME="vector_flash",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=config.SECURE_COOKIES,
    )
    try:
        app.json.ensure_ascii = False
    except AttributeError:  # pragma: no cover
        app.config["JSON_AS_ASCII"] = False

    db.init_db()

    app.register_blueprint(public_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(passkey_bp)

    register_hooks(app)
    register_context(app)
    register_errors(app)
    if config.TRUST_PROXY:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    dispatch = app.wsgi_app

    def validate_host(environ, start_response):
        host = environ.get("HTTP_HOST", "")
        if len(host) <= 260 and _HOST_PATTERN.fullmatch(host):
            try:
                authority = urlsplit(f"//{host}")
                trusted = authority.hostname in config.TRUSTED_HOSTS and authority.port != 0
            except ValueError:
                trusted = False
            if trusted:
                return dispatch(environ, start_response)
        return Response("Bad Request", status=400, headers={"Cache-Control": "no-store"})(
            environ, start_response
        )

    app.wsgi_app = validate_host

    with app.app_context():
        db.prune_sessions()

    return app


# --------------------------------------------------------------------------
# Хуки запроса
# --------------------------------------------------------------------------

def register_hooks(app: Flask) -> None:
    @app.before_request
    def guard() -> object | None:
        path = request.path.rstrip("/").lower()
        admin_path = (
            path == "/admin" or path.startswith("/admin/")
            or path == "/api/admin" or path.startswith("/api/admin/")
        )
        passkey_entry = request.endpoint in PASSKEY_ENTRY_POINTS
        if passkey_entry and not config.ADMIN_PASSKEY_ORIGIN:
            abort(404)
        if admin_path and not security.admin_channel():
            abort(404)

        decoded_path = unquote(request.path)
        if "\x00" in decoded_path or b"\x00" in unquote_to_bytes(request.query_string):
            abort(400)

        if config.FORCE_HTTPS and not request.is_secure:
            return redirect(request.url.replace("http://", "https://", 1), code=308)

        if request.method in {"TRACE", "TRACK"}:
            security.record_event("forbidden_method", "warning", request.method, throttle=True)
            return render_template("errors/400.html"), 405

        if request.content_length is not None and request.content_length > config.MAX_CONTENT_LENGTH:
            abort(413)
        if request.endpoint in {"static", "api.health", "public.robots"}:
            return None

        ip = security.client_ip()
        if not security.rate_limit(f"requests:ip:{ip}", 240, 60):
            abort(429)

        ban = security.active_ban(ip)
        if ban is not None:
            security.record_event(
                "ban_hit", "warning", "Запрос от заблокированного IP", ip=ip, throttle=True
            )
            return security.ban_response(ban)

        path = decoded_path.rstrip("/").lower() or "/"
        if path in security.TRAP_PATHS or any(
            path.startswith(prefix) for prefix in security.TRAP_PREFIXES
        ):
            return security.trap_response(ip, path)

        flagged = security.inspect_request(ip)
        if flagged is not None:
            if request.path.startswith("/api/"):
                return jsonify(
                    {"error": {"code": "blocked", "message": "Запрос заблокирован системой безопасности"}}
                ), 400
            return render_template("errors/400.html"), 400

        if request.url_rule is None:
            return None
        security.ensure_session()

        if admin_path and not passkey_entry and request.endpoint != "auth.admin_login":
            denied = security.admin_denial()
            if denied is not None:
                return denied

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not security.origin_valid() or not security.csrf_valid():
                security.add_score(ip, 20, "csrf_failure")
                security.record_event(
                    "csrf_failure",
                    "warning",
                    f"origin={request.headers.get('Origin', '-')}",
                    throttle=True,
                )
                if request.path.startswith("/api/"):
                    return jsonify(
                        {"error": {"code": "csrf_failed", "message": "Недействительный CSRF-токен"}}
                    ), 403
                return render_template("errors/403.html"), 403
        services.expire_reservations()
        return None

    @app.after_request
    def harden(response):
        response = security.attach_session_cookie(response)
        headers = {
            "Content-Security-Policy": (
                "default-src 'self'; base-uri 'none'; object-src 'none'; "
                "frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; "
                "script-src 'self'; style-src 'self'; font-src 'self'; "
                "connect-src 'self'; manifest-src 'self'"
            ),
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
            "X-Permitted-Cross-Domain-Policies": "none",
        }
        for name, value in headers.items():
            response.headers.setdefault(name, value)
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        elif request.endpoint not in {"static"}:
            response.headers.setdefault("Cache-Control", "no-store, max-age=0")
        if request.path.startswith(("/admin", "/cabinet", "/api/")):
            response.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    @app.teardown_appcontext
    def close(_exc):
        db.close_db()


def register_context(app: Flask) -> None:
    app.add_template_filter(security.unusual_text)
    @app.context_processor
    def inject_globals():
        user = g.get("user")
        return {
            "current_user": user,
            "csrf_token": security.current_csrf(),
            "form_token": security.make_form_token(),
            "pow_difficulty": config.POW_DIFFICULTY,
            "app_name": config.APP_NAME,
            "current_year": datetime.now().year,
            "status_labels": services.STATUS_LABELS,
            "canary_token": "" if config.PUBLIC_DEPLOYMENT else config.CANARY_TOKEN,
            "request_path": request.path,
        }

    @app.template_filter("dt")
    def format_datetime(value):
        try:
            return datetime.fromtimestamp(int(value)).strftime("%d.%m.%Y, %H:%M")
        except (TypeError, ValueError, OSError):
            return "—"

    @app.template_filter("iso")
    def iso_datetime(value):
        """ISO 8601 вместо «сырой» Unix-эпохи в атрибуте datetime."""
        try:
            return datetime.fromtimestamp(int(value)).isoformat()
        except (TypeError, ValueError, OSError):
            return ""

    @app.template_filter("plural")
    def plural(value, one, few, many):
        try:
            number = abs(int(value))
        except (TypeError, ValueError):
            return many
        if number % 10 == 1 and number % 100 != 11:
            return one
        if 2 <= number % 10 <= 4 and not 12 <= number % 100 <= 14:
            return few
        return many


def register_errors(app: Flask) -> None:
    def wants_json() -> bool:
        return request.path.startswith("/api/") or "application/json" in request.headers.get(
            "Accept", ""
        )

    def json_error(code: str, message: str, status: int):
        response = jsonify({"error": {"code": code, "message": message}})
        response.status_code = status
        return response

    @app.errorhandler(400)
    def bad_request(_error):
        if wants_json():
            return json_error("bad_request", "Некорректный запрос", 400)
        return render_template("errors/400.html"), 400

    @app.errorhandler(403)
    def forbidden(_error):
        if wants_json():
            return json_error("forbidden", "Доступ запрещён", 403)
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(_error):
        if wants_json():
            return json_error("not_found", "Не найдено", 404)
        return render_template("errors/404.html"), 404

    @app.errorhandler(405)
    def method_not_allowed(_error):
        if wants_json():
            return json_error("method_not_allowed", "Метод не поддерживается", 405)
        return render_template("errors/400.html"), 405

    @app.errorhandler(413)
    def too_large(_error):
        if wants_json():
            return json_error("payload_too_large", "Слишком большой запрос", 413)
        return render_template("errors/400.html"), 413

    @app.errorhandler(429)
    def too_many(_error):
        if wants_json():
            return json_error("rate_limited", "Слишком много запросов", 429)
        return render_template("errors/429.html"), 429

    @app.errorhandler(500)
    def server_error(_error):
        if wants_json():
            return json_error("internal_error", "Внутренняя ошибка", 500)
        return render_template("errors/500.html"), 500


app = create_app()


if __name__ == "__main__":
    app.run(
        host=config.HOST,
        port=config.PORT,
        debug=False,
        threaded=True,
        use_reloader=False,
    )
