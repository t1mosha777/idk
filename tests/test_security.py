"""Тесты безопасности и основного сценария.

Запуск:
    python -m unittest discover -s tests -v
"""
from __future__ import annotations

import os
import hashlib
import json
import re
import secrets
import sqlite3
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from flask import g
import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import bytes_to_base64url

# Важно: настройки должны быть выставлены до импорта config/app.
os.environ["TESTING"] = "1"
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="vector-test-")
os.environ["SECRET_KEY"] = secrets.token_hex(48)
os.environ["DATA_ENCRYPTION_KEY"] = secrets.token_hex(32)
os.environ["FORM_MIN_SECONDS"] = "0"
os.environ["BAN_ENFORCE_LOOPBACK"] = "1"
os.environ["POW_DIFFICULTY"] = "2"

import config  # noqa: E402
import db  # noqa: E402
import privacy  # noqa: E402
import security  # noqa: E402
import services  # noqa: E402
from app import app, create_app  # noqa: E402
from manage import create_admin, reset_demo_passwords, seed  # noqa: E402


ADMIN_EMAIL = "admin@test.local"
ADMIN_PASSWORD = "Test1_" + secrets.token_urlsafe(24)
USER_EMAIL = "user@test.local"
USER_PASSWORD = "Test1_" + secrets.token_urlsafe(24)
INVALID_PASSWORD = secrets.token_urlsafe(24)


def make_user(email: str, password: str, name: str, role: str = "user") -> int:
    row = db.create_user(email, name, security.hash_password(password), int(time.time()), role=role)
    return int(row["id"])


class SecurityTestCase(unittest.TestCase):
    _ip_counter = 10

    @classmethod
    def setUpClass(cls) -> None:
        with app.app_context():
            cls.admin_id = make_user(ADMIN_EMAIL, ADMIN_PASSWORD, "Админ", "admin")
            cls.user_id = make_user(USER_EMAIL, USER_PASSWORD, "Тестовый посетитель")
            cls.other_id = make_user("other@test.local", "OtherTest_2026", "Другой посетитель")
            cls.event_id = services.create_event(
                {
                    "title": "Тестовое событие",
                    "category": "Лекции",
                    "summary": "Короткое описание тестового события",
                    "description": "Достаточно длинное описание тестового события для валидации.",
                    "starts_at": int(time.time()) + 86400,
                    "venue": "Тестовая площадка",
                    "address": "ул. Тестовая, 1",
                    "price": 0,
                    "capacity": 20,
                    "poster": "aurora",
                    "is_published": True,
                }
            )
            cls.api_event_id = services.create_event(
                {
                    "title": "Событие для API",
                    "category": "Кино",
                    "summary": "Второе тестовое событие для проверки API",
                    "description": "Описание второго тестового события, достаточно длинное.",
                    "starts_at": int(time.time()) + 172800,
                    "venue": "Тестовая площадка",
                    "address": "ул. Тестовая, 2",
                    "price": 100,
                    "capacity": 30,
                    "poster": "ocean",
                    "is_published": True,
                }
            )
            now = int(time.time())
            db.execute(
                """
                INSERT INTO registrations (event_id, user_id, visitor_name, email, phone,
                                           seats, comment, status, admin_note, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?,
                        1, '', 'new', '', ?, ?)
                """,
                (cls.event_id, cls.other_id, privacy.encrypt("Другой посетитель"),
                 privacy.encrypt("other@test.local"), privacy.encrypt("+7 900 000-00-01"), now, now),
            )

    def setUp(self) -> None:
        self.client = app.test_client()
        SecurityTestCase._ip_counter += 1
        self.set_ip(f"203.0.113.{SecurityTestCase._ip_counter}")
        with security._rate_lock:
            security._rate_hits.clear()

    def tearDown(self) -> None:
        with app.app_context():
            db.execute(
                "UPDATE users SET failed_logins = 0, locked_until = 0 WHERE email_lookup = ?",
                (privacy.lookup("email", USER_EMAIL),),
            )

    # --- helpers ---------------------------------------------------------

    def set_ip(self, ip: str) -> None:
        self.client.environ_base["REMOTE_ADDR"] = ip

    def csrf(self, client=None) -> str:
        client = client or self.client
        return client.get("/api/session").get_json()["csrf_token"]

    def pow_token(self, client=None, *, action: str = "") -> str:
        client = client or self.client
        challenge = client.get("/api/pow", query_string={"action": action}).get_json()
        return security.solve_pow(challenge["token"], challenge["difficulty"])

    def login(self, email: str = USER_EMAIL, password: str = USER_PASSWORD, client=None):
        client = client or self.client
        return client.post(
            "/login",
            data={
                "csrf_token": self.csrf(client),
                "form_token": security.make_form_token(),
                "pow_token": self.pow_token(client, action="login"),
                "email": email,
                "password": password,
                "next": "",
                "website": "",
            },
            follow_redirects=False,
        )

    @property
    def _event_slug(self) -> str:
        with app.app_context():
            row = db.query_one("SELECT slug FROM events WHERE id = ?", (self.event_id,))
            return row["slug"]

    @property
    def _api_event_slug(self) -> str:
        with app.app_context():
            row = db.query_one("SELECT slug FROM events WHERE id = ?", (self.api_event_id,))
            return row["slug"]

    # --- public ----------------------------------------------------------

    def test_public_pages_render(self) -> None:
        for path in ["/", "/events", f"/events/{self._event_slug}", "/login", "/robots.txt"]:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_login_page_contains_both_forms(self) -> None:
        page = self.client.get("/login").get_data(as_text=True)
        self.assertIn('name="password2"', page)
        self.assertIn("Регистрация", page)
        self.assertIn("Вход", page)

    def test_security_headers(self) -> None:
        response = self.client.get("/")
        csp = response.headers["Content-Security-Policy"]
        self.assertIn("default-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertEqual(response.headers["Cross-Origin-Opener-Policy"], "same-origin")

    def test_server_header_has_no_version(self) -> None:
        from werkzeug.serving import WSGIRequestHandler

        self.assertEqual(WSGIRequestHandler.version_string(None), "Vector")

    def test_no_unix_timestamp_in_html(self) -> None:
        for path in ["/", "/events", "/login", f"/events/{self._event_slug}"]:
            with self.subTest(path=path):
                page = self.client.get(path).get_data(as_text=True)
                self.assertIsNone(re.search(r"\b1[0-9]{9}\b", page))

    def test_form_token_hides_timestamp_and_roundtrips(self) -> None:
        token = security.make_form_token()
        self.assertIsNone(re.search(r"\b1[0-9]{9}\b", token))
        self.assertEqual(security.check_form_token(token), "ok")
        self.assertEqual(security.check_form_token(token + "x"), "bad")

    def test_signed_tokens_reject_non_ascii(self) -> None:
        self.assertEqual(security.check_form_token(f"{'é' * 7}.{'0' * 32}"), "bad")
        self.assertEqual(security.decode_next(f"é.{'0' * 16}"), "")
        self.assertEqual(security.verify_pow(f"é.{'0' * 32}.0", "login"), (False, "bad_signature"))

    def test_next_is_signed_and_not_reflected(self) -> None:
        page = self.client.get("/login?next=/events/secret-slug").get_data(as_text=True)
        self.assertNotIn("/events/secret-slug", page)

        token = security.encode_next("/cabinet")
        self.assertNotIn("/cabinet", token)
        self.assertEqual(security.decode_next(token), "/cabinet")
        tampered = token[:-1] + ("0" if token[-1] != "0" else "1")
        self.assertEqual(security.decode_next(tampered), "")
        self.assertEqual(security.decode_next("//evil.example"), "")
        self.assertEqual(security.decode_next("/cabinet"), "")
        self.assertEqual(security.encode_next("https://evil.example"), "")

    def test_cookie_attributes(self) -> None:
        response = self.client.post(
            "/register",
            data={
                "csrf_token": self.csrf(),
                "form_token": security.make_form_token(),
                "pow_token": self.pow_token(),
                "name": "Cookie Тест",
                "username": "cookie_test",
                "password": USER_PASSWORD,
                "password2": USER_PASSWORD,
                "website": "",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        cookies = {header.split("=", 1)[0]: header for header in response.headers.getlist("Set-Cookie")}
        for name in ("vector_sid", "vector_flash"):
            self.assertIn("SameSite=Lax", cookies[name])
            self.assertIn("HttpOnly", cookies[name])

    def test_trace_method_rejected(self) -> None:
        self.assertEqual(self.client.open("/", method="TRACE").status_code, 405)

    def test_invalid_host_is_rejected_before_application(self) -> None:
        for host in ("a" * 2048, "unlisted.example", "localhost:65536"):
            with self.subTest(length=len(host)):
                response = self.client.get(f"/events/{self._event_slug}", headers={"Host": host})
                self.assertEqual(response.status_code, 400)
                self.assertNotIn("Set-Cookie", response.headers)
        self.assertEqual(self.client.get("/events", base_url="http://[::1]:5000").status_code, 200)

    def test_proxy_https_and_secure_cookies(self) -> None:
        with patch.multiple(config, TRUST_PROXY=True, FORCE_HTTPS=True, SECURE_COOKIES=True):
            proxied = create_app().test_client()
            redirect_response = proxied.get("/api/health")
            self.assertEqual(redirect_response.status_code, 308)
            self.assertNotIn("Strict-Transport-Security", redirect_response.headers)
            headers = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "unlisted.example"}
            session = proxied.get("/api/session", headers=headers)
            self.assertIsNotNone(session.get_json())
            self.assertIn("Secure", session.headers["Set-Cookie"])
            self.assertIn("Strict-Transport-Security", session.headers)

    def test_oversized_body_returns_413(self) -> None:
        response = self.client.post(
            "/api/auth/login", data=b" " * (config.MAX_CONTENT_LENGTH + 1),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 413)

    # --- auth ------------------------------------------------------------

    def test_admin_requires_role(self) -> None:
        self.assertEqual(self.client.get("/admin").status_code, 302)
        self.login()
        self.assertEqual(self.client.get("/admin").status_code, 403)

    def test_all_admin_routes_reject_guests(self) -> None:
        for rule in app.url_map.iter_rules():
            if rule.endpoint.startswith("admin_passkey."):
                continue  # These endpoints establish the admin session and have separate tests.
            path = re.sub(r"<[^>]+>", "1", rule.rule)
            if not path.startswith(("/admin", "/api/admin")):
                continue
            for method in rule.methods - {"OPTIONS", "HEAD"}:
                with self.subTest(path=path, method=method):
                    response = self.client.open(path, method=method)
                    if path.startswith("/api/"):
                        self.assertEqual(response.status_code, 401)
                    else:
                        self.assertEqual(response.status_code, 302)
                        self.assertTrue(response.location.startswith("/login"))

    def test_admin_write_still_requires_csrf(self) -> None:
        self.assertEqual(self.login(ADMIN_EMAIL, ADMIN_PASSWORD).status_code, 302)
        self.assertEqual(self.client.patch("/api/admin/registrations/1", json={"status": "confirmed"}).status_code, 403)

    def test_wsgi_factory_defaults_to_debug_off(self) -> None:
        with patch.dict(os.environ, {"FLASK_DEBUG": "1"}):
            self.assertFalse(create_app().debug)

    def test_csrf_is_required(self) -> None:
        response = self.client.post(
            "/login", data={"email": USER_EMAIL, "password": USER_PASSWORD}
        )
        self.assertEqual(response.status_code, 403)

    def test_invalid_origin_and_non_ascii_csrf_return_403(self) -> None:
        token = self.csrf()
        for headers in [
            {"Origin": "null", "X-CSRF-Token": token},
            {"Origin": "https://localhost", "X-CSRF-Token": token},
            {"X-CSRF-Token": "é" * len(token)},
        ]:
            with self.subTest(headers=tuple(headers)):
                response = self.client.post("/api/auth/login", json={}, headers=headers)
                self.assertEqual(response.status_code, 403)

    def test_login_success(self) -> None:
        response = self.login()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/cabinet").status_code, 200)

    def test_web_registration_flow(self) -> None:
        response = self.client.post(
            "/register",
            data={
                "csrf_token": self.csrf(),
                "form_token": security.make_form_token(),
                "pow_token": self.pow_token(),
                "name": "Новый посетитель",
                "username": "new_visitor",
                "password": USER_PASSWORD,
                "password2": USER_PASSWORD,
                "website": "",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/cabinet").status_code, 200)

    def test_failed_logins_limit_only_the_source_and_are_shared_with_api(self) -> None:
        with patch.object(config, "PUBLIC_DEPLOYMENT", True):
            for _ in range(8):
                response = self.login(password=INVALID_PASSWORD)
                self.assertEqual(response.status_code, 200)
                self.assertIn("Неверный логин или пароль.", response.get_data(as_text=True))

            response = self.client.post(
                "/api/auth/login",
                json={
                    "email": USER_EMAIL,
                    "password": INVALID_PASSWORD,
                    "pow_token": self.pow_token(action="login"),
                },
                headers={"X-CSRF-Token": self.csrf()},
            )
            self.assertEqual(response.status_code, 429)

            other_client = app.test_client()
            other_client.environ_base["REMOTE_ADDR"] = "198.51.100.96"
            self.assertEqual(self.login(client=other_client).status_code, 302)

    def test_successful_logins_only_count_toward_the_ip_limit(self) -> None:
        for _ in range(15):
            self.assertEqual(self.login().status_code, 302)
        self.assertEqual(self.login().status_code, 429)

    def test_promoting_user_revokes_previous_session(self) -> None:
        email = "promote@test.local"
        with app.app_context():
            make_user(email, USER_PASSWORD, "Тестовый посетитель")
        self.assertEqual(self.login(email=email).status_code, 302)
        with app.app_context(), patch("builtins.print"):
            create_admin(email, ADMIN_PASSWORD, "Админ")
        self.assertEqual(self.client.get("/api/admin/registrations").status_code, 401)
        self.assertEqual(self.login(email=email, password=ADMIN_PASSWORD).status_code, 302)
        self.assertEqual(self.client.get("/api/admin/registrations").status_code, 200)

    # --- PoW -------------------------------------------------------------

    def test_pow_cannot_be_replayed(self) -> None:
        token = self.csrf()
        solution = self.pow_token()
        first = self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "form_token": security.make_form_token(),
                "pow_token": solution,
                "email": USER_EMAIL,
                "password": INVALID_PASSWORD,
                "website": "",
            },
        )
        self.assertEqual(first.status_code, 200)
        second = self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "form_token": security.make_form_token(),
                "pow_token": solution,
                "email": USER_EMAIL,
                "password": INVALID_PASSWORD,
                "website": "",
            },
        )
        self.assertEqual(second.status_code, 400)

    def test_pow_has_one_winner_across_threads(self) -> None:
        solution = self.pow_token()
        token_hash = security.sha256_hex(self.client.get_cookie(config.SESSION_COOKIE).value)

        def verify(_attempt):
            with app.app_context():
                g.session = {"token_hash": token_hash}
                return security.verify_pow(solution, "login")

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(verify, range(2)))
        self.assertCountEqual(results, [(True, "ok"), (False, "replayed")])

    def test_public_proof_is_bound_to_session_and_action(self) -> None:
        with patch.object(config, "PUBLIC_DEPLOYMENT", True):
            self.assertEqual(self.client.get("/api/pow").status_code, 400)
            proof = self.pow_token(action="login")
            other = app.test_client()
            other.environ_base["REMOTE_ADDR"] = "198.51.100.96"
            body = {"email": USER_EMAIL, "password": USER_PASSWORD, "pow_token": proof}
            status = other.post("/api/auth/login", json=body, headers={"X-CSRF-Token": self.csrf(other)})
            self.assertEqual(status.status_code, 400)
            headers = {"X-CSRF-Token": self.csrf()}
            status = self.client.post("/api/auth/register", json=body, headers=headers)
            self.assertEqual(status.status_code, 400)
            status = self.client.post("/api/auth/login", json=body, headers=headers)
            self.assertEqual(status.status_code, 200)

    def test_public_trap_records_event_without_banning_address(self) -> None:
        with patch.object(config, "PUBLIC_DEPLOYMENT", True):
            self.assertEqual(self.client.get("/server-backup.zip").status_code, 404)
            self.assertEqual(self.client.get("/events").status_code, 200)
        with app.app_context():
            ip = privacy.encrypt_ip(self.client.environ_base["REMOTE_ADDR"])
            path = db.query_one("SELECT path FROM security_events WHERE kind = 'trap_path' AND ip = ?", (ip,))
            self.assertEqual(path["path"], "/server-backup.zip")
            self.assertIsNone(db.query_one("SELECT ip FROM bans WHERE ip = ?", (ip,)))

    def test_public_login_accepts_valid_credentials_with_autofilled_honeypot(self) -> None:
        with patch.object(config, "PUBLIC_DEPLOYMENT", True):
            token = self.csrf()
            proof = self.pow_token(action="login")
            response = self.client.post("/login", data={
                "csrf_token": token, "pow_token": proof, "form_token": security.make_form_token(),
                "email": USER_EMAIL, "password": USER_PASSWORD, "company_url": "https://example.test/",
            })
            self.assertEqual(response.status_code, 302)
            self.assertTrue(self.client.get("/api/session").get_json()["authenticated"])

    def test_invisible_character_is_a_warning_in_text_and_invalid_in_email(self) -> None:
        self.assertTrue(security.unusual_text("Имя\u200b"))
        self.assertFalse(security.unusual_text("Обычный комментарий"))
        self.assertEqual(security.normalize_email("mar\u212a@example.test"), "")
        self.assertEqual(security.normalize_email("  Name@Example.Test  "), "name@example.test")

    def test_security_database_failure_is_logged_without_error_details(self) -> None:
        with app.test_request_context("/"), patch.object(
            db, "execute", side_effect=sqlite3.OperationalError("private diagnostic detail")
        ), self.assertLogs("security", level="ERROR") as logged:
            security.record_event("test_event")
            security.audit(None, "test_action")
        self.assertEqual(len(logged.output), 2)
        self.assertTrue(all("OperationalError" in message for message in logged.output))
        self.assertTrue(all("private diagnostic detail" not in message for message in logged.output))

    def test_demo_credentials_commands_require_a_terminal(self) -> None:
        with patch("sys.stdout.isatty", return_value=False), patch.object(config, "PUBLIC_DEPLOYMENT", False):
            for command in (seed, reset_demo_passwords):
                with self.subTest(command=command.__name__), self.assertRaisesRegex(SystemExit, "терминале"):
                    command()

    def test_existing_personal_data_is_migrated_without_losing_sessions_or_bookings(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.db"
            email = "Legacy.User@example.test"
            username = "legacy-account"
            name = "Legacy confidential name"
            phone = "+15550123456"
            comment = "Legacy confidential comment"
            token = secrets.token_urlsafe(32)
            password_hash = security.hash_password(USER_PASSWORD)
            now = int(time.time())
            with closing(sqlite3.connect(path)) as old:
                old.executescript(db.SCHEMA)
                old.execute("ALTER TABLE users ADD COLUMN username TEXT")
                old.execute(
                    "INSERT INTO users (id, email, name, password_hash, created_at) VALUES (10, ?, ?, ?, ?)",
                    (email, name, password_hash, now),
                )
                old.execute(
                    "INSERT INTO users (id, email, username, name, password_hash, created_at) VALUES (11, ?, ?, ?, ?, ?)",
                    ("username:" + username, username, name, password_hash, now),
                )
                old.execute(
                    "INSERT INTO events (id, slug, title, category, summary, description, starts_at, venue, created_at) "
                    "VALUES (20, 'legacy-event', 'Event', 'Category', 'Summary', 'Description', ?, 'Venue', ?)",
                    (now + 3600, now),
                )
                old.execute(
                    "INSERT INTO registrations (id, event_id, user_id, visitor_name, email, phone, comment, admin_note, created_at, updated_at) "
                    "VALUES (30, 20, 10, ?, ?, ?, ?, ?, ?, ?)",
                    (name, email, phone, comment, comment, now, now),
                )
                old.execute(
                    "INSERT INTO sessions (token_hash, user_id, csrf_token, ip, user_agent, created_at, last_seen, expires_at) "
                    "VALUES (?, 10, ?, '192.0.2.90', 'Legacy Browser', ?, ?, ?)",
                    (security.sha256_hex(token), secrets.token_urlsafe(32), now, now, now + 3600),
                )
                old.execute(
                    "INSERT INTO login_attempts (ts, ip, email, success, reason) VALUES (?, '192.0.2.90', ?, 1, 'ok')",
                    (now, email),
                )
                old.execute(
                    "INSERT INTO security_events (ts, ip, kind, path, details) VALUES (?, '192.0.2.90', 'test', '/legacy', ?)",
                    (now, email),
                )
                old.execute(
                    "INSERT INTO bans (ip, score, reason, created_at, updated_at) VALUES ('192.0.2.90', 50, ?, ?, ?)",
                    (comment, now, now),
                )
                old.execute(
                    "INSERT INTO audit_log (ts, actor_id, actor_email, action, target, details) VALUES (?, 10, ?, 'test', ?, ?)",
                    (now, email, phone, comment),
                )
                old.commit()

            with patch.object(config, "DATABASE_PATH", str(path)):
                db.init_db()
                with closing(sqlite3.connect(path)) as raw:
                    old_ciphertext = raw.execute("SELECT email FROM users WHERE id = 10").fetchone()[0]
                    self.assertNotEqual(old_ciphertext, email)
                    for table, fields in privacy.FIELDS.items():
                        for row in raw.execute(f"SELECT {', '.join(fields)} FROM {table}"):
                            for field in row:
                                self.assertTrue(not field or field.startswith(("enc:v1:", "ip:v1:")), table)
                db.init_db()
                with closing(sqlite3.connect(path)) as raw:
                    self.assertEqual(raw.execute("SELECT email FROM users WHERE id = 10").fetchone()[0], old_ciphertext)
                backup, = (path.parent / "backups").glob("*.db")
                with closing(sqlite3.connect(backup)) as original:
                    self.assertEqual(original.execute("SELECT email FROM users WHERE id = 10").fetchone()[0], email)
                self.assertNotIn(comment.encode(), path.read_bytes())

                client = app.test_client()
                client.set_cookie(config.SESSION_COOKIE, token)
                client.environ_base["REMOTE_ADDR"] = "192.0.2.91"
                self.assertEqual(client.get("/api/session").get_json()["user"]["email"], email)
                registration = client.get("/api/registrations").get_json()["items"][0]
                self.assertEqual((registration["id"], registration["phone"], registration["comment"], registration["admin_note"]),
                                 (30, phone, comment, comment))
                self.assertEqual(self.login(email=email.lower(), client=client).status_code, 302)
                self.assertEqual(self.login(email=username, client=client).status_code, 302)
                with app.app_context():
                    self.assertEqual(db.query_one("SELECT password_hash FROM users WHERE id = 10")["password_hash"], password_hash)
                    self.assertEqual(db.query_one("SELECT reason FROM bans WHERE ip = ?", (privacy.encrypt_ip("192.0.2.90"),))["reason"], comment)

                with patch.object(config, "DATA_ENCRYPTION_KEY", secrets.token_hex(32)):
                    with self.assertRaisesRegex(RuntimeError, "Неверный ключ"):
                        db.init_db()
                db.init_db()
                with closing(sqlite3.connect(path)) as raw:
                    self.assertEqual(raw.execute("SELECT email FROM users WHERE id = 10").fetchone()[0], old_ciphertext)

    def test_demo_password_reset_revokes_sessions_and_keeps_other_accounts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(config, "DATABASE_PATH", os.path.join(directory, "test.db")), app.app_context():
                db.init_db()
                demo_email = config.DEMO_EMAILS[0]
                user_id = make_user(demo_email, USER_PASSWORD, "Демо")
                admin_id = make_user(ADMIN_EMAIL, ADMIN_PASSWORD, "Админ", "admin")
                db.execute(
                    "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen, expires_at) "
                    "VALUES (?, ?, ?, 1, 1, 2)",
                    ("demo-session", user_id, "csrf"),
                )
                with patch("sys.stdout.isatty", return_value=True), patch("builtins.print") as output:
                    reset_demo_passwords()
                new_password = output.call_args.args[0].removeprefix(demo_email + ": ")
                demo = db.query_one("SELECT password_hash FROM users WHERE id = ?", (user_id,))
                admin = db.query_one("SELECT password_hash FROM users WHERE id = ?", (admin_id,))
                self.assertTrue(security.verify_password(new_password, demo["password_hash"]))
                self.assertFalse(security.verify_password(USER_PASSWORD, demo["password_hash"]))
                self.assertTrue(security.verify_password(ADMIN_PASSWORD, admin["password_hash"]))
                self.assertIsNone(db.query_one("SELECT 1 FROM sessions WHERE user_id = ?", (user_id,)))

    # --- ловушки ---------------------------------------------------------

    def test_honeypot_login_is_flagged(self) -> None:
        self.set_ip("198.51.100.61")
        response = self.client.post(
            "/login",
            data={
                "csrf_token": self.csrf(),
                "form_token": security.make_form_token(),
                "pow_token": self.pow_token(),
                "email": USER_EMAIL,
                "password": USER_PASSWORD,
                "website": "http://spam.example",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Неверный логин или пароль", response.get_data(as_text=True))
        with app.app_context():
            event = db.query_one(
                "SELECT * FROM security_events WHERE kind = 'honeypot_login' ORDER BY id DESC"
            )
            self.assertIsNotNone(event)
            ban = db.query_one("SELECT * FROM bans WHERE ip = ?", (privacy.encrypt_ip("198.51.100.61"),))
            self.assertIsNotNone(ban)
            self.assertGreaterEqual(ban["score"], 50)

    def test_scanner_trap_bans_ip(self) -> None:
        self.set_ip("198.51.100.62")
        response = self.client.get("/wp-login.php")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.client.get("/events").status_code, 403)
        with app.app_context():
            ban = db.query_one("SELECT * FROM bans WHERE ip = ?", (privacy.encrypt_ip("198.51.100.62"),))
            self.assertIsNotNone(ban)
            self.assertGreater(ban["banned_until"], int(time.time()))

    def test_event_listing_ignores_unused_query_parameters(self) -> None:
        self.set_ip("198.51.100.63")
        response = self.client.get("/events?q='%20OR%201=1")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/events").status_code, 200)
        with app.app_context():
            event = db.query_one(
                "SELECT 1 FROM security_events WHERE kind = 'sql_injection_probe' AND ip = ?",
                (privacy.encrypt_ip("198.51.100.63"),),
            )
            self.assertIsNone(event)

    def test_canary_token_triggers_ban(self) -> None:
        self.set_ip("198.51.100.64")
        with patch.object(config, "CANARY_TOKEN", secrets.token_hex(16)):
            response = self.client.get(
                "/api/events", headers={"Authorization": f"Bearer {config.CANARY_TOKEN}"}
            )
        self.assertEqual(response.status_code, 400)
        with app.app_context():
            event = db.query_one(
                "SELECT * FROM security_events WHERE kind = 'canary_triggered' ORDER BY id DESC"
            )
            self.assertIsNotNone(event)

    # --- сценарий бронирования ------------------------------------------

    def _book(self, client=None):
        client = client or self.client
        return client.post(
            f"/events/{self._event_slug}/book",
            data={
                "csrf_token": self.csrf(client),
                "form_token": security.make_form_token(),
                "pow_token": self.pow_token(client),
                "visitor_name": "Тестовый посетитель",
                "phone": "+7 900 123-45-67",
                "seats": "2",
                "comment": "Тестовая заявка",
                "website": "",
            },
            follow_redirects=False,
        )

    def test_booking_and_admin_status_change(self) -> None:
        self.login()
        response = self._book()
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            row = db.query_one(
                "SELECT * FROM registrations WHERE user_id = ? ORDER BY id DESC LIMIT 1",
                (self.user_id,),
            )
            self.assertIsNotNone(row)
            self.assertEqual(row["status"], "new")
            registration_id = row["id"]

        admin_client = app.test_client()
        admin_client.environ_base["REMOTE_ADDR"] = "198.51.100.66"
        self.assertEqual(self.login(ADMIN_EMAIL, ADMIN_PASSWORD, client=admin_client).status_code, 302)
        self.assertEqual(admin_client.get("/admin").status_code, 200)

        response = admin_client.post(
            f"/admin/registrations/{registration_id}/status",
            data={
                "csrf_token": self.csrf(admin_client),
                "status": "confirmed",
                "admin_note": "Подтверждено тестом",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            row = db.query_one("SELECT * FROM registrations WHERE id = ?", (registration_id,))
            self.assertEqual(row["status"], "confirmed")
            self.assertIn("Подтверждено", row["admin_note"])

        page = self.client.get("/cabinet").get_data(as_text=True)
        self.assertIn("Подтверждена", page)

    def test_honeypot_booking_creates_nothing(self) -> None:
        self.login()
        with app.app_context():
            before = db.query_one(
                "SELECT COUNT(*) AS count FROM registrations WHERE user_id = ?", (self.user_id,)
            )["count"]
        response = self.client.post(
            f"/events/{self._event_slug}/book",
            data={
                "csrf_token": self.csrf(),
                "form_token": security.make_form_token(),
                "pow_token": self.pow_token(),
                "visitor_name": "Бот",
                "phone": "+7 900 000-00-00",
                "seats": "1",
                "website": "http://bot.example",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            after = db.query_one(
                "SELECT COUNT(*) AS count FROM registrations WHERE user_id = ?", (self.user_id,)
            )["count"]
        self.assertEqual(before, after)

    def test_idor_cannot_cancel_foreign_registration(self) -> None:
        with app.app_context():
            foreign = db.query_one(
                "SELECT id FROM registrations WHERE user_id <> ? LIMIT 1", (self.user_id,)
            )
            if foreign is None:
                self.skipTest("нет чужой заявки")
            result = services.cancel_registration(self.user_id, foreign["id"])
        self.assertFalse(result[0])

    def test_only_one_concurrent_reopen_can_take_last_seat(self) -> None:
        with app.app_context():
            event = dict(db.query_one("SELECT * FROM events WHERE id = ?", (self.event_id,)))
            event.update(title="Событие с одним местом", capacity=1)
            event_id = services.create_event(event)
            registration_ids = [
                db.execute(
                    "INSERT INTO registrations (event_id, user_id, visitor_name, email, "
                    "status, created_at, updated_at) VALUES (?, ?, ?, ?, 'rejected', 0, 0)",
                    (event_id, user_id, privacy.encrypt("Посетитель"), privacy.encrypt(email)),
                ).lastrowid
                for user_id, email in [(self.user_id, USER_EMAIL), (self.other_id, "other@test.local")]
            ]

        def reopen(registration_id):
            with app.app_context():
                return services.update_registration_status(
                    {"id": self.admin_id, "email": ADMIN_EMAIL}, registration_id, "new", "",
                )[0]

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(reopen, registration_ids), [True, False])

    # --- API -------------------------------------------------------------

    def test_api_requires_csrf_header(self) -> None:
        self.login()
        bet = self.client.post(
            "/api/registrations",
            json={"event_slug": self._api_event_slug, "seats": 1, "phone": "+7 900 111-22-33"},
        )
        self.assertEqual(bet.status_code, 403)

    def test_health_has_no_timestamp(self) -> None:
        response = self.client.get("/api/health")
        self.assertEqual(response.get_json(), {"status": "ok"})
        self.assertNotIn("Set-Cookie", response.headers)

    def test_api_login_requires_pow_and_rotates_cookie(self) -> None:
        token = self.csrf()
        cookie = self.client.get_cookie(config.SESSION_COOKIE)
        headers = {"X-CSRF-Token": token}
        body = {"email": USER_EMAIL, "password": USER_PASSWORD}
        response = self.client.post("/api/auth/login", json=body, headers=headers)
        self.assertEqual(response.get_json()["error"]["code"], "pow_failed")
        body["pow_token"] = self.pow_token()
        response = self.client.post("/api/auth/login", json=body, headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertNotEqual(response.get_json()["csrf_token"], token)
        self.assertNotEqual(self.client.get_cookie(config.SESSION_COOKIE).value, cookie.value)

    def test_api_rejects_ids_outside_sqlite_range(self) -> None:
        self.login()
        response = self.client.post(
            "/api/registrations",
            json={"event_id": 2**63, "phone": "+7 900 111-22-33", "pow_token": self.pow_token()},
            headers={"X-CSRF-Token": self.csrf()},
        )
        self.assertEqual(response.status_code, 400)
        response = self.client.post(f"/api/registrations/{2**63}/cancel")
        self.assertEqual(response.status_code, 404)

    def test_api_registers_a_visitor(self) -> None:
        response = self.client.post(
            "/api/auth/register",
            json={
                "name": "API посетитель", "username": "registration_api",
                "password": USER_PASSWORD, "pow_token": self.pow_token(),
            },
            headers={"X-CSRF-Token": self.csrf()},
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.get_json()["user"]["role"], "user")

    def test_public_username_registration_and_both_login_types(self) -> None:
        username = "Public_Visitor"
        with patch.object(config, "PUBLIC_DEPLOYMENT", True):
            def register(value):
                return self.client.post(
                    "/api/auth/register",
                    json={"name": "Посетитель", "username": value, "password": USER_PASSWORD,
                          "pow_token": self.pow_token(action="register")},
                    headers={"X-CSRF-Token": self.csrf()},
                )

            self.assertEqual(register("someone@example.test").status_code, 400)
            self.assertEqual(register("К").status_code, 400)
            created = register(username)
            self.assertEqual(created.status_code, 201)
            user = created.get_json()["user"]
            self.assertEqual(user["username"], username.lower())
            self.assertIsNone(user["email"])
            self.assertEqual(register(username.lower()).status_code, 409)
            other = app.test_client()
            other.environ_base["REMOTE_ADDR"] = "198.51.100.101"
            sign_in = other.post(
                "/api/auth/login", json={"login": username.upper(), "password": USER_PASSWORD,
                                        "pow_token": self.pow_token(other, action="login")},
                headers={"X-CSRF-Token": self.csrf(other)},
            )
            self.assertEqual(sign_in.status_code, 200)
            self.assertEqual(sign_in.get_json()["user"]["id"], user["id"])
            self.assertEqual(self.login(client=app.test_client()).status_code, 302)
            self.assertEqual(self.client.get("/verify-email").status_code, 404)

    def test_registration_limit_is_shared_between_form_and_api(self) -> None:
        token = self.csrf()
        with patch.object(config, "PUBLIC_DEPLOYMENT", True):
            for _ in range(6):
                response = self.client.post("/register", data={"csrf_token": token})
                self.assertEqual(response.status_code, 400)
            response = self.client.post(
                "/api/auth/register", json={}, headers={"X-CSRF-Token": token},
            )
            self.assertEqual(response.status_code, 429)

    def test_production_public_port_hides_admin_and_does_not_log_in_admin(self) -> None:
        with patch.object(config, "PUBLIC_DEPLOYMENT", True):
            self.assertEqual(self.client.get("/admin").status_code, 404)
            self.assertEqual(self.client.get("/api/admin/security").status_code, 404)
            self.assertEqual(self.login(email=ADMIN_EMAIL, password=ADMIN_PASSWORD).status_code, 200)
            self.assertFalse(self.client.get("/api/session").get_json()["authenticated"])

    def test_public_admin_channel_requires_private_proxy_token(self) -> None:
        token = secrets.token_hex(32)
        private_url = "https://localhost:8443"
        with patch.object(config, "PUBLIC_DEPLOYMENT", True):
            for configured in ("", token):
                with self.subTest(configured=bool(configured)), patch.object(config, "ADMIN_PROXY_TOKEN", configured):
                    response = self.client.get(
                        "/api/admin/security", base_url=private_url,
                        headers={"X-Vector-Admin-Verified": "1"},
                    )
                    self.assertEqual(response.status_code, 404)
            with patch.object(config, "ADMIN_PROXY_TOKEN", token):
                response = self.client.get(
                    "/api/admin/security", base_url=private_url,
                    headers={"X-Vector-Admin-Verified": token},
                )
                self.assertEqual(response.status_code, 401)

    def test_null_in_event_url_is_rejected_before_database_access(self) -> None:
        for path in ("/api/events/event%00slug", "/events/event%00slug", "/api/events?limit=%00"):
            with self.subTest(path=path), patch.object(db, "execute") as execute:
                response = self.client.get(path)
                self.assertEqual(response.status_code, 400)
                execute.assert_not_called()
                if path.startswith("/api/"):
                    self.assertEqual(response.get_json()["error"]["code"], "bad_request")

    def test_pending_reservation_expiry_preserves_confirmed(self) -> None:
        with app.app_context():
            event = dict(db.query_one("SELECT * FROM events WHERE id = ?", (self.event_id,)))
            event["title"] = "Истечение резерва"
            event_id = services.create_event(event)
            for status in ("new", "confirmed"):
                db.execute(
                    "INSERT INTO registrations (event_id, visitor_name, email, status, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, 1, 1)",
                    (event_id, privacy.encrypt("Посетитель"), privacy.encrypt("expiry@test.local"), status),
                )
            with patch.object(config, "PENDING_RESERVATION_TTL", 3600):
                services.expire_reservations()
            rows = db.query("SELECT status FROM registrations WHERE event_id = ?", (event_id,))
            self.assertCountEqual([row["status"] for row in rows], ["cancelled", "confirmed"])

    def test_api_registration_with_csrf(self) -> None:
        self.set_ip("198.51.100.68")
        self.login()
        token = self.csrf()
        response = self.client.post(
            "/api/registrations",
            json={
                "event_slug": self._api_event_slug,
                "seats": 1,
                "phone": "+7 900 111-22-33",
                "comment": "API",
                "pow_token": self.pow_token(),
            },
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.get_json()["status"], "new")

    def test_passwords_are_hashed(self) -> None:
        with app.app_context():
            row = db.query_one("SELECT password_hash FROM users WHERE email_lookup = ?", (privacy.lookup("email", USER_EMAIL),))
        self.assertTrue(row["password_hash"].startswith("scrypt:"))
        self.assertNotIn(USER_PASSWORD, row["password_hash"])

    def test_event_queries_preserve_visibility_and_literal_search(self) -> None:
        with app.app_context(), db.transaction():
            sample = dict(db.query_one("SELECT * FROM events WHERE id = ?", (self.event_id,)))
            sample.update(title="Контрольный %_ знак", is_published=False)
            event_id = services.create_event(sample)
            self.assertIsNone(services.get_event_by_id(event_id))
            event = services.get_event_by_id(event_id, include_unpublished=True)
            self.assertIsNone(services.get_event(event["slug"]))
            self.assertEqual(services.get_event(event["slug"], include_unpublished=True)["id"], event_id)
            self.assertEqual(
                [item["id"] for item in services.list_events(q="%_", include_unpublished=True)],
                [event_id],
            )
            db.execute("DELETE FROM events WHERE id = ?", (event_id,))

    def test_admin_passkey_registration_and_login(self) -> None:
        origin = "https://localhost"
        code = secrets.token_hex(32)
        dormant = self.client.post("/api/admin/passkey/login/options", json={})
        self.assertEqual(dormant.status_code, 404)
        with tempfile.TemporaryDirectory() as directory, patch.multiple(
            config, DATABASE_PATH=os.path.join(directory, "passkeys.db"),
            DATABASE_URL=os.environ.get("VECTOR_TEST_PASSKEY_DATABASE_URL", ""),
            ADMIN_EMAIL=ADMIN_EMAIL, ADMIN_PASSKEY_ORIGIN=origin, SECURE_COOKIES=True,
            PUBLIC_DEPLOYMENT=True, ADMIN_PASSKEY_SETUP_HASH=security.sha256_hex(code),
            ADMIN_PASSKEY_SETUP_EXPIRES=int(time.time()) + 600,
        ):
            with app.app_context():
                db.init_db()
                admin_id = make_user(ADMIN_EMAIL, ADMIN_PASSWORD, "Админ", "admin")
                db.execute("UPDATE users SET is_active = 0 WHERE id = ?", (admin_id,))

            def post(client, route, body, request_origin=origin):
                csrf = client.get("/api/session", base_url=origin).get_json()["csrf_token"]
                return client.post(
                    "/api/admin/passkey/" + route, base_url=origin, json=body,
                    headers={"Origin": request_origin, "X-CSRF-Token": csrf},
                )

            private_key = ec.generate_private_key(ec.SECP256R1())
            public = private_key.public_key().public_numbers()
            cose_key = cbor2.dumps({
                1: 2, 3: -7, -1: 1, -2: public.x.to_bytes(32, "big"), -3: public.y.to_bytes(32, "big"),
            })
            credential_id = secrets.token_bytes(32)
            rp_hash = hashlib.sha256(b"localhost").digest()
            wire_id = bytes_to_base64url(credential_id)

            def client_data(challenge, kind, site=origin):
                return json.dumps({"type": kind, "challenge": challenge, "origin": site}).encode()

            def assertion(challenge, *, flags=0x05, site=origin):
                data = client_data(challenge, "webauthn.get", site)
                authenticator = rp_hash + bytes([flags]) + (1).to_bytes(4, "big")
                signature = private_key.sign(authenticator + hashlib.sha256(data).digest(), ec.ECDSA(hashes.SHA256()))
                return {
                    "id": wire_id, "rawId": wire_id, "type": "public-key",
                    "response": {
                        "clientDataJSON": bytes_to_base64url(data),
                        "authenticatorData": bytes_to_base64url(authenticator),
                        "signature": bytes_to_base64url(signature),
                        "userHandle": bytes_to_base64url(admin_id.to_bytes(8, "big")),
                    },
                }

            client = app.test_client()
            other = app.test_client()
            self.assertEqual(client.get("/api/admin/registrations", base_url=origin).status_code, 401)
            self.assertEqual(client.get("/admin", base_url=origin).location, "/admin/login")
            self.assertEqual(post(client, "setup/options", {"code": secrets.token_hex(32)}).status_code, 403)
            self.assertEqual(post(client, "setup/options", {"code": code}, "https://unrelated.test").status_code, 403)
            with patch.object(config, "ADMIN_PASSKEY_SETUP_EXPIRES", 1):
                self.assertEqual(post(client, "setup/options", {"code": code}).status_code, 403)
            self.assertEqual(client.post(
                "/api/admin/passkey/setup/options", base_url=origin, json={"code": code},
                headers={"Origin": origin},
            ).status_code, 403)

            registration = post(client, "setup/options", {"code": code}).get_json()
            auth_data = rp_hash + b"\x45" + bytes(20) + len(credential_id).to_bytes(2, "big") + credential_id + cose_key
            registration_response = {
                "id": wire_id, "rawId": wire_id, "type": "public-key",
                "response": {
                    "clientDataJSON": bytes_to_base64url(client_data(registration["challenge"], "webauthn.create")),
                    "attestationObject": bytes_to_base64url(cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})),
                },
            }
            self.assertEqual(post(other, "setup/verify", registration_response).status_code, 400)
            self.assertEqual(post(client, "setup/verify", registration_response).status_code, 200)
            self.assertEqual(post(client, "setup/options", {"code": code}).status_code, 403)
            self.assertEqual(client.get("/api/admin/registrations", base_url=origin).status_code, 401)
            with app.test_request_context("/login", base_url=origin):
                self.assertFalse(security.authenticate(ADMIN_EMAIL, ADMIN_PASSWORD, "test"))

            for kwargs in ({"flags": 0x01}, {"site": "https://unrelated.test"}):
                challenge = post(client, "login/options", {}).get_json()["challenge"]
                self.assertEqual(post(client, "login/verify", assertion(challenge, **kwargs)).status_code, 400)
                self.assertEqual(post(client, "login/verify", assertion(challenge)).status_code, 400)

            challenge = post(client, "login/options", {}).get_json()["challenge"]
            invalid = assertion(challenge)
            invalid["response"]["signature"] = bytes_to_base64url(secrets.token_bytes(64))
            self.assertEqual(post(client, "login/verify", invalid).status_code, 400)

            challenge = post(client, "login/options", {}).get_json()["challenge"]
            token_before = client.get_cookie(config.SESSION_COOKIE).value
            response = post(client, "login/verify", assertion(challenge))
            self.assertEqual(response.status_code, 200)
            self.assertNotEqual(client.get_cookie(config.SESSION_COOKIE).value, token_before)
            self.assertEqual(client.get("/admin", base_url=origin).status_code, 200)
            self.assertEqual(client.get("/api/admin/registrations", base_url=origin).status_code, 200)
            self.assertEqual(post(client, "login/verify", assertion(challenge)).status_code, 400)
            with app.app_context():
                db.execute("UPDATE admin_passkey_sessions SET expires_at = 0")
            self.assertEqual(client.get("/api/admin/registrations", base_url=origin).status_code, 401)


if __name__ == "__main__":
    unittest.main()
