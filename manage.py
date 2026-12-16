"""CLI-утилиты: тестовые данные, администратор, разбан.

Примеры:
    python manage.py seed
    python manage.py create-admin --email admin@vector.local
    python manage.py unban --all
    python manage.py stats
"""
from __future__ import annotations

import argparse
from getpass import getpass
import os
import secrets
import sqlite3
import sys
import time
from datetime import datetime, timedelta
from contextlib import closing

import config
import db
import security
import services
from app import app


def _ts(days: int, hour: int, minute: int = 0) -> int:
    moment = (datetime.now() + timedelta(days=days)).replace(
        hour=hour, minute=minute, second=0, microsecond=0
    )
    return int(moment.timestamp())


EVENTS = [
    {
        "title": "Город будущего: лекция об урбанистике",
        "category": "Лекции",
        "summary": "Как меняются дворы, набережные и общественный транспорт.",
        "description": (
            "Разбираем, из чего складывается комфортная городская среда.\n"
            "После лекции — 30 минут вопросов и обсуждение реальных кейсов."
        ),
        "starts_at": _ts(5, 19),
        "venue": "Лекторий «Полка»",
        "address": "пр-т Просвещения, 21",
        "price": 0,
        "capacity": 120,
        "poster": "ocean",
    },
    {
        "title": "Ночной синтез: аудиовизуальный сет",
        "category": "Музыка",
        "summary": "Час живого эмбиента и генеративной графики в бывшем цехе.",
        "description": (
            "Совместный сет музыкантов и медиахудожников: аналоговые синтезаторы, "
            "полевые записи города и проекция, которая реагирует на звук.\n"
            "Продолжительность — 70 минут без антракта."
        ),
        "starts_at": _ts(3, 20),
        "venue": "Цех «Контакт»",
        "address": "ул. Заводская, 8",
        "price": 900,
        "capacity": 80,
        "poster": "aurora",
    },
    {
        "title": "Стеклянный сад",
        "category": "Театр",
        "summary": "Пластический спектакль о памяти, теплицах и людях внутри них.",
        "description": (
            "История трёх садовников, которые пытаются сохранить сад после закрытия "
            "оранжереи. Минимум слов, максимум движения, света и стекла.\n"
            "Спектакль идёт 1 час 20 минут. Рекомендуемый возраст — 12+."
        ),
        "starts_at": _ts(8, 18),
        "venue": "Театр «Сфера»",
        "address": "ул. Театральная, 3",
        "price": 1400,
        "capacity": 60,
        "poster": "forest",
    },
    {
        "title": "Тихие сигналы",
        "category": "Выставки",
        "summary": "Выставка звуковых объектов и тактильных инсталляций.",
        "description": (
            "Десять объектов, которые звучат тише, чем кажется: шёпот бумаги, "
            "гул проводов, дыхание в стеклянной трубе.\n"
            "Выставка работает с 12:00 до 21:00, вход по сеансам."
        ),
        "starts_at": _ts(2, 12),
        "venue": "Галерея «Тишина»",
        "address": "наб. Реки, 14",
        "price": 500,
        "capacity": 40,
        "poster": "candy",
    },
    {
        "title": "Утренний забег по набережной",
        "category": "Спорт",
        "summary": "5 километров в лёгком темпе, разминка и кофе после финиша.",
        "description": (
            "Собираемся у сцены на набережной, разминаемся и бежим 5 км в комфортном "
            "темпе. На дистанции — две точки с водой.\n"
            "Участие бесплатное, но нужна заявка."
        ),
        "starts_at": _ts(6, 8),
        "venue": "Набережная, сцена",
        "address": "наб. Реки, 1",
        "price": 0,
        "capacity": 100,
        "poster": "lime",
    },
]


USERS = [
    {
        "email": "anna@example.com",
        "name": "Анна Соколова",
        "role": "user",
    },
    {
        "email": "maksim@example.com",
        "name": "Максим Орлов",
        "role": "user",
    },
]


def _generate_password() -> str:
    """Случайный пароль, удовлетворяющий политике безопасности."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(16))
        if security.validate_password(candidate) is None:
            return candidate


def _require_password_output_terminal() -> None:
    if not sys.stdout.isatty():
        sys.exit("Запустите команду в терминале без перенаправления вывода: команда показывает пароли.")


def seed() -> None:
    if config.PUBLIC_DEPLOYMENT:
        sys.exit("Команда seed доступна только в локальном режиме.")
    _require_password_output_terminal()
    now = int(time.time())

    admin_email = config.ADMIN_EMAIL.strip().lower()
    if not security.validate_email(admin_email):
        sys.exit("Ошибка: некорректный ADMIN_EMAIL.")
    admin = db.query_one("SELECT role FROM users WHERE email = ?", (admin_email,))
    if admin is None:
        supplied_password = os.environ.get("ADMIN_PASSWORD")
        admin_password = supplied_password or _generate_password()
        if password_error := security.validate_password(admin_password):
            sys.exit(f"Ошибка ADMIN_PASSWORD: {password_error}")
        db.execute(
            """
            INSERT INTO users (email, name, password_hash, role, is_active,
                               failed_logins, locked_until, created_at)
            VALUES (?, ?, ?, 'admin', 1, 0, 0, ?)
            """,
            (admin_email, "Администратор", security.hash_password(admin_password), now),
        )
        print("[+] Создан администратор.")
        print(f"    E-mail:  {admin_email}")
        if not supplied_password:
            print(f"    Пароль:  {admin_password}")
            print("    Сохраните пароль: он показан только один раз.")
    elif admin["role"] == "admin":
        print(f"[=] Администратор уже существует: {admin_email}")
        print("    Сменить пароль: python manage.py create-admin --email ...")
    else:
        sys.exit("ADMIN_EMAIL занят посетителем. Выберите другой адрес администратора.")

    for user in USERS:
        if db.query_one("SELECT id FROM users WHERE email = ?", (user["email"],)) is None:
            demo_password = _generate_password()
            db.execute(
                """
                INSERT INTO users (email, name, password_hash, role, is_active,
                                   failed_logins, locked_until, created_at)
                VALUES (?, ?, ?, ?, 1, 0, 0, ?)
                """,
                (
                    user["email"],
                    user["name"],
                    security.hash_password(demo_password),
                    user["role"],
                    now,
                ),
            )
            print(f"[+] Тестовый посетитель: {user['email']} / {demo_password}")

    existing_events = db.query_one("SELECT COUNT(*) AS count FROM events")["count"]
    if existing_events == 0:
        for event in EVENTS:
            services.create_event(event)
        print(f"[+] Добавлено событий: {len(EVENTS)}")
    else:
        print(f"[=] События уже есть ({existing_events} шт.), пропускаю")

    registrations_count = db.query_one("SELECT COUNT(*) AS count FROM registrations")["count"]
    if registrations_count == 0:
        anna = db.query_one("SELECT id, email FROM users WHERE email = 'anna@example.com'")
        maksim = db.query_one("SELECT id, email FROM users WHERE email = 'maksim@example.com'")
        events = db.query("SELECT id FROM events ORDER BY starts_at ASC LIMIT 4")
        if anna and maksim and events:
            demo = [
                (events[0]["id"], anna["id"], "Анна Соколова", anna["email"], "+7 900 111-22-33", 2,
                 "Нужно два места рядом, пожалуйста.", "new", ""),
                (events[0]["id"], maksim["id"], "Максим Орлов", maksim["email"], "+7 900 222-33-44", 1,
                 "", "confirmed", "Бронь подтверждена, ждём вас."),
                (events[1]["id"], anna["id"], "Анна Соколова", anna["email"], "+7 900 111-22-33", 1,
                 "Буду с блокнотом.", "confirmed", "Место у прохода."),
                (events[2]["id"], maksim["id"], "Максим Орлов", maksim["email"], "+7 900 222-33-44", 3,
                 "Приду с коллегами.", "rejected", "К сожалению, мест на эту дату нет."),
            ]
            for event_id, user_id, name, email, phone, seats, comment, status, note in demo:
                db.execute(
                    """
                    INSERT INTO registrations (event_id, user_id, visitor_name, email, phone,
                                               seats, comment, status, admin_note, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (event_id, user_id, name, email, phone, seats, comment, status, note,
                     now - 3600 * len(demo), now - 1800),
                )
            print(f"[+] Добавлено демо-заявок: {len(demo)}")

    # Демонстрационные записи журнала безопасности и бан.
    if db.query_one("SELECT COUNT(*) AS count FROM security_events")["count"] == 0:
        demos = [
            (now - 5400, "203.0.113.66", "trap_path", "critical", "/wp-login.php", "GET",
             "Сканер попал в ловушку (+70)"),
            (now - 5300, "203.0.113.66", "ban_applied", "critical", "/wp-login.php", "GET",
             "Автобан на 1 час (score=70)"),
            (now - 3600, "198.51.100.24", "sql_injection_probe", "critical", "/events?q=", "GET",
             "Обнаружена SQL-инъекция в query string"),
            (now - 1200, "198.51.100.24", "ban_applied", "critical", "/events", "GET",
             "Автобан на 15 минут (score=60)"),
        ]
        for ts, ip, kind, sev, path, method, details in demos:
            db.execute(
                """
                INSERT INTO security_events (ts, ip, kind, severity, path, method, user_agent, details)
                VALUES (?, ?, ?, ?, ?, ?, 'demo-scanner/1.0', ?)
                """,
                (ts, ip, kind, sev, path, method, details),
            )
        db.execute(
            """
            INSERT INTO bans (ip, score, reason, created_at, updated_at, banned_until)
            VALUES ('203.0.113.66', 70, 'Ловушка: /wp-login.php', ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET score = excluded.score, reason = excluded.reason,
                created_at = excluded.created_at, updated_at = excluded.updated_at, banned_until = excluded.banned_until
            """,
            (now - 5400, now - 5400, now + 3600),
        )
        db.execute(
            """
            INSERT INTO bans (ip, score, reason, created_at, updated_at, banned_until)
            VALUES ('198.51.100.24', 60, 'SQL-инъекция в поиске', ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET score = excluded.score, reason = excluded.reason,
                created_at = excluded.created_at, updated_at = excluded.updated_at, banned_until = excluded.banned_until
            """,
            (now - 1200, now - 1200, now + 900),
        )
        print("[+] Добавлены демо-события безопасности и баны")

    print("\nГотово. Запуск:  python app.py")
    print(f"Сайт:          http://{config.HOST}:{config.PORT}/")
    print(f"Админ-панель:  http://{config.HOST}:{config.PORT}/admin")
    print(f"Вход:          http://{config.HOST}:{config.PORT}/login")


def create_admin(email: str, password: str, name: str) -> None:
    email = email.strip().lower()
    if not security.validate_email(email):
        print("Ошибка: некорректный e-mail.", file=sys.stderr)
        sys.exit(1)
    password_error = security.validate_password(password)
    if password_error:
        print(f"Ошибка пароля: {password_error}", file=sys.stderr)
        sys.exit(1)

    password_hash = security.hash_password(password)
    with db.transaction():
        existing = db.query_one("SELECT id FROM users WHERE email = ?", (email,))
        if existing is None:
            db.execute(
                """
                INSERT INTO users (email, name, password_hash, role, is_active,
                                   failed_logins, locked_until, created_at)
                VALUES (?, ?, ?, 'admin', 1, 0, 0, ?)
                """,
                (email, name or "Администратор", password_hash, int(time.time())),
            )
        else:
            db.execute(
                "UPDATE users SET password_hash = ?, role = 'admin', is_active = 1, failed_logins = 0, locked_until = 0 WHERE id = ?",
                (password_hash, existing["id"]),
            )
            db.execute("DELETE FROM sessions WHERE user_id = ?", (existing["id"],))
    if existing is None:
        print(f"[+] Администратор создан: {email}")
    else:
        print(f"[+] Пароль обновлён, роль admin выдана, прежние сессии отозваны: {email}")

    print(f"Вход в админ-панель: http://{config.HOST}:{config.PORT}/admin")


def unban_all() -> None:
    db.execute(
        "UPDATE bans SET score = 0, banned_until = 0, updated_at = ?, reason = 'Снято через CLI'",
        (int(time.time()),),
    )
    print("[+] Все блокировки сняты.")


def unban_ip(ip: str) -> None:
    security.unban(ip, None)
    print(f"[+] IP {ip} разблокирован.")


def stats() -> None:
    data = services.dashboard_stats()
    print("Пользователей:        ", data["users"])
    print("Предстоящих событий:  ", data["upcoming_events"])
    print("Всего заявок:         ", data["total_registrations"])
    for status, label in services.STATUS_LABELS.items():
        print(f"  {label:12s}      {data['by_status'][status]}")
    print("Событий безопасности: ", data["security_events_24h"], "за 24 ч")
    print("Активных банов:       ", data["active_bans"])


def reset_demo_passwords() -> None:
    if config.PUBLIC_DEPLOYMENT:
        sys.exit("Команда доступна только в локальном режиме.")
    _require_password_output_terminal()
    credentials = []
    with db.transaction():
        for email in config.DEMO_EMAILS:
            user = db.query_one("SELECT id FROM users WHERE email = ? AND role = 'user' AND is_active = 1", (email,))
            if user is None:
                continue
            password = _generate_password()
            db.execute(
                "UPDATE users SET password_hash = ?, failed_logins = 0, locked_until = 0 WHERE id = ?",
                (security.hash_password(password), user["id"]),
            )
            db.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
            credentials.append((email, password))
    for email, password in credentials:
        print(f"{email}: {password}")


def backup_database() -> None:
    if config.DATABASE_URL:
        sys.exit("Для PostgreSQL используйте pg_dump или резервные копии провайдера.")
    directory = config.DATA_DIR / "backups"
    directory.mkdir(mode=0o700, exist_ok=True)
    target = directory / time.strftime("vector-%Y%m%dT%H%M%SZ.db", time.gmtime())
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        with closing(sqlite3.connect(target)) as copy:
            db.get_db().backup(copy)
            if copy.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise RuntimeError("Резервная копия не прошла проверку SQLite.")
    except Exception:
        target.unlink()
        raise
    print(target)


def main() -> None:
    parser = argparse.ArgumentParser(description="Управление проектом «Вектор»")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("seed", help="создать тестовые данные и администратора")
    sub.add_parser("init-db", help="создать таблицы в пустой базе")
    sub.add_parser("stats", help="показать статистику")
    sub.add_parser("backup", help="создать проверенную резервную копию SQLite")
    sub.add_parser("reset-demo-passwords", help="обновить пароли и отозвать сессии тестовых посетителей")

    admin_parser = sub.add_parser("create-admin", help="создать администратора")
    admin_parser.add_argument("--email", default=config.ADMIN_EMAIL)
    admin_parser.add_argument("--password", help="для автоматизации; интерактивно используется скрытый ввод")
    admin_parser.add_argument("--name", default="Администратор")

    unban_parser = sub.add_parser("unban", help="снять блокировки")
    unban_parser.add_argument("--ip", default="")
    unban_parser.add_argument("--all", action="store_true")

    args = parser.parse_args()

    with app.app_context():
        db.init_db()
        if args.command == "seed":
            seed()
        elif args.command == "init-db":
            db.init_db()
            print("[+] База инициализирована:", config.DATABASE_PATH)
        elif args.command == "stats":
            stats()
        elif args.command == "backup":
            backup_database()
        elif args.command == "reset-demo-passwords":
            reset_demo_passwords()
        elif args.command == "create-admin":
            password = args.password
            if password is None:
                password = getpass("Новый пароль администратора: ")
                if password != getpass("Повторите пароль: "):
                    sys.exit("Пароли не совпадают.")
            create_admin(args.email, password, args.name)
        elif args.command == "unban":
            if args.all:
                unban_all()
            elif args.ip:
                unban_ip(args.ip)
            else:
                print("Укажите --all или --ip", file=sys.stderr)
                sys.exit(1)


if __name__ == "__main__":
    main()
