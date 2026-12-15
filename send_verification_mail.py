"""Отдельный SMTP-отправитель. Веб-приложение остаётся во внутренней сети."""
from __future__ import annotations

import os
import smtplib
import ssl
import time
from contextlib import closing
from email.message import EmailMessage
from pathlib import Path

import mail_outbox


def send_next(connection, deliver, now: int) -> bool:
    jobs = mail_outbox.claim(connection, now)
    if not jobs:
        return False
    item = jobs[0]
    try:
        deliver(item["recipient"], item["code"])
    except (OSError, smtplib.SMTPException) as exc:
        rejected = isinstance(exc, smtplib.SMTPRecipientsRefused) and bool(exc.recipients) and all(
            500 <= response[0] < 600 for response in exc.recipients.values()
        )
        if isinstance(exc, smtplib.SMTPDataError):
            rejected = 500 <= exc.smtp_code < 600
        retry_at = now + 30 * 2 ** (item["attempts"] - 1)
        if not rejected and item["attempts"] < mail_outbox.MAX_ATTEMPTS and retry_at < item["expires_at"]:
            connection.execute("UPDATE outbox SET next_attempt = ? WHERE id = ?", (retry_at, item["id"]))
            print(f"Verification email deferred: {type(exc).__name__}", flush=True)
            return True
        print(f"Verification email discarded: {type(exc).__name__}", flush=True)
    connection.execute("DELETE FROM outbox WHERE id = ?", (item["id"],))
    return True


def main() -> None:
    host = os.environ["VECTOR_SMTP_HOST"]
    port = int(os.environ.get("VECTOR_SMTP_PORT", "587"))
    username = os.environ["VECTOR_SMTP_USER"]
    sender = os.environ["VECTOR_SMTP_FROM"]
    password = Path("/run/secrets/vector_smtp_password").read_text(encoding="utf-8").strip()
    if not password or port not in {465, 587}:
        raise SystemExit("Set an SMTP password and choose port 465 or 587.")
    context = ssl.create_default_context()
    def deliver(recipient: str, code: str) -> None:
        message = EmailMessage()
        message["From"] = sender
        message["To"] = recipient
        message["Subject"] = "Код подтверждения регистрации на сайте «Вектор»"
        message.set_content(f"Ваш код: {code}\nКод действует 15 минут с момента запроса.")
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, context=context, timeout=10)
        else:
            server = smtplib.SMTP(host, port, timeout=10)
        with closing(server):
            if port == 587:
                server.starttls(context=context)
            server.login(username, password)
            server.send_message(message)

    with closing(mail_outbox.connect()) as connection:
        while True:
            if not send_next(connection, deliver, int(time.time())):
                time.sleep(3)


if __name__ == "__main__":
    main()
