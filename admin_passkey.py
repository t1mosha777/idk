"""WebAuthn для администратора с одноразовой регистрацией первого ключа."""
from __future__ import annotations

import hmac
import re
from urllib.parse import urlsplit

from flask import Blueprint, abort, g, jsonify, request
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import (
    base64url_to_bytes,
    bytes_to_base64url,
    parse_authentication_credential_json,
    parse_client_data_json,
    parse_registration_credential_json,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)

import config
import db
import privacy
import security


passkey_bp = Blueprint("admin_passkey", __name__, url_prefix="/api/admin/passkey")
PASSKEY_ENTRY_POINTS = frozenset({
    "admin_passkey.options", "admin_passkey.verify",
})
CHALLENGE_TTL = 120
ADMIN_SESSION_TTL = 30 * 60


def _admin():
    return db.query_one(
        """SELECT u.id, u.is_active, p.credential_id, p.public_key, p.sign_count, p.rp_id
           FROM users u LEFT JOIN admin_passkeys p ON p.user_id = u.id
           WHERE u.email_lookup = ? AND u.role = 'admin'""",
        (privacy.lookup("email", security.normalize_email(config.ADMIN_EMAIL)),),
    )


def _setup_allowed(admin) -> bool:
    return bool(
        config.ADMIN_PASSKEY_SETUP_HASH
        and security.now_ts() < config.ADMIN_PASSKEY_SETUP_EXPIRES
        and admin and not admin["credential_id"]
    )


def setup_open() -> bool:
    return bool(config.ADMIN_PASSKEY_SETUP_HASH) and _setup_allowed(_admin())


@passkey_bp.before_request
def _check_request():
    if not config.ADMIN_PASSKEY_ORIGIN or not security.admin_channel():
        abort(404)
    if request.headers.get("Origin") != config.ADMIN_PASSKEY_ORIGIN:
        abort(403)
    if not security.rate_limit(f"admin-passkey:{security.client_ip()}", 30, 60):
        abort(429)
    if not request.is_json:
        abort(400)


@passkey_bp.post("/<any(setup,login):purpose>/options")
def options(purpose: str):
    admin = _admin()
    rp_id = urlsplit(config.ADMIN_PASSKEY_ORIGIN).hostname
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        abort(400)
    if purpose == "setup":
        code = body.get("code")
        if not (
            _setup_allowed(admin)
            and isinstance(code, str) and re.fullmatch(r"[a-f0-9]{64}", code)
            and hmac.compare_digest(security.sha256_hex(code), config.ADMIN_PASSKEY_SETUP_HASH)
        ):
            abort(403)
        settings = generate_registration_options(
            rp_id=rp_id, rp_name=config.APP_NAME, user_name=config.ADMIN_EMAIL,
            user_id=admin["id"].to_bytes(8, "big"), user_display_name="Администратор",
            authenticator_selection=AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
    else:
        if not admin or not admin["is_active"] or admin["rp_id"] != rp_id:
            abort(401)
        settings = generate_authentication_options(
            rp_id=rp_id, user_verification=UserVerificationRequirement.REQUIRED,
            allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(admin["credential_id"]))],
        )
    db.execute(
        """INSERT INTO admin_passkey_challenges (token_hash, purpose, challenge, expires_at)
           VALUES (?, ?, ?, ?) ON CONFLICT(token_hash) DO UPDATE SET
               purpose = excluded.purpose, challenge = excluded.challenge, expires_at = excluded.expires_at""",
        (g.session["token_hash"], purpose, bytes_to_base64url(settings.challenge), security.now_ts() + CHALLENGE_TTL),
    )
    return options_to_json(settings), 200, {"Content-Type": "application/json"}


@passkey_bp.post("/<any(setup,login):purpose>/verify")
def verify(purpose: str):
    challenge = db.query_one(
        """DELETE FROM admin_passkey_challenges WHERE token_hash = ? AND purpose = ? AND expires_at > ?
           RETURNING challenge""",
        (g.session["token_hash"], purpose, security.now_ts()),
    )
    if challenge is None:
        abort(400)
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        abort(400)
    rp_id = urlsplit(config.ADMIN_PASSKEY_ORIGIN).hostname
    verification = {
        "expected_challenge": base64url_to_bytes(challenge["challenge"]),
        "expected_rp_id": rp_id,
        "expected_origin": config.ADMIN_PASSKEY_ORIGIN,
        "require_user_verification": True,
    }

    try:
        credential = (
            parse_registration_credential_json(body) if purpose == "setup"
            else parse_authentication_credential_json(body)
        )
        if parse_client_data_json(credential.response.client_data_json).cross_origin:
            abort(400)
        with db.transaction():
            admin = _admin()
            if purpose == "setup":
                if not _setup_allowed(admin):
                    abort(403)
                result = verify_registration_response(credential=credential, **verification)
                db.execute(
                    """INSERT INTO admin_passkeys (user_id, credential_id, public_key, sign_count, rp_id)
                       VALUES (?, ?, ?, ?, ?)""",
                    (admin["id"], bytes_to_base64url(result.credential_id),
                     bytes_to_base64url(result.credential_public_key), result.sign_count, rp_id),
                )
                db.execute("UPDATE users SET is_active = 1 WHERE id = ?", (admin["id"],))
                db.execute("DELETE FROM sessions WHERE user_id = ?", (admin["id"],))
                return jsonify(status="registered")

            if not admin or not admin["is_active"] or admin["rp_id"] != rp_id:
                abort(401)
            saved_id = base64url_to_bytes(admin["credential_id"])
            user_handle = credential.response.user_handle
            if credential.raw_id != saved_id or (
                user_handle is not None and user_handle != admin["id"].to_bytes(8, "big")
            ):
                abort(401)
            result = verify_authentication_response(
                credential=credential, credential_public_key=base64url_to_bytes(admin["public_key"]),
                credential_current_sign_count=admin["sign_count"], **verification,
            )
            db.execute("UPDATE admin_passkeys SET sign_count = ? WHERE user_id = ?",
                       (result.new_sign_count, admin["id"]))
            security.rotate_session(admin["id"])
            db.execute(
                "INSERT INTO admin_passkey_sessions (token_hash, credential_id, expires_at) VALUES (?, ?, ?)",
                (g.session["token_hash"], admin["credential_id"], security.now_ts() + ADMIN_SESSION_TTL),
            )
    except (WebAuthnException, ValueError, TypeError, KeyError, IndexError, OverflowError):
        abort(400)
    security.audit(g.user, "login", "admin_passkey")
    return jsonify(status="authenticated")
