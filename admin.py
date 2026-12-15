"""Админ-панель: заявки, статусы и безопасность на одной странице."""
from __future__ import annotations

from flask import Blueprint, flash, g, redirect, request, render_template, url_for

import security
import services


admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.get("")
@security.admin_required
def dashboard():
    status = request.args.get("status", "")
    if status not in services.STATUS_LABELS:
        status = ""

    return render_template(
        "admin/dashboard.html",
        registrations=services.list_registrations(status=status),
        stats=services.dashboard_stats(),
        active_status=status,
        bans=services.bans_list(),
        security_feed=services.recent_security_events(limit=20),
        locked_users=services.locked_users(),
        login_attempts=services.login_attempts(10),
        audit_entries=services.audit_log(10),
        statuses=services.STATUS_LABELS,
        transitions=services.TRANSITIONS,
    )


@admin_bp.post("/registrations/<dbid:registration_id>/status")
@security.admin_required
def update_status(registration_id: int):
    new_status = security.clean_text(request.form.get("status"), limit=20)
    note = security.clean_text(request.form.get("admin_note"), limit=1000)
    ok, message = services.update_registration_status(
        g.user, registration_id, new_status, note
    )
    flash(message, "success" if ok else "error")
    return redirect(url_for("admin.dashboard"))


@admin_bp.post("/bans/unban")
@security.admin_required
def unban():
    ip = security.clean_text(request.form.get("ip"), limit=64)
    if not ip:
        flash("IP не указан.", "error")
    else:
        security.unban(ip, g.user)
        flash(f"IP {ip} разблокирован.", "success")
    return redirect(url_for("admin.dashboard") + "#security")


@admin_bp.post("/users/<dbid:user_id>/unlock")
@security.admin_required
def unlock(user_id: int):
    if services.unlock_user(user_id, g.user):
        flash("Аккаунт разблокирован.", "success")
    else:
        flash("Пользователь не найден.", "error")
    return redirect(url_for("admin.dashboard") + "#security")
