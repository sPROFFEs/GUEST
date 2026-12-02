"""Self-service account actions."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from app import auth, db as dbmod
from app.auth import require_user

router = APIRouter()


@router.post("/me/password")
def change_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    user: str = Depends(require_user),
):
    conn = request.state.db
    response = RedirectResponse(url="/settings", status_code=303)

    def flash(kind: str, message: str) -> RedirectResponse:
        request.app.state.flashes.set(request, "/settings", kind, message)
        return response

    if new_password != confirm_password:
        return flash("error", "New password and confirmation must match.")
    if len(new_password) < 10:
        return flash("error", "New password must be at least 10 characters.")
    version = auth.authenticate(conn, user, current_password)
    if version is None:
        return flash("error", "Current password is incorrect.")

    new_hash = auth.hash_password(new_password)
    with dbmod.transaction(conn):
        updated = conn.execute(
            "UPDATE users SET pw_hash=?, pw_version=pw_version+1 WHERE username=? AND pw_version=?",
            (new_hash, user, version),
        )
        if not updated.rowcount:
            return flash("error", "The password was changed concurrently. Sign in again.")
        dbmod.audit(conn, user, "user.password_changed")

    request.app.state.sessions.set_cookie(request, response, user, version + 1)
    return flash("ok", "Password updated.")
