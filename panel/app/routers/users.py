"""User management — admins only (the role distinction is for future use)."""
from __future__ import annotations

import re
import secrets
import sqlite3
import string

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from app import auth, db as dbmod
from app.auth import require_user

router = APIRouter()


_USERNAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{1,31}$")


def _flash(request: Request, kind: str, msg: str) -> RedirectResponse:
    request.app.state.flashes.set(request, "/users", kind, msg)
    return RedirectResponse(url="/users", status_code=303)


@router.post("/users")
def create_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    user: str = Depends(require_user),
):
    username = username.strip()
    if not _USERNAME_RE.match(username):
        return _flash(request, "error",
                      "Username: 2–32 chars, start with a letter, then letters/digits/_/-.")
    if len(password) < 10:
        return _flash(request, "error", "Password must be at least 10 characters.")

    conn = request.state.db
    password_hash = auth.hash_password(password)
    try:
        with dbmod.transaction(conn):
            conn.execute(
                "INSERT INTO users(username, pw_hash, role, pw_version) VALUES(?, ?, 'admin', ?)",
                (username, password_hash, secrets.randbits(52)),
            )
            dbmod.audit(conn, user, "user.create", target=username)
    except sqlite3.IntegrityError:
        return _flash(request, "error", f"User '{username}' already exists.")
    return _flash(request, "ok", f"User '{username}' created.")


@router.post("/users/{username}/delete")
def delete_user(username: str, request: Request, user: str = Depends(require_user)):
    if username == user:
        return _flash(request, "error", "You can't delete your own account.")

    conn = request.state.db
    with dbmod.transaction(conn, immediate=True):
        n = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        if n <= 1:
            return _flash(request, "error", "At least one administrator account is required.")
        deleted = conn.execute("DELETE FROM users WHERE username=?", (username,))
        if not deleted.rowcount:
            return _flash(request, "error", f"No such user: '{username}'.")
        dbmod.audit(conn, user, "user.delete", target=username)
    return _flash(request, "ok", f"User '{username}' deleted.")


@router.post("/users/{username}/reset-password")
def reset_password(username: str, request: Request, user: str = Depends(require_user)):
    """Generates a one-shot password, shows it once via flash. Bumps pw_version
    so any active session for this user is invalidated."""
    conn = request.state.db
    new_pw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16))
    password_hash = auth.hash_password(new_pw)
    with dbmod.transaction(conn):
        updated = conn.execute(
            "UPDATE users SET pw_hash=?, pw_version=pw_version+1 WHERE username=? RETURNING pw_version",
            (password_hash, username),
        ).fetchone()
        if not updated:
            return _flash(request, "error", f"No such user: '{username}'.")
        dbmod.audit(conn, user, "user.reset_password", target=username)

    response = RedirectResponse(url="/users", status_code=303)
    if username == user:
        request.app.state.sessions.set_cookie(request, response, user, updated["pw_version"])
    request.app.state.flashes.set(request, "/users", "ok", f"Password reset for '{username}': {new_pw}")
    return response
