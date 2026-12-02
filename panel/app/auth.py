"""Session-cookie auth with Argon2 password hashing."""
from __future__ import annotations

import secrets
import sqlite3
import time
from threading import BoundedSemaphore, Lock
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import HTTPException, Request, Response
from itsdangerous import BadSignature, SignatureExpired, URLSafeSerializer, URLSafeTimedSerializer

from app import db as dbmod

_hasher = PasswordHasher()
SESSION_AGE = 12 * 60 * 60


def hash_password(plain: str) -> str:
    return _hasher.hash(plain)


def verify_password(hash_: str, plain: str) -> bool:
    try:
        return _hasher.verify(hash_, plain)
    except (InvalidHashError, VerificationError):
        return False


class SessionManager:
    """Signed sessions persist across service restarts and expire server-side."""

    COOKIE_NAME = "gw_session"

    def __init__(self, secret: str, legacy_until: int = 0) -> None:
        self._timed = URLSafeTimedSerializer(secret, salt="gateway-panel-timed-session")
        self._legacy = URLSafeSerializer(secret, salt="gateway-panel-session")
        self._legacy_until = legacy_until

    @classmethod
    def from_db(cls, conn: sqlite3.Connection) -> SessionManager:
        with dbmod.transaction(conn, immediate=True):
            secret = dbmod.get_setting(conn, "session_secret")
            deadline = dbmod.get_setting(conn, "legacy_session_until")
            if not secret:
                secret = secrets.token_urlsafe(32)
                dbmod.set_setting(conn, "session_secret", secret)
            if not deadline:
                deadline = str(int(time.time()) + SESSION_AGE)
                dbmod.set_setting(conn, "legacy_session_until", deadline)
        return cls(secret, int(deadline))

    def issue(self, username: str, pw_version: int = 0) -> str:
        return self._timed.dumps({"u": username, "v": pw_version, "n": secrets.token_urlsafe(16)})

    def read(self, token: str | None) -> dict | None:
        if not token:
            return None
        try:
            return self._timed.loads(token, max_age=SESSION_AGE)
        except SignatureExpired:
            return None
        except BadSignature:
            if time.time() >= self._legacy_until:
                return None
            try:
                return self._legacy.loads(token)
            except BadSignature:
                return None

    def set_cookie(self, request: Request, response: Response, username: str, version: int) -> None:
        token = self.issue(username, version)
        request.state.session_token = token
        response.set_cookie(
            self.COOKIE_NAME, token, httponly=True, samesite="strict",
            secure=request.url.scheme == "https", max_age=SESSION_AGE,
        )


class LoginGate:
    """Bound concurrent Argon2 checks and repeated sign-in failures per address."""

    def __init__(self) -> None:
        self.slots = BoundedSemaphore(2)
        self._failures: dict[str, tuple[float, int]] = {}
        self._lock = Lock()

    def retry_after(self, address: str) -> int:
        with self._lock:
            expires, count = self._failures.get(address, (0, 0))
            remaining = expires - time.monotonic()
            return int(remaining) + 1 if count >= 8 and remaining > 0 else 0

    def record(self, address: str, ok: bool) -> None:
        with self._lock:
            if ok:
                self._failures.pop(address, None)
                return
            now = time.monotonic()
            expires, count = self._failures.get(address, (0, 0))
            if expires <= now:
                expires, count = now + 60, 0
            if len(self._failures) >= 1024 and address not in self._failures:
                self._failures.pop(next(iter(self._failures)))
            self._failures[address] = (expires, count + 1)


class SessionFlashes:
    """Short-lived feedback for the session that submitted a form."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], tuple[float, tuple[str, str]]] = {}
        self._lock = Lock()

    def set(self, request: Request, page: str, kind: str, message: str) -> None:
        now = time.monotonic()
        key = (request.state.session_token, urlsplit(page).path)
        with self._lock:
            self._entries = {k: v for k, v in self._entries.items() if v[0] > now}
            if len(self._entries) >= 256:
                self._entries.pop(next(iter(self._entries)))
            self._entries[key] = (now + 120, (kind, message))

    def pop(self, request: Request) -> tuple[str, str] | None:
        key = (request.state.session_token, request.url.path)
        with self._lock:
            entry = self._entries.pop(key, None)
        if entry and entry[0] > time.monotonic():
            return entry[1]
        return None


def authenticate(conn: sqlite3.Connection, username: str, password: str) -> int | None:
    """Return the version belonging to the hash that was verified."""
    row = conn.execute(
        "SELECT pw_hash, pw_version FROM users WHERE username=?", (username,),
    ).fetchone()
    if row and verify_password(row["pw_hash"], password):
        return int(row["pw_version"])
    return None


def require_user(request: Request) -> str:
    sm: SessionManager = request.app.state.sessions
    token = request.cookies.get(SessionManager.COOKIE_NAME)
    data = sm.read(token)
    if not isinstance(data, dict) or not isinstance(data.get("u"), str):
        raise HTTPException(401, "login required")
    username = data["u"]
    row = request.state.db.execute(
        "SELECT pw_version FROM users WHERE username=?", (username,)
    ).fetchone()
    if not row or row["pw_version"] != data.get("v", 0):
        raise HTTPException(401, "session invalidated")
    request.state.session_token = token
    return username
