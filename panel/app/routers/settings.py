"""Service controls and configuration apply."""
from __future__ import annotations

import subprocess

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from app import db as dbmod
from app.auth import require_user
from app.services import applier
from app.util import safe_redirect_back

router = APIRouter()

_SERVICE_FOR_TOGGLE = {
    "wg_enabled": "wg-quick@wg0",
    "tor_enabled": "tor@default",
    "dhcp_enabled": "dnsmasq",
}


def service_states() -> dict[str, str]:
    states = {}
    for service in _SERVICE_FOR_TOGGLE.values():
        try:
            result = subprocess.run(
                ["sudo", "-n", "/usr/bin/systemctl", "is-active", service],
                capture_output=True, text=True, timeout=2,
            )
            states[service] = result.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            states[service] = ""
    return states


@router.post("/settings/toggle")
def toggle(key: str = Form(...), request: Request = None, user: str = Depends(require_user)):
    target = safe_redirect_back(request, fallback="/settings")
    response = RedirectResponse(url=target, status_code=303)
    if key not in _SERVICE_FOR_TOGGLE:
        return response

    conn = request.state.db
    app = request.app.state
    service = _SERVICE_FOR_TOGGLE[key]
    with app.network_lock:
        current = dbmod.get_setting(conn, key, "false") == "true"
        value, operation = ("false", "stop") if current else ("true", "start")
        try:
            subprocess.run(
                ["sudo", "-n", "/usr/bin/systemctl", operation, service],
                check=True, capture_output=True, text=True, timeout=45,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            detail = getattr(exc, "stderr", None) or str(exc)
            dbmod.audit(conn, user, "settings.fail", target=key, detail=str(detail).strip()[:500])
            app.flashes.set(request, target, "error", f"Could not {operation} {service}. See the audit log for details.")
            return response

        with dbmod.transaction(conn):
            dbmod.set_setting(conn, key, value)
            dbmod.audit(conn, user, "settings.toggle", target=key, detail=value)

    app.flashes.set(request, target, "ok", f"Service {service} {'stopped' if current else 'started'}.")
    return response


@router.post("/apply")
def apply(request: Request, user: str = Depends(require_user)):
    app = request.app.state
    target = safe_redirect_back(request, fallback="/")
    if not app.network_lock.acquire(blocking=False):
        app.flashes.set(request, target, "error", "A network operation is in progress. Try again when it finishes.")
        return RedirectResponse(url=target, status_code=303)
    try:
        try:
            applier.apply(request.state.db, app.cfg, actor=user)
            app.last_error = None
            app.flashes.set(request, target, "ok", "Configuration applied.")
        except applier.ApplyError as exc:
            app.last_error = str(exc)
    finally:
        app.network_lock.release()
    return RedirectResponse(url=target, status_code=303)


@router.get("/api/status")
def status(request: Request, user: str = Depends(require_user)):
    conn = request.state.db
    return {
        "dirty": dbmod.is_dirty(conn),
        "last_error": request.app.state.last_error,
        "settings": {key: dbmod.get_setting(conn, key, "false") for key in _SERVICE_FOR_TOGGLE},
        "services": service_states(),
    }
