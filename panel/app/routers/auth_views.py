"""Login/logout views."""
from __future__ import annotations

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app import auth, db as dbmod
from app.routers.views import templates

router = APIRouter()


def _login_form(request: Request, error: str | None = None, status_code: int = 200):
    return templates.TemplateResponse(request, "login.html", {
        "gateway_name": request.app.state.cfg.gateway_name,
        "error": error,
    }, status_code=status_code)


@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return _login_form(request)


@router.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    conn = request.state.db
    gate = request.app.state.login_gate
    address = request.client.host if request.client else ""
    retry_after = gate.retry_after(address)
    if retry_after or not gate.slots.acquire(blocking=False):
        response = _login_form(request, "Sign-in limit reached. Try again shortly.", 429)
        response.headers["Retry-After"] = str(retry_after or 1)
        return response
    try:
        version = auth.authenticate(conn, username, password)
        gate.record(address, version is not None)
    finally:
        gate.slots.release()
    if version is None:
        return _login_form(request, "Invalid credentials.", 401)
    response = RedirectResponse(url="/", status_code=303)
    request.app.state.sessions.set_cookie(request, response, username, version)
    dbmod.audit(conn, username, "login")
    return response


@router.post("/logout")
def logout(request: Request):
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(auth.SessionManager.COOKIE_NAME, httponly=True, samesite="strict",
                           secure=request.url.scheme == "https")
    return response
