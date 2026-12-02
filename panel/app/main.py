"""FastAPI entry point."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException

from app import auth, config, db as dbmod
from app.routers import account, acl, auth_views, hosts, lan_egress, peers, settings, users, views
from app.util import safe_redirect_back


_MIGRATIONS = Path(__file__).resolve().parent.parent / "migrations"
_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def _origin(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(url)
        if parts.scheme in {"http", "https"} and parts.hostname and parts.username is None:
            return parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        pass
    return None


def _same_origin_write(request: Request) -> bool:
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return True
    if request.headers.get("sec-fetch-site") in {"cross-site", "same-site"}:
        return False
    source = request.headers.get("origin", request.headers.get("referer"))
    if source is None:
        # CLI clients and existing scripts do not send browser origin headers.
        return True
    target = _origin(str(request.url))
    return target is not None and _origin(source) == target


def create_app() -> FastAPI:
    cfg = config.load()
    dbmod.init_db(cfg.db_path, _MIGRATIONS)
    with closing(dbmod.connect(cfg.db_path)) as conn:
        sessions = auth.SessionManager.from_db(conn)

    def request_db(request: Request):
        with closing(dbmod.connect(cfg.db_path)) as conn:
            request.state.db = conn
            yield

    app = FastAPI(title="Gateway Panel", docs_url=None, redoc_url=None,
                  dependencies=[Depends(request_db)])
    app.state.cfg = cfg
    app.state.sessions = sessions
    app.state.flashes = auth.SessionFlashes()
    app.state.login_gate = auth.LoginGate()
    app.state.network_lock = Lock()
    app.state.last_error = None

    @app.middleware("http")
    async def protect_panel(request: Request, call_next):
        if _same_origin_write(request):
            response = await call_next(request)
        else:
            response = PlainTextResponse("Cross-origin request rejected.", status_code=403)
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = _CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        return response

    app.mount("/static", StaticFiles(directory=Path(__file__).resolve().parent / "web" / "static"),
              name="static")
    for router in (auth_views, views, peers, acl, hosts, settings, account, lan_egress, users):
        app.include_router(router.router)

    @app.exception_handler(HTTPException)
    async def handle_http_error(request: Request, exc: HTTPException):
        if exc.status_code == 401 and not request.url.path.startswith("/api/"):
            return RedirectResponse(url="/login", status_code=303)
        if exc.status_code == 400 and request.method == "POST" and "text/html" in request.headers.get("accept", ""):
            return views.templates.TemplateResponse(request, "form_error.html", {
                "message": exc.detail,
                "back": safe_redirect_back(request),
            }, status_code=400)
        return await http_exception_handler(request, exc)

    return app


app = create_app()
