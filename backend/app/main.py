import asyncio
import contextlib
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import get_settings
from app.db import SessionLocal
from app.decisions import expire_due
from app.demo.loader import ensure_admin
from app.incidents import check_clocks
from app.routers import (
    auth,
    decisions,
    exposure,
    findings,
    imports,
    incidents,
    inventory,
    priority,
    system,
    users,
)

log = logging.getLogger("boss")
# Cada minuto: los plazos de incidentes se miden en minutos (aviso CMF en 30, alerta temprana en 3 horas).
EXPIRY_EVERY_SECONDS = 60


def _expire_once() -> None:
    with SessionLocal() as db:
        if expire_due(db) + check_clocks(db):
            db.commit()


async def _expiry_loop() -> None:
    """Revisa las decisiones cuya fecha de revisión llegó y los plazos de reporte de los incidentes abiertos."""
    while True:
        await asyncio.sleep(EXPIRY_EVERY_SECONDS)
        try:
            await asyncio.to_thread(_expire_once)
        except Exception:
            log.exception("Revisión de vencimientos")


@asynccontextmanager
async def lifespan(_: FastAPI):
    with SessionLocal() as db:
        ensure_admin(db)
    with contextlib.suppress(Exception):
        _expire_once()
    task = asyncio.create_task(_expiry_loop())
    yield
    task.cancel()


app = FastAPI(
    title="BOSS API",
    description="BOSS (Bitácora Open Source Software): decisiones sobre vulnerabilidades open source con evidencia.",
    version="0.1.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(RequestValidationError)
async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    """Devuelve el primer error en español legible, además de la lista completa."""
    errors = exc.errors()
    first = errors[0] if errors else {}
    field = ".".join(str(p) for p in first.get("loc", [])[1:])
    msg = str(first.get("msg", "Datos no válidos")).removeprefix("Value error, ")
    detail = f"{field}: {msg}" if field else msg
    listed = [{"loc": e.get("loc"), "msg": e.get("msg")} for e in errors]
    return JSONResponse(status_code=422, content={"detail": detail, "errors": listed})


_STATIC_CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self'; "
               "connect-src 'self'; frame-ancestors 'none'")


def _mount_frontend(static_dir: str) -> None:
    """Versión de escritorio: sirve el frontend compilado desde la misma API (sin nginx)."""
    root = Path(static_dir).resolve()
    index = root / "index.html"
    if not index.is_file():
        log.warning("BOSS_STATIC_DIR no tiene index.html: %s", root)
        return
    app.mount("/assets", StaticFiles(directory=root / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str) -> FileResponse:
        if path.startswith("api/"):
            raise HTTPException(status_code=404, detail="No encontrado")
        target = (root / path).resolve()
        if path and target.is_file() and target.is_relative_to(root):
            return FileResponse(target, headers={"Cache-Control": "public, max-age=3600"})
        return FileResponse(index, headers={"Content-Security-Policy": _STATIC_CSP})


for r in (auth.router, users.router, inventory.router, imports.router, findings.router, priority.router,
          decisions.router, exposure.router, incidents.router, system.router):
    app.include_router(r)

if get_settings().static_dir:
    _mount_frontend(get_settings().static_dir)
