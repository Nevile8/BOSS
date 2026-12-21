from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.db import SessionLocal
from app.demo.loader import ensure_admin
from app.routers import auth, findings, imports, inventory, priority, system, users


@asynccontextmanager
async def lifespan(_: FastAPI):
    with SessionLocal() as db:
        ensure_admin(db)
    yield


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


for r in (auth.router, users.router, inventory.router, imports.router, findings.router, priority.router,
          system.router):
    app.include_router(r)
