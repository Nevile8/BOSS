from collections.abc import Callable

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import AuditEvent, Role, User
from app.security import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE, read_session_token

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(SESSION_COOKIE)
    user_id = read_session_token(token) if token else None
    user = db.get(User, user_id) if user_id else None
    if not user or not user.active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sesión no válida o expirada")
    # Protección CSRF de doble envío: en métodos que cambian datos, el encabezado debe
    # coincidir con la cookie (que el atacante no puede leer desde otro sitio).
    if request.method not in SAFE_METHODS:
        cookie = request.cookies.get(CSRF_COOKIE)
        header = request.headers.get(CSRF_HEADER)
        if not cookie or cookie != header:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Falta o no coincide el token CSRF")
    return user


def require_roles(*roles: Role) -> Callable[..., User]:
    allowed = {r.value for r in roles}

    def checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Tu rol no permite esta acción")
        return user

    return checker


def audit(db: Session, action: str, user: User | None, request: Request | None, actor: str | None = None,
          **detail) -> None:
    db.add(
        AuditEvent(
            user_id=user.id if user else None,
            actor=actor or (user.email if user else "anónimo"),
            action=action,
            detail=detail,
            ip=client_ip(request) if request else None,
        )
    )
