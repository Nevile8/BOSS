from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.deps import audit, client_ip, get_current_user
from app.models import User, utcnow
from app.schemas import ChangePasswordIn, LoginIn, UserOut
from app.security import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    create_session_token,
    hash_password,
    login_limiter,
    new_csrf_token,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _set_session(response: Response, user: User) -> None:
    s = get_settings()
    max_age = s.token_minutes * 60
    response.set_cookie(SESSION_COOKIE, create_session_token(user.id), max_age=max_age, httponly=True,
                        secure=s.cookie_secure, samesite="strict", path="/")
    # La cookie CSRF la lee el frontend (no es httponly) y la devuelve en un encabezado.
    response.set_cookie(CSRF_COOKIE, new_csrf_token(), max_age=max_age, httponly=False,
                        secure=s.cookie_secure, samesite="strict", path="/")


@router.post("/login", response_model=UserOut)
def login(data: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)) -> User:
    key = f"{client_ip(request)}|{data.email}"
    if login_limiter.blocked(key):
        audit(db, "login_bloqueado", None, request, actor=data.email)
        db.commit()
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            "Demasiados intentos fallidos. Espera unos minutos e inténtalo de nuevo.")
    user = db.scalar(select(User).where(User.email == data.email))
    if not verify_password(data.password, user.password_hash if user else None) or not user or not user.active:
        login_limiter.fail(key)
        audit(db, "login_fallido", None, request, actor=data.email)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Correo o contraseña incorrectos")
    login_limiter.reset(key)
    user.last_login_at = utcnow()
    audit(db, "login", user, request)
    db.commit()
    _set_session(response, user)
    return user


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, db: Session = Depends(get_db),
           user: User = Depends(get_current_user)) -> None:
    audit(db, "logout", user, request)
    db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> User:
    return user


@router.post("/password", status_code=204)
def change_password(data: ChangePasswordIn, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)) -> None:
    if not verify_password(data.current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "La contraseña actual no es correcta")
    user.password_hash = hash_password(data.new_password)
    audit(db, "cambio_contrasena", user, request)
    db.commit()
