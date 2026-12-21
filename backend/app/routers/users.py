from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import audit, get_current_user, require_roles
from app.models import ROLE_LABELS, Role, User
from app.schemas import UserBrief, UserCreate, UserOut, UserUpdate
from app.security import hash_password

router = APIRouter(prefix="/api/users", tags=["usuarios"])
admin_only = require_roles(Role.admin)


@router.get("/roles")
def roles(_: User = Depends(get_current_user)) -> list[dict]:
    return [{"value": r.value, "label": ROLE_LABELS[r]} for r in Role]


@router.get("/brief", response_model=list[UserBrief])
def brief(role: Role | None = None, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> list[User]:
    """Lista corta de usuarios activos para los selectores (dueño de app, aprobador)."""
    q = select(User).where(User.active.is_(True)).order_by(User.name)
    if role:
        q = q.where(User.role == role.value)
    return list(db.scalars(q))


@router.get("", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), _: User = Depends(admin_only)) -> list[User]:
    return list(db.scalars(select(User).order_by(User.name)))


@router.post("", response_model=UserOut, status_code=201)
def create_user(data: UserCreate, request: Request, db: Session = Depends(get_db),
                admin: User = Depends(admin_only)) -> User:
    if db.scalar(select(User).where(User.email == data.email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Ya existe un usuario con ese correo")
    user = User(email=data.email, name=data.name.strip(), title=data.title, role=data.role.value,
                team=data.team, password_hash=hash_password(data.password))
    db.add(user)
    db.flush()
    audit(db, "usuario_creado", admin, request, usuario=user.email, rol=user.role)
    db.commit()
    return user


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: int, data: UserUpdate, request: Request, db: Session = Depends(get_db),
                admin: User = Depends(admin_only)) -> User:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Usuario no encontrado")
    changes = data.model_dump(exclude_unset=True)
    # Evita quedarse sin ningún administrador activo.
    demoting = ("role" in changes and changes["role"] != Role.admin) or changes.get("active") is False
    if user.role == Role.admin.value and demoting:
        admins = db.scalar(select(func.count()).select_from(User).where(User.role == Role.admin.value,
                                                                         User.active.is_(True)))
        if admins <= 1:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Debe quedar al menos un administrador activo")
    if "password" in changes:
        user.password_hash = hash_password(changes.pop("password"))
        changes["password"] = "(cambiada)"
    for k, v in changes.items():
        if k == "password":
            continue
        setattr(user, k, v.value if isinstance(v, Role) else v)
    audit(db, "usuario_modificado", admin, request, usuario=user.email,
          cambios={k: (v.value if isinstance(v, Role) else v) for k, v in changes.items()})
    db.commit()
    return user
