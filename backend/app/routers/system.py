from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.demo.loader import DEMO_PASSWORD, clear_inventory, current_dataset, list_datasets, load_dataset
from app.deps import audit, get_current_user, require_roles
from app.models import App, AuditEvent, Meta, Role, Service, User
from app.schemas import AuditOut, DemoDataset, DemoLoadIn, Summary

router = APIRouter(prefix="/api", tags=["sistema"])
admin_only = require_roles(Role.admin)


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict:
    db.execute(select(1))
    return {"status": "ok"}


@router.get("/info")
def info(db: Session = Depends(get_db)) -> dict:
    """Datos públicos para la pantalla de login (sin sesión)."""
    s = get_settings()
    org = db.get(Meta, "organization")
    out = {"product": "BOSS", "version": "0.1.0", "demo_mode": s.demo_mode,
           "organization": org.value if org else None}
    if s.demo_mode:
        out["demo_password"] = DEMO_PASSWORD
        out["demo_users"] = [
            {"email": u.email, "name": u.name, "role": u.role}
            for u in db.scalars(select(User).where(User.active.is_(True), User.role != Role.admin.value)
                                .order_by(User.role, User.name))
        ]
    return out


@router.get("/summary", response_model=Summary)
def summary(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> Summary:
    def count(stmt):
        return db.scalar(select(func.count()).select_from(stmt.subquery()))

    return Summary(
        apps=count(select(App.id)),
        services=count(select(Service.id)),
        essential_services=count(select(Service.id).where(Service.essential.is_(True))),
        apps_in_essential=count(select(App.id).join(Service).where(Service.essential.is_(True))),
        apps_without_owner=count(select(App.id).where(App.owner_id.is_(None))),
        users=count(select(User.id).where(User.active.is_(True))),
        dataset=current_dataset(db),
    )


@router.get("/audit", response_model=list[AuditOut])
def audit_log(limit: int = Query(default=100, ge=1, le=500), action: str | None = None,
              db: Session = Depends(get_db),
              _: User = Depends(require_roles(Role.admin, Role.auditor))) -> list[AuditEvent]:
    stmt = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    return list(db.scalars(stmt))


# ---------- demo ----------
def _demo_enabled() -> None:
    if not get_settings().demo_mode:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "El modo demo está desactivado")


@router.get("/demo/datasets", response_model=list[DemoDataset])
def datasets(_: User = Depends(admin_only)) -> list[dict]:
    _demo_enabled()
    return list_datasets()


@router.post("/demo/load")
def demo_load(data: DemoLoadIn, request: Request, db: Session = Depends(get_db),
              admin: User = Depends(admin_only)) -> dict:
    _demo_enabled()
    try:
        counts = load_dataset(db, data.dataset)
    except KeyError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Conjunto de datos desconocido") from None
    audit(db, "demo_cargada", admin, request, conjunto=data.dataset, **counts)
    db.commit()
    return {"dataset": data.dataset, **counts}


@router.post("/demo/reset")
def demo_reset(request: Request, db: Session = Depends(get_db), admin: User = Depends(admin_only)) -> dict:
    """Vuelve a cargar el conjunto actual desde cero (o vacía el inventario si no hay ninguno)."""
    _demo_enabled()
    key = current_dataset(db)
    if key:
        counts = load_dataset(db, key)
    else:
        clear_inventory(db)
        counts = {"users": 0, "services": 0, "apps": 0}
    audit(db, "demo_reiniciada", admin, request, conjunto=key, **counts)
    db.commit()
    return {"dataset": key, **counts}


@router.post("/demo/clear", status_code=204)
def demo_clear(request: Request, db: Session = Depends(get_db), admin: User = Depends(admin_only)) -> None:
    _demo_enabled()
    clear_inventory(db)
    db.execute(Meta.__table__.delete().where(Meta.key == "organization"))
    audit(db, "demo_vaciada", admin, request)
    db.commit()
