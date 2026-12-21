from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import audit, get_current_user, require_roles
from app.ingest.threat import enrich_threat, feeds_status
from app.models import Meta, Role, User
from app.priority import ACTION_LABEL, DEFAULT_POLICY, SSVC_TABLE, get_policy, save_policy

router = APIRouter(prefix="/api/priority", tags=["priorización"])


@router.get("/policy")
def read_policy(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict:
    return {"policy": get_policy(db), "defaults": DEFAULT_POLICY, "labels": ACTION_LABEL}


@router.put("/policy")
def update_policy(request: Request, body: dict = Body(...), db: Session = Depends(get_db),
                  user: User = Depends(require_roles(Role.admin))) -> dict:
    before = get_policy(db)
    try:
        p = save_policy(db, body)
    except (ValueError, TypeError, KeyError) as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    changed = {k: {"antes": before[k], "despues": p[k]} for k in p if p[k] != before[k]}
    audit(db, "politica_priorizacion", user, request, cambios=changed)
    db.commit()
    return {"policy": p, "defaults": DEFAULT_POLICY, "labels": ACTION_LABEL}


@router.post("/policy/reset")
def reset_policy(request: Request, db: Session = Depends(get_db),
                 user: User = Depends(require_roles(Role.admin))) -> dict:
    db.execute(delete(Meta).where(Meta.key == "priority_policy"))
    audit(db, "politica_priorizacion", user, request, cambios="valores por defecto")
    db.commit()
    return {"policy": get_policy(db), "defaults": DEFAULT_POLICY, "labels": ACTION_LABEL}


@router.get("/ssvc")
def ssvc_table(_: User = Depends(get_current_user)) -> list[dict]:
    """Árbol de decisión SSVC de CISA tal como lo usa BOSS (36 combinaciones)."""
    return [{"exploitation": k[0], "automatable": k[1], "technical_impact": k[2], "mission": k[3], "action": v}
            for k, v in SSVC_TABLE.items()]


@router.get("/feeds")
def feeds(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict:
    return feeds_status(db)


@router.post("/feeds/refresh")
def refresh_feeds(request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_roles(Role.admin, Role.analista))) -> dict:
    """Descarga el catálogo KEV vigente y consulta EPSS en internet (si BOSS_ENRICH_ONLINE lo permite)."""
    res = enrich_threat(db)
    audit(db, "amenazas_actualizadas", user, request, kev=res["kev"], epss=res["epss"], online=res["online"])
    db.commit()
    return {**res, **feeds_status(db)}
