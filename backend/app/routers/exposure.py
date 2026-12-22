from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.db import get_db
from app.deps import audit, get_current_user
from app.models import Advisory, AdvisoryAlias, App, Component, Decision, Finding, Notification, User
from app.schemas import NotificationOut

router = APIRouter(prefix="/api", tags=["exposición"])


@router.get("/exposure/suggest")
def suggest(q: str = Query(min_length=2, max_length=80), db: Session = Depends(get_db),
            _: User = Depends(get_current_user)) -> list[dict]:
    like = f"{q.lower()}%"
    advs = db.execute(select(AdvisoryAlias.alias, Advisory.title).join(Advisory).where(
        func.lower(AdvisoryAlias.alias).like(like)).limit(8)).all()
    pkgs = db.scalars(select(Component.name).distinct().where(func.lower(Component.name).like(like)).limit(8)).all()
    return [{"value": a, "label": (t or "")[:80], "type": "vulnerabilidad"} for a, t in advs] + \
        [{"value": p, "label": "paquete", "type": "paquete"} for p in pkgs]


@router.get("/exposure")
def were_we_exposed(request: Request, q: str = Query(min_length=2, max_length=120), db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)) -> dict:
    """¿Estuvimos expuestos? Responde por servicio con los datos vivos de la base. La consulta queda auditada."""
    term = q.strip()
    adv_ids = set(db.scalars(select(AdvisoryAlias.advisory_id).where(func.lower(AdvisoryAlias.alias) == term.lower())))
    adv_ids |= set(db.scalars(select(Advisory.id).where(func.lower(Advisory.id) == term.lower())))
    stmt = (select(Finding).join(Component, Finding.component_id == Component.id)
            .options(joinedload(Finding.app).joinedload(App.service), joinedload(Finding.app).joinedload(App.owner)))
    conds = [func.lower(Component.name) == term.lower(), func.lower(Component.purl).like(f"%/{term.lower()}@%")]
    if adv_ids:
        conds.append(Finding.advisory_id.in_(adv_ids))
    findings = list(db.scalars(stmt.where(or_(*conds))).unique())
    now = datetime.now(UTC)
    services: dict[str, dict] = {}
    for f in sorted(findings, key=lambda f: (not f.app.essential, f.app.name, f.advisory_id)):
        last = db.scalar(select(Decision).where(Decision.findings.any(Finding.id == f.id))
                         .order_by(Decision.created_at.desc()).limit(1))
        loaded = f.runtime_status == "cargado"
        svc = services.setdefault(f.app.service.name, {"service": f.app.service.name, "essential": f.app.essential,
                                                       "exposed": False, "apps": []})
        svc["exposed"] |= loaded
        svc["apps"].append({
            "finding_id": f.id, "app": f.app.name, "owner": f.app.owner.name if f.app.owner else None,
            "advisory": f.advisory_id, "title": f.advisory.title, "kev": f.advisory.kev,
            "component": f"{f.component.name}@{f.component.version or '?'}", "status": f.status,
            "runtime_status": f.runtime_status, "runtime_first_seen": f.runtime_first_seen,
            "runtime_path": f.runtime_path, "detected_at": f.first_seen_at, "resolved_at": f.resolved_at,
            "window_from": f.runtime_first_seen or f.first_seen_at, "window_to": f.resolved_at,
            "last_decision": {"id": last.id, "kind": last.kind, "status": last.status,
                              "date": last.created_at} if last else None,
        })
    out = sorted(services.values(), key=lambda s: (not s["exposed"], not s["essential"], s["service"]))
    loaded_apps = sorted({a["app"] for s in out for a in s["apps"] if a["runtime_status"] == "cargado"})
    if not findings:
        answer = f"No: ninguna app del inventario tiene '{term}' según los escáneres importados."
    elif loaded_apps:
        answer = (f"Sí: {len(loaded_apps)} app(s) lo cargaron en memoria según eBPF ({', '.join(loaded_apps)}), "
                  f"en {sum(1 for s in out if s['exposed'])} servicio(s).")
    else:
        answer = (f"Presente en {len({a['app'] for s in out for a in s['apps']})} app(s), pero eBPF no lo vio "
                  "cargado en memoria (o no hay datos de ejecución).")
    audit(db, "consulta_exposicion", user, request, consulta=term, hallazgos=len(findings), apps_cargadas=loaded_apps)
    db.commit()
    return {"query": term, "asked_at": now, "asked_by": user.name, "answer": answer, "exposed": bool(loaded_apps),
            "advisories": sorted(adv_ids), "findings": len(findings), "services": out}


@router.get("/notifications")
def my_notifications(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    rows = list(db.scalars(select(Notification).where(Notification.user_id == user.id)
                           .order_by(Notification.ts.desc(), Notification.id.desc()).limit(50)))
    unread = db.scalar(select(func.count()).select_from(Notification).where(
        Notification.user_id == user.id, Notification.read_at.is_(None))) or 0
    return {"unread": unread, "items": [NotificationOut.model_validate(n) for n in rows]}


@router.post("/notifications/read")
def mark_read(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    now = datetime.now(UTC)
    for n in db.scalars(select(Notification).where(Notification.user_id == user.id, Notification.read_at.is_(None))):
        n.read_at = now
    db.commit()
    return {"ok": True}
