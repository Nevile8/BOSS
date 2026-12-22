"""Paso 5: alertas de runtime, incidentes con plazos legales, borrador para ANCI y panel de inicio."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.db import get_db
from app.deps import audit, get_current_user, require_roles
from app.incidents import (
    SECTORS,
    IncidentError,
    anci_draft,
    anci_markdown,
    anci_pdf,
    clocks,
    declare,
    dismiss_alert,
    get_profile,
    mark_milestone,
    next_clock,
    save_profile,
    set_status,
)
from app.models import (
    ADDRESSED_STATUSES,
    CLOSED_STATUSES,
    OPEN_STATUSES,
    App,
    Decision,
    Finding,
    Incident,
    Notification,
    Role,
    RuntimeAlert,
    Service,
    User,
    decision_findings,
)
from app.priority import assess, get_policy, sort_key

router = APIRouter(prefix="/api", tags=["incidentes"])
responders = require_roles(Role.admin, Role.analista)


class DismissIn(BaseModel):
    note: str = Field(min_length=10, max_length=1000)


class IncidentIn(BaseModel):
    alert_ids: list[int] = Field(default_factory=list, max_length=50)
    finding_ids: list[int] | None = Field(default=None, max_length=200)
    title: str = Field(min_length=5, max_length=300)
    description: str = Field(min_length=20, max_length=5000)
    aware_at: datetime | None = None
    severity: str | None = Field(default=None, pattern="^(critica|alta|media)$")


class MilestoneIn(BaseModel):
    ref: str | None = Field(default=None, max_length=120)
    note: str | None = Field(default=None, max_length=1000)
    sent_at: datetime | None = None


class IncidentStatusIn(BaseModel):
    status: str = Field(pattern="^(abierto|contenido|cerrado)$")
    note: str = Field(min_length=10, max_length=2000)


class ProfileIn(BaseModel):
    organization: str = Field(min_length=2, max_length=200)
    sector: str = Field(max_length=20)
    oiv: bool
    contact_name: str = Field(default="", max_length=120)
    contact_email: str = Field(default="", max_length=254)
    contact_phone: str = Field(default="", max_length=40)


def iso(t: datetime | None) -> str | None:
    """SQLite devuelve fechas sin zona: todas se guardan en UTC."""
    if t is None:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=UTC)).isoformat()


def _err(e: IncidentError) -> HTTPException:
    return HTTPException(e.code, str(e))


def alert_out(a: RuntimeAlert, full: bool = False) -> dict:
    out = {"id": a.id, "app_id": a.app_id, "app": a.app.name, "service": a.app.service.name,
           "essential": a.app.essential, "pod": a.pod, "root_binary": a.root_binary,
           "started_at": iso(a.started_at), "ended_at": iso(a.ended_at), "severity": a.severity,
           "title": a.title, "rules": a.rules, "iocs": a.iocs, "candidates": a.candidates, "status": a.status,
           "incident_id": a.incident_id, "dismissed_by": a.dismissed_by_name, "dismissed_note": a.dismissed_note,
           "steps": [{k: v for k, v in s.items() if full or k != "event"} for s in a.steps]}
    return out


def incident_out(db: Session, inc: Incident, now: datetime, full: bool = False) -> dict:
    apps = list(db.scalars(select(App).where(App.id.in_(inc.app_ids or [])).order_by(App.name)))
    out = {"id": inc.id, "code": inc.code, "title": inc.title, "severity": inc.severity, "status": inc.status,
           "aware_at": iso(inc.aware_at), "declared_at": iso(inc.declared_at),
           "declared_by": inc.declared_by_name, "essential_affected": inc.essential_affected,
           "oiv": bool((inc.profile or {}).get("oiv")), "sector": (inc.profile or {}).get("sector"),
           "apps": [a.name for a in apps], "next_clock": next_clock(inc, now),
           "alerts": len(inc.alerts), "findings": len(inc.findings),
           "closed_at": iso(inc.closed_at)}
    if full:
        policy = get_policy(db)
        out.update(
            description=inc.description, iocs=inc.iocs, clocks=clocks(inc, now), closing_note=inc.closing_note,
            profile=inc.profile, alerts=[alert_out(a) for a in inc.alerts],
            findings=[{"id": f.id, "advisory_id": f.advisory_id, "title": f.advisory.title, "app": f.app.name,
                       "component": f.component.name, "version": f.component.version, "status": f.status,
                       "runtime_status": f.runtime_status, "kev": f.advisory.kev,
                       "action": assess(f, policy, now).action} for f in inc.findings])
    return out


# ---------------------------------------------------------------- alertas de runtime
@router.get("/runtime/alerts")
def list_alerts(estado: str | None = Query(default=None, pattern="^(nueva|incidente|descartada)$"),
                app_id: int | None = None, db: Session = Depends(get_db),
                _: User = Depends(get_current_user)) -> list[dict]:
    stmt = select(RuntimeAlert).options(joinedload(RuntimeAlert.app).joinedload(App.service)).order_by(
        RuntimeAlert.started_at.desc())
    if estado:
        stmt = stmt.where(RuntimeAlert.status == estado)
    if app_id:
        stmt = stmt.where(RuntimeAlert.app_id == app_id)
    return [alert_out(a) for a in db.scalars(stmt.limit(200))]


@router.get("/runtime/alerts/{alert_id}")
def get_alert(alert_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict:
    a = db.get(RuntimeAlert, alert_id)
    if not a:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alerta no encontrada")
    return alert_out(a, full=True)


@router.post("/runtime/alerts/{alert_id}/dismiss")
def dismiss(alert_id: int, body: DismissIn, request: Request, db: Session = Depends(get_db),
            user: User = Depends(responders)) -> dict:
    a = db.get(RuntimeAlert, alert_id)
    if not a:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alerta no encontrada")
    if a.status != "nueva":
        raise HTTPException(status.HTTP_409_CONFLICT, "Solo se puede descartar una alerta nueva")
    dismiss_alert(db, a, user, body.note.strip())
    audit(db, "alerta_descartada", user, request, alerta=a.id)
    db.commit()
    return alert_out(a)


# ---------------------------------------------------------------- incidentes
@router.get("/incidents")
def list_incidents(estado: str | None = Query(default=None, pattern="^(abierto|contenido|cerrado|activos)$"),
                   db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict:
    now = datetime.now(UTC)
    stmt = select(Incident).order_by(Incident.aware_at.desc())
    if estado == "activos":
        stmt = stmt.where(Incident.status != "cerrado")
    elif estado:
        stmt = stmt.where(Incident.status == estado)
    return {"server_now": now.isoformat(), "items": [incident_out(db, i, now) for i in db.scalars(stmt)]}


@router.post("/incidents", status_code=201)
def create_incident(body: IncidentIn, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(responders)) -> dict:
    now = datetime.now(UTC)
    try:
        inc = declare(db, user, body.alert_ids, body.title, body.description, body.aware_at, body.finding_ids,
                      body.severity, now)
    except IncidentError as e:
        raise _err(e) from e
    audit(db, "incidente_declarado", user, request, incidente=inc.code)
    db.commit()
    return {"server_now": now.isoformat(), **incident_out(db, inc, now, full=True)}


def _incident(db: Session, incident_id: int) -> Incident:
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Incidente no encontrado")
    return inc


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict:
    now = datetime.now(UTC)
    return {"server_now": now.isoformat(), **incident_out(db, _incident(db, incident_id), now, full=True)}


@router.post("/incidents/{incident_id}/milestones/{key}")
def send_milestone(incident_id: int, key: str, body: MilestoneIn, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(responders)) -> dict:
    inc, now = _incident(db, incident_id), datetime.now(UTC)
    try:
        mark_milestone(db, user, inc, key, body.ref, body.note, body.sent_at, now)
    except IncidentError as e:
        raise _err(e) from e
    audit(db, "incidente_hito", user, request, incidente=inc.code, hito=key)
    db.commit()
    return {"server_now": now.isoformat(), **incident_out(db, inc, now, full=True)}


@router.post("/incidents/{incident_id}/status")
def change_incident_status(incident_id: int, body: IncidentStatusIn, request: Request,
                           db: Session = Depends(get_db), user: User = Depends(responders)) -> dict:
    inc, now = _incident(db, incident_id), datetime.now(UTC)
    try:
        set_status(db, user, inc, body.status, body.note.strip(), now)
    except IncidentError as e:
        raise _err(e) from e
    audit(db, "incidente_estado", user, request, incidente=inc.code, estado=body.status)
    db.commit()
    return {"server_now": now.isoformat(), **incident_out(db, inc, now, full=True)}


@router.get("/incidents/{incident_id}/anci")
def anci(incident_id: int, request: Request, formato: str = Query(default="md", pattern="^(md|txt|pdf|json)$"),
         db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Borrador de alerta temprana para ANCI, con IoCs, CVE vinculadas, decisiones previas y hashes de evidencia."""
    inc = _incident(db, incident_id)
    draft = anci_draft(db, inc, user)
    audit(db, "borrador_anci_exportado", user, request, incidente=inc.code, formato=formato)
    db.commit()
    name = f"boss-{inc.code.lower()}-alerta-temprana"
    if formato == "json":
        return draft
    if formato == "pdf":
        return Response(anci_pdf(draft), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{name}.pdf"'})
    text = anci_markdown(draft)
    if formato == "txt":
        text = text.replace("`", "").replace("# ", "").replace("> ", "")
    media = "text/markdown" if formato == "md" else "text/plain"
    return Response(text, media_type=f"{media}; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}.{formato}"'})


# ---------------------------------------------------------------- perfil de la organización
@router.get("/org/profile")
def org_profile(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict:
    return {**get_profile(db), "sectors": SECTORS}


@router.put("/org/profile")
def update_org_profile(body: ProfileIn, request: Request, db: Session = Depends(get_db),
                       user: User = Depends(require_roles(Role.admin))) -> dict:
    try:
        prof = save_profile(db, body.model_dump())
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
    audit(db, "perfil_organizacion", user, request, sector=prof["sector"], oiv=prof["oiv"])
    db.commit()
    return {**prof, "sectors": SECTORS}


# ---------------------------------------------------------------- panel de inicio (N-30)
@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    now = datetime.now(UTC)
    policy = get_policy(db)
    active = list(db.scalars(select(Finding).where(Finding.status.not_in(CLOSED_STATUSES)).options(
        joinedload(Finding.app).joinedload(App.service), joinedload(Finding.advisory),
        joinedload(Finding.component))))
    pairs = [(f, assess(f, policy, now)) for f in active]
    decided = _decided_ids(db)
    open_pairs = [(f, a) for f, a in pairs if f.status in OPEN_STATUSES]
    resolved = list(db.execute(select(Finding.sla_start_at, Finding.first_seen_at, Finding.resolved_at).where(
        Finding.resolved_at.is_not(None))).all())
    days = [((r[2] if r[2].tzinfo else r[2].replace(tzinfo=UTC))
             - ((r[0] or r[1]) if (r[0] or r[1]).tzinfo else (r[0] or r[1]).replace(tzinfo=UTC))
             ).total_seconds() / 86400 for r in resolved]
    by_action = {k: 0 for k in ("act", "attend", "track_star", "track")}
    for _, a in pairs:
        by_action[a.action] += 1

    def item(f: Finding, a) -> dict:
        return {"id": f.id, "advisory_id": f.advisory_id, "title": f.advisory.title, "app": f.app.name,
                "component": f.component.name, "action": a.action, "score": a.score, "sla_state": a.sla_state,
                "due_at": iso(a.due_at), "remaining_hours": a.remaining_hours, "status": f.status,
                "runtime_status": f.runtime_status, "kev": f.advisory.kev}

    mine = [(f, a) for f, a in open_pairs if f.app.owner_id == user.id]
    responsible = _decided_ids(db, Decision.responsible_id == user.id)
    assigned = sorted([(f, a) for f, a in pairs if f.app.owner_id == user.id or f.id in responsible],
                      key=lambda p: sort_key(p[1]))
    due_soon = sorted([(f, a) for f, a in (mine if user.role == Role.dueno_app.value else open_pairs)
                       if a.sla_state in ("por_vencer", "vencido")], key=lambda p: p[1].due_at)
    approvals = list(db.scalars(select(Decision).where(Decision.status == "pendiente",
                                                       Decision.approver_id == user.id)
                                .order_by(Decision.created_at)))
    reviews = list(db.scalars(select(Decision).where(
        Decision.status == "aprobada", Decision.review_date.is_not(None),
        Decision.review_date <= (now + timedelta(days=14)).date()).order_by(Decision.review_date)))
    incidents = list(db.scalars(select(Incident).where(Incident.status != "cerrado").order_by(Incident.aware_at)))
    essential_loaded = [p for p in open_pairs if p[0].app.essential and p[0].runtime_status == "cargado"]
    return {
        "server_now": now.isoformat(),
        "kpis": {
            "open": len(open_pairs),
            "addressed": sum(1 for f, _ in pairs if f.status in ADDRESSED_STATUSES),
            "overdue": sum(1 for _, a in pairs if a.sla_state == "vencido"),
            "due_soon": sum(1 for _, a in pairs if a.sla_state == "por_vencer"),
            "without_decision": sum(1 for f, _ in open_pairs if f.id not in decided),
            "loaded_in_essential": len(essential_loaded),
            "kev_open": sum(1 for f, _ in open_pairs if f.advisory.kev),
            "mttr_days": round(sum(days) / len(days), 1) if days else None,
            "resolved": len(days),
            "alerts_new": db.scalar(select(func.count()).select_from(RuntimeAlert).where(
                RuntimeAlert.status == "nueva")) or 0,
            "incidents_open": len(incidents),
        },
        "by_action": by_action,
        "top": [item(f, a) for f, a in sorted(open_pairs, key=lambda p: sort_key(p[1]))[:6]],
        "essential_loaded": [item(f, a) for f, a in sorted(essential_loaded, key=lambda p: sort_key(p[1]))[:6]],
        "incidents": [incident_out(db, i, now) for i in incidents],
        "for_you": {
            "role": user.role,
            "assigned": [item(f, a) for f, a in assigned[:8]],
            "assigned_total": len(assigned),
            "due_soon": [item(f, a) for f, a in due_soon[:8]],
            "due_soon_total": len(due_soon),
            "approvals": [{"id": d.id, "kind": d.kind, "advisory_id": d.advisory_id,
                           "apps": sorted({f.app.name for f in d.findings}), "proposed_by": d.proposed_by_name,
                           "created_at": iso(d.created_at)} for d in approvals],
            "reviews": [{"id": d.id, "kind": d.kind, "advisory_id": d.advisory_id,
                         "apps": sorted({f.app.name for f in d.findings}), "review_date": d.review_date.isoformat()}
                        for d in reviews if user.role != Role.dueno_app.value or d.responsible_id == user.id
                        or d.proposed_by_id == user.id][:6],
            "unread": db.scalar(select(func.count()).select_from(Notification).where(
                Notification.user_id == user.id, Notification.read_at.is_(None))) or 0,
        },
        "services": [{"name": s.name, "essential": s.essential,
                      "open": sum(1 for f, _ in open_pairs if f.app.service_id == s.id),
                      "act": sum(1 for f, a in open_pairs if f.app.service_id == s.id and a.action == "act"),
                      "loaded": sum(1 for f, _ in open_pairs if f.app.service_id == s.id
                                    and f.runtime_status == "cargado")}
                     for s in db.scalars(select(Service).order_by(Service.essential.desc(), Service.name))],
    }


def _decided_ids(db: Session, *where) -> set[int]:
    """Hallazgos con una decisión vigente (pendiente, aprobada o aplicada)."""
    df = decision_findings.c
    return set(db.scalars(select(df.finding_id).join(Decision, Decision.id == df.decision_id).where(
        Decision.status.in_(("pendiente", "aprobada", "aplicada")), *where)))
