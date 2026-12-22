from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app import ledger
from app.db import get_db
from app.deps import audit, get_current_user
from app.ingest.parsers import SOURCES
from app.models import (
    ADDRESSED_STATUSES,
    CLOSED_STATUSES,
    OPEN_STATUSES,
    SEVERITY_ORDER,
    Advisory,
    Alert,
    App,
    Component,
    Finding,
    FindingEvent,
    FindingStatus,
    Role,
    RuntimeWindow,
    Service,
    User,
)
from app.priority import ACTIONS, Assessment, assess, get_policy, sort_key
from app.schemas import (
    AlertOut,
    AppRef,
    AssessmentOut,
    FindingDetail,
    FindingEventOut,
    FindingOut,
    FindingPage,
    FindingStats,
    RuntimeAppOut,
    StatusChangeIn,
)

router = APIRouter(prefix="/api", tags=["hallazgos"])

_sev_rank = case({k: v for k, v in SEVERITY_ORDER.items()}, value=Advisory.severity, else_=0)
_rt_rank = case({"cargado": 2, "sin_dato": 1, "no_cargado": 0}, value=Finding.runtime_status, else_=0)
SORTS = {
    # "prioridad" se ordena después en Python con el motor de priorización (acción SSVC y puntaje).
    "prioridad": [Service.essential.desc(), _rt_rank.desc(), _sev_rank.desc(), Advisory.cvss.desc().nulls_last()],
    "severidad": [_sev_rank.desc(), Advisory.cvss.desc().nulls_last()],
    "reciente": [Finding.first_seen_at.desc()],
    "app": [App.name, _sev_rank.desc()],
    "plazo": [Finding.id],
}
STATUS_GROUPS = {"activos": OPEN_STATUSES | ADDRESSED_STATUSES, "abiertos": OPEN_STATUSES,
                 "atendidos": ADDRESSED_STATUSES, "cerrados": CLOSED_STATUSES}
# Mitigar y aceptar el riesgo no son cambios directos: pasan por una decisión con aprobación (paso 4).
TRANSITIONS = {
    "nuevo": {"investigando", "parchado", "cerrado"},
    "investigando": {"parchado", "cerrado"},
    "reabierto": {"investigando", "parchado", "cerrado"},
    "mitigado": {"investigando", "parchado", "cerrado", "reabierto"},
    "riesgo_aceptado": {"investigando", "parchado", "cerrado", "reabierto"},
    "parchado": {"reabierto"},
    "cerrado": {"reabierto"},
}
NOTE_REQUIRED = {"cerrado", "reabierto"}
OWNER_ALLOWED = {"investigando", "parchado"}


def app_ref(a: App) -> AppRef:
    return AppRef(id=a.id, name=a.name, essential=a.essential, service_name=a.service.name,
                  owner_name=a.owner.name if a.owner else None)


def finding_out(f: Finding, a: Assessment, cls=FindingOut, **extra):
    return cls(id=f.id, app=app_ref(f.app), component=f.component, advisory=f.advisory, sources=f.sources,
               alert_count=f.alert_count, fixed_version=f.fixed_version, first_seen_at=f.first_seen_at,
               last_seen_at=f.last_seen_at, runtime_status=f.runtime_status, runtime_note=f.runtime_note,
               runtime_first_seen=f.runtime_first_seen, runtime_count=f.runtime_count, status=f.status,
               status_changed_at=f.status_changed_at, resolved_at=f.resolved_at,
               active_sources=f.active_sources or [], assessment=AssessmentOut(**a.as_dict()), **extra)


def allowed_status(f: Finding, user: User) -> list[str]:
    nxt = TRANSITIONS.get(f.status, set())
    if user.role in (Role.admin.value, Role.analista.value):
        return sorted(nxt)
    if user.role == Role.dueno_app.value and f.app.owner_id == user.id:
        return sorted(nxt & OWNER_ALLOWED)
    return []


def _assessed(db: Session, rows: list[Finding]) -> list[tuple[Finding, Assessment]]:
    policy, now = get_policy(db), datetime.now(UTC)
    return [(f, assess(f, policy, now)) for f in rows]


def _base():
    return (select(Finding).join(App, Finding.app_id == App.id).join(Service, App.service_id == Service.id)
            .join(Advisory, Finding.advisory_id == Advisory.id).join(Component, Finding.component_id == Component.id))


@router.get("/findings", response_model=FindingPage)
def list_findings(
    q: str | None = Query(default=None, max_length=120),
    app_id: int | None = None,
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low|unknown)$"),
    runtime: str | None = Query(default=None, pattern="^(cargado|no_cargado|sin_dato)$"),
    essential: bool | None = None,
    source: str | None = Query(default=None, max_length=40),
    estado: str | None = Query(default=None, pattern="^(activos|abiertos|atendidos|cerrados|nuevo|investigando|"
                                                     "mitigado|riesgo_aceptado|parchado|reabierto|cerrado)$"),
    action: str | None = Query(default=None, pattern="^(act|attend|track_star|track)$"),
    sla: str | None = Query(default=None, pattern="^(a_tiempo|por_vencer|vencido|atendido|cumplido|fuera_de_plazo)$"),
    kev: bool | None = None,
    sort: str = Query(default="prioridad", pattern="^(prioridad|severidad|reciente|app|plazo)$"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> FindingPage:
    stmt = _base()
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(Advisory.id).like(like), func.lower(Component.name).like(like),
                              func.lower(Advisory.title).like(like), func.lower(App.name).like(like),
                              func.lower(Component.purl).like(like)))
    if app_id:
        stmt = stmt.where(Finding.app_id == app_id)
    if severity:
        stmt = stmt.where(Advisory.severity == severity)
    if runtime:
        stmt = stmt.where(Finding.runtime_status == runtime)
    if essential is not None:
        stmt = stmt.where(Service.essential.is_(essential))
    if estado:
        stmt = stmt.where(Finding.status.in_(STATUS_GROUPS.get(estado, {estado})))
    if kev is not None:
        stmt = stmt.where(Advisory.kev.is_(kev))
    rows = list(db.scalars(stmt.options(joinedload(Finding.app).joinedload(App.service),
                                        joinedload(Finding.app).joinedload(App.owner))
                           .order_by(*SORTS[sort], Finding.id)))
    if source:  # sources es JSON: se filtra en Python para funcionar igual en SQLite y PostgreSQL
        rows = [f for f in rows if source in f.sources]
    pairs = _assessed(db, rows)
    if action:
        pairs = [p for p in pairs if p[1].action == action]
    if sla:
        pairs = [p for p in pairs if p[1].sla_state == sla]
    if sort == "prioridad":
        pairs.sort(key=lambda p: sort_key(p[1]))
    elif sort == "plazo":
        pairs.sort(key=lambda p: (p[1].remaining_hours is None, p[1].due_at))
    return FindingPage(total=len(pairs), items=[finding_out(f, a) for f, a in pairs[offset:offset + limit]])


@router.get("/findings/stats", response_model=FindingStats)
def finding_stats(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> FindingStats:
    by_sev = dict(db.execute(select(Advisory.severity, func.count(Finding.id)).join(Finding).group_by(
        Advisory.severity)).all())
    by_rt = dict(db.execute(select(Finding.runtime_status, func.count()).group_by(Finding.runtime_status)).all())
    loaded_ess = db.scalar(select(func.count()).select_from(Finding).join(App).join(Service).where(
        Service.essential.is_(True), Finding.runtime_status == "cargado"))
    by_src = {SOURCES.get(k, k): n for k, n in db.execute(select(Alert.source, func.count()).group_by(Alert.source))}
    by_status = dict(db.execute(select(Finding.status, func.count()).group_by(Finding.status)).all())
    active = list(db.scalars(select(Finding).where(Finding.status.not_in(CLOSED_STATUSES)).options(
        joinedload(Finding.app).joinedload(App.service), joinedload(Finding.advisory))))
    by_action = dict.fromkeys(reversed(ACTIONS), 0)
    by_sla = {"vencido": 0, "por_vencer": 0, "a_tiempo": 0, "atendido": 0}
    kev_open = 0
    for f, a in _assessed(db, active):
        by_action[a.action] += 1
        by_sla[a.sla_state] = by_sla.get(a.sla_state, 0) + 1
        kev_open += f.advisory.kev
    return FindingStats(
        alerts=db.scalar(select(func.count()).select_from(Alert)) or 0,
        findings=db.scalar(select(func.count()).select_from(Finding)) or 0,
        advisories=db.scalar(select(func.count(func.distinct(Finding.advisory_id)))) or 0,
        by_severity={k: by_sev.get(k, 0) for k in SEVERITY_ORDER},
        by_runtime={k: by_rt.get(k, 0) for k in ("cargado", "no_cargado", "sin_dato")},
        loaded_in_essential=loaded_ess or 0,
        by_source=by_src,
        by_status={k.value: by_status.get(k.value, 0) for k in FindingStatus},
        by_action=by_action,
        by_sla=by_sla,
        kev_open=kev_open,
    )


@router.get("/findings/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: int, db: Session = Depends(get_db),
                user: User = Depends(get_current_user)) -> FindingDetail:
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Hallazgo no encontrado")
    return _detail(db, f, user)


def _detail(db: Session, f: Finding, user: User) -> FindingDetail:
    alerts = list(db.scalars(select(Alert).where(Alert.finding_id == f.id).order_by(Alert.id)))
    events = list(db.scalars(select(FindingEvent).where(FindingEvent.finding_id == f.id).order_by(
        FindingEvent.ts.desc(), FindingEvent.id.desc())))
    return finding_out(f, assess(f, get_policy(db)), FindingDetail, paths=f.paths or [],
                       runtime_path=f.runtime_path, runtime_event=f.runtime_event,
                       alerts=[AlertOut.model_validate(a) for a in alerts],
                       events=[FindingEventOut.model_validate(e) for e in events],
                       allowed_status=allowed_status(f, user))


@router.post("/findings/{finding_id}/status", response_model=FindingDetail)
def change_status(finding_id: int, body: StatusChangeIn, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(get_current_user)) -> FindingDetail:
    """Cambia el estado del ciclo de vida. Queda en la historia del hallazgo y en la auditoría."""
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Hallazgo no encontrado")
    allowed = allowed_status(f, user)
    if not allowed and user.role not in (Role.admin.value, Role.analista.value, Role.dueno_app.value):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Tu rol no puede cambiar el estado de hallazgos")
    if body.status not in allowed:
        raise HTTPException(status.HTTP_409_CONFLICT if body.status not in TRANSITIONS.get(f.status, set())
                            else status.HTTP_403_FORBIDDEN,
                            f"No se puede pasar de '{f.status}' a '{body.status}'")
    note = (body.note or "").strip() or None
    if body.status in NOTE_REQUIRED and not note:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Este cambio de estado necesita un motivo")
    now = datetime.now(UTC)
    db.add(FindingEvent(finding_id=f.id, ts=now, kind="estado", from_status=f.status, to_status=body.status,
                        actor=user.name, user_id=user.id, note=note))
    prev, f.status, f.status_changed_at = f.status, body.status, now
    if body.status in CLOSED_STATUSES:
        f.resolved_at = now
    elif body.status == FindingStatus.reabierto.value:
        f.resolved_at, f.sla_start_at = None, now
    ledger.append(db, "estado_cambiado", {"finding_id": f.id, "app": f.app.name, "advisory": f.advisory_id,
                                          "from": prev, "to": body.status, "note": note}, user, subject=f.advisory_id)
    audit(db, "hallazgo_estado", user, request, hallazgo=f.id, desde=prev, hacia=body.status)
    db.commit()
    db.refresh(f)
    return _detail(db, f, user)


@router.get("/runtime", response_model=list[RuntimeAppOut])
def runtime_overview(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> list[RuntimeAppOut]:
    """Por app: la última ventana de eBPF y cuántos hallazgos quedaron cargados, no cargados o sin dato."""
    counts: dict[int, dict[str, int]] = {}
    for app_id, st, n in db.execute(select(Finding.app_id, Finding.runtime_status, func.count()).group_by(
            Finding.app_id, Finding.runtime_status)):
        counts.setdefault(app_id, {})[st] = n
    windows = {w.app_id: w for w in db.scalars(select(RuntimeWindow))}
    out = []
    apps = db.scalars(select(App).join(Service).options(joinedload(App.service), joinedload(App.owner))
                      .order_by(Service.essential.desc(), App.name))
    for a in apps:
        w = windows.get(a.id)
        c = counts.get(a.id, {})
        out.append(RuntimeAppOut(app=app_ref(a), start_at=w.start_at if w else None, end_at=w.end_at if w else None,
                                 events=w.events if w else 0, pods=w.pods if w else [],
                                 import_id=w.import_id if w else None, cargado=c.get("cargado", 0),
                                 no_cargado=c.get("no_cargado", 0), sin_dato=c.get("sin_dato", 0)))
    return out
