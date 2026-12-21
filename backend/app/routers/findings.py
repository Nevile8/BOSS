from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.db import get_db
from app.deps import get_current_user
from app.ingest.parsers import SOURCES
from app.models import (
    SEVERITY_ORDER,
    Advisory,
    Alert,
    App,
    Component,
    Finding,
    RuntimeWindow,
    Service,
    User,
)
from app.schemas import (
    AlertOut,
    AppRef,
    FindingDetail,
    FindingOut,
    FindingPage,
    FindingStats,
    RuntimeAppOut,
)

router = APIRouter(prefix="/api", tags=["hallazgos"])

_sev_rank = case({k: v for k, v in SEVERITY_ORDER.items()}, value=Advisory.severity, else_=0)
_rt_rank = case({"cargado": 2, "sin_dato": 1, "no_cargado": 0}, value=Finding.runtime_status, else_=0)
SORTS = {
    "prioridad": [Service.essential.desc(), _rt_rank.desc(), _sev_rank.desc(), Advisory.cvss.desc().nulls_last()],
    "severidad": [_sev_rank.desc(), Advisory.cvss.desc().nulls_last()],
    "reciente": [Finding.first_seen_at.desc()],
    "app": [App.name, _sev_rank.desc()],
}


def app_ref(a: App) -> AppRef:
    return AppRef(id=a.id, name=a.name, essential=a.essential, service_name=a.service.name,
                  owner_name=a.owner.name if a.owner else None)


def finding_out(f: Finding, cls=FindingOut, **extra):
    return cls(id=f.id, app=app_ref(f.app), component=f.component, advisory=f.advisory, sources=f.sources,
               alert_count=f.alert_count, fixed_version=f.fixed_version, first_seen_at=f.first_seen_at,
               last_seen_at=f.last_seen_at, runtime_status=f.runtime_status, runtime_note=f.runtime_note,
               runtime_first_seen=f.runtime_first_seen, runtime_count=f.runtime_count, **extra)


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
    sort: str = Query(default="prioridad", pattern="^(prioridad|severidad|reciente|app)$"),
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
    rows = list(db.scalars(stmt.options(joinedload(Finding.app).joinedload(App.service),
                                        joinedload(Finding.app).joinedload(App.owner))
                           .order_by(*SORTS[sort], Finding.id)))
    if source:  # sources es JSON: se filtra en Python para funcionar igual en SQLite y PostgreSQL
        rows = [f for f in rows if source in f.sources]
    return FindingPage(total=len(rows), items=[finding_out(f) for f in rows[offset:offset + limit]])


@router.get("/findings/stats", response_model=FindingStats)
def finding_stats(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> FindingStats:
    by_sev = dict(db.execute(select(Advisory.severity, func.count(Finding.id)).join(Finding).group_by(
        Advisory.severity)).all())
    by_rt = dict(db.execute(select(Finding.runtime_status, func.count()).group_by(Finding.runtime_status)).all())
    loaded_ess = db.scalar(select(func.count()).select_from(Finding).join(App).join(Service).where(
        Service.essential.is_(True), Finding.runtime_status == "cargado"))
    by_src = {SOURCES.get(k, k): n for k, n in db.execute(select(Alert.source, func.count()).group_by(Alert.source))}
    return FindingStats(
        alerts=db.scalar(select(func.count()).select_from(Alert)) or 0,
        findings=db.scalar(select(func.count()).select_from(Finding)) or 0,
        advisories=db.scalar(select(func.count(func.distinct(Finding.advisory_id)))) or 0,
        by_severity={k: by_sev.get(k, 0) for k in SEVERITY_ORDER},
        by_runtime={k: by_rt.get(k, 0) for k in ("cargado", "no_cargado", "sin_dato")},
        loaded_in_essential=loaded_ess or 0,
        by_source=by_src,
    )


@router.get("/findings/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> FindingDetail:
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Hallazgo no encontrado")
    alerts = list(db.scalars(select(Alert).where(Alert.finding_id == f.id).order_by(Alert.id)))
    return finding_out(f, FindingDetail, paths=f.paths or [], runtime_path=f.runtime_path,
                       runtime_event=f.runtime_event, alerts=[AlertOut.model_validate(a) for a in alerts])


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
