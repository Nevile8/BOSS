import csv
import io

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.db import get_db
from app.deps import audit, get_current_user, require_roles
from app.models import App, Environment, Role, Service, User
from app.schemas import AppIn, AppOut, CsvImportResult, ServiceIn, ServiceOut

router = APIRouter(prefix="/api", tags=["inventario"])
editor = require_roles(Role.admin, Role.analista)

MAX_CSV_BYTES = 1_000_000
CSV_COLUMNS = ["nombre", "servicio", "servicio_esencial", "dueno_correo", "equipo", "ambiente", "lenguaje",
               "version", "repositorio", "namespace", "workload", "imagen", "expuesta_internet", "descripcion"]
TRUE_WORDS = {"si", "sí", "s", "yes", "y", "true", "1", "x"}


# ---------- servicios ----------
def _service_out(svc: Service, count: int) -> ServiceOut:
    out = ServiceOut.model_validate(svc)
    out.app_count = count
    return out


@router.get("/services", response_model=list[ServiceOut])
def list_services(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> list[ServiceOut]:
    rows = db.execute(
        select(Service, func.count(App.id)).outerjoin(App).group_by(Service.id).order_by(Service.essential.desc(),
                                                                                         Service.name)
    ).all()
    return [_service_out(s, c) for s, c in rows]


@router.post("/services", response_model=ServiceOut, status_code=201)
def create_service(data: ServiceIn, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(editor)) -> ServiceOut:
    if db.scalar(select(Service).where(func.lower(Service.name) == data.name.strip().lower())):
        raise HTTPException(status.HTTP_409_CONFLICT, "Ya existe un servicio con ese nombre")
    svc = Service(name=data.name.strip(), description=data.description, essential=data.essential)
    db.add(svc)
    db.flush()
    audit(db, "servicio_creado", user, request, servicio=svc.name, esencial=svc.essential)
    db.commit()
    return _service_out(svc, 0)


@router.put("/services/{service_id}", response_model=ServiceOut)
def update_service(service_id: int, data: ServiceIn, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(editor)) -> ServiceOut:
    svc = db.get(Service, service_id)
    if not svc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Servicio no encontrado")
    clash = db.scalar(select(Service).where(func.lower(Service.name) == data.name.strip().lower(),
                                            Service.id != service_id))
    if clash:
        raise HTTPException(status.HTTP_409_CONFLICT, "Ya existe un servicio con ese nombre")
    before = svc.essential
    svc.name, svc.description, svc.essential = data.name.strip(), data.description, data.essential
    audit(db, "servicio_modificado", user, request, servicio=svc.name, esencial_antes=before,
          esencial=svc.essential)
    db.commit()
    count = db.scalar(select(func.count()).select_from(App).where(App.service_id == svc.id))
    return _service_out(svc, count)


@router.delete("/services/{service_id}", status_code=204)
def delete_service(service_id: int, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(editor)) -> None:
    svc = db.get(Service, service_id)
    if not svc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Servicio no encontrado")
    if db.scalar(select(func.count()).select_from(App).where(App.service_id == svc.id)):
        raise HTTPException(status.HTTP_409_CONFLICT, "El servicio tiene apps; muévelas o elimínalas primero")
    audit(db, "servicio_eliminado", user, request, servicio=svc.name)
    db.delete(svc)
    db.commit()


# ---------- apps ----------
def _apps_query():
    return select(App).options(selectinload(App.service), selectinload(App.owner))


def _check_refs(db: Session, data: AppIn) -> None:
    if not db.get(Service, data.service_id):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "El servicio no existe")
    if data.owner_id is not None:
        owner = db.get(User, data.owner_id)
        if not owner or not owner.active:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "El dueño no existe o está inactivo")


@router.get("/apps", response_model=list[AppOut])
def list_apps(
    q: str | None = Query(default=None, max_length=100),
    service_id: int | None = None,
    essential: bool | None = None,
    owner_id: int | None = None,
    environment: Environment | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[App]:
    stmt = _apps_query().join(Service)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(App.name).like(like), func.lower(App.team).like(like),
                              func.lower(Service.name).like(like)))
    if service_id:
        stmt = stmt.where(App.service_id == service_id)
    if essential is not None:
        stmt = stmt.where(Service.essential.is_(essential))
    if owner_id:
        stmt = stmt.where(App.owner_id == owner_id)
    if environment:
        stmt = stmt.where(App.environment == environment.value)
    return list(db.scalars(stmt.order_by(Service.essential.desc(), Service.name, App.name)))


@router.get("/apps/export.csv")
def export_apps(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> StreamingResponse:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for a in db.scalars(_apps_query().join(Service).order_by(Service.name, App.name)):
        w.writerow([a.name, a.service.name, "si" if a.service.essential else "no", a.owner.email if a.owner else "",
                    a.team or "", a.environment, a.language or "", a.version or "", a.repository or "",
                    a.k8s_namespace or "", a.k8s_workload or "", a.image_repository or "",
                    "si" if a.internet_facing else "no", a.description or ""])
    return StreamingResponse(iter(["\ufeff" + buf.getvalue()]), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="inventario-apps.csv"'})


@router.get("/apps/{app_id}", response_model=AppOut)
def get_app(app_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> App:
    app = db.scalar(_apps_query().where(App.id == app_id))
    if not app:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "App no encontrada")
    return app


@router.post("/apps", response_model=AppOut, status_code=201)
def create_app(data: AppIn, request: Request, db: Session = Depends(get_db), user: User = Depends(editor)) -> App:
    if db.scalar(select(App).where(App.name == data.name)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Ya existe una app con ese nombre")
    _check_refs(db, data)
    app = App(**data.model_dump(mode="json"))
    db.add(app)
    db.flush()
    audit(db, "app_creada", user, request, app=app.name)
    db.commit()
    return db.scalar(_apps_query().where(App.id == app.id))


@router.put("/apps/{app_id}", response_model=AppOut)
def update_app(app_id: int, data: AppIn, request: Request, db: Session = Depends(get_db),
               user: User = Depends(editor)) -> App:
    app = db.get(App, app_id)
    if not app:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "App no encontrada")
    if db.scalar(select(App).where(App.name == data.name, App.id != app_id)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Ya existe una app con ese nombre")
    _check_refs(db, data)
    new = data.model_dump(mode="json")
    changes = {k: v for k, v in new.items() if getattr(app, k) != v}
    for k, v in new.items():
        setattr(app, k, v)
    audit(db, "app_modificada", user, request, app=app.name, cambios=changes)
    db.commit()
    db.expire_all()
    return db.scalar(_apps_query().where(App.id == app.id))


@router.delete("/apps/{app_id}", status_code=204)
def delete_app(app_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(editor)) -> None:
    app = db.get(App, app_id)
    if not app:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "App no encontrada")
    audit(db, "app_eliminada", user, request, app=app.name)
    db.delete(app)
    db.commit()


@router.post("/apps/import", response_model=CsvImportResult)
async def import_apps(request: Request, file: UploadFile = File(...), db: Session = Depends(get_db),
                      user: User = Depends(editor)) -> CsvImportResult:
    raw = await file.read(MAX_CSV_BYTES + 1)
    if len(raw) > MAX_CSV_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "El archivo supera 1 MB")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    result = import_apps_csv(db, text)
    audit(db, "apps_importadas", user, request, archivo=file.filename, creadas=result.created,
          actualizadas=result.updated, errores=len(result.errors))
    db.commit()
    return result


def _truthy(v: str | None) -> bool:
    return (v or "").strip().lower() in TRUE_WORDS


def import_apps_csv(db: Session, text: str) -> CsvImportResult:
    """Crea o actualiza apps por nombre. Las filas con errores se saltan y se informan."""
    sample = text[:2048]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    if not reader.fieldnames:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "El CSV está vacío")
    headers = {h.strip().lower() for h in reader.fieldnames if h}
    missing = {"nombre", "servicio"} - headers
    if missing:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT,
                            f"Faltan columnas obligatorias: {', '.join(sorted(missing))}")

    services = {s.name.lower(): s for s in db.scalars(select(Service))}
    users = {u.email: u for u in db.scalars(select(User))}
    created = updated = svc_created = 0
    errors: list[str] = []
    seen: set[str] = set()
    for i, row in enumerate(reader, start=2):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        if not any(row.values()):
            continue
        svc_name = row.get("servicio", "")
        env = row.get("ambiente") or Environment.produccion.value
        try:
            data = AppIn(name=row.get("nombre", ""), service_id=0, environment=env,
                         description=row.get("descripcion") or None, team=row.get("equipo") or None,
                         language=row.get("lenguaje") or None, version=row.get("version") or None,
                         repository=row.get("repositorio") or None, k8s_namespace=row.get("namespace") or None,
                         k8s_workload=row.get("workload") or None, image_repository=row.get("imagen") or None,
                         internet_facing=_truthy(row.get("expuesta_internet")))
        except ValueError as e:
            msg = e.errors()[0]["msg"] if hasattr(e, "errors") else str(e)
            errors.append(f"Fila {i}: {msg.removeprefix('Value error, ')}")
            continue
        if not svc_name:
            errors.append(f"Fila {i}: falta el servicio")
            continue
        if data.name in seen:
            errors.append(f"Fila {i}: la app {data.name} está repetida en el archivo")
            continue
        seen.add(data.name)
        svc = services.get(svc_name.lower())
        if not svc:
            svc = Service(name=svc_name, essential=_truthy(row.get("servicio_esencial")))
            db.add(svc)
            db.flush()
            services[svc_name.lower()] = svc
            svc_created += 1
        owner = None
        email = row.get("dueno_correo", "").lower()
        if email:
            owner = users.get(email)
            if not owner:
                errors.append(f"Fila {i}: no existe el usuario {email}; la app {data.name} quedó sin dueño")
        values = data.model_dump(mode="json") | {"service_id": svc.id, "owner_id": owner.id if owner else None}
        app = db.scalar(select(App).where(App.name == data.name))
        if app:
            for k, v in values.items():
                setattr(app, k, v)
            updated += 1
        else:
            db.add(App(**values))
            created += 1
    db.flush()
    return CsvImportResult(created=created, updated=updated, services_created=svc_created, errors=errors)
