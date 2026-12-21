import gzip

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session, defer

from app.db import SessionLocal, get_db
from app.deps import audit, get_current_user, require_roles
from app.ingest.enrich import enrich_advisories
from app.ingest.parsers import NEEDS_APP, SOURCES, ParseError, detect
from app.ingest.store import import_runtime, import_scan
from app.ingest.threat import enrich_threat
from app.models import App, DataImport, Role, User
from app.schemas import ImportOut

router = APIRouter(prefix="/api/imports", tags=["importaciones"])
editor = require_roles(Role.admin, Role.analista)
MAX_BYTES = 25_000_000


def run_enrichment() -> None:
    """Tras importar: OSV (severidad, CVSS) y luego KEV/EPSS en internet, si está habilitado."""
    with SessionLocal() as db:
        enrich_advisories(db)
        enrich_threat(db)
        db.commit()


async def _read(upload: UploadFile) -> tuple[bytes, str]:
    raw = await upload.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "El archivo supera 25 MB")
    if raw[:2] == b"\x1f\x8b":  # .gz
        try:
            raw = gzip.decompress(raw)
        except OSError:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "El .gz está dañado") from None
        if len(raw) > 8 * MAX_BYTES:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "El archivo descomprimido es demasiado grande")
    try:
        return raw, raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "El archivo no está en UTF-8") from None


def _out(imp: DataImport) -> ImportOut:
    return ImportOut(id=imp.id, kind=imp.kind, source=imp.source, source_label=SOURCES.get(imp.source, imp.source),
                     filename=imp.filename, sha256=imp.sha256, size_bytes=imp.size_bytes,
                     app=imp.app.name if imp.app else None, uploaded_by=imp.uploaded_by_name,
                     created_at=imp.created_at, stats=imp.stats or {})


@router.get("/sources")
def sources(_: User = Depends(get_current_user)) -> list[dict]:
    return [{"key": k, "label": v, "needs_app": k in NEEDS_APP} for k, v in SOURCES.items()]


@router.post("", response_model=ImportOut, status_code=201)
async def upload(
    request: Request,
    background: BackgroundTasks,
    file: UploadFile = File(...),
    source: str = Form("auto"),
    app_id: int | None = Form(None),
    lockfile: UploadFile | None = File(None),
    db: Session = Depends(get_db),
    user: User = Depends(editor),
) -> ImportOut:
    raw, text = await _read(file)
    try:
        src = detect(text) if source == "auto" else source
        if src not in SOURCES:
            raise ParseError(f"Formato desconocido: {source}")
        app = db.get(App, app_id) if app_id else None
        if app_id and not app:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "La app elegida no existe")
        if src in NEEDS_APP and not app:
            raise ParseError(f"{SOURCES[src]} no dice a qué app pertenece: elige la app.")
        if src == "tetragon":
            imp = import_runtime(db, file.filename or "log.jsonl", raw, text, user)
        else:
            lock_text = (await _read(lockfile))[1] if lockfile and lockfile.filename else None
            imp = import_scan(db, src, file.filename or "export.json", raw, text, user, app, lock_text)
            # Señales locales (copia de KEV y caché EPSS) al instante; la consulta en internet va en segundo plano.
            enrich_threat(db, online=False)
    except ParseError as e:
        db.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    audit(db, "datos_importados", user, request, importacion=imp.id, fuente=imp.source, archivo=imp.filename,
          sha256=imp.sha256)
    db.commit()
    if imp.kind == "scan":
        background.add_task(run_enrichment)
    db.refresh(imp)
    return _out(imp)


@router.get("", response_model=list[ImportOut])
def list_imports(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> list[ImportOut]:
    rows = db.scalars(select(DataImport).options(defer(DataImport.raw_gz)).order_by(DataImport.id.desc()).limit(200))
    return [_out(i) for i in rows]


@router.get("/{import_id}", response_model=ImportOut)
def get_import(import_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> ImportOut:
    imp = db.get(DataImport, import_id)
    if not imp:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Importación no encontrada")
    return _out(imp)


@router.get("/{import_id}/original")
def download_original(import_id: int, request: Request, db: Session = Depends(get_db),
                      user: User = Depends(get_current_user)) -> Response:
    """Devuelve el archivo tal como se subió (su SHA-256 coincide con el registrado)."""
    imp = db.get(DataImport, import_id)
    if not imp or imp.raw_gz is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Importación no encontrada")
    audit(db, "original_descargado", user, request, importacion=imp.id)
    db.commit()
    safe = "".join(c for c in imp.filename if c.isalnum() or c in "._-") or "archivo"
    return Response(gzip.decompress(imp.raw_gz), media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{safe}"'})


@router.post("/enrich")
def enrich_now(request: Request, db: Session = Depends(get_db), user: User = Depends(editor)) -> dict:
    """Actualiza OSV, CISA KEV y EPSS para todas las vulnerabilidades con hallazgos."""
    res = enrich_advisories(db)
    res["amenaza"] = enrich_threat(db)
    audit(db, "vulnerabilidades_enriquecidas", user, request, **res)
    db.commit()
    return res
