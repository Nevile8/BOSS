import json
from datetime import UTC, date, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app import ledger
from app.config import get_settings
from app.db import get_db
from app.decisions import DecisionError, decide, expire_due, propose
from app.deps import audit, get_current_user, require_roles
from app.evidence import build_pack, pack_pdf
from app.models import Decision, Finding, LedgerEntry, Meta, Role, User
from app.schemas import DecisionIn, DecisionOut, DecisionResolveIn, LedgerPage, PersonOut

router = APIRouter(prefix="/api", tags=["decisiones"])


def decision_out(d: Decision, user: User) -> DecisionOut:
    return DecisionOut(
        id=d.id, kind=d.kind, advisory_id=d.advisory_id, advisory_title=d.advisory.title, reason=d.reason,
        review_date=d.review_date, status=d.status, proposed_by_id=d.proposed_by_id,
        proposed_by_name=d.proposed_by_name,
        responsible=PersonOut.model_validate(d.responsible) if d.responsible else None,
        approver=PersonOut.model_validate(d.approver) if d.approver else None, created_at=d.created_at,
        decided_at=d.decided_at, decided_by_name=d.decided_by_name, decision_note=d.decision_note,
        apps=sorted({f.app.name for f in d.findings}), finding_ids=sorted(f.id for f in d.findings),
        evidence=d.evidence or {},
        can_resolve=d.status == "pendiente" and user.id == d.approver_id and user.id != d.proposed_by_id,
    )


def _err(e: DecisionError) -> HTTPException:
    return HTTPException(e.code, str(e))


@router.get("/decisions/people")
def people(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict:
    """Personas reales para los campos responsable y aprobador."""
    users = list(db.scalars(select(User).where(User.active.is_(True)).order_by(User.name)))
    return {
        "responsibles": [PersonOut.model_validate(u) for u in users
                         if u.role in (Role.dueno_app.value, Role.analista.value, Role.admin.value)],
        "approvers": [PersonOut.model_validate(u) for u in users if u.role == Role.aprobador.value],
    }


@router.get("/decisions", response_model=list[DecisionOut])
def list_decisions(
    estado: str | None = Query(default=None, pattern="^(pendiente|aprobada|rechazada|aplicada|vencida)$"),
    finding_id: int | None = None,
    advisory: str | None = Query(default=None, max_length=80),
    mias: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[DecisionOut]:
    stmt = select(Decision).order_by(Decision.created_at.desc(), Decision.id.desc())
    if estado:
        stmt = stmt.where(Decision.status == estado)
    if finding_id:
        stmt = stmt.where(Decision.findings.any(Finding.id == finding_id))
    if advisory:
        stmt = stmt.where(Decision.advisory_id == advisory)
    if mias:
        stmt = stmt.where(or_(Decision.approver_id == user.id, Decision.proposed_by_id == user.id,
                              Decision.responsible_id == user.id))
    return [decision_out(d, user) for d in db.scalars(stmt.limit(500))]


@router.get("/decisions/{decision_id}", response_model=DecisionOut)
def get_decision(decision_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    d = db.get(Decision, decision_id)
    if not d:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Decisión no encontrada")
    return decision_out(d, user)


@router.post("/decisions", response_model=DecisionOut, status_code=201)
def create_decision(body: DecisionIn, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)) -> DecisionOut:
    try:
        d = propose(db, user, body.kind, body.finding_ids, body.reason, body.responsible_id, body.approver_id,
                    body.review_date)
    except DecisionError as e:
        db.rollback()
        raise _err(e) from None
    audit(db, "decision_propuesta", user, request, decision=d.id, tipo=d.kind, vulnerabilidad=d.advisory_id)
    db.commit()
    return decision_out(d, user)


def _resolve(decision_id: int, approve: bool, body: DecisionResolveIn, request: Request, db: Session,
             user: User) -> DecisionOut:
    d = db.get(Decision, decision_id)
    if not d:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Decisión no encontrada")
    try:
        decide(db, d, user, approve, body.note)
    except DecisionError as e:
        db.rollback()
        raise _err(e) from None
    audit(db, "decision_aprobada" if approve else "decision_rechazada", user, request, decision=d.id)
    db.commit()
    return decision_out(d, user)


@router.post("/decisions/{decision_id}/approve", response_model=DecisionOut)
def approve_decision(decision_id: int, body: DecisionResolveIn, request: Request, db: Session = Depends(get_db),
                     user: User = Depends(get_current_user)) -> DecisionOut:
    return _resolve(decision_id, True, body, request, db, user)


@router.post("/decisions/{decision_id}/reject", response_model=DecisionOut)
def reject_decision(decision_id: int, body: DecisionResolveIn, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)) -> DecisionOut:
    return _resolve(decision_id, False, body, request, db, user)


@router.post("/decisions/expire")
def run_expiry(request: Request, db: Session = Depends(get_db),
               user: User = Depends(require_roles(Role.admin))) -> dict:
    n = expire_due(db)
    audit(db, "revision_vencimientos", user, request, vencidas=n)
    db.commit()
    return {"expired": n}


# ---------------------------------------------------------------- bitácora
@router.get("/ledger", response_model=LedgerPage)
def list_ledger(
    subject: str | None = Query(default=None, max_length=120),
    decision_id: int | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> LedgerPage:
    stmt = select(LedgerEntry)
    if subject:
        stmt = stmt.where(LedgerEntry.subject == subject)
    if decision_id:
        stmt = stmt.where(LedgerEntry.decision_id == decision_id)
    rows = list(db.scalars(stmt.order_by(LedgerEntry.seq.desc())))
    h = ledger.head(db)
    return LedgerPage(total=len(rows), items=rows[offset:offset + limit], head=h[1] if h else None)


@router.get("/ledger/verify")
def verify_ledger(request: Request, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    """Recalcula toda la cadena en el servidor y dice cuál es la primera entrada rota."""
    res = ledger.verify_db(db).as_dict()
    audit(db, "bitacora_verificada", user, request, ok=res["ok"], entradas=res["entries"], rota=res["broken_seq"])
    db.commit()
    return {**res, "checked_at": datetime.now(UTC).isoformat()}


@router.get("/ledger/export")
def export_pack(
    request: Request,
    formato: str = Query(default="json", pattern="^(json|pdf)$"),
    cve: str | None = Query(default=None, max_length=80),
    app_id: int | None = None,
    desde: date | None = None,
    hasta: date | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Response:
    """Paquete de evidencia filtrado por CVE, app o periodo, con la cabeza de la cadena y cómo verificarla."""
    pack = build_pack(db, user, cve=cve, app_id=app_id, desde=desde, hasta=hasta)
    audit(db, "evidencia_exportada", user, request, formato=formato, filtros=pack["filters"],
          entradas=len(pack["entries"]), cabeza=pack["chain"]["head_hash"])
    db.commit()
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
    if formato == "pdf":
        return Response(pack_pdf(pack), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="boss-evidencia-{stamp}.pdf"'})
    body = json.dumps(pack, ensure_ascii=False, indent=2)
    return Response(body, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="boss-evidencia-{stamp}.json"'})


# ---------------------------------------------------------------- demo: simular alteración
def _demo_admin(user: User = Depends(require_roles(Role.admin))) -> User:
    if not get_settings().demo_mode:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Solo disponible en modo demo")
    return user


@router.post("/ledger/demo/tamper")
def demo_tamper(request: Request, seq: int | None = None, db: Session = Depends(get_db),
                user: User = Depends(_demo_admin)) -> dict:
    """Altera una entrada saltándose el trigger, como lo haría alguien con acceso directo a la base."""
    if db.get(Meta, "ledger_tamper"):
        raise HTTPException(status.HTTP_409_CONFLICT, "Ya hay una alteración simulada: restáurala primero")
    target = seq or db.scalar(select(LedgerEntry.seq).where(LedgerEntry.kind == "decision_propuesta")
                              .order_by(LedgerEntry.seq).limit(1))
    if not target or not db.get(LedgerEntry, target):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No hay entradas para alterar")
    original = ledger.tamper(db, target)
    db.merge(Meta(key="ledger_tamper", value=json.dumps({"seq": target, "payload": original})))
    audit(db, "demo_alteracion_simulada", user, request, entrada=target)
    db.commit()
    return {"seq": target}


@router.post("/ledger/demo/restore")
def demo_restore(request: Request, db: Session = Depends(get_db), user: User = Depends(_demo_admin)) -> dict:
    m = db.get(Meta, "ledger_tamper")
    if not m:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No hay alteración que restaurar")
    data = json.loads(m.value)
    ledger.restore(db, data["seq"], data["payload"])
    db.delete(m)
    audit(db, "demo_alteracion_restaurada", user, request, entrada=data["seq"])
    db.commit()
    return {"seq": data["seq"]}
