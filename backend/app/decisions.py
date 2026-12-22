"""Decisiones sobre hallazgos: proponer, aprobar o rechazar, aplicar y vencer.

Reglas:
- Investigar y parchar se aplican al tiro. Mitigar y aceptar el riesgo dejan la vulnerabilidad presente: quedan
  pendientes hasta que el aprobador elegido las apruebe, y vencen en su fecha de revisión.
- Separación de funciones: quien propone no puede aprobar, y el aprobador debe tener el rol de aprobador.
- Cada paso queda en la bitácora con cadena de hashes y avisa a las personas involucradas.
"""

import hashlib
import json
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import ledger
from app.models import (
    CLOSED_STATUSES,
    DECISION_STATUS_FOR,
    NEEDS_APPROVAL,
    DataImport,
    Decision,
    DecisionStatus,
    Finding,
    FindingEvent,
    FindingStatus,
    Notification,
    Role,
    User,
)
from app.priority import assess, get_policy

MIN_REASON = 15
MAX_REVIEW_DAYS = {"aceptar_riesgo": 365, "mitigar": 180}
KIND_LABEL = {"investigar": "Investigar", "parchar": "Parchar", "mitigar": "Mitigar",
              "aceptar_riesgo": "Aceptar el riesgo"}


class DecisionError(ValueError):
    def __init__(self, msg: str, code: int = 422):
        super().__init__(msg)
        self.code = code


def notify(db: Session, user_ids: set[int | None], kind: str, text: str, link: str | None = None,
           skip: int | None = None) -> None:
    for uid in {u for u in user_ids if u and u != skip}:
        db.add(Notification(user_id=uid, kind=kind, text=text[:500], link=link))


def evidence_snapshot(db: Session, findings: list[Finding]) -> dict:
    """Lo que se sabía al decidir: estado eBPF con el hash del evento que lo prueba, prioridad y escáneres."""
    policy, out = get_policy(db), []
    for f in findings:
        a = assess(f, policy)
        imp = db.get(DataImport, f.runtime_import_id) if f.runtime_import_id else None
        out.append({
            "finding_id": f.id, "app": f.app.name, "service": f.app.service.name, "essential": f.app.essential,
            "component": f.component.purl, "status": f.status,
            "runtime": {
                "status": f.runtime_status, "note": f.runtime_note, "path": f.runtime_path,
                "first_seen": f.runtime_first_seen.isoformat() if f.runtime_first_seen else None,
                "count": f.runtime_count,
                "event_sha256": hashlib.sha256(ledger.canonical(f.runtime_event)).hexdigest()
                if f.runtime_event else None,
                "log_file": imp.filename if imp else None, "log_sha256": imp.sha256 if imp else None,
            },
            "priority": {"action": a.action, "score": a.score, "sla_state": a.sla_state,
                         "due_at": a.due_at.isoformat(), "kev": f.advisory.kev, "epss": f.advisory.epss,
                         "cvss": f.advisory.cvss},
            "scanners": f.active_sources or f.sources,
        })
    return {"captured_at": datetime.now(UTC).isoformat(), "findings": out}


def _set_status(db: Session, f: Finding, status: str, actor: User | None, note: str, now: datetime) -> None:
    if f.status == status:
        return
    db.add(FindingEvent(finding_id=f.id, ts=now, kind="decision", from_status=f.status, to_status=status,
                        actor=actor.name if actor else "Sistema", user_id=actor.id if actor else None,
                        note=note[:2000]))
    f.status, f.status_changed_at = status, now
    if status in CLOSED_STATUSES:
        f.resolved_at = now
    elif status == FindingStatus.reabierto.value:
        f.resolved_at, f.sla_start_at = None, now


def _payload(d: Decision, **extra) -> dict:
    return {"decision_id": d.id, "kind": d.kind, "advisory": d.advisory_id, "reason": d.reason,
            "apps": sorted({f.app.name for f in d.findings}), "finding_ids": sorted(f.id for f in d.findings),
            "review_date": d.review_date.isoformat() if d.review_date else None,
            "responsible": d.responsible.name if d.responsible else None,
            "approver": d.approver.name if d.approver else None, **extra}


def can_propose(user: User, findings: list[Finding]) -> bool:
    if user.role in (Role.admin.value, Role.analista.value):
        return True
    return user.role == Role.dueno_app.value and all(f.app.owner_id == user.id for f in findings)


def propose(db: Session, user: User, kind: str, finding_ids: list[int], reason: str, responsible_id: int | None,
            approver_id: int | None, review_date: date | None, today: date | None = None) -> Decision:
    today = today or datetime.now(UTC).date()
    reason = (reason or "").strip()
    if kind not in DECISION_STATUS_FOR:
        raise DecisionError("Tipo de decisión no válido")
    if len(reason) < MIN_REASON:
        raise DecisionError(f"El motivo debe tener al menos {MIN_REASON} caracteres")
    findings = list(db.scalars(select(Finding).where(Finding.id.in_(finding_ids)))) if finding_ids else []
    if not findings or len(findings) != len(set(finding_ids)):
        raise DecisionError("Elige al menos un hallazgo válido")
    if len({f.advisory_id for f in findings}) != 1:
        raise DecisionError("Una decisión cubre una sola vulnerabilidad (en una o varias apps)")
    if not can_propose(user, findings):
        raise DecisionError("Tu rol no puede decidir sobre estos hallazgos", 403)
    if any(f.status in CLOSED_STATUSES for f in findings):
        raise DecisionError("Hay hallazgos cerrados en la selección: reábrelos primero")
    pending = db.scalar(select(Decision.id).join(Decision.findings).where(
        Finding.id.in_(finding_ids), Decision.status == DecisionStatus.pendiente.value).limit(1))
    if pending:
        raise DecisionError(f"Ya hay una decisión pendiente (#{pending}) sobre alguno de estos hallazgos", 409)
    responsible = db.get(User, responsible_id) if responsible_id else None
    if responsible_id and (not responsible or not responsible.active):
        raise DecisionError("La persona responsable no existe o está inactiva")
    needs = kind in NEEDS_APPROVAL
    approver = db.get(User, approver_id) if approver_id else None
    if needs:
        if not approver or not approver.active or approver.role != Role.aprobador.value:
            raise DecisionError("Elige un aprobador con rol de aprobador (delegado de ciberseguridad o CISO)")
        if approver.id == user.id:
            raise DecisionError("Separación de funciones: quien propone no puede aprobar su propia decisión", 403)
        if not review_date:
            raise DecisionError("Mitigar o aceptar el riesgo necesita una fecha de revisión")
        if review_date <= today:
            raise DecisionError("La fecha de revisión debe ser futura")
        if review_date > today + timedelta(days=MAX_REVIEW_DAYS[kind]):
            raise DecisionError(f"La fecha de revisión no puede superar {MAX_REVIEW_DAYS[kind]} días")
    now = datetime.now(UTC)
    d = Decision(kind=kind, advisory_id=findings[0].advisory_id, reason=reason, review_date=review_date,
                 status=DecisionStatus.pendiente.value if needs else DecisionStatus.aplicada.value,
                 proposed_by_id=user.id, proposed_by_name=user.name,
                 responsible_id=responsible.id if responsible else None,
                 approver_id=approver.id if needs and approver else None, created_at=now,
                 evidence=evidence_snapshot(db, findings))
    d.findings = findings
    d.responsible, d.approver = responsible, approver if needs else None
    db.add(d)
    db.flush()
    ev_hash = hashlib.sha256(ledger.canonical(d.evidence)).hexdigest()
    ledger.append(db, "decision_propuesta", _payload(d, evidence_sha256=ev_hash, needs_approval=needs), user,
                  subject=d.advisory_id, decision_id=d.id)
    link = f"/bitacora?decision={d.id}"
    if needs:
        notify(db, {approver.id}, "aprobacion", f"{user.name} pide tu aprobación: {KIND_LABEL[kind]} "
               f"{d.advisory_id} en {', '.join(sorted({f.app.name for f in findings}))}", link, skip=user.id)
    else:
        _apply(db, d, user, now)
        d.decided_at, d.decided_by_name = now, user.name
        notify(db, {responsible.id if responsible else None} | {f.app.owner_id for f in findings}, "decision",
               f"{user.name} decidió {KIND_LABEL[kind].lower()} {d.advisory_id}", link, skip=user.id)
    return d


def _apply(db: Session, d: Decision, actor: User | None, now: datetime) -> None:
    status = DECISION_STATUS_FOR[d.kind]
    for f in d.findings:
        if f.status not in CLOSED_STATUSES or status == FindingStatus.parchado.value:
            _set_status(db, f, status, actor, f"Decisión #{d.id}: {KIND_LABEL[d.kind]}. {d.reason}", now)


def decide(db: Session, d: Decision, user: User, approve: bool, note: str | None) -> Decision:
    note = (note or "").strip() or None
    if d.status != DecisionStatus.pendiente.value:
        raise DecisionError("La decisión ya no está pendiente", 409)
    if user.id != d.approver_id:
        raise DecisionError("Solo el aprobador designado puede resolver esta decisión", 403)
    if user.id == d.proposed_by_id:
        raise DecisionError("Separación de funciones: quien propone no puede aprobar", 403)
    if not approve and (not note or len(note) < 5):
        raise DecisionError("Explica por qué la rechazas")
    now = datetime.now(UTC)
    d.status = DecisionStatus.aprobada.value if approve else DecisionStatus.rechazada.value
    d.decided_at, d.decided_by_name, d.decision_note = now, user.name, note
    ledger.append(db, "decision_aprobada" if approve else "decision_rechazada",
                  {"decision_id": d.id, "kind": d.kind, "advisory": d.advisory_id, "note": note}, user,
                  subject=d.advisory_id, decision_id=d.id)
    if approve:
        _apply(db, d, user, now)
    verb = "aprobó" if approve else "rechazó"
    notify(db, {d.proposed_by_id, d.responsible_id} | {f.app.owner_id for f in d.findings}, "decision",
           f"{user.name} {verb}: {KIND_LABEL[d.kind]} {d.advisory_id}", f"/bitacora?decision={d.id}", skip=user.id)
    return d


def expire_due(db: Session, today: date | None = None) -> int:
    """Vence las decisiones aprobadas cuya fecha de revisión llegó: el hallazgo se reabre y se avisa."""
    today = today or datetime.now(UTC).date()
    due = list(db.scalars(select(Decision).where(Decision.status == DecisionStatus.aprobada.value,
                                                 Decision.kind.in_(NEEDS_APPROVAL), Decision.review_date <= today)))
    now = datetime.now(UTC)
    for d in due:
        d.status = DecisionStatus.vencida.value
        reopened = []
        for f in d.findings:
            if f.status == DECISION_STATUS_FOR[d.kind]:
                _set_status(db, f, FindingStatus.reabierto.value, None,
                            f"Venció la fecha de revisión de la decisión #{d.id} ({d.review_date.isoformat()})", now)
                reopened.append(f.id)
        ledger.append(db, "decision_vencida", {"decision_id": d.id, "kind": d.kind, "advisory": d.advisory_id,
                                               "review_date": d.review_date.isoformat(), "reopened": reopened},
                      actor="Sistema", subject=d.advisory_id, decision_id=d.id)
        notify(db, {d.responsible_id, d.proposed_by_id, d.approver_id} | {f.app.owner_id for f in d.findings},
               "vencimiento", f"Venció la revisión de {KIND_LABEL[d.kind].lower()} {d.advisory_id}: "
               f"el hallazgo se reabrió", f"/bitacora?decision={d.id}")
    db.flush()
    return len(due)


def decision_json(d: Decision) -> dict:
    return json.loads(json.dumps(_payload(d), default=str))
