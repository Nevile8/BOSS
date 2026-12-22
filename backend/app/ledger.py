"""Bitácora de decisiones con cadena de hashes SHA-256, calculada en el servidor.

Cada entrada guarda el hash de la anterior. El hash de una entrada es:

    sha256( json_canónico({seq, ts, kind, actor, subject, payload, prev_hash}) )

donde json_canónico usa claves ordenadas, separadores "," y ":" sin espacios y UTF-8. La primera entrada usa
`prev_hash` = 64 ceros. Así, cambiar o borrar una entrada rompe la cadena desde ese punto, y cualquiera puede
verificarla con el paquete de evidencia (ver `verify_entries`).
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.models import LedgerEntry, User

GENESIS = "0" * 64


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_body(e: LedgerEntry | dict) -> dict:
    g = e.get if isinstance(e, dict) else lambda k: getattr(e, k)
    return {"seq": g("seq"), "ts": g("ts"), "kind": g("kind"), "actor": g("actor"), "subject": g("subject"),
            "payload": g("payload"), "prev_hash": g("prev_hash")}


def compute_hash(body: dict) -> str:
    return hashlib.sha256(canonical(body)).hexdigest()


def append(db: Session, kind: str, payload: dict, user: User | None = None, actor: str | None = None,
           subject: str | None = None, decision_id: int | None = None) -> LedgerEntry:
    """Agrega una entrada al final de la cadena. Serializa con un candado para que no haya dos con el mismo número."""
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(4242001)"))
    last = db.execute(select(LedgerEntry.seq, LedgerEntry.hash).order_by(LedgerEntry.seq.desc()).limit(1)).first()
    seq, prev = (last[0] + 1, last[1]) if last else (1, GENESIS)
    ts = datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    # Pasa por JSON para que lo que se guarda sea exactamente lo que se hashea.
    payload = json.loads(canonical(payload))
    entry = LedgerEntry(seq=seq, ts=ts, kind=kind, actor=actor or (user.name if user else "Sistema"),
                        actor_id=user.id if user else None, decision_id=decision_id,
                        subject=(subject or "")[:120] or None, payload=payload, prev_hash=prev, hash="")
    entry.hash = compute_hash(entry_body(entry))
    db.add(entry)
    db.flush()
    return entry


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    head: str | None
    broken_seq: int | None = None
    reason: str | None = None

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def verify_entries(entries: list[dict | LedgerEntry], start_prev: str = GENESIS, start_seq: int = 1) -> VerifyResult:
    """Recalcula la cadena completa. Devuelve la primera entrada rota y por qué."""
    prev, expected_seq = start_prev, start_seq
    head = None
    for e in entries:
        body = entry_body(e)
        stored = e["hash"] if isinstance(e, dict) else e.hash
        if body["seq"] != expected_seq:
            return VerifyResult(False, len(entries), head, expected_seq,
                                f"Falta la entrada {expected_seq}: la cadena salta a la {body['seq']}")
        if body["prev_hash"] != prev:
            return VerifyResult(False, len(entries), head, body["seq"],
                                "El hash anterior guardado no coincide con el hash de la entrada previa")
        if compute_hash(body) != stored:
            return VerifyResult(False, len(entries), head, body["seq"],
                                "El contenido no coincide con su hash: la entrada fue modificada")
        prev, head, expected_seq = stored, stored, expected_seq + 1
    return VerifyResult(True, len(entries), head)


def verify_db(db: Session) -> VerifyResult:
    return verify_entries(list(db.scalars(select(LedgerEntry).order_by(LedgerEntry.seq))))


def head(db: Session) -> tuple[int, str] | None:
    row = db.execute(select(LedgerEntry.seq, LedgerEntry.hash).order_by(LedgerEntry.seq.desc()).limit(1)).first()
    return (row[0], row[1]) if row else None


def count(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(LedgerEntry)) or 0


# ---------------------------------------------------------------- demo: simular una alteración directa en la base
def _raw_update(db: Session, seq: int, payload: dict) -> None:
    """Escribe saltándose el trigger, como haría alguien con acceso de administrador a la base."""
    data = json.dumps(payload, ensure_ascii=False)
    if db.bind.dialect.name == "postgresql":
        db.execute(text("ALTER TABLE ledger_entries DISABLE TRIGGER ledger_no_update"))
        db.execute(text("UPDATE ledger_entries SET payload = CAST(:p AS JSON) WHERE seq = :s"), {"p": data, "s": seq})
        db.execute(text("ALTER TABLE ledger_entries ENABLE TRIGGER ledger_no_update"))
    else:
        sql = db.execute(text("SELECT sql FROM sqlite_master WHERE name = 'ledger_no_update'")).scalar()
        db.execute(text("DROP TRIGGER IF EXISTS ledger_no_update"))
        db.execute(text("UPDATE ledger_entries SET payload = :p WHERE seq = :s"), {"p": data, "s": seq})
        if sql:
            db.execute(text(sql))
    db.expire_all()


def tamper(db: Session, seq: int) -> dict:
    e = db.get(LedgerEntry, seq)
    if e is None:
        raise KeyError(seq)
    original = dict(e.payload)
    changed = dict(original)
    if "reason" in changed:
        changed["reason"] = "Riesgo aceptado sin revisión (texto alterado directamente en la base)"
    else:
        changed["alterado"] = True
    _raw_update(db, seq, changed)
    return original


def restore(db: Session, seq: int, original: dict) -> None:
    _raw_update(db, seq, original)
