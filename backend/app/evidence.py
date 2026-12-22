"""Paquete de evidencia: decisiones, entradas de la bitácora con sus hashes, cabeza de la cadena y cómo verificar."""

from datetime import UTC, date, datetime, time

from fpdf import FPDF
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import ledger
from app.decisions import KIND_LABEL
from app.models import App, Decision, Finding, LedgerEntry, Meta, User

VERIFY_STEPS = [
    "Cada entrada se verifica sola: sha256 del JSON canónico de {seq, ts, kind, actor, subject, payload, "
    "prev_hash} (claves ordenadas, sin espacios, UTF-8) debe dar el campo hash.",
    "La cadena se verifica en orden: el prev_hash de cada entrada es el hash de la entrada anterior; la primera "
    "usa 64 ceros.",
    "La cabeza (head_hash) es el hash de la última entrada al momento de exportar. Guárdala fuera de BOSS (correo, "
    "acta o ticket): si alguien reescribe la bitácora, la cabeza ya no coincidirá.",
    "Un paquete filtrado incluye solo algunas entradas: cada una se verifica sola y la continuidad completa se "
    "comprueba en BOSS con 'Verificar integridad' (GET /api/ledger/verify).",
]
VERIFY_SCRIPT = """import hashlib, json
pack = json.load(open("boss-evidencia.json", encoding="utf-8"))
for e in pack["entries"]:
    body = {k: e[k] for k in ("seq", "ts", "kind", "actor", "subject", "payload", "prev_hash")}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert hashlib.sha256(raw).hexdigest() == e["hash"], f"Entrada {e['seq']} alterada"
print("OK:", len(pack["entries"]), "entradas verificadas")"""


def build_pack(db: Session, user: User, cve: str | None = None, app_id: int | None = None,
               desde: date | None = None, hasta: date | None = None) -> dict:
    stmt = select(Decision).order_by(Decision.created_at)
    if cve:
        stmt = stmt.where(Decision.advisory_id == cve)
    if app_id:
        stmt = stmt.where(Decision.findings.any(Finding.app_id == app_id))
    if desde:
        stmt = stmt.where(Decision.created_at >= datetime.combine(desde, time.min, UTC))
    if hasta:
        stmt = stmt.where(Decision.created_at <= datetime.combine(hasta, time.max, UTC))
    decisions = list(db.scalars(stmt))
    ids = {d.id for d in decisions}
    filtered = bool(cve or app_id or desde or hasta)
    q = select(LedgerEntry).order_by(LedgerEntry.seq)
    entries = [e for e in db.scalars(q) if not filtered or (e.decision_id in ids)]
    verify = ledger.verify_db(db)
    h = ledger.head(db)
    org = db.get(Meta, "organization")
    app = db.get(App, app_id) if app_id else None
    return {
        "format": "boss-evidencia/1",
        "organization": org.value if org else None,
        "generated_at": datetime.now(UTC).isoformat(),
        "generated_by": user.name,
        "filters": {"cve": cve, "app": app.name if app else None,
                    "desde": desde.isoformat() if desde else None, "hasta": hasta.isoformat() if hasta else None},
        "chain": {"algorithm": "SHA-256", "genesis_prev_hash": ledger.GENESIS, "entries_total": ledger.count(db),
                  "head_seq": h[0] if h else None, "head_hash": h[1] if h else None,
                  "verified_at_export": verify.ok, "broken_seq": verify.broken_seq, "broken_reason": verify.reason},
        "decisions": [{
            "id": d.id, "kind": d.kind, "advisory": d.advisory_id, "title": d.advisory.title, "status": d.status,
            "reason": d.reason, "review_date": d.review_date.isoformat() if d.review_date else None,
            "proposed_by": d.proposed_by_name, "responsible": d.responsible.name if d.responsible else None,
            "approver": d.approver.name if d.approver else None, "created_at": d.created_at.isoformat(),
            "decided_at": d.decided_at.isoformat() if d.decided_at else None, "decided_by": d.decided_by_name,
            "decision_note": d.decision_note, "apps": sorted({f.app.name for f in d.findings}),
            "evidence": d.evidence,
        } for d in decisions],
        "entries": [{"seq": e.seq, "ts": e.ts, "kind": e.kind, "actor": e.actor, "subject": e.subject,
                     "decision_id": e.decision_id, "payload": e.payload, "prev_hash": e.prev_hash, "hash": e.hash}
                    for e in entries],
        "how_to_verify": VERIFY_STEPS,
        "verify_script_python": VERIFY_SCRIPT,
    }


def _t(s) -> str:
    """Las fuentes base de PDF usan Latin-1: reemplaza lo que no cabe."""
    return str(s if s is not None else "—").replace("—", "-").replace("→", "->").replace("·", "-").replace("…", "...") \
        .encode("latin-1", "replace").decode("latin-1")


class _Pdf(FPDF):
    title_text = "BOSS - Bitácora Open Source Software - Paquete de evidencia"

    def header(self):
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(31, 95, 168)
        self.cell(0, 6, _t(self.title_text), new_x="LMARGIN",
                  new_y="NEXT")
        self.set_text_color(21, 32, 43)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(120, 130, 140)
        self.cell(0, 6, _t(f"Página {self.page_no()}/{{nb}}"), align="R")


def pack_pdf(pack: dict) -> bytes:
    pdf = _Pdf(format="A4")
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(True, 15)
    pdf.add_page()
    w = pdf.epw

    def h(txt, size=13):
        pdf.ln(2)
        pdf.set_font("Helvetica", "B", size)
        pdf.multi_cell(w, 7, _t(txt), new_x="LMARGIN", new_y="NEXT")

    def p(txt, size=9, style=""):
        pdf.set_font("Helvetica", style, size)
        pdf.multi_cell(w, 4.6, _t(txt), new_x="LMARGIN", new_y="NEXT")

    def mono(txt, size=7.5):
        pdf.set_font("Courier", "", size)
        pdf.multi_cell(w, 3.8, _t(txt), new_x="LMARGIN", new_y="NEXT")

    c = pack["chain"]
    h(f"Paquete de evidencia - {pack['organization'] or 'BOSS'}", 16)
    f = pack["filters"]
    filt = ", ".join(f"{k}: {v}" for k, v in f.items() if v) or "sin filtros (bitácora completa)"
    p(f"Generado {pack['generated_at']} por {pack['generated_by']}. Filtros: {filt}.")
    h("Cadena de hashes")
    p(f"Entradas en la bitácora: {c['entries_total']}. Cabeza: entrada {c['head_seq']}.")
    mono(f"head_hash = {c['head_hash']}", 8.5)
    if c["verified_at_export"]:
        p("Integridad verificada al exportar: la cadena completa coincide.", style="B")
    else:
        pdf.set_text_color(180, 35, 24)
        p(f"ALERTA: la cadena está rota desde la entrada {c['broken_seq']}: {c['broken_reason']}", style="B")
        pdf.set_text_color(21, 32, 43)

    h(f"Decisiones ({len(pack['decisions'])})")
    for d in pack["decisions"]:
        p(f"#{d['id']} {KIND_LABEL.get(d['kind'], d['kind'])} - {d['advisory']} - estado {d['status']}", 10, "B")
        p(f"Apps: {', '.join(d['apps'])}. Propuso {d['proposed_by']}; responsable {d['responsible'] or '-'}; "
          f"aprobador {d['approver'] or '-'}; revisión {d['review_date'] or '-'}.")
        p(f"Motivo: {d['reason']}")
        if d["decided_by"]:
            p(f"Resuelta {d['decided_at']} por {d['decided_by']}" + (f": {d['decision_note']}"
                                                                     if d['decision_note'] else "."))
        for ev in (d.get("evidence") or {}).get("findings", []):
            rt = ev["runtime"]
            p(f"  - {ev['app']}: eBPF {rt['status']}" + (f", primera carga {rt['first_seen']}, {rt['path']}"
                                                         if rt.get("first_seen") else "")
              + f"; prioridad {ev['priority']['action']} ({ev['priority']['score']})", 8.5)
            if rt.get("event_sha256"):
                mono(f"    evento sha256 {rt['event_sha256']}  log {rt.get('log_file')} sha256 {rt.get('log_sha256')}",
                     6.5)
        pdf.ln(1)

    h(f"Entradas de la bitácora ({len(pack['entries'])})")
    for e in pack["entries"]:
        p(f"{e['seq']}. {e['ts']} - {e['kind']} - {e['actor']} - {e['subject'] or ''}", 8.5, "B")
        mono(f"prev {e['prev_hash']}\nhash {e['hash']}", 7)
    h("Cómo verificar")
    for i, s in enumerate(pack["how_to_verify"], 1):
        p(f"{i}. {s}")
    p("Script en Python (con el paquete JSON):", style="B")
    mono(pack["verify_script_python"])
    return bytes(pdf.output())
