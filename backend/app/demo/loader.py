"""Conjuntos de datos de demostración y arranque inicial."""

import json
from datetime import timedelta
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import ledger
from app.config import get_settings
from app.decisions import decide, expire_due, propose
from app.incidents import declare, mark_milestone, save_profile
from app.ingest.enrich import enrich_advisories
from app.ingest.store import import_runtime, import_scan
from app.ingest.threat import enrich_threat
from app.models import (
    Advisory,
    AdvisoryAlias,
    Alert,
    App,
    Component,
    DataImport,
    Decision,
    Finding,
    FindingEvent,
    Incident,
    Meta,
    Notification,
    Role,
    RuntimeAlert,
    RuntimeFileOpen,
    RuntimeWindow,
    Service,
    User,
    decision_findings,
    incident_findings,
    utcnow,
)
from app.security import hash_password

DATA_DIR = Path(__file__).parent
FILES_DIR = DATA_DIR / "files"
DATASETS = {
    "banco-austral": DATA_DIR / "banco_austral.json",
    "laboratorio-owasp": DATA_DIR / "laboratorio_owasp.json",
}
# Contraseña común de los usuarios de demostración (se muestra en la pantalla de login en modo demo).
DEMO_PASSWORD = "boss-demo-2026"


def read_dataset(key: str) -> dict:
    path = DATASETS.get(key)
    if not path:
        raise KeyError(key)
    return json.loads(path.read_text(encoding="utf-8"))


def list_datasets() -> list[dict]:
    out = []
    for key in DATASETS:
        d = read_dataset(key)
        out.append({"key": key, "name": d["name"], "description": d["description"]})
    return out


def current_dataset(db: Session) -> str | None:
    m = db.get(Meta, "dataset")
    return m.value if m else None


def ensure_admin(db: Session) -> None:
    """Crea el administrador inicial si la base no tiene usuarios."""
    if db.scalar(select(User.id).limit(1)) is not None:
        return
    s = get_settings()
    db.add(User(email=s.admin_email.lower(), name=s.admin_name, title="Administración de la plataforma",
                role=Role.admin.value, password_hash=hash_password(s.admin_password)))
    db.commit()


def clear_inventory(db: Session) -> None:
    """Borra datos, apps, servicios y usuarios no administradores. El registro de auditoría se conserva."""
    db.execute(delete(decision_findings))
    db.execute(delete(incident_findings))
    db.execute(delete(RuntimeAlert))
    db.execute(delete(Incident))
    for model in (Notification, Decision, FindingEvent, Alert, Finding, RuntimeFileOpen, RuntimeWindow, DataImport,
                  AdvisoryAlias, Advisory, Component):
        db.execute(delete(model))
    db.execute(delete(App))
    db.execute(delete(Service))
    db.execute(delete(User).where(User.role != Role.admin.value))
    db.execute(delete(Meta).where(Meta.key == "dataset"))
    db.flush()


def load_dataset(db: Session, key: str) -> dict:
    data = read_dataset(key)
    clear_inventory(db)
    pw = hash_password(DEMO_PASSWORD)
    users = {}
    for u in data["users"]:
        user = User(email=u["email"], name=u["name"], title=u.get("title"), role=u["role"], team=u.get("team"),
                    password_hash=pw)
        db.add(user)
        users[u["email"]] = user
    services = {}
    for s in data["services"]:
        svc = Service(name=s["name"], essential=s["essential"], description=s.get("description"))
        db.add(svc)
        services[s["name"]] = svc
    db.flush()
    for a in data["apps"]:
        owner = users.get(a.get("owner_email") or "")
        db.add(App(name=a["name"], service_id=services[a["service"]].id, owner_id=owner.id if owner else None,
                   team=a.get("team"), environment=a.get("environment", "produccion"), language=a.get("language"),
                   version=a.get("version"), k8s_namespace=a.get("k8s_namespace"),
                   internet_facing=a.get("internet_facing", False), description=a.get("description"),
                   repository=a.get("repository"), k8s_workload=a.get("k8s_workload"),
                   image_repository=a.get("image_repository")))
    db.merge(Meta(key="dataset", value=key))
    db.merge(Meta(key="organization", value=data["organization"]))
    save_profile(db, {"organization": data["organization"], **data.get("profile", {})})
    db.flush()
    imported = load_files(db, key, data.get("imports", []))
    ledger.append(db, "demo_cargada", {"dataset": key, "organization": data["organization"]}, actor="Sistema")
    n_dec = load_decisions(db, data.get("decisions", []))
    n_inc = load_incidents(db, data.get("incidents", []))
    return {"users": len(data["users"]), "services": len(data["services"]), "apps": len(data["apps"]),
            "decisions": n_dec, "incidents": n_inc, **imported}


def load_decisions(db: Session, items: list[dict]) -> int:
    """Decisiones de ejemplo, pasando por las mismas reglas que en la pantalla (aprobación, bitácora, avisos)."""
    by_email = {u.email: u for u in db.scalars(select(User))}
    today = utcnow().date()
    for it in items:
        apps = set(it["apps"])
        findings = [f for f in db.scalars(select(Finding).where(Finding.advisory_id == it["cve"]))
                    if f.app.name in apps]
        # Una decisión ya vencida se propone "en el pasado" para que su fecha de revisión haya pasado.
        offset = timedelta(days=it.get("proposed_days_ago", 0))
        review = today - offset + timedelta(days=it["review_in_days"]) if it.get("review_in_days") else None
        approver = by_email.get(it.get("approver", ""))
        responsible = by_email.get(it.get("responsible", ""))
        d = propose(db, by_email[it["proposed_by"]], it["kind"], [f.id for f in findings], it["reason"],
                    responsible.id if responsible else None, approver.id if approver else None, review,
                    today=today - offset)
        if it.get("resolve") and approver:
            decide(db, d, approver, it["resolve"] == "aprobar", it.get("note"))
    expire_due(db, today)
    db.flush()
    return len(items)


def load_incidents(db: Session, items: list[dict]) -> int:
    """Incidentes de ejemplo declarados "hace un rato", para que la demo muestre los plazos corriendo."""
    by_email = {u.email: u for u in db.scalars(select(User))}
    now = utcnow()
    for it in items:
        alerts = list(db.scalars(select(RuntimeAlert).join(App).where(App.name == it["app"])))
        inc = declare(db, by_email[it["declared_by"]], [a.id for a in alerts], it["title"], it["description"],
                      now - timedelta(minutes=it["aware_minutes_ago"]), None, None, now=now)
        for m in it.get("sent", []):
            mark_milestone(db, by_email[m["by"]], inc, m["milestone"], m.get("ref"), m.get("note"),
                           inc.aware_at + timedelta(minutes=m["after_minutes"]), now=now)
    db.flush()
    return len(items)


def load_files(db: Session, key: str, imports: list[dict]) -> dict:
    """Importa los exports y el log eBPF del conjunto, como lo haría una persona desde la pantalla Importar.

    `days_ago` fecha cada export en el pasado, para que la demo muestre plazos a tiempo, por vencer y vencidos.
    """
    findings = 0
    now = utcnow()
    for item in imports:
        path = FILES_DIR / key / item["file"]
        raw = path.read_bytes()
        if item["source"] == "tetragon":
            import_runtime(db, path.name, raw, raw.decode("utf-8"), None)
            continue
        app = db.scalar(select(App).where(App.name == item["app"])) if item.get("app") else None
        lock = (FILES_DIR / key / item["lockfile"]).read_text("utf-8") if item.get("lockfile") else None
        at = now - timedelta(days=item.get("days_ago", 0), hours=item.get("hours_ago", 0))
        imp = import_scan(db, item["source"], path.name, raw, raw.decode("utf-8"), None, app, lock, at)
        findings += imp.stats.get("findings_new", 0)
    if imports:
        enrich_advisories(db, online=False)
        enrich_threat(db, online=False)
    return {"imports": len(imports), "findings": findings}
