"""Conjuntos de datos de demostración y arranque inicial."""

import json
from datetime import timedelta
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import get_settings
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
    Finding,
    FindingEvent,
    Meta,
    Role,
    RuntimeFileOpen,
    RuntimeWindow,
    Service,
    User,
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
    for model in (FindingEvent, Alert, Finding, RuntimeFileOpen, RuntimeWindow, DataImport, AdvisoryAlias, Advisory,
                  Component):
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
    db.flush()
    imported = load_files(db, key, data.get("imports", []))
    return {"users": len(data["users"]), "services": len(data["services"]), "apps": len(data["apps"]), **imported}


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
