"""Conjuntos de datos de demostración y arranque inicial."""

import json
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import App, Meta, Role, Service, User
from app.security import hash_password

DATA_DIR = Path(__file__).parent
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
    """Borra apps, servicios y usuarios no administradores. El registro de auditoría se conserva."""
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
                   repository=a.get("repository")))
    db.merge(Meta(key="dataset", value=key))
    db.merge(Meta(key="organization", value=data["organization"]))
    db.flush()
    return {"users": len(data["users"]), "services": len(data["services"]), "apps": len(data["apps"])}
