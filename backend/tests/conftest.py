import os
import tempfile

# La base de pruebas se elige antes de importar la app. Por defecto SQLite en un archivo temporal;
# en CI se usa PostgreSQL con BOSS_TEST_DATABASE_URL.
_tmp = tempfile.mkdtemp()
os.environ["BOSS_DATABASE_URL"] = os.environ.get("BOSS_TEST_DATABASE_URL", f"sqlite:///{_tmp}/test.db")
os.environ["BOSS_DEMO_MODE"] = "true"
os.environ["BOSS_ENRICH_ONLINE"] = "false"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db import Base, SessionLocal, engine  # noqa: E402
from app.demo.loader import DEMO_PASSWORD, ensure_admin  # noqa: E402
from app.main import app  # noqa: E402
from app.security import CSRF_COOKIE, CSRF_HEADER, login_limiter  # noqa: E402

ADMIN = ("admin@boss.local", "boss-admin-2026")


@pytest.fixture(autouse=True)
def fresh_db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    login_limiter.reset()
    with SessionLocal() as db:
        ensure_admin(db)
    yield


@pytest.fixture
def db():
    with SessionLocal() as s:
        yield s


class BossClient(TestClient):
    def login(self, email: str, password: str = DEMO_PASSWORD):
        r = self.post("/api/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200, r.text
        self.headers[CSRF_HEADER] = self.cookies.get(CSRF_COOKIE)
        return r.json()


@pytest.fixture
def client():
    with BossClient(app) as c:
        yield c


@pytest.fixture
def admin(client):
    client.login(*ADMIN)
    return client


@pytest.fixture
def demo(admin):
    r = admin.post("/api/demo/load", json={"dataset": "banco-austral"})
    assert r.status_code == 200, r.text
    return admin
