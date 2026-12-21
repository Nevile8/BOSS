import pytest

AUDITOR = "paula.contreras@auditora.example"
ANALYST = "ignacio.reyes@bancoaustral.example"
OWNER = "camila.rojas@bancoaustral.example"


@pytest.fixture
def as_user(demo, client):
    def go(email):
        client.cookies.clear()
        client.login(email)
        return client

    return go


def test_auditor_reads_but_cannot_write(as_user):
    c = as_user(AUDITOR)
    assert c.get("/api/apps").status_code == 200
    assert c.post("/api/services", json={"name": "Nuevo"}).status_code == 403
    assert c.get("/api/audit").status_code == 200


def test_owner_cannot_edit_inventory_or_see_audit(as_user):
    c = as_user(OWNER)
    assert c.get("/api/apps").status_code == 200
    assert c.post("/api/services", json={"name": "Nuevo"}).status_code == 403
    assert c.get("/api/audit").status_code == 403


def test_analyst_edits_inventory_but_not_users(as_user):
    c = as_user(ANALYST)
    assert c.post("/api/services", json={"name": "Nuevo"}).status_code == 201
    assert c.get("/api/users").status_code == 403
    assert c.post("/api/demo/reset").status_code == 403


def test_admin_creates_user_who_can_log_in(admin, client):
    r = admin.post("/api/users", json={"email": "Nueva@Boss.local", "name": "Nueva Persona", "role": "analista",
                                       "password": "clave-segura-1"})
    assert r.status_code == 201
    assert r.json()["email"] == "nueva@boss.local"
    assert admin.post("/api/users", json={"email": "nueva@boss.local", "name": "Otra", "role": "analista",
                                          "password": "clave-segura-1"}).status_code == 409
    client.cookies.clear()
    assert client.login("nueva@boss.local", "clave-segura-1")["role"] == "analista"


def test_short_password_rejected(admin):
    r = admin.post("/api/users", json={"email": "x@boss.local", "name": "X Y", "role": "analista",
                                       "password": "corta"})
    assert r.status_code == 422


def test_cannot_remove_last_admin(admin):
    me = admin.get("/api/auth/me").json()
    r = admin.patch(f"/api/users/{me['id']}", json={"role": "analista"})
    assert r.status_code == 400


def test_deactivated_user_cannot_log_in(demo, client):
    users = demo.get("/api/users").json()
    owner = next(u for u in users if u["email"] == OWNER)
    assert demo.patch(f"/api/users/{owner['id']}", json={"active": False}).status_code == 200
    client.cookies.clear()
    r = client.post("/api/auth/login", json={"email": OWNER, "password": "boss-demo-2026"})
    assert r.status_code == 401
