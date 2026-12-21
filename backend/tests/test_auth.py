from app.security import CSRF_HEADER
from tests.conftest import ADMIN


def test_requires_session(client):
    assert client.get("/api/apps").status_code == 401


def test_login_and_me(client):
    user = client.login(*ADMIN)
    assert user["role"] == "admin"
    assert client.get("/api/auth/me").json()["email"] == ADMIN[0]


def test_session_cookie_is_httponly(client):
    r = client.post("/api/auth/login", json={"email": ADMIN[0], "password": ADMIN[1]})
    cookies = r.headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith("boss_session="))
    assert "httponly" in session.lower() and "samesite=strict" in session.lower()


def test_wrong_password(client):
    r = client.post("/api/auth/login", json={"email": ADMIN[0], "password": "mala"})
    assert r.status_code == 401
    assert r.json()["detail"] == "Correo o contraseña incorrectos"


def test_unknown_email_same_message(client):
    r = client.post("/api/auth/login", json={"email": "nadie@boss.local", "password": "x"})
    assert r.status_code == 401
    assert r.json()["detail"] == "Correo o contraseña incorrectos"


def test_rate_limit(client):
    for _ in range(5):
        client.post("/api/auth/login", json={"email": ADMIN[0], "password": "mala"})
    r = client.post("/api/auth/login", json={"email": ADMIN[0], "password": ADMIN[1]})
    assert r.status_code == 429


def test_csrf_required_on_writes(admin):
    token = admin.headers.pop(CSRF_HEADER)
    r = admin.post("/api/services", json={"name": "Pagos", "essential": True})
    assert r.status_code == 403
    admin.headers[CSRF_HEADER] = "otro"
    assert admin.post("/api/services", json={"name": "Pagos"}).status_code == 403
    admin.headers[CSRF_HEADER] = token
    assert admin.post("/api/services", json={"name": "Pagos"}).status_code == 201


def test_logout(admin):
    assert admin.post("/api/auth/logout").status_code == 204
    assert admin.get("/api/auth/me").status_code == 401


def test_change_password(admin):
    r = admin.post("/api/auth/password", json={"current_password": "mala", "new_password": "nueva-clave-123"})
    assert r.status_code == 400
    r = admin.post("/api/auth/password", json={"current_password": ADMIN[1], "new_password": "nueva-clave-123"})
    assert r.status_code == 204
    admin.cookies.clear()
    admin.login(ADMIN[0], "nueva-clave-123")


def test_login_is_audited(admin, db):
    from app.models import AuditEvent

    actions = [e.action for e in db.query(AuditEvent).all()]
    assert "login" in actions
