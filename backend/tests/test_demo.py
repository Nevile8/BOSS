def test_load_banco_austral(demo):
    s = demo.get("/api/summary").json()
    assert s == {"apps": 8, "services": 4, "essential_services": 2, "apps_in_essential": 5,
                 "apps_without_owner": 0, "users": 10, "dataset": "banco-austral"}
    owners = {a["owner"]["name"] for a in demo.get("/api/apps").json()}
    assert "Camila Rojas" in owners


def test_switch_dataset_and_reset(demo):
    r = demo.post("/api/demo/load", json={"dataset": "laboratorio-owasp"})
    assert r.status_code == 200
    names = sorted(a["name"] for a in demo.get("/api/apps").json())
    assert names == ["juice-shop", "pygoat"]
    svc = demo.post("/api/services", json={"name": "Temporal"}).json()
    assert svc["id"]
    assert demo.post("/api/demo/reset").json()["apps"] == 2
    assert "Temporal" not in [s["name"] for s in demo.get("/api/services").json()]


def test_admin_survives_reset(demo):
    demo.post("/api/demo/clear")
    assert demo.get("/api/auth/me").status_code == 200
    assert demo.get("/api/summary").json()["apps"] == 0


def test_unknown_dataset(admin):
    assert admin.post("/api/demo/load", json={"dataset": "nada"}).status_code == 404


def test_public_info_lists_demo_users(demo, client):
    client.cookies.clear()
    info = client.get("/api/info").json()
    assert info["demo_mode"] is True
    assert info["organization"] == "Banco Austral S.A. (ficticio)"
    assert any(u["role"] == "aprobador" for u in info["demo_users"])
    assert all(u["role"] != "admin" for u in info["demo_users"])


def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok"}
