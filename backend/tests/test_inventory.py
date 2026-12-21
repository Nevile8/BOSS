def _service(c, name="Pagos", essential=True):
    r = c.post("/api/services", json={"name": name, "essential": essential})
    assert r.status_code == 201, r.text
    return r.json()


def test_create_app_and_essential_flag(admin):
    svc = _service(admin)
    r = admin.post("/api/apps", json={"name": "Pagos-API ", "service_id": svc["id"], "language": "java"})
    assert r.status_code == 201, r.text
    app = r.json()
    assert app["name"] == "pagos-api"
    assert app["essential"] is True
    assert admin.post("/api/apps", json={"name": "pagos-api", "service_id": svc["id"]}).status_code == 409


def test_invalid_app_name(admin):
    svc = _service(admin)
    r = admin.post("/api/apps", json={"name": "pagos api!", "service_id": svc["id"]})
    assert r.status_code == 422
    assert "minúsculas" in r.json()["detail"]


def test_unknown_service(admin):
    assert admin.post("/api/apps", json={"name": "x", "service_id": 999}).status_code == 422


def test_update_and_filter(admin):
    pagos = _service(admin)
    credito = _service(admin, "Crédito", False)
    a = admin.post("/api/apps", json={"name": "a1", "service_id": pagos["id"]}).json()
    admin.post("/api/apps", json={"name": "b1", "service_id": credito["id"]})
    assert [x["name"] for x in admin.get("/api/apps", params={"essential": True}).json()] == ["a1"]
    r = admin.put(f"/api/apps/{a['id']}", json={"name": "a1", "service_id": credito["id"], "version": "2.0"})
    assert r.status_code == 200 and r.json()["essential"] is False and r.json()["version"] == "2.0"
    assert admin.get("/api/apps", params={"essential": True}).json() == []
    assert len(admin.get("/api/apps", params={"q": "créd"}).json()) == 2


def test_service_with_apps_cannot_be_deleted(admin):
    svc = _service(admin)
    app = admin.post("/api/apps", json={"name": "a1", "service_id": svc["id"]}).json()
    assert admin.delete(f"/api/services/{svc['id']}").status_code == 409
    assert admin.delete(f"/api/apps/{app['id']}").status_code == 204
    assert admin.delete(f"/api/services/{svc['id']}").status_code == 204


CSV = (
    "nombre;servicio;servicio_esencial;dueno_correo;equipo;ambiente;lenguaje;version;expuesta_internet\n"
    "pagos-api;Pagos;si;camila.rojas@bancoaustral.example;Equipo Pagos;produccion;java;3.4.1;si\n"
    "nuevo-app;Tesorería;no;nadie@x.cl;Equipo T;staging;go;1.0;no\n"
    "MAL NOMBRE;Pagos;si;;;;;;\n"
    "otra;;;;;;;;\n"
)


def test_csv_import(demo):
    r = demo.post("/api/apps/import", files={"file": ("apps.csv", CSV.encode("utf-8"), "text/csv")})
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["created"] == 1 and res["updated"] == 1 and res["services_created"] == 1
    assert len(res["errors"]) == 3
    apps = {a["name"]: a for a in demo.get("/api/apps").json()}
    assert apps["nuevo-app"]["owner"] is None
    assert apps["nuevo-app"]["environment"] == "staging"
    assert apps["pagos-api"]["internet_facing"] is True


def test_csv_missing_columns(admin):
    r = admin.post("/api/apps/import", files={"file": ("a.csv", b"foo,bar\n1,2\n", "text/csv")})
    assert r.status_code == 422


def test_csv_export_roundtrip(demo):
    r = demo.get("/api/apps/export.csv")
    assert r.status_code == 200
    text = r.content.decode("utf-8-sig")
    assert text.splitlines()[0].startswith("nombre,servicio,servicio_esencial")
    assert len(text.strip().splitlines()) == 9
    r = demo.post("/api/apps/import", files={"file": ("a.csv", text.encode(), "text/csv")})
    assert r.json() == {"created": 0, "updated": 8, "services_created": 0, "errors": []}
