import gzip
import hashlib

from app.demo.loader import FILES_DIR

BANCO = FILES_DIR / "banco-austral"
LAB = FILES_DIR / "laboratorio-owasp"


def upload(c, path, source="auto", app_id=None, lockfile=None):
    files = {"file": (path.name, path.read_bytes())}
    if lockfile:
        files["lockfile"] = (lockfile.name, lockfile.read_bytes())
    data = {"source": source}
    if app_id:
        data["app_id"] = str(app_id)
    return c.post("/api/imports", files=files, data=data)


def app_id(c, name):
    return next(a["id"] for a in c.get("/api/apps").json() if a["name"] == name)


def test_demo_load_imports_everything(demo):
    stats = demo.get("/api/findings/stats").json()
    assert stats["alerts"] == 46 and stats["findings"] == 22
    assert stats["by_runtime"] == {"cargado": 16, "no_cargado": 5, "sin_dato": 1}
    assert len(demo.get("/api/imports").json()) == 4


def test_upload_trivy_then_snyk_dedups(admin):
    admin.post("/api/demo/load", json={"dataset": "banco-austral"})
    # Se suben de nuevo los mismos exports: no crean hallazgos nuevos.
    r = upload(admin, BANCO / "export-trivy.json")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["source"] == "trivy" and body["stats"]["findings_new"] == 0 and body["stats"]["findings_seen"] == 22
    assert body["sha256"] == hashlib.sha256((BANCO / "export-trivy.json").read_bytes()).hexdigest()
    stats = admin.get("/api/findings/stats").json()
    assert stats["findings"] == 22 and stats["alerts"] == 68


def test_npm_audit_needs_app_and_uses_lockfile(admin):
    admin.post("/api/demo/load", json={"dataset": "laboratorio-owasp"})
    admin.post("/api/demo/clear")
    admin.post("/api/services", json={"name": "Lab"})
    svc = admin.get("/api/services").json()[0]["id"]
    admin.post("/api/apps", json={"name": "juice-shop", "service_id": svc})
    r = upload(admin, LAB / "npm-audit-juiceshop.json")
    assert r.status_code == 422 and "elige la app" in r.json()["detail"]
    r = upload(admin, LAB / "npm-audit-juiceshop.json", app_id=app_id(admin, "juice-shop"),
               lockfile=LAB / "juiceshop-package-lock.json")
    assert r.status_code == 201, r.text
    assert r.json()["stats"]["findings_new"] == 55
    items = admin.get("/api/findings", params={"limit": 500}).json()["items"]
    assert all(f["component"]["version"] for f in items)
    # Severidad y CVSS completados desde la caché de OSV
    assert sum(1 for f in items if f["advisory"]["cvss"]) > 20


def test_unmatched_apps_reported(admin):
    r = upload(admin, BANCO / "export-snyk.json")
    assert r.status_code == 201
    st = r.json()["stats"]
    assert st["imported"] == 0 and st["skipped"] == 15 and "pagos-api" in st["unmatched"]


def test_runtime_import_and_overview(demo):
    rt = demo.get("/api/runtime").json()
    pagos = next(r for r in rt if r["app"]["name"] == "pagos-api")
    assert pagos["cargado"] == 3 and pagos["events"] > 100 and len(pagos["pods"]) == 3
    items = demo.get("/api/findings", params={"q": "log4j", "runtime": "cargado"}).json()["items"]
    assert {f["app"]["name"] for f in items} == {"pagos-api", "transferencias-worker"}
    det = demo.get(f"/api/findings/{items[0]['id']}").json()
    assert det["runtime_event"]["process_kprobe"]["function_name"] == "security_file_open"
    assert len(det["alerts"]) >= 2


def test_gzip_upload_and_original_download(demo):
    raw = (BANCO / "ebpf-tetragon.jsonl").read_bytes()
    r = demo.post("/api/imports", files={"file": ("log.jsonl.gz", gzip.compress(raw))}, data={"source": "auto"})
    assert r.status_code == 201, r.text
    imp = r.json()
    assert imp["source"] == "tetragon" and imp["stats"]["events"] == 1985
    orig = demo.get(f"/api/imports/{imp['id']}/original")
    assert orig.content == raw


def test_bad_log_rejected(admin):
    r = admin.post("/api/imports", files={"file": ("x.jsonl", b'{"process_exec": {}}\nbasura\nbasura\n')},
                   data={"source": "tetragon"})
    assert r.status_code == 422


def test_filters_and_sorting(demo):
    page = demo.get("/api/findings", params={"limit": 5}).json()
    assert page["total"] == 22 and len(page["items"]) == 5
    first = page["items"][0]
    assert first["app"]["essential"] and first["runtime_status"] == "cargado"
    crit = demo.get("/api/findings", params={"severity": "critical"}).json()
    assert all(f["advisory"]["severity"] == "critical" for f in crit["items"])
    dep = demo.get("/api/findings", params={"source": "Dependabot"}).json()
    assert dep["total"] == 9


def test_owner_cannot_import(demo, client):
    client.cookies.clear()
    client.login("camila.rojas@bancoaustral.example")
    r = upload(client, BANCO / "export-trivy.json")
    assert r.status_code == 403
    assert client.get("/api/findings").status_code == 200


def test_delete_app_removes_its_findings(demo):
    a = app_id(demo, "pagos-api")
    assert demo.delete(f"/api/apps/{a}").status_code == 204
    assert demo.get("/api/findings/stats").json()["findings"] == 19
