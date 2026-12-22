from datetime import UTC, datetime, timedelta

from app import ledger
from app.incidents import check_clocks, clocks
from app.ingest.runtime import Detector, is_external
from app.models import Incident

ANALYST = "ignacio.reyes@bancoaustral.example"
OWNER_PAGOS = "camila.rojas@bancoaustral.example"
CISO = "rodrigo.pizarro@bancoaustral.example"
AUDITOR = "paula.contreras@auditora.example"
LAB_ANALYST = "ignacio.reyes@lab.example"


def _as(client, email):
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    client.login(email)
    return client


def _clock(inc, key):
    return next(c for c in inc["clocks"] if c["key"] == key)


def test_detector_rules_on_a_reverse_shell():
    d = Detector()
    pod = {"name": "web-1"}
    app = {"exec_id": "A", "binary": "/usr/local/bin/node", "parent_exec_id": "S", "pod": pod}
    shim = {"exec_id": "S", "binary": "/usr/bin/containerd-shim-runc-v2"}
    sh = {"exec_id": "B", "binary": "/bin/bash", "arguments": "-i", "parent_exec_id": "A", "pod": pod}
    t = datetime(2026, 12, 1, 12, tzinfo=UTC)
    d.observe(1, "process_exec", {"process": app, "parent": shim}, t, "web-1", "l1", {})
    d.observe(1, "process_kprobe", {"process": app, "parent": shim, "function_name": "security_file_open",
                                    "args": [{"file_arg": {"path": "/app/node_modules/ejs/lib/ejs.js"}}]},
              t + timedelta(seconds=1), "web-1", "l2", {})
    d.observe(1, "process_exec", {"process": sh, "parent": app}, t + timedelta(seconds=2), "web-1", "l3", {})
    d.observe(1, "process_kprobe", {"process": sh, "parent": app, "function_name": "security_file_open",
                                    "args": [{"file_arg": {"path": "/var/run/secrets/kubernetes.io/serviceaccount/"
                                                                   "token"}}]},
              t + timedelta(seconds=3), "web-1", "l4", {})
    d.observe(1, "process_kprobe", {"process": app, "parent": shim, "function_name": "tcp_connect",
                                    "args": [{"sock_arg": {"daddr": "10.0.0.5", "dport": 5432}}]},
              t + timedelta(seconds=4), "web-1", "l5", {})
    [g] = d.groups[1]
    assert [s.rule for s in g.steps] == ["shell_desde_app", "archivo_sensible"]
    assert g.severity == "alta" and g.root_binary == "/usr/local/bin/node"
    assert g.recent_paths == ["/app/node_modules/ejs/lib/ejs.js"]
    # Tráfico interno normal no genera alertas; destinos públicos sí cuentan como externos.
    assert not is_external("10.0.0.5") and not is_external("172.20.1.1") and is_external("203.0.113.45")


def test_demo_detects_log4shell_and_links_log4j(demo):
    alerts = demo.get("/api/runtime/alerts").json()
    assert len(alerts) == 1
    a = alerts[0]
    assert a["app"] == "pagos-api" and a["severity"] == "critica" and a["status"] == "incidente"
    assert a["rules"][0] == "ldap_rmi_saliente"
    assert a["iocs"]["ips"] == ["203.0.113.45"] and a["iocs"]["ports"] == [1389, 8000]
    top = a["candidates"][0]
    assert top["advisory_id"] == "CVE-2021-44228" and top["confidence"] == "alta"
    full = demo.get(f"/api/runtime/alerts/{a['id']}").json()
    assert all(len(s["event_sha256"]) == 64 and s["event"] for s in full["steps"])
    imp = demo.get("/api/imports").json()
    rt = next(i for i in (imp["items"] if isinstance(imp, dict) else imp) if i["source"] == "tetragon")
    assert rt["stats"]["suspicious"] == 1


def test_demo_incident_clocks_for_a_bank_that_is_oiv(demo):
    items = demo.get("/api/incidents").json()["items"]
    assert len(items) == 1
    inc = demo.get(f"/api/incidents/{items[0]['id']}").json()
    assert inc["code"].startswith("INC-") and inc["essential_affected"] and inc["oiv"]
    assert _clock(inc, "cmf")["state"] == "enviado"
    early = _clock(inc, "alerta_temprana")
    assert early["state"] in ("pendiente", "por_vencer") and early["hours"] == 3
    # OIV con servicio esencial afectado: el segundo reporte baja de 72 a 24 horas.
    assert _clock(inc, "segundo_reporte")["hours"] == 24
    assert _clock(inc, "plan_accion")["applies"]
    aware = datetime.fromisoformat(inc["aware_at"])
    assert datetime.fromisoformat(early["due_at"]) - aware == timedelta(hours=3)
    assert {f["advisory_id"] for f in inc["findings"]} >= {"CVE-2021-44228"}


def test_clock_rules_for_non_oiv_and_late_sends():
    now = datetime(2026, 12, 22, 12, tzinfo=UTC)
    inc = Incident(code="INC-X", title="x", description="x", severity="alta", status="abierto",
                   aware_at=now - timedelta(hours=4), declared_at=now, declared_by_name="x",
                   profile={"oiv": False, "sector": "salud"}, essential_affected=True, app_ids=[], iocs={},
                   milestones={})
    by = {c["key"]: c for c in clocks(inc, now)}
    assert by["cmf"]["state"] == "no_aplica" and by["plan_accion"]["state"] == "no_aplica"
    assert by["alerta_temprana"]["state"] == "vencido" and by["alerta_temprana"]["remaining_seconds"] < 0
    assert by["segundo_reporte"]["hours"] == 72
    sent = (now - timedelta(minutes=30)).isoformat()
    inc.milestones = {"alerta_temprana": {"sent_at": sent}}
    by = {c["key"]: c for c in clocks(inc, now)}
    assert by["alerta_temprana"]["state"] == "enviado_tarde"
    # El informe final se cuenta desde que se envió la alerta temprana.
    assert by["informe_final"]["starts_at"] == sent


def test_milestones_status_and_ledger(demo, client):
    c = _as(client, ANALYST)
    inc = c.get("/api/incidents").json()["items"][0]
    before = c.get("/api/ledger/verify").json()["entries"]
    r = c.post(f"/api/incidents/{inc['id']}/milestones/alerta_temprana", json={"ref": "ANCI-123"})
    assert r.status_code == 200, r.text
    assert _clock(r.json(), "alerta_temprana")["state"] == "enviado"
    assert c.post(f"/api/incidents/{inc['id']}/milestones/alerta_temprana", json={}).status_code == 409
    assert c.post(f"/api/incidents/{inc['id']}/milestones/nada", json={}).status_code == 404
    # No se cierra sin el segundo reporte.
    r = c.post(f"/api/incidents/{inc['id']}/status", json={"status": "cerrado", "note": "Ya está resuelto todo"})
    assert r.status_code == 409 and "Segundo reporte" in r.json()["detail"]
    assert c.post(f"/api/incidents/{inc['id']}/milestones/segundo_reporte", json={}).status_code == 200
    r = c.post(f"/api/incidents/{inc['id']}/status", json={"status": "contenido", "note": "Pod aislado e IP bloqueada"})
    assert r.status_code == 200 and r.json()["status"] == "contenido"
    r = c.post(f"/api/incidents/{inc['id']}/status", json={"status": "cerrado", "note": "Parche aplicado y validado"})
    assert r.status_code == 200 and r.json()["closed_at"]
    v = c.get("/api/ledger/verify").json()
    assert v["ok"] and v["entries"] == before + 4
    kinds = [e["kind"] for e in c.get("/api/ledger", params={"limit": 10}).json()["items"]]
    assert "incidente_hito" in kinds and "incidente_estado" in kinds


def test_only_responders_can_declare_or_send(demo, client):
    for email in (OWNER_PAGOS, AUDITOR, CISO):
        c = _as(client, email)
        inc = c.get("/api/incidents").json()["items"][0]
        assert c.post(f"/api/incidents/{inc['id']}/milestones/alerta_temprana", json={}).status_code == 403
        assert c.post("/api/incidents", json={"alert_ids": [], "title": "Prueba", "description": "x" * 30}
                      ).status_code == 403


def test_declare_from_lab_alert_and_export_anci(admin, client):
    assert admin.post("/api/demo/load", json={"dataset": "laboratorio-owasp"}).status_code == 200
    c = _as(client, LAB_ANALYST)
    [a] = c.get("/api/runtime/alerts", params={"estado": "nueva"}).json()
    assert a["app"] == "pygoat" and "herramienta_red" in a["rules"]
    assert a["candidates"][0]["component"] == "pyyaml" and a["candidates"][0]["confidence"] == "alta"
    future = (datetime.now(UTC) + timedelta(hours=2)).isoformat()
    r = c.post("/api/incidents", json={"alert_ids": [a["id"]], "title": "Shell inversa en PyGoat",
                                       "description": "Deserialización YAML insegura con nc hacia afuera.",
                                       "aware_at": future})
    assert r.status_code == 422
    r = c.post("/api/incidents", json={"alert_ids": [a["id"]], "title": "Shell inversa en PyGoat",
                                       "description": "Deserialización YAML insegura con nc hacia afuera."})
    assert r.status_code == 201, r.text
    inc = r.json()
    assert not inc["oiv"] and _clock(inc, "segundo_reporte")["hours"] == 72
    assert _clock(inc, "cmf")["state"] == "no_aplica"
    assert {f["component"] for f in inc["findings"]} >= {"pyyaml"}
    # La misma alerta no puede entrar en otro incidente.
    r = c.post("/api/incidents", json={"alert_ids": [a["id"]], "title": "Otro incidente", "description": "x" * 30})
    assert r.status_code == 409
    md = c.get(f"/api/incidents/{inc['id']}/anci", params={"formato": "md"})
    assert md.status_code == 200 and "attachment" in md.headers["content-disposition"]
    body = md.text
    for needle in ("Alerta temprana", "198.51.100.23", "4444", "CVE-2020-14343", "sha256", "Bitácora BOSS",
                   "pygoat", "Decisiones previas"):
        assert needle in body, needle
    # La decisión pendiente sobre pyyaml de la demo aparece como decisión previa.
    assert "Aceptar el riesgo sobre CVE-2020-14343" in body
    pdf = c.get(f"/api/incidents/{inc['id']}/anci", params={"formato": "pdf"})
    assert pdf.status_code == 200 and pdf.content[:5] == b"%PDF-"
    js = c.get(f"/api/incidents/{inc['id']}/anci", params={"formato": "json"}).json()
    assert js["evidence"]["ledger_ok"] and len(js["evidence"]["ebpf_logs"][0]["sha256"]) == 64


def test_dismiss_alert_needs_reason(admin, client):
    assert admin.post("/api/demo/load", json={"dataset": "laboratorio-owasp"}).status_code == 200
    c = _as(client, LAB_ANALYST)
    [a] = c.get("/api/runtime/alerts").json()
    assert c.post(f"/api/runtime/alerts/{a['id']}/dismiss", json={"note": "no"}).status_code == 422
    r = c.post(f"/api/runtime/alerts/{a['id']}/dismiss", json={"note": "Prueba de intrusión autorizada"})
    assert r.status_code == 200 and r.json()["status"] == "descartada"
    assert c.post(f"/api/runtime/alerts/{a['id']}/dismiss", json={"note": "otra vez lo mismo"}).status_code == 409


def test_clock_notifications_are_sent_once(demo, db):
    inc = db.query(Incident).first()
    later = datetime.now(UTC) + timedelta(hours=1)  # alerta temprana por vencer (quedan ~40 min)
    n1 = check_clocks(db, later)
    n2 = check_clocks(db, later)
    assert n1 >= 1 and n2 == 0
    much_later = datetime.now(UTC) + timedelta(hours=4)
    assert check_clocks(db, much_later) >= 1
    db.commit()
    assert inc.milestones["alerta_temprana"]["warned"] and inc.milestones["alerta_temprana"]["overdue_notified"]
    assert ledger.verify_db(db).ok


def test_dashboard_numbers_and_for_you(demo, client):
    d = demo.get("/api/dashboard").json()
    k = d["kpis"]
    assert k["open"] > 0 and k["incidents_open"] == 1 and k["loaded_in_essential"] > 0
    assert k["without_decision"] <= k["open"]
    assert sum(d["by_action"].values()) == k["open"] + k["addressed"]
    assert d["incidents"][0]["next_clock"]["key"] == "alerta_temprana"
    owner = _as(client, OWNER_PAGOS).get("/api/dashboard").json()["for_you"]
    assert owner["assigned_total"] > 0 and all(i["app"] in ("pagos-api", "transferencias-worker", "tarjetas-gateway")
                                                for i in owner["assigned"])
    approver = _as(client, "daniela.vera@bancoaustral.example").get("/api/dashboard").json()["for_you"]
    assert [x["advisory_id"] for x in approver["approvals"]] == ["CVE-2023-44487"]


def test_org_profile_admin_only(demo, client):
    p = demo.get("/api/org/profile").json()
    assert p["oiv"] and p["sector"] == "financiero"
    r = demo.put("/api/org/profile", json={**{k: p[k] for k in ("organization", "contact_name", "contact_email",
                                                                "contact_phone")}, "sector": "salud", "oiv": False})
    assert r.status_code == 200 and r.json()["sector"] == "salud"
    assert demo.put("/api/org/profile", json={"organization": "X S.A.", "sector": "nada", "oiv": False}
                    ).status_code == 422
    c = _as(client, ANALYST)
    assert c.put("/api/org/profile", json={"organization": "X S.A.", "sector": "salud", "oiv": False}
                 ).status_code == 403
