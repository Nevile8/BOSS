from pathlib import Path

from app.priority import DEFAULT_POLICY, SSVC_TABLE, validate_policy

FILES = Path(__file__).resolve().parents[1] / "app" / "demo" / "files" / "banco-austral"
ANALYST = "ignacio.reyes@bancoaustral.example"
OWNER_PAGOS = "camila.rojas@bancoaustral.example"
AUDITOR = "paula.contreras@auditora.example"


def _all(c, **params):
    r = c.get("/api/findings", params={"limit": 500, **params})
    assert r.status_code == 200, r.text
    return r.json()["items"]


def _find(items, cve, app):
    return next(f for f in items if f["advisory"]["id"] == cve and f["app"]["name"] == app)


def test_ssvc_table_is_cisa_tree():
    assert len(SSVC_TABLE) == 36
    assert SSVC_TABLE[("active", "yes", "total", "high")] == "act"
    assert SSVC_TABLE[("active", "no", "total", "medium")] == "attend"
    assert SSVC_TABLE[("public poc", "no", "total", "medium")] == "track_star"
    assert SSVC_TABLE[("none", "yes", "total", "low")] == "track"


def test_kev_and_ebpf_drive_priority(demo):
    items = _all(demo)
    top = items[0]
    assert (top["advisory"]["id"], top["app"]["name"]) == ("CVE-2021-44228", "pagos-api")
    a = top["assessment"]
    assert a["action"] == "act" and a["exploitation"] == "active" and a["score"] == 100
    assert a["sla_days"] == 1 and top["advisory"]["kev"] is True
    # Log4Shell en credito-core nunca se cargó: baja un nivel, pero KEV no deja que baje de Attend.
    cc = _find(items, "CVE-2021-44228", "credito-core")["assessment"]
    assert cc["action"] == "attend" and "KEV" in cc["adjusted"]
    # minimist no cargado: SSVC dice Attend y el ajuste por eBPF lo deja en Track*.
    mm = _find(items, "CVE-2021-44906", "portal-clientes")["assessment"]
    assert (mm["ssvc_action"], mm["action"]) == ("attend", "track_star")
    # El orden respeta la acción: ningún Track antes de un Act.
    order = ["act", "attend", "track_star", "track"]
    ranks = [order.index(f["assessment"]["action"]) for f in items]
    assert ranks == sorted(ranks)


def test_policy_update_changes_actions_and_deadlines(demo, client):
    r = demo.get("/api/priority/policy")
    assert r.json()["policy"]["sla_days"]["act"] == 1
    r = demo.put("/api/priority/policy", json={"reachability_adjust": False, "sla_days": {"attend": 10}})
    assert r.status_code == 200, r.text
    mm = _find(_all(demo), "CVE-2021-44906", "portal-clientes")["assessment"]
    assert mm["action"] == "attend" and mm["sla_days"] == 10
    assert demo.put("/api/priority/policy", json={"sla_days": {"act": 90}}).status_code == 422
    audit = demo.get("/api/audit").json()
    assert any(e["action"] == "politica_priorizacion" for e in audit)
    assert demo.post("/api/priority/policy/reset").json()["policy"] == DEFAULT_POLICY
    client.cookies.clear()
    client.login(ANALYST)
    assert client.put("/api/priority/policy", json={}).status_code == 403


def test_validate_policy_rejects_bad_weights():
    try:
        validate_policy({"weights": {"runtime": {"cargado": 3}}})
    except ValueError as e:
        assert "cargado" in str(e)
    else:
        raise AssertionError("debió fallar")


def test_filters_by_action_sla_and_kev(demo):
    acts = _all(demo, action="act")
    assert acts and all(f["assessment"]["action"] == "act" for f in acts)
    kev = _all(demo, kev=True)
    assert {f["advisory"]["id"] for f in kev} == {"CVE-2021-44228", "CVE-2022-22965", "CVE-2023-44487"}
    overdue = _all(demo, sla="vencido")
    assert all(f["assessment"]["sla_state"] == "vencido" for f in overdue)
    stats = demo.get("/api/findings/stats").json()
    # La demo trae decisiones: axios en api-bff quedó parchado (fuera de los activos).
    assert sum(stats["by_action"].values()) == 21 and stats["kev_open"] == 5
    assert stats["by_status"]["nuevo"] == 19 and stats["by_status"]["parchado"] == 1


def test_lifecycle_transitions_and_history(demo, client):
    fid = _find(_all(demo), "CVE-2021-23337", "api-bff")["id"]
    client.cookies.clear()
    client.login(ANALYST)
    r = client.post(f"/api/findings/{fid}/status", json={"status": "investigando"})
    assert r.status_code == 200 and r.json()["status"] == "investigando"
    # Aceptar el riesgo ya no es un cambio directo: necesita una decisión con aprobación.
    r = client.post(f"/api/findings/{fid}/status", json={"status": "riesgo_aceptado", "note": "Solo uso interno"})
    assert r.status_code == 409
    assert client.post(f"/api/findings/{fid}/status", json={"status": "cerrado"}).status_code == 422
    r = client.post(f"/api/findings/{fid}/status", json={"status": "parchado"})
    body = r.json()
    assert body["resolved_at"] and body["assessment"]["sla_state"] in ("cumplido", "fuera_de_plazo")
    assert client.post(f"/api/findings/{fid}/status", json={"status": "investigando"}).status_code == 409
    kinds = [(e["kind"], e["to_status"]) for e in body["events"]]
    assert kinds[0] == ("estado", "parchado") and kinds[-1] == ("detectado", "nuevo")
    assert body["allowed_status"] == ["reabierto"]


def test_lifecycle_permissions(demo, client):
    items = _all(demo)
    own = _find(items, "CVE-2021-44228", "pagos-api")["id"]
    other = _find(items, "CVE-2021-44228", "credito-core")["id"]
    client.cookies.clear()
    client.login(OWNER_PAGOS)
    assert client.get(f"/api/findings/{own}").json()["allowed_status"] == ["investigando", "parchado"]
    assert client.post(f"/api/findings/{own}/status", json={"status": "investigando"}).status_code == 200
    assert client.post(f"/api/findings/{other}/status", json={"status": "investigando"}).status_code == 403
    client.cookies.clear()
    client.login(AUDITOR)
    assert client.post(f"/api/findings/{own}/status", json={"status": "parchado"}).status_code == 403


def test_rescan_closes_reopens_and_detects_new(demo):
    log4j = _find(_all(demo), "CVE-2021-44228", "pagos-api")["id"]
    demo.post(f"/api/findings/{log4j}/status", json={"status": "parchado", "note": "Actualizado a 2.17.1"})
    raw = (FILES / "export-trivy-reescaneo.json").read_bytes()
    r = demo.post("/api/imports", files={"file": ("export-trivy-reescaneo.json", raw)}, data={"source": "auto"})
    assert r.status_code == 201, r.text
    st = r.json()["stats"]
    # libssl3 solo lo reportaba Trivy en pagos-api y transferencias-worker: se cierran.
    # Se reabren Log4Shell (recién marcado parchado) y axios en api-bff (la demo lo trae parchado).
    assert st["findings_new"] == 1 and st["findings_closed"] == 2 and st["findings_reopened"] == 2
    items = _all(demo)
    ssl = _find(items, "CVE-2022-3602", "pagos-api")
    assert ssl["status"] == "cerrado" and ssl["active_sources"] == []
    # lodash en portal-clientes sigue abierto: Snyk y Dependabot aún lo reportan.
    lod = _find(items, "CVE-2021-23337", "portal-clientes")
    assert lod["status"] == "nuevo" and "Trivy" not in lod["active_sources"]
    t4s = _find(items, "CVE-2022-42889", "credito-core")
    assert t4s["status"] == "nuevo"
    # Log4Shell se marcó parchado, pero el re-escaneo lo sigue viendo: se reabre y el plazo vuelve a correr.
    re = demo.get(f"/api/findings/{log4j}").json()
    assert re["status"] == "reabierto" and re["events"][0]["kind"] == "reescaneo"
    assert len(_all(demo, estado="cerrados")) == 2


def test_epss_online_parsing(monkeypatch):
    import io
    import json

    from app.ingest import threat

    payload = {"data": [{"cve": "CVE-2021-44228", "epss": "0.99", "percentile": "1.0", "date": "2026-12-21"}]}
    seen = []

    def fake_urlopen(url, timeout):
        seen.append(url)
        return io.BytesIO(json.dumps(payload).encode())

    monkeypatch.setattr(threat.urllib.request, "urlopen", fake_urlopen)
    assert threat.fetch_epss(["CVE-2021-44228"]) == {"CVE-2021-44228": (0.99, 1.0, "2026-12-21")}
    assert seen[0].startswith("https://api.first.org/data/v1/epss?cve=CVE-2021-44228")


def test_feeds_status_and_refresh(demo):
    st = demo.get("/api/priority/feeds").json()
    assert st["kev_count"] > 1000 and st["epss_cache_date"]
    r = demo.post("/api/priority/feeds/refresh")  # BOSS_ENRICH_ONLINE=false en pruebas: usa la copia local
    assert r.status_code == 200 and r.json()["kev"] >= 3 and r.json()["online"] is False
