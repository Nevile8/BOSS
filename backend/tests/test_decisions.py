import json
from datetime import UTC, date, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import ledger
from app.decisions import expire_due
from app.models import Decision, LedgerEntry

ANALYST = "ignacio.reyes@bancoaustral.example"
CISO = "rodrigo.pizarro@bancoaustral.example"
DELEGADA = "daniela.vera@bancoaustral.example"
OWNER_CREDITO = "matias.herrera@bancoaustral.example"
OWNER_ONBOARDING = "javiera.munoz@bancoaustral.example"
AUDITOR = "paula.contreras@auditora.example"


def _as(client, email):
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    client.login(email)
    return client


def _finding(c, cve, app):
    items = c.get("/api/findings", params={"limit": 500, "q": cve}).json()["items"]
    return next(f for f in items if f["app"]["name"] == app)


def _people(c):
    p = c.get("/api/decisions/people").json()
    return {u["name"]: u["id"] for u in p["responsibles"] + p["approvers"]}


def _future(days=30):
    return (datetime.now(UTC).date() + timedelta(days=days)).isoformat()


def test_demo_loads_decisions_and_expires_one(demo):
    ds = demo.get("/api/decisions").json()
    by = {d["advisory_id"]: d for d in ds}
    assert by["CVE-2021-44906"]["status"] == "aprobada"
    assert by["CVE-2023-44487"]["status"] == "pendiente"
    assert by["CVE-2021-3749"]["status"] == "aplicada"
    assert by["CVE-2024-3094"]["status"] == "vencida"
    assert _finding(demo, "CVE-2024-3094", "onboarding-app")["status"] == "reabierto"
    assert _finding(demo, "CVE-2021-44906", "portal-clientes")["status"] == "riesgo_aceptado"
    # La evidencia eBPF quedó copiada con el hash del evento y del log.
    ev = by["CVE-2021-44906"]["evidence"]["findings"][0]
    assert ev["runtime"]["status"] == "no_cargado" and ev["runtime"]["log_sha256"]
    assert demo.get("/api/ledger/verify").json()["ok"] is True


def test_accept_risk_needs_approval_and_segregation(demo, client):
    c = _as(client, ANALYST)
    f = _finding(c, "CVE-2020-36518", "credito-core")
    ids = _people(c)
    body = {"kind": "aceptar_riesgo", "finding_ids": [f["id"]], "reason": "corto",
            "approver_id": ids["Rodrigo Pizarro"], "review_date": _future()}
    assert c.post("/api/decisions", json=body).status_code == 422  # motivo < 15
    body["reason"] = "jackson-databind solo deserializa JSON interno de confianza"
    assert c.post("/api/decisions", json={**body, "approver_id": ids["Matías Herrera"]}).status_code == 422
    assert c.post("/api/decisions", json={**body, "review_date": _future(400)}).status_code == 422
    r = c.post("/api/decisions", json={**body, "responsible_id": ids["Matías Herrera"]})
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["status"] == "pendiente" and not d["can_resolve"]
    assert _finding(c, "CVE-2020-36518", "credito-core")["status"] == "nuevo"  # sigue igual hasta aprobar
    assert c.post(f"/api/decisions/{d['id']}/approve", json={}).status_code == 403  # el analista no aprueba
    assert c.post("/api/decisions", json=body).status_code == 409  # ya hay una pendiente
    # Otra aprobadora no designada tampoco puede.
    c = _as(client, DELEGADA)
    assert c.post(f"/api/decisions/{d['id']}/approve", json={}).status_code == 403
    c = _as(client, CISO)
    notes = c.get("/api/notifications").json()
    assert notes["unread"] >= 1 and any("aprobación" in n["text"] for n in notes["items"])
    assert c.get(f"/api/decisions/{d['id']}").json()["can_resolve"] is True
    r = c.post(f"/api/decisions/{d['id']}/approve", json={"note": "OK por 30 días"})
    assert r.status_code == 200 and r.json()["status"] == "aprobada"
    assert _finding(c, "CVE-2020-36518", "credito-core")["status"] == "riesgo_aceptado"
    assert c.post(f"/api/decisions/{d['id']}/approve", json={}).status_code == 409
    kinds = [e["kind"] for e in c.get("/api/ledger", params={"decision_id": d["id"]}).json()["items"]]
    assert kinds == ["decision_aprobada", "decision_propuesta"]
    c = _as(client, OWNER_CREDITO)
    assert any("aprobó" in n["text"] for n in c.get("/api/notifications").json()["items"])


def test_approver_cannot_approve_own_proposal(demo, client):
    # Un aprobador que propone no puede elegirse a sí mismo.
    c = _as(client, CISO)
    f = _finding(c, "CVE-2020-36518", "credito-core")
    me = _people(c)["Rodrigo Pizarro"]
    r = c.post("/api/decisions", json={"kind": "mitigar", "finding_ids": [f["id"]], "approver_id": me,
                                       "reason": "Regla WAF que bloquea payloads anidados", "review_date": _future()})
    assert r.status_code in (403, 422)


def test_reject_needs_reason(demo, client):
    c = _as(client, DELEGADA)
    pend = c.get("/api/decisions", params={"estado": "pendiente"}).json()[0]
    assert c.post(f"/api/decisions/{pend['id']}/reject", json={}).status_code == 422
    r = c.post(f"/api/decisions/{pend['id']}/reject", json={"note": "Primero actualizar la librería"})
    assert r.json()["status"] == "rechazada"
    assert _finding(c, "CVE-2023-44487", "tarjetas-gateway")["status"] == "nuevo"


def test_owner_can_patch_own_app_only(demo, client):
    c = _as(client, OWNER_ONBOARDING)
    own = _finding(c, "CVE-2023-43804", "onboarding-app")
    other = _finding(c, "CVE-2023-43804", "credito-scoring")
    body = {"kind": "parchar", "reason": "urllib3 actualizado a 2.0.7 en la release 1.9"}
    assert c.post("/api/decisions", json={**body, "finding_ids": [own["id"], other["id"]]}).status_code == 403
    r = c.post("/api/decisions", json={**body, "finding_ids": [own["id"]]})
    assert r.status_code == 201 and r.json()["status"] == "aplicada"
    assert _finding(c, "CVE-2023-43804", "onboarding-app")["status"] == "parchado"
    c = _as(client, AUDITOR)
    assert c.post("/api/decisions", json={**body, "finding_ids": [own["id"]]}).status_code == 403


def test_expiry_reopens_and_notifies(demo, db):
    d = db.query(Decision).filter_by(advisory_id="CVE-2021-44906").one()
    assert expire_due(db, d.review_date - timedelta(days=1)) == 0
    assert expire_due(db, d.review_date) == 1
    db.commit()
    db.refresh(d)
    assert d.status == "vencida" and d.findings[0].status == "reabierto"
    assert db.query(LedgerEntry).filter_by(kind="decision_vencida", decision_id=d.id).count() == 1


def test_ledger_is_append_only_in_database(demo, db):
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE ledger_entries SET actor = 'otro' WHERE seq = 1"))
        db.commit()
    db.rollback()
    with pytest.raises(DBAPIError):
        db.execute(text("DELETE FROM ledger_entries WHERE seq = 1"))
        db.commit()
    db.rollback()
    assert ledger.verify_db(db).ok


def test_verify_detects_tampering_and_restore(demo):
    r = demo.post("/api/ledger/demo/tamper")
    assert r.status_code == 200
    seq = r.json()["seq"]
    v = demo.get("/api/ledger/verify").json()
    assert v["ok"] is False and v["broken_seq"] == seq and "modificada" in v["reason"]
    assert demo.post("/api/ledger/demo/tamper").status_code == 409
    assert demo.post("/api/ledger/demo/restore").status_code == 200
    assert demo.get("/api/ledger/verify").json()["ok"] is True


def test_verify_entries_detects_gaps_and_relinks():
    e1 = {"seq": 1, "ts": "t", "kind": "k", "actor": "a", "subject": None, "payload": {}, "prev_hash": ledger.GENESIS}
    e1["hash"] = ledger.compute_hash(ledger.entry_body(e1))
    e2 = {**e1, "seq": 2, "prev_hash": e1["hash"]}
    e2["hash"] = ledger.compute_hash(ledger.entry_body(e2))
    e3 = {**e1, "seq": 3, "prev_hash": e2["hash"]}
    e3["hash"] = ledger.compute_hash(ledger.entry_body(e3))
    assert ledger.verify_entries([e1, e2, e3]).ok
    gap = ledger.verify_entries([e1, e3])
    assert not gap.ok and gap.broken_seq == 2
    # Reescribir una entrada y recalcular solo su hash no alcanza: la siguiente deja de enlazar.
    e2b = {**e2, "payload": {"x": 1}}
    e2b["hash"] = ledger.compute_hash(ledger.entry_body(e2b))
    bad = ledger.verify_entries([e1, e2b, e3])
    assert not bad.ok and bad.broken_seq == 3


def test_evidence_pack_json_and_pdf(demo, client):
    r = demo.get("/api/ledger/export", params={"cve": "CVE-2021-44906"})
    assert r.status_code == 200
    pack = json.loads(r.content)
    assert [d["advisory"] for d in pack["decisions"]] == ["CVE-2021-44906"]
    assert {e["kind"] for e in pack["entries"]} == {"decision_propuesta", "decision_aprobada"}
    assert pack["chain"]["verified_at_export"] and len(pack["chain"]["head_hash"]) == 64
    for e in pack["entries"]:  # el paquete se verifica solo, como dice la guía incluida
        assert ledger.compute_hash(ledger.entry_body(e)) == e["hash"]
    pdf = demo.get("/api/ledger/export", params={"formato": "pdf", "desde": date.today().isoformat()})
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    assert any(e["action"] == "evidencia_exportada" for e in demo.get("/api/audit").json())
    c = _as(client, AUDITOR)  # el auditor puede exportar
    assert c.get("/api/ledger/export").status_code == 200


def test_were_we_exposed(demo, client):
    c = _as(client, AUDITOR)
    r = c.get("/api/exposure", params={"q": "CVE-2021-44228"}).json()
    assert r["exposed"] is True and r["findings"] == 3
    assert r["services"][0]["service"] == "Pagos" and r["services"][0]["exposed"] is True
    assert "pagos-api" in r["answer"] and "credito-core" not in r["answer"]  # credito-core no lo cargó
    by_pkg = c.get("/api/exposure", params={"q": "log4j-core"}).json()
    assert by_pkg["findings"] == 3
    none = c.get("/api/exposure", params={"q": "CVE-1999-0001"}).json()
    assert none["exposed"] is False and none["answer"].startswith("No")
    assert c.get("/api/exposure/suggest", params={"q": "CVE-2021-44"}).json()
    audits = [e for e in demo.get("/api/audit").json() if e["action"] == "consulta_exposicion"]
    assert len(audits) == 3 and audits[-1]["detail"]["consulta"] == "CVE-2021-44228"
