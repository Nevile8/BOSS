"""Prueba rápida del ejecutable: abre las pantallas, carga la demo, exporta el borrador ANCI y verifica la bitácora.

Uso: python desktop/smoke.py http://127.0.0.1:8765
"""

import http.cookiejar
import json
import sys
import urllib.request

BASE = sys.argv[1].rstrip("/")
JAR = http.cookiejar.CookieJar()
OPENER = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(JAR))


def call(method: str, path: str, body: dict | None = None) -> bytes:
    headers = {"Content-Type": "application/json"}
    token = next((c.value for c in JAR if c.name == "boss_csrf"), None)
    if token:
        headers["X-CSRF-Token"] = token
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    with OPENER.open(req, timeout=180) as r:
        return r.read()


def main() -> None:
    assert b'<div id="root">' in call("GET", "/"), "no se sirven las pantallas"
    call("POST", "/api/auth/login", {"email": "admin@boss.local", "password": "boss-admin-2026"})
    print("demo:", json.loads(call("POST", "/api/demo/load", {"dataset": "banco-austral"})))
    inc = json.loads(call("GET", "/api/incidents"))["items"][0]
    print("incidente:", inc["code"], "próximo plazo:", inc["next_clock"]["label"])
    pdf = call("GET", f"/api/incidents/{inc['id']}/anci?formato=pdf")
    assert pdf.startswith(b"%PDF-"), "el borrador ANCI no es un PDF"
    assert call("GET", "/api/ledger/export?formato=pdf").startswith(b"%PDF-"), "el paquete de evidencia no es un PDF"
    assert json.loads(call("GET", "/api/ledger/verify"))["ok"], "la cadena de hashes no verifica"
    print("hallazgos abiertos:", json.loads(call("GET", "/api/dashboard"))["kpis"]["open"])
    print("SMOKE OK")


if __name__ == "__main__":
    main()
