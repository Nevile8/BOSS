"""Completa severidad y CVSS de las vulnerabilidades con datos públicos de OSV.dev.

pip-audit no informa severidad y npm audit no trae CVSS, así que se consultan los registros de OSV
(espejo público en Google Cloud Storage, sin clave). Primero se usa una caché incluida en el repositorio,
para que la demo funcione sin internet.
"""

import json
import logging
import math
import urllib.parse
import urllib.request
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Advisory, AdvisoryAlias, Component, Finding, utcnow

log = logging.getLogger("boss.enrich")
CACHE_FILE = Path(__file__).parent / "osv_cache.json"
OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
OSV_ECOSYSTEM = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "crates.io",
                 "gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist", "deb": "Debian", "apk": "Alpine"}

# ---------------------------------------------------------------- CVSS v3.x (especificación FIRST)
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    try:
        parts = dict(p.split(":") for p in vector.split("/")[1:])
        s = parts["S"]
        iss = 1 - (1 - _W["C"][parts["C"]]) * (1 - _W["C"][parts["I"]]) * (1 - _W["C"][parts["A"]])
        impact = 6.42 * iss if s == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * _W["AV"][parts["AV"]] * _W["AC"][parts["AC"]] * _PR[s][parts["PR"]] * _W["UI"][parts["UI"]]
        if impact <= 0:
            return 0.0
        base = impact + expl if s == "U" else 1.08 * (impact + expl)
        return _roundup(min(base, 10))
    except (KeyError, ValueError, IndexError):
        return None


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 \
        else "unknown"


def summarize_osv(rec: dict) -> dict:
    """Extrae lo que BOSS usa de un registro OSV."""
    sev = ((rec.get("database_specific") or {}).get("severity") or "").lower() or None
    if sev == "moderate":
        sev = "medium"
    vector = score = None
    for s in rec.get("severity") or []:
        if s.get("type") == "CVSS_V3":
            vector, score = s["score"], cvss3_score(s["score"])
            break
        if s.get("type") == "CVSS_V4" and not vector:
            vector = s["score"]
    return {"id": rec.get("id"), "aliases": rec.get("aliases") or [], "summary": rec.get("summary"),
            "severity": sev or severity_from_score(score), "cvss": score, "vector": vector,
            "published": rec.get("published")}


_cache: dict | None = None


def _load_cache() -> dict:
    global _cache
    if _cache is None:
        _cache = json.loads(CACHE_FILE.read_text()) if CACHE_FILE.exists() else {}
    return _cache


def fetch_osv(eco: str, vuln_id: str, timeout: float = 6.0) -> dict | None:
    eco_dir = OSV_ECOSYSTEM.get(eco)
    if not eco_dir:
        return None
    url = f"{OSV_BUCKET}/{urllib.parse.quote(eco_dir)}/{urllib.parse.quote(vuln_id)}.json"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310 (URL fija de OSV)
            return summarize_osv(json.loads(r.read()))
    except Exception as e:  # red caída, 404, etc.: se deja sin enriquecer
        log.info("OSV %s %s: %s", eco, vuln_id, e)
        return None


def lookup(eco: str, ids: list[str], online: bool) -> dict | None:
    cache = _load_cache()
    order = sorted(ids, key=lambda i: (not i.startswith("GHSA-"), not i.startswith(("PYSEC-", "GO-", "RUSTSEC-")), i))
    for i in order:
        if i in cache:
            return cache[i]
    if online:
        for i in order:
            if i.startswith(("GHSA-", "PYSEC-", "GO-", "RUSTSEC-")):
                rec = fetch_osv(eco, i)
                if rec:
                    cache[i] = rec
                    return rec
    return None


def enrich_advisories(db: Session, only_missing: bool = True, limit: int = 400, online: bool | None = None) -> dict:
    """Completa severidad, CVSS, título y alias. Devuelve cuántas se enriquecieron."""
    online = get_settings().enrich_online if online is None else online
    q = select(Advisory).where(Advisory.enriched_from.is_(None))
    if only_missing:
        q = q.where((Advisory.severity == "unknown") | (Advisory.cvss.is_(None)) | (Advisory.cvss_vector.is_(None)))
    done = tried = 0
    for adv in db.scalars(q.limit(limit)):
        eco = db.scalar(select(Component.ecosystem).join(Finding, Finding.component_id == Component.id)
                        .where(Finding.advisory_id == adv.id).limit(1))
        tried += 1
        rec = lookup(eco or "", adv.aliases or [adv.id], online)
        if not rec:
            continue
        # Si el escáner ya traía CVSS, se respeta; de OSV se toma el vector (lo usa la priorización SSVC).
        scanner_scored = adv.cvss is not None and adv.severity != "unknown"
        if rec.get("severity") and rec["severity"] != "unknown" and not scanner_scored:
            adv.severity = rec["severity"]
        if rec.get("cvss") and not scanner_scored:
            adv.cvss = rec["cvss"]
        adv.cvss_vector = adv.cvss_vector or rec.get("vector")
        if rec.get("summary") and (not scanner_scored or not adv.title):
            adv.title = rec["summary"][:1000]
        extra = [a for a in [rec.get("id"), *rec.get("aliases", [])] if a and a not in adv.aliases]
        if extra:
            adv.aliases = adv.aliases + extra
            for a in extra:
                if not db.get(AdvisoryAlias, a):
                    db.add(AdvisoryAlias(alias=a, advisory_id=adv.id))
        adv.enriched_from, adv.enriched_at = "OSV.dev", utcnow()
        done += 1
    db.flush()
    return {"tried": tried, "enriched": done, "online": online}
