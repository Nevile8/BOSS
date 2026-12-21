"""Señales de amenaza para priorizar: CISA KEV (explotación confirmada) y FIRST EPSS (probabilidad de explotación).

- KEV: catálogo de vulnerabilidades explotadas activamente que publica CISA. Se incluye una copia en el
  repositorio y se puede actualizar desde el espejo oficial de CISA en GitHub.
- EPSS: probabilidad (0 a 1) de que una CVE sea explotada en los próximos 30 días, y su percentil frente a
  todas las CVE. Se consulta en la API pública de FIRST, con una caché incluida para usar la demo sin internet.
"""

import gzip
import json
import logging
import urllib.request
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Advisory, Finding, Meta, utcnow

log = logging.getLogger("boss.threat")
HERE = Path(__file__).parent
KEV_FILE = HERE / "kev_catalog.json.gz"
EPSS_FILE = HERE / "epss_cache.json"
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH = 50

_kev: dict | None = None
_epss: dict | None = None


def _compact_kev(raw: dict) -> dict:
    return {
        "catalogVersion": raw.get("catalogVersion"), "dateReleased": raw.get("dateReleased"),
        "count": raw.get("count"), "source": KEV_URL,
        "vulnerabilities": {
            v["cveID"]: {"added": v.get("dateAdded"), "due": v.get("dueDate"),
                         "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                         "name": v.get("vulnerabilityName")}
            for v in raw.get("vulnerabilities", []) if v.get("cveID")
        },
    }


def kev_catalog() -> dict:
    global _kev
    if _kev is None:
        _kev = json.loads(gzip.decompress(KEV_FILE.read_bytes())) if KEV_FILE.exists() else {"vulnerabilities": {}}
    return _kev


def refresh_kev_online(timeout: float = 20.0) -> bool:
    """Descarga el catálogo KEV vigente. Si falla, se mantiene la copia incluida."""
    global _kev
    try:
        with urllib.request.urlopen(KEV_URL, timeout=timeout) as r:  # noqa: S310 (URL fija de CISA)
            _kev = _compact_kev(json.loads(r.read()))
        return True
    except Exception as e:
        log.info("KEV: no se pudo actualizar: %s", e)
        return False


def epss_cache() -> dict:
    global _epss
    if _epss is None:
        _epss = json.loads(EPSS_FILE.read_text()) if EPSS_FILE.exists() else {"scores": {}}
    return _epss


def fetch_epss(cves: list[str], timeout: float = 15.0) -> dict[str, tuple[float, float, str]]:
    """Consulta la API de FIRST en lotes. Devuelve {cve: (epss, percentil, fecha)}."""
    out: dict[str, tuple[float, float, str]] = {}
    for i in range(0, len(cves), EPSS_BATCH):
        chunk = cves[i:i + EPSS_BATCH]
        try:
            with urllib.request.urlopen(f"{EPSS_URL}?cve={','.join(chunk)}", timeout=timeout) as r:  # noqa: S310
                data = json.loads(r.read())
        except Exception as e:
            log.info("EPSS: no se pudo consultar: %s", e)
            break
        for row in data.get("data", []):
            out[row["cve"]] = (float(row["epss"]), float(row["percentile"]), row.get("date", ""))
    return out


def cves_of(adv: Advisory) -> list[str]:
    ids = [adv.id, *(adv.aliases or [])]
    return sorted({i for i in ids if i.startswith("CVE-")})


def enrich_threat(db: Session, online: bool | None = None) -> dict:
    """Marca KEV y completa EPSS para las vulnerabilidades que tienen hallazgos."""
    online = get_settings().enrich_online if online is None else online
    kev_updated = refresh_kev_online() if online else False
    kev = kev_catalog()["vulnerabilities"]
    cache = epss_cache()["scores"]
    advs = list(db.scalars(select(Advisory).where(Advisory.id.in_(select(Finding.advisory_id)))))
    all_cves = sorted({c for a in advs for c in cves_of(a)})
    live = fetch_epss(all_cves) if online and all_cves else {}
    in_kev = with_epss = 0
    for a in advs:
        cves = cves_of(a)
        hit = next((kev[c] for c in cves if c in kev), None)
        a.kev = hit is not None
        a.kev_added, a.kev_due = (hit["added"], hit["due"]) if hit else (None, None)
        a.kev_ransomware = bool(hit and hit.get("ransomware"))
        a.kev_name = (hit.get("name") or "")[:300] if hit else None
        cache_date = epss_cache().get("date") or ""
        scores = [live.get(c) or ((cache[c][0], cache[c][1], cache_date) if c in cache else None) for c in cves]
        scores = [s for s in scores if s]
        if scores:
            best = max(scores, key=lambda s: s[0])
            a.epss, a.epss_percentile, a.epss_date = best[0], best[1], (best[2] or "")[:10] or None
        a.threat_checked_at = utcnow()
        in_kev += a.kev
        with_epss += a.epss is not None
    meta = {"kev_version": kev_catalog().get("catalogVersion"), "kev_updated_online": kev_updated,
            "epss_online": bool(live), "epss_date": max((v[2] for v in live.values()), default=None)
            or epss_cache().get("date"), "checked_at": utcnow().isoformat()}
    db.merge(Meta(key="threat_feeds", value=json.dumps(meta)))
    db.flush()
    return {"advisories": len(advs), "kev": in_kev, "epss": with_epss, "online": online, **meta}


def feeds_status(db: Session) -> dict:
    m = db.get(Meta, "threat_feeds")
    base = {"kev_version": kev_catalog().get("catalogVersion"), "kev_count": len(kev_catalog()["vulnerabilities"]),
            "epss_cache_date": epss_cache().get("date")}
    return {**base, **(json.loads(m.value) if m else {})}
