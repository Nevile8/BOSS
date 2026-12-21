"""Lectores de exports de escáneres. Cada uno devuelve alertas normalizadas (`RawAlert`).

Formatos soportados:
- Trivy JSON (`trivy image -f json`, SchemaVersion 2)
- Snyk JSON (`snyk test --json`, uno o varios proyectos)
- Dependabot (API REST de GitHub: lista de alertas del repositorio u organización)
- npm audit JSON v2 (`npm audit --json`), con el package-lock.json opcional para conocer versiones
- pip-audit JSON (`pip-audit -f json`)
"""

import json
import re
from dataclasses import dataclass, field
from urllib.parse import quote

SOURCES = {
    "trivy": "Trivy",
    "snyk": "Snyk",
    "dependabot": "Dependabot",
    "npm-audit": "npm audit",
    "pip-audit": "pip-audit",
    "tetragon": "Log eBPF (Tetragon)",
}
# Formatos que no dicen a qué app pertenecen: hay que elegirla al subir.
NEEDS_APP = {"npm-audit", "pip-audit"}


class ParseError(ValueError):
    pass


@dataclass
class RawAlert:
    source: str
    ecosystem: str
    name: str
    version: str
    ids: list[str]
    app_hint: str | None = None
    title: str | None = None
    severity: str = "unknown"
    cvss: float | None = None
    fixed: str | None = None
    path: str | None = None
    source_id: str | None = None
    purl: str | None = None
    extra: dict = field(default_factory=dict)


# ---------------------------------------------------------------- normalización común
_ECO = {
    # Trivy
    "jar": "maven", "pom": "maven", "gradle": "maven", "sbt": "maven", "maven": "maven", "java": "maven",
    "node-pkg": "npm", "npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm", "javascript": "npm", "js": "npm",
    "python-pkg": "pypi", "pip": "pypi", "pipenv": "pypi", "poetry": "pypi", "uv": "pypi", "pypi": "pypi",
    "python": "pypi",
    "gobinary": "golang", "gomod": "golang", "go": "golang", "golang": "golang", "gomodules": "golang",
    "debian": "deb", "ubuntu": "deb", "deb": "deb",
    "alpine": "apk", "wolfi": "apk", "apk": "apk",
    "redhat": "rpm", "centos": "rpm", "rocky": "rpm", "alma": "rpm", "amazon": "rpm", "rpm": "rpm", "suse": "rpm",
    "gemspec": "gem", "bundler": "gem", "rubygems": "gem", "gem": "gem", "ruby": "gem",
    "cargo": "cargo", "rustbinary": "cargo", "rust": "cargo", "crates.io": "cargo",
    "nuget": "nuget", "dotnet-core": "nuget", "dotnet": "nuget",
    "composer": "composer", "packagist": "composer", "php": "composer",
}
_SNYK_PREFIX = {"JS": "npm", "NPM": "npm", "PYTHON": "pypi", "PIP": "pypi", "JAVA": "maven", "MAVEN": "maven",
                "GOLANG": "golang", "GO": "golang", "DEBIAN": "deb", "UBUNTU": "deb", "ALPINE": "apk", "RHEL": "rpm",
                "RUBY": "gem", "RUST": "cargo", "DOTNET": "nuget", "PHP": "composer"}
_SEV = {"critical": "critical", "high": "high", "important": "high", "medium": "medium", "moderate": "medium",
        "low": "low", "negligible": "low", "info": "low", "unknown": "unknown", "": "unknown"}

def ecosystem(value: str | None) -> str:
    v = (value or "").strip().lower()
    return _ECO.get(v, v or "desconocido")


def severity(value: str | None) -> str:
    return _SEV.get((value or "").strip().lower(), "unknown")


def clean_ids(*groups) -> list[str]:
    """Une identificadores, los pasa a mayúsculas (salvo el cuerpo de GHSA) y elimina duplicados."""
    out: list[str] = []
    for g in groups:
        for i in [g] if isinstance(g, str) else (g or []):
            if not i or not isinstance(i, str):
                continue
            i = i.strip()
            i = ("GHSA" + i[4:].lower()) if i.upper().startswith("GHSA-") else i.upper()
            if i not in out:
                out.append(i)
    return out


def canonical_id(ids: list[str]) -> str:
    for prefix in ("CVE-", "GHSA-"):
        for i in ids:
            if i.startswith(prefix):
                return i
    return ids[0]


def make_purl(eco: str, name: str, version: str) -> str:
    """PURL (https://github.com/package-url/purl-spec) a partir de ecosistema, nombre y versión."""
    ns = ""
    n = name
    if eco == "maven" and ":" in name:
        ns, n = name.split(":", 1)
    elif eco == "npm" and name.startswith("@") and "/" in name:
        ns, n = name.split("/", 1)
        ns = quote(ns, safe="")
    elif eco == "pypi":
        n = re.sub(r"[-_.]+", "-", name).lower()
    elif eco == "deb":
        ns = "debian"
    elif eco == "apk":
        ns = "alpine"
    elif eco == "golang" and "/" in name:
        ns, n = name.rsplit("/", 1)
    ptype = {"cargo": "cargo", "gem": "gem", "nuget": "nuget", "composer": "composer"}.get(eco, eco)
    path = f"{ns}/{n}" if ns else n
    return f"pkg:{ptype}/{path}" + (f"@{quote(version, safe='+~.-_')}" if version else "")


def _float(v) -> float | None:
    try:
        f = float(v)
        return f if 0 < f <= 10 else None
    except (TypeError, ValueError):
        return None


def _last_segment(name: str | None) -> str | None:
    """'registry/org/pagos-api:3.4.1' -> 'pagos-api'; 'org/app:package.json' -> 'app'."""
    if not name:
        return None
    base = name.split("@sha256")[0]
    base = base.rsplit("/", 1)[-1]
    return base.split(":", 1)[0].strip().lower() or None


# ---------------------------------------------------------------- detección
def load_json(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ParseError(f"El archivo no es JSON válido (línea {e.lineno}): {e.msg}") from None


def detect(text: str) -> str:
    """Adivina el formato a partir del contenido."""
    head = text.lstrip()[:4000]
    first_line = head.split("\n", 1)[0]
    if first_line.startswith("{") and any(k in first_line for k in ('"process_exec"', '"process_kprobe"',
                                                                      '"process_exit"')):
        return "tetragon"
    data = load_json(text)
    if isinstance(data, dict):
        if "SchemaVersion" in data and "Results" in data:
            return "trivy"
        if "auditReportVersion" in data or ("vulnerabilities" in data and "metadata" in data
                                            and isinstance(data.get("vulnerabilities"), dict)):
            return "npm-audit"
        if isinstance(data.get("dependencies"), list) and any("vulns" in d for d in data["dependencies"][:50]):
            return "pip-audit"
        if "lockfileVersion" in data:
            raise ParseError("Es un package-lock.json: súbelo junto al export de npm audit, en el campo «lockfile».")
        if "vulnerabilities" in data and ("projectName" in data or "packageManager" in data):
            return "snyk"
    if isinstance(data, list) and data:
        first = data[0]
        if isinstance(first, dict) and "security_advisory" in first:
            return "dependabot"
        if isinstance(first, dict) and "vulnerabilities" in first and (
                "projectName" in first or "packageManager" in first):
            return "snyk"
        if isinstance(first, dict) and "vulns" in first and "name" in first:
            return "pip-audit"
    raise ParseError("No se reconoce el formato. Soportados: Trivy, Snyk, Dependabot, npm audit, pip-audit y logs "
                     "eBPF de Tetragon (JSONL).")


# ---------------------------------------------------------------- lectores
def parse_trivy(data: dict) -> list[RawAlert]:
    out = []
    artifact = data.get("ArtifactName")
    for res in data.get("Results") or []:
        eco = ecosystem(res.get("Type"))
        # La imagen escaneada identifica la app: ArtifactName (Trivy real) o Target (por resultado).
        hint = _last_segment(artifact) or _last_segment(res.get("Target"))
        for v in res.get("Vulnerabilities") or []:
            ids = clean_ids(v.get("VulnerabilityID"), v.get("VendorIDs"))
            if not ids:
                continue
            cvss = None
            for src in (v.get("CVSS") or {}).values():
                cvss = max(filter(None, [cvss, _float(src.get("V3Score")), _float(src.get("V40Score"))]), default=None)
            purl = (v.get("PkgIdentifier") or {}).get("PURL")
            out.append(RawAlert(
                source="trivy", ecosystem=eco, name=v.get("PkgName", ""), version=v.get("InstalledVersion") or "",
                ids=ids, app_hint=hint, title=v.get("Title"), severity=severity(v.get("Severity")), cvss=cvss,
                fixed=v.get("FixedVersion") or None, path=v.get("PkgPath") or None, purl=purl,
                source_id=v.get("VulnerabilityID"),
            ))
    return out


def parse_snyk(data) -> list[RawAlert]:
    projects = data if isinstance(data, list) else [data]
    out = []
    for p in projects:
        hint = _last_segment(p.get("projectName") or p.get("displayTargetFile"))
        pm = p.get("packageManager")
        seen = set()
        for v in p.get("vulnerabilities") or []:
            sid = v.get("id", "")
            m = re.match(r"SNYK-([A-Z]+)-", sid)
            eco = _SNYK_PREFIX.get(m.group(1)) if m else None
            eco = eco or ecosystem(pm)
            name = v.get("packageName") or v.get("moduleName") or ""
            ver = v.get("version") or ""
            ident = v.get("identifiers") or {}
            # El id de Snyk es propio del proveedor: solo identifica la vulnerabilidad si no hay CVE ni GHSA.
            ids = clean_ids(ident.get("CVE"), ident.get("GHSA")) or clean_ids(sid)
            # Snyk repite la misma vulnerabilidad por cada ruta de dependencia: se cuenta una vez.
            key = (name, ver, sid)
            if key in seen:
                continue
            seen.add(key)
            fixed = v.get("fixedIn") or []
            out.append(RawAlert(
                source="snyk", ecosystem=eco, name=name, version=ver, ids=ids, app_hint=hint, title=v.get("title"),
                severity=severity(v.get("severity")), cvss=_float(v.get("cvssScore")),
                fixed=", ".join(fixed) if isinstance(fixed, list) else (fixed or None),
                path=" > ".join(v["from"]) if isinstance(v.get("from"), list) else None, source_id=sid,
            ))
    return out


_RANGE_EQ = re.compile(r"^\s*(?:<=|=|==)\s*([\w.+~-]+)\s*$")


def parse_dependabot(data: list) -> list[RawAlert]:
    out = []
    for a in data:
        if a.get("state", "open") != "open":
            continue
        dep = a.get("dependency") or {}
        pkg = dep.get("package") or (a.get("security_vulnerability") or {}).get("package") or {}
        adv = a.get("security_advisory") or {}
        vul = a.get("security_vulnerability") or {}
        repo = (a.get("repository") or {}).get("full_name")
        ids = clean_ids(adv.get("cve_id"), adv.get("ghsa_id"), [i.get("value") for i in adv.get("identifiers") or []])
        if not ids:
            continue
        # Dependabot no informa la versión instalada; si el rango es "<= x" o "= x" se usa x como aproximación.
        rng = vul.get("vulnerable_version_range") or ""
        m = _RANGE_EQ.match(rng)
        cvss = _float((adv.get("cvss") or {}).get("score"))
        for sev in (adv.get("cvss_severities") or {}).values():
            cvss = cvss or _float((sev or {}).get("score"))
        out.append(RawAlert(
            source="dependabot", ecosystem=ecosystem(pkg.get("ecosystem")), name=pkg.get("name", ""),
            version="", ids=ids, app_hint=_last_segment(repo), title=adv.get("summary"),
            severity=severity(adv.get("severity") or vul.get("severity")), cvss=cvss,
            fixed=((vul.get("first_patched_version") or {}) or {}).get("identifier"),
            path=dep.get("manifest_path"), source_id=str(a.get("number", "")) or None,
            extra={"version_guess": m.group(1) if m else None, "range": rng},
        ))
    return out


def parse_npm_audit(data: dict, lockfile: dict | None = None) -> list[RawAlert]:
    if data.get("auditReportVersion", 2) != 2:
        raise ParseError("Solo se soporta npm audit con auditReportVersion 2 (npm 7 o superior).")
    packages = (lockfile or {}).get("packages") or {}
    out = []
    for name, v in (data.get("vulnerabilities") or {}).items():
        fix = v.get("fixAvailable")
        fixed = fix.get("version") if isinstance(fix, dict) and fix.get("name") == name else None
        for a in v.get("via") or []:
            if not isinstance(a, dict):
                continue  # vulnerable solo por depender de otro paquete vulnerable
            url = a.get("url") or ""
            ghsa = url.rsplit("/", 1)[-1] if "GHSA-" in url else None
            ids = clean_ids(ghsa, str(a.get("source")) if not ghsa else None)
            for node in v.get("nodes") or [f"node_modules/{name}"]:
                ver = (packages.get(node) or {}).get("version", "")
                out.append(RawAlert(
                    source="npm-audit", ecosystem="npm", name=name, version=ver, ids=ids, title=a.get("title"),
                    severity=severity(a.get("severity")), cvss=_float((a.get("cvss") or {}).get("score")),
                    fixed=fixed, path=node, source_id=ghsa or str(a.get("source")),
                    extra={"dev": bool((packages.get(node) or {}).get("dev"))},
                ))
    return out


def parse_pip_audit(data) -> list[RawAlert]:
    deps = data.get("dependencies") if isinstance(data, dict) else data
    out = []
    for d in deps or []:
        seen = set()
        for v in d.get("vulns") or []:
            ids = clean_ids(v.get("id"), v.get("aliases"))
            if not ids or v.get("id") in seen:
                continue
            seen.add(v.get("id"))
            desc = (v.get("description") or "").strip().split("\n", 1)[0]
            out.append(RawAlert(
                source="pip-audit", ecosystem="pypi", name=d.get("name", ""), version=d.get("version") or "",
                ids=ids, title=desc[:300] or None, fixed=", ".join(v.get("fix_versions") or []) or None,
                source_id=v.get("id"),
            ))
    return out


def parse_scan(source: str, text: str, lockfile_text: str | None = None) -> list[RawAlert]:
    data = load_json(text)
    if source == "trivy":
        return parse_trivy(data)
    if source == "snyk":
        return parse_snyk(data)
    if source == "dependabot":
        if not isinstance(data, list):
            raise ParseError("Se esperaba la lista de alertas de la API de Dependabot")
        return parse_dependabot(data)
    if source == "npm-audit":
        return parse_npm_audit(data, load_json(lockfile_text) if lockfile_text else None)
    if source == "pip-audit":
        return parse_pip_audit(data)
    raise ParseError(f"Formato de escáner desconocido: {source}")
