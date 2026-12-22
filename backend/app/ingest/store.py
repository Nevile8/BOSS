"""Guarda importaciones en la base: normaliza, agrupa alertas en hallazgos y cruza con eBPF."""

import gzip
import hashlib
from collections import defaultdict
from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.ingest.parsers import SOURCES, RawAlert, canonical_id, make_purl, parse_scan
from app.ingest.runtime import AppResolver, match_patterns, parse_tetragon, path_matches
from app.models import (
    CLOSED_STATUSES,
    SEVERITY_ORDER,
    Advisory,
    AdvisoryAlias,
    Alert,
    App,
    Component,
    DataImport,
    Finding,
    FindingEvent,
    FindingStatus,
    RuntimeFileOpen,
    RuntimeStatus,
    RuntimeWindow,
    User,
    utcnow,
)

MAX_ERRORS_LISTED = 30


def _new_import(db: Session, kind: str, source: str, filename: str, raw: bytes, user: User | None,
                app: App | None, at: datetime | None = None) -> DataImport:
    imp = DataImport(kind=kind, source=source, filename=filename[:255], sha256=hashlib.sha256(raw).hexdigest(),
                     size_bytes=len(raw), app_id=app.id if app else None, uploaded_by_id=user.id if user else None,
                     uploaded_by_name=user.name if user else "Sistema", raw_gz=gzip.compress(raw, 6),
                     created_at=at or utcnow())
    db.add(imp)
    db.flush()
    return imp


class _Resolver:
    """Cachés por importación para no consultar la base por cada fila."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.apps = list(db.scalars(select(App)))
        self.apps_by_key: dict[str, App] = {}
        for a in self.apps:
            for k in (a.name, a.k8s_workload, (a.repository or "").rstrip("/").rsplit("/", 1)[-1],
                      (a.image_repository or "").rstrip("/").rsplit("/", 1)[-1]):
                if k:
                    self.apps_by_key.setdefault(k.lower().removesuffix(".git"), a)
        self.aliases: dict[str, str] = {}
        self.components: dict[str, Component] = {}
        self.findings: dict[tuple, Finding] = {}

    def app_for(self, hint: str | None, fallback: App | None) -> App | None:
        if hint and hint.lower() in self.apps_by_key:
            return self.apps_by_key[hint.lower()]
        return fallback

    def advisory(self, r: RawAlert) -> Advisory:
        found_id = None
        for i in r.ids:
            found_id = self.aliases.get(i) or self.db.scalar(select(AdvisoryAlias.advisory_id).where(
                AdvisoryAlias.alias == i))
            if found_id:
                break
        if found_id:
            adv = self.db.get(Advisory, found_id)
        else:
            adv = Advisory(id=canonical_id(r.ids), aliases=[], severity="unknown")
            self.db.add(adv)
        # Completa alias, título y severidad con lo que traiga esta alerta.
        new_aliases = [i for i in r.ids if i not in adv.aliases]
        if new_aliases:
            adv.aliases = adv.aliases + new_aliases
        for i in r.ids:
            if i not in self.aliases:
                self.aliases[i] = adv.id
                if not self.db.get(AdvisoryAlias, i):
                    self.db.add(AdvisoryAlias(alias=i, advisory_id=adv.id))
        if r.title and not adv.title:
            adv.title = r.title[:1000]
        if SEVERITY_ORDER.get(r.severity, 0) > SEVERITY_ORDER.get(adv.severity, 0) and adv.enriched_from is None:
            adv.severity = r.severity
        if r.cvss and (adv.cvss is None or (adv.enriched_from is None and r.cvss > adv.cvss)):
            adv.cvss = r.cvss
        if not adv.url:
            ghsa = next((i for i in adv.aliases if i.startswith("GHSA-")), None)
            cve = next((i for i in adv.aliases if i.startswith("CVE-")), None)
            adv.url = (f"https://github.com/advisories/{ghsa}" if ghsa else
                       f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else None)
        return adv

    def component(self, eco: str, name: str, version: str, purl: str | None) -> Component:
        purl = (purl or make_purl(eco, name, version))[:500]
        comp = self.components.get(purl) or self.db.scalar(select(Component).where(Component.purl == purl))
        if comp is None:
            comp = Component(ecosystem=eco, name=name[:255], version=version[:120], purl=purl)
            self.db.add(comp)
            self.db.flush()
        self.components[purl] = comp
        return comp

    def known_version(self, app: App, eco: str, name: str) -> str | None:
        """Versión que otro escáner ya informó para el mismo paquete en la app (Dependabot no la trae)."""
        for (app_id, _, _), f in self.findings.items():
            if app_id == app.id and f.component.ecosystem == eco and f.component.name == name and f.component.version:
                return f.component.version
        row = self.db.execute(
            select(Component.version).join(Finding, Finding.component_id == Component.id).where(
                Finding.app_id == app.id, Component.ecosystem == eco, Component.name == name,
                Component.version != "").limit(1)).first()
        return row[0] if row else None


def import_scan(db: Session, source: str, filename: str, raw: bytes, text: str, user: User | None,
                app: App | None = None, lockfile_text: str | None = None, at: datetime | None = None) -> DataImport:
    """Importa un export de escáner. `at` permite fechar la importación (solo la usa la demo)."""
    alerts = parse_scan(source, text, lockfile_text)
    imp = _new_import(db, "scan", source, filename, raw, user, app, at)
    res = _Resolver(db)
    now = imp.created_at
    unmatched: dict[str, int] = defaultdict(int)
    new_findings = seen_findings = skipped = reopened = 0
    actor = user.name if user else "Sistema"
    touched_apps: set[int] = set()
    touched_findings: set[int] = set()
    errors: list[str] = []
    for r in alerts:
        target = res.app_for(r.app_hint, app)
        if target is None:
            unmatched[r.app_hint or "(sin nombre)"] += 1
            skipped += 1
            continue
        if not r.name:
            skipped += 1
            errors.append(f"Alerta {r.source_id or r.ids[0]} sin nombre de paquete")
            continue
        version = r.version
        if not version and source == "dependabot":
            version = res.known_version(target, r.ecosystem, r.name) or r.extra.get("version_guess") or ""
        adv = res.advisory(r)
        comp = res.component(r.ecosystem, r.name, version, r.purl if version == r.version else None)
        key = (target.id, comp.id, adv.id)
        f = res.findings.get(key) or db.scalar(select(Finding).where(
            Finding.app_id == target.id, Finding.component_id == comp.id, Finding.advisory_id == adv.id))
        label = SOURCES[source]
        if f is None:
            f = Finding(app_id=target.id, component_id=comp.id, advisory_id=adv.id, sources=[], alert_count=0,
                        paths=[], first_seen_at=now, last_seen_at=now, status=FindingStatus.nuevo.value,
                        status_changed_at=now, sla_start_at=now, active_sources=[])
            f.component = comp
            db.add(f)
            db.flush()
            db.add(FindingEvent(finding_id=f.id, ts=now, kind="detectado", to_status=f.status, actor=actor,
                                user_id=user.id if user else None, import_id=imp.id,
                                note=f"Detectado por {label} en {filename[:120]}"))
            new_findings += 1
        elif f.id not in touched_findings:
            seen_findings += 1
            if f.status in CLOSED_STATUSES:
                _reopen(db, f, now, actor, user, imp, f"Volvió a aparecer en {label} ({filename[:120]})")
                reopened += 1
        res.findings[key] = f
        touched_findings.add(f.id)
        if label not in f.sources:
            f.sources = f.sources + [label]
        if label not in (f.active_sources or []):
            f.active_sources = (f.active_sources or []) + [label]
        if r.path and r.path not in f.paths and len(f.paths) < 20:
            f.paths = f.paths + [r.path[:500]]
        f.alert_count += 1
        f.fixed_version = f.fixed_version or (r.fixed[:200] if r.fixed else None)
        f.last_seen_at, f.last_import_id = now, imp.id
        db.add(Alert(import_id=imp.id, finding_id=f.id, source=source, source_id=(r.source_id or "")[:120] or None,
                     reported_ids=r.ids, severity=r.severity, cvss=r.cvss, fixed_version=(r.fixed or "")[:200] or None,
                     path=(r.path or "")[:500] or None))
        touched_apps.add(target.id)
    db.flush()
    scope = touched_apps | ({app.id} if app else set())
    closed = _reconcile(db, SOURCES[source], scope, touched_findings, now, actor, user, imp)
    for app_id in touched_apps:
        refresh_runtime(db, app_id)
    imp.stats = {
        "alerts": len(alerts), "imported": len(alerts) - skipped, "skipped": skipped,
        "findings_new": new_findings, "findings_seen": seen_findings, "findings_total": len(touched_findings),
        "findings_closed": closed, "findings_reopened": reopened,
        "apps": sorted(a.name for a in res.apps if a.id in touched_apps),
        "unmatched": dict(sorted(unmatched.items())), "errors": errors[:MAX_ERRORS_LISTED],
    }
    return imp


def _reopen(db: Session, f: Finding, now: datetime, actor: str, user: User | None, imp: DataImport | None,
            note: str) -> None:
    db.add(FindingEvent(finding_id=f.id, ts=now, kind="reescaneo", from_status=f.status,
                        to_status=FindingStatus.reabierto.value, actor=actor, user_id=user.id if user else None,
                        import_id=imp.id if imp else None, note=note))
    # El plazo vuelve a correr desde la reapertura.
    f.status, f.status_changed_at, f.resolved_at, f.sla_start_at = FindingStatus.reabierto.value, now, None, now


def _reconcile(db: Session, label: str, app_ids: set[int], touched: set[int], now: datetime, actor: str,
               user: User | None, imp: DataImport) -> int:
    """Re-escaneo: lo que este escáner reportaba antes en estas apps y ya no aparece deja de estar activo.

    Si ningún escáner lo sigue reportando, el hallazgo se cierra y queda registrado por qué.
    """
    if not app_ids:
        return 0
    closed = 0
    for f in db.scalars(select(Finding).where(Finding.app_id.in_(app_ids))):
        if f.id in touched or label not in (f.active_sources or []):
            continue
        f.active_sources = [s for s in f.active_sources if s != label]
        if f.active_sources or f.status in CLOSED_STATUSES:
            continue
        db.add(FindingEvent(finding_id=f.id, ts=now, kind="reescaneo", from_status=f.status,
                            to_status=FindingStatus.cerrado.value, actor=actor, user_id=user.id if user else None,
                            import_id=imp.id, note=f"Cerrado por re-escaneo: {label} ya no lo reporta"))
        f.status, f.status_changed_at, f.resolved_at = FindingStatus.cerrado.value, now, now
        closed += 1
    return closed


def import_runtime(db: Session, filename: str, raw: bytes, text: str, user: User | None) -> DataImport:
    from app.incidents import save_alerts  # evita un import circular (incidents -> decisions -> priority)

    apps = list(db.scalars(select(App)))
    parsed = parse_tetragon(text, AppResolver(apps))
    imp = _new_import(db, "runtime", "tetragon", filename, raw, user, None)
    names = {a.id: a.name for a in apps}
    per_app = {}
    for app_id, ar in parsed.by_app.items():
        # La ventana nueva reemplaza a la anterior de la misma app.
        db.execute(delete(RuntimeWindow).where(RuntimeWindow.app_id == app_id))
        w = RuntimeWindow(import_id=imp.id, app_id=app_id, start_at=ar.start, end_at=ar.end, events=ar.events,
                          pods=sorted(ar.pods))
        db.add(w)
        db.flush()
        for agg in ar.opens.values():
            db.add(RuntimeFileOpen(window_id=w.id, path=agg.path[:500], first_seen=agg.first_seen, count=agg.count,
                                   pods=sorted(agg.pods), sample_event=agg.sample_event))
        db.flush()
        counts = refresh_runtime(db, app_id)
        suspicious = save_alerts(db, imp, app_id, parsed.suspicious.get(app_id, []))
        per_app[names[app_id]] = {"events": ar.events, "pods": len(ar.pods), "files": len(ar.opens),
                                  "suspicious": suspicious, **counts}
    imp.stats = {
        "events": parsed.events, "bad_lines": parsed.bad_lines,
        "start": parsed.start.isoformat() if parsed.start else None,
        "end": parsed.end.isoformat() if parsed.end else None,
        "apps": dict(sorted(per_app.items())),
        "suspicious": sum(v["suspicious"] for v in per_app.values()),
        "unmatched_pods": dict(sorted(parsed.unmatched_pods.items(), key=lambda kv: -kv[1])[:MAX_ERRORS_LISTED]),
    }
    return imp


def refresh_runtime(db: Session, app_id: int) -> dict:
    """Recalcula cargado / no cargado / sin dato para los hallazgos de una app."""
    app = db.get(App, app_id)
    window = db.scalar(select(RuntimeWindow).where(RuntimeWindow.app_id == app_id).order_by(RuntimeWindow.id.desc()))
    opens = list(db.scalars(select(RuntimeFileOpen).where(RuntimeFileOpen.window_id == window.id))) if window else []
    counts = {"cargado": 0, "no_cargado": 0, "sin_dato": 0}
    findings = list(db.scalars(select(Finding).where(Finding.app_id == app_id)))
    for f in findings:
        comp = f.component
        f.runtime_first_seen, f.runtime_count, f.runtime_path, f.runtime_event = None, 0, None, None
        f.runtime_import_id = window.import_id if window else None
        static_go = comp.ecosystem == "golang" or (app.language or "").lower() == "go" and comp.ecosystem not in (
            "deb", "apk", "rpm")
        if window is None:
            f.runtime_status, f.runtime_note = RuntimeStatus.sin_dato.value, "No hay log eBPF de esta app"
        elif static_go:
            f.runtime_status = RuntimeStatus.sin_dato.value
            f.runtime_note = "Binario Go estático: la librería va dentro del ejecutable y eBPF no ve su carga"
        else:
            pats = match_patterns(comp.ecosystem, comp.name, comp.version, f.paths or [])
            hits = [o for o in opens if path_matches(o.path, pats)]
            if hits:
                first = min(hits, key=lambda o: o.first_seen)
                total = sum(o.count for o in hits)
                pods = {p for o in hits for p in o.pods}
                f.runtime_status = RuntimeStatus.cargado.value
                f.runtime_first_seen, f.runtime_count, f.runtime_path = first.first_seen, total, first.path
                f.runtime_event = first.sample_event
                f.runtime_note = f"Abierto {total} {'vez' if total == 1 else 'veces'} en {len(pods)} pod(s)"
            else:
                f.runtime_status = RuntimeStatus.no_cargado.value
                f.runtime_note = "Presente, pero ningún proceso lo abrió durante la ventana del log"
        counts[f.runtime_status] += 1
    return counts


def latest_window_end(db: Session) -> datetime | None:
    return db.scalar(select(RuntimeWindow.end_at).order_by(RuntimeWindow.end_at.desc()).limit(1))
