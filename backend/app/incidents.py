"""Paso 5: eventos sospechosos de eBPF, incidentes con los plazos de la Ley 21.663 y borrador de alerta temprana.

- Cada secuencia sospechosa del log eBPF se guarda como alerta de runtime y se vincula a los hallazgos que podrían
  explicarla: firmas conocidas (JNDI/LDAP -> log4j-core), archivos que el mismo proceso abrió justo antes, y si no
  hay nada de eso, los hallazgos cargados de mayor prioridad de la app.
- Un incidente se declara desde una o varias alertas. Los plazos corren desde el momento en que la organización
  tomó conocimiento y se calculan siempre en el servidor con su propio reloj.
- Plazos (Ley 21.663, art. 9): alerta temprana 3 horas; segundo reporte 72 horas (24 horas si es un operador de
  importancia vital y afecta un servicio esencial); plan de acción 7 días (solo OIV); informe final 15 días desde la
  alerta temprana. Para bancos, la normativa de la CMF pide además un aviso dentro de 30 minutos.
"""

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import ledger
from app.config import get_settings
from app.decisions import KIND_LABEL, notify
from app.ingest.runtime import RULES, SuspiciousGroup, match_patterns, path_matches
from app.models import (
    CLOSED_STATUSES,
    App,
    DataImport,
    Decision,
    Finding,
    Incident,
    Meta,
    Role,
    RuntimeAlert,
    User,
)
from app.priority import assess, get_policy, sort_key

# Firmas: patrón observado -> componentes que suelen explicarlo.
SIGNATURES = [
    {"when": lambda g: any(s.rule == "ldap_rmi_saliente" for s in g.steps) and _runtime(g) == "java",
     "components": ["log4j-core"],
     "reason": "La JVM abrió LDAP/RMI hacia Internet: patrón de inyección JNDI (Log4Shell)",
     "confidence": "alta"},
    {"when": lambda g: _runtime(g) == "java" and any(s.rule == "shell_desde_app" for s in g.steps),
     "components": ["log4j-core", "commons-text", "spring-beans", "spring-webmvc", "jackson-databind", "xstream",
                    "snakeyaml", "struts2-core"],
     "reason": "La JVM lanzó una shell: ejecución remota de código en una librería Java", "confidence": "media"},
    {"when": lambda g: _runtime(g) == "python" and any(s.rule == "shell_desde_app" for s in g.steps),
     "components": ["pyyaml", "jinja2", "django", "pillow", "pickle"],
     "reason": "Python lanzó una shell: deserialización o plantilla insegura", "confidence": "media"},
    {"when": lambda g: _runtime(g) == "node" and any(s.rule == "shell_desde_app" for s in g.steps),
     "components": ["node-serialize", "ejs", "handlebars", "pug", "vm2", "lodash", "express-fileupload"],
     "reason": "Node lanzó una shell: ejecución remota de código en una librería npm", "confidence": "media"},
]
CONFIDENCE_RANK = {"alta": 3, "media": 2, "baja": 1}
MAX_CANDIDATES = 4

DEFAULT_PROFILE = {"organization": "", "sector": "otro", "oiv": False, "contact_name": "", "contact_email": "",
                   "contact_phone": ""}
SECTORS = {"financiero": "Banca y servicios financieros", "energia": "Energía", "telecom": "Telecomunicaciones",
           "salud": "Salud", "transporte": "Transporte", "gobierno": "Administración del Estado",
           "educacion": "Educación", "otro": "Otro"}


def _runtime(g: SuspiciousGroup) -> str:
    b = g.root_binary.rsplit("/", 1)[-1].lower()
    if b == "java" or "jvm" in g.root_binary:
        return "java"
    if b.startswith(("python", "gunicorn", "uwsgi")):
        return "python"
    if b in ("node", "nodejs", "bun", "deno"):
        return "node"
    return b


# ---------------------------------------------------------------- alertas de runtime (N-27)
def _iocs(g: SuspiciousGroup) -> dict:
    ips, ports, cmds, files = set(), set(), [], set()
    for s in g.steps:
        if s.daddr:
            ips.add(s.daddr)
        if s.dport:
            ports.add(s.dport)
        if s.rule in ("shell_desde_app", "herramienta_red", "descarga_desde_shell"):
            c = f"{s.binary} {s.arguments}".strip()
            if c not in cmds:
                cmds.append(c)
        if s.path:
            files.add(s.path)
    return {"ips": sorted(ips), "ports": sorted(ports), "commands": cmds, "files": sorted(files),
            "event_sha256": [s.event_sha256 for s in g.steps]}


def link_candidates(db: Session, app_id: int, g: SuspiciousGroup) -> list[dict]:
    findings = list(db.scalars(select(Finding).where(Finding.app_id == app_id,
                                                     Finding.status.not_in(CLOSED_STATUSES))))
    policy = get_policy(db)
    picked: dict[int, dict] = {}

    def add(f: Finding, reason: str, confidence: str) -> None:
        cur = picked.get(f.id)
        if cur is None or CONFIDENCE_RANK[confidence] > CONFIDENCE_RANK[cur["confidence"]]:
            picked[f.id] = {"finding_id": f.id, "advisory_id": f.advisory_id, "component": f.component.name,
                            "version": f.component.version, "runtime_status": f.runtime_status, "reason": reason,
                            "confidence": confidence}

    for sig in SIGNATURES:
        if not sig["when"](g):
            continue
        for f in findings:
            name = f.component.name.lower().split(":")[-1]
            if name in sig["components"]:
                conf = sig["confidence"] if f.runtime_status == "cargado" else "media"
                add(f, sig["reason"], conf)
    for path in g.recent_paths:
        for f in findings:
            pats = match_patterns(f.component.ecosystem, f.component.name, f.component.version, f.paths or [])
            if path_matches(path, pats):
                short = path.rsplit("-packages/", 1)[-1].rsplit("/node_modules/", 1)[-1]
                add(f, f"El mismo proceso abrió {short} justo antes del primer evento sospechoso", "alta")
    if not picked:
        loaded = [(f, assess(f, policy)) for f in findings if f.runtime_status == "cargado"]
        loaded.sort(key=lambda p: sort_key(p[1]))
        for f, a in loaded[:3]:
            add(f, f"Sin firma conocida: hallazgo cargado en memoria con prioridad {a.score}", "baja")
    ranked = sorted(picked.values(), key=lambda c: -CONFIDENCE_RANK[c["confidence"]])
    return ranked[:MAX_CANDIDATES]


def _step_json(s) -> dict:
    return {"rule": s.rule, "title": s.title, "severity": s.severity, "detail": s.detail,
            "time": _utc(s.time).isoformat(), "pod": s.pod, "binary": s.binary, "arguments": s.arguments,
            "parent": s.parent, "daddr": s.daddr, "dport": s.dport, "path": s.path, "event_sha256": s.event_sha256,
            "event": s.event}


def save_alerts(db: Session, imp: DataImport, app_id: int, groups: list[SuspiciousGroup]) -> int:
    """Guarda las secuencias nuevas (la huella evita duplicados al reimportar el mismo log)."""
    app = db.get(App, app_id)
    created = 0
    for g in groups:
        fp = g.fingerprint()
        if db.scalar(select(RuntimeAlert.id).where(RuntimeAlert.fingerprint == fp)):
            continue
        rules = list(dict.fromkeys(s.rule for s in g.steps))
        more = len(g.steps) - 1
        first = RULES[rules[0]] + (f" y {more} evento{'s' if more > 1 else ''} más" if more else "")
        alert = RuntimeAlert(import_id=imp.id, app_id=app_id, fingerprint=fp, pod=g.pod, root_binary=g.root_binary,
                             started_at=g.start, ended_at=g.end, severity=g.severity, title=first, rules=rules,
                             steps=[_step_json(s) for s in g.steps], iocs=_iocs(g),
                             candidates=link_candidates(db, app_id, g))
        db.add(alert)
        db.flush()
        created += 1
        who = {u for u in db.scalars(select(User.id).where(User.active.is_(True), User.role.in_(
            [Role.admin.value, Role.analista.value])))} | {app.owner_id}
        sev = {"critica": "crítica", "alta": "alta", "media": "media"}[g.severity]
        notify(db, who, "alerta_runtime", f"Evento sospechoso ({sev}) en {app.name}: {first}",
               f"/incidentes?alerta={alert.id}")
    return created


def dismiss_alert(db: Session, alert: RuntimeAlert, user: User, note: str) -> None:
    alert.status, alert.dismissed_by_name, alert.dismissed_note = "descartada", user.name, note
    ledger.append(db, "alerta_descartada", {"alert_id": alert.id, "app": alert.app.name, "note": note,
                                            "event_sha256": alert.iocs.get("event_sha256", [])}, user=user,
                  subject=alert.app.name)


# ---------------------------------------------------------------- perfil de la organización
def get_profile(db: Session) -> dict:
    m = db.get(Meta, "org_profile")
    prof = {**DEFAULT_PROFILE, **(json.loads(m.value) if m else {})}
    if not prof["organization"]:
        org = db.get(Meta, "organization")
        prof["organization"] = org.value if org else ""
    return prof


def save_profile(db: Session, data: dict) -> dict:
    prof = {**DEFAULT_PROFILE, **{k: v for k, v in data.items() if k in DEFAULT_PROFILE}}
    if prof["sector"] not in SECTORS:
        raise ValueError("Sector no válido")
    db.merge(Meta(key="org_profile", value=json.dumps(prof, ensure_ascii=False)))
    return prof


# ---------------------------------------------------------------- plazos (N-28)
@dataclass
class MilestoneDef:
    key: str
    label: str
    basis: str


MILESTONES = [
    MilestoneDef("cmf", "Aviso a la CMF", "Normativa CMF de incidentes operacionales: aviso dentro de 30 minutos"),
    MilestoneDef("alerta_temprana", "Alerta temprana a ANCI", "Ley 21.663, art. 9 letra a: dentro de 3 horas"),
    MilestoneDef("segundo_reporte", "Segundo reporte", "Ley 21.663, art. 9 letra b: 72 horas, o 24 horas si es un "
                                                       "OIV y afecta un servicio esencial"),
    MilestoneDef("plan_accion", "Plan de acción", "Ley 21.663, art. 9 letra c: solo OIV, dentro de 7 días"),
    MilestoneDef("informe_final", "Informe final", "Ley 21.663, art. 9 letra d: 15 días desde la alerta temprana"),
]
MILESTONE_BY_KEY = {m.key: m for m in MILESTONES}


def _utc(t: datetime) -> datetime:
    """SQLite devuelve fechas sin zona: todas se guardan en UTC."""
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _aware(inc: Incident) -> datetime:
    return _utc(inc.aware_at)


def _parse(ts: str | None) -> datetime | None:
    return datetime.fromisoformat(ts) if ts else None


def clocks(inc: Incident, now: datetime | None = None) -> list[dict]:
    """Cada plazo con su vencimiento, lo que falta en segundos y su estado. Todo con el reloj del servidor."""
    now = now or datetime.now(UTC)
    prof, ms, aware = inc.profile or {}, inc.milestones or {}, _aware(inc)
    oiv, financial = bool(prof.get("oiv")), prof.get("sector") == "financiero"
    early_sent = _parse((ms.get("alerta_temprana") or {}).get("sent_at"))
    windows: dict[str, tuple[timedelta | None, datetime, str | None]] = {
        "cmf": (timedelta(minutes=30), aware, None if financial else "Solo para instituciones fiscalizadas por la CMF"),
        "alerta_temprana": (timedelta(hours=3), aware, None),
        "segundo_reporte": (timedelta(hours=24 if oiv and inc.essential_affected else 72), aware, None),
        "plan_accion": (timedelta(days=7), aware, None if oiv else "Solo para operadores de importancia vital"),
        "informe_final": (timedelta(days=15), early_sent or aware + timedelta(hours=3), None),
    }
    out = []
    for m in MILESTONES:
        window, start, not_applicable = windows[m.key]
        st = ms.get(m.key) or {}
        due = start + window
        sent = _parse(st.get("sent_at"))
        item = {"key": m.key, "label": m.label, "basis": m.basis, "applies": not_applicable is None,
                "not_applicable_reason": not_applicable, "hours": round(window.total_seconds() / 3600, 2),
                "starts_at": start.isoformat(), "due_at": due.isoformat(), "sent_at": st.get("sent_at"),
                "sent_by": st.get("sent_by"), "ref": st.get("ref"), "note": st.get("note")}
        if not_applicable:
            item.update(state="no_aplica", remaining_seconds=None)
        elif sent:
            item.update(state="enviado" if sent <= due else "enviado_tarde", remaining_seconds=None)
        else:
            left = (due - now).total_seconds()
            soon = left <= max(window.total_seconds() * 0.25, 0) or left <= 3600
            item.update(state="vencido" if left < 0 else "por_vencer" if soon else "pendiente",
                        remaining_seconds=int(left))
        out.append(item)
    return out


def next_clock(inc: Incident, now: datetime | None = None) -> dict | None:
    pend = [c for c in clocks(inc, now) if c["state"] in ("pendiente", "por_vencer", "vencido")]
    return min(pend, key=lambda c: c["due_at"]) if pend else None


class IncidentError(ValueError):
    def __init__(self, msg: str, code: int = 422):
        super().__init__(msg)
        self.code = code


def _next_code(db: Session, year: int) -> str:
    n = db.scalar(select(func.count()).select_from(Incident).where(Incident.code.like(f"INC-{year}-%"))) or 0
    return f"INC-{year}-{n + 1:03d}"


def _responders(db: Session, inc: Incident) -> set[int]:
    ids = set(db.scalars(select(User.id).where(User.active.is_(True), User.role.in_(
        [Role.admin.value, Role.analista.value, Role.aprobador.value]))))
    ids |= {a.owner_id for a in db.scalars(select(App).where(App.id.in_(inc.app_ids or [])))}
    return ids


def declare(db: Session, user: User, alert_ids: list[int], title: str, description: str, aware_at: datetime | None,
            finding_ids: list[int] | None, severity: str | None, now: datetime | None = None) -> Incident:
    now = now or datetime.now(UTC)
    alerts = list(db.scalars(select(RuntimeAlert).where(RuntimeAlert.id.in_(alert_ids)))) if alert_ids else []
    if len(alerts) != len(set(alert_ids)):
        raise IncidentError("Alguna alerta no existe", 404)
    if any(a.status == "incidente" for a in alerts):
        raise IncidentError("Una de las alertas ya está en otro incidente", 409)
    if finding_ids is None:
        finding_ids = sorted({c["finding_id"] for a in alerts for c in a.candidates
                              if c["confidence"] in ("alta", "media")})
    findings = list(db.scalars(select(Finding).where(Finding.id.in_(finding_ids)))) if finding_ids else []
    if not alerts and not findings:
        raise IncidentError("Un incidente necesita al menos una alerta de runtime o un hallazgo")
    aware = aware_at or now
    if aware.tzinfo is None:
        aware = aware.replace(tzinfo=UTC)
    if aware > now + timedelta(minutes=1):
        raise IncidentError("El momento de toma de conocimiento no puede estar en el futuro")
    if aware < now - timedelta(days=30):
        raise IncidentError("El momento de toma de conocimiento no puede tener más de 30 días")
    app_ids = sorted({a.app_id for a in alerts} | {f.app_id for f in findings})
    apps = list(db.scalars(select(App).where(App.id.in_(app_ids))))
    iocs = {"ips": set(), "ports": set(), "commands": [], "files": set(), "event_sha256": []}
    for a in alerts:
        for k in ("ips", "ports", "files"):
            iocs[k] |= set(a.iocs.get(k, []))
        iocs["commands"] += [c for c in a.iocs.get("commands", []) if c not in iocs["commands"]]
        iocs["event_sha256"] += a.iocs.get("event_sha256", [])
    iocs = {k: sorted(v) if isinstance(v, set) else v for k, v in iocs.items()}
    sev = severity or (max((a.severity for a in alerts), key=lambda s: {"critica": 3, "alta": 2, "media": 1}[s])
                       if alerts else "alta")
    profile = get_profile(db)
    inc = Incident(code=_next_code(db, aware.year), title=title.strip(), description=description.strip(),
                   severity=sev, status="abierto", aware_at=aware, declared_at=now, declared_by_id=user.id,
                   declared_by_name=user.name, profile=profile,
                   essential_affected=any(a.essential for a in apps), app_ids=app_ids, iocs=iocs, milestones={})
    inc.findings = findings
    db.add(inc)
    db.flush()
    for a in alerts:
        a.status, a.incident_id = "incidente", inc.id
    ledger.append(db, "incidente_declarado", {
        "incident": inc.code, "title": inc.title, "severity": sev, "aware_at": aware.isoformat(),
        "apps": sorted(a.name for a in apps), "essential_affected": inc.essential_affected,
        "oiv": bool(profile.get("oiv")), "alerts": [a.id for a in alerts],
        "event_sha256": iocs["event_sha256"], "findings": [f"{f.app.name}:{f.advisory_id}" for f in findings],
    }, user=user, subject=inc.code)
    first = next_clock(inc, now)
    extra = f" Primer plazo: {first['label']} a las {first['due_at'][11:16]} UTC." if first else ""
    notify(db, _responders(db, inc), "incidente", f"{inc.code} declarado: {inc.title}.{extra}",
           f"/incidentes/{inc.id}", skip=user.id)
    return inc


def mark_milestone(db: Session, user: User, inc: Incident, key: str, ref: str | None, note: str | None,
                   sent_at: datetime | None = None, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    clock = next((c for c in clocks(inc, now) if c["key"] == key), None)
    if clock is None:
        raise IncidentError("Hito desconocido", 404)
    if not clock["applies"]:
        raise IncidentError(f"{clock['label']} no aplica: {clock['not_applicable_reason']}")
    if clock["sent_at"]:
        raise IncidentError(f"{clock['label']} ya se registró como enviado", 409)
    sent = sent_at or now
    if sent.tzinfo is None:
        sent = sent.replace(tzinfo=UTC)
    if sent > now + timedelta(minutes=1) or sent < _aware(inc):
        raise IncidentError("La hora de envío debe estar entre la toma de conocimiento y ahora")
    ms = dict(inc.milestones or {})
    ms[key] = {**ms.get(key, {}), "sent_at": sent.isoformat(), "sent_by": user.name, "ref": ref, "note": note}
    inc.milestones = ms
    late = sent > datetime.fromisoformat(clock["due_at"])
    ledger.append(db, "incidente_hito", {"incident": inc.code, "milestone": key, "label": clock["label"],
                                         "sent_at": sent.isoformat(), "due_at": clock["due_at"], "late": late,
                                         "ref": ref}, user=user, subject=inc.code)
    return next(c for c in clocks(inc, now) if c["key"] == key)


TRANSITIONS = {"abierto": {"contenido", "cerrado"}, "contenido": {"abierto", "cerrado"}, "cerrado": {"abierto"}}


def set_status(db: Session, user: User, inc: Incident, status: str, note: str, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    if status not in TRANSITIONS.get(inc.status, set()):
        raise IncidentError(f"No se puede pasar de {inc.status} a {status}", 409)
    if status == "cerrado":
        missing = [c["label"] for c in clocks(inc, now)
                   if c["applies"] and c["key"] in ("alerta_temprana", "segundo_reporte") and not c["sent_at"]]
        if missing:
            raise IncidentError("Antes de cerrar registra el envío de: " + ", ".join(missing), 409)
    prev, inc.status = inc.status, status
    inc.closed_at, inc.closing_note = (now, note) if status == "cerrado" else (None, inc.closing_note)
    ledger.append(db, "incidente_estado", {"incident": inc.code, "from": prev, "to": status, "note": note},
                  user=user, subject=inc.code)
    notify(db, _responders(db, inc), "incidente", f"{inc.code} pasó a {status}: {note[:200]}",
           f"/incidentes/{inc.id}", skip=user.id)


def check_clocks(db: Session, now: datetime | None = None) -> int:
    """Avisa una vez cuando un plazo está por vencer y otra cuando venció. Lo llama el ciclo de fondo."""
    now = now or datetime.now(UTC)
    sent = 0
    for inc in db.scalars(select(Incident).where(Incident.status != "cerrado")):
        ms, changed = dict(inc.milestones or {}), False
        for c in clocks(inc, now):
            st = dict(ms.get(c["key"]) or {})
            flag = {"por_vencer": "warned", "vencido": "overdue_notified"}.get(c["state"])
            if not flag or st.get(flag):
                continue
            mins = abs(c["remaining_seconds"]) // 60
            left = f"{mins // 60} h {mins % 60} min" if mins >= 60 else f"{mins} min"
            text = (f"{inc.code}: {c['label']} vence en {left}" if c["state"] == "por_vencer"
                    else f"{inc.code}: {c['label']} venció hace {left} y no está registrado como enviado")
            notify(db, _responders(db, inc), "plazo_incidente", text, f"/incidentes/{inc.id}")
            st[flag], ms[c["key"]], changed = now.isoformat(), st, True
            sent += 1
        if changed:
            inc.milestones = ms
    return sent


# ---------------------------------------------------------------- borrador de alerta temprana (N-29)
def _image_seen(inc: Incident, app_id: int) -> str | None:
    for al in inc.alerts:
        if al.app_id == app_id and al.steps:
            proc = (al.steps[0].get("event") or {})
            body = next((v for k, v in proc.items() if k.startswith("process_")), {})
            image = ((((body.get("process") or {}).get("pod") or {}).get("container") or {}).get("image") or {})
            if image.get("name"):
                return image["name"]
    return None


def anci_draft(db: Session, inc: Incident, user: User, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    policy = get_policy(db)
    apps = list(db.scalars(select(App).where(App.id.in_(inc.app_ids or [])).order_by(App.name)))
    advisories = sorted({f.advisory_id for f in inc.findings})
    decisions = list(db.scalars(select(Decision).where(Decision.advisory_id.in_(advisories))
                                .order_by(Decision.created_at))) if advisories else []
    imports = {a.import_id for a in inc.alerts if a.import_id}
    logs = [{"file": i.filename, "sha256": i.sha256, "uploaded_at": _utc(i.created_at).isoformat()}
            for i in db.scalars(select(DataImport).where(DataImport.id.in_(imports)))] if imports else []
    head = ledger.head(db)
    verify = ledger.verify_db(db)
    prof = inc.profile or {}
    return {
        "kind": "borrador_alerta_temprana", "generated_at": now.isoformat(), "generated_by": user.name,
        "notice": "Borrador generado por BOSS. Revísalo y complétalo antes de enviarlo por la plataforma de ANCI.",
        "entity": {"organization": prof.get("organization"), "sector": SECTORS.get(prof.get("sector", "otro")),
                   "oiv": bool(prof.get("oiv")), "contact_name": prof.get("contact_name"),
                   "contact_email": prof.get("contact_email"), "contact_phone": prof.get("contact_phone")},
        "incident": {"code": inc.code, "title": inc.title, "description": inc.description, "severity": inc.severity,
                     "status": inc.status, "aware_at": _aware(inc).isoformat(),
                     "declared_at": _utc(inc.declared_at).isoformat(), "declared_by": inc.declared_by_name,
                     "essential_affected": inc.essential_affected,
                     "first_event_at": min((a.started_at for a in inc.alerts), default=None) and
                     _utc(min(a.started_at for a in inc.alerts)).isoformat()},
        "assets": [{"app": a.name, "service": a.service.name, "essential": a.essential, "environment": a.environment,
                    "internet_facing": a.internet_facing, "namespace": a.k8s_namespace,
                    "image": a.image_repository or _image_seen(inc, a.id),
                    "owner": a.owner.name if a.owner else None,
                    "pods": sorted({al.pod for al in inc.alerts if al.app_id == a.id})} for a in apps],
        "iocs": inc.iocs or {},
        "timeline": [{"time": s["time"], "app": al.app.name, "pod": s["pod"], "title": s["title"],
                      "detail": s["detail"], "event_sha256": s["event_sha256"]}
                     for al in inc.alerts for s in al.steps],
        "vulnerabilities": [{
            "advisory": f.advisory_id, "title": f.advisory.title, "app": f.app.name, "component": f.component.purl,
            "cvss": f.advisory.cvss, "kev": f.advisory.kev, "epss": f.advisory.epss,
            "action": assess(f, policy, now).action, "runtime": f.runtime_status, "status": f.status,
            "fixed_version": f.fixed_version} for f in sorted(inc.findings, key=lambda f: (f.app.name,
                                                                                            f.advisory_id))],
        "prior_decisions": [{"id": d.id, "kind": KIND_LABEL.get(d.kind, d.kind), "advisory": d.advisory_id,
                             "status": d.status, "apps": sorted({f.app.name for f in d.findings}),
                             "proposed_by": d.proposed_by_name, "created_at": _utc(d.created_at).isoformat(),
                             "review_date": d.review_date.isoformat() if d.review_date else None,
                             "reason": d.reason} for d in decisions],
        "clocks": clocks(inc, now),
        "evidence": {"ebpf_logs": logs, "ledger_head_seq": head[0] if head else 0,
                     "ledger_head_hash": head[1] if head else ledger.GENESIS, "ledger_ok": verify.ok,
                     "ledger_broken_seq": verify.broken_seq},
    }


def _fmt(ts: str | None) -> str:
    """Hora local de la organización (los reportes a ANCI usan la hora de Chile), con la diferencia a UTC."""
    if not ts:
        return "-"
    t = datetime.fromisoformat(ts)
    try:
        t = t.astimezone(ZoneInfo(get_settings().timezone))
    except ZoneInfoNotFoundError:
        t = t.astimezone(UTC)
    off = t.utcoffset() or timedelta(0)
    hours = int(off.total_seconds() // 3600)
    return t.strftime("%d-%m-%Y %H:%M:%S") + (f" (UTC{hours:+d})" if hours else " (UTC)")


def anci_markdown(d: dict) -> str:
    e, i, ev = d["entity"], d["incident"], d["evidence"]
    yes = {True: "Sí", False: "No"}
    lines = [f"# Alerta temprana de incidente de ciberseguridad: {i['code']}", "",
             f"> {d['notice']}", f"> Generado {_fmt(d['generated_at'])} por {d['generated_by']}.", "",
             "## 1. Entidad que reporta", "",
             f"- Organización: {e['organization'] or '(completar)'}",
             f"- Sector: {e['sector']}", f"- Operador de importancia vital (OIV): {yes[e['oiv']]}",
             f"- Contacto: {e['contact_name'] or '(completar)'} · {e['contact_email'] or '-'} · "
             f"{e['contact_phone'] or '-'}", "",
             "## 2. Incidente", "",
             f"- Título: {i['title']}", f"- Severidad estimada: {i['severity']}", f"- Estado: {i['status']}",
             f"- Toma de conocimiento: {_fmt(i['aware_at'])}",
             f"- Primer evento observado: {_fmt(i['first_event_at'])}",
             f"- Declarado por: {i['declared_by']} ({_fmt(i['declared_at'])})",
             f"- Afecta un servicio esencial: {yes[i['essential_affected']]}", "",
             i["description"], "", "## 3. Activos afectados", ""]
    for a in d["assets"]:
        lines.append(f"- {a['app']} (servicio {a['service']}{', esencial' if a['essential'] else ''}; "
                     f"{a['environment']}{'; expuesta a Internet' if a['internet_facing'] else ''}; "
                     f"namespace {a['namespace'] or '-'}; imagen {a['image'] or '-'}; responsable {a['owner'] or '-'})"
                     + (f". Pods: {', '.join(a['pods'])}" if a["pods"] else ""))
    io = d["iocs"]
    lines += ["", "## 4. Indicadores de compromiso", "",
              f"- Direcciones IP: {', '.join(io.get('ips', [])) or '-'}",
              f"- Puertos: {', '.join(str(p) for p in io.get('ports', [])) or '-'}",
              f"- Archivos: {', '.join(io.get('files', [])) or '-'}", "- Comandos:"]
    lines += [f"  - `{c}`" for c in io.get("commands", [])] or ["  - -"]
    lines += ["", "## 5. Línea de tiempo (eBPF)", ""]
    lines += [f"- {_fmt(t['time'])} · {t['app']} · {t['pod']}: {t['title']}. {t['detail']} "
              f"(evento sha256 `{t['event_sha256'][:16]}…`)" for t in d["timeline"]] or ["- Sin eventos de runtime."]
    lines += ["", "## 6. Vulnerabilidades vinculadas", ""]
    for v in d["vulnerabilities"]:
        lines.append(f"- {v['advisory']} en {v['app']} ({v['component']}): CVSS {v['cvss'] or '-'}, "
                     f"{'en KEV, ' if v['kev'] else ''}EPSS {v['epss'] if v['epss'] is not None else '-'}, "
                     f"eBPF {v['runtime']}, estado {v['status']}, corrección {v['fixed_version'] or '-'}")
    if not d["vulnerabilities"]:
        lines.append("- Ninguna vinculada todavía.")
    lines += ["", "## 7. Decisiones previas sobre estas vulnerabilidades", ""]
    lines += [f"- #{p['id']} {p['kind']} sobre {p['advisory']} ({', '.join(p['apps'])}): {p['status']}, propuesta "
              f"por {p['proposed_by']} el {p['created_at'][:10]}. Motivo: {p['reason']}"
              for p in d["prior_decisions"]] or ["- No había decisiones registradas."]
    lines += ["", "## 8. Plazos de reporte", ""]
    for c in d["clocks"]:
        if c["state"] == "no_aplica":
            lines.append(f"- {c['label']}: no aplica ({c['not_applicable_reason']})")
        else:
            lines.append(f"- {c['label']}: vence {_fmt(c['due_at'])}; estado {c['state']}"
                         + (f"; enviado {_fmt(c['sent_at'])} por {c['sent_by']}" if c["sent_at"] else ""))
    lines += ["", "## 9. Integridad de la evidencia", ""]
    lines += [f"- Log eBPF {lg['file']}: sha256 `{lg['sha256']}`" for lg in ev["ebpf_logs"]]
    lines += [f"- Bitácora BOSS: cabeza en la entrada {ev['ledger_head_seq']}, hash `{ev['ledger_head_hash']}`",
              "- Verificación de la cadena al generar: "
              + ("correcta" if ev["ledger_ok"] else f"ROTA desde la entrada {ev['ledger_broken_seq']}"), ""]
    return "\n".join(lines)


def anci_pdf(d: dict) -> bytes:
    from app.evidence import _Pdf, _t

    pdf = _Pdf(format="A4")
    pdf.title_text = "BOSS - Borrador de alerta temprana para ANCI"
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(True, 15)
    pdf.add_page()
    w = pdf.epw
    for raw in anci_markdown(d).splitlines():
        line = raw.replace("`", "")
        if line.startswith("# "):
            pdf.set_font("Helvetica", "B", 15)
            pdf.multi_cell(w, 7, _t(line[2:]), new_x="LMARGIN", new_y="NEXT")
        elif line.startswith("## "):
            pdf.ln(2)
            pdf.set_font("Helvetica", "B", 11.5)
            pdf.multi_cell(w, 6, _t(line[3:]), new_x="LMARGIN", new_y="NEXT")
        elif line.startswith("> "):
            pdf.set_font("Helvetica", "I", 8.5)
            pdf.set_text_color(120, 70, 0)
            pdf.multi_cell(w, 4.4, _t(line[2:]), new_x="LMARGIN", new_y="NEXT")
            pdf.set_text_color(21, 32, 43)
        elif not line.strip():
            pdf.ln(1.5)
        else:
            mono = re.search(r"[0-9a-f]{64}", line) is not None
            pdf.set_font("Courier" if mono else "Helvetica", "", 7.5 if mono else 9)
            pdf.multi_cell(w, 4.4, _t(line), new_x="LMARGIN", new_y="NEXT", align="L")
    return bytes(pdf.output())
