"""Motor de priorización de BOSS.

Combina métodos conocidos en capas, cada uno para lo que es bueno:

1. **SSVC de CISA** (árbol de decisión, CERT/CC + CISA) decide la *acción*: Track, Track*, Attend o Act.
   Sus cuatro entradas se obtienen así:
   - Explotación: `active` si la CVE está en **CISA KEV**; `public poc` si **EPSS** supera el umbral de la
     política; si no, `none`.
   - Automatizable: `yes` si el vector **CVSS** es AV:N/AC:L/PR:N/UI:N (se ataca por red, sin credenciales ni
     ayuda de un usuario).
   - Impacto técnico: `total` si el vector CVSS tiene C:H e I:H (control o divulgación total).
   - Misión y bienestar: según el contexto del activo en el inventario (servicio esencial de la Ley 21.663,
     ambiente y exposición a internet).
2. **Ajuste por alcanzabilidad eBPF** (aporte de BOSS): si el log de ejecución muestra que el componente
   nunca se cargó, la acción baja un nivel. Una vulnerabilidad en KEV nunca baja de `kev_min_action`.
3. **Puntaje de riesgo 0–100** (Riesgo = Probabilidad × Impacto, como OWASP Risk Rating y NIST SP 800-30)
   ordena los hallazgos dentro de cada acción: Severidad CVSS × Amenaza (KEV/EPSS) × Alcanzabilidad × Activo.
4. **Plazo (SLA)** por acción, editable por la administración, contado desde la detección real.

La tabla SSVC es la oficial de CISA (`ssvc_cisa_2_0_3.csv`, repositorio CERTCC/SSVC).
"""

import copy
import csv
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy.orm import Session

from app.models import ADDRESSED_STATUSES, CLOSED_STATUSES, Finding, Meta

SSVC_FILE = Path(__file__).parent / "ingest" / "ssvc_cisa_2_0_3.csv"
ACTIONS = ["track", "track_star", "attend", "act"]  # de menor a mayor urgencia
ACTION_LABEL = {"act": "Act", "attend": "Attend", "track_star": "Track*", "track": "Track"}
MISSION_LABEL = {"high": "alto", "medium": "medio", "low": "bajo"}
SEVERITY_DEFAULT = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0}

DEFAULT_POLICY: dict = {
    # Días de plazo según la acción final.
    "sla_days": {"act": 1, "attend": 7, "track_star": 30, "track": 60},
    # Track y nunca cargado en memoria según eBPF.
    "track_not_loaded_days": 90,
    # "Por vencer" cuando queda menos de esta fracción del plazo (y siempre en las últimas 24 h).
    "due_soon_fraction": 0.25,
    # EPSS desde el cual se considera que hay exploit público (entrada "public poc" de SSVC).
    "epss_poc_threshold": 0.10,
    # Bajar un nivel la acción si eBPF muestra que el componente no se cargó.
    "reachability_adjust": True,
    # Piso para vulnerabilidades en CISA KEV, aunque no estén cargadas.
    "kev_min_action": "attend",
    # Pesos del puntaje 0–100.
    "weights": {
        "runtime": {"cargado": 1.0, "sin_dato": 0.8, "no_cargado": 0.4},
        "essential": {"si": 1.0, "no": 0.6},
        "internet": {"si": 1.0, "no": 0.8},
        "environment": {"produccion": 1.0, "staging": 0.6, "desarrollo": 0.4},
        "threat": {"kev": 1.0, "epss_base": 0.3, "sin_epss": 0.5},
    },
}


def _load_ssvc() -> dict[tuple[str, str, str, str], str]:
    table = {}
    with SSVC_FILE.open(newline="") as fh:
        for row in csv.DictReader(fh):
            vals = [v for k, v in row.items() if k != "row"]
            table[tuple(vals[:4])] = vals[4].replace("*", "_star")
    return table


SSVC_TABLE = _load_ssvc()


# ---------------------------------------------------------------- política
def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if k in out and isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = _merge(out[k], v)
        elif k in out:
            out[k] = v
    return out


def get_policy(db: Session) -> dict:
    m = db.get(Meta, "priority_policy")
    return _merge(DEFAULT_POLICY, json.loads(m.value) if m else {})


def validate_policy(p: dict) -> dict:
    """Valida y normaliza una política recibida desde la API. Lanza ValueError con un mensaje legible."""
    p = _merge(DEFAULT_POLICY, p)
    for a in ACTIONS:
        d = p["sla_days"][a]
        if not isinstance(d, (int, float)) or not 0 < d <= 365:
            raise ValueError(f"El plazo de {ACTION_LABEL[a]} debe estar entre 1 y 365 días")
    if not 0 < p["track_not_loaded_days"] <= 365:
        raise ValueError("El plazo para Track no cargado debe estar entre 1 y 365 días")
    days = [p["sla_days"][a] for a in reversed(ACTIONS)]
    if days != sorted(days):
        raise ValueError("Una acción más urgente no puede tener más plazo que una menos urgente")
    if not 0 <= p["due_soon_fraction"] < 1:
        raise ValueError("La fracción de 'por vencer' debe estar entre 0 y 1")
    if not 0 < p["epss_poc_threshold"] <= 1:
        raise ValueError("El umbral EPSS debe estar entre 0 y 1")
    if p["kev_min_action"] not in ACTIONS:
        raise ValueError("Acción mínima para KEV no válida")
    p["reachability_adjust"] = bool(p["reachability_adjust"])
    for group in p["weights"].values():
        for k, v in group.items():
            if not isinstance(v, (int, float)) or not 0 <= v <= 1:
                raise ValueError(f"El peso '{k}' debe estar entre 0 y 1")
    return p


def save_policy(db: Session, p: dict) -> dict:
    p = validate_policy(p)
    db.merge(Meta(key="priority_policy", value=json.dumps(p)))
    db.flush()
    return p


# ---------------------------------------------------------------- evaluación
@dataclass
class Assessment:
    score: int
    action: str
    action_label: str
    ssvc_action: str
    exploitation: str
    automatable: str
    technical_impact: str
    mission: str
    vector_estimated: bool
    adjusted: str | None
    sla_days: int
    due_at: datetime
    sla_state: str  # a_tiempo | por_vencer | vencido | atendido | cumplido | fuera_de_plazo
    remaining_hours: float | None
    factors: dict = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


def _vector_parts(vector: str | None) -> dict[str, str] | None:
    if not vector or not vector.startswith("CVSS:3"):
        return None
    try:
        return dict(p.split(":", 1) for p in vector.split("/")[1:])
    except ValueError:
        return None


def _mission(f: Finding) -> tuple[str, str]:
    app = f.app
    prod = app.environment == "produccion"
    if app.essential and prod:
        return "high", "servicio esencial en producción"
    if app.essential or (prod and app.internet_facing):
        return "medium", "servicio esencial fuera de producción" if app.essential else \
            "expuesta a internet en producción"
    return "low", "sin servicio esencial ni exposición a internet en producción"


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def assess(f: Finding, policy: dict, now: datetime | None = None) -> Assessment:
    now = now or datetime.now(UTC)
    adv, app, w = f.advisory, f.app, policy["weights"]
    reasons: list[str] = []

    # --- Entradas SSVC
    if adv.kev:
        exploitation = "active"
        reasons.append(f"En CISA KEV desde {adv.kev_added}: explotación confirmada"
                       + (" (usada en ransomware)" if adv.kev_ransomware else ""))
    elif adv.epss is not None and adv.epss >= policy["epss_poc_threshold"]:
        exploitation = "public poc"
        reasons.append(f"EPSS {adv.epss:.1%} ≥ umbral {policy['epss_poc_threshold']:.0%}: exploit probable")
    else:
        exploitation = "none"
        reasons.append("Sin explotación conocida" + (f" (EPSS {adv.epss:.2%})" if adv.epss is not None else
                                                     " (sin dato EPSS)"))
    parts = _vector_parts(adv.cvss_vector)
    cvss = adv.cvss if adv.cvss is not None else SEVERITY_DEFAULT.get(adv.severity)
    if parts:
        automatable = "yes" if (parts.get("AV"), parts.get("AC"), parts.get("PR"), parts.get("UI")) == (
            "N", "L", "N", "N") else "no"
        technical = "total" if parts.get("C") == "H" and parts.get("I") == "H" else "partial"
    else:
        automatable = "no"
        technical = "total" if (cvss or 0) >= 9 else "partial"
    mission, mission_why = _mission(f)
    reasons.append(f"Impacto en la misión {MISSION_LABEL[mission]}: {mission_why}")
    ssvc = SSVC_TABLE[(exploitation, automatable, technical, mission)]

    # --- Ajuste por eBPF
    action, adjusted = ssvc, None
    if policy["reachability_adjust"] and f.runtime_status == "no_cargado" and action != "track":
        action = ACTIONS[ACTIONS.index(action) - 1]
        adjusted = "eBPF: el componente no se cargó en memoria, baja un nivel"
    if adv.kev and ACTIONS.index(action) < ACTIONS.index(policy["kev_min_action"]):
        action = policy["kev_min_action"]
        adjusted = f"En KEV: no baja de {ACTION_LABEL[action]}"
    if f.runtime_status == "cargado":
        reasons.append("eBPF: el componente se cargó en memoria")
    elif f.runtime_status == "no_cargado":
        reasons.append("eBPF: el componente nunca se cargó durante la ventana del log")

    # --- Puntaje 0–100
    sev_f = (cvss or 5.0) / 10
    if adv.kev:
        thr_f = w["threat"]["kev"]
    elif adv.epss_percentile is not None:
        base = w["threat"]["epss_base"]
        thr_f = base + (1 - base) * adv.epss_percentile
    else:
        thr_f = w["threat"]["sin_epss"]
    rt_f = w["runtime"].get(f.runtime_status, 0.8)
    asset_f = (w["essential"]["si" if app.essential else "no"] * w["internet"]["si" if app.internet_facing else "no"]
               * w["environment"].get(app.environment, 1.0))
    score = round(100 * sev_f * thr_f * rt_f * asset_f)

    # --- Plazo
    days = policy["sla_days"][action]
    if action == "track" and f.runtime_status == "no_cargado":
        days = policy["track_not_loaded_days"]
    start = _aware(f.sla_start_at or f.first_seen_at)
    due = start + timedelta(days=days)
    remaining = (due - now).total_seconds() / 3600
    if f.status in CLOSED_STATUSES:
        done = _aware(f.resolved_at) if f.resolved_at else now
        state, remaining = ("cumplido" if done <= due else "fuera_de_plazo"), None
    elif f.status in ADDRESSED_STATUSES:
        state, remaining = "atendido", None
    elif remaining < 0:
        state = "vencido"
    elif remaining <= max(24, days * 24 * policy["due_soon_fraction"]):
        state = "por_vencer"
    else:
        state = "a_tiempo"

    return Assessment(
        score=score, action=action, action_label=ACTION_LABEL[action], ssvc_action=ssvc, exploitation=exploitation,
        automatable=automatable, technical_impact=technical, mission=mission, vector_estimated=parts is None,
        adjusted=adjusted, sla_days=days, due_at=due, sla_state=state, remaining_hours=remaining,
        factors={"severidad": round(sev_f, 3), "amenaza": round(thr_f, 3), "alcanzabilidad": round(rt_f, 3),
                 "activo": round(asset_f, 3), "cvss": cvss, "epss": adv.epss, "epss_percentil": adv.epss_percentile,
                 "kev": adv.kev},
        reasons=reasons,
    )


def sort_key(a: Assessment) -> tuple:
    """Prioridad: primero la acción SSVC, luego el puntaje, luego lo que vence antes."""
    return (-ACTIONS.index(a.action), -a.score, a.due_at)
