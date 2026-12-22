import re
from datetime import date, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models import Environment, Role
from app.security import MIN_PASSWORD_LENGTH

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
APP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,119}$")


def _email(v: str) -> str:
    v = v.strip().lower()
    if not EMAIL_RE.match(v) or len(v) > 254:
        raise ValueError("Correo no válido")
    return v


class Orm(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------- auth ----------
class LoginIn(BaseModel):
    email: str
    password: str = Field(min_length=1, max_length=200)

    _v = field_validator("email")(_email)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(max_length=200)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=200)


# ---------- users ----------
class UserOut(Orm):
    id: int
    email: str
    name: str
    title: str | None
    role: Role
    team: str | None
    active: bool
    created_at: datetime
    last_login_at: datetime | None


class UserCreate(BaseModel):
    email: str
    name: str = Field(min_length=2, max_length=120)
    title: str | None = Field(default=None, max_length=120)
    role: Role
    team: str | None = Field(default=None, max_length=120)
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=200)

    _v = field_validator("email")(_email)


class UserUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    title: str | None = Field(default=None, max_length=120)
    role: Role | None = None
    team: str | None = Field(default=None, max_length=120)
    active: bool | None = None
    password: str | None = Field(default=None, min_length=MIN_PASSWORD_LENGTH, max_length=200)


class UserBrief(Orm):
    id: int
    name: str
    email: str
    team: str | None


# ---------- services ----------
class ServiceIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    essential: bool = False


class ServiceOut(Orm):
    id: int
    name: str
    description: str | None
    essential: bool
    app_count: int = 0


# ---------- apps ----------
class AppIn(BaseModel):
    name: str
    description: str | None = Field(default=None, max_length=2000)
    service_id: int
    owner_id: int | None = None
    team: str | None = Field(default=None, max_length=120)
    environment: Environment = Environment.produccion
    language: str | None = Field(default=None, max_length=40)
    version: str | None = Field(default=None, max_length=60)
    repository: str | None = Field(default=None, max_length=300)
    k8s_namespace: str | None = Field(default=None, max_length=120)
    k8s_workload: str | None = Field(default=None, max_length=120)
    image_repository: str | None = Field(default=None, max_length=300)
    internet_facing: bool = False

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip().lower()
        if not APP_NAME_RE.match(v):
            raise ValueError("Usa minúsculas, números, punto, guion o guion bajo (p. ej. pagos-api)")
        return v


class AppOut(Orm):
    id: int
    name: str
    description: str | None
    service: ServiceOut
    owner: UserBrief | None
    team: str | None
    environment: Environment
    language: str | None
    version: str | None
    repository: str | None
    k8s_namespace: str | None
    k8s_workload: str | None
    image_repository: str | None
    internet_facing: bool
    essential: bool
    updated_at: datetime


class CsvImportResult(BaseModel):
    created: int
    updated: int
    services_created: int
    errors: list[str]


# ---------- demo / misc ----------
class DemoDataset(BaseModel):
    key: str
    name: str
    description: str


class DemoLoadIn(BaseModel):
    dataset: str


class AuditOut(Orm):
    id: int
    ts: datetime
    actor: str
    action: str
    detail: dict
    ip: str | None


class Summary(BaseModel):
    apps: int
    services: int
    essential_services: int
    apps_in_essential: int
    apps_without_owner: int
    users: int
    dataset: str | None


# ---------- paso 2: importaciones y hallazgos ----------
class ImportOut(BaseModel):
    id: int
    kind: str
    source: str
    source_label: str
    filename: str
    sha256: str
    size_bytes: int
    app: str | None
    uploaded_by: str
    created_at: datetime
    stats: dict


class AppRef(Orm):
    id: int
    name: str
    essential: bool
    service_name: str
    owner_name: str | None


class ComponentOut(Orm):
    id: int
    ecosystem: str
    name: str
    version: str
    purl: str


class AdvisoryOut(Orm):
    id: str
    aliases: list[str]
    title: str | None
    severity: str
    cvss: float | None
    cvss_vector: str | None
    url: str | None
    enriched_from: str | None
    kev: bool = False
    kev_added: str | None = None
    kev_due: str | None = None
    kev_ransomware: bool = False
    kev_name: str | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None


class AssessmentOut(BaseModel):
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
    sla_state: str
    remaining_hours: float | None
    factors: dict
    reasons: list[str]


class FindingOut(BaseModel):
    id: int
    app: AppRef
    component: ComponentOut
    advisory: AdvisoryOut
    sources: list[str]
    alert_count: int
    fixed_version: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    runtime_status: str
    runtime_note: str | None
    runtime_first_seen: datetime | None
    runtime_count: int
    status: str
    status_changed_at: datetime
    resolved_at: datetime | None
    active_sources: list[str]
    assessment: AssessmentOut


class FindingEventOut(Orm):
    id: int
    ts: datetime
    kind: str
    from_status: str | None
    to_status: str | None
    actor: str
    import_id: int | None
    note: str | None


class StatusChangeIn(BaseModel):
    status: str = Field(pattern="^(nuevo|investigando|mitigado|riesgo_aceptado|parchado|cerrado|reabierto)$")
    note: str | None = Field(default=None, max_length=2000)


class AlertOut(Orm):
    id: int
    import_id: int
    source: str
    source_id: str | None
    reported_ids: list[str]
    severity: str
    cvss: float | None
    fixed_version: str | None
    path: str | None
    created_at: datetime


class FindingDetail(FindingOut):
    paths: list[str]
    runtime_path: str | None
    runtime_event: dict | None
    alerts: list[AlertOut]
    events: list[FindingEventOut]
    allowed_status: list[str]


class FindingPage(BaseModel):
    total: int
    items: list[FindingOut]


class FindingStats(BaseModel):
    alerts: int
    findings: int
    advisories: int
    by_severity: dict[str, int]
    by_runtime: dict[str, int]
    loaded_in_essential: int
    by_source: dict[str, int]
    by_status: dict[str, int]
    by_action: dict[str, int]
    by_sla: dict[str, int]
    kev_open: int


class RuntimeAppOut(BaseModel):
    app: AppRef
    start_at: datetime | None
    end_at: datetime | None
    events: int
    pods: list[str]
    import_id: int | None
    cargado: int
    no_cargado: int
    sin_dato: int


# ---------- paso 4: decisiones, bitácora, exposición y avisos ----------
class DecisionIn(BaseModel):
    kind: str = Field(pattern="^(investigar|parchar|mitigar|aceptar_riesgo)$")
    finding_ids: list[int] = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=4000)
    responsible_id: int | None = None
    approver_id: int | None = None
    review_date: date | None = None


class DecisionResolveIn(BaseModel):
    note: str | None = Field(default=None, max_length=2000)


class PersonOut(Orm):
    id: int
    name: str
    role: str
    title: str | None
    team: str | None


class DecisionOut(BaseModel):
    id: int
    kind: str
    advisory_id: str
    advisory_title: str | None
    reason: str
    review_date: date | None
    status: str
    proposed_by_id: int | None
    proposed_by_name: str
    responsible: PersonOut | None
    approver: PersonOut | None
    created_at: datetime
    decided_at: datetime | None
    decided_by_name: str | None
    decision_note: str | None
    apps: list[str]
    finding_ids: list[int]
    evidence: dict
    can_resolve: bool


class LedgerOut(Orm):
    seq: int
    ts: str
    kind: str
    actor: str
    decision_id: int | None
    subject: str | None
    payload: dict
    prev_hash: str
    hash: str


class LedgerPage(BaseModel):
    total: int
    items: list[LedgerOut]
    head: str | None


class NotificationOut(Orm):
    id: int
    ts: datetime
    kind: str
    text: str
    link: str | None
    read_at: datetime | None
