import enum
from datetime import UTC, date, datetime

from sqlalchemy import (
    DDL,
    JSON,
    Boolean,
    Column,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Table,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class Role(enum.StrEnum):
    """Roles de BOSS. El valor se guarda tal cual en la base."""

    admin = "admin"
    analista = "analista"
    dueno_app = "dueno_app"
    aprobador = "aprobador"
    auditor = "auditor"


ROLE_LABELS = {
    Role.admin: "Administración",
    Role.analista: "Analista de seguridad",
    Role.dueno_app: "Dueño de aplicación",
    Role.aprobador: "Aprobador (delegado de ciberseguridad o CISO)",
    Role.auditor: "Auditor (solo lectura)",
}


class Environment(enum.StrEnum):
    produccion = "produccion"
    staging = "staging"
    desarrollo = "desarrollo"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    title: Mapped[str | None] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(20), default=Role.analista.value)
    team: Mapped[str | None] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    apps: Mapped[list["App"]] = relationship(back_populates="owner")


class Service(Base):
    """Servicio de negocio (p. ej. Pagos). `essential` marca un servicio esencial según la Ley 21.663."""

    __tablename__ = "services"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    description: Mapped[str | None] = mapped_column(Text)
    essential: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    apps: Mapped[list["App"]] = relationship(back_populates="service")


class App(Base):
    """Aplicación del inventario. Es la unidad a la que llegan hallazgos y eventos eBPF."""

    __tablename__ = "apps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id", ondelete="RESTRICT"))
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    team: Mapped[str | None] = mapped_column(String(120))
    environment: Mapped[str] = mapped_column(String(20), default=Environment.produccion.value)
    language: Mapped[str | None] = mapped_column(String(40))
    version: Mapped[str | None] = mapped_column(String(60))
    repository: Mapped[str | None] = mapped_column(String(300))
    # Namespace de Kubernetes donde corre; sirve para cruzar eventos eBPF (paso 2).
    k8s_namespace: Mapped[str | None] = mapped_column(String(120))
    # Cómo se reconoce la app en los eventos eBPF y en los escáneres (paso 2).
    k8s_workload: Mapped[str | None] = mapped_column(String(120))
    image_repository: Mapped[str | None] = mapped_column(String(300))
    internet_facing: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    service: Mapped[Service] = relationship(back_populates="apps")
    owner: Mapped[User | None] = relationship(back_populates="apps")

    @property
    def essential(self) -> bool:
        return bool(self.service and self.service.essential)


class AuditEvent(Base):
    """Registro de acciones de usuarios (login, importaciones, cambios de configuración)."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    actor: Mapped[str] = mapped_column(String(254))
    action: Mapped[str] = mapped_column(String(60), index=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    ip: Mapped[str | None] = mapped_column(String(64))


class Meta(Base):
    """Pares clave/valor de la instalación (p. ej. qué conjunto de datos demo está cargado)."""

    __tablename__ = "meta"

    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


# ---------------------------------------------------------------- paso 2: datos de escáneres y eBPF
class Severity(enum.StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    unknown = "unknown"


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


class RuntimeStatus(enum.StrEnum):
    cargado = "cargado"
    no_cargado = "no_cargado"
    sin_dato = "sin_dato"


class DataImport(Base):
    """Un archivo subido: export de escáner o log eBPF. Se guarda el original comprimido como evidencia."""

    __tablename__ = "data_imports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(10))  # scan | runtime
    source: Mapped[str] = mapped_column(String(20), index=True)  # trivy, snyk, dependabot, npm-audit, pip-audit…
    filename: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    app_id: Mapped[int | None] = mapped_column(ForeignKey("apps.id", ondelete="SET NULL"))
    uploaded_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    uploaded_by_name: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    stats: Mapped[dict] = mapped_column(JSON, default=dict)
    raw_gz: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)

    app: Mapped["App | None"] = relationship()


class Advisory(Base):
    """Vulnerabilidad publicada. `id` es el identificador canónico: CVE si existe, si no GHSA u otro."""

    __tablename__ = "advisories"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    aliases: Mapped[list] = mapped_column(JSON, default=list)
    title: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(10), default=Severity.unknown.value)
    cvss: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None] = mapped_column(String(200))
    url: Mapped[str | None] = mapped_column(String(300))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    enriched_from: Mapped[str | None] = mapped_column(String(40))
    enriched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Paso 3: señales de amenaza. KEV = catálogo CISA de vulnerabilidades explotadas; EPSS = probabilidad FIRST.
    kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    kev_added: Mapped[str | None] = mapped_column(String(10))
    kev_due: Mapped[str | None] = mapped_column(String(10))
    kev_ransomware: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_name: Mapped[str | None] = mapped_column(String(300))
    epss: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    epss_date: Mapped[str | None] = mapped_column(String(10))
    threat_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AdvisoryAlias(Base):
    __tablename__ = "advisory_aliases"

    alias: Mapped[str] = mapped_column(String(80), primary_key=True)
    advisory_id: Mapped[str] = mapped_column(ForeignKey("advisories.id", ondelete="CASCADE"), index=True)


class Component(Base):
    __tablename__ = "components"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ecosystem: Mapped[str] = mapped_column(String(20))
    name: Mapped[str] = mapped_column(String(255))
    version: Mapped[str] = mapped_column(String(120), default="")
    purl: Mapped[str] = mapped_column(String(500), unique=True, index=True)


class FindingStatus(enum.StrEnum):
    nuevo = "nuevo"
    investigando = "investigando"
    mitigado = "mitigado"
    riesgo_aceptado = "riesgo_aceptado"
    parchado = "parchado"
    cerrado = "cerrado"
    reabierto = "reabierto"


OPEN_STATUSES = {"nuevo", "investigando", "reabierto"}
ADDRESSED_STATUSES = {"mitigado", "riesgo_aceptado"}
CLOSED_STATUSES = {"parchado", "cerrado"}


class Finding(Base):
    """Hallazgo único: una vulnerabilidad en un componente de una app, sin importar cuántos escáneres la reporten."""

    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("app_id", "component_id", "advisory_id", name="uq_finding"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    component_id: Mapped[int] = mapped_column(ForeignKey("components.id", ondelete="RESTRICT"))
    advisory_id: Mapped[str] = mapped_column(ForeignKey("advisories.id", ondelete="RESTRICT"), index=True)
    sources: Mapped[list] = mapped_column(JSON, default=list)
    alert_count: Mapped[int] = mapped_column(Integer, default=0)
    fixed_version: Mapped[str | None] = mapped_column(String(200))
    paths: Mapped[list] = mapped_column(JSON, default=list)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_import_id: Mapped[int | None] = mapped_column(ForeignKey("data_imports.id", ondelete="SET NULL"))
    # Evidencia de ejecución (eBPF), recalculada en cada importación.
    runtime_status: Mapped[str] = mapped_column(String(12), default=RuntimeStatus.sin_dato.value, index=True)
    runtime_note: Mapped[str | None] = mapped_column(String(300))
    runtime_first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    runtime_count: Mapped[int] = mapped_column(Integer, default=0)
    runtime_path: Mapped[str | None] = mapped_column(String(500))
    runtime_event: Mapped[dict | None] = mapped_column(JSON)
    runtime_import_id: Mapped[int | None] = mapped_column(ForeignKey("data_imports.id", ondelete="SET NULL"))
    # Paso 3: ciclo de vida. `active_sources` son los escáneres que lo reportaron en su último export.
    status: Mapped[str] = mapped_column(String(20), default=FindingStatus.nuevo.value, index=True)
    status_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sla_start_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    active_sources: Mapped[list] = mapped_column(JSON, default=list)

    app: Mapped["App"] = relationship()
    component: Mapped[Component] = relationship()
    advisory: Mapped[Advisory] = relationship()


class FindingEvent(Base):
    """Historia de un hallazgo: detección, cambios de estado, cierres y reaperturas por re-escaneo."""

    __tablename__ = "finding_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    kind: Mapped[str] = mapped_column(String(20))  # detectado | estado | reescaneo
    from_status: Mapped[str | None] = mapped_column(String(20))
    to_status: Mapped[str | None] = mapped_column(String(20))
    actor: Mapped[str] = mapped_column(String(120))
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    import_id: Mapped[int | None] = mapped_column(ForeignKey("data_imports.id", ondelete="SET NULL"))
    note: Mapped[str | None] = mapped_column(Text)


class Alert(Base):
    """Alerta cruda de un escáner, ya normalizada. Varias alertas forman un hallazgo."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("data_imports.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(20))
    source_id: Mapped[str | None] = mapped_column(String(120))
    reported_ids: Mapped[list] = mapped_column(JSON, default=list)
    severity: Mapped[str] = mapped_column(String(10), default=Severity.unknown.value)
    cvss: Mapped[float | None] = mapped_column(Float)
    fixed_version: Mapped[str | None] = mapped_column(String(200))
    path: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RuntimeWindow(Base):
    """Qué cubrió un log eBPF para una app: desde cuándo hasta cuándo y cuántos eventos."""

    __tablename__ = "runtime_windows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("data_imports.id", ondelete="CASCADE"), index=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    start_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    events: Mapped[int] = mapped_column(Integer)
    pods: Mapped[list] = mapped_column(JSON, default=list)


class RuntimeFileOpen(Base):
    """Archivo abierto (o ejecutado) por los procesos de una app durante una ventana de eBPF."""

    __tablename__ = "runtime_file_opens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    window_id: Mapped[int] = mapped_column(ForeignKey("runtime_windows.id", ondelete="CASCADE"), index=True)
    path: Mapped[str] = mapped_column(String(500))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    count: Mapped[int] = mapped_column(Integer)
    pods: Mapped[list] = mapped_column(JSON, default=list)
    sample_event: Mapped[dict] = mapped_column(JSON)


# ---------------------------------------------------------------- paso 4: decisiones, bitácora y avisos
class DecisionKind(enum.StrEnum):
    investigar = "investigar"
    parchar = "parchar"
    mitigar = "mitigar"
    aceptar_riesgo = "aceptar_riesgo"


# Decisiones que dejan la vulnerabilidad presente: necesitan aprobación y vencen en la fecha de revisión.
NEEDS_APPROVAL = {DecisionKind.mitigar.value, DecisionKind.aceptar_riesgo.value}
DECISION_STATUS_FOR = {"investigar": "investigando", "parchar": "parchado", "mitigar": "mitigado",
                       "aceptar_riesgo": "riesgo_aceptado"}


class DecisionStatus(enum.StrEnum):
    pendiente = "pendiente"
    aprobada = "aprobada"
    rechazada = "rechazada"
    aplicada = "aplicada"  # no necesitaba aprobación
    vencida = "vencida"


decision_findings = Table(
    "decision_findings",
    Base.metadata,
    Column("decision_id", ForeignKey("decisions.id", ondelete="CASCADE"), primary_key=True),
    Column("finding_id", ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True),
)


class Decision(Base):
    """Decisión sobre una vulnerabilidad en una o varias apps. Su historia inmutable vive en la bitácora."""

    __tablename__ = "decisions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(20))
    advisory_id: Mapped[str] = mapped_column(ForeignKey("advisories.id", ondelete="CASCADE"), index=True)
    reason: Mapped[str] = mapped_column(Text)
    review_date: Mapped[date | None] = mapped_column(Date)
    status: Mapped[str] = mapped_column(String(12), index=True)
    proposed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    proposed_by_name: Mapped[str] = mapped_column(String(120))
    responsible_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    approver_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by_name: Mapped[str | None] = mapped_column(String(120))
    decision_note: Mapped[str | None] = mapped_column(Text)
    # Copia de la evidencia (eBPF, prioridad, escáneres) al momento de proponer.
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)

    findings: Mapped[list["Finding"]] = relationship(secondary=decision_findings)
    responsible: Mapped["User | None"] = relationship(foreign_keys=[responsible_id])
    approver: Mapped["User | None"] = relationship(foreign_keys=[approver_id])
    advisory: Mapped[Advisory] = relationship()


class LedgerEntry(Base):
    """Bitácora de solo agregar: cada entrada guarda el hash de la anterior (cadena SHA-256).

    La base rechaza UPDATE y DELETE sobre esta tabla (trigger), y el hash se calcula en el servidor.
    """

    __tablename__ = "ledger_entries"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    ts: Mapped[str] = mapped_column(String(32))  # ISO 8601 UTC, tal cual entra al hash
    kind: Mapped[str] = mapped_column(String(40), index=True)
    actor: Mapped[str] = mapped_column(String(120))
    actor_id: Mapped[int | None] = mapped_column(Integer)
    decision_id: Mapped[int | None] = mapped_column(Integer, index=True)
    subject: Mapped[str | None] = mapped_column(String(120), index=True)
    payload: Mapped[dict] = mapped_column(JSON)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    kind: Mapped[str] = mapped_column(String(30))
    text: Mapped[str] = mapped_column(String(500))
    link: Mapped[str | None] = mapped_column(String(200))
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))



# ---------------------------------------------------------------- paso 5: eventos sospechosos e incidentes
class RuntimeAlert(Base):
    """Secuencia sospechosa vista en el log eBPF de una app, con los hallazgos que podrían explicarla (N-27)."""

    __tablename__ = "runtime_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    import_id: Mapped[int | None] = mapped_column(ForeignKey("data_imports.id", ondelete="SET NULL"), index=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    pod: Mapped[str] = mapped_column(String(200))
    root_binary: Mapped[str] = mapped_column(String(300))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    ended_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    severity: Mapped[str] = mapped_column(String(10))  # critica | alta | media
    title: Mapped[str] = mapped_column(String(300))
    rules: Mapped[list] = mapped_column(JSON, default=list)
    steps: Mapped[list] = mapped_column(JSON, default=list)
    iocs: Mapped[dict] = mapped_column(JSON, default=dict)
    candidates: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(12), default="nueva", index=True)  # nueva | incidente | descartada
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), index=True)
    dismissed_by_name: Mapped[str | None] = mapped_column(String(120))
    dismissed_note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    app: Mapped[App] = relationship()


incident_findings = Table(
    "incident_findings",
    Base.metadata,
    Column("incident_id", ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("finding_id", ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True),
)


class Incident(Base):
    """Incidente de ciberseguridad con los plazos de reporte de la Ley 21.663 calculados en el servidor (N-28)."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(20), unique=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(12), default="abierto", index=True)  # abierto | contenido | cerrado
    # Momento en que la organización tomó conocimiento: desde aquí corren los plazos.
    aware_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    declared_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    declared_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    declared_by_name: Mapped[str] = mapped_column(String(120))
    # Copia del perfil de la organización al declarar (OIV, sector) y si afecta un servicio esencial.
    profile: Mapped[dict] = mapped_column(JSON, default=dict)
    essential_affected: Mapped[bool] = mapped_column(Boolean, default=False)
    app_ids: Mapped[list] = mapped_column(JSON, default=list)
    iocs: Mapped[dict] = mapped_column(JSON, default=dict)
    # hito -> {sent_at, sent_by, ref, note, warned, overdue_notified}
    milestones: Mapped[dict] = mapped_column(JSON, default=dict)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closing_note: Mapped[str | None] = mapped_column(Text)

    findings: Mapped[list["Finding"]] = relationship(secondary=incident_findings)
    alerts: Mapped[list[RuntimeAlert]] = relationship(foreign_keys=[RuntimeAlert.incident_id],
                                                      order_by=RuntimeAlert.started_at)

# La bitácora no admite cambios ni borrados, ni siquiera desde SQL directo.
_LEDGER_GUARD_PG = DDL("""
CREATE OR REPLACE FUNCTION boss_ledger_inmutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'La bitácora es de solo agregar: no se permite %% en ledger_entries', TG_OP;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER ledger_no_update BEFORE UPDATE OR DELETE ON ledger_entries
  FOR EACH ROW EXECUTE FUNCTION boss_ledger_inmutable();
""")
_LEDGER_GUARD_SQLITE_U = DDL("""
CREATE TRIGGER ledger_no_update BEFORE UPDATE ON ledger_entries
BEGIN SELECT RAISE(ABORT, 'La bitácora es de solo agregar: no se permite UPDATE en ledger_entries'); END
""")
_LEDGER_GUARD_SQLITE_D = DDL("""
CREATE TRIGGER ledger_no_delete BEFORE DELETE ON ledger_entries
BEGIN SELECT RAISE(ABORT, 'La bitácora es de solo agregar: no se permite DELETE en ledger_entries'); END
""")
event.listen(LedgerEntry.__table__, "after_create", _LEDGER_GUARD_PG.execute_if(dialect="postgresql"))
event.listen(LedgerEntry.__table__, "after_create", _LEDGER_GUARD_SQLITE_U.execute_if(dialect="sqlite"))
event.listen(LedgerEntry.__table__, "after_create", _LEDGER_GUARD_SQLITE_D.execute_if(dialect="sqlite"))
