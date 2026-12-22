export type Role = 'admin' | 'analista' | 'dueno_app' | 'aprobador' | 'auditor'
export type Environment = 'produccion' | 'staging' | 'desarrollo'

export interface User {
  id: number
  email: string
  name: string
  title: string | null
  role: Role
  team: string | null
  active: boolean
  created_at: string
  last_login_at: string | null
}

export interface UserBrief {
  id: number
  name: string
  email: string
  team: string | null
}

export interface Service {
  id: number
  name: string
  description: string | null
  essential: boolean
  app_count: number
}

export interface App {
  id: number
  name: string
  description: string | null
  service: Service
  owner: UserBrief | null
  team: string | null
  environment: Environment
  language: string | null
  version: string | null
  repository: string | null
  k8s_namespace: string | null
  k8s_workload: string | null
  image_repository: string | null
  internet_facing: boolean
  essential: boolean
  updated_at: string
}

export interface AppInput {
  name: string
  description: string | null
  service_id: number
  owner_id: number | null
  team: string | null
  environment: Environment
  language: string | null
  version: string | null
  repository: string | null
  k8s_namespace: string | null
  k8s_workload: string | null
  image_repository: string | null
  internet_facing: boolean
}

export interface Summary {
  apps: number
  services: number
  essential_services: number
  apps_in_essential: number
  apps_without_owner: number
  users: number
  dataset: string | null
}

export interface Info {
  product: string
  version: string
  demo_mode: boolean
  organization: string | null
  demo_password?: string
  demo_users?: { email: string; name: string; role: Role }[]
}

export interface AuditEvent {
  id: number
  ts: string
  actor: string
  action: string
  detail: Record<string, unknown>
  ip: string | null
}

export interface Dataset {
  key: string
  name: string
  description: string
}

export interface CsvImportResult {
  created: number
  updated: number
  services_created: number
  errors: string[]
}

export const ROLE_LABEL: Record<Role, string> = {
  admin: 'Administración',
  analista: 'Analista de seguridad',
  dueno_app: 'Dueño de aplicación',
  aprobador: 'Aprobador',
  auditor: 'Auditor (solo lectura)',
}

export const ENV_LABEL: Record<Environment, string> = {
  produccion: 'Producción',
  staging: 'Staging',
  desarrollo: 'Desarrollo',
}

export const canEditInventory = (u: User | null) => !!u && (u.role === 'admin' || u.role === 'analista')

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'
export type RuntimeStatus = 'cargado' | 'no_cargado' | 'sin_dato'

export interface ImportRecord {
  id: number
  kind: 'scan' | 'runtime'
  source: string
  source_label: string
  filename: string
  sha256: string
  size_bytes: number
  app: string | null
  uploaded_by: string
  created_at: string
  stats: Record<string, any>
}

export interface SourceOption {
  key: string
  label: string
  needs_app: boolean
}

export interface AppRef {
  id: number
  name: string
  essential: boolean
  service_name: string
  owner_name: string | null
}

export interface Advisory {
  id: string
  aliases: string[]
  title: string | null
  severity: Severity
  cvss: number | null
  cvss_vector: string | null
  url: string | null
  enriched_from: string | null
  kev: boolean
  kev_added: string | null
  kev_due: string | null
  kev_ransomware: boolean
  kev_name: string | null
  epss: number | null
  epss_percentile: number | null
  epss_date: string | null
}

export type Action = 'act' | 'attend' | 'track_star' | 'track'
export type SlaState = 'a_tiempo' | 'por_vencer' | 'vencido' | 'atendido' | 'cumplido' | 'fuera_de_plazo'
export type FindingStatus = 'nuevo' | 'investigando' | 'mitigado' | 'riesgo_aceptado' | 'parchado' | 'cerrado' | 'reabierto'

export interface Assessment {
  score: number
  action: Action
  action_label: string
  ssvc_action: Action
  exploitation: 'active' | 'public poc' | 'none'
  automatable: 'yes' | 'no'
  technical_impact: 'total' | 'partial'
  mission: 'high' | 'medium' | 'low'
  vector_estimated: boolean
  adjusted: string | null
  sla_days: number
  due_at: string
  sla_state: SlaState
  remaining_hours: number | null
  factors: { severidad: number; amenaza: number; alcanzabilidad: number; activo: number; cvss: number | null; epss: number | null; epss_percentil: number | null; kev: boolean }
  reasons: string[]
}

export interface FindingEvent {
  id: number
  ts: string
  kind: 'detectado' | 'estado' | 'reescaneo'
  from_status: FindingStatus | null
  to_status: FindingStatus | null
  actor: string
  import_id: number | null
  note: string | null
}

export interface Finding {
  id: number
  app: AppRef
  component: { id: number; ecosystem: string; name: string; version: string; purl: string }
  advisory: Advisory
  sources: string[]
  alert_count: number
  fixed_version: string | null
  first_seen_at: string
  last_seen_at: string
  runtime_status: RuntimeStatus
  runtime_note: string | null
  runtime_first_seen: string | null
  runtime_count: number
  status: FindingStatus
  status_changed_at: string
  resolved_at: string | null
  active_sources: string[]
  assessment: Assessment
}

export interface AlertRecord {
  id: number
  import_id: number
  source: string
  source_id: string | null
  reported_ids: string[]
  severity: Severity
  cvss: number | null
  fixed_version: string | null
  path: string | null
  created_at: string
}

export interface FindingDetail extends Finding {
  paths: string[]
  runtime_path: string | null
  runtime_event: Record<string, unknown> | null
  alerts: AlertRecord[]
  events: FindingEvent[]
  allowed_status: FindingStatus[]
}

export interface FindingStats {
  alerts: number
  findings: number
  advisories: number
  by_severity: Record<Severity, number>
  by_runtime: Record<RuntimeStatus, number>
  loaded_in_essential: number
  by_source: Record<string, number>
  by_status: Record<FindingStatus, number>
  by_action: Record<Action, number>
  by_sla: Record<string, number>
  kev_open: number
}

export interface Policy {
  sla_days: Record<Action, number>
  track_not_loaded_days: number
  due_soon_fraction: number
  epss_poc_threshold: number
  reachability_adjust: boolean
  kev_min_action: Action
  weights: {
    runtime: Record<RuntimeStatus, number>
    essential: { si: number; no: number }
    internet: { si: number; no: number }
    environment: Record<Environment, number>
    threat: { kev: number; epss_base: number; sin_epss: number }
  }
}

export interface Feeds {
  kev_version: string | null
  kev_count: number
  epss_cache_date: string | null
  epss_date?: string | null
  epss_online?: boolean
  kev_updated_online?: boolean
  checked_at?: string
}

export interface RuntimeApp {
  app: AppRef
  start_at: string | null
  end_at: string | null
  events: number
  pods: string[]
  import_id: number | null
  cargado: number
  no_cargado: number
  sin_dato: number
}

export const SEV_LABEL: Record<Severity, string> = {
  critical: 'Crítica', high: 'Alta', medium: 'Media', low: 'Baja', unknown: 'Sin severidad',
}
export const RT_LABEL: Record<RuntimeStatus, string> = {
  cargado: 'Cargado en memoria', no_cargado: 'No cargado', sin_dato: 'Sin dato',
}

export const ACTION_LABEL: Record<Action, string> = { act: 'Act', attend: 'Attend', track_star: 'Track*', track: 'Track' }
export const ACTION_HINT: Record<Action, string> = {
  act: 'Actuar ya: corregir o mitigar con máxima urgencia',
  attend: 'Atender pronto, antes del ciclo normal',
  track_star: 'Seguir de cerca y corregir en el ciclo normal',
  track: 'Seguimiento: corregir en el ciclo normal de actualización',
}
export const ACTIONS: Action[] = ['act', 'attend', 'track_star', 'track']
export const SLA_LABEL: Record<SlaState, string> = {
  a_tiempo: 'A tiempo', por_vencer: 'Por vencer', vencido: 'Vencido', atendido: 'Atendido',
  cumplido: 'Cerrado a tiempo', fuera_de_plazo: 'Cerrado fuera de plazo',
}
export const STATUS_LABEL: Record<FindingStatus, string> = {
  nuevo: 'Nuevo', investigando: 'En investigación', mitigado: 'Mitigado', riesgo_aceptado: 'Riesgo aceptado',
  parchado: 'Parchado', cerrado: 'Cerrado', reabierto: 'Reabierto',
}
export const STATUS_NEEDS_NOTE: FindingStatus[] = ['riesgo_aceptado', 'cerrado', 'reabierto']
export const SSVC_LABEL: Record<string, string> = {
  active: 'Activa (CISA KEV)', 'public poc': 'Exploit probable (EPSS)', none: 'Sin explotación conocida',
  yes: 'Sí', no: 'No', total: 'Total', partial: 'Parcial', high: 'Alto', medium: 'Medio', low: 'Bajo',
}

export type DecisionKind = 'investigar' | 'parchar' | 'mitigar' | 'aceptar_riesgo'
export type DecisionStatus = 'pendiente' | 'aprobada' | 'rechazada' | 'aplicada' | 'vencida'
export interface Person { id: number; name: string; role: Role; title: string | null; team: string | null }
export interface EvidenceFinding {
  finding_id: number; app: string; service: string; essential: boolean; component: string; status: string
  runtime: { status: RuntimeStatus; note: string | null; path: string | null; first_seen: string | null; count: number; event_sha256: string | null; log_file: string | null; log_sha256: string | null }
  priority: { action: Action; score: number; sla_state: SlaState; due_at: string; kev: boolean; epss: number | null; cvss: number | null }
  scanners: string[]
}
export interface Decision {
  id: number
  kind: DecisionKind
  advisory_id: string
  advisory_title: string | null
  reason: string
  review_date: string | null
  status: DecisionStatus
  proposed_by_id: number | null
  proposed_by_name: string
  responsible: Person | null
  approver: Person | null
  created_at: string
  decided_at: string | null
  decided_by_name: string | null
  decision_note: string | null
  apps: string[]
  finding_ids: number[]
  evidence: { captured_at?: string; findings?: EvidenceFinding[] }
  can_resolve: boolean
}
export interface LedgerEntry {
  seq: number; ts: string; kind: string; actor: string; decision_id: number | null; subject: string | null
  payload: Record<string, unknown>; prev_hash: string; hash: string
}
export interface VerifyResult { ok: boolean; entries: number; head: string | null; broken_seq: number | null; reason: string | null; checked_at: string }
export interface AppNotification { id: number; ts: string; kind: string; text: string; link: string | null; read_at: string | null }
export interface ExposureApp {
  finding_id: number; app: string; owner: string | null; advisory: string; title: string | null; kev: boolean; component: string
  status: FindingStatus; runtime_status: RuntimeStatus; runtime_first_seen: string | null; runtime_path: string | null
  detected_at: string; resolved_at: string | null; window_from: string; window_to: string | null
  last_decision: { id: number; kind: DecisionKind; status: DecisionStatus; date: string } | null
}
export interface ExposureResult {
  query: string; asked_at: string; asked_by: string; answer: string; exposed: boolean; advisories: string[]; findings: number
  services: { service: string; essential: boolean; exposed: boolean; apps: ExposureApp[] }[]
}

export const KIND_LABEL: Record<DecisionKind, string> = {
  investigar: 'Investigar', parchar: 'Parchar', mitigar: 'Mitigar', aceptar_riesgo: 'Aceptar el riesgo',
}
export const KIND_HINT: Record<DecisionKind, string> = {
  investigar: 'Se analiza antes de decidir. Se aplica al tiro.',
  parchar: 'Se actualizó a la versión corregida. El próximo re-escaneo lo confirma o lo reabre.',
  mitigar: 'Control compensatorio mientras se corrige. Necesita aprobación y fecha de revisión.',
  aceptar_riesgo: 'Se convive con el riesgo hasta la fecha de revisión. Necesita aprobación.',
}
export const NEEDS_APPROVAL: DecisionKind[] = ['mitigar', 'aceptar_riesgo']
export const DSTATUS_LABEL: Record<DecisionStatus, string> = {
  pendiente: 'Pendiente de aprobación', aprobada: 'Aprobada', rechazada: 'Rechazada', aplicada: 'Aplicada', vencida: 'Vencida',
}
export const LEDGER_KIND_LABEL: Record<string, string> = {
  decision_propuesta: 'Decisión propuesta', decision_aprobada: 'Decisión aprobada', decision_rechazada: 'Decisión rechazada',
  decision_vencida: 'Revisión vencida', estado_cambiado: 'Cambio de estado', demo_cargada: 'Datos demo cargados',
}

// ---------------------------------------------------------------- paso 5: eventos sospechosos e incidentes
export type AlertSeverity = 'critica' | 'alta' | 'media'
export const ASEV_LABEL: Record<AlertSeverity, string> = { critica: 'Crítica', alta: 'Alta', media: 'Media' }

export interface AlertStep {
  rule: string
  title: string
  severity: AlertSeverity
  detail: string
  time: string
  pod: string
  binary: string
  arguments: string
  parent: string
  daddr: string | null
  dport: number | null
  path: string | null
  event_sha256: string
  event?: Record<string, unknown>
}

export interface Candidate {
  finding_id: number
  advisory_id: string
  component: string
  version: string
  runtime_status: RuntimeStatus
  reason: string
  confidence: 'alta' | 'media' | 'baja'
}

export interface Iocs { ips: string[]; ports: number[]; commands: string[]; files: string[]; event_sha256: string[] }

export interface RuntimeAlert {
  id: number
  app_id: number
  app: string
  service: string
  essential: boolean
  pod: string
  root_binary: string
  started_at: string
  ended_at: string
  severity: AlertSeverity
  title: string
  rules: string[]
  iocs: Iocs
  candidates: Candidate[]
  status: 'nueva' | 'incidente' | 'descartada'
  incident_id: number | null
  dismissed_by: string | null
  dismissed_note: string | null
  steps: AlertStep[]
}

export type ClockState = 'pendiente' | 'por_vencer' | 'vencido' | 'enviado' | 'enviado_tarde' | 'no_aplica'
export const CLOCK_LABEL: Record<ClockState, string> = {
  pendiente: 'Pendiente', por_vencer: 'Por vencer', vencido: 'Vencido', enviado: 'Enviado',
  enviado_tarde: 'Enviado fuera de plazo', no_aplica: 'No aplica',
}

export interface Clock {
  key: string
  label: string
  basis: string
  applies: boolean
  not_applicable_reason: string | null
  hours: number
  starts_at: string
  due_at: string
  sent_at: string | null
  sent_by: string | null
  ref: string | null
  note: string | null
  state: ClockState
  remaining_seconds: number | null
}

export type IncidentStatus = 'abierto' | 'contenido' | 'cerrado'
export const ISTATUS_LABEL: Record<IncidentStatus, string> = { abierto: 'Abierto', contenido: 'Contenido', cerrado: 'Cerrado' }

export interface IncidentSummary {
  id: number
  code: string
  title: string
  severity: AlertSeverity
  status: IncidentStatus
  aware_at: string
  declared_at: string
  declared_by: string
  essential_affected: boolean
  oiv: boolean
  sector: string
  apps: string[]
  next_clock: Clock | null
  alerts: number
  findings: number
  closed_at: string | null
}

export interface IncidentDetail extends Omit<IncidentSummary, 'alerts' | 'findings'> {
  server_now: string
  description: string
  iocs: Iocs
  clocks: Clock[]
  closing_note: string | null
  profile: OrgProfile
  alerts: RuntimeAlert[]
  findings: {
    id: number; advisory_id: string; title: string | null; app: string; component: string; version: string
    status: FindingStatus; runtime_status: RuntimeStatus; kev: boolean; action: Action
  }[]
}

export interface OrgProfile {
  organization: string
  sector: string
  oiv: boolean
  contact_name: string
  contact_email: string
  contact_phone: string
  sectors?: Record<string, string>
}

export interface DashItem {
  id: number
  advisory_id: string
  title: string | null
  app: string
  component: string
  action: Action
  score: number
  sla_state: SlaState
  due_at: string
  remaining_hours: number | null
  status: FindingStatus
  runtime_status: RuntimeStatus
  kev: boolean
}

export interface Dashboard {
  server_now: string
  kpis: {
    open: number; addressed: number; overdue: number; due_soon: number; without_decision: number
    loaded_in_essential: number; kev_open: number; mttr_days: number | null; resolved: number
    alerts_new: number; incidents_open: number
  }
  by_action: Record<Action, number>
  top: DashItem[]
  essential_loaded: DashItem[]
  incidents: IncidentSummary[]
  for_you: {
    role: Role
    assigned: DashItem[]
    assigned_total: number
    due_soon: DashItem[]
    due_soon_total: number
    approvals: { id: number; kind: DecisionKind; advisory_id: string; apps: string[]; proposed_by: string; created_at: string }[]
    reviews: { id: number; kind: DecisionKind; advisory_id: string; apps: string[]; review_date: string }[]
    unread: number
  }
  services: { name: string; essential: boolean; open: number; act: number; loaded: number }[]
}
