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
}

export interface FindingStats {
  alerts: number
  findings: number
  advisories: number
  by_severity: Record<Severity, number>
  by_runtime: Record<RuntimeStatus, number>
  loaded_in_essential: number
  by_source: Record<string, number>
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
