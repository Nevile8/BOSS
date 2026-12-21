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
