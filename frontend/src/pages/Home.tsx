import { Link } from 'react-router-dom'
import { api } from '../api'
import { useAuth } from '../auth'
import { Stat, useLoad } from '../components/ui'
import type { FindingStats, Summary } from '../types'

const STEPS = [
  ['Paso 1 · Base', 'Usuarios, roles, inventario de apps y servicios, datos demo', true],
  ['Paso 2 · Datos', 'Importar escáneres y logs eBPF, normalizar y agrupar', true],
  ['Paso 3 · Ciclo', 'Prioridad SSVC con KEV, EPSS y eBPF, plazos, ciclo de vida y re-escaneo', true],
  ['Paso 4 · Evidencia', 'Decisiones con aprobación, cadena de hashes, vencimientos, exportes y exposición', true],
  ['Paso 5 · Incidentes', 'Eventos sospechosos, plazos Ley 21.663, alerta temprana', false],
] as const

export default function Home() {
  const { user } = useAuth()
  const { data: s, error } = useLoad(() => api.get<Summary>('/api/summary'), [])
  const { data: fs } = useLoad(() => api.get<FindingStats>('/api/findings/stats'), [])
  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Hola, {user?.name.split(' ')[0]}</h1>
          <p className="lead">
            Resumen del inventario. Los hallazgos y decisiones se cruzan con estas apps y servicios: un problema en un
            servicio esencial no pesa lo mismo que uno en una herramienta interna.
          </p>
        </div>
      </div>
      {error && <div className="error">{error}</div>}
      {s && (
        <>
          {s.apps === 0 && (
            <div className="notice">
              El inventario está vacío.{' '}
              {user?.role === 'admin' ? <Link to="/demo">Carga un conjunto de datos de demostración</Link> : 'Pide a administración que cargue las apps'}
              {' '}o <Link to="/apps">agrega apps a mano o desde un CSV</Link>.
            </div>
          )}
          <div className="cards">
            <Stat label="Aplicaciones" value={s.apps} note={`${s.services} servicios`} />
            <Stat label="Servicios esenciales" value={s.essential_services} note="según Ley 21.663" tone="hot" />
            <Stat label="Apps en servicios esenciales" value={s.apps_in_essential} note="se priorizan primero" tone="hot" />
            <Stat label="Apps sin dueño" value={s.apps_without_owner} note="nadie recibiría sus alertas"
              tone={s.apps_without_owner ? 'warn' : undefined} />
            <Stat label="Usuarios activos" value={s.users} />
          </div>
          {fs && fs.findings > 0 && (
            <div className="cards">
              <Stat label="Hallazgos únicos" value={fs.findings} note={`de ${fs.alerts} alertas de escáneres`} />
              <Stat label="Acción: Act" value={fs.by_action.act} note={`${fs.by_action.attend} en Attend`} tone="hot" />
              <Stat label="Plazo vencido" value={fs.by_sla.vencido ?? 0} note={`${fs.by_sla.por_vencer ?? 0} por vencer`}
                tone={fs.by_sla.vencido ? 'warn' : undefined} />
              <Stat label="En CISA KEV" value={fs.kev_open} note="explotación confirmada" />
              <Stat label="Cargados en servicio esencial" value={fs.loaded_in_essential} note="según eBPF" />
              <div className="stat" style={{ alignContent: 'center' }}><Link className="btn primary" to="/hallazgos">Ver hallazgos</Link></div>
            </div>
          )}
        </>
      )}
      <section className="panel stack">
        <h2>Hoja de ruta de BOSS</h2>
        <div className="roadmap">
          {STEPS.map(([t, d, done]) => (
            <div key={t} className={done ? 'done' : ''}><b>{t}</b>{d}</div>
          ))}
        </div>
      </section>
    </>
  )
}
