import { Link } from 'react-router-dom'
import { api } from '../api'
import { useAuth } from '../auth'
import { Stat, useLoad } from '../components/ui'
import type { Summary } from '../types'

const STEPS = [
  ['Paso 1 · Base', 'Usuarios, roles, inventario de apps y servicios, datos demo', true],
  ['Paso 2 · Datos', 'Importar escáneres y logs eBPF, normalizar y agrupar', false],
  ['Paso 3 · Ciclo', 'Hallazgos, prioridad, plazos y cierre por re-escaneo', false],
  ['Paso 4 · Evidencia', 'Decisiones, aprobación, cadena de hashes y exportes', false],
  ['Paso 5 · Incidentes', 'Eventos sospechosos, plazos Ley 21.663, alerta temprana', false],
] as const

export default function Home() {
  const { user } = useAuth()
  const { data: s, error } = useLoad(() => api.get<Summary>('/api/summary'), [])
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
