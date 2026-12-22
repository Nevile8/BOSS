import { Link } from 'react-router-dom'
import { api } from '../api'
import { useAuth } from '../auth'
import { ActionBadge, KevBadge, RtBadge, SlaBadge, Stat, fmtDate, useLoad } from '../components/ui'
import { KIND_LABEL, type DashItem, type Dashboard, type Summary } from '../types'
import { ClockBadge, useServerNow } from './Incidents'

const STEPS = [
  ['Paso 1 · Base', 'Usuarios, roles, inventario de apps y servicios, datos demo'],
  ['Paso 2 · Datos', 'Importar escáneres y logs eBPF, normalizar y agrupar'],
  ['Paso 3 · Ciclo', 'Prioridad SSVC con KEV, EPSS y eBPF, plazos, ciclo de vida y re-escaneo'],
  ['Paso 4 · Evidencia', 'Decisiones con aprobación, cadena de hashes, vencimientos, exportes y exposición'],
  ['Paso 5 · Incidentes', 'Eventos sospechosos de eBPF, plazos Ley 21.663, alerta temprana y panel'],
] as const

function Item({ f }: { f: DashItem }) {
  return (
    <li>
      <ActionBadge a={f.action} score={f.score} />
      <div className="grow">
        <Link to={`/hallazgos?q=${encodeURIComponent(f.advisory_id)}`} className="mono"><b>{f.advisory_id}</b></Link>
        {f.kev && <> <KevBadge /></>}
        <div className="sub">{f.app} · {f.component}</div>
      </div>
      <RtBadge s={f.runtime_status} />
      <SlaBadge s={f.sla_state} h={f.remaining_hours} />
    </li>
  )
}

export default function Home() {
  const { user } = useAuth()
  const { data: s, error } = useLoad(() => api.get<Summary>('/api/summary'), [])
  const { data: d } = useLoad(() => api.get<Dashboard>('/api/dashboard'), [])
  const now = useServerNow(d?.server_now)
  const k = d?.kpis
  const fy = d?.for_you
  const hasData = !!k && k.open + k.addressed > 0
  const maxOpen = Math.max(1, ...(d?.services.map((x) => x.open) ?? [1]))
  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Hola, {user?.name.split(' ')[0]}</h1>
          <p className="lead">
            Lo que necesita atención hoy: incidentes con plazos corriendo, vulnerabilidades por vencer y decisiones que
            esperan tu aprobación. Un problema en un servicio esencial no pesa lo mismo que uno en una herramienta interna.
          </p>
        </div>
      </div>
      {error && <div className="error">{error}</div>}
      {s && s.apps === 0 && (
        <div className="notice">
          El inventario está vacío.{' '}
          {user?.role === 'admin' ? <Link to="/demo">Carga un conjunto de datos de demostración</Link> : 'Pide a administración que cargue las apps'}
          {' '}o <Link to="/apps">agrega apps a mano o desde un CSV</Link>.
        </div>
      )}

      {d?.incidents.map((i) => (
        <Link key={i.id} to={`/incidentes/${i.id}`} className="inc-banner" style={{ color: 'inherit', textDecoration: 'none' }}>
          <span className="asev critica">Incidente</span>
          <div style={{ flex: '1 1 260px' }}>
            <b className="mono">{i.code}</b> · {i.title}
            <div className="sub">{i.apps.join(', ')} · toma de conocimiento {fmtDate(i.aware_at)}</div>
          </div>
          {i.next_clock && <ClockBadge c={i.next_clock} now={now} />}
        </Link>
      ))}

      {k && hasData && (
        <div className="cards">
          <Stat label="Abiertos" value={k.open} note={`${k.addressed} mitigados o con riesgo aceptado`} />
          <Stat label="Plazo vencido" value={k.overdue} note={`${k.due_soon} por vencer`} tone={k.overdue ? 'warn' : undefined} />
          <Stat label="Sin decisión" value={k.without_decision} note="abiertos sin decisión vigente" tone={k.without_decision ? 'warn' : undefined} />
          <Stat label="Cargados en servicio esencial" value={k.loaded_in_essential} note="según eBPF" tone="hot" />
          <Stat label="En CISA KEV" value={k.kev_open} note="explotación confirmada" />
          <Stat label="MTTR" value={k.mttr_days === null ? '—' : `${k.mttr_days} d`}
            note={k.resolved ? `promedio de ${k.resolved} resueltos` : 'aún no hay hallazgos resueltos'} />
          <Stat label="Eventos eBPF sin revisar" value={k.alerts_new} note={`${k.incidents_open} incidente(s) abierto(s)`}
            tone={k.alerts_new ? 'warn' : undefined} />
        </div>
      )}

      {d && hasData && fy && (
        <div className="grid2">
          <section className="panel stack">
            <div className="row"><h2 style={{ margin: 0 }}>Para ti</h2><span className="spacer" />
              {fy.unread > 0 && <span className="badge blue">{fy.unread} aviso(s) sin leer</span>}</div>
            {fy.approvals.length > 0 && (
              <div>
                <h3>Esperan tu aprobación</h3>
                <ul className="dash-list">
                  {fy.approvals.map((a) => (
                    <li key={a.id}>
                      <span className="badge amber">{KIND_LABEL[a.kind]}</span>
                      <div className="grow"><span className="mono"><b>{a.advisory_id}</b></span><div className="sub">{a.apps.join(', ')} · propuso {a.proposed_by}</div></div>
                      <Link className="btn small primary" to={`/bitacora?decision=${a.id}`}>Revisar</Link>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {fy.assigned.length > 0 && (
              <div>
                <h3>Asignados a ti ({fy.assigned_total})</h3>
                <ul className="dash-list">{fy.assigned.slice(0, 5).map((f) => <Item key={f.id} f={f} />)}</ul>
              </div>
            )}
            {fy.due_soon.length > 0 && (
              <div>
                <h3>{user?.role === 'dueno_app' ? 'Tus plazos por vencer o vencidos' : 'Plazos por vencer o vencidos'} ({fy.due_soon_total})</h3>
                <ul className="dash-list">{fy.due_soon.slice(0, 5).map((f) => <Item key={f.id} f={f} />)}</ul>
              </div>
            )}
            {fy.reviews.length > 0 && (
              <div>
                <h3>Decisiones que vencen en 14 días</h3>
                <ul className="dash-list">
                  {fy.reviews.map((r) => (
                    <li key={r.id}>
                      <span className="badge gray">{KIND_LABEL[r.kind]}</span>
                      <div className="grow"><span className="mono"><b>{r.advisory_id}</b></span><div className="sub">{r.apps.join(', ')}</div></div>
                      <span className="sub">revisión {r.review_date}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {!fy.approvals.length && !fy.assigned.length && !fy.due_soon.length && !fy.reviews.length && (
              <p className="hint">Nada pendiente a tu nombre.</p>
            )}
          </section>
          <section className="panel stack">
            <div className="row"><h2 style={{ margin: 0 }}>Lo más urgente</h2><span className="spacer" /><Link className="btn small" to="/hallazgos">Ver hallazgos</Link></div>
            <ul className="dash-list">{d.top.map((f) => <Item key={f.id} f={f} />)}</ul>
            <h3 style={{ marginTop: 8 }}>Por servicio</h3>
            <div className="svc-bars">
              {d.services.map((x) => (
                <div key={x.name} className="r">
                  <span>{x.name} {x.essential && <span className="badge ess">ESENCIAL</span>}</span>
                  <div className="track" title={`${x.act} en Act de ${x.open} abiertos`}>
                    <span className="a" style={{ width: `${(100 * x.act) / maxOpen}%` }} />
                    <span className="o" style={{ width: `${(100 * (x.open - x.act)) / maxOpen}%` }} />
                  </div>
                  <span className="sub">{x.open} abiertos · {x.loaded} cargados</span>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {s && (
        <div className="cards">
          <Stat label="Aplicaciones" value={s.apps} note={`${s.services} servicios`} />
          <Stat label="Servicios esenciales" value={s.essential_services} note="según Ley 21.663" tone="hot" />
          <Stat label="Apps en servicios esenciales" value={s.apps_in_essential} note="se priorizan primero" tone="hot" />
          <Stat label="Apps sin dueño" value={s.apps_without_owner} note="nadie recibiría sus alertas"
            tone={s.apps_without_owner ? 'warn' : undefined} />
          <Stat label="Usuarios activos" value={s.users} />
        </div>
      )}
      <section className="panel stack">
        <h2>Hoja de ruta de BOSS</h2>
        <div className="roadmap">
          {STEPS.map(([t, desc]) => (
            <div key={t} className="done"><b>{t}</b>{desc}</div>
          ))}
        </div>
      </section>
    </>
  )
}
