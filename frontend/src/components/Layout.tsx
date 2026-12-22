import { useEffect, useState } from 'react'
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom'
import logo from '../assets/boss-logo-negativo.svg'
import { api } from '../api'
import { useAuth } from '../auth'
import { ROLE_LABEL, type AppNotification, type Info } from '../types'
import { fmtDate, useLoad } from './ui'

const SOON = [
  ['Incidentes', 'Paso 5'],
]

export default function Layout() {
  const { user, logout } = useAuth()
  const { data: info } = useLoad(() => api.get<Info>('/api/info'), [])
  if (!user) return null
  const isAdmin = user.role === 'admin'
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><img src={logo} alt="BOSS · Bitácora Open Source Software" /></div>
        {info?.organization && <div className="org">{info.organization}</div>}
        <Bell />
        <nav aria-label="Principal">
          <NavLink to="/" end>Inicio</NavLink>
          <div className="section">Inventario</div>
          <NavLink to="/apps">Aplicaciones</NavLink>
          <NavLink to="/servicios">Servicios</NavLink>
          <div className="section">Vulnerabilidades</div>
          <NavLink to="/hallazgos">Hallazgos</NavLink>
          <NavLink to="/ejecucion">Ejecución (eBPF)</NavLink>
          <NavLink to="/priorizacion">Priorización</NavLink>
          <NavLink to="/importar">Importar datos</NavLink>
          <div className="section">Evidencia</div>
          <NavLink to="/bitacora">Bitácora de decisiones</NavLink>
          <NavLink to="/expuestos">¿Estuvimos expuestos?</NavLink>
          {SOON.map(([name, step]) => (
            <a key={name} className="soon" aria-disabled="true" title={`Llega en el ${step.toLowerCase()}`}>
              {name}<span className="tag">{step}</span>
            </a>
          ))}
          {(isAdmin || user.role === 'auditor') && (
            <>
              <div className="section">Control</div>
              <NavLink to="/auditoria">Registro de auditoría</NavLink>
              {isAdmin && <NavLink to="/usuarios">Usuarios y roles</NavLink>}
              {isAdmin && info?.demo_mode && <NavLink to="/demo">Datos de demostración</NavLink>}
            </>
          )}
        </nav>
        <div className="me">
          <b>{user.name}</b>
          <span>{ROLE_LABEL[user.role]}{user.title ? ` · ${user.title}` : ''}</span>
          <div className="row">
            <NavLink to="/cuenta">Mi cuenta</NavLink>
            <span className="spacer" />
            <button className="btn small" onClick={logout}>Salir</button>
          </div>
        </div>
      </aside>
      <main className="content">
        <Outlet />
      </main>
    </div>
  )
}

function Bell() {
  const loc = useLocation()
  const [open, setOpen] = useState(false)
  const { data, reload } = useLoad(() => api.get<{ unread: number; items: AppNotification[] }>('/api/notifications'), [loc.pathname])
  useEffect(() => {
    const t = setInterval(reload, 60000)
    return () => clearInterval(t)
  }, [])
  const toggle = async () => {
    setOpen(!open)
    if (!open && data?.unread) {
      await api.post('/api/notifications/read').catch(() => {})
    }
  }
  return (
    <div className="bell" style={{ margin: '0 12px 8px' }}>
      <button className="btn small" style={{ width: '100%', justifyContent: 'flex-start' }} onClick={toggle} aria-expanded={open}>
        Avisos{data && data.unread > 0 && <span className="count">{data.unread}</span>}
      </button>
      {open && (
        <div className="notif-panel" role="dialog" aria-label="Avisos">
          {data?.items.length === 0 && <div className="item">No tienes avisos.</div>}
          {data?.items.map((n) => {
            const body = <><span>{n.text}</span><time>{fmtDate(n.ts)}</time></>
            return n.link
              ? <Link key={n.id} to={n.link} className={n.read_at ? '' : 'unread'} onClick={() => { setOpen(false); reload() }}>{body}</Link>
              : <div key={n.id} className={`item ${n.read_at ? '' : 'unread'}`}>{body}</div>
          })}
        </div>
      )}
    </div>
  )
}
