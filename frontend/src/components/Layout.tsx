import { NavLink, Outlet } from 'react-router-dom'
import logo from '../assets/boss-logo-negativo.svg'
import { api } from '../api'
import { useAuth } from '../auth'
import { ROLE_LABEL, type Info } from '../types'
import { useLoad } from './ui'

const SOON = [
  ['¿Estuvimos expuestos?', 'Paso 4'],
  ['Bitácora de decisiones', 'Paso 4'],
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
