import { useState, type FormEvent } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import { ConfirmButton, Field, Modal, fmtDate, useLoad, useToast } from '../components/ui'
import { ROLE_LABEL, type AuditEvent, type Dataset, type Role, type Summary, type User } from '../types'

/* ---------- Usuarios ---------- */
export function Users() {
  const toast = useToast()
  const { data, error, reload } = useLoad(() => api.get<User[]>('/api/users'), [])
  const [editing, setEditing] = useState<User | 'new' | null>(null)
  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Usuarios y roles</h1>
          <p className="lead">
            Cada acción queda a nombre de quien la hizo. El rol define qué puede hacer: el analista prepara, el dueño de
            la app responde, el aprobador decide y el auditor solo mira.
          </p>
        </div>
        <button className="btn primary" onClick={() => setEditing('new')}>Nuevo usuario</button>
      </div>
      {error && <div className="error">{error}</div>}
      <div className="tablewrap">
        <table>
          <thead><tr><th>Persona</th><th>Rol</th><th>Equipo</th><th>Último ingreso</th><th>Estado</th></tr></thead>
          <tbody>
            {data?.map((u) => (
              <tr key={u.id} className="click" tabIndex={0} onClick={() => setEditing(u)}
                onKeyDown={(e) => e.key === 'Enter' && setEditing(u)}>
                <td><b>{u.name}</b><div className="sub">{u.email}</div></td>
                <td>{ROLE_LABEL[u.role]}{u.title && <div className="sub">{u.title}</div>}</td>
                <td>{u.team ?? '—'}</td>
                <td>{fmtDate(u.last_login_at)}</td>
                <td>{u.active ? <span className="badge ess">Activo</span> : <span className="badge gray">Inactivo</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {editing && (
        <UserForm user={editing === 'new' ? null : editing} onClose={() => setEditing(null)}
          onSaved={(m) => { setEditing(null); reload(); toast(m) }} />
      )}
    </>
  )
}

function UserForm({ user, onClose, onSaved }: { user: User | null; onClose: () => void; onSaved: (m: string) => void }) {
  const [email, setEmail] = useState(user?.email ?? '')
  const [name, setName] = useState(user?.name ?? '')
  const [title, setTitle] = useState(user?.title ?? '')
  const [team, setTeam] = useState(user?.team ?? '')
  const [role, setRole] = useState<Role>(user?.role ?? 'analista')
  const [active, setActive] = useState(user?.active ?? true)
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    try {
      if (user) {
        await api.patch(`/api/users/${user.id}`, {
          name, title: title || null, team: team || null, role, active, ...(password ? { password } : {}),
        })
        onSaved('Usuario actualizado')
      } else {
        await api.post('/api/users', { email, name, title: title || null, team: team || null, role, password })
        onSaved('Usuario creado')
      }
    } catch (err) {
      setError((err as Error).message)
    }
  }

  return (
    <Modal title={user ? user.name : 'Nuevo usuario'} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Cancelar</button><button className="btn primary" form="userform">Guardar</button></>}>
      <form id="userform" className="stack" onSubmit={submit}>
        {error && <div className="error" role="alert">{error}</div>}
        <div className="grid2">
          <Field label="Correo">
            <input type="email" required disabled={!!user} value={email} onChange={(e) => setEmail(e.target.value)} />
          </Field>
          <Field label="Nombre"><input required minLength={2} value={name} onChange={(e) => setName(e.target.value)} /></Field>
          <Field label="Rol">
            <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
              {Object.entries(ROLE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </Field>
          <Field label="Cargo"><input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="p. ej. CISO" /></Field>
          <Field label="Equipo"><input value={team} onChange={(e) => setTeam(e.target.value)} /></Field>
          <Field label={user ? 'Nueva contraseña' : 'Contraseña'} hint="Mínimo 10 caracteres">
            <input type="password" autoComplete="new-password" required={!user} minLength={10} value={password}
              onChange={(e) => setPassword(e.target.value)} placeholder={user ? 'Dejar en blanco para no cambiar' : ''} />
          </Field>
        </div>
        {user && (
          <label className="check">
            <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} /> Usuario activo
          </label>
        )}
      </form>
    </Modal>
  )
}

/* ---------- Auditoría ---------- */
const ACTION_LABEL: Record<string, string> = {
  login: 'Inicio de sesión', logout: 'Cierre de sesión', login_fallido: 'Login fallido', login_bloqueado: 'Login bloqueado',
  cambio_contrasena: 'Cambio de contraseña', usuario_creado: 'Usuario creado', usuario_modificado: 'Usuario modificado',
  servicio_creado: 'Servicio creado', servicio_modificado: 'Servicio modificado', servicio_eliminado: 'Servicio eliminado',
  app_creada: 'App creada', app_modificada: 'App modificada', app_eliminada: 'App eliminada',
  apps_importadas: 'Apps importadas (CSV)', demo_cargada: 'Datos demo cargados', demo_reiniciada: 'Demo reiniciada',
  demo_vaciada: 'Inventario vaciado',
}

export function Audit() {
  const [action, setAction] = useState('')
  const { data, error } = useLoad(() => api.get<AuditEvent[]>(`/api/audit?limit=300${action ? `&action=${action}` : ''}`), [action])
  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Registro de auditoría</h1>
          <p className="lead">Quién hizo qué y cuándo en la plataforma: ingresos, cambios al inventario, usuarios y cargas de datos.</p>
        </div>
        <select value={action} onChange={(e) => setAction(e.target.value)} aria-label="Acción">
          <option value="">Todas las acciones</option>
          {Object.entries(ACTION_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
      </div>
      {error && <div className="error">{error}</div>}
      <div className="tablewrap">
        <table>
          <thead><tr><th>Fecha (hora de Chile)</th><th>Quién</th><th>Acción</th><th>Detalle</th><th>IP</th></tr></thead>
          <tbody>
            {data?.map((e) => (
              <tr key={e.id}>
                <td className="mono">{fmtDate(e.ts)}</td>
                <td>{e.actor}</td>
                <td>
                  <span className={`badge ${e.action.includes('fallido') || e.action.includes('bloqueado') ? 'red' : 'gray'}`}>
                    {ACTION_LABEL[e.action] ?? e.action}
                  </span>
                </td>
                <td className="hint mono" style={{ maxWidth: 420, wordBreak: 'break-word' }}>
                  {Object.keys(e.detail).length ? JSON.stringify(e.detail) : '—'}
                </td>
                <td className="hint mono">{e.ip ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {data && data.length === 0 && <div className="empty">Sin eventos.</div>}
      </div>
    </>
  )
}

/* ---------- Demo ---------- */
export function Demo() {
  const toast = useToast()
  const datasets = useLoad(() => api.get<Dataset[]>('/api/demo/datasets'), [])
  const summary = useLoad(() => api.get<Summary>('/api/summary'), [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const current = summary.data?.dataset

  const run = async (fn: () => Promise<unknown>, msg: string) => {
    setBusy(true)
    setError(null)
    try {
      await fn()
      summary.reload()
      toast(msg)
      // La organización aparece en la barra lateral: recarga para verla.
      setTimeout(() => window.location.reload(), 600)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Datos de demostración</h1>
          <p className="lead">
            Carga un conjunto de datos listo para presentar. Cargar o reiniciar reemplaza apps, servicios y usuarios (no
            administradores). El registro de auditoría se conserva.
          </p>
        </div>
        <div className="row">
          <ConfirmButton className="btn" confirmText="Confirmar: reiniciar" disabled={busy}
            onConfirm={() => run(() => api.post('/api/demo/reset'), 'Demo reiniciada')}>
            Reiniciar conjunto actual
          </ConfirmButton>
          <ConfirmButton confirmText="Confirmar: vaciar todo" disabled={busy}
            onConfirm={() => run(() => api.post('/api/demo/clear'), 'Inventario vaciado')}>
            Vaciar inventario
          </ConfirmButton>
        </div>
      </div>
      {error && <div className="error">{error}</div>}
      <div className="cards" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))' }}>
        {datasets.data?.map((d) => (
          <section key={d.key} className={`panel dataset ${current === d.key ? 'current' : ''}`}>
            <div className="row">
              <h2>{d.name}</h2>
              {current === d.key && <span className="badge ess">Cargado</span>}
            </div>
            <p className="muted">{d.description}</p>
            <div className="row">
              <ConfirmButton className="btn primary" confirmText="Confirmar: reemplazar datos" disabled={busy}
                onConfirm={() => run(() => api.post('/api/demo/load', { dataset: d.key }), `${d.name} cargado`)}>
                {current === d.key ? 'Volver a cargar' : 'Cargar'}
              </ConfirmButton>
            </div>
          </section>
        ))}
      </div>
    </>
  )
}

/* ---------- Mi cuenta ---------- */
export function Account() {
  const { user } = useAuth()
  const toast = useToast()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [error, setError] = useState<string | null>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    try {
      await api.post('/api/auth/password', { current_password: current, new_password: next })
      setCurrent('')
      setNext('')
      toast('Contraseña actualizada')
    } catch (err) {
      setError((err as Error).message)
    }
  }

  return (
    <>
      <div className="pagehead"><div><h1>Mi cuenta</h1></div></div>
      <section className="panel stack" style={{ maxWidth: 520 }}>
        <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: 'auto 1fr', gap: '6px 16px' }}>
          <dt className="muted">Nombre</dt><dd style={{ margin: 0 }}>{user?.name}</dd>
          <dt className="muted">Correo</dt><dd style={{ margin: 0 }}>{user?.email}</dd>
          <dt className="muted">Rol</dt><dd style={{ margin: 0 }}>{user && ROLE_LABEL[user.role]}</dd>
          <dt className="muted">Equipo</dt><dd style={{ margin: 0 }}>{user?.team ?? '—'}</dd>
        </dl>
      </section>
      <form className="panel stack" style={{ maxWidth: 520 }} onSubmit={submit}>
        <h2>Cambiar contraseña</h2>
        {error && <div className="error" role="alert">{error}</div>}
        <Field label="Contraseña actual">
          <input type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
        </Field>
        <Field label="Nueva contraseña" hint="Mínimo 10 caracteres">
          <input type="password" autoComplete="new-password" required minLength={10} value={next} onChange={(e) => setNext(e.target.value)} />
        </Field>
        <div><button className="btn primary">Guardar</button></div>
      </form>
    </>
  )
}
