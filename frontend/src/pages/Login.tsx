import { useState, type FormEvent } from 'react'
import { Navigate } from 'react-router-dom'
import logoNeg from '../assets/boss-logo-negativo.svg'
import { api } from '../api'
import { useAuth } from '../auth'
import { useLoad } from '../components/ui'
import { ROLE_LABEL, type Info } from '../types'

export default function Login() {
  const { user, login } = useAuth()
  const { data: info } = useLoad(() => api.get<Info>('/api/info'), [])
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (user) return <Navigate to="/" replace />

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(email, password)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login">
      <section className="hero">
        <img src={logoNeg} alt="BOSS · Bitácora Open Source Software" />
        <h1>Cada vulnerabilidad, una decisión con evidencia.</h1>
        <p>
          BOSS cruza las alertas de tus escáneres con lo que realmente se ejecuta en producción y deja registrada cada
          decisión, con quién la tomó, por qué y con qué evidencia, lista para la ANCI y la auditoría.
        </p>
        <ul>
          <li>Inventario de apps y servicios esenciales (Ley 21.663)</li>
          <li>Hallazgos de Trivy, Snyk, Dependabot, npm audit y pip-audit</li>
          <li>Ejecución real vista con eBPF</li>
          <li>Bitácora con cadena de hashes, verificable</li>
        </ul>
      </section>
      <section className="formside">
        <div>
          <form onSubmit={submit} aria-label="Iniciar sesión">
            <div>
              <h1>Iniciar sesión</h1>
              {info?.organization && <p className="muted">{info.organization}</p>}
            </div>
            {error && <div className="error" role="alert">{error}</div>}
            <label className="field">
              <span>Correo</span>
              <input type="email" autoComplete="username" required value={email}
                onChange={(e) => setEmail(e.target.value)} />
            </label>
            <label className="field">
              <span>Contraseña</span>
              <input type="password" autoComplete="current-password" required value={password}
                onChange={(e) => setPassword(e.target.value)} />
            </label>
            <button className="btn primary" disabled={busy} type="submit">{busy ? 'Entrando…' : 'Entrar'}</button>
          </form>
          {info?.demo_mode && !!info.demo_users?.length && (
            <div className="demo-users">
              <p className="hint">
                Modo demostración: elige una persona para entrar con su rol. Contraseña{' '}
                <code>{info.demo_password}</code>.
              </p>
              {info.demo_users.map((u) => (
                <button key={u.email} type="button" className="btn small"
                  onClick={() => { setEmail(u.email); setPassword(info.demo_password ?? '') }}>
                  {u.name}<span>{ROLE_LABEL[u.role]}</span>
                </button>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  )
}
