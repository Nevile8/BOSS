import { useEffect, useState } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import { ActionBadge, ConfirmButton, Field, fmtDate, useLoad, useToast } from '../components/ui'
import { ACTIONS, ACTION_HINT, ACTION_LABEL, SSVC_LABEL, type Action, type Feeds, type Policy } from '../types'

interface PolicyRes { policy: Policy; defaults: Policy }
interface SsvcRow { exploitation: string; automatable: string; technical_impact: string; mission: string; action: Action }

export default function Priority() {
  const { user } = useAuth()
  const toast = useToast()
  const isAdmin = user?.role === 'admin'
  const canRefresh = isAdmin || user?.role === 'analista'
  const res = useLoad(() => api.get<PolicyRes>('/api/priority/policy'), [])
  const feeds = useLoad(() => api.get<Feeds>('/api/priority/feeds'), [])
  const ssvc = useLoad(() => api.get<SsvcRow[]>('/api/priority/ssvc'), [])
  const [p, setP] = useState<Policy | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => { if (res.data) setP(res.data.policy) }, [res.data])

  const save = async (body: unknown, url = '/api/priority/policy', method: 'put' | 'post' = 'put') => {
    setBusy(true)
    setErr(null)
    try {
      const r = method === 'put' ? await api.put<PolicyRes>(url, body) : await api.post<PolicyRes>(url)
      setP(r.policy)
      toast('Política guardada. Los plazos se recalculan al instante.')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const refresh = async () => {
    setBusy(true)
    setErr(null)
    try {
      const r = await api.post<{ kev: number; epss: number; online: boolean }>('/api/priority/feeds/refresh')
      toast(r.online ? `Actualizado: ${r.kev} en KEV, ${r.epss} con EPSS` : 'Sin internet: se usó la copia local')
      feeds.reload()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const num = (v: string) => (v === '' ? 0 : Number(v))
  const upd = (fn: (q: Policy) => void) => setP((cur) => {
    if (!cur) return cur
    const next = structuredClone(cur)
    fn(next)
    return next
  })

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Priorización</h1>
          <p className="lead">
            BOSS combina métodos conocidos en capas, cada uno para lo que hace bien: CISA KEV dice qué ya se está
            explotando, EPSS estima qué es probable que se explote, CVSS mide la gravedad técnica, el inventario aporta
            el impacto en la misión y eBPF muestra si el código vulnerable de verdad se carga. El árbol SSVC de CISA junta
            todo en una acción con plazo.
          </p>
        </div>
      </div>

      <section className="panel stack">
        <h2>Cómo se calcula</h2>
        <ol className="stack" style={{ paddingLeft: 18, margin: 0, gap: 8 }}>
          <li><b>Explotación</b> (entrada SSVC): <i>activa</i> si la CVE está en el catálogo CISA KEV; <i>exploit probable</i> si
            EPSS ≥ {p ? `${(p.epss_poc_threshold * 100).toFixed(0)}%` : '…'}; si no, <i>ninguna</i>.</li>
          <li><b>Automatizable</b>: sí cuando el vector CVSS es AV:N/AC:L/PR:N/UI:N (por red, sin credenciales ni ayuda de un usuario).</li>
          <li><b>Impacto técnico</b>: total cuando CVSS marca confidencialidad e integridad altas (C:H/I:H).</li>
          <li><b>Misión y bienestar</b>: alto para un servicio esencial (Ley 21.663) en producción; medio si es esencial
            fuera de producción o está expuesta a internet; bajo en el resto.</li>
          <li><b>Árbol SSVC de CISA</b> → Track, Track*, Attend o Act.</li>
          <li><b>Ajuste eBPF</b> (aporte de BOSS): si el componente nunca se cargó en memoria, baja un nivel. Lo que está en
            KEV no baja de {p ? ACTION_LABEL[p.kev_min_action] : '…'}.</li>
          <li><b>Puntaje 0–100</b> para ordenar dentro de cada acción (Riesgo = probabilidad × impacto, como OWASP Risk
            Rating y NIST SP 800-30): <span className="mono">100 × severidad CVSS × amenaza (KEV/EPSS) × alcanzabilidad (eBPF) × activo</span>.</li>
          <li><b>Plazo</b> según la acción final, contado desde la detección real (o desde la reapertura).</li>
        </ol>
      </section>

      <section className="panel stack">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <h2>Fuentes de amenaza</h2>
          {canRefresh && <button className="btn small" disabled={busy} onClick={refresh}>Actualizar KEV y EPSS</button>}
        </div>
        {feeds.data && (
          <dl className="kv">
            <dt>CISA KEV</dt>
            <dd>Catálogo {feeds.data.kev_version ?? '—'} · {feeds.data.kev_count} CVE explotadas{feeds.data.kev_updated_online ? ' · descargado de CISA' : ' · copia incluida en BOSS'}</dd>
            <dt>FIRST EPSS</dt>
            <dd>Puntajes del {feeds.data.epss_date ?? feeds.data.epss_cache_date ?? '—'}{feeds.data.epss_online ? ' · consultados en api.first.org' : ' · caché incluida en BOSS'}</dd>
            {feeds.data.checked_at && <><dt>Última revisión</dt><dd>{fmtDate(feeds.data.checked_at)}</dd></>}
          </dl>
        )}
      </section>

      {err && <div className="error">{err}</div>}
      {p && (
        <section className="panel stack">
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <h2>Política de plazos y pesos</h2>
            {isAdmin ? (
              <div className="row">
                <ConfirmButton className="btn small" confirmText="Confirmar: restaurar" disabled={busy}
                  onConfirm={() => save(null, '/api/priority/policy/reset', 'post')}>Restaurar valores por defecto</ConfirmButton>
                <button className="btn primary small" disabled={busy} onClick={() => save(p)}>Guardar política</button>
              </div>
            ) : <span className="hint">Solo administración puede cambiarla.</span>}
          </div>
          <fieldset disabled={!isAdmin} className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
            <div className="policy-grid">
              {ACTIONS.map((a) => (
                <Field key={a} label={`Plazo ${ACTION_LABEL[a]} (días)`} hint={ACTION_HINT[a]}>
                  <input type="number" min={1} max={365} value={p.sla_days[a]}
                    onChange={(e) => upd((q) => { q.sla_days[a] = num(e.target.value) })} />
                </Field>
              ))}
              <Field label="Track y nunca cargado (días)" hint="Cuando eBPF no lo vio cargado">
                <input type="number" min={1} max={365} value={p.track_not_loaded_days}
                  onChange={(e) => upd((q) => { q.track_not_loaded_days = num(e.target.value) })} />
              </Field>
              <Field label="Umbral EPSS para 'exploit probable'" hint="Probabilidad de explotación a 30 días (0 a 1)">
                <input type="number" step={0.01} min={0.01} max={1} value={p.epss_poc_threshold}
                  onChange={(e) => upd((q) => { q.epss_poc_threshold = num(e.target.value) })} />
              </Field>
              <Field label="'Por vencer' cuando queda menos de" hint="Fracción del plazo (siempre en las últimas 24 h)">
                <input type="number" step={0.05} min={0} max={0.95} value={p.due_soon_fraction}
                  onChange={(e) => upd((q) => { q.due_soon_fraction = num(e.target.value) })} />
              </Field>
              <Field label="Acción mínima si está en KEV">
                <select value={p.kev_min_action} onChange={(e) => upd((q) => { q.kev_min_action = e.target.value as Action })}>
                  {ACTIONS.map((a) => <option key={a} value={a}>{ACTION_LABEL[a]}</option>)}
                </select>
              </Field>
              <label className="field" style={{ alignSelf: 'center' }}>
                <span><input type="checkbox" checked={p.reachability_adjust}
                  onChange={(e) => upd((q) => { q.reachability_adjust = e.target.checked })} /> Bajar un nivel si eBPF no lo vio cargado</span>
              </label>
            </div>
            <h3>Pesos del puntaje (0 a 1)</h3>
            <div className="policy-grid">
              {([
                ['Cargado en memoria', (q: Policy) => q.weights.runtime, 'cargado'],
                ['Sin dato eBPF', (q: Policy) => q.weights.runtime, 'sin_dato'],
                ['Nunca cargado', (q: Policy) => q.weights.runtime, 'no_cargado'],
                ['Servicio esencial', (q: Policy) => q.weights.essential, 'si'],
                ['Servicio no esencial', (q: Policy) => q.weights.essential, 'no'],
                ['Expuesta a internet', (q: Policy) => q.weights.internet, 'si'],
                ['Solo red interna', (q: Policy) => q.weights.internet, 'no'],
                ['Producción', (q: Policy) => q.weights.environment, 'produccion'],
                ['Staging', (q: Policy) => q.weights.environment, 'staging'],
                ['Desarrollo', (q: Policy) => q.weights.environment, 'desarrollo'],
                ['Amenaza: en KEV', (q: Policy) => q.weights.threat, 'kev'],
                ['Amenaza: base EPSS', (q: Policy) => q.weights.threat, 'epss_base'],
                ['Amenaza: sin EPSS', (q: Policy) => q.weights.threat, 'sin_epss'],
              ] as [string, (q: Policy) => Record<string, number>, string][]).map(([label, g, k]) => (
                <Field key={label} label={label}>
                  <input type="number" step={0.05} min={0} max={1} value={g(p)[k]}
                    onChange={(e) => upd((q) => { g(q)[k] = num(e.target.value) })} />
                </Field>
              ))}
            </div>
          </fieldset>
        </section>
      )}

      {ssvc.data && (
        <section className="panel stack">
          <h2>Árbol de decisión SSVC de CISA</h2>
          <p className="muted">Las 36 combinaciones oficiales (CERT/CC y CISA, versión 2.0.3) que usa BOSS.</p>
          <div className="tablewrap">
            <table className="ssvc">
              <thead><tr><th>Explotación</th><th>Automatizable</th><th>Impacto técnico</th><th>Misión</th><th>Acción</th></tr></thead>
              <tbody>
                {ssvc.data.map((r, i) => (
                  <tr key={i}>
                    <td>{SSVC_LABEL[r.exploitation]}</td><td>{SSVC_LABEL[r.automatable]}</td>
                    <td>{SSVC_LABEL[r.technical_impact]}</td><td>{SSVC_LABEL[r.mission]}</td>
                    <td><ActionBadge a={r.action} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  )
}
