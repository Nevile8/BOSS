import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, qs } from '../api'
import { useAuth } from '../auth'
import { DecisionCard, DecisionForm } from '../components/Decisions'
import {
  ActionBadge, KevBadge, Modal, RtBadge, SevBadge, SlaBadge, StatusBadge, fmtDate, useLoad, useToast,
} from '../components/ui'
import {
  ACTIONS, ACTION_HINT, ACTION_LABEL, RT_LABEL, SEV_LABEL, SLA_LABEL, SSVC_LABEL, STATUS_LABEL, STATUS_NEEDS_NOTE,
  type App, type Decision, type Finding, type FindingDetail, type FindingStats, type FindingStatus,
} from '../types'

const PAGE = 50
const pct = (x: number | null | undefined, d = 1) => (x === null || x === undefined ? '—' : `${(x * 100).toFixed(d)}%`)

export default function Findings() {
  const [search] = useSearchParams()
  const [q, setQ] = useState('')
  const [appId, setAppId] = useState(search.get('app') ?? '')
  const [action, setAction] = useState(search.get('accion') ?? '')
  const [sla, setSla] = useState(search.get('plazo') ?? '')
  const [estado, setEstado] = useState(search.get('estado') ?? 'activos')
  const [kev, setKev] = useState(search.get('kev') ?? '')
  const [severity, setSeverity] = useState('')
  const [runtime, setRuntime] = useState('')
  const [essential, setEssential] = useState('')
  const [source, setSource] = useState('')
  const [sort, setSort] = useState('prioridad')
  const [page, setPage] = useState(0)
  const [open, setOpen] = useState<number | null>(null)

  const params = { q, app_id: appId, action, sla, estado, kev, severity, runtime, essential, source, sort }
  const list = useLoad(
    () => api.get<{ total: number; items: Finding[] }>(`/api/findings${qs({ ...params, limit: PAGE, offset: page * PAGE })}`),
    [q, appId, action, sla, estado, kev, severity, runtime, essential, source, sort, page],
  )
  const stats = useLoad(() => api.get<FindingStats>('/api/findings/stats'), [])
  const apps = useLoad(() => api.get<App[]>('/api/apps'), [])
  const set = (fn: (v: string) => void) => (v: string) => { fn(v); setPage(0) }
  const s = stats.data
  const pages = list.data ? Math.ceil(list.data.total / PAGE) : 0

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Hallazgos</h1>
          <p className="lead">
            Ordenados por la acción que recomienda el árbol SSVC de CISA (explotación según CISA KEV y EPSS, impacto
            técnico según CVSS, y misión según el inventario), ajustada con lo que eBPF vio cargado en memoria.{' '}
            <Link to="/priorizacion">Cómo se calcula</Link>.
          </p>
        </div>
        <Link className="btn" to="/importar">Importar datos</Link>
      </div>

      {s && (
        <div className="actions-strip" role="group" aria-label="Filtrar por acción">
          {ACTIONS.map((a) => (
            <button key={a} className={action === a ? 'on' : ''} onClick={() => set(setAction)(action === a ? '' : a)}>
              <ActionBadge a={a} />
              <strong>{s.by_action[a]}</strong>
              <small>{ACTION_HINT[a]}</small>
            </button>
          ))}
          <button className={sla === 'vencido' ? 'on' : ''} onClick={() => set(setSla)(sla === 'vencido' ? '' : 'vencido')}>
            <span className="sla vencido">Plazo vencido</span>
            <strong>{s.by_sla.vencido ?? 0}</strong>
            <small>{s.by_sla.por_vencer ?? 0} por vencer</small>
          </button>
          <button className={kev === 'true' ? 'on' : ''} onClick={() => set(setKev)(kev === 'true' ? '' : 'true')}>
            <span><KevBadge /></span>
            <strong>{s.kev_open}</strong>
            <small>con explotación confirmada por CISA</small>
          </button>
        </div>
      )}

      <div className="filters" role="search">
        <input type="search" placeholder="CVE, GHSA, paquete o app" value={q} onChange={(e) => set(setQ)(e.target.value)}
          style={{ flex: '1 1 200px' }} aria-label="Buscar" />
        <select value={estado} onChange={(e) => set(setEstado)(e.target.value)} aria-label="Estado">
          <option value="activos">Activos (abiertos y atendidos)</option>
          <option value="abiertos">Solo abiertos</option>
          <option value="atendidos">Mitigados o riesgo aceptado</option>
          <option value="cerrados">Cerrados</option>
          <option value="">Todos los estados</option>
          {Object.entries(STATUS_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select value={appId} onChange={(e) => set(setAppId)(e.target.value)} aria-label="App">
          <option value="">Todas las apps</option>
          {apps.data?.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
        </select>
        <select value={sla} onChange={(e) => set(setSla)(e.target.value)} aria-label="Plazo">
          <option value="">Todo plazo</option>
          {Object.entries(SLA_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select value={severity} onChange={(e) => set(setSeverity)(e.target.value)} aria-label="Severidad">
          <option value="">Toda severidad</option>
          {Object.entries(SEV_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select value={runtime} onChange={(e) => set(setRuntime)(e.target.value)} aria-label="Ejecución">
          <option value="">Toda ejecución</option>
          {Object.entries(RT_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select value={essential} onChange={(e) => set(setEssential)(e.target.value)} aria-label="Servicio">
          <option value="">Todo servicio</option>
          <option value="true">Solo esenciales</option>
          <option value="false">No esenciales</option>
        </select>
        <select value={source} onChange={(e) => set(setSource)(e.target.value)} aria-label="Escáner">
          <option value="">Todo escáner</option>
          {['Trivy', 'Snyk', 'Dependabot', 'npm audit', 'pip-audit'].map((x) => <option key={x}>{x}</option>)}
        </select>
        <select value={sort} onChange={(e) => set(setSort)(e.target.value)} aria-label="Orden">
          <option value="prioridad">Orden: prioridad</option>
          <option value="plazo">Orden: vence antes</option>
          <option value="severidad">Orden: severidad CVSS</option>
          <option value="reciente">Orden: más recientes</option>
          <option value="app">Orden: app</option>
        </select>
      </div>

      {list.error && <div className="error">{list.error}</div>}
      <div className="tablewrap">
        <table>
          <thead><tr><th>Prioridad</th><th>Vulnerabilidad</th><th>Componente</th><th>App</th><th>Ejecución (eBPF)</th><th>Plazo</th><th>Estado</th></tr></thead>
          <tbody>
            {list.data?.items.map((f) => (
              <tr key={f.id} className="click" tabIndex={0} onClick={() => setOpen(f.id)} onKeyDown={(e) => e.key === 'Enter' && setOpen(f.id)}>
                <td><ActionBadge a={f.assessment.action} score={f.assessment.score} /></td>
                <td style={{ maxWidth: 360 }}>
                  <div className="row" style={{ gap: 6 }}>
                    <span className="mono">{f.advisory.id}</span>
                    {f.advisory.kev && <KevBadge />}
                  </div>
                  <div className="sub">
                    <SevBadge s={f.advisory.severity} cvss={f.advisory.cvss} />{' '}
                    EPSS {pct(f.advisory.epss)} · {f.sources.join(', ')}
                  </div>
                </td>
                <td><span className="mono">{f.component.name}@{f.component.version || '?'}</span><div className="sub">{f.component.ecosystem}{f.fixed_version ? ` · corrige ${f.fixed_version}` : ''}</div></td>
                <td>
                  <div className="row" style={{ gap: 6 }}><span className="mono">{f.app.name}</span>{f.app.essential && <span className="badge ess">ESENCIAL</span>}</div>
                  <div className="sub">{f.app.service_name}</div>
                </td>
                <td><RtBadge s={f.runtime_status} /></td>
                <td><SlaBadge s={f.assessment.sla_state} h={f.assessment.remaining_hours} /></td>
                <td><StatusBadge s={f.status} /></td>
              </tr>
            ))}
          </tbody>
        </table>
        {list.data?.total === 0 && (
          <div className="empty">No hay hallazgos con estos filtros. <Link to="/importar">Importa un export</Link> para empezar.</div>
        )}
      </div>
      {list.data && list.data.total > 0 && (
        <div className="pager">
          <span className="hint">{list.data.total} hallazgos · página {page + 1} de {pages}</span>
          <button className="btn small" disabled={page === 0} onClick={() => setPage(page - 1)}>Anterior</button>
          <button className="btn small" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Siguiente</button>
        </div>
      )}
      {open && <FindingModal id={open} onClose={() => setOpen(null)} onChanged={() => { list.reload(); stats.reload() }} />}
    </>
  )
}

function FindingModal({ id, onClose, onChanged }: { id: number; onClose: () => void; onChanged: () => void }) {
  const { user } = useAuth()
  const { data, error, reload } = useLoad(() => api.get<FindingDetail>(`/api/findings/${id}`), [id])
  const decisions = useLoad(() => api.get<Decision[]>(`/api/decisions?finding_id=${id}`), [id])
  const [updated, setUpdated] = useState<FindingDetail | null>(null)
  const f = updated && updated.id === id ? updated : data
  const refresh = () => { setUpdated(null); reload(); decisions.reload(); onChanged() }
  const canDecide = !!f && !!user && (user.role === 'admin' || user.role === 'analista' ||
    (user.role === 'dueno_app' && f.app.owner_name === user.name)) && !['parchado', 'cerrado'].includes(f.status)
  return (
    <Modal title={f ? f.advisory.id : 'Hallazgo'} onClose={onClose}>
      {error && <div className="error">{error}</div>}
      {f && (
        <div className="stack" style={{ gap: 18 }}>
          <div className="row">
            <ActionBadge a={f.assessment.action} score={f.assessment.score} />
            {f.advisory.kev && <KevBadge />}
            <SevBadge s={f.advisory.severity} cvss={f.advisory.cvss} />
            <RtBadge s={f.runtime_status} />
            <StatusBadge s={f.status} />
          </div>
          {f.advisory.title && <p><b>{f.advisory.title}</b></p>}
          <Why f={f} />
          <section className="stack">
            <h3>Decisiones</h3>
            {decisions.data?.length === 0 && <p className="muted">Todavía no hay decisiones sobre este hallazgo.</p>}
            {decisions.data?.map((d) => <DecisionCard key={d.id} d={d} showEvidence onChange={refresh} />)}
            {canDecide && <DecisionForm f={f} onDone={refresh} />}
          </section>
          <Lifecycle f={f} onChange={(d) => { setUpdated(d); decisions.reload(); onChanged() }} />
          <dl className="kv">
            <dt>App</dt><dd>{f.app.name} · {f.app.service_name}{f.app.essential ? ' (servicio esencial)' : ''} · dueño {f.app.owner_name ?? 'sin asignar'}</dd>
            <dt>Componente</dt><dd className="mono">{f.component.purl}</dd>
            <dt>Corrige en</dt><dd>{f.fixed_version ?? '—'}</dd>
            <dt>Identificadores</dt><dd className="mono">{f.advisory.aliases.join(', ')}</dd>
            {f.advisory.cvss_vector && <><dt>Vector CVSS</dt><dd className="mono">{f.advisory.cvss_vector}</dd></>}
            <dt>Detectado</dt><dd>{fmtDate(f.first_seen_at)} · visto por última vez {fmtDate(f.last_seen_at)}</dd>
            <dt>Escáneres</dt><dd>{f.sources.join(', ')}{f.active_sources.length < f.sources.length && ` · aún lo reportan: ${f.active_sources.join(', ') || 'ninguno'}`}</dd>
            {f.advisory.url && <><dt>Referencia</dt><dd><a href={f.advisory.url} target="_blank" rel="noreferrer">{f.advisory.url}</a></dd></>}
          </dl>
          <section className="stack">
            <h3>Ejecución (eBPF)</h3>
            <p className="muted">{f.runtime_note}</p>
            {f.runtime_path && <p className="mono hint">{f.runtime_path} · primera carga {fmtDate(f.runtime_first_seen)}</p>}
            {f.runtime_event && (
              <details><summary>Ver el evento eBPF que lo prueba</summary><pre className="json">{JSON.stringify(f.runtime_event, null, 2)}</pre></details>
            )}
          </section>
          <section className="stack">
            <h3>Historia</h3>
            <ol className="timeline">
              {f.events.map((e) => (
                <li key={e.id}>
                  <time>{fmtDate(e.ts)}</time>
                  <div>
                    {e.kind === 'detectado' ? 'Detectado' : e.kind === 'reescaneo' ? 'Re-escaneo' : 'Cambio de estado'}
                    {e.to_status && e.kind !== 'detectado' && <> → <StatusBadge s={e.to_status} /></>}
                    <span className="hint"> · {e.actor}</span>
                    {e.note && <div className="note">{e.note}</div>}
                  </div>
                </li>
              ))}
            </ol>
          </section>
          <section className="stack">
            <h3>Alertas de escáneres ({f.alerts.length})</h3>
            <div className="tablewrap">
              <table>
                <thead><tr><th>Escáner</th><th>Id del escáner</th><th>Severidad</th><th>Ruta</th></tr></thead>
                <tbody>
                  {f.alerts.map((a) => (
                    <tr key={a.id}>
                      <td>{a.source}</td>
                      <td className="mono">{a.source_id ?? '—'}</td>
                      <td><SevBadge s={a.severity} cvss={a.cvss} /></td>
                      <td className="mono hint" style={{ wordBreak: 'break-all' }}>{a.path ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </Modal>
  )
}

function Why({ f }: { f: FindingDetail }) {
  const a = f.assessment
  const adv = f.advisory
  return (
    <section className="stack">
      <h3>Por qué esta prioridad</h3>
      <div className="why">
        <div>
          <span className="label">Explotación</span>
          <b>{SSVC_LABEL[a.exploitation]}</b>
          <small>
            {adv.kev ? `KEV desde ${adv.kev_added}${adv.kev_ransomware ? ' · ransomware' : ''}` : 'No está en CISA KEV'}
            {' · '}EPSS {pct(adv.epss, 2)}{adv.epss_percentile !== null && ` (percentil ${pct(adv.epss_percentile, 0)})`}
          </small>
        </div>
        <div>
          <span className="label">Automatizable</span>
          <b>{SSVC_LABEL[a.automatable]}</b>
          <small>{a.vector_estimated ? 'Sin vector CVSS: se asume No' : 'Por red, sin credenciales ni ayuda del usuario'}</small>
        </div>
        <div>
          <span className="label">Impacto técnico</span>
          <b>{SSVC_LABEL[a.technical_impact]}</b>
          <small>{a.vector_estimated ? 'Estimado desde el puntaje CVSS' : 'Confidencialidad e integridad altas en CVSS'}</small>
        </div>
        <div>
          <span className="label">Misión y bienestar</span>
          <b>{SSVC_LABEL[a.mission]}</b>
          <small>{f.app.essential ? 'Servicio esencial' : 'Servicio no esencial'} · {f.app.service_name}</small>
        </div>
        <div>
          <span className="label">Decisión</span>
          <b>SSVC {ACTION_LABEL[a.ssvc_action]}{a.action !== a.ssvc_action && ` → ${ACTION_LABEL[a.action]}`}</b>
          <small>{a.adjusted ?? 'Sin ajuste por eBPF'}</small>
        </div>
        <div>
          <span className="label">Plazo ({a.sla_days} {a.sla_days === 1 ? 'día' : 'días'})</span>
          <b><SlaBadge s={a.sla_state} h={a.remaining_hours} /></b>
          <small>Vence {fmtDate(a.due_at)}</small>
        </div>
      </div>
      <div className="formula" title="Riesgo = probabilidad × impacto">
        Puntaje {a.score} = 100 × severidad {a.factors.severidad} × amenaza {a.factors.amenaza} × alcanzabilidad{' '}
        {a.factors.alcanzabilidad} × activo {a.factors.activo}
      </div>
      <ul className="reasons">
        {a.reasons.map((r) => <li key={r}>{r}</li>)}
      </ul>
    </section>
  )
}

function Lifecycle({ f, onChange }: { f: FindingDetail; onChange: (d: FindingDetail) => void }) {
  const toast = useToast()
  const [target, setTarget] = useState<FindingStatus | null>(null)
  const [note, setNote] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  if (f.allowed_status.length === 0) return null
  const submit = async () => {
    if (!target) return
    setBusy(true)
    setErr(null)
    try {
      const d = await api.post<FindingDetail>(`/api/findings/${f.id}/status`, { status: target, note: note || null })
      toast(`Estado: ${STATUS_LABEL[target]}`)
      setTarget(null)
      setNote('')
      onChange(d)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <section className="stack">
      <h3>Cambiar estado</h3>
      <p className="hint" style={{ margin: 0 }}>Mitigar o aceptar el riesgo se registran como decisión con aprobación.</p>
      <div className="row" style={{ flexWrap: 'wrap', gap: 8 }}>
        {f.allowed_status.map((s) => (
          <button key={s} className={`btn small ${target === s ? 'primary' : ''}`} onClick={() => setTarget(target === s ? null : s)}>
            {STATUS_LABEL[s]}
          </button>
        ))}
      </div>
      {target && (
        <div className="stack" style={{ gap: 8 }}>
          <textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000}
            placeholder={STATUS_NEEDS_NOTE.includes(target) ? 'Motivo (obligatorio)' : 'Nota (opcional)'} aria-label="Motivo" />
          {err && <div className="error">{err}</div>}
          <div className="row">
            <button className="btn primary small" disabled={busy || (STATUS_NEEDS_NOTE.includes(target) && !note.trim())} onClick={submit}>
              Pasar a {STATUS_LABEL[target]}
            </button>
            <span className="hint">Queda en la historia del hallazgo y en el registro de auditoría.</span>
          </div>
        </div>
      )}
    </section>
  )
}
