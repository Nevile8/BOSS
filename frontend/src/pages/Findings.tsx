import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, qs } from '../api'
import { Modal, RtBadge, SevBadge, fmtDate, useLoad } from '../components/ui'
import { RT_LABEL, SEV_LABEL, type App, type Finding, type FindingDetail, type FindingStats } from '../types'

const PAGE = 50

export default function Findings() {
  const [q, setQ] = useState('')
  const [search] = useSearchParams()
  const [appId, setAppId] = useState(search.get('app') ?? '')
  const [severity, setSeverity] = useState('')
  const [runtime, setRuntime] = useState('')
  const [essential, setEssential] = useState('')
  const [source, setSource] = useState('')
  const [sort, setSort] = useState('prioridad')
  const [page, setPage] = useState(0)
  const [open, setOpen] = useState<number | null>(null)

  const params = { q, app_id: appId, severity, runtime, essential, source, sort }
  const list = useLoad(
    () => api.get<{ total: number; items: Finding[] }>(`/api/findings${qs({ ...params, limit: PAGE, offset: page * PAGE })}`),
    [q, appId, severity, runtime, essential, source, sort, page],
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
            Alertas de todos los escáneres agrupadas por vulnerabilidad, componente y app, y cruzadas con lo que eBPF vio
            cargado en memoria. Primero aparece lo que está cargado en un servicio esencial.
          </p>
        </div>
        <Link className="btn" to="/importar">Importar datos</Link>
      </div>

      {s && (
        <div className="funnel">
          <div><span className="label">Alertas recibidas</span><strong>{s.alerts}</strong>
            <small>{Object.entries(s.by_source).map(([k, v]) => `${k} ${v}`).join(' · ') || 'sin importaciones'}</small></div>
          <div><span className="label">Hallazgos únicos</span><strong>{s.findings}</strong><small>{s.advisories} vulnerabilidades distintas</small></div>
          <div><span className="label">Cargados en memoria</span><strong>{s.by_runtime.cargado}</strong><small>eBPF los vio abiertos</small></div>
          <div className="hot"><span className="label">Cargados en servicio esencial</span><strong>{s.loaded_in_essential}</strong><small>atender primero</small></div>
          <div><span className="label">Nunca cargados</span><strong>{s.by_runtime.no_cargado}</strong><small>{s.by_runtime.sin_dato} sin dato</small></div>
        </div>
      )}

      <div className="filters" role="search">
        <input type="search" placeholder="CVE, GHSA, paquete o app" value={q} onChange={(e) => set(setQ)(e.target.value)}
          style={{ flex: '1 1 220px' }} aria-label="Buscar" />
        <select value={appId} onChange={(e) => set(setAppId)(e.target.value)} aria-label="App">
          <option value="">Todas las apps</option>
          {apps.data?.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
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
          <option value="severidad">Orden: severidad</option>
          <option value="reciente">Orden: más recientes</option>
          <option value="app">Orden: app</option>
        </select>
      </div>

      {list.error && <div className="error">{list.error}</div>}
      <div className="tablewrap">
        <table>
          <thead><tr><th>Severidad</th><th>Vulnerabilidad</th><th>Componente</th><th>App</th><th>Ejecución (eBPF)</th><th>Escáneres</th></tr></thead>
          <tbody>
            {list.data?.items.map((f) => (
              <tr key={f.id} className="click" tabIndex={0} onClick={() => setOpen(f.id)} onKeyDown={(e) => e.key === 'Enter' && setOpen(f.id)}>
                <td><SevBadge s={f.advisory.severity} cvss={f.advisory.cvss} /></td>
                <td style={{ maxWidth: 380 }}>
                  <div className="mono">{f.advisory.id}</div>
                  {f.advisory.title && <div className="sub">{f.advisory.title}</div>}
                </td>
                <td><span className="mono">{f.component.name}@{f.component.version || '?'}</span><div className="sub">{f.component.ecosystem}{f.fixed_version ? ` · corrige ${f.fixed_version}` : ''}</div></td>
                <td>
                  <div className="row" style={{ gap: 6 }}><span className="mono">{f.app.name}</span>{f.app.essential && <span className="badge ess">ESENCIAL</span>}</div>
                  <div className="sub">{f.app.service_name}</div>
                </td>
                <td><RtBadge s={f.runtime_status} />{f.runtime_first_seen && <div className="sub">desde {fmtDate(f.runtime_first_seen)}</div>}</td>
                <td>{f.sources.join(', ')}<div className="sub">{f.alert_count} {f.alert_count === 1 ? 'alerta' : 'alertas'}</div></td>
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
      {open && <FindingModal id={open} onClose={() => setOpen(null)} />}
    </>
  )
}

function FindingModal({ id, onClose }: { id: number; onClose: () => void }) {
  const { data: f, error } = useLoad(() => api.get<FindingDetail>(`/api/findings/${id}`), [id])
  return (
    <Modal title={f ? f.advisory.id : 'Hallazgo'} onClose={onClose}>
      {error && <div className="error">{error}</div>}
      {f && (
        <div className="stack" style={{ gap: 18 }}>
          <div className="row"><SevBadge s={f.advisory.severity} cvss={f.advisory.cvss} /><RtBadge s={f.runtime_status} /></div>
          {f.advisory.title && <p><b>{f.advisory.title}</b></p>}
          <dl className="kv">
            <dt>App</dt><dd>{f.app.name} · {f.app.service_name}{f.app.essential ? ' (servicio esencial)' : ''} · dueño {f.app.owner_name ?? 'sin asignar'}</dd>
            <dt>Componente</dt><dd className="mono">{f.component.purl}</dd>
            <dt>Corrige en</dt><dd>{f.fixed_version ?? '—'}</dd>
            <dt>Identificadores</dt><dd className="mono">{f.advisory.aliases.join(', ')}</dd>
            {f.advisory.cvss_vector && <><dt>Vector CVSS</dt><dd className="mono">{f.advisory.cvss_vector}</dd></>}
            <dt>Detectado</dt><dd>{fmtDate(f.first_seen_at)} · visto por última vez {fmtDate(f.last_seen_at)}</dd>
            {f.advisory.url && <><dt>Referencia</dt><dd><a href={f.advisory.url} target="_blank" rel="noreferrer">{f.advisory.url}</a></dd></>}
            {f.advisory.enriched_from && <><dt>Severidad</dt><dd>Completada con {f.advisory.enriched_from}</dd></>}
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
