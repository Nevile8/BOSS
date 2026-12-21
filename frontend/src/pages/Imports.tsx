import { useRef, useState, type DragEvent } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { useAuth } from '../auth'
import { Modal, fmtBytes, fmtDate, useLoad, useToast } from '../components/ui'
import { canEditInventory, type App, type ImportRecord, type SourceOption } from '../types'

export default function Imports() {
  const { user } = useAuth()
  const editable = canEditInventory(user)
  const history = useLoad(() => api.get<ImportRecord[]>('/api/imports'), [])
  const [detail, setDetail] = useState<ImportRecord | null>(null)

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Importar datos</h1>
          <p className="lead">
            Sube los exports de tus escáneres y los logs eBPF. BOSS los normaliza a CVE o GHSA y PURL, junta la misma
            vulnerabilidad aunque venga de varios escáneres y la cruza con lo que se ejecutó.
          </p>
        </div>
      </div>
      {editable ? <Uploader onDone={(imp) => { history.reload(); setDetail(imp) }} /> : (
        <div className="notice">Tu rol puede ver el historial, pero no importar archivos.</div>
      )}
      <section className="stack">
        <h2>Historial de importaciones</h2>
        <div className="tablewrap">
          <table>
            <thead><tr><th>Fecha</th><th>Tipo</th><th>Archivo</th><th>Resultado</th><th>Subido por</th></tr></thead>
            <tbody>
              {history.data?.map((i) => (
                <tr key={i.id} className="click" tabIndex={0} onClick={() => setDetail(i)}
                  onKeyDown={(e) => e.key === 'Enter' && setDetail(i)}>
                  <td className="mono">{fmtDate(i.created_at)}</td>
                  <td><span className={`badge ${i.kind === 'runtime' ? 'ess' : 'blue'}`}>{i.source_label}</span></td>
                  <td>
                    <span className="mono">{i.filename}</span>
                    <div className="sub mono">sha256 {i.sha256.slice(0, 12)}… · {fmtBytes(i.size_bytes)}{i.app ? ` · ${i.app}` : ''}</div>
                  </td>
                  <td>{summary(i)}</td>
                  <td>{i.uploaded_by}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {history.data?.length === 0 && <div className="empty">Todavía no se ha importado nada.</div>}
        </div>
      </section>
      {detail && <ImportDetail imp={detail} onClose={() => setDetail(null)} />}
    </>
  )
}

function summary(i: ImportRecord) {
  const s = i.stats
  if (i.kind === 'runtime') {
    const apps = Object.keys(s.apps ?? {}).length
    return `${(s.events ?? 0).toLocaleString('es-CL')} eventos · ${apps} apps`
  }
  const parts = [`${s.alerts ?? 0} alertas`, `${s.findings_new ?? 0} hallazgos nuevos`]
  if (s.findings_seen) parts.push(`${s.findings_seen} ya conocidos`)
  if (s.findings_closed) parts.push(`${s.findings_closed} cerrados por re-escaneo`)
  if (s.findings_reopened) parts.push(`${s.findings_reopened} reabiertos`)
  if (s.skipped) parts.push(`${s.skipped} sin app`)
  return parts.join(' · ')
}

function Uploader({ onDone }: { onDone: (imp: ImportRecord) => void }) {
  const toast = useToast()
  const sources = useLoad(() => api.get<SourceOption[]>('/api/imports/sources'), [])
  const apps = useLoad(() => api.get<App[]>('/api/apps'), [])
  const [source, setSource] = useState('auto')
  const [appId, setAppId] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [lock, setLock] = useState<File | null>(null)
  const [over, setOver] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const input = useRef<HTMLInputElement>(null)
  const needsApp = sources.data?.find((s) => s.key === source)?.needs_app ?? false

  const drop = (e: DragEvent) => {
    e.preventDefault()
    setOver(false)
    if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0])
  }
  const submit = async () => {
    if (!file) return setError('Elige un archivo')
    const fd = new FormData()
    fd.append('file', file)
    fd.append('source', source)
    if (appId) fd.append('app_id', appId)
    if (lock && source !== 'tetragon') fd.append('lockfile', lock)
    setBusy(true)
    setError(null)
    try {
      const imp = await api.post<ImportRecord>('/api/imports', fd)
      setFile(null)
      setLock(null)
      if (input.current) input.current.value = ''
      toast(`${imp.source_label} importado`)
      onDone(imp)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="panel stack">
      <div className="grid2">
        <label className="field">
          <span>Tipo de archivo</span>
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="auto">Detectar automáticamente</option>
            {sources.data?.map((s) => <option key={s.key} value={s.key}>{s.label}</option>)}
          </select>
        </label>
        <label className="field">
          <span>App {needsApp ? '(obligatoria para este formato)' : '(si el archivo no lo dice)'}</span>
          <select value={appId} onChange={(e) => setAppId(e.target.value)}>
            <option value="">{needsApp ? 'Elige la app…' : 'La que indique el archivo'}</option>
            {apps.data?.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
        </label>
      </div>
      <div className={`dropzone ${over ? 'over' : ''}`} onDragOver={(e) => { e.preventDefault(); setOver(true) }}
        onDragLeave={() => setOver(false)} onDrop={drop}>
        <p>{file ? <><b>{file.name}</b> · {fmtBytes(file.size)}</> : 'Arrastra aquí el archivo o elígelo'}</p>
        <p className="hint" style={{ margin: '6px 0 10px' }}>JSON de Trivy, Snyk, Dependabot, npm audit o pip-audit, o log JSONL de Tetragon (también .gz)</p>
        <input ref={input} type="file" accept=".json,.jsonl,.gz,application/json" aria-label="Archivo"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
      </div>
      {(source === 'npm-audit' || (source === 'auto' && file?.name.includes('npm'))) && (
        <label className="field">
          <span>package-lock.json (opcional)</span>
          <input type="file" accept=".json" onChange={(e) => setLock(e.target.files?.[0] ?? null)} />
          <small>npm audit no informa la versión instalada; el lockfile permite saberla.</small>
        </label>
      )}
      {error && <div className="error" role="alert">{error}</div>}
      <div className="row">
        <button className="btn primary" onClick={submit} disabled={busy || !file}>{busy ? 'Importando…' : 'Importar'}</button>
        <span className="hint">Se guarda el archivo original con su SHA-256 como evidencia.</span>
      </div>
    </section>
  )
}

function ImportDetail({ imp, onClose }: { imp: ImportRecord; onClose: () => void }) {
  const s = imp.stats
  const unmatched = Object.entries((imp.kind === 'runtime' ? s.unmatched_pods : s.unmatched) ?? {}) as [string, number][]
  return (
    <Modal title={`${imp.source_label} · ${imp.filename}`} onClose={onClose}
      footer={<>
        <a className="btn" href={`/api/imports/${imp.id}/original`}>Descargar original</a>
        <span className="spacer" />
        {imp.kind === 'scan' ? <Link className="btn primary" to="/hallazgos" onClick={onClose}>Ver hallazgos</Link>
          : <Link className="btn primary" to="/ejecucion" onClick={onClose}>Ver ejecución</Link>}
      </>}>
      <dl className="kv">
        <dt>Fecha</dt><dd>{fmtDate(imp.created_at)} por {imp.uploaded_by}</dd>
        <dt>SHA-256</dt><dd className="mono">{imp.sha256}</dd>
        <dt>Tamaño</dt><dd>{fmtBytes(imp.size_bytes)}</dd>
        {imp.app && <><dt>App</dt><dd>{imp.app}</dd></>}
        {imp.kind === 'scan' ? (
          <>
            <dt>Alertas leídas</dt><dd>{s.alerts}</dd>
            <dt>Hallazgos</dt><dd>{s.findings_new} nuevos y {s.findings_seen} que ya existían ({s.findings_total} en total)</dd>
            {(s.findings_closed > 0 || s.findings_reopened > 0) && (
              <><dt>Re-escaneo</dt><dd>{s.findings_closed ?? 0} cerrados porque ya no aparecen · {s.findings_reopened ?? 0} reabiertos porque volvieron</dd></>
            )}
            <dt>Apps</dt><dd>{(s.apps ?? []).join(', ') || '—'}</dd>
          </>
        ) : (
          <>
            <dt>Eventos</dt><dd>{(s.events ?? 0).toLocaleString('es-CL')}{s.bad_lines ? ` (${s.bad_lines} líneas ignoradas)` : ''}</dd>
            <dt>Ventana</dt><dd>{fmtDate(s.start)} a {fmtDate(s.end)}</dd>
          </>
        )}
      </dl>
      {imp.kind === 'runtime' && s.apps && (
        <div className="tablewrap">
          <table>
            <thead><tr><th>App</th><th>Eventos</th><th>Pods</th><th>Cargados</th><th>No cargados</th><th>Sin dato</th></tr></thead>
            <tbody>
              {Object.entries(s.apps as Record<string, any>).map(([name, a]) => (
                <tr key={name}><td className="mono">{name}</td><td>{a.events}</td><td>{a.pods}</td><td>{a.cargado}</td><td>{a.no_cargado}</td><td>{a.sin_dato}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {unmatched.length > 0 && (
        <div className="notice">
          <b>{imp.kind === 'runtime' ? 'Pods sin app en el inventario' : 'Proyectos sin app en el inventario'}:</b>{' '}
          {unmatched.map(([k, n]) => `${k} (${n})`).join(', ')}. Agrega la app o su workload/imagen en el inventario y vuelve a importar.
        </div>
      )}
      {s.errors?.length > 0 && <div className="error">{(s.errors as string[]).join(' · ')}</div>}
    </Modal>
  )
}
