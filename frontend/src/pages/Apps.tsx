import { useRef, useState, type FormEvent } from 'react'
import { api, qs } from '../api'
import { useAuth } from '../auth'
import { ConfirmButton, Field, Modal, fmtDate, useLoad, useToast } from '../components/ui'
import {
  ENV_LABEL, canEditInventory,
  type App, type AppInput, type CsvImportResult, type Environment, type Service, type UserBrief,
} from '../types'

const blank = (serviceId: number): AppInput => ({
  name: '', description: null, service_id: serviceId, owner_id: null, team: null, environment: 'produccion',
  language: null, version: null, repository: null, k8s_namespace: null, k8s_workload: null, image_repository: null,
  internet_facing: false,
})

const toInput = (a: App): AppInput => ({
  name: a.name, description: a.description, service_id: a.service.id, owner_id: a.owner?.id ?? null, team: a.team,
  environment: a.environment, language: a.language, version: a.version, repository: a.repository,
  k8s_namespace: a.k8s_namespace, k8s_workload: a.k8s_workload, image_repository: a.image_repository,
  internet_facing: a.internet_facing,
})

export default function Apps() {
  const { user } = useAuth()
  const toast = useToast()
  const editable = canEditInventory(user)
  const [q, setQ] = useState('')
  const [serviceId, setServiceId] = useState('')
  const [essential, setEssential] = useState('')
  const [env, setEnv] = useState('')
  const [editing, setEditing] = useState<App | 'new' | null>(null)
  const [importing, setImporting] = useState(false)

  const apps = useLoad(
    () => api.get<App[]>(`/api/apps${qs({ q, service_id: serviceId, essential, environment: env })}`),
    [q, serviceId, essential, env],
  )
  const services = useLoad(() => api.get<Service[]>('/api/services'), [])
  const owners = useLoad(() => api.get<UserBrief[]>('/api/users/brief'), [])

  const done = (msg: string) => {
    setEditing(null)
    setImporting(false)
    apps.reload()
    services.reload()
    toast(msg)
  }

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Aplicaciones</h1>
          <p className="lead">
            Cada app pertenece a un servicio y tiene un dueño. BOSS usa esto para asignar hallazgos, calcular plazos y
            saber qué está en un servicio esencial.
          </p>
        </div>
        <div className="row">
          <a className="btn" href="/api/apps/export.csv">Exportar CSV</a>
          {editable && <button className="btn" onClick={() => setImporting(true)}>Importar CSV</button>}
          {editable && (
            <button className="btn primary" disabled={!services.data?.length} onClick={() => setEditing('new')}
              title={services.data?.length ? undefined : 'Primero crea un servicio'}>
              Nueva app
            </button>
          )}
        </div>
      </div>

      <div className="filters" role="search">
        <input type="search" placeholder="Buscar por app, equipo o servicio" value={q} onChange={(e) => setQ(e.target.value)}
          style={{ flex: '1 1 260px' }} aria-label="Buscar" />
        <select value={serviceId} onChange={(e) => setServiceId(e.target.value)} aria-label="Servicio">
          <option value="">Todos los servicios</option>
          {services.data?.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
        </select>
        <select value={essential} onChange={(e) => setEssential(e.target.value)} aria-label="Criticidad">
          <option value="">Esenciales y no esenciales</option>
          <option value="true">Solo servicios esenciales</option>
          <option value="false">Solo no esenciales</option>
        </select>
        <select value={env} onChange={(e) => setEnv(e.target.value)} aria-label="Ambiente">
          <option value="">Todos los ambientes</option>
          {Object.entries(ENV_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
      </div>

      {apps.error && <div className="error">{apps.error}</div>}
      <div className="tablewrap">
        <table>
          <thead>
            <tr><th>App</th><th>Servicio</th><th>Dueño</th><th>Ambiente</th><th>Tecnología</th><th>Exposición</th></tr>
          </thead>
          <tbody>
            {apps.data?.map((a) => (
              <tr key={a.id} className="click" tabIndex={0} onClick={() => setEditing(a)}
                onKeyDown={(e) => e.key === 'Enter' && setEditing(a)}>
                <td><b className="mono">{a.name}</b>{a.description && <div className="sub">{a.description}</div>}</td>
                <td>
                  <div className="row" style={{ gap: 6 }}>
                    {a.service.name}{a.essential && <span className="badge ess">ESENCIAL</span>}
                  </div>
                </td>
                <td>
                  {a.owner ? a.owner.name : <span className="badge amber">Sin dueño</span>}
                  {a.team && <div className="sub">{a.team}</div>}
                </td>
                <td>{ENV_LABEL[a.environment]}</td>
                <td>{a.language ?? '—'}{a.version && <div className="sub mono">{a.version}</div>}</td>
                <td>{a.internet_facing ? <span className="badge blue">Internet</span> : <span className="badge gray">Interna</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {apps.data && apps.data.length === 0 && <div className="empty">No hay apps que coincidan.</div>}
      </div>
      {apps.data && <p className="hint">{apps.data.length} apps</p>}

      {editing && services.data && (
        <AppForm app={editing === 'new' ? null : editing} services={services.data} owners={owners.data ?? []}
          readOnly={!editable} onClose={() => setEditing(null)} onSaved={done} />
      )}
      {importing && <ImportCsv onClose={() => setImporting(false)} onDone={done} />}
    </>
  )
}

function AppForm({ app, services, owners, readOnly, onClose, onSaved }: {
  app: App | null
  services: Service[]
  owners: UserBrief[]
  readOnly: boolean
  onClose: () => void
  onSaved: (msg: string) => void
}) {
  const [v, setV] = useState<AppInput>(app ? toInput(app) : blank(services[0].id))
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const set = <K extends keyof AppInput>(k: K, val: AppInput[K]) => setV((x) => ({ ...x, [k]: val }))
  const text = (k: keyof AppInput) => ({
    value: (v[k] as string | null) ?? '',
    onChange: (e: { target: { value: string } }) => set(k, (e.target.value || null) as never),
    disabled: readOnly,
  })

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      if (app) await api.put(`/api/apps/${app.id}`, v)
      else await api.post('/api/apps', v)
      onSaved(app ? 'App actualizada' : 'App creada')
    } catch (err) {
      setError((err as Error).message)
      setBusy(false)
    }
  }
  const remove = async () => {
    try {
      await api.del(`/api/apps/${app!.id}`)
      onSaved('App eliminada')
    } catch (err) {
      setError((err as Error).message)
    }
  }
  const owner = owners.find((o) => o.id === v.owner_id)

  return (
    <Modal title={app ? app.name : 'Nueva app'} onClose={onClose}
      footer={readOnly ? <button className="btn" onClick={onClose}>Cerrar</button> : (
        <>
          {app && <ConfirmButton confirmText="Confirmar: eliminar" onConfirm={remove}>Eliminar</ConfirmButton>}
          <span className="spacer" />
          <button className="btn" onClick={onClose}>Cancelar</button>
          <button className="btn primary" form="appform" disabled={busy}>{busy ? 'Guardando…' : 'Guardar'}</button>
        </>
      )}>
      <form id="appform" className="stack" onSubmit={submit}>
        {error && <div className="error" role="alert">{error}</div>}
        {readOnly && <div className="notice">Tu rol puede ver el inventario, pero no modificarlo.</div>}
        <div className="grid2">
          <Field label="Nombre" hint="Como aparece en los escáneres y en Kubernetes, p. ej. pagos-api">
            <input required {...text('name')} value={v.name} />
          </Field>
          <Field label="Servicio">
            <select value={v.service_id} disabled={readOnly} onChange={(e) => set('service_id', Number(e.target.value))}>
              {services.map((s) => <option key={s.id} value={s.id}>{s.name}{s.essential ? ' (esencial)' : ''}</option>)}
            </select>
          </Field>
          <Field label="Dueño" hint="Recibe los hallazgos de esta app">
            <select value={v.owner_id ?? ''} disabled={readOnly}
              onChange={(e) => {
                const id = e.target.value ? Number(e.target.value) : null
                const o = owners.find((x) => x.id === id)
                setV((x) => ({ ...x, owner_id: id, team: x.team ?? o?.team ?? null }))
              }}>
              <option value="">Sin dueño</option>
              {owners.map((o) => <option key={o.id} value={o.id}>{o.name}{o.team ? ` · ${o.team}` : ''}</option>)}
            </select>
          </Field>
          <Field label="Equipo"><input {...text('team')} placeholder={owner?.team ?? ''} /></Field>
          <Field label="Ambiente">
            <select value={v.environment} disabled={readOnly} onChange={(e) => set('environment', e.target.value as Environment)}>
              {Object.entries(ENV_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select>
          </Field>
          <Field label="Namespace de Kubernetes" hint="Para cruzar con los eventos eBPF">
            <input {...text('k8s_namespace')} />
          </Field>
          <Field label="Workload de Kubernetes" hint="Si difiere del nombre (Deployment, CronJob…)">
            <input {...text('k8s_workload')} />
          </Field>
          <Field label="Imagen de contenedor" hint="Sin etiqueta, p. ej. registry/org/app">
            <input {...text('image_repository')} />
          </Field>
          <Field label="Lenguaje"><input {...text('language')} placeholder="java, node, python, go…" /></Field>
          <Field label="Versión"><input {...text('version')} /></Field>
        </div>
        <Field label="Repositorio"><input type="url" {...text('repository')} placeholder="https://github.com/…" /></Field>
        <Field label="Descripción"><textarea {...text('description')} /></Field>
        <label className="check">
          <input type="checkbox" checked={v.internet_facing} disabled={readOnly}
            onChange={(e) => set('internet_facing', e.target.checked)} />
          Expuesta a internet
        </label>
        {app && <p className="hint">Última modificación: {fmtDate(app.updated_at)}</p>}
      </form>
    </Modal>
  )
}

function ImportCsv({ onClose, onDone }: { onClose: () => void; onDone: (msg: string) => void }) {
  const file = useRef<HTMLInputElement>(null)
  const [result, setResult] = useState<CsvImportResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const upload = async () => {
    const f = file.current?.files?.[0]
    if (!f) return setError('Elige un archivo CSV')
    const fd = new FormData()
    fd.append('file', f)
    setBusy(true)
    setError(null)
    try {
      setResult(await api.post<CsvImportResult>('/api/apps/import', fd))
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title="Importar apps desde CSV" onClose={onClose}
      footer={result
        ? <button className="btn primary" onClick={() => onDone(`${result.created} creadas, ${result.updated} actualizadas`)}>Listo</button>
        : <><button className="btn" onClick={onClose}>Cancelar</button>
          <button className="btn primary" onClick={upload} disabled={busy}>{busy ? 'Importando…' : 'Importar'}</button></>}>
      <p>
        Columnas obligatorias: <code>nombre</code> y <code>servicio</code>. Opcionales: <code>servicio_esencial</code>,{' '}
        <code>dueno_correo</code>, <code>equipo</code>, <code>ambiente</code>, <code>lenguaje</code>, <code>version</code>,{' '}
        <code>repositorio</code>, <code>namespace</code>, <code>workload</code>, <code>imagen</code>, <code>expuesta_internet</code>, <code>descripcion</code>.
      </p>
      <p className="hint">
        Separador coma o punto y coma (Excel en español). Si la app ya existe se actualiza; si el servicio no existe se
        crea. Puedes partir del archivo que entrega «Exportar CSV».
      </p>
      {error && <div className="error" role="alert">{error}</div>}
      {!result && <input ref={file} type="file" accept=".csv,text/csv" aria-label="Archivo CSV" />}
      {result && (
        <div className="stack">
          <div className="ok">
            {result.created} apps creadas, {result.updated} actualizadas y {result.services_created} servicios nuevos.
          </div>
          {result.errors.length > 0 && (
            <div className="error">
              <b>{result.errors.length} filas con problemas:</b>
              <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>{result.errors.map((e) => <li key={e}>{e}</li>)}</ul>
            </div>
          )}
        </div>
      )}
    </Modal>
  )
}
