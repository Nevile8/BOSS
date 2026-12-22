import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { api } from '../api'
import { useAuth } from '../auth'
import { ActionBadge, Field, KevBadge, Modal, RtBadge, StatusBadge, fmtDate, shortHash, useLoad, useToast } from '../components/ui'
import {
  ASEV_LABEL, CLOCK_LABEL, ISTATUS_LABEL,
  type AlertSeverity, type Clock, type IncidentDetail, type IncidentStatus, type IncidentSummary, type OrgProfile,
  type RuntimeAlert,
} from '../types'

const CONF_LABEL = { alta: 'Confianza alta', media: 'Confianza media', baja: 'Confianza baja' }

/** Reloj sincronizado con el servidor: los plazos se calculan allá, aquí solo se muestra la cuenta regresiva. */
export function useServerNow(serverNow: string | undefined) {
  const offset = useMemo(() => (serverNow ? new Date(serverNow).getTime() - Date.now() : 0), [serverNow])
  const [now, setNow] = useState(() => Date.now() + offset)
  useEffect(() => {
    setNow(Date.now() + offset)
    const t = setInterval(() => setNow(Date.now() + offset), 1000)
    return () => clearInterval(t)
  }, [offset])
  return now
}

export function countdown(dueIso: string, now: number) {
  const s = Math.round((new Date(dueIso).getTime() - now) / 1000)
  const a = Math.abs(s)
  const d = Math.floor(a / 86400)
  const h = Math.floor((a % 86400) / 3600)
  const m = Math.floor((a % 3600) / 60)
  const sec = a % 60
  const pad = (n: number) => String(n).padStart(2, '0')
  const txt = d > 0 ? `${d} d ${h} h` : `${pad(h)}:${pad(m)}:${pad(sec)}`
  return { late: s < 0, txt: s < 0 ? `vencido hace ${txt}` : txt }
}

function liveState(c: Clock, now: number): Clock['state'] {
  if (c.state === 'no_aplica' || c.state === 'enviado' || c.state === 'enviado_tarde') return c.state
  const left = (new Date(c.due_at).getTime() - now) / 1000
  if (left < 0) return 'vencido'
  return left <= Math.max(c.hours * 3600 * 0.25, 3600) ? 'por_vencer' : 'pendiente'
}

export function ClockBadge({ c, now }: { c: Clock; now: number }) {
  const st = liveState(c, now)
  if (st === 'no_aplica' || st === 'enviado' || st === 'enviado_tarde') return <span className={`clk ${st}`}>{CLOCK_LABEL[st]}</span>
  return <span className={`clk ${st}`}>{c.label}: {countdown(c.due_at, now).txt}</span>
}

function SevPill({ s }: { s: AlertSeverity }) {
  return <span className={`asev ${s}`}>{ASEV_LABEL[s]}</span>
}

const canRespond = (role?: string) => role === 'admin' || role === 'analista'

// ---------------------------------------------------------------- lista: alertas e incidentes
export default function Incidents() {
  const { user } = useAuth()
  const [search] = useSearchParams()
  const focus = Number(search.get('alerta')) || null
  const [tab, setTab] = useState<'nueva' | 'todas'>('nueva')
  const alerts = useLoad(() => api.get<RuntimeAlert[]>(`/api/runtime/alerts${tab === 'nueva' ? '?estado=nueva' : ''}`), [tab])
  const incidents = useLoad(() => api.get<{ server_now: string; items: IncidentSummary[] }>('/api/incidents'), [])
  const now = useServerNow(incidents.data?.server_now)
  const [declare, setDeclare] = useState<RuntimeAlert | null>(null)
  const [dismiss, setDismiss] = useState<RuntimeAlert | null>(null)
  useEffect(() => {
    if (focus && alerts.data && !alerts.data.some((a) => a.id === focus) && tab === 'nueva') setTab('todas')
  }, [focus, alerts.data])
  const reload = () => { alerts.reload(); incidents.reload() }

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Incidentes</h1>
          <p className="lead">
            BOSS revisa cada log eBPF en busca de comportamiento de ataque (una app que lanza una shell, conexiones LDAP
            hacia Internet, herramientas como nc) y lo vincula al componente vulnerable que probablemente lo explica.
            Desde una alerta se declara el incidente y corren los plazos de reporte de la Ley 21.663.
          </p>
        </div>
      </div>

      <section className="panel stack">
        <div className="row">
          <h2 style={{ margin: 0 }}>Incidentes declarados</h2>
          <span className="spacer" />
          <span className="hint">Los plazos se calculan en el servidor desde la toma de conocimiento.</span>
        </div>
        {incidents.error && <div className="error">{incidents.error}</div>}
        {incidents.data?.items.length === 0 && <div className="empty">No hay incidentes declarados.</div>}
        {!!incidents.data?.items.length && (
          <div className="tablewrap">
            <table>
              <thead><tr><th>Incidente</th><th>Estado</th><th>Apps</th><th>Toma de conocimiento</th><th>Próximo plazo</th></tr></thead>
              <tbody>
                {incidents.data.items.map((i) => (
                  <tr key={i.id}>
                    <td>
                      <Link to={`/incidentes/${i.id}`}><b className="mono">{i.code}</b></Link> <SevPill s={i.severity} />
                      <div className="sub">{i.title}</div>
                    </td>
                    <td><span className={`ist ${i.status}`}>{ISTATUS_LABEL[i.status]}</span></td>
                    <td>{i.apps.join(', ')}{i.essential_affected && <div><span className="badge ess">SERVICIO ESENCIAL</span></div>}</td>
                    <td>{fmtDate(i.aware_at)}<div className="sub">por {i.declared_by}</div></td>
                    <td>{i.next_clock ? <ClockBadge c={i.next_clock} now={now} /> : <span className="hint">Sin plazos pendientes</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel stack">
        <div className="row">
          <h2 style={{ margin: 0 }}>Eventos sospechosos en ejecución</h2>
          <span className="spacer" />
          <div className="tabs" role="tablist">
            <button role="tab" aria-selected={tab === 'nueva'} className={tab === 'nueva' ? 'on' : ''} onClick={() => setTab('nueva')}>Sin revisar</button>
            <button role="tab" aria-selected={tab === 'todas'} className={tab === 'todas' ? 'on' : ''} onClick={() => setTab('todas')}>Todos</button>
          </div>
        </div>
        {alerts.error && <div className="error">{alerts.error}</div>}
        {alerts.data?.length === 0 && (
          <div className="empty">
            {tab === 'nueva' ? 'No hay eventos sospechosos sin revisar.' : 'Ningún log eBPF importado tiene eventos sospechosos.'}{' '}
            <Link to="/importar">Importar un log eBPF</Link>
          </div>
        )}
        {alerts.data?.map((a) => (
          <AlertCard key={a.id} a={a} focus={a.id === focus} canAct={canRespond(user?.role)}
            onDeclare={() => setDeclare(a)} onDismiss={() => setDismiss(a)} />
        ))}
      </section>

      <ProfilePanel />

      {declare && <DeclareModal a={declare} onClose={() => setDeclare(null)} />}
      {dismiss && <DismissModal a={dismiss} onClose={() => setDismiss(null)} onDone={reload} />}
    </>
  )
}

function AlertCard({ a, focus, canAct, onDeclare, onDismiss }: {
  a: RuntimeAlert; focus: boolean; canAct: boolean; onDeclare: () => void; onDismiss: () => void
}) {
  return (
    <article className={`alert-card ${a.severity} ${focus ? 'focus' : ''}`} id={`alerta-${a.id}`}>
      <header className="row">
        <SevPill s={a.severity} />
        <b>{a.title}</b>
        <span className="spacer" />
        {a.status === 'incidente' && a.incident_id && <Link className="badge blue" to={`/incidentes/${a.incident_id}`}>En incidente</Link>}
        {a.status === 'descartada' && <span className="badge gray" title={a.dismissed_note ?? ''}>Descartada por {a.dismissed_by}</span>}
      </header>
      <div className="sub">
        <b className="mono">{a.app}</b> ({a.service}{a.essential ? ', servicio esencial' : ''}) · pod <span className="mono">{a.pod}</span> · {fmtDate(a.started_at)}
      </div>
      <ol className="steps">
        {a.steps.map((s, i) => (
          <li key={i}>
            <time>{new Date(s.time).toLocaleTimeString('es-CL', { timeZone: 'America/Santiago' })}</time>
            <div>
              <b>{s.title}</b> <SevPill s={s.severity} />
              <div className="mono small">{s.detail}</div>
              <div className="hash" title="SHA-256 de la línea del log">evento {shortHash(s.event_sha256)}</div>
            </div>
          </li>
        ))}
      </ol>
      <div className="grid2">
        <div>
          <h3>Componente vulnerable probable</h3>
          {a.candidates.length === 0 && <p className="hint">No hay hallazgos abiertos en esta app que lo expliquen.</p>}
          <ul className="cands">
            {a.candidates.map((c) => (
              <li key={c.finding_id}>
                <Link to={`/hallazgos?q=${encodeURIComponent(c.advisory_id)}`}><b className="mono">{c.advisory_id}</b></Link>{' '}
                <span className="mono">{c.component} {c.version}</span> <RtBadge s={c.runtime_status} />{' '}
                <span className={`conf ${c.confidence}`}>{CONF_LABEL[c.confidence]}</span>
                <div className="sub">{c.reason}</div>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3>Indicadores de compromiso</h3>
          <dl className="kv">
            <dt>IP</dt><dd className="mono">{a.iocs.ips.join(', ') || '—'}</dd>
            <dt>Puertos</dt><dd className="mono">{a.iocs.ports.join(', ') || '—'}</dd>
            <dt>Comandos</dt><dd className="mono small">{a.iocs.commands.map((c) => <div key={c}>{c}</div>)}{!a.iocs.commands.length && '—'}</dd>
            {a.iocs.files.length > 0 && <><dt>Archivos</dt><dd className="mono">{a.iocs.files.join(', ')}</dd></>}
          </dl>
        </div>
      </div>
      {a.status === 'nueva' && canAct && (
        <div className="row">
          <button className="btn primary" onClick={onDeclare}>Declarar incidente</button>
          <button className="btn" onClick={onDismiss}>Descartar (falso positivo)</button>
        </div>
      )}
    </article>
  )
}

const localInput = (d: Date) => {
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

function DeclareModal({ a, onClose }: { a: RuntimeAlert; onClose: () => void }) {
  const toast = useToast()
  const nav = useNavigate()
  const top = a.candidates[0]
  const [title, setTitle] = useState(top ? `Posible explotación de ${top.advisory_id} en ${a.app}` : `Comportamiento sospechoso en ${a.app}`)
  const [desc, setDesc] = useState(
    `El log eBPF de ${a.app} (pod ${a.pod}) muestra: ${a.steps.map((s) => s.detail).join('; ')}.` +
    (top ? ` El patrón apunta a ${top.component} ${top.version} (${top.advisory_id}).` : ''),
  )
  const [aware, setAware] = useState(localInput(new Date()))
  const [ids, setIds] = useState<number[]>(a.candidates.filter((c) => c.confidence !== 'baja').map((c) => c.finding_id))
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const submit = async () => {
    setBusy(true)
    setErr(null)
    try {
      const inc = await api.post<IncidentDetail>('/api/incidents', {
        alert_ids: [a.id], finding_ids: ids, title, description: desc, aware_at: new Date(aware).toISOString(),
      })
      toast(`${inc.code} declarado. Los plazos ya están corriendo.`)
      nav(`/incidentes/${inc.id}`)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Modal title="Declarar incidente" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>Cancelar</button>
      <button className="btn primary" disabled={busy || title.trim().length < 5 || desc.trim().length < 20} onClick={submit}>Declarar</button>
    </>}>
      <div className="stack" style={{ gap: 12 }}>
        <Field label="Título"><input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={300} /></Field>
        <Field label="Descripción" hint="Queda en el borrador de alerta temprana para ANCI.">
          <textarea rows={5} value={desc} onChange={(e) => setDesc(e.target.value)} maxLength={5000} />
        </Field>
        <Field label="Toma de conocimiento" hint="Desde este momento corren los plazos. Por defecto, ahora; puede ser antes si lo supieron por otra vía.">
          <input type="datetime-local" value={aware} onChange={(e) => setAware(e.target.value)} max={localInput(new Date())} />
        </Field>
        <fieldset className="field">
          <span>Hallazgos vinculados</span>
          {a.candidates.map((c) => (
            <label key={c.finding_id} className="check">
              <input type="checkbox" checked={ids.includes(c.finding_id)}
                onChange={(e) => setIds(e.target.checked ? [...ids, c.finding_id] : ids.filter((x) => x !== c.finding_id))} />
              <span className="mono">{c.advisory_id}</span> {c.component} {c.version} · {CONF_LABEL[c.confidence]}
            </label>
          ))}
        </fieldset>
        {err && <div className="error">{err}</div>}
      </div>
    </Modal>
  )
}

function DismissModal({ a, onClose, onDone }: { a: RuntimeAlert; onClose: () => void; onDone: () => void }) {
  const toast = useToast()
  const [note, setNote] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const submit = async () => {
    try {
      await api.post(`/api/runtime/alerts/${a.id}/dismiss`, { note })
      toast('Alerta descartada. Queda en la bitácora con el motivo.')
      onClose()
      onDone()
    } catch (e) {
      setErr((e as Error).message)
    }
  }
  return (
    <Modal title="Descartar alerta" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>Cancelar</button>
      <button className="btn primary" disabled={note.trim().length < 10} onClick={submit}>Descartar</button>
    </>}>
      <Field label="Motivo" hint="Por ejemplo: prueba de intrusión autorizada, tarea de mantención conocida.">
        <textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} />
      </Field>
      {err && <div className="error">{err}</div>}
    </Modal>
  )
}

function ProfilePanel() {
  const { user } = useAuth()
  const toast = useToast()
  const { data, reload } = useLoad(() => api.get<OrgProfile>('/api/org/profile'), [])
  const [edit, setEdit] = useState<OrgProfile | null>(null)
  if (!data) return null
  const save = async () => {
    try {
      await api.put('/api/org/profile', edit)
      toast('Perfil guardado. Aplica a los incidentes que se declaren desde ahora.')
      setEdit(null)
      reload()
    } catch (e) {
      toast((e as Error).message)
    }
  }
  return (
    <section className="panel stack">
      <div className="row">
        <h2 style={{ margin: 0 }}>Perfil para los reportes</h2>
        <span className="spacer" />
        {user?.role === 'admin' && !edit && <button className="btn small" onClick={() => setEdit(data)}>Editar</button>}
      </div>
      {!edit ? (
        <p className="hint" style={{ margin: 0 }}>
          {data.organization || 'Organización sin nombre'} · {data.sectors?.[data.sector] ?? data.sector} ·{' '}
          {data.oiv ? 'Operador de importancia vital (OIV): segundo reporte en 24 h si afecta un servicio esencial y plan de acción en 7 días.'
            : 'Operador de servicio esencial (no OIV): segundo reporte en 72 h, sin plan de acción obligatorio.'}
          {data.sector === 'financiero' && ' Fiscalizado por la CMF: aviso en 30 minutos.'}
          {' '}Contacto: {data.contact_name || '—'}.
        </p>
      ) : (
        <div className="grid2">
          <Field label="Organización"><input value={edit.organization} onChange={(e) => setEdit({ ...edit, organization: e.target.value })} /></Field>
          <Field label="Sector">
            <select value={edit.sector} onChange={(e) => setEdit({ ...edit, sector: e.target.value })}>
              {Object.entries(data.sectors ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </Field>
          <label className="check"><input type="checkbox" checked={edit.oiv} onChange={(e) => setEdit({ ...edit, oiv: e.target.checked })} /> Calificado como operador de importancia vital (OIV)</label>
          <span />
          <Field label="Contacto"><input value={edit.contact_name} onChange={(e) => setEdit({ ...edit, contact_name: e.target.value })} /></Field>
          <Field label="Correo de contacto"><input value={edit.contact_email} onChange={(e) => setEdit({ ...edit, contact_email: e.target.value })} /></Field>
          <Field label="Teléfono"><input value={edit.contact_phone} onChange={(e) => setEdit({ ...edit, contact_phone: e.target.value })} /></Field>
          <div className="row" style={{ alignSelf: 'end' }}>
            <button className="btn" onClick={() => setEdit(null)}>Cancelar</button>
            <button className="btn primary" onClick={save}>Guardar</button>
          </div>
        </div>
      )}
    </section>
  )
}

// ---------------------------------------------------------------- detalle del incidente
export function IncidentPage() {
  const { id } = useParams()
  const { user } = useAuth()
  const { data: inc, error, reload } = useLoad(() => api.get<IncidentDetail>(`/api/incidents/${id}`), [id])
  const now = useServerNow(inc?.server_now)
  const [send, setSend] = useState<Clock | null>(null)
  const [status, setStatus] = useState<IncidentStatus | null>(null)
  const [preview, setPreview] = useState<string | null>(null)
  const act = canRespond(user?.role)
  if (error) return <div className="error">{error}</div>
  if (!inc) return null
  const anci = (f: string) => `/api/incidents/${inc.id}/anci?formato=${f}`
  const showPreview = async () => {
    const r = await fetch(anci('md'), { credentials: 'same-origin' })
    setPreview(await r.text())
  }
  return (
    <>
      <div className="pagehead">
        <div>
          <div className="row" style={{ gap: 8 }}>
            <Link to="/incidentes" className="hint">← Incidentes</Link>
          </div>
          <h1><span className="mono">{inc.code}</span> · {inc.title}</h1>
          <div className="row" style={{ gap: 8 }}>
            <SevPill s={inc.severity} /> <span className={`ist ${inc.status}`}>{ISTATUS_LABEL[inc.status]}</span>
            {inc.essential_affected && <span className="badge ess">SERVICIO ESENCIAL</span>}
            {inc.oiv && <span className="badge blue">OIV</span>}
            <span className="hint">Toma de conocimiento {fmtDate(inc.aware_at)} · declarado por {inc.declared_by}</span>
          </div>
        </div>
        {act && (
          <div className="row">
            {inc.status === 'abierto' && <button className="btn" onClick={() => setStatus('contenido')}>Marcar contenido</button>}
            {inc.status !== 'cerrado' && <button className="btn" onClick={() => setStatus('cerrado')}>Cerrar incidente</button>}
            {inc.status === 'cerrado' && <button className="btn" onClick={() => setStatus('abierto')}>Reabrir</button>}
          </div>
        )}
      </div>

      <section className="clocks">
        {inc.clocks.map((c) => {
          const st = liveState(c, now)
          const cd = countdown(c.due_at, now)
          return (
            <div key={c.key} className={`clock ${st}`}>
              <span className="label">{c.label}</span>
              {st === 'no_aplica' ? <strong className="na">No aplica</strong>
                : c.sent_at ? <strong>{CLOCK_LABEL[st]}</strong>
                  : <strong className="mono">{cd.txt}</strong>}
              <small>
                {st === 'no_aplica' ? c.not_applicable_reason
                  : c.sent_at ? `${fmtDate(c.sent_at)} por ${c.sent_by}${c.ref ? ` · ref. ${c.ref}` : ''}`
                    : `Vence ${fmtDate(c.due_at)} (plazo de ${c.hours >= 48 ? `${c.hours / 24} días` : c.hours >= 1 ? `${c.hours} h` : `${Math.round(c.hours * 60)} min`})`}
              </small>
              <small className="basis">{c.basis}</small>
              {act && c.applies && !c.sent_at && inc.status !== 'cerrado' && (
                <button className="btn small" onClick={() => setSend(c)}>Registrar envío</button>
              )}
            </div>
          )
        })}
      </section>

      <section className="panel stack">
        <div className="row">
          <h2 style={{ margin: 0 }}>Borrador de alerta temprana para ANCI</h2>
          <span className="spacer" />
          <button className="btn small" onClick={showPreview}>Ver borrador</button>
          <a className="btn small" href={anci('md')}>Markdown</a>
          <a className="btn small" href={anci('txt')}>TXT</a>
          <a className="btn primary small" href={anci('pdf')}>PDF</a>
        </div>
        <p className="hint" style={{ margin: 0 }}>
          Reúne los activos afectados, los indicadores de compromiso, las CVE vinculadas, las decisiones previas sobre
          ellas, la línea de tiempo eBPF con el hash de cada evento y la cabeza de la bitácora. Cada descarga queda en el
          registro de auditoría. Revísalo antes de enviarlo por la plataforma de ANCI.
        </p>
        {preview && <pre className="draft">{preview}</pre>}
      </section>

      <div className="grid2">
        <section className="panel stack">
          <h2 style={{ margin: 0 }}>Descripción</h2>
          <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{inc.description}</p>
          {inc.closing_note && <p className="hint">Cierre: {inc.closing_note}</p>}
          <h3>Indicadores de compromiso</h3>
          <dl className="kv">
            <dt>IP</dt><dd className="mono">{inc.iocs.ips?.join(', ') || '—'}</dd>
            <dt>Puertos</dt><dd className="mono">{inc.iocs.ports?.join(', ') || '—'}</dd>
            <dt>Comandos</dt><dd className="mono small">{inc.iocs.commands?.map((c) => <div key={c}>{c}</div>)}</dd>
          </dl>
        </section>
        <section className="panel stack">
          <h2 style={{ margin: 0 }}>Vulnerabilidades vinculadas</h2>
          {inc.findings.length === 0 && <p className="hint">Ninguna.</p>}
          {inc.findings.map((f) => (
            <div key={f.id} className="row" style={{ gap: 6, alignItems: 'baseline' }}>
              <Link to={`/hallazgos?q=${encodeURIComponent(f.advisory_id)}`} className="mono"><b>{f.advisory_id}</b></Link>
              {f.kev && <KevBadge />}<ActionBadge a={f.action} /><RtBadge s={f.runtime_status} /><StatusBadge s={f.status} />
              <span className="sub">{f.app} · {f.component} {f.version}</span>
            </div>
          ))}
          <p className="hint">Para registrar el parche o la mitigación, usa «Registrar decisión» en cada hallazgo.</p>
        </section>
      </div>

      <section className="panel stack">
        <h2 style={{ margin: 0 }}>Línea de tiempo eBPF</h2>
        {inc.alerts.map((a) => (
          <ol key={a.id} className="steps">
            {a.steps.map((s, i) => (
              <li key={i}>
                <time>{fmtDate(s.time)}</time>
                <div>
                  <b>{s.title}</b> <span className="sub">· {a.app} · {s.pod}</span>
                  <div className="mono small">{s.detail}</div>
                  <div className="hash">evento sha256 {s.event_sha256}</div>
                </div>
              </li>
            ))}
          </ol>
        ))}
      </section>

      {send && <SendModal inc={inc} c={send} onClose={() => setSend(null)} onDone={reload} />}
      {status && <StatusModal inc={inc} to={status} onClose={() => setStatus(null)} onDone={reload} />}
    </>
  )
}

function SendModal({ inc, c, onClose, onDone }: { inc: IncidentDetail; c: Clock; onClose: () => void; onDone: () => void }) {
  const toast = useToast()
  const [ref, setRef] = useState('')
  const [note, setNote] = useState('')
  const [at, setAt] = useState(localInput(new Date()))
  const [err, setErr] = useState<string | null>(null)
  const submit = async () => {
    try {
      await api.post(`/api/incidents/${inc.id}/milestones/${c.key}`, { ref: ref || null, note: note || null, sent_at: new Date(at).toISOString() })
      toast(`${c.label} registrado en la bitácora`)
      onClose()
      onDone()
    } catch (e) {
      setErr((e as Error).message)
    }
  }
  return (
    <Modal title={`Registrar envío: ${c.label}`} onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>Cancelar</button>
      <button className="btn primary" onClick={submit}>Registrar</button>
    </>}>
      <div className="stack" style={{ gap: 12 }}>
        <p className="hint" style={{ margin: 0 }}>{c.basis}. Vence {fmtDate(c.due_at)}.</p>
        <Field label="Hora de envío"><input type="datetime-local" value={at} onChange={(e) => setAt(e.target.value)} /></Field>
        <Field label="Folio o referencia" hint="El número que entrega la plataforma al recibir el reporte."><input value={ref} onChange={(e) => setRef(e.target.value)} maxLength={120} /></Field>
        <Field label="Nota"><textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
        {err && <div className="error">{err}</div>}
      </div>
    </Modal>
  )
}

function StatusModal({ inc, to, onClose, onDone }: { inc: IncidentDetail; to: IncidentStatus; onClose: () => void; onDone: () => void }) {
  const toast = useToast()
  const [note, setNote] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const submit = async () => {
    try {
      await api.post(`/api/incidents/${inc.id}/status`, { status: to, note })
      toast(`${inc.code}: ${ISTATUS_LABEL[to].toLowerCase()}`)
      onClose()
      onDone()
    } catch (e) {
      setErr((e as Error).message)
    }
  }
  return (
    <Modal title={`${inc.code}: pasar a ${ISTATUS_LABEL[to].toLowerCase()}`} onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>Cancelar</button>
      <button className="btn primary" disabled={note.trim().length < 10} onClick={submit}>Confirmar</button>
    </>}>
      <Field label="Nota" hint={to === 'cerrado' ? 'Para cerrar, la alerta temprana y el segundo reporte deben estar registrados.' : undefined}>
        <textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} />
      </Field>
      {err && <div className="error">{err}</div>}
    </Modal>
  )
}
