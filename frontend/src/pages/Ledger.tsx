import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, qs } from '../api'
import { useAuth } from '../auth'
import { DecisionCard, DecisionModal } from '../components/Decisions'
import { ConfirmButton, DecisionBadge, fmtDate, shortHash, useLoad, useToast } from '../components/ui'
import {
  DSTATUS_LABEL, KIND_LABEL, LEDGER_KIND_LABEL,
  type App, type Decision, type DecisionStatus, type Info, type LedgerEntry, type VerifyResult,
} from '../types'

export default function Ledger() {
  const [search, setSearch] = useSearchParams()
  const [tab, setTab] = useState<'decisiones' | 'cadena' | 'exportar'>(search.get('tab') as never ?? 'decisiones')
  const openId = Number(search.get('decision')) || null
  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Bitácora de decisiones</h1>
          <p className="lead">
            Cada decisión queda con quién la propuso, quién la aprobó, por qué y con qué evidencia. La bitácora es de solo
            agregar: el servidor encadena cada entrada con SHA-256 y la base rechaza cambios o borrados.
          </p>
        </div>
      </div>
      <div className="tabs" role="tablist">
        {(['decisiones', 'cadena', 'exportar'] as const).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? 'on' : ''} onClick={() => setTab(t)}>
            {t === 'decisiones' ? 'Decisiones' : t === 'cadena' ? 'Cadena de hashes' : 'Paquete de evidencia'}
          </button>
        ))}
      </div>
      {tab === 'decisiones' && <DecisionsTab />}
      {tab === 'cadena' && <ChainTab />}
      {tab === 'exportar' && <ExportTab />}
      {openId && <DecisionModal id={openId} onClose={() => { search.delete('decision'); setSearch(search) }} />}
    </>
  )
}

function DecisionsTab() {
  const { user } = useAuth()
  const [estado, setEstado] = useState('')
  const list = useLoad(() => api.get<Decision[]>(`/api/decisions${qs({ estado })}`), [estado])
  const mine = (list.data ?? []).filter((d) => d.can_resolve)
  const others = (list.data ?? []).filter((d) => !d.can_resolve)
  return (
    <div className="stack" style={{ gap: 14 }}>
      {mine.length > 0 && (
        <section className="panel stack">
          <h2>Esperan tu aprobación ({mine.length})</h2>
          {mine.map((d) => <DecisionCard key={d.id} d={d} showEvidence onChange={list.reload} />)}
        </section>
      )}
      <div className="filters">
        <select value={estado} onChange={(e) => setEstado(e.target.value)} aria-label="Estado">
          <option value="">Todos los estados</option>
          {(Object.keys(DSTATUS_LABEL) as DecisionStatus[]).map((k) => <option key={k} value={k}>{DSTATUS_LABEL[k]}</option>)}
        </select>
        {user?.role === 'aprobador' && mine.length === 0 && <span className="hint">No tienes decisiones pendientes de aprobar.</span>}
      </div>
      {list.error && <div className="error">{list.error}</div>}
      <div className="tablewrap">
        <table>
          <thead><tr><th>#</th><th>Decisión</th><th>Apps</th><th>Motivo</th><th>Personas</th><th>Revisión</th><th>Estado</th></tr></thead>
          <tbody>
            {others.map((d) => (
              <tr key={d.id}>
                <td className="mono">{d.id}</td>
                <td><b>{KIND_LABEL[d.kind]}</b><div className="mono sub">{d.advisory_id}</div></td>
                <td>{d.apps.join(', ')}</td>
                <td style={{ maxWidth: 340 }}><div className="sub" style={{ color: 'var(--texto-2)' }}>{d.reason}</div></td>
                <td className="sub">Propuso {d.proposed_by_name}{d.approver && <><br />Aprueba {d.approver.name}</>}</td>
                <td>{d.review_date ? new Date(`${d.review_date}T12:00:00`).toLocaleDateString('es-CL') : '—'}</td>
                <td><DecisionBadge s={d.status} />{d.decided_by_name && d.status !== 'aplicada' && <div className="sub">{d.decided_by_name}</div>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {list.data?.length === 0 && <div className="empty">Todavía no hay decisiones. Regístralas desde el detalle de un hallazgo.</div>}
      </div>
    </div>
  )
}

function ChainTab() {
  const { user } = useAuth()
  const toast = useToast()
  const info = useLoad(() => api.get<Info>('/api/info'), [])
  const list = useLoad(() => api.get<{ total: number; items: LedgerEntry[]; head: string | null }>('/api/ledger?limit=300'), [])
  const [v, setV] = useState<VerifyResult | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const verify = async () => {
    setErr(null)
    try {
      setV(await api.get<VerifyResult>('/api/ledger/verify'))
    } catch (e) { setErr((e as Error).message) }
  }
  const demo = async (path: string, msg: string) => {
    setErr(null)
    try {
      await api.post(path)
      toast(msg)
      list.reload()
      await verify()
    } catch (e) { setErr((e as Error).message) }
  }
  const broken = v && !v.ok ? v.broken_seq : null
  return (
    <div className="stack" style={{ gap: 14 }}>
      <section className="panel stack">
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
          <div>
            <b>{list.data?.total ?? 0} entradas</b>
            <div className="mono hint">cabeza {list.data?.head ?? '—'}</div>
          </div>
          <div className="row">
            {user?.role === 'admin' && info.data?.demo_mode && (
              <>
                <ConfirmButton className="btn small" confirmText="Confirmar: alterar en la base"
                  onConfirm={() => demo('/api/ledger/demo/tamper', 'Se alteró una entrada directo en la base')}>
                  Simular alteración
                </ConfirmButton>
                <button className="btn small" onClick={() => demo('/api/ledger/demo/restore', 'Entrada restaurada')}>Restaurar</button>
              </>
            )}
            <button className="btn primary small" onClick={verify}>Verificar integridad</button>
          </div>
        </div>
        {err && <div className="error">{err}</div>}
        {v && (v.ok ? (
          <div className="verify ok"><b>La cadena está íntegra.</b><span>{v.entries} entradas recalculadas en el servidor el {fmtDate(v.checked_at)}. Cabeza {shortHash(v.head)}.</span></div>
        ) : (
          <div className="verify bad"><b>La cadena está rota desde la entrada {v.broken_seq}.</b><span>{v.reason}. Todo lo posterior deja de ser confiable hasta revisar.</span></div>
        ))}
      </section>
      <div className="chain panel" style={{ padding: 0, overflow: 'hidden' }}>
        {list.data?.items.map((e) => (
          <div key={e.seq} className={`entry ${broken && e.seq === broken ? 'broken' : broken && e.seq > broken ? 'after' : ''}`}>
            <span className="seq">{e.seq}</span>
            <div>
              <b>{LEDGER_KIND_LABEL[e.kind] ?? e.kind}</b>{e.subject && <span className="mono"> · {e.subject}</span>}
              <div className="sub">{e.actor} · {fmtDate(e.ts)}{e.decision_id ? ` · decisión #${e.decision_id}` : ''}</div>
              {typeof e.payload.reason === 'string' && <div className="sub" style={{ color: 'var(--texto-2)' }}>{e.payload.reason}</div>}
              {typeof e.payload.note === 'string' && <div className="sub" style={{ color: 'var(--texto-2)' }}>{e.payload.note}</div>}
            </div>
            <div className="hashes">hash {shortHash(e.hash)}<br />prev {shortHash(e.prev_hash)}</div>
          </div>
        ))}
        {list.data?.total === 0 && <div className="empty">La bitácora está vacía.</div>}
      </div>
    </div>
  )
}

function ExportTab() {
  const apps = useLoad(() => api.get<App[]>('/api/apps'), [])
  const [cve, setCve] = useState('')
  const [appId, setAppId] = useState('')
  const [desde, setDesde] = useState('')
  const [hasta, setHasta] = useState('')
  const url = (formato: string) => `/api/ledger/export${qs({ formato, cve: cve.trim(), app_id: appId, desde, hasta })}`
  return (
    <section className="panel stack">
      <h2>Paquete de evidencia</h2>
      <p className="muted">
        Para la ANCI o una auditoría: las decisiones con su evidencia eBPF, las entradas de la bitácora con sus hashes, la
        cabeza de la cadena y cómo verificarla (incluye un script en Python). La descarga queda en el registro de auditoría.
      </p>
      <div className="policy-grid">
        <label className="field"><span>CVE o GHSA</span><input value={cve} onChange={(e) => setCve(e.target.value)} placeholder="CVE-2021-44906" /></label>
        <label className="field"><span>App</span>
          <select value={appId} onChange={(e) => setAppId(e.target.value)}>
            <option value="">Todas</option>
            {apps.data?.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
        </label>
        <label className="field"><span>Desde</span><input type="date" value={desde} onChange={(e) => setDesde(e.target.value)} /></label>
        <label className="field"><span>Hasta</span><input type="date" value={hasta} onChange={(e) => setHasta(e.target.value)} /></label>
      </div>
      <div className="row">
        <a className="btn primary" href={url('pdf')}>Descargar PDF</a>
        <a className="btn" href={url('json')}>Descargar JSON</a>
      </div>
    </section>
  )
}
