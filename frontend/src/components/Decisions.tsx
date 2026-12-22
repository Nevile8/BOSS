import { useState } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import {
  DSTATUS_LABEL, KIND_HINT, KIND_LABEL, NEEDS_APPROVAL, RT_LABEL,
  type Decision, type DecisionKind, type Finding, type FindingDetail, type Person,
} from '../types'
import { DecisionBadge, Modal, RtBadge, fmtDate, shortHash, useLoad, useToast } from './ui'

const QUICK: Record<DecisionKind, string[]> = {
  investigar: ['Validar si la función vulnerable se usa en el código', 'Confirmar versión real en producción con el equipo'],
  parchar: ['Actualizado a la versión corregida en la última release', 'Imagen base reconstruida con el parche del sistema'],
  mitigar: ['Regla WAF que bloquea el vector de ataque', 'Funcionalidad vulnerable deshabilitada por configuración', 'Acceso restringido a la red interna'],
  aceptar_riesgo: ['eBPF confirma que el componente no se carga en producción', 'Solo se usa en tiempo de build, no en ejecución', 'Ambiente sin datos reales ni exposición a internet'],
}
const MIN_REASON = 15
const addDays = (d: number) => new Date(Date.now() + d * 86400000).toISOString().slice(0, 10)

/** Formulario para registrar una decisión sobre un hallazgo (y la misma vulnerabilidad en otras apps). */
export function DecisionForm({ f, onDone }: { f: FindingDetail; onDone: () => void }) {
  const { user } = useAuth()
  const toast = useToast()
  const people = useLoad(() => api.get<{ responsibles: Person[]; approvers: Person[] }>('/api/decisions/people'), [])
  const siblings = useLoad(
    () => api.get<{ items: Finding[] }>(`/api/findings?q=${encodeURIComponent(f.advisory.id)}&estado=activos&limit=200`),
    [f.advisory.id],
  )
  const [open, setOpen] = useState(false)
  const [kind, setKind] = useState<DecisionKind>('aceptar_riesgo')
  const [reason, setReason] = useState('')
  const [ids, setIds] = useState<number[]>([f.id])
  const [responsible, setResponsible] = useState<string>('')
  const [approver, setApprover] = useState<string>('')
  const [review, setReview] = useState(addDays(90))
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const needs = NEEDS_APPROVAL.includes(kind)
  const same = (siblings.data?.items ?? []).filter((x) => x.advisory.id === f.advisory.id)
  const approvers = (people.data?.approvers ?? []).filter((p) => p.id !== user?.id)
  const respDefault = people.data?.responsibles.find((p) => p.name === f.app.owner_name)?.id

  if (!open) {
    return (
      <div className="row">
        <button className="btn primary small" onClick={() => setOpen(true)}>Registrar decisión</button>
        <span className="hint">Investigar, parchar, mitigar o aceptar el riesgo, con motivo, responsable y evidencia.</span>
      </div>
    )
  }
  const submit = async () => {
    setBusy(true)
    setErr(null)
    try {
      const d = await api.post<Decision>('/api/decisions', {
        kind, finding_ids: ids, reason, review_date: needs ? review : null,
        responsible_id: Number(responsible || respDefault) || null, approver_id: needs ? Number(approver) || null : null,
      })
      toast(d.status === 'pendiente' ? `Decisión enviada a ${d.approver?.name} para aprobación` : 'Decisión aplicada')
      setOpen(false)
      onDone()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="stack" style={{ gap: 12 }}>
      <div className="kindpick" role="radiogroup" aria-label="Tipo de decisión">
        {(Object.keys(KIND_LABEL) as DecisionKind[]).map((k) => (
          <label key={k} className={kind === k ? 'on' : ''}>
            <input type="radio" name="kind" checked={kind === k} onChange={() => {
              setKind(k)
              if (k === 'mitigar') setReview(addDays(30))
              if (k === 'aceptar_riesgo') setReview(addDays(90))
            }} />
            {KIND_LABEL[k]}<small>{KIND_HINT[k]}</small>
          </label>
        ))}
      </div>
      <label className="field">
        <span>Motivo (mínimo {MIN_REASON} caracteres)</span>
        <textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={4000} />
        <div className="chips">
          {QUICK[kind].map((q) => <button type="button" key={q} onClick={() => setReason(reason ? `${reason} ${q}.` : `${q}.`)}>{q}</button>)}
        </div>
      </label>
      {same.length > 1 && (
        <fieldset className="field" style={{ border: 0, padding: 0, margin: 0 }}>
          <span>Apps cubiertas por esta decisión</span>
          {same.map((x) => (
            <label key={x.id} className="row" style={{ gap: 8, fontWeight: 400 }}>
              <input type="checkbox" checked={ids.includes(x.id)}
                onChange={(e) => setIds(e.target.checked ? [...ids, x.id] : ids.filter((i) => i !== x.id))} />
              <span className="mono">{x.app.name}</span><RtBadge s={x.runtime_status} />
            </label>
          ))}
        </fieldset>
      )}
      <div className="policy-grid">
        <label className="field">
          <span>Responsable</span>
          <select value={responsible || respDefault || ''} onChange={(e) => setResponsible(e.target.value)}>
            <option value="">Sin responsable</option>
            {people.data?.responsibles.map((p) => <option key={p.id} value={p.id}>{p.name}{p.team ? ` · ${p.team}` : ''}</option>)}
          </select>
        </label>
        {needs && (
          <>
            <label className="field">
              <span>Aprobador</span>
              <select value={approver} onChange={(e) => setApprover(e.target.value)}>
                <option value="">Elige quién aprueba</option>
                {approvers.map((p) => <option key={p.id} value={p.id}>{p.name}{p.title ? ` · ${p.title}` : ''}</option>)}
              </select>
              <small>Quien propone no puede aprobar.</small>
            </label>
            <label className="field">
              <span>Fecha de revisión</span>
              <input type="date" value={review} min={addDays(1)} onChange={(e) => setReview(e.target.value)} />
              <small>Ese día el hallazgo se reabre y se avisa al dueño.</small>
            </label>
          </>
        )}
      </div>
      <p className="hint">Se guarda una copia de la evidencia actual (eBPF, prioridad y escáneres) y queda en la bitácora con cadena de hashes.</p>
      {err && <div className="error">{err}</div>}
      <div className="row">
        <button className="btn primary small" disabled={busy || reason.trim().length < MIN_REASON || !ids.length || (needs && !approver)}
          onClick={submit}>{needs ? 'Enviar para aprobación' : 'Registrar decisión'}</button>
        <button className="btn small" onClick={() => setOpen(false)}>Cancelar</button>
      </div>
    </div>
  )
}

/** Tarjeta de una decisión, con aprobar o rechazar si el usuario es el aprobador designado. */
export function DecisionCard({ d, onChange, showEvidence }: { d: Decision; onChange?: (d: Decision) => void; showEvidence?: boolean }) {
  const toast = useToast()
  const [note, setNote] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const resolve = async (approve: boolean) => {
    setBusy(true)
    setErr(null)
    try {
      const r = await api.post<Decision>(`/api/decisions/${d.id}/${approve ? 'approve' : 'reject'}`, { note: note || null })
      toast(`Decisión ${DSTATUS_LABEL[r.status].toLowerCase()}`)
      onChange?.(r)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="decision-card">
      <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
        <b>#{d.id} {KIND_LABEL[d.kind]}</b><span className="mono">{d.advisory_id}</span><DecisionBadge s={d.status} />
        <span className="hint">en {d.apps.join(', ')}</span>
      </div>
      <div>{d.reason}</div>
      <div className="meta">
        Propuso {d.proposed_by_name} el {fmtDate(d.created_at)}
        {d.responsible && <> · responsable {d.responsible.name}</>}
        {d.approver && <> · aprobador {d.approver.name}</>}
        {d.review_date && <> · revisión {new Date(`${d.review_date}T12:00:00`).toLocaleDateString('es-CL')}</>}
      </div>
      {d.decided_by_name && d.status !== 'aplicada' && (
        <div className="meta">{DSTATUS_LABEL[d.status]} por {d.decided_by_name} el {fmtDate(d.decided_at)}{d.decision_note ? `: ${d.decision_note}` : ''}</div>
      )}
      {showEvidence && d.evidence.findings && (
        <details>
          <summary>Evidencia guardada al proponer ({fmtDate(d.evidence.captured_at ?? null)})</summary>
          <ul className="reasons" style={{ marginTop: 6 }}>
            {d.evidence.findings.map((e) => (
              <li key={e.finding_id}>
                <b>{e.app}</b>: {RT_LABEL[e.runtime.status]}{e.runtime.first_seen ? ` desde ${fmtDate(e.runtime.first_seen)}` : ''} ·
                prioridad {e.priority.action} ({e.priority.score})
                {e.runtime.event_sha256 && <div className="mono hint">evento {shortHash(e.runtime.event_sha256)} · log {e.runtime.log_file} {shortHash(e.runtime.log_sha256)}</div>}
              </li>
            ))}
          </ul>
        </details>
      )}
      {d.can_resolve && (
        <div className="stack" style={{ gap: 6 }}>
          <textarea rows={2} placeholder="Nota (obligatoria para rechazar)" value={note} onChange={(e) => setNote(e.target.value)} aria-label="Nota" />
          {err && <div className="error">{err}</div>}
          <div className="row">
            <button className="btn primary small" disabled={busy} onClick={() => resolve(true)}>Aprobar</button>
            <button className="btn danger small" disabled={busy || note.trim().length < 5} onClick={() => resolve(false)}>Rechazar</button>
          </div>
        </div>
      )}
    </div>
  )
}

export function DecisionModal({ id, onClose, onChange }: { id: number; onClose: () => void; onChange?: () => void }) {
  const { data, error, reload } = useLoad(() => api.get<Decision>(`/api/decisions/${id}`), [id])
  return (
    <Modal title={`Decisión #${id}`} onClose={onClose}>
      {error && <div className="error">{error}</div>}
      {data && <DecisionCard d={data} showEvidence onChange={() => { reload(); onChange?.() }} />}
    </Modal>
  )
}
