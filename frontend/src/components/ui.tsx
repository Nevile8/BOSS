import type { Action, DecisionStatus, FindingStatus, RuntimeStatus, Severity, SlaState } from '../types'
import { ACTION_LABEL, DSTATUS_LABEL, RT_LABEL, SEV_LABEL, SLA_LABEL, STATUS_LABEL } from '../types'
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react'

export function Modal({ title, onClose, children, footer }: {
  title: ReactNode
  onClose: () => void
  children: ReactNode
  footer?: ReactNode
}) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    document.addEventListener('keydown', onKey)
    ref.current?.querySelector<HTMLElement>('input, select, textarea, button')?.focus()
    return () => document.removeEventListener('keydown', onKey)
  }, [onClose])
  return (
    <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-modal="true" ref={ref}>
        <header>
          <h2>{title}</h2>
          <button className="btn ghost small" onClick={onClose} aria-label="Cerrar">✕</button>
        </header>
        <div className="body">{children}</div>
        {footer && <footer>{footer}</footer>}
      </div>
    </div>
  )
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  )
}

/** Botón que pide un segundo clic para confirmar (sin diálogos del navegador). */
export function ConfirmButton({ children, confirmText, onConfirm, className = 'btn danger', disabled }: {
  children: ReactNode
  confirmText: string
  onConfirm: () => void
  className?: string
  disabled?: boolean
}) {
  const [armed, setArmed] = useState(false)
  useEffect(() => {
    if (!armed) return
    const t = setTimeout(() => setArmed(false), 4000)
    return () => clearTimeout(t)
  }, [armed])
  return (
    <button type="button" className={className} disabled={disabled}
      onClick={() => (armed ? (setArmed(false), onConfirm()) : setArmed(true))}>
      {armed ? confirmText : children}
    </button>
  )
}

export function Stat({ label, value, note, tone }: { label: string; value: ReactNode; note?: string; tone?: 'hot' | 'warn' }) {
  return (
    <div className={`stat ${tone ?? ''}`}>
      <span className="label">{label}</span>
      <strong>{value}</strong>
      {note && <small>{note}</small>}
    </div>
  )
}

const ToastContext = createContext<(msg: string) => void>(() => {})

export function ToastProvider({ children }: { children: ReactNode }) {
  const [msg, setMsg] = useState<string | null>(null)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const show = useCallback((m: string) => {
    setMsg(m)
    clearTimeout(timer.current)
    timer.current = setTimeout(() => setMsg(null), 2800)
  }, [])
  return (
    <ToastContext.Provider value={show}>
      {children}
      {msg && <div className="toast" role="status">{msg}</div>}
    </ToastContext.Provider>
  )
}

export const useToast = () => useContext(ToastContext)

export const fmtDate = (iso: string | null | undefined) =>
  iso
    ? new Date(iso).toLocaleString('es-CL', { timeZone: 'America/Santiago', dateStyle: 'short', timeStyle: 'short' })
    : '—'

/** Hook simple para cargar datos con recarga manual. */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [tick, setTick] = useState(0)
  useEffect(() => {
    let alive = true
    fn()
      .then((d) => alive && (setData(d), setError(null)))
      .catch((e: Error) => alive && setError(e.message))
    return () => {
      alive = false
    }
  }, [...deps, tick])
  return { data, error, reload: () => setTick((t) => t + 1) }
}

export function SevBadge({ s, cvss }: { s: Severity; cvss?: number | null }) {
  return <span className={`sev ${s}`}>{SEV_LABEL[s]}{cvss ? ` ${cvss.toFixed(1)}` : ''}</span>
}

export function RtBadge({ s }: { s: RuntimeStatus }) {
  return <span className={`rt ${s}`}>{RT_LABEL[s]}</span>
}

export const fmtBytes = (n: number) => (n > 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1e3))} KB`)

export function ActionBadge({ a, score }: { a: Action; score?: number }) {
  return (
    <span className={`actb ${a}`} title="Acción SSVC">
      {ACTION_LABEL[a]}{score !== undefined && <small>{score}</small>}
    </span>
  )
}

export function fmtRemaining(h: number | null) {
  if (h === null) return ''
  const abs = Math.abs(h)
  const txt = abs < 48 ? `${Math.round(abs)} h` : `${Math.round(abs / 24)} días`
  return h < 0 ? `venció hace ${txt}` : `quedan ${txt}`
}

export function SlaBadge({ s, h }: { s: SlaState; h?: number | null }) {
  return (
    <span className={`sla ${s}`}>
      {SLA_LABEL[s]}{h !== undefined && h !== null && <small>{fmtRemaining(h)}</small>}
    </span>
  )
}

export function StatusBadge({ s }: { s: FindingStatus }) {
  return <span className={`st ${s}`}>{STATUS_LABEL[s]}</span>
}

export function KevBadge() {
  return <span className="badge red" title="En el catálogo CISA KEV: explotación confirmada">KEV</span>
}

export function DecisionBadge({ s }: { s: DecisionStatus }) {
  return <span className={`dst ${s}`}>{DSTATUS_LABEL[s]}</span>
}

export const shortHash = (h: string | null | undefined) => (h ? `${h.slice(0, 10)}…${h.slice(-6)}` : '—')
