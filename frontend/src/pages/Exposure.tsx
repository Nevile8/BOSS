import { useEffect, useState } from 'react'
import { api } from '../api'
import { KevBadge, RtBadge, StatusBadge, fmtDate } from '../components/ui'
import { DSTATUS_LABEL, KIND_LABEL, type ExposureResult } from '../types'

interface Suggestion { value: string; label: string; type: string }

export default function Exposure() {
  const [q, setQ] = useState('')
  const [sug, setSug] = useState<Suggestion[]>([])
  const [res, setRes] = useState<ExposureResult | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (q.trim().length < 2) { setSug([]); return }
    const t = setTimeout(() => {
      api.get<Suggestion[]>(`/api/exposure/suggest?q=${encodeURIComponent(q.trim())}`).then(setSug).catch(() => setSug([]))
    }, 200)
    return () => clearTimeout(t)
  }, [q])

  const ask = async (term = q) => {
    if (term.trim().length < 2) return
    setBusy(true)
    setErr(null)
    try {
      setRes(await api.get<ExposureResult>(`/api/exposure?q=${encodeURIComponent(term.trim())}`))
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>¿Estuvimos expuestos?</h1>
          <p className="lead">
            Cuando sale una vulnerabilidad nueva, la primera pregunta es si nos afecta. Escribe una CVE, un GHSA o un
            paquete: BOSS responde por servicio con los datos vivos, incluido si eBPF vio el componente cargado. Cada
            consulta queda en el registro de auditoría.
          </p>
        </div>
      </div>
      <form className="filters" onSubmit={(e) => { e.preventDefault(); ask() }} role="search">
        <input list="exp-sug" value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE-2021-44228, log4j-core, GHSA-…"
          style={{ flex: '1 1 320px' }} aria-label="CVE o paquete" autoFocus />
        <datalist id="exp-sug">
          {sug.map((s) => <option key={`${s.type}-${s.value}`} value={s.value}>{s.type === 'paquete' ? 'paquete' : s.label}</option>)}
        </datalist>
        <button className="btn primary" disabled={busy || q.trim().length < 2}>Consultar</button>
        {['CVE-2021-44228', 'log4j-core', 'CVE-2022-3602'].map((x) => (
          <button key={x} type="button" className="btn small" onClick={() => { setQ(x); ask(x) }}>{x}</button>
        ))}
      </form>
      {err && <div className="error">{err}</div>}
      {res && (
        <div className="stack" style={{ gap: 14 }}>
          <div className={`answer ${res.exposed ? 'yes' : 'no'}`}>{res.answer}</div>
          <p className="hint">Consulta de {res.asked_by} el {fmtDate(res.asked_at)} · registrada en auditoría
            {res.advisories.length > 0 && <> · {res.advisories.join(', ')}</>}</p>
          {res.services.map((s) => (
            <section key={s.service} className="panel stack">
              <div className="row" style={{ gap: 8 }}>
                <h2>{s.service}</h2>
                {s.essential && <span className="badge ess">ESENCIAL</span>}
                <span className={`badge ${s.exposed ? 'red' : 'gray'}`}>{s.exposed ? 'Expuesto: cargado en memoria' : 'Presente, no cargado'}</span>
              </div>
              <div className="tablewrap">
                <table>
                  <thead><tr><th>App</th><th>Vulnerabilidad</th><th>Ejecución (eBPF)</th><th>Ventana</th><th>Estado</th><th>Última decisión</th></tr></thead>
                  <tbody>
                    {s.apps.map((a) => (
                      <tr key={a.finding_id}>
                        <td><span className="mono">{a.app}</span><div className="sub">dueño {a.owner ?? 'sin asignar'}</div></td>
                        <td><span className="mono">{a.advisory}</span> {a.kev && <KevBadge />}<div className="sub mono">{a.component}</div></td>
                        <td><RtBadge s={a.runtime_status} />{a.runtime_path && <div className="sub mono">{a.runtime_path}</div>}</td>
                        <td className="sub">desde {fmtDate(a.window_from)}<br />hasta {a.window_to ? fmtDate(a.window_to) : 'hoy (sigue abierto)'}</td>
                        <td><StatusBadge s={a.status} /></td>
                        <td>{a.last_decision ? <><b>{KIND_LABEL[a.last_decision.kind]}</b><div className="sub">{DSTATUS_LABEL[a.last_decision.status]} · {fmtDate(a.last_decision.date)}</div></> : <span className="hint">Sin decisión</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ))}
        </div>
      )}
    </>
  )
}
