import { Link } from 'react-router-dom'
import { api } from '../api'
import { fmtDate, useLoad } from '../components/ui'
import type { FindingStats, RuntimeApp } from '../types'

export default function Runtime() {
  const { data, error } = useLoad(() => api.get<RuntimeApp[]>('/api/runtime'), [])
  const stats = useLoad(() => api.get<FindingStats>('/api/findings/stats'), [])
  const rt = stats.data?.by_runtime
  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Ejecución (eBPF)</h1>
          <p className="lead">
            Qué componentes vulnerables se cargaron realmente en memoria, según el último log eBPF de cada app. Un
            componente cuenta como cargado cuando algún proceso abrió su archivo.
          </p>
        </div>
        <Link className="btn" to="/importar">Importar log eBPF</Link>
      </div>
      {rt && (
        <div className="funnel">
          <div className="hot"><span className="label">Cargados</span><strong>{rt.cargado}</strong><small>hallazgos con el componente en memoria</small></div>
          <div><span className="label">No cargados</span><strong>{rt.no_cargado}</strong><small>presentes, nunca abiertos</small></div>
          <div><span className="label">Sin dato</span><strong>{rt.sin_dato}</strong><small>binario estático o app sin log</small></div>
        </div>
      )}
      {error && <div className="error">{error}</div>}
      <div className="tablewrap">
        <table>
          <thead><tr><th>App</th><th>Ventana del log</th><th>Eventos</th><th>Pods</th><th>Hallazgos por ejecución</th></tr></thead>
          <tbody>
            {data?.map((r) => {
              const total = r.cargado + r.no_cargado + r.sin_dato
              const pct = (n: number) => `${total ? (100 * n) / total : 0}%`
              return (
                <tr key={r.app.id}>
                  <td>
                    <div className="row" style={{ gap: 6 }}><b className="mono">{r.app.name}</b>{r.app.essential && <span className="badge ess">ESENCIAL</span>}</div>
                    <div className="sub">{r.app.service_name}</div>
                  </td>
                  <td>{r.start_at ? <>{fmtDate(r.start_at)}<div className="sub">a {fmtDate(r.end_at)}</div></> : <span className="badge amber">Sin log</span>}</td>
                  <td>{r.events.toLocaleString('es-CL')}</td>
                  <td>{r.pods.length}{r.pods[0] && <div className="sub mono">{r.pods[0]}{r.pods.length > 1 ? '…' : ''}</div>}</td>
                  <td style={{ minWidth: 220 }}>
                    {total ? (
                      <>
                        <div className="bar" title={`${r.cargado} cargados, ${r.no_cargado} no cargados, ${r.sin_dato} sin dato`}>
                          <span className="c" style={{ width: pct(r.cargado) }} />
                          <span className="n" style={{ width: pct(r.no_cargado) }} />
                          <span className="s" style={{ width: pct(r.sin_dato) }} />
                        </div>
                        <div className="sub">
                          <Link to={`/hallazgos?app=${r.app.id}`}>{r.cargado} cargados · {r.no_cargado} no cargados · {r.sin_dato} sin dato</Link>
                        </div>
                      </>
                    ) : <span className="hint">Sin hallazgos</span>}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      <p className="hint">
        Límite conocido: eBPF solo ve lo que ocurrió durante la ventana del log. Un componente «no cargado» puede cargarse
        en una ruta de código poco usada; por eso la decisión la toma una persona y queda registrada.
      </p>
    </>
  )
}
