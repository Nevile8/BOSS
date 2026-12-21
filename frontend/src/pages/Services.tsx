import { useState, type FormEvent } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import { ConfirmButton, Field, Modal, useLoad, useToast } from '../components/ui'
import { canEditInventory, type Service } from '../types'

export default function Services() {
  const { user } = useAuth()
  const toast = useToast()
  const editable = canEditInventory(user)
  const { data, error, reload } = useLoad(() => api.get<Service[]>('/api/services'), [])
  const [editing, setEditing] = useState<Service | 'new' | null>(null)

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Servicios</h1>
          <p className="lead">
            Un servicio agrupa apps que entregan una misma función de negocio. Márcalo como esencial si su interrupción
            afecta a la población o a la economía: la Ley 21.663 fija plazos más cortos para esos incidentes.
          </p>
        </div>
        {editable && <button className="btn primary" onClick={() => setEditing('new')}>Nuevo servicio</button>}
      </div>
      {error && <div className="error">{error}</div>}
      <div className="tablewrap">
        <table>
          <thead><tr><th>Servicio</th><th>Criticidad</th><th>Apps</th></tr></thead>
          <tbody>
            {data?.map((s) => (
              <tr key={s.id} className={editable ? 'click' : ''} tabIndex={editable ? 0 : undefined}
                onClick={() => editable && setEditing(s)} onKeyDown={(e) => editable && e.key === 'Enter' && setEditing(s)}>
                <td><b>{s.name}</b>{s.description && <div className="sub">{s.description}</div>}</td>
                <td>{s.essential ? <span className="badge ess">ESENCIAL</span> : <span className="badge gray">No esencial</span>}</td>
                <td>{s.app_count}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {data && data.length === 0 && <div className="empty">Todavía no hay servicios.</div>}
      </div>
      {editing && (
        <ServiceForm service={editing === 'new' ? null : editing} onClose={() => setEditing(null)}
          onSaved={(m) => { setEditing(null); reload(); toast(m) }} />
      )}
    </>
  )
}

function ServiceForm({ service, onClose, onSaved }: {
  service: Service | null
  onClose: () => void
  onSaved: (msg: string) => void
}) {
  const [name, setName] = useState(service?.name ?? '')
  const [description, setDescription] = useState(service?.description ?? '')
  const [essential, setEssential] = useState(service?.essential ?? false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const body = { name, description: description || null, essential }
    try {
      if (service) await api.put(`/api/services/${service.id}`, body)
      else await api.post('/api/services', body)
      onSaved(service ? 'Servicio actualizado' : 'Servicio creado')
    } catch (err) {
      setError((err as Error).message)
    }
  }
  const remove = async () => {
    try {
      await api.del(`/api/services/${service!.id}`)
      onSaved('Servicio eliminado')
    } catch (err) {
      setError((err as Error).message)
    }
  }

  return (
    <Modal title={service ? service.name : 'Nuevo servicio'} onClose={onClose}
      footer={<>
        {service && <ConfirmButton confirmText="Confirmar: eliminar" onConfirm={remove}>Eliminar</ConfirmButton>}
        <span className="spacer" />
        <button className="btn" onClick={onClose}>Cancelar</button>
        <button className="btn primary" form="svcform">Guardar</button>
      </>}>
      <form id="svcform" className="stack" onSubmit={submit}>
        {error && <div className="error" role="alert">{error}</div>}
        <Field label="Nombre"><input required minLength={2} value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <Field label="Descripción"><textarea value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
        <label className="check">
          <input type="checkbox" checked={essential} onChange={(e) => setEssential(e.target.checked)} />
          Servicio esencial (Ley 21.663)
        </label>
      </form>
    </Modal>
  )
}
