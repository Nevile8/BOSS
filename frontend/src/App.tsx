import type { ReactNode } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, useAuth } from './auth'
import Layout from './components/Layout'
import { ToastProvider } from './components/ui'
import { Account, Audit, Demo, Users } from './pages/Admin'
import Apps from './pages/Apps'
import Findings from './pages/Findings'
import Exposure from './pages/Exposure'
import Imports from './pages/Imports'
import Incidents, { IncidentPage } from './pages/Incidents'
import Ledger from './pages/Ledger'
import Priority from './pages/Priority'
import Runtime from './pages/Runtime'
import Home from './pages/Home'
import Login from './pages/Login'
import Services from './pages/Services'
import type { Role } from './types'

function Protected({ children, roles }: { children: ReactNode; roles?: Role[] }) {
  const { user, loading } = useAuth()
  if (loading) return null
  if (!user) return <Navigate to="/login" replace />
  if (roles && !roles.includes(user.role)) return <Navigate to="/" replace />
  return <>{children}</>
}

export default function App() {
  return (
    <AuthProvider>
      <ToastProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route element={<Protected><Layout /></Protected>}>
              <Route index element={<Home />} />
              <Route path="apps" element={<Apps />} />
              <Route path="servicios" element={<Services />} />
              <Route path="hallazgos" element={<Findings />} />
              <Route path="ejecucion" element={<Runtime />} />
              <Route path="priorizacion" element={<Priority />} />
              <Route path="bitacora" element={<Ledger />} />
              <Route path="expuestos" element={<Exposure />} />
              <Route path="incidentes" element={<Incidents />} />
              <Route path="incidentes/:id" element={<IncidentPage />} />
              <Route path="importar" element={<Imports />} />
              <Route path="cuenta" element={<Account />} />
              <Route path="usuarios" element={<Protected roles={['admin']}><Users /></Protected>} />
              <Route path="demo" element={<Protected roles={['admin']}><Demo /></Protected>} />
              <Route path="auditoria" element={<Protected roles={['admin', 'auditor']}><Audit /></Protected>} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </ToastProvider>
    </AuthProvider>
  )
}
