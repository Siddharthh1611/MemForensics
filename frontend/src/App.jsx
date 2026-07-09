import { Routes, Route, NavLink } from 'react-router-dom'
import { useState, useEffect } from 'react'
import { Shield, Upload, List, Wifi, WifiOff } from 'lucide-react'
import { getHealth } from './services/api'

import UploadPage    from './pages/UploadPage'
import AnalysesPage  from './pages/AnalysesPage'
import DashboardPage from './pages/DashboardPage'

export default function App() {
  const [apiHealth, setApiHealth] = useState('checking')

  useEffect(() => {
    getHealth()
      .then(() => setApiHealth('online'))
      .catch(() => setApiHealth('offline'))
  }, [])

  return (
    <div style={{ minHeight: '100vh', background: 'var(--bg-base)', fontFamily: 'var(--font-body)' }}>

      {/* ── Top Nav ── */}
      <header style={{
        background: 'var(--bg-paper)',
        borderBottom: '1.5px solid var(--border)',
        position: 'sticky', top: 0, zIndex: 100,
        boxShadow: '0 2px 12px rgba(10,15,46,0.07)',
      }}>
        <div style={{ maxWidth: 1400, margin: '0 auto', padding: '0 36px' }}>
          <div style={{ display: 'flex', alignItems: 'center', height: 70, gap: 44 }}>

            {/* Logo */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <div style={{
                width: 40, height: 40, borderRadius: 10,
                background: 'linear-gradient(135deg, #1a3fad, #2563eb)',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                boxShadow: '0 4px 14px rgba(26,63,173,0.35)',
                flexShrink: 0,
              }}>
                <Shield size={21} color="#fff" strokeWidth={2.5} />
              </div>
              <div>
                <div style={{
                  fontFamily: 'var(--font-body)',
                  fontWeight: 700,
                  fontSize: '1.2rem',
                  color: 'var(--text-primary)',
                  letterSpacing: '-0.03em',
                  lineHeight: 1.1,
                }}>
                  Mem<span style={{ color: 'var(--primary)' }}>Forensics</span>
                </div>
                <div style={{
                  fontSize: '0.65rem',
                  color: 'var(--text-faint)',
                  letterSpacing: '0.10em',
                  fontWeight: 600,
                  marginTop: 1,
                  textTransform: 'uppercase',
                }}>
                  Fileless Malware Detection
                </div>
              </div>
            </div>

            {/* Nav links */}
            <nav style={{ display: 'flex', gap: 4, flex: 1 }}>
              {[
                { to: '/',         icon: Upload, label: 'Upload'   },
                { to: '/analyses', icon: List,   label: 'Analyses' },
              ].map(({ to, icon: Icon, label }) => (
                <NavLink key={to} to={to} end={to === '/'} style={({ isActive }) => ({
                  display: 'flex', alignItems: 'center', gap: 8,
                  padding: '8px 18px', borderRadius: 9,
                  fontSize: '0.95rem', fontWeight: isActive ? 600 : 500,
                  color: isActive ? 'var(--primary)' : 'var(--text-muted)',
                  background: isActive ? 'var(--primary-muted)' : 'transparent',
                  textDecoration: 'none',
                  transition: 'all 0.15s',
                  border: isActive ? '1.5px solid rgba(26,63,173,0.2)' : '1.5px solid transparent',
                })}>
                  <Icon size={17} />
                  {label}
                </NavLink>
              ))}
            </nav>

            {/* API status */}
            <div style={{
              display: 'flex', alignItems: 'center', gap: 8,
              background: apiHealth === 'online' ? 'var(--success-muted)' : apiHealth === 'offline' ? 'var(--danger-muted)' : 'var(--neutral-muted)',
              padding: '7px 14px', borderRadius: 8,
              border: `1px solid ${apiHealth === 'online' ? 'rgba(20,107,56,0.2)' : apiHealth === 'offline' ? 'rgba(200,25,42,0.2)' : 'var(--border)'}`,
            }}>
              <span className={`status-dot ${apiHealth === 'online' ? 'online' : apiHealth === 'offline' ? 'offline' : ''}`}
                style={{ background: apiHealth === 'checking' ? 'var(--text-faint)' : undefined }} />
              <span style={{
                fontSize: '0.8rem',
                color: apiHealth === 'online' ? 'var(--success)' : apiHealth === 'offline' ? 'var(--danger)' : 'var(--text-faint)',
                fontFamily: 'var(--font-mono)',
                fontWeight: 600,
                letterSpacing: '0.02em',
              }}>
                API {apiHealth}
              </span>
            </div>

          </div>
        </div>
      </header>

      {/* ── Main ── */}
      <main style={{ maxWidth: 1400, margin: '0 auto', padding: '40px 36px 60px' }}>
        <Routes>
          <Route path="/"               element={<UploadPage />} />
          <Route path="/analyses"       element={<AnalysesPage />} />
          <Route path="/analysis/:taskId" element={<DashboardPage />} />
        </Routes>
      </main>
    </div>
  )
}
