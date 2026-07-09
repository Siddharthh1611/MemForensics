import { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import {
  RadarChart, Radar, PolarGrid, PolarAngleAxis, PolarRadiusAxis,
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell, Legend,
} from 'recharts'
import {
  AlertTriangle, Activity, Network, Shield, Download,
  ChevronDown, ChevronRight, ArrowLeft, Loader, FileJson, Globe,
  CheckCircle, Clock, Info,
} from 'lucide-react'
import useAnalysisPoller from '../hooks/useAnalysisPoller'
import { getJsonReportUrl, getHtmlReportUrl } from '../services/api'

/* ── Helpers ──────────────────────────────────────────────────────────────── */

const VERDICT_STYLES = {
  clean:      { color: '#16a34a', bg: '#dcfce7', border: '#86efac', label: 'CLEAN',      icon: CheckCircle },
  suspicious: { color: '#d97706', bg: '#fef3c7', border: '#fcd34d', label: 'SUSPICIOUS', icon: AlertTriangle },
  malicious:  { color: '#dc2626', bg: '#fee2e2', border: '#fca5a5', label: 'MALICIOUS',  icon: AlertTriangle },
  pending:    { color: '#6b7280', bg: '#f3f4f6', border: '#d1d5db', label: 'PENDING',    icon: Clock },
}

const SEV_COLORS = {
  critical: '#dc2626',
  high:     '#ea580c',
  medium:   '#d97706',
  low:      '#2563eb',
}

const SEV_BG = {
  critical: '#fee2e2',
  high:     '#ffedd5',
  medium:   '#fef3c7',
  low:      '#dbeafe',
}

/* ── SectionCard ────────────────────────────────────────────────────────── */
function SectionCard({ title, icon: Icon, children, accent = 'var(--primary)', count, defaultOpen = true }) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <div style={{
      background: 'var(--bg-paper)', border: '1px solid var(--border)',
      borderRadius: 10, marginBottom: 16, overflow: 'hidden',
      boxShadow: 'var(--shadow-sm)',
    }}>
      <div
        onClick={() => setOpen(o => !o)}
        style={{
          display: 'flex', alignItems: 'center', gap: 9,
          padding: '13px 18px', cursor: 'pointer',
          borderBottom: open ? '1px solid var(--border-light)' : 'none',
          background: open ? 'var(--bg-paper)' : 'var(--bg-raised)',
          transition: 'background 0.15s',
        }}
      >
        {Icon && (
          <div style={{ width: 28, height: 28, borderRadius: 7, background: `${accent}15`,
            display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <Icon size={14} color={accent} />
          </div>
        )}
        <span style={{ fontWeight: 600, fontSize: '0.88rem', color: 'var(--text-primary)', flex: 1 }}>
          {title}
        </span>
        {count !== undefined && (
          <span style={{
            fontSize: '0.72rem', color: 'var(--text-muted)',
            background: 'var(--bg-raised)', borderRadius: 20,
            padding: '2px 9px', fontWeight: 600, border: '1px solid var(--border)',
          }}>
            {count}
          </span>
        )}
        {open
          ? <ChevronDown size={15} color="var(--text-faint)" />
          : <ChevronRight size={15} color="var(--text-faint)" />
        }
      </div>
      {open && <div style={{ padding: 18 }}>{children}</div>}
    </div>
  )
}

/* ── StatusTracker ──────────────────────────────────────────────────────── */
function StatusTracker({ status, mode, vol2Profile }) {
  const steps = [
    { label: 'Upload received',     done: true },
    { label: 'Task queued',         done: ['running','completed','failed','partial'].includes(status) },
    { label: mode !== 'vol3' ? 'Profile detection' : 'Skipped', skip: mode === 'vol3',
      done: ['completed','failed','partial'].includes(status) },
    { label: 'Plugin execution',    done: ['completed','failed','partial'].includes(status) },
    { label: 'Correlation engine',  done: ['completed','partial'].includes(status) },
    { label: 'Results stored',      done: ['completed','partial'].includes(status) },
  ]
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 0, flexWrap: 'wrap', padding: '8px 0' }}>
      {steps.map((s, i) => (
        <div key={i} style={{ display: 'flex', alignItems: 'center' }}>
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 5, minWidth: 72 }}>
            <div style={{
              width: 30, height: 30, borderRadius: '50%',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontSize: '0.72rem', fontWeight: 700, fontFamily: 'var(--font-mono)',
              background: s.skip ? 'var(--bg-raised)' : s.done ? 'var(--primary)' : 'var(--bg-inset)',
              color: s.skip ? 'var(--text-faint)' : s.done ? '#fff' : 'var(--text-faint)',
              border: `2px solid ${s.skip ? 'var(--border)' : s.done ? 'var(--primary)' : 'var(--border)'}`,
              transition: 'all 0.3s',
            }}>
              {s.skip ? '—' : s.done ? '✓' : i + 1}
            </div>
            <span style={{
              fontSize: '0.62rem', fontWeight: 500,
              color: s.done ? 'var(--text-secondary)' : 'var(--text-faint)',
              textAlign: 'center', maxWidth: 68, lineHeight: 1.3,
            }}>
              {s.label}{i === 2 && vol2Profile ? `: ${vol2Profile}` : ''}
            </span>
          </div>
          {i < steps.length - 1 && (
            <div style={{
              width: 28, height: 2, margin: '0 2px', marginBottom: 22, flexShrink: 0,
              background: steps[i + 1].done ? 'var(--primary)' : 'var(--border)',
              borderRadius: 2, transition: 'background 0.3s',
            }} />
          )}
        </div>
      ))}
    </div>
  )
}

/* ── Custom Tooltip ─────────────────────────────────────────────────────── */
function CustomTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null
  return (
    <div style={{
      background: 'var(--bg-paper)', border: '1px solid var(--border)',
      borderRadius: 8, padding: '10px 14px', boxShadow: 'var(--shadow-md)',
      fontSize: '0.8rem',
    }}>
      <p style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: 4 }}>{label}</p>
      {payload.map((p, i) => (
        <p key={i} style={{ color: p.color || 'var(--text-secondary)' }}>
          {p.name}: <strong>{p.value}</strong>
        </p>
      ))}
    </div>
  )
}

/* ── Main Dashboard ─────────────────────────────────────────────────────── */
export default function DashboardPage() {
  const { taskId } = useParams()
  const navigate   = useNavigate()
  const { data, loading, error, status } = useAnalysisPoller(taskId, 3000)
  const [activeTab, setActiveTab] = useState('overview')

  if (loading && !data) return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '60vh', gap: 12, color: 'var(--text-muted)' }}>
      <Loader size={20} style={{ animation: 'spin 1s linear infinite' }} />
      <span style={{ fontSize: '0.9rem' }}>Loading analysis…</span>
      <style>{`@keyframes spin{from{transform:rotate(0)}to{transform:rotate(360deg)}}`}</style>
    </div>
  )

  if (error) return (
    <div style={{ textAlign: 'center', padding: 64 }}>
      <div style={{ width: 52, height: 52, borderRadius: '50%', background: '#fee2e2', display: 'flex', alignItems: 'center', justifyContent: 'center', margin: '0 auto 16px' }}>
        <AlertTriangle size={24} color="#dc2626" />
      </div>
      <p style={{ color: '#dc2626', fontWeight: 600, marginBottom: 4 }}>Failed to load analysis</p>
      <p style={{ color: 'var(--text-faint)', fontSize: '0.85rem' }}>{error}</p>
    </div>
  )

  if (!data) return null

  const verdict = data.overall_verdict || 'pending'
  const vs      = VERDICT_STYLES[verdict] || VERDICT_STYLES.pending
  const VIcon   = vs.icon

  /* Chart data */
  const radarData = [
    { subject: 'PowerShell',   value: (data.alerts||[]).filter(a=>a.rule.includes('POWERSHELL')).length * 3 },
    { subject: 'Injection',    value: (data.alerts||[]).filter(a=>a.rule.includes('MALFIND')).length * 5 },
    { subject: 'Network C2',   value: (data.alerts||[]).filter(a=>a.rule.includes('NETWORK')||a.rule.includes('C2')).length * 4 },
    { subject: 'Parent/Child', value: (data.alerts||[]).filter(a=>a.rule.includes('PARENT')).length * 3 },
    { subject: 'DLL Anomaly',  value: (data.alerts||[]).filter(a=>a.rule.includes('DLL')).length * 2 },
    { subject: 'LOLBins',      value: (data.alerts||[]).filter(a=>a.rule.includes('LOLBIN')).length * 3 },
    { subject: 'Masquerade',   value: (data.alerts||[]).filter(a=>a.rule.includes('DUPLICATE')).length * 4 },
  ]

  const scoreData = (data.suspicious_processes || [])
    .slice(0, 10)
    .map(p => ({ name: p.name, score: p.score, verdict: p.verdict }))

  const TABS = ['overview', 'processes', 'network', 'alerts', 'plugins']

  return (
    <div className="animate-fade-in">

      {/* ── Top header ── */}
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: 14, marginBottom: 24 }}>
        <button onClick={() => navigate('/analyses')} style={{
          background: 'var(--bg-paper)', border: '1px solid var(--border)',
          cursor: 'pointer', color: 'var(--text-muted)',
          padding: '7px 10px', borderRadius: 8, marginTop: 2,
          boxShadow: 'var(--shadow-xs)',
          display: 'flex', alignItems: 'center',
        }}>
          <ArrowLeft size={16} />
        </button>

        <div style={{ flex: 1 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginBottom: 5 }}>
            <h1 style={{ fontFamily: 'var(--font-body)', fontSize: '1.45rem',
              fontWeight: 700, color: 'var(--text-primary)', letterSpacing: '-0.025em' }}>
              {data.filename || 'Analysis'}
            </h1>
            <span style={{
              display: 'inline-flex', alignItems: 'center', gap: 5,
              padding: '4px 12px', borderRadius: 20, fontWeight: 700,
              fontSize: '0.75rem', letterSpacing: '0.06em',
              color: vs.color, background: vs.bg,
              border: `1px solid ${vs.border}`,
            }}>
              <VIcon size={12} />
              {vs.label}
            </span>
          </div>
          <p style={{ color: 'var(--text-faint)', fontSize: '0.78rem', fontFamily: 'var(--font-mono)' }}>
            {taskId} · Engine: {data.mode?.toUpperCase()} · Score: {data.total_score ?? '—'}
          </p>
        </div>

        {/* Download */}
        {['completed','partial'].includes(status) && (
          <div style={{ display: 'flex', gap: 8 }}>
            <a href={getJsonReportUrl(taskId)} target="_blank" rel="noreferrer" style={{
              display: 'flex', alignItems: 'center', gap: 5, padding: '7px 13px',
              background: 'var(--bg-paper)', border: '1px solid var(--border)',
              borderRadius: 8, color: 'var(--text-muted)', textDecoration: 'none',
              fontSize: '0.8rem', fontWeight: 500, boxShadow: 'var(--shadow-xs)',
            }}>
              <FileJson size={13}/> JSON
            </a>
            <a href={getHtmlReportUrl(taskId)} target="_blank" rel="noreferrer" style={{
              display: 'flex', alignItems: 'center', gap: 5, padding: '7px 13px',
              background: 'var(--primary)', border: '1px solid var(--primary)',
              borderRadius: 8, color: '#fff', textDecoration: 'none',
              fontSize: '0.8rem', fontWeight: 500, boxShadow: '0 2px 8px rgba(29,78,216,0.25)',
            }}>
              <Globe size={13}/> Report
            </a>
          </div>
        )}
      </div>

      {/* ── Status tracker ── */}
      {!['completed','failed','partial'].includes(status) && (
        <div style={{
          background: 'var(--bg-paper)', border: '1px solid var(--border)',
          borderRadius: 10, padding: '16px 20px', marginBottom: 20,
          boxShadow: 'var(--shadow-sm)',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14 }}>
            <Loader size={14} color="var(--primary)"
              style={{ animation: status === 'running' ? 'spin 1s linear infinite' : 'none' }} />
            <span style={{ color: 'var(--primary)', fontSize: '0.85rem', fontWeight: 600 }}>
              {status === 'running' ? 'Analysis in progress…' : 'Waiting for worker…'}
            </span>
          </div>
          <StatusTracker status={status} mode={data.mode} vol2Profile={data.vol2_profile} />
        </div>
      )}

      {/* ── Stat cards ── */}
      {['completed','partial'].includes(status) && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 14, marginBottom: 22 }}>
          {[
            {
              label: 'Suspicion Score',
              value: data.total_score,
              color: data.total_score > 9 ? '#dc2626' : data.total_score > 6 ? '#d97706' : '#16a34a',
              bg:    data.total_score > 9 ? '#fee2e2' : data.total_score > 6 ? '#fef3c7' : '#dcfce7',
            },
            { label: 'Alerts',        value: (data.alerts||[]).length,              color: '#ea580c', bg: '#ffedd5' },
            { label: 'Processes',     value: (data.processes||[]).length,            color: 'var(--primary)', bg: 'var(--primary-muted)' },
            { label: 'Network Conn.', value: (data.network_connections||[]).length,  color: '#7c3aed', bg: '#ede9fe' },
          ].map(s => (
            <div key={s.label} style={{
              background: 'var(--bg-paper)', border: '1px solid var(--border)',
              borderRadius: 10, padding: '16px 20px', boxShadow: 'var(--shadow-sm)',
            }}>
              <p style={{ fontSize: '0.7rem', fontWeight: 700, color: 'var(--text-faint)',
                textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 8 }}>
                {s.label}
              </p>
              <p style={{ fontSize: '2rem', fontWeight: 700, color: s.color, lineHeight: 1 }}>
                {s.value ?? '—'}
              </p>
            </div>
          ))}
        </div>
      )}

      {/* ── Tabs ── */}
      <div style={{
        display: 'flex', gap: 0, marginBottom: 18,
        background: 'var(--bg-paper)', border: '1px solid var(--border)',
        borderRadius: 10, padding: 5, boxShadow: 'var(--shadow-xs)',
        width: 'fit-content',
      }}>
        {TABS.map(t => (
          <button key={t} onClick={() => setActiveTab(t)} style={{
            padding: '7px 16px', background: activeTab === t ? 'var(--primary)' : 'none',
            border: 'none', cursor: 'pointer',
            fontSize: '0.83rem', fontWeight: activeTab === t ? 600 : 500,
            color: activeTab === t ? '#fff' : 'var(--text-muted)',
            borderRadius: 7, textTransform: 'capitalize',
            transition: 'all 0.15s',
            boxShadow: activeTab === t ? '0 2px 6px rgba(29,78,216,0.25)' : 'none',
          }}>
            {t}
          </button>
        ))}
      </div>

      {/* ── OVERVIEW TAB ── */}
      {activeTab === 'overview' && (
        <div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 16 }}>

            {/* Radar */}
            <SectionCard title="Threat Radar" icon={Activity} accent="var(--primary)">
              <ResponsiveContainer width="100%" height={270}>
                <RadarChart data={radarData}>
                  <PolarGrid stroke="var(--border)" />
                  <PolarAngleAxis dataKey="subject" tick={{ fill: 'var(--text-muted)', fontSize: 11, fontFamily: 'DM Sans' }} />
                  <PolarRadiusAxis angle={30} domain={[0, 12]} tick={{ fill: 'var(--text-faint)', fontSize: 9 }} />
                  <Radar name="Score" dataKey="value" stroke="var(--primary)"
                    fill="var(--primary)" fillOpacity={0.15} strokeWidth={2} />
                </RadarChart>
              </ResponsiveContainer>
              <p style={{ fontSize: '0.72rem', color: 'var(--text-faint)', textAlign: 'center', marginTop: 4 }}>
                Behavioral threat category scores
              </p>
            </SectionCard>

            {/* Score bar */}
            <SectionCard title="Process Suspicion Scores" icon={Shield} accent="#ea580c">
              {scoreData.length ? (
                <ResponsiveContainer width="100%" height={270}>
                  <BarChart data={scoreData} layout="vertical" margin={{ left: 0, right: 16, top: 4 }}>
                    <XAxis type="number" tick={{ fill: 'var(--text-faint)', fontSize: 10 }}
                      axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                    <YAxis type="category" dataKey="name" width={110}
                      tick={{ fill: 'var(--text-muted)', fontSize: 10, fontFamily: 'DM Mono' }}
                      axisLine={false} tickLine={false} />
                    <Tooltip content={<CustomTooltip />} />
                    <Bar dataKey="score" radius={4} maxBarSize={18}>
                      {scoreData.map((entry, i) => (
                        <Cell key={i}
                          fill={entry.verdict === 'malicious' ? '#dc2626' : entry.verdict === 'suspicious' ? '#d97706' : '#16a34a'}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div style={{ height: 270, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  <div style={{ textAlign: 'center' }}>
                    <CheckCircle size={32} color="var(--success)" style={{ margin: '0 auto 10px' }} />
                    <p style={{ color: 'var(--text-faint)', fontSize: '0.85rem' }}>No suspicious processes</p>
                  </div>
                </div>
              )}
            </SectionCard>
          </div>

          {/* Alerts preview */}
          {(data.alerts||[]).length > 0 && (
            <SectionCard title={`Top Alerts`} icon={AlertTriangle} accent="#dc2626" count={(data.alerts||[]).length}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {(data.alerts||[]).slice(0, 6).map((alert, i) => (
                  <AlertCard key={i} alert={alert} />
                ))}
                {(data.alerts||[]).length > 6 && (
                  <button onClick={() => setActiveTab('alerts')} style={{
                    background: 'var(--bg-raised)', border: '1px solid var(--border)',
                    borderRadius: 8, padding: '10px', color: 'var(--primary)',
                    cursor: 'pointer', fontSize: '0.82rem', fontWeight: 600,
                  }}>
                    View all {(data.alerts||[]).length} alerts →
                  </button>
                )}
              </div>
            </SectionCard>
          )}
        </div>
      )}

      {/* ── PROCESSES TAB ── */}
      {activeTab === 'processes' && (
        <SectionCard title="Process List" icon={Activity} count={(data.processes||[]).length}>
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>PID</th><th>PPID</th><th>Name</th><th>Threads</th>
                  <th>Session</th><th>Command Line</th><th>Source</th>
                </tr>
              </thead>
              <tbody>
                {(data.processes||[]).map((p, i) => {
                  const isSusp = (data.suspicious_processes||[]).some(sp => sp.pid === p.pid)
                  return (
                    <tr key={i} style={{ background: isSusp ? '#fffbeb' : '' }}>
                      <td>
                        <span style={{ fontFamily: 'var(--font-mono)', fontWeight: isSusp ? 700 : 400,
                          color: isSusp ? '#d97706' : 'var(--primary)' }}>
                          {p.pid}
                        </span>
                      </td>
                      <td style={{ color: 'var(--text-faint)' }}>{p.ppid}</td>
                      <td style={{ fontWeight: 600, color: isSusp ? '#d97706' : 'var(--text-primary)' }}>
                        {p.name}{isSusp && ' ⚠'}
                      </td>
                      <td style={{ color: 'var(--text-muted)' }}>{p.threads}</td>
                      <td style={{ color: 'var(--text-muted)' }}>{p.session}</td>
                      <td style={{ maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap', color: 'var(--text-faint)', fontSize: '0.72rem' }}>
                        {p.cmdline || '—'}
                      </td>
                      <td>
                        <SourceBadge source={p.source} />
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </SectionCard>
      )}

      {/* ── NETWORK TAB ── */}
      {activeTab === 'network' && (
        <SectionCard title="Network Connections" icon={Network} count={(data.network_connections||[]).length}>
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>PID</th><th>Process</th><th>Proto</th>
                  <th>Local</th><th>Remote</th><th>State</th><th>Source</th>
                </tr>
              </thead>
              <tbody>
                {(data.network_connections||[]).map((c, i) => {
                  const isSusp = (data.alerts||[]).some(a => a.pid === c.pid && a.rule.includes('NETWORK'))
                  return (
                    <tr key={i} style={{ background: isSusp ? '#fff1f2' : '' }}>
                      <td>
                        <span style={{ color: isSusp ? '#dc2626' : 'var(--primary)', fontFamily: 'var(--font-mono)' }}>
                          {c.pid}
                        </span>
                      </td>
                      <td style={{ fontWeight: 600, color: isSusp ? '#dc2626' : 'var(--text-primary)' }}>
                        {c.process || '—'}{isSusp && ' 🚨'}
                      </td>
                      <td>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem',
                          background: 'var(--bg-raised)', padding: '1px 7px', borderRadius: 4,
                          border: '1px solid var(--border)', color: 'var(--text-muted)' }}>
                          {c.proto}
                        </span>
                      </td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                        {c.local_addr}:{c.local_port}
                      </td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem',
                        color: isSusp ? '#dc2626' : 'var(--text-muted)', fontWeight: isSusp ? 600 : 400 }}>
                        {c.remote_addr || '—'}:{c.remote_port || '—'}
                      </td>
                      <td style={{ fontSize: '0.78rem', color: 'var(--text-faint)' }}>{c.state}</td>
                      <td><SourceBadge source={c.source} /></td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </SectionCard>
      )}

      {/* ── ALERTS TAB ── */}
      {activeTab === 'alerts' && (
        <SectionCard title="All Alerts" icon={AlertTriangle} accent="#dc2626" count={(data.alerts||[]).length}>
          {(data.alerts||[]).length === 0 ? (
            <div style={{ textAlign: 'center', padding: '48px 0' }}>
              <CheckCircle size={36} color="var(--success)" style={{ margin: '0 auto 12px' }} />
              <p style={{ fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 4 }}>No alerts</p>
              <p style={{ color: 'var(--text-faint)', fontSize: '0.83rem' }}>Memory image appears clean.</p>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {(data.alerts||[]).map((alert, i) => <AlertCard key={i} alert={alert} full />)}
            </div>
          )}
        </SectionCard>
      )}

      {/* ── PLUGINS TAB ── */}
      {activeTab === 'plugins' && (
        <SectionCard title="Plugin Results" icon={Shield} accent="#7c3aed" count={(data.plugin_results||[]).length}>
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr><th>Plugin</th><th>Engine</th><th>Status</th><th>Rows</th><th>Duration</th><th>Error</th></tr>
              </thead>
              <tbody>
                {(data.plugin_results||[]).map((r, i) => (
                  <tr key={i}>
                    <td>
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem',
                        color: 'var(--primary)', fontWeight: 500 }}>{r.plugin}</span>
                    </td>
                    <td><SourceBadge source={r.engine} /></td>
                    <td>
                      <span style={{
                        fontSize: '0.75rem', fontWeight: 600, padding: '2px 8px', borderRadius: 5,
                        background: r.status === 'success' ? '#dcfce7' : r.status === 'timeout' ? '#fef3c7' : '#fee2e2',
                        color: r.status === 'success' ? '#16a34a' : r.status === 'timeout' ? '#d97706' : '#dc2626',
                      }}>
                        {r.status}
                      </span>
                    </td>
                    <td style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                      {r.parsed_data ? r.parsed_data.length : '—'}
                    </td>
                    <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-faint)', fontSize: '0.75rem' }}>
                      {r.duration_seconds != null ? `${r.duration_seconds.toFixed(1)}s` : '—'}
                    </td>
                    <td style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap', color: '#dc2626', fontSize: '0.72rem' }}>
                      {r.error || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </SectionCard>
      )}

      <style>{`@keyframes spin{from{transform:rotate(0)}to{transform:rotate(360deg)}}`}</style>
    </div>
  )
}

/* ── Reusable sub-components ─────────────────────────────────────────────── */

function AlertCard({ alert, full = false }) {
  return (
    <div style={{
      borderLeft: `3px solid ${SEV_COLORS[alert.severity] || '#6b7280'}`,
      background: SEV_BG[alert.severity] ? `${SEV_BG[alert.severity]}50` : 'var(--bg-raised)',
      borderRadius: '0 8px 8px 0',
      padding: '11px 14px',
      border: `1px solid ${SEV_BG[alert.severity] || 'var(--border)'}`,
      borderLeft: `3px solid ${SEV_COLORS[alert.severity] || '#6b7280'}`,
    }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 7, marginBottom: 5, flexWrap: 'wrap' }}>
        <span style={{
          fontSize: '0.68rem', fontWeight: 700, padding: '2px 7px', borderRadius: 4,
          background: SEV_BG[alert.severity] || 'var(--neutral-muted)',
          color: SEV_COLORS[alert.severity] || 'var(--neutral)',
          letterSpacing: '0.05em', textTransform: 'uppercase',
          border: `1px solid ${SEV_COLORS[alert.severity]}44`,
        }}>{alert.severity}</span>
        <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem',
          color: 'var(--primary)', fontWeight: 600 }}>{alert.rule}</span>
        {alert.pid && <span style={{ color: 'var(--text-faint)', fontSize: '0.74rem' }}>PID {alert.pid}</span>}
        {alert.process && <span style={{ color: 'var(--text-muted)', fontSize: '0.78rem' }}>[{alert.process}]</span>}
        <span style={{ marginLeft: 'auto', fontFamily: 'var(--font-mono)',
          color: SEV_COLORS[alert.severity], fontSize: '0.78rem', fontWeight: 700 }}>
          +{alert.score} pts
        </span>
      </div>
      <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', lineHeight: 1.5, marginBottom: alert.mitre_technique ? 5 : 0 }}>
        {alert.description}
      </p>
      {alert.mitre_technique && (
        <p style={{ fontSize: '0.72rem', color: 'var(--text-faint)', fontFamily: 'var(--font-mono)' }}>
          MITRE ATT&CK: {alert.mitre_technique}
        </p>
      )}
      {full && alert.evidence && Object.keys(alert.evidence).length > 0 && (
        <pre style={{
          fontSize: '0.7rem', color: 'var(--text-muted)',
          background: 'var(--bg-raised)',
          border: '1px solid var(--border)',
          borderRadius: 6, padding: '10px 12px',
          overflowX: 'auto', marginTop: 8,
          fontFamily: 'var(--font-mono)', maxHeight: 130,
          lineHeight: 1.5,
        }}>
          {JSON.stringify(alert.evidence, null, 2)}
        </pre>
      )}
    </div>
  )
}

function SourceBadge({ source }) {
  const isVol3 = source === 'vol3'
  return (
    <span style={{
      fontSize: '0.68rem', padding: '2px 7px', borderRadius: 4,
      background: isVol3 ? 'var(--primary-muted)' : 'var(--bg-raised)',
      color: isVol3 ? 'var(--primary)' : 'var(--text-muted)',
      fontFamily: 'var(--font-mono)', fontWeight: 500,
      border: `1px solid ${isVol3 ? '#bfdbfe' : 'var(--border)'}`,
    }}>
      {source}
    </span>
  )
}
