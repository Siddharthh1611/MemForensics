import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { RefreshCw, Trash2, Eye, AlertTriangle, Search } from 'lucide-react'
import { listAnalyses, deleteAnalysis } from '../services/api'
import { formatDistanceToNow } from 'date-fns'

const STATUS_META = {
  pending:   { color: '#4b5563', bg: '#f3f4f6',  dot: '#9ca3af' },
  running:   { color: '#1a3fad', bg: '#dbeafe',  dot: '#2563eb' },
  completed: { color: '#146b38', bg: '#d1fae5',  dot: '#22c55e' },
  failed:    { color: '#c8192a', bg: '#fde8ea',  dot: '#ef4444' },
  partial:   { color: '#c2690a', bg: '#fef3c7',  dot: '#f59e0b' },
}

const VERDICT_META = {
  clean:      { color: '#146b38', bg: '#d1fae5', border: 'rgba(20,107,56,0.2)' },
  suspicious: { color: '#c2690a', bg: '#fef3c7', border: 'rgba(194,105,10,0.2)' },
  malicious:  { color: '#c8192a', bg: '#fde8ea', border: 'rgba(200,25,42,0.2)' },
  pending:    { color: '#4b5563', bg: '#f3f4f6', border: 'rgba(75,85,99,0.15)' },
}

const SUMMARY_CARDS = [
  { key: 'total',     label: 'Total',     color: 'var(--primary)',  bg: 'var(--primary-muted)', border: 'rgba(26,63,173,0.15)' },
  { key: 'malicious', label: 'Malicious', color: '#c8192a', bg: '#fde8ea', border: 'rgba(200,25,42,0.15)' },
  { key: 'suspicious',label: 'Suspicious',color: '#c2690a', bg: '#fef3c7', border: 'rgba(194,105,10,0.15)' },
  { key: 'clean',     label: 'Clean',     color: '#146b38', bg: '#d1fae5', border: 'rgba(20,107,56,0.15)' },
]

export default function AnalysesPage() {
  const navigate = useNavigate()
  const [analyses, setAnalyses] = useState([])
  const [total, setTotal]       = useState(0)
  const [loading, setLoading]   = useState(true)
  const [error, setError]       = useState(null)
  const [search, setSearch]     = useState('')

  const load = async () => {
    setLoading(true)
    try {
      const res = await listAnalyses({ limit: 50 })
      setAnalyses(res.data.analyses || [])
      setTotal(res.data.total || 0)
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const handleDelete = async (taskId, e) => {
    e.stopPropagation()
    if (!confirm('Delete this analysis?')) return
    await deleteAnalysis(taskId)
    setAnalyses(prev => prev.filter(a => a.task_id !== taskId))
  }

  const timeAgo = dt => {
    if (!dt) return '—'
    try { return formatDistanceToNow(new Date(dt), { addSuffix: true }) }
    catch { return dt }
  }

  const filtered = analyses.filter(a => {
    if (!search) return true
    const q = search.toLowerCase()
    return (a.filename || '').toLowerCase().includes(q)
      || (a.task_id || '').toLowerCase().includes(q)
      || (a.status || '').toLowerCase().includes(q)
  })

  const counts = {
    total: analyses.length,
    malicious: analyses.filter(a => a.overall_verdict === 'malicious').length,
    suspicious: analyses.filter(a => a.overall_verdict === 'suspicious').length,
    clean: analyses.filter(a => a.overall_verdict === 'clean').length,
  }

  return (
    <div className="animate-fade-in">

      {/* ── Header ── */}
      <div style={{ marginBottom: 36 }}>
        <h1 style={{
          fontFamily: 'var(--font-body)',
          fontSize: '2.1rem', fontWeight: 700,
          color: 'var(--text-primary)', letterSpacing: '-0.04em', marginBottom: 6,
          lineHeight: 1.15,
        }}>
          Analysis History
        </h1>
        <p style={{ color: 'var(--text-muted)', fontSize: '0.95rem' }}>
          {total} analyses total &mdash; showing {filtered.length}
        </p>
      </div>

      {/* ── Summary cards ── */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 16, marginBottom: 28 }}>
        {SUMMARY_CARDS.map(s => (
          <div key={s.label} style={{
            background: 'var(--bg-paper)',
            border: `1.5px solid ${s.border}`,
            borderRadius: 13,
            padding: '22px 24px',
            boxShadow: 'var(--shadow-sm)',
          }}>
            <p style={{
              fontSize: '0.72rem', fontWeight: 700,
              color: 'var(--text-faint)',
              textTransform: 'uppercase', letterSpacing: '0.09em', marginBottom: 10,
            }}>
              {s.label}
            </p>
            <p style={{
              fontSize: '2.4rem', fontWeight: 700,
              color: s.color, lineHeight: 1,
              letterSpacing: '-0.03em',
            }}>
              {counts[s.key]}
            </p>
          </div>
        ))}
      </div>

      {/* ── Toolbar ── */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 18, alignItems: 'center' }}>
        <div style={{ flex: 1, position: 'relative', maxWidth: 420 }}>
          <Search size={16} style={{
            position: 'absolute', left: 13, top: '50%',
            transform: 'translateY(-50%)', color: 'var(--text-faint)',
          }} />
          <input
            value={search}
            onChange={e => setSearch(e.target.value)}
            placeholder="Search by filename, task ID, or status…"
            style={{
              width: '100%', padding: '10px 14px 10px 38px',
              background: 'var(--bg-paper)', border: '1.5px solid var(--border)',
              borderRadius: 9, fontSize: '0.92rem', color: 'var(--text-primary)',
              fontFamily: 'var(--font-body)', outline: 'none',
              boxShadow: 'var(--shadow-xs)',
              transition: 'border-color 0.15s',
            }}
            onFocus={e => e.target.style.borderColor = 'var(--primary)'}
            onBlur={e => e.target.style.borderColor = 'var(--border)'}
          />
        </div>
        <button onClick={load} style={{
          display: 'flex', alignItems: 'center', gap: 7,
          background: 'var(--bg-paper)', border: '1.5px solid var(--border)',
          borderRadius: 9, padding: '10px 18px', color: 'var(--text-muted)',
          cursor: 'pointer', fontSize: '0.9rem', fontWeight: 600,
          boxShadow: 'var(--shadow-xs)', fontFamily: 'var(--font-body)',
        }}>
          <RefreshCw size={15} style={{ animation: loading ? 'spin 1s linear infinite' : 'none' }} />
          Refresh
        </button>
      </div>

      {/* ── Error ── */}
      {error && (
        <div style={{
          background: 'var(--danger-muted)', border: '1.5px solid rgba(200,25,42,0.25)',
          borderRadius: 11, padding: '14px 18px',
          color: 'var(--danger)', marginBottom: 18, fontSize: '0.9rem', fontWeight: 500,
        }}>
          {error}
        </div>
      )}

      {/* ── Empty state ── */}
      {!loading && filtered.length === 0 ? (
        <div style={{
          textAlign: 'center', padding: '96px 0',
          background: 'var(--bg-paper)', border: '1.5px solid var(--border)',
          borderRadius: 14, boxShadow: 'var(--shadow-sm)',
        }}>
          <AlertTriangle size={42} color="var(--text-faint)" style={{ margin: '0 auto 18px' }} />
          <p style={{ fontSize: '1.1rem', fontWeight: 700, color: 'var(--text-secondary)', marginBottom: 6 }}>
            {search ? 'No matching analyses' : 'No analyses yet'}
          </p>
          <p style={{ fontSize: '0.9rem', color: 'var(--text-faint)' }}>
            {search ? 'Try a different search term.' : 'Upload a RAM dump to get started.'}
          </p>
        </div>
      ) : (
        <div style={{
          background: 'var(--bg-paper)', border: '1.5px solid var(--border)',
          borderRadius: 14, overflow: 'hidden', boxShadow: 'var(--shadow-sm)',
        }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Task ID</th>
                <th>Filename</th>
                <th>Engine</th>
                <th>Status</th>
                <th>Verdict</th>
                <th>Score</th>
                <th>Created</th>
                <th style={{ width: 90 }}></th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(a => {
                const sm = STATUS_META[a.status] || STATUS_META.pending
                const vm = VERDICT_META[a.overall_verdict] || VERDICT_META.pending
                return (
                  <tr
                    key={a.task_id}
                    onClick={() => navigate(`/analysis/${a.task_id}`)}
                    style={{ cursor: 'pointer', transition: 'background 0.12s' }}
                  >
                    <td>
                      <span style={{
                        fontFamily: 'var(--font-mono)', fontSize: '0.82rem',
                        color: 'var(--primary)', fontWeight: 600,
                        background: 'var(--primary-muted)', padding: '3px 8px',
                        borderRadius: 5,
                      }}>
                        {a.task_id.slice(0, 8)}…
                      </span>
                    </td>
                    <td style={{
                      maxWidth: 240, overflow: 'hidden',
                      textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                      fontWeight: 600, color: 'var(--text-primary)',
                      fontSize: '0.9rem',
                    }}>
                      {a.filename || '—'}
                    </td>
                    <td>
                      <span style={{
                        background: 'var(--bg-raised)', borderRadius: 6,
                        padding: '3px 10px', fontSize: '0.75rem',
                        fontFamily: 'var(--font-mono)', color: 'var(--text-muted)',
                        textTransform: 'uppercase', fontWeight: 600,
                        border: '1px solid var(--border)',
                      }}>{a.mode}</span>
                    </td>
                    <td>
                      <span style={{
                        display: 'inline-flex', alignItems: 'center', gap: 6,
                        fontSize: '0.82rem', fontWeight: 700,
                        color: sm.color, background: sm.bg,
                        padding: '4px 12px', borderRadius: 24,
                      }}>
                        <span style={{
                          width: 7, height: 7, borderRadius: '50%',
                          background: sm.dot, flexShrink: 0,
                          animation: a.status === 'running' ? 'pulse 1.5s ease infinite' : 'none',
                        }} />
                        {a.status}
                      </span>
                    </td>
                    <td>
                      {a.overall_verdict ? (
                        <span style={{
                          fontWeight: 700, fontSize: '0.78rem',
                          color: vm.color, background: vm.bg,
                          padding: '4px 12px', borderRadius: 24,
                          textTransform: 'uppercase', letterSpacing: '0.05em',
                          border: `1px solid ${vm.border}`,
                        }}>{a.overall_verdict}</span>
                      ) : <span style={{ color: 'var(--text-faint)' }}>—</span>}
                    </td>
                    <td>
                      <span style={{
                        fontFamily: 'var(--font-mono)', fontSize: '0.9rem', fontWeight: 700,
                        color: a.total_score > 6 ? 'var(--danger)' : 'var(--text-muted)',
                      }}>
                        {a.total_score ?? '—'}
                      </span>
                    </td>
                    <td style={{ color: 'var(--text-faint)', fontSize: '0.84rem' }}>
                      {timeAgo(a.created_at)}
                    </td>
                    <td onClick={e => e.stopPropagation()}>
                      <div style={{ display: 'flex', gap: 3, justifyContent: 'flex-end' }}>
                        <button
                          onClick={() => navigate(`/analysis/${a.task_id}`)}
                          title="View"
                          style={{
                            background: 'none', border: 'none', cursor: 'pointer',
                            color: 'var(--text-faint)', padding: '6px 8px', borderRadius: 7,
                            transition: 'all 0.13s',
                          }}
                          onMouseEnter={e => { e.currentTarget.style.background='var(--primary-muted)'; e.currentTarget.style.color='var(--primary)' }}
                          onMouseLeave={e => { e.currentTarget.style.background='none'; e.currentTarget.style.color='var(--text-faint)' }}
                        >
                          <Eye size={16} />
                        </button>
                        <button
                          onClick={e => handleDelete(a.task_id, e)}
                          title="Delete"
                          style={{
                            background: 'none', border: 'none', cursor: 'pointer',
                            color: 'var(--text-faint)', padding: '6px 8px', borderRadius: 7,
                            transition: 'all 0.13s',
                          }}
                          onMouseEnter={e => { e.currentTarget.style.background='var(--danger-muted)'; e.currentTarget.style.color='var(--danger)' }}
                          onMouseLeave={e => { e.currentTarget.style.background='none'; e.currentTarget.style.color='var(--text-faint)' }}
                        >
                          <Trash2 size={16} />
                        </button>
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}

      <style>{`
        @keyframes spin { from{transform:rotate(0)} to{transform:rotate(360deg)} }
        @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:0.4} }
      `}</style>
    </div>
  )
}
