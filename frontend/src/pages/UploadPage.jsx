import { useState, useCallback } from 'react'
import { useDropzone } from 'react-dropzone'
import { useNavigate } from 'react-router-dom'
import { Upload, Cpu, Zap, AlertCircle, Loader, FileCheck, ArrowRight, CheckCircle2 } from 'lucide-react'
import { uploadDump, startAnalysis } from '../services/api'

const MODES = [
  {
    id: 'hybrid',
    label: 'Hybrid Mode',
    icon: Zap,
    desc: 'Run Volatility 2 & 3 simultaneously for maximum detection coverage',
    color: 'var(--primary)',
    bg: 'var(--primary-muted)',
    borderColor: 'rgba(26,63,173,0.35)',
    recommended: true,
  },
  {
    id: 'vol3',
    label: 'Volatility 3',
    icon: Cpu,
    desc: 'Modern, faster analysis using Volatility 3 exclusively',
    color: '#6d28d9',
    bg: '#ede9fe',
    borderColor: 'rgba(109,40,217,0.3)',
  },
  {
    id: 'vol2',
    label: 'Volatility 2',
    icon: Cpu,
    desc: 'Legacy mode with wider profile support for older memory images',
    color: 'var(--neutral)',
    bg: 'var(--neutral-muted)',
    borderColor: 'rgba(75,85,99,0.25)',
  },
]

const ALLOWED_EXTS = ['.raw', '.img', '.mem', '.dmp', '.dump', '.vmem', '.bin', '.lime', '.core', '.dd']

const DETECTIONS = [
  { label: 'Process Injection', sub: 'MALFIND, DLL injection, hollow processes' },
  { label: 'C2 Communication', sub: 'Suspicious network sockets & connections' },
  { label: 'LOLBin Abuse', sub: 'PowerShell, WMI, certutil misuse' },
  { label: 'DLL Anomalies', sub: 'Unusual load paths & hijack attempts' },
  { label: 'Parent Spoofing', sub: 'Parent / child process mismatches' },
  { label: 'Code Masquerade', sub: 'Duplicate process name impersonation' },
]

function formatBytes(bytes) {
  if (!bytes) return '0 B'
  const k = 1024, sizes = ['B', 'KB', 'MB', 'GB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`
}

export default function UploadPage() {
  const navigate = useNavigate()
  const [selectedFile, setSelectedFile] = useState(null)
  const [mode, setMode]                 = useState('hybrid')
  const [phase, setPhase]               = useState('idle')
  const [progress, setProgress]         = useState(0)
  const [bytesUploaded, setBytesUploaded] = useState(0)
  const [statusMsg, setStatusMsg]       = useState('')
  const [errorMsg, setErrorMsg]         = useState('')

  const onDrop = useCallback(accepted => {
    if (accepted.length > 0) {
      setSelectedFile(accepted[0])
      setPhase('idle')
      setErrorMsg('')
    }
  }, [])

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop, multiple: false,
    accept: {
      'application/octet-stream': ALLOWED_EXTS,
      'application/x-raw-disk-image': ALLOWED_EXTS,
    },
    validator: (file) => {
      const ext = '.' + file.name.split('.').pop().toLowerCase()
      if (ALLOWED_EXTS.includes(ext)) return null
      return { code: 'wrong-extension', message: `Unsupported format. Use: ${ALLOWED_EXTS.join(', ')}` }
    },
  })

  const handleSubmit = async () => {
    if (!selectedFile) return
    setErrorMsg('')
    try {
      setPhase('uploading')
      setStatusMsg('Uploading memory dump…')
      const uploadRes = await uploadDump(selectedFile, (pct, bytes) => {
        setProgress(pct); setBytesUploaded(bytes || 0)
      })
      const fileId = uploadRes.data.file_id
      setProgress(100)
      setPhase('analyzing')
      setStatusMsg('Queuing analysis task…')
      const analysisRes = await startAnalysis(fileId, mode)
      const taskId = analysisRes.data.task_id
      setPhase('done')
      setStatusMsg('Analysis queued!')
      setTimeout(() => navigate(`/analysis/${taskId}`), 800)
    } catch (err) {
      setPhase('error')
      setErrorMsg(err.message || 'An error occurred')
    }
  }

  const isRunning = phase === 'uploading' || phase === 'analyzing'

  return (
    <div className="animate-fade-in" style={{ maxWidth: 1060, margin: '0 auto' }}>

      {/* ── Page Header ── */}
      <div style={{ marginBottom: 44 }}>
        <div style={{
          display: 'inline-flex', alignItems: 'center', gap: 7,
          background: 'var(--primary-muted)',
          color: 'var(--primary)',
          padding: '5px 16px', borderRadius: 24,
          fontSize: '0.75rem', fontWeight: 700,
          letterSpacing: '0.09em', marginBottom: 18,
          border: '1px solid rgba(26,63,173,0.18)',
        }}>
          MEMORY FORENSICS PLATFORM
        </div>
        <h1 style={{
          fontFamily: 'var(--font-body)',
          fontSize: '2.5rem',
          fontWeight: 700,
          color: 'var(--text-primary)',
          letterSpacing: '-0.04em',
          marginBottom: 14,
          lineHeight: 1.15,
          maxWidth: 680,
        }}>
          Upload RAM Dump for Analysis
        </h1>
        <p style={{
          color: 'var(--text-muted)',
          fontSize: '1.05rem',
          maxWidth: 600,
          lineHeight: 1.7,
        }}>
          Detect fileless malware through behavioral correlation across Volatility 2 &amp; 3 plugin outputs.
          Supports Windows, Linux, and macOS memory images up to 20&nbsp;GB.
        </p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 340px', gap: 28, alignItems: 'start' }}>

        {/* ── Left column ── */}
        <div>

          {/* Drop Zone */}
          <div
            {...getRootProps()}
            style={{
              border: `2.5px dashed ${isDragActive ? 'var(--primary)' : selectedFile ? 'var(--success)' : 'var(--border)'}`,
              borderRadius: 16,
              padding: '56px 40px',
              textAlign: 'center',
              cursor: 'pointer',
              background: isDragActive
                ? '#eff6ff'
                : selectedFile
                  ? '#f0fdf8'
                  : 'var(--bg-paper)',
              transition: 'all 0.2s ease',
              marginBottom: 24,
              boxShadow: isDragActive
                ? '0 0 0 5px rgba(26,63,173,0.12), var(--shadow-md)'
                : selectedFile
                  ? '0 0 0 4px rgba(20,107,56,0.10), var(--shadow-sm)'
                  : 'var(--shadow-sm)',
            }}
          >
            <input {...getInputProps()} />
            {selectedFile ? (
              <div>
                <div style={{
                  width: 64, height: 64, borderRadius: 14,
                  background: 'var(--success-muted)',
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  margin: '0 auto 18px',
                  boxShadow: '0 4px 14px rgba(20,107,56,0.18)',
                }}>
                  <FileCheck size={32} color="var(--success)" />
                </div>
                <p style={{
                  fontFamily: 'var(--font-mono)',
                  fontSize: '1.05rem',
                  color: 'var(--text-primary)',
                  fontWeight: 600, marginBottom: 6,
                }}>
                  {selectedFile.name}
                </p>
                <p style={{ color: 'var(--text-faint)', fontSize: '0.9rem' }}>
                  {formatBytes(selectedFile.size)} · Click or drop to replace
                </p>
              </div>
            ) : (
              <div>
                <div style={{
                  width: 68, height: 68, borderRadius: 16,
                  background: isDragActive ? 'var(--primary-muted)' : 'var(--bg-raised)',
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  margin: '0 auto 18px', transition: 'all 0.2s',
                  boxShadow: isDragActive ? 'var(--shadow-blue)' : 'var(--shadow-xs)',
                }}>
                  <Upload size={30} color={isDragActive ? 'var(--primary)' : 'var(--text-faint)'} />
                </div>
                <p style={{
                  color: isDragActive ? 'var(--primary)' : 'var(--text-secondary)',
                  fontSize: '1.1rem', fontWeight: 600, marginBottom: 8,
                }}>
                  {isDragActive ? 'Drop the RAM dump here' : 'Drag & drop or click to select'}
                </p>
                <p style={{ color: 'var(--text-faint)', fontSize: '0.85rem' }}>
                  Supported: {ALLOWED_EXTS.join(', ')} · Max 20 GB
                </p>
              </div>
            )}
          </div>

          {/* Engine Selection */}
          <div style={{ marginBottom: 24 }}>
            <p style={{
              color: 'var(--text-muted)', fontSize: '0.75rem', fontWeight: 700,
              textTransform: 'uppercase', letterSpacing: '0.10em', marginBottom: 12,
            }}>
              Analysis Engine
            </p>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
              {MODES.map(m => (
                <button
                  key={m.id}
                  onClick={() => setMode(m.id)}
                  style={{
                    border: `2px solid ${mode === m.id ? m.color : 'var(--border)'}`,
                    borderRadius: 12, padding: '18px 16px',
                    background: mode === m.id ? m.bg : 'var(--bg-paper)',
                    cursor: 'pointer', textAlign: 'left',
                    transition: 'all 0.17s', position: 'relative',
                    boxShadow: mode === m.id ? `0 0 0 4px ${m.borderColor}, var(--shadow-sm)` : 'var(--shadow-xs)',
                  }}
                >
                  {m.recommended && (
                    <span style={{
                      position: 'absolute', top: -1, right: 12,
                      background: 'var(--primary)', color: '#fff',
                      fontSize: '0.62rem', fontWeight: 700,
                      padding: '2px 9px', borderRadius: '0 0 7px 7px',
                      letterSpacing: '0.07em',
                    }}>RECOMMENDED</span>
                  )}
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 7 }}>
                    <m.icon size={17} color={mode === m.id ? m.color : 'var(--text-faint)'} />
                    <span style={{
                      fontWeight: 700, fontSize: '0.92rem',
                      color: mode === m.id ? m.color : 'var(--text-secondary)',
                    }}>{m.label}</span>
                  </div>
                  <p style={{ fontSize: '0.78rem', color: 'var(--text-faint)', lineHeight: 1.5 }}>{m.desc}</p>
                </button>
              ))}
            </div>
          </div>

          {/* Progress */}
          {isRunning && (
            <div style={{
              background: 'var(--bg-paper)', border: '1px solid var(--border)',
              borderRadius: 12, padding: '18px 22px', marginBottom: 20,
              boxShadow: 'var(--shadow-sm)',
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 10, alignItems: 'center' }}>
                <span style={{ fontSize: '0.92rem', color: 'var(--primary)', fontWeight: 600 }}>
                  {statusMsg}
                </span>
                {phase === 'uploading' && (
                  <span style={{ fontSize: '0.82rem', color: 'var(--text-faint)', fontFamily: 'var(--font-mono)' }}>
                    {bytesUploaded > 0 ? `${(bytesUploaded / (1024 ** 3)).toFixed(2)} GB` : `${progress}%`}
                  </span>
                )}
              </div>
              <div style={{ height: 7, background: 'var(--bg-raised)', borderRadius: 6, overflow: 'hidden' }}>
                <div style={{
                  height: '100%',
                  width: phase === 'uploading' ? `${progress}%` : '100%',
                  background: 'linear-gradient(90deg, var(--primary), #4f46e5)',
                  borderRadius: 6, transition: 'width 0.3s ease',
                  animation: phase === 'analyzing' ? 'shimmer 1.5s ease infinite' : 'none',
                  backgroundSize: '200% 100%',
                }} />
              </div>
            </div>
          )}

          {/* Error */}
          {phase === 'error' && (
            <div style={{
              display: 'flex', gap: 13, alignItems: 'flex-start',
              background: 'var(--danger-muted)', border: '1.5px solid rgba(200,25,42,0.25)',
              borderRadius: 12, padding: '15px 20px', marginBottom: 20,
            }}>
              <AlertCircle size={20} color="var(--danger)" style={{ flexShrink: 0, marginTop: 1 }} />
              <div>
                <p style={{ color: 'var(--danger)', fontSize: '0.9rem', fontWeight: 600 }}>Upload failed</p>
                <p style={{ color: '#a01020', fontSize: '0.83rem', marginTop: 2 }}>{errorMsg}</p>
              </div>
            </div>
          )}

          {/* Submit */}
          <button
            onClick={handleSubmit}
            disabled={!selectedFile || isRunning}
            style={{
              width: '100%', padding: '16px 32px', borderRadius: 11, border: 'none',
              background: !selectedFile || isRunning
                ? 'var(--bg-inset)'
                : 'linear-gradient(135deg, #1a3fad 0%, #2563eb 60%, #3b82f6 100%)',
              color: !selectedFile || isRunning ? 'var(--text-faint)' : '#fff',
              fontWeight: 700, fontSize: '1.0rem',
              fontFamily: 'var(--font-body)',
              cursor: !selectedFile || isRunning ? 'not-allowed' : 'pointer',
              display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 10,
              transition: 'all 0.2s',
              letterSpacing: '-0.01em',
              boxShadow: !selectedFile || isRunning ? 'none' : '0 6px 20px rgba(26,63,173,0.4)',
            }}
          >
            {isRunning
              ? <><Loader size={19} style={{ animation: 'spin 1s linear infinite' }} /> {statusMsg}</>
              : phase === 'done'
                ? <><CheckCircle2 size={19} /> Analysis Queued — Redirecting</>
                : <><Zap size={19} /> Start Analysis <ArrowRight size={18} /></>
            }
          </button>
        </div>

        {/* ── Right sidebar ── */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>

          {/* Detection coverage */}
          <div style={{
            background: 'var(--bg-paper)', border: '1px solid var(--border)',
            borderRadius: 14, padding: '22px 22px', boxShadow: 'var(--shadow-sm)',
          }}>
            <p style={{
              fontWeight: 700, fontSize: '0.75rem',
              color: 'var(--text-faint)', letterSpacing: '0.09em',
              textTransform: 'uppercase', marginBottom: 16,
            }}>
              Detection Coverage
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {DETECTIONS.map(({ label, sub }) => (
                <div key={label} style={{ display: 'flex', gap: 12, alignItems: 'flex-start' }}>
                  <div style={{
                    width: 8, height: 8, borderRadius: '50%',
                    background: 'var(--primary)', marginTop: 7, flexShrink: 0,
                  }} />
                  <div>
                    <div style={{ fontSize: '0.9rem', fontWeight: 600, color: 'var(--text-secondary)', lineHeight: 1.3 }}>{label}</div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-faint)', marginTop: 2, lineHeight: 1.4 }}>{sub}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Supported formats */}
          <div style={{
            background: 'var(--bg-paper)', border: '1px solid var(--border)',
            borderRadius: 14, padding: '22px', boxShadow: 'var(--shadow-sm)',
          }}>
            <p style={{
              fontWeight: 700, fontSize: '0.75rem',
              color: 'var(--text-faint)', letterSpacing: '0.09em',
              textTransform: 'uppercase', marginBottom: 14,
            }}>
              Supported Formats
            </p>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
              {ALLOWED_EXTS.map(ext => (
                <span key={ext} style={{
                  background: 'var(--bg-raised)', color: 'var(--text-muted)',
                  padding: '4px 10px', borderRadius: 6,
                  fontSize: '0.78rem', fontFamily: 'var(--font-mono)', fontWeight: 500,
                  border: '1px solid var(--border)',
                }}>
                  {ext}
                </span>
              ))}
            </div>
          </div>

        </div>
      </div>

      <style>{`@keyframes spin { from { transform:rotate(0deg) } to { transform:rotate(360deg) } } @keyframes shimmer { from { background-position: -200% 0 } to { background-position: 200% 0 } }`}</style>
    </div>
  )
}
